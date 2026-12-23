package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hi-donzy/aion-sandbox/internal/client"
)

const samplePatch = `--- a/hello.txt
+++ b/hello.txt
@@ -1 +1 @@
-hello
+world
`

func writeSamplePatch(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pr.patch")
	if err := os.WriteFile(p, []byte(samplePatch), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func envForURL(u string) func(string) string {
	return func(k string) string {
		if k == "BOLE_REMOTE" {
			return u
		}
		return ""
	}
}

func TestCLIVerify(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v2/verify" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req client.VerifyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.RepoDir != "/repo" {
			t.Errorf("unexpected repo_dir: %q", req.RepoDir)
		}
		switch req.BranchID {
		case "branch-ok":
			_ = json.NewEncoder(w).Encode(client.VerifyResponse{
				Status:   "verified",
				BranchID: "branch-ok",
				Proof: &client.JudgeProof{
					Base:            "base-0",
					ProposalDigest:  "prop-0",
					GoalDigest:      "goal-digest",
					RuleSuiteDigest: "rules-digest",
					EvidenceDigest:  "evidence-digest",
					Brief:           client.JudgeBrief{FilesChanged: []string{"main.go"}, TaintLevel: 0},
				},
			})
		case "branch-pruned":
			_ = json.NewEncoder(w).Encode(client.VerifyResponse{
				Status:   "pruned",
				BranchID: "branch-pruned",
				Scar:     &client.Scar{Reason: "clean-room rule failed", DiffDigest: "dd-bad"},
			})
		case "branch-stale":
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "BASE_MOVED"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	getenv := envForURL(srv.URL)

	// Verified -> exit 0.
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"verify", "--repo", "/repo", "--branch", "branch-ok"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("verify verified expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	for _, want := range []string{"status:          verified", "branch-ok", "base-0", "prop-0", "goal-digest", "rules-digest", "evidence-digest"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("verify output missing %q:\n%s", want, out.String())
		}
	}

	// Verified --json.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"verify", "--repo", "/repo", "--branch", "branch-ok", "--json"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("verify --json expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	var parsed client.VerifyResponse
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil || parsed.Status != "verified" || parsed.Proof == nil {
		t.Fatalf("unexpected verify --json: err=%v parsed=%+v", err, parsed)
	}

	// Pruned -> exit 1.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"verify", "--repo", "/repo", "--branch", "branch-pruned"}, getenv, &out, &errBuf)
	if code != 1 {
		t.Fatalf("verify pruned expected 1, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "pruned") || !strings.Contains(errBuf.String(), "clean-room rule failed") {
		t.Fatalf("verify pruned stderr missing details: %q", errBuf.String())
	}

	// 409 conflict -> exit 1.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"verify", "--repo", "/repo", "--branch", "branch-stale"}, getenv, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "409") {
		t.Fatalf("verify 409 expected exit 1 with 409, got code=%d stderr=%q", code, errBuf.String())
	}

	// Missing flags -> exit 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"verify", "--repo", "/repo"}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("verify missing --branch expected 2, got %d", code)
	}
}

func TestCLIPinBaseProtectForwarding(t *testing.T) {
	var lastEvolve client.EvolveRequest
	var lastRace client.RaceAPIPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-auto"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/evolve":
			_ = json.NewDecoder(r.Body).Decode(&lastEvolve)
			_ = json.NewEncoder(w).Encode(client.EvolveResponse{
				Status:   "verified",
				BranchID: "b1",
				Proof:    &client.JudgeProof{Base: "b0", ProposalDigest: "p0"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/race":
			_ = json.NewDecoder(r.Body).Decode(&lastRace)
			_ = json.NewEncoder(w).Encode(client.RaceResult{
				GoalID:         "g1",
				JudgeMode:      "auto",
				WinnerBranchID: "b1",
				WinnerProof:    &client.JudgeProof{Base: "b0", ProposalDigest: "p0"},
				Outcomes:       []client.BranchOutcome{{BranchID: "b1", Status: "winner"}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	getenv := envForURL(srv.URL)

	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{
		"run", "--repo", "/repo", "--rule", "true",
		"--pin-base", "Makefile", "--pin-base", ".github/workflows/ci.yml",
		"--protect", "SECURITY.md",
		"--", "echo", "hi",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("run with pin-base/protect expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if got := lastEvolve.Goal.Rules.PinnedBasePaths; len(got) != 2 || got[0] != "Makefile" || got[1] != ".github/workflows/ci.yml" {
		t.Fatalf("unexpected run pinned_base_paths: %+v", got)
	}
	if got := lastEvolve.Goal.Rules.ProtectedPaths; len(got) != 1 || got[0] != "SECURITY.md" {
		t.Fatalf("unexpected run protected_paths: %+v", got)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"race", "--repo", "/repo", "--rule", "true",
		"--pin-base", "Makefile",
		"--protect", "SECURITY.md",
		"--cmd", "b1=echo 1",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("race with pin-base/protect expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if got := lastRace.Race.Goal.Rules.PinnedBasePaths; len(got) != 1 || got[0] != "Makefile" {
		t.Fatalf("unexpected race pinned_base_paths: %+v", got)
	}
	if got := lastRace.Race.Goal.Rules.ProtectedPaths; len(got) != 1 || got[0] != "SECURITY.md" {
		t.Fatalf("unexpected race protected_paths: %+v", got)
	}
}

func TestCLIPRCheckPatch(t *testing.T) {
	var (
		mode       = "verified"
		lastEvolve client.EvolveRequest
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-auto"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/evolve":
			if err := json.NewDecoder(r.Body).Decode(&lastEvolve); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if mode == "pruned" {
				_ = json.NewEncoder(w).Encode(client.EvolveResponse{
					Status:   "pruned",
					BranchID: lastEvolve.BranchID,
					Scar:     &client.Scar{Base: "base-0", DiffDigest: "dd-bad", Reason: "protected path modified", Output: "FAIL"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(client.EvolveResponse{
				Status:   "verified",
				BranchID: lastEvolve.BranchID,
				Driver:   "microvm",
				Proof: &client.JudgeProof{
					JudgeID:         "judge-1",
					Base:            "base-0",
					DiffDigest:      "diff-0",
					ProposalDigest:  "prop-0",
					GoalID:          "goal-0",
					GoalDigest:      "goal-digest",
					RuleSuiteDigest: "rules-digest",
					EvidenceDigest:  "evidence-digest",
					Brief:           client.JudgeBrief{FilesChanged: []string{"hello.txt"}, TaintLevel: 0},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	getenv := envForURL(srv.URL)
	patchPath := writeSamplePatch(t)

	// Text verified.
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{
		"pr", "check",
		"--repo", "/repo", "--rule", "go test ./...",
		"--patch", patchPath,
		"--pin-base", "Makefile", "--protect", "SECURITY.md", "--allow-prefix", "internal/",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr check verified expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	for _, want := range []string{"status:            verified", "prop-0", "rules-digest", "evidence-digest", "hello.txt", "pinned_base_paths: Makefile"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("pr check text output missing %q:\n%s", want, out.String())
		}
	}
	if !strings.HasPrefix(lastEvolve.BranchID, "pr-") {
		t.Fatalf("expected generated branch ID with pr- prefix, got %q", lastEvolve.BranchID)
	}
	if !strings.Contains(lastEvolve.Command, "patch -p1 --batch --forward --no-backup-if-mismatch") || !strings.Contains(lastEvolve.Command, "base64 -d") {
		t.Fatalf("expected patch apply wrapper command, got:\n%s", lastEvolve.Command)
	}
	rules := lastEvolve.Goal.Rules
	if rules.Command != "go test ./..." {
		t.Fatalf("unexpected rule command: %q", rules.Command)
	}
	if len(rules.PinnedBasePaths) != 1 || rules.PinnedBasePaths[0] != "Makefile" {
		t.Fatalf("unexpected pinned_base_paths: %+v", rules.PinnedBasePaths)
	}
	if len(rules.ProtectedPaths) != 1 || rules.ProtectedPaths[0] != "SECURITY.md" {
		t.Fatalf("unexpected protected_paths: %+v", rules.ProtectedPaths)
	}
	if len(rules.AllowedPrefixes) != 1 || rules.AllowedPrefixes[0] != "internal/" {
		t.Fatalf("unexpected allowed_prefixes: %+v", rules.AllowedPrefixes)
	}
	if lastEvolve.Goal.Objective != "Verify untrusted PR patch" {
		t.Fatalf("unexpected objective: %q", lastEvolve.Goal.Objective)
	}

	// JSON verified.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true", "--patch", patchPath,
		"--pin-base", "Makefile", "--format", "json",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr check --format json expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	var checkReport PRCheckReport
	if err := json.Unmarshal(out.Bytes(), &checkReport); err != nil {
		t.Fatalf("invalid pr check JSON: %v\n%s", err, out.String())
	}
	if checkReport.Status != "verified" || checkReport.Proof == nil ||
		checkReport.Proof.RuleSuiteDigest != "rules-digest" || checkReport.Proof.EvidenceDigest != "evidence-digest" {
		t.Fatalf("unexpected PRCheckReport: %+v", checkReport)
	}
	if checkReport.Source != "patch:"+patchPath || len(checkReport.PinnedBasePaths) != 1 {
		t.Fatalf("unexpected PRCheckReport metadata: %+v", checkReport)
	}

	// --json alias.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true", "--patch", patchPath, "--json",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr check --json expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &checkReport); err != nil || checkReport.Status != "verified" {
		t.Fatalf("unexpected pr check --json output: err=%v report=%+v", err, checkReport)
	}

	// Markdown verified.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true", "--patch", patchPath, "--format", "markdown",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr check markdown expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	for _, want := range []string{
		"## aion-sandbox PR Verification",
		"| Verdict | verified |",
		"| Proposal Digest | prop-0 |",
		"| Rule Suite Digest | rules-digest |",
		"| Evidence Digest | evidence-digest |",
		"| Files Changed | hello.txt |",
		"| Taint Level | 0 |",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("pr check markdown missing %q:\n%s", want, out.String())
		}
	}

	// Pruned -> exit 1.
	mode = "pruned"
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true", "--patch", patchPath,
	}, getenv, &out, &errBuf)
	if code != 1 {
		t.Fatalf("pr check pruned expected 1, got %d", code)
	}
	if !strings.Contains(out.String(), "status:            pruned") || !strings.Contains(out.String(), "protected path modified") {
		t.Fatalf("pr check pruned output missing details:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true", "--patch", patchPath, "--format", "markdown",
	}, getenv, &out, &errBuf)
	if code != 1 || !strings.Contains(out.String(), "| Scar Reason | protected path modified |") {
		t.Fatalf("pr check pruned markdown expected exit 1 with scar reason, got %d:\n%s", code, out.String())
	}
	mode = "verified"

	// Missing source -> exit 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"pr", "check", "--repo", "/repo", "--rule", "true"}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("pr check missing source expected 2, got %d", code)
	}

	// Conflicting sources -> exit 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true",
		"--patch", patchPath, "--connector", "github", "--target", "owner/repo#1",
	}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("pr check conflicting sources expected 2, got %d", code)
	}

	// Connector without target -> exit 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true", "--connector", "github",
	}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("pr check connector without target expected 2, got %d", code)
	}

	// Unreadable patch file -> exit 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true", "--patch", filepath.Join(t.TempDir(), "missing.patch"),
	}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("pr check missing patch file expected 2, got %d", code)
	}

	// Oversized patch (> 2 MiB) -> exit 2.
	bigPatch := filepath.Join(t.TempDir(), "big.patch")
	if err := os.WriteFile(bigPatch, bytes.Repeat([]byte("a"), maxPatchBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true", "--patch", bigPatch,
	}, getenv, &out, &errBuf)
	if code != 2 || !strings.Contains(errBuf.String(), "exceeds") {
		t.Fatalf("pr check oversized patch expected exit 2, got %d stderr=%q", code, errBuf.String())
	}

	// NUL-byte patch -> exit 2.
	nulPatch := filepath.Join(t.TempDir(), "nul.patch")
	if err := os.WriteFile(nulPatch, []byte("--- a/x\n+++ b/x\n\x00bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true", "--patch", nulPatch,
	}, getenv, &out, &errBuf)
	if code != 2 || !strings.Contains(errBuf.String(), "NUL") {
		t.Fatalf("pr check NUL patch expected exit 2, got %d stderr=%q", code, errBuf.String())
	}

	// Empty patch -> exit 2.
	emptyPatch := filepath.Join(t.TempDir(), "empty.patch")
	if err := os.WriteFile(emptyPatch, []byte("   \n\t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true", "--patch", emptyPatch,
	}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("pr check empty patch expected 2, got %d", code)
	}

	// Invalid --format -> exit 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true", "--patch", patchPath, "--format", "xml",
	}, getenv, &out, &errBuf)
	if code != 2 || !strings.Contains(errBuf.String(), "invalid --format") {
		t.Fatalf("pr check invalid format expected exit 2, got %d stderr=%q", code, errBuf.String())
	}

	// Conflicting --json and --format -> exit 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true", "--patch", patchPath, "--format", "markdown", "--json",
	}, getenv, &out, &errBuf)
	if code != 2 || !strings.Contains(errBuf.String(), "conflicts") {
		t.Fatalf("pr check --json/--format conflict expected exit 2, got %d stderr=%q", code, errBuf.String())
	}
}

func TestCLIPRCheckConnectorGateObserveOrdering(t *testing.T) {
	var (
		order      []string
		lastGate   client.GateObserveRequest
		lastEvolve client.EvolveRequest
		gateData   = samplePatch
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-auto"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/observe":
			order = append(order, "gate")
			if err := json.NewDecoder(r.Body).Decode(&lastGate); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(client.GateObserveResponse{
				ProvenanceSHA256: "prov-sha-256",
				TaintWatermark:   2,
				Data:             gateData,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/evolve":
			order = append(order, "evolve")
			if err := json.NewDecoder(r.Body).Decode(&lastEvolve); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(client.EvolveResponse{
				Status:   "verified",
				BranchID: lastEvolve.BranchID,
				Proof: &client.JudgeProof{
					Base:            "base-0",
					ProposalDigest:  "prop-0",
					RuleSuiteDigest: "rules-digest",
					EvidenceDigest:  "evidence-digest",
					Brief:           client.JudgeBrief{FilesChanged: []string{"hello.txt"}, TaintLevel: 2},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	getenv := envForURL(srv.URL)

	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true",
		"--connector", "github", "--target", "owner/repo#42",
		"--format", "json",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr check connector expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if len(order) != 2 || order[0] != "gate" || order[1] != "evolve" {
		t.Fatalf("expected /v2/gate/observe before /v2/evolve, got order=%v", order)
	}
	if lastGate.Connector != "github" || lastGate.Target != "owner/repo#42" || lastGate.RepoDir != "/repo" {
		t.Fatalf("unexpected gate observe request: %+v", lastGate)
	}
	if !strings.HasPrefix(lastGate.BoxID, "pr-") || lastGate.BoxID != lastEvolve.BranchID {
		t.Fatalf("expected gate BoxID to match generated branch ID, gate=%q evolve=%q", lastGate.BoxID, lastEvolve.BranchID)
	}
	var report PRCheckReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out.String())
	}
	if report.ProvenanceSHA256 != "prov-sha-256" || report.TaintWatermark != 2 {
		t.Fatalf("report missing provenance/taint: %+v", report)
	}
	if report.Source != "connector:github:owner/repo#42" {
		t.Fatalf("unexpected report source: %q", report.Source)
	}

	// Gate observe returning invalid data (empty/NUL) fails closed with exit 2.
	gateData = ""
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true",
		"--connector", "github", "--target", "owner/repo#42",
	}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("pr check empty gate data expected 2, got %d stderr=%q", code, errBuf.String())
	}
}

func TestCLIPRRace(t *testing.T) {
	var lastRace client.RaceAPIPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-auto"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/race":
			if err := json.NewDecoder(r.Body).Decode(&lastRace); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if lastRace.Race.Goal.Rules.Command == "fail-all" {
				_ = json.NewEncoder(w).Encode(client.RaceResult{
					GoalID:      "g-fail",
					JudgeMode:   "auto",
					PrunedCount: 2,
					Outcomes: []client.BranchOutcome{
						{BranchID: "b1", Driver: "pivot-container", Status: "pruned", DurationMS: 50, ScarReason: "exit 1"},
						{BranchID: "b2", Driver: "pivot-container", Status: "pruned", DurationMS: 60, ScarReason: "exit 1"},
					},
					DurationMS: 70,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(client.RaceResult{
				GoalID:         "g-ok",
				JudgeMode:      "human",
				WinnerBranchID: "b1",
				WinnerFrozen:   true,
				WinnerProof: &client.JudgeProof{
					Base:            "base-0",
					ProposalDigest:  "prop-0",
					RuleSuiteDigest: "rules-digest",
					EvidenceDigest:  "evidence-digest",
					Brief:           client.JudgeBrief{FilesChanged: []string{"hello.txt"}, TaintLevel: 0},
				},
				Survivors: []client.SurvivorCandidate{
					{BranchID: "b1", Driver: "pivot-container", DurationMS: 80, Frozen: true},
					{BranchID: "b2", Driver: "pivot-container", DurationMS: 90, Frozen: true},
				},
				Outcomes: []client.BranchOutcome{
					{BranchID: "b1", Driver: "pivot-container", Status: "survivor", DurationMS: 80},
					{BranchID: "b2", Driver: "pivot-container", Status: "survivor", DurationMS: 90},
				},
				DurationMS: 100,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	getenv := envForURL(srv.URL)
	patchPath := writeSamplePatch(t)

	// Race with multiple --cmd, JSON.
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{
		"pr", "race", "--repo", "/repo", "--rule", "go test ./...",
		"--patch", patchPath,
		"--pin-base", "Makefile", "--protect", "SECURITY.md",
		"--cmd", "b1=echo 1", "--cmd", "b2=echo 2",
		"--keep-all", "--freeze",
		"--format", "json",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr race expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if len(lastRace.Race.Candidates) != 2 || !lastRace.Race.KeepAllSurvivors || !lastRace.Race.FreezeWinner {
		t.Fatalf("unexpected race payload: %+v", lastRace.Race)
	}
	for i, want := range []string{"echo 1", "echo 2"} {
		cand := lastRace.Race.Candidates[i]
		if !strings.Contains(cand.Command, "base64 -d") || !strings.Contains(cand.Command, "patch -p1") || !strings.Contains(cand.Command, want) {
			t.Fatalf("candidate %d command not wrapped with patch apply + strategy %q:\n%s", i, want, cand.Command)
		}
	}
	rules := lastRace.Race.Goal.Rules
	if rules.Command != "go test ./..." || len(rules.PinnedBasePaths) != 1 || len(rules.ProtectedPaths) != 1 {
		t.Fatalf("unexpected race rules: %+v", rules)
	}
	var raceReport PRRaceReport
	if err := json.Unmarshal(out.Bytes(), &raceReport); err != nil {
		t.Fatalf("decode race report: %v\n%s", err, out.String())
	}
	if raceReport.Status != "verified" || raceReport.WinnerBranchID != "b1" || len(raceReport.Survivors) != 2 {
		t.Fatalf("unexpected PRRaceReport: %+v", raceReport)
	}
	if raceReport.WinnerProof == nil || raceReport.WinnerProof.RuleSuiteDigest != "rules-digest" {
		t.Fatalf("race report missing winner proof digests: %+v", raceReport.WinnerProof)
	}

	// Markdown output.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "race", "--repo", "/repo", "--rule", "true", "--patch", patchPath,
		"--cmd", "b1=echo 1", "--cmd", "b2=echo 2", "--format", "markdown",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr race markdown expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	for _, want := range []string{
		"## aion-sandbox PR Race",
		"| Verdict | verified |",
		"| Winner | b1 |",
		"### Branch Outcomes",
		"| b1 | survivor | pivot-container | 80 |",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("pr race markdown missing %q:\n%s", want, out.String())
		}
	}

	// Positional -- <cmd...> with --count.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "race", "--repo", "/repo", "--rule", "true", "--patch", patchPath,
		"--count", "3", "--", "echo", "ok",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr race positional expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if lastRace.Race.Count != 3 || len(lastRace.Race.Candidates) != 1 ||
		!strings.Contains(lastRace.Race.Candidates[0].Command, "echo ok") {
		t.Fatalf("unexpected positional race payload: %+v", lastRace.Race)
	}

	// All pruned -> exit 1.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "race", "--repo", "/repo", "--rule", "fail-all", "--patch", patchPath,
		"--cmd", "b1=echo 1", "--format", "json",
	}, getenv, &out, &errBuf)
	if code != 1 {
		t.Fatalf("pr race all-pruned expected 1, got %d", code)
	}
	raceReport = PRRaceReport{}
	if err := json.Unmarshal(out.Bytes(), &raceReport); err != nil || raceReport.Status != "pruned" || raceReport.PrunedCount != 2 {
		t.Fatalf("unexpected pruned race report: err=%v report=%+v", err, raceReport)
	}

	// Missing strategy -> exit 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "race", "--repo", "/repo", "--rule", "true", "--patch", patchPath,
	}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("pr race missing strategy expected 2, got %d", code)
	}

	// Missing patch source -> exit 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "race", "--repo", "/repo", "--rule", "true", "--cmd", "b1=echo 1",
	}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("pr race missing source expected 2, got %d", code)
	}

	// pr help / unknown subcommand -> usage and exit 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"pr", "help"}, getenv, &out, &errBuf)
	if code != 2 || !strings.Contains(out.String(), "pr <check|race>") {
		t.Fatalf("pr help expected usage and exit 2, got code=%d out=%q", code, out.String())
	}
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"pr", "bogus"}, getenv, &out, &errBuf)
	if code != 2 || !strings.Contains(errBuf.String(), "unknown pr subcommand") {
		t.Fatalf("pr bogus expected exit 2 with usage, got code=%d err=%q", code, errBuf.String())
	}
}

func runApplyShell(t *testing.T, cmdStr, dir, tmpDir, pathEnv string) (string, error) {
	t.Helper()
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	cmd := exec.Command(shPath, "-c", cmdStr)
	cmd.Dir = dir
	env := []string{"TMPDIR=" + tmpDir}
	if pathEnv != "" {
		env = append(env, "PATH="+pathEnv)
	} else if p := os.Getenv("PATH"); p != "" {
		env = append(env, "PATH="+p)
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func assertDirEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("temp dir %s not empty after apply: %v", dir, names)
	}
}

func TestBuildPatchApplyCommandAppliesUnifiedDiff(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh apply test skipped on Windows")
	}

	patch := "--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello\n+world\n"
	cmdStr, err := buildPatchApplyCommand([]byte(patch), "echo done > marker.txt")
	if err != nil {
		t.Fatalf("buildPatchApplyCommand: %v", err)
	}
	for _, want := range []string{
		"mktemp",
		"trap 'rm -f \"$p\"' EXIT INT TERM",
		"base64 -d",
		"command -v git",
		"git apply --check \"$p\" && git apply \"$p\"",
		"command -v patch",
		"patch -p1 --batch --forward --no-backup-if-mismatch -i \"$p\"",
		"patch -p1 -N -i \"$p\"",
		"neither git nor patch is installed",
		"&& (",
		"echo done > marker.txt",
	} {
		if !strings.Contains(cmdStr, want) {
			t.Fatalf("apply command missing %q:\n%s", want, cmdStr)
		}
	}

	dir := t.TempDir()
	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runApplyShell(t, cmdStr, dir, tmpDir, "")
	if err != nil {
		t.Fatalf("sh -c apply failed: %v\noutput:\n%s\ncommand:\n%s", err, out, cmdStr)
	}
	got, err := os.ReadFile(filepath.Join(dir, "hello.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "world\n" {
		t.Fatalf("patched file = %q, want %q", string(got), "world\n")
	}
	marker, err := os.ReadFile(filepath.Join(dir, "marker.txt"))
	if err != nil {
		t.Fatalf("postCmd marker not created: %v", err)
	}
	if string(marker) != "done\n" {
		t.Fatalf("marker = %q, want %q", string(marker), "done\n")
	}
	assertDirEmpty(t, tmpDir)

	if _, err := buildPatchApplyCommand(nil, ""); err == nil {
		t.Fatal("expected error for empty patch")
	}
	if _, err := buildPatchApplyCommand([]byte("bad\x00patch"), ""); err == nil {
		t.Fatal("expected error for NUL byte patch")
	}
}

func TestBuildPatchApplyCommandIsolatesCleanup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh apply test skipped on Windows")
	}

	patch := []byte("--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello\n+world\n")
	seedRepo := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	t.Run("postCmd cannot redirect trap cleanup", func(t *testing.T) {
		sentinelDir := t.TempDir()
		sentinel := filepath.Join(sentinelDir, "sentinel.txt")
		if err := os.WriteFile(sentinel, []byte("keep me\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmdStr, err := buildPatchApplyCommand(patch, "p="+sentinel+"; echo post-ran")
		if err != nil {
			t.Fatal(err)
		}
		dir := seedRepo(t)
		tmpDir := t.TempDir()
		out, err := runApplyShell(t, cmdStr, dir, tmpDir, "")
		if err != nil {
			t.Fatalf("apply failed: %v\noutput:\n%s\ncommand:\n%s", err, out, cmdStr)
		}
		if !strings.Contains(out, "post-ran") {
			t.Fatalf("postCmd did not run; output=%q", out)
		}
		if data, err := os.ReadFile(sentinel); err != nil || string(data) != "keep me\n" {
			t.Fatalf("sentinel file was modified or deleted: err=%v data=%q", err, data)
		}
		assertDirEmpty(t, tmpDir)
	})

	t.Run("postCmd exec cannot bypass cleanup", func(t *testing.T) {
		cmdStr, err := buildPatchApplyCommand(patch, "exec true")
		if err != nil {
			t.Fatal(err)
		}
		dir := seedRepo(t)
		tmpDir := t.TempDir()
		out, err := runApplyShell(t, cmdStr, dir, tmpDir, "")
		if err != nil {
			t.Fatalf("apply failed: %v\noutput:\n%s\ncommand:\n%s", err, out, cmdStr)
		}
		assertDirEmpty(t, tmpDir)
	})

	t.Run("postCmd with semicolon skipped when apply fails", func(t *testing.T) {
		badPatch := []byte("--- a/missing.txt\n+++ b/missing.txt\n@@ -1 +1 @@\n-x\n+y\n")
		cmdStr, err := buildPatchApplyCommand(badPatch, "echo ran > ran.txt; echo should-not-run")
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		tmpDir := t.TempDir()
		out, err := runApplyShell(t, cmdStr, dir, tmpDir, "")
		if err == nil {
			t.Fatalf("expected apply failure, got success; output=%q\ncommand:\n%s", out, cmdStr)
		}
		if strings.Contains(out, "should-not-run") {
			t.Fatalf("postCmd ran despite apply failure: %q", out)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "ran.txt")); !os.IsNotExist(statErr) {
			t.Fatalf("postCmd side effect exists despite apply failure (err=%v)", statErr)
		}
		assertDirEmpty(t, tmpDir)
	})
}

func TestBuildPatchApplyCommandBusyBoxPatchFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh apply test skipped on Windows")
	}

	binDir := t.TempDir()
	for _, tool := range []string{"sh", "mktemp", "base64", "rm"} {
		src, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s not available: %v", tool, err)
		}
		if err := os.Symlink(src, filepath.Join(binDir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	fakePatch := `#!/bin/sh
p_flag=
n_flag=
patch_file=
while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      echo "BusyBox v1.36.1 multi-call binary" >&2
      exit 1
      ;;
    --batch|--forward|--no-backup-if-mismatch)
      echo "patch: unrecognized option $1" >&2
      exit 1
      ;;
    -p1) p_flag=1 ;;
    -N) n_flag=1 ;;
    -i)
      shift
      patch_file=$1
      ;;
  esac
  shift
done
if [ -z "$p_flag" ] || [ -z "$n_flag" ] || [ -z "$patch_file" ] || [ ! -s "$patch_file" ]; then
  echo "fake patch: unexpected invocation" >&2
  exit 2
fi
printf 'world\n' > hello.txt
`
	if err := os.WriteFile(filepath.Join(binDir, "patch"), []byte(fakePatch), 0o755); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	patch := []byte("--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello\n+world\n")
	cmdStr, err := buildPatchApplyCommand(patch, "echo done > marker.txt")
	if err != nil {
		t.Fatal(err)
	}
	tmpDir := t.TempDir()
	out, err := runApplyShell(t, cmdStr, dir, tmpDir, binDir)
	if err != nil {
		t.Fatalf("busybox fallback apply failed: %v\noutput:\n%s\ncommand:\n%s", err, out, cmdStr)
	}
	got, err := os.ReadFile(filepath.Join(dir, "hello.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "world\n" {
		t.Fatalf("patched file = %q, want %q", string(got), "world\n")
	}
	marker, err := os.ReadFile(filepath.Join(dir, "marker.txt"))
	if err != nil {
		t.Fatalf("postCmd marker not created: %v", err)
	}
	if string(marker) != "done\n" {
		t.Fatalf("marker = %q, want %q", string(marker), "done\n")
	}
	assertDirEmpty(t, tmpDir)
}

func TestBuildPatchApplyCommandShapeCrossPlatform(t *testing.T) {
	patch := []byte(samplePatch)
	cmdStr, err := buildPatchApplyCommand(patch, "echo post")
	if err != nil {
		t.Fatalf("buildPatchApplyCommand: %v", err)
	}

	if !strings.HasPrefix(cmdStr, "(\n") {
		t.Fatalf("command must start with isolated subshell:\n%s", cmdStr)
	}
	for _, want := range []string{
		"trap 'rm -f \"$p\"' EXIT INT TERM",
		"command -v git",
		"git apply --check \"$p\" && git apply \"$p\"",
		"elif command -v patch",
		"if patch --version >/dev/null 2>&1; then",
		"patch -p1 --batch --forward --no-backup-if-mismatch -i \"$p\"",
		"patch -p1 -N -i \"$p\"",
		"neither git nor patch is installed",
		"exit 127",
		") && (\necho post\n)",
	} {
		if !strings.Contains(cmdStr, want) {
			t.Fatalf("apply command missing %q:\n%s", want, cmdStr)
		}
	}

	gitIdx := strings.Index(cmdStr, "command -v git")
	patchIdx := strings.Index(cmdStr, "elif command -v patch")
	versionIdx := strings.Index(cmdStr, "if patch --version")
	busyboxIdx := strings.Index(cmdStr, "patch -p1 -N -i \"$p\"")
	if !(gitIdx >= 0 && gitIdx < patchIdx && patchIdx < versionIdx && versionIdx < busyboxIdx) {
		t.Fatalf("expected git preference before GNU patch probe before BusyBox fallback:\n%s", cmdStr)
	}
	if strings.Index(cmdStr, "exit 127") < busyboxIdx {
		t.Fatalf("exit 127 fail-closed branch must come after patch fallbacks:\n%s", cmdStr)
	}

	noPost, err := buildPatchApplyCommand(patch, "   ")
	if err != nil {
		t.Fatalf("buildPatchApplyCommand without postCmd: %v", err)
	}
	if strings.Contains(noPost, ") && (") {
		t.Fatalf("empty postCmd must not emit chained subshell:\n%s", noPost)
	}
}

func makePatchApplyIsolatedBin(t *testing.T, fakeTools map[string]string) string {
	t.Helper()
	binDir := t.TempDir()
	for _, tool := range []string{"sh", "mktemp", "base64", "rm"} {
		src, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s not available: %v", tool, err)
		}
		if err := os.Symlink(src, filepath.Join(binDir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range fakeTools {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return binDir
}

func TestBuildPatchApplyCommandPrefersGitOverPatch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh apply test skipped on Windows")
	}

	logDir := t.TempDir()
	gitLog := filepath.Join(logDir, "git.log")
	patchMarker := filepath.Join(logDir, "patch-called")
	binDir := makePatchApplyIsolatedBin(t, map[string]string{
		"git":   fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nexit 0\n", gitLog),
		"patch": fmt.Sprintf("#!/bin/sh\nprintf 'called\\n' > %q\nexit 99\n", patchMarker),
	})

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmdStr, err := buildPatchApplyCommand([]byte(samplePatch), "")
	if err != nil {
		t.Fatal(err)
	}
	tmpDir := t.TempDir()
	out, err := runApplyShell(t, cmdStr, dir, tmpDir, binDir)
	if err != nil {
		t.Fatalf("git apply branch failed: %v\noutput:\n%s\ncommand:\n%s", err, out, cmdStr)
	}

	logData, err := os.ReadFile(gitLog)
	if err != nil {
		t.Fatalf("fake git was not invoked: %v\noutput:\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(logData)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected exactly two git invocations, got %d: %q", len(lines), string(logData))
	}
	call1 := strings.Fields(lines[0])
	if len(call1) != 3 || call1[0] != "apply" || call1[1] != "--check" {
		t.Fatalf("first git invocation = %q, want exactly %q", lines[0], "apply --check <patchFile>")
	}
	call2 := strings.Fields(lines[1])
	if len(call2) != 2 || call2[0] != "apply" {
		t.Fatalf("second git invocation = %q, want exactly %q (without --check)", lines[1], "apply <patchFile>")
	}
	if call1[2] == "" || call1[2] != call2[1] {
		t.Fatalf("patch file paths differ between invocations: %q vs %q", call1[2], call2[1])
	}
	if _, statErr := os.Stat(patchMarker); !os.IsNotExist(statErr) {
		t.Fatalf("patch fallback was invoked despite git being available (err=%v)", statErr)
	}
	assertDirEmpty(t, tmpDir)
}

func TestBuildPatchApplyCommandGNUPatchFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh apply test skipped on Windows")
	}

	patchLog := filepath.Join(t.TempDir(), "patch.log")
	fakePatch := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "GNU patch 2.7.6"
  exit 0
fi
printf '%%s\n' "$*" >> %q
has_p1=
has_batch=
has_forward=
has_no_backup=
patch_file=
while [ $# -gt 0 ]; do
  case "$1" in
    -p1) has_p1=1 ;;
    --batch) has_batch=1 ;;
    --forward) has_forward=1 ;;
    --no-backup-if-mismatch) has_no_backup=1 ;;
    -i)
      shift
      patch_file=$1
      ;;
    *)
      echo "fake GNU patch: unexpected arg $1" >&2
      exit 2
      ;;
  esac
  shift
done
if [ -z "$has_p1" ] || [ -z "$has_batch" ] || [ -z "$has_forward" ] || [ -z "$has_no_backup" ] || [ -z "$patch_file" ] || [ ! -s "$patch_file" ]; then
  echo "fake GNU patch: missing expected flags" >&2
  exit 2
fi
printf 'world\n' > hello.txt
`, patchLog)
	binDir := makePatchApplyIsolatedBin(t, map[string]string{"patch": fakePatch})

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmdStr, err := buildPatchApplyCommand([]byte(samplePatch), "")
	if err != nil {
		t.Fatal(err)
	}
	tmpDir := t.TempDir()
	out, err := runApplyShell(t, cmdStr, dir, tmpDir, binDir)
	if err != nil {
		t.Fatalf("GNU patch fallback failed: %v\noutput:\n%s\ncommand:\n%s", err, out, cmdStr)
	}
	if _, err := os.Stat(patchLog); err != nil {
		t.Fatalf("fake GNU patch did not record an apply invocation: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "hello.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "world\n" {
		t.Fatalf("patched file = %q, want %q", string(got), "world\n")
	}
	assertDirEmpty(t, tmpDir)
}

func TestBuildPatchApplyCommandNeitherToolExit127(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh apply test skipped on Windows")
	}

	binDir := makePatchApplyIsolatedBin(t, nil)
	cmdStr, err := buildPatchApplyCommand([]byte(samplePatch), "echo should-not-run")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tmpDir := t.TempDir()
	out, err := runApplyShell(t, cmdStr, dir, tmpDir, binDir)
	if err == nil {
		t.Fatalf("expected failure when neither git nor patch exists; output=%q", out)
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 127 {
		t.Fatalf("exit error = %v (want exit code 127); output=%q", err, out)
	}
	if !strings.Contains(out, "neither git nor patch is installed") {
		t.Fatalf("missing fail-closed diagnostic; output=%q", out)
	}
	if strings.Contains(out, "should-not-run") {
		t.Fatalf("postCmd ran despite missing tools: %q", out)
	}
	assertDirEmpty(t, tmpDir)
}

func TestBuildPatchApplyCommandCleansUpBeforePostCmd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh apply test skipped on Windows")
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tmpDir := t.TempDir()
	postCmd := fmt.Sprintf("if [ -n \"$(ls -A %q)\" ]; then echo tmp-not-empty >&2; exit 42; fi; echo post-ok", tmpDir)
	cmdStr, err := buildPatchApplyCommand([]byte(samplePatch), postCmd)
	if err != nil {
		t.Fatal(err)
	}
	out, err := runApplyShell(t, cmdStr, dir, tmpDir, "")
	if err != nil {
		t.Fatalf("apply with postCmd cleanup check failed: %v\noutput:\n%s\ncommand:\n%s", err, out, cmdStr)
	}
	if !strings.Contains(out, "post-ok") {
		t.Fatalf("postCmd did not complete; output=%q", out)
	}
	if strings.Contains(out, "tmp-not-empty") {
		t.Fatalf("temp patch file still existed when postCmd ran: %q", out)
	}
	assertDirEmpty(t, tmpDir)
}

func TestBuildPatchApplyCommandRejectsOrBypassInPostCmd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh apply test skipped on Windows")
	}

	badPatch := []byte("--- a/missing.txt\n+++ b/missing.txt\n@@ -1 +1 @@\n-x\n+y\n")
	cmdStr, err := buildPatchApplyCommand(badPatch, "false || echo bypassed")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tmpDir := t.TempDir()
	out, err := runApplyShell(t, cmdStr, dir, tmpDir, "")
	if err == nil {
		t.Fatalf("expected non-zero exit on patch failure; output=%q\ncommand:\n%s", out, cmdStr)
	}
	if strings.Contains(out, "bypassed") {
		t.Fatalf("postCmd || bypass ran despite apply failure: %q", out)
	}
	assertDirEmpty(t, tmpDir)
}

func TestCLIPRCheckPRShorthand(t *testing.T) {
	var (
		lastGate   client.GateObserveRequest
		lastEvolve client.EvolveRequest
		gateCalls  int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-auto"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/observe":
			gateCalls++
			if err := json.NewDecoder(r.Body).Decode(&lastGate); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(client.GateObserveResponse{
				ProvenanceSHA256: "prov-pr-42",
				TaintWatermark:   3,
				Data:             samplePatch,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/evolve":
			if err := json.NewDecoder(r.Body).Decode(&lastEvolve); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(client.EvolveResponse{
				Status:   "verified",
				BranchID: lastEvolve.BranchID,
				Proof: &client.JudgeProof{
					Base:            "base-0",
					ProposalDigest:  "prop-0",
					RuleSuiteDigest: "rules-digest",
					EvidenceDigest:  "evidence-digest",
					Brief:           client.JudgeBrief{FilesChanged: []string{"hello.txt"}, TaintLevel: 3},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	getenv := envForURL(srv.URL)

	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true",
		"--pr", "owner/repo#42", "--format", "json",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr check --pr expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if gateCalls != 1 {
		t.Fatalf("expected 1 gate observe call, got %d", gateCalls)
	}
	if lastGate.Connector != "github" || lastGate.Target != "pr-diff:owner/repo#42" || lastGate.RepoDir != "/repo" {
		t.Fatalf("unexpected gate observe request: %+v", lastGate)
	}
	encodedPatch := base64.StdEncoding.EncodeToString([]byte(samplePatch))
	if !strings.Contains(lastEvolve.Command, encodedPatch) || !strings.Contains(lastEvolve.Command, "git apply") {
		t.Fatalf("evolve command did not receive gate-observed diff:\n%s", lastEvolve.Command)
	}
	var report PRCheckReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out.String())
	}
	if report.Status != "verified" || report.Source != "connector:github:pr-diff:owner/repo#42" {
		t.Fatalf("unexpected report source/status: %+v", report)
	}
	if report.ProvenanceSHA256 != "prov-pr-42" || report.TaintWatermark != 3 {
		t.Fatalf("report missing provenance/taint: %+v", report)
	}

	// Explicit --connector github with --pr is accepted.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true",
		"--pr", "owner/repo#42", "--connector", "github",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr check --pr --connector github expected 0, got %d (stderr=%s)", code, errBuf.String())
	}

	// Explicit --connector github --target pr-diff:... continues to work.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true",
		"--connector", "github", "--target", "pr-diff:owner/repo#42",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr check --connector github --target pr-diff expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if lastGate.Connector != "github" || lastGate.Target != "pr-diff:owner/repo#42" {
		t.Fatalf("unexpected gate observe request for explicit target: %+v", lastGate)
	}
}

func TestCLIPRRacePRShorthand(t *testing.T) {
	var (
		lastGate client.GateObserveRequest
		lastRace client.RaceAPIPayload
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-auto"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/observe":
			if err := json.NewDecoder(r.Body).Decode(&lastGate); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(client.GateObserveResponse{
				ProvenanceSHA256: "prov-race-42",
				TaintWatermark:   1,
				Data:             samplePatch,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/race":
			if err := json.NewDecoder(r.Body).Decode(&lastRace); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(client.RaceResult{
				GoalID:         "g-pr",
				JudgeMode:      "auto",
				WinnerBranchID: "b1",
				WinnerProof:    &client.JudgeProof{Base: "base-0", ProposalDigest: "prop-0"},
				Outcomes:       []client.BranchOutcome{{BranchID: "b1", Status: "winner"}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	getenv := envForURL(srv.URL)

	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{
		"pr", "race", "--repo", "/repo", "--rule", "true",
		"--pr", "owner/repo#42", "--cmd", "b1=echo 1", "--format", "json",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr race --pr expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if lastGate.Connector != "github" || lastGate.Target != "pr-diff:owner/repo#42" || lastGate.RepoDir != "/repo" {
		t.Fatalf("unexpected gate observe request: %+v", lastGate)
	}
	if len(lastRace.Race.Candidates) != 1 {
		t.Fatalf("unexpected race candidates: %+v", lastRace.Race.Candidates)
	}
	encodedPatch := base64.StdEncoding.EncodeToString([]byte(samplePatch))
	if !strings.Contains(lastRace.Race.Candidates[0].Command, encodedPatch) {
		t.Fatalf("race candidate command missing gate-observed diff:\n%s", lastRace.Race.Candidates[0].Command)
	}
	var report PRRaceReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode race report: %v\n%s", err, out.String())
	}
	if report.ProvenanceSHA256 != "prov-race-42" || report.TaintWatermark != 1 || report.Source != "connector:github:pr-diff:owner/repo#42" {
		t.Fatalf("unexpected race report metadata: %+v", report)
	}
}

func TestCLIPRCheckStageDrafts(t *testing.T) {
	const (
		commitSHA = "0123456789abcdef0123456789abcdef01234567"
		repoSlug  = "owner/repo"
		prRefStr  = "owner/repo#42"
	)
	var (
		mode      = "verified"
		stageFail bool
		stageReqs []client.GateStageRequest
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-auto"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/observe":
			_ = json.NewEncoder(w).Encode(client.GateObserveResponse{
				ProvenanceSHA256: "prov-pr-42",
				TaintWatermark:   2,
				Data:             samplePatch,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/evolve":
			var req client.EvolveRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if mode == "pruned_scar" {
				_ = json.NewEncoder(w).Encode(client.EvolveResponse{
					Status:   "pruned_scar",
					BranchID: req.BranchID,
					Scar: &client.Scar{
						Base:       "base-0",
						DiffDigest: "dd-bad",
						Reason:     "protected path modified",
						Output:     "FAIL",
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(client.EvolveResponse{
				Status:   "verified",
				BranchID: req.BranchID,
				Proof: &client.JudgeProof{
					Base:            "base-0",
					ProposalDigest:  "prop-0",
					RuleSuiteDigest: "rules-digest",
					EvidenceDigest:  "evidence-digest",
					Brief:           client.JudgeBrief{FilesChanged: []string{"hello.txt"}, TaintLevel: 2},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/stage":
			if stageFail {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "outbox unavailable"})
				return
			}
			var req client.GateStageRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			stageReqs = append(stageReqs, req)
			id := "d-comment"
			if req.Operation == "status" {
				id = "d-status"
			}
			_ = json.NewEncoder(w).Encode(client.GateDraft{
				ID:            id,
				BoxID:         req.BoxID,
				Connector:     req.Connector,
				Operation:     req.Operation,
				Target:        req.Target,
				SlotKey:       req.SlotKey,
				PayloadSHA256: "payload-sha",
				Status:        "draft",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	getenv := envForURL(srv.URL)

	baseArgs := func(extra ...string) []string {
		args := []string{
			"pr", "check", "--repo", "/repo", "--rule", "true",
			"--pr", prRefStr, "--branch", "pr-stage-1",
		}
		return append(args, extra...)
	}

	// Verified: exit 0, success status draft + comment draft.
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), baseArgs(
		"--stage-comment", "--stage-status", "aion/judge", "--commit-sha", commitSHA, "--format", "json",
	), getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr check staged verified expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if len(stageReqs) != 2 {
		t.Fatalf("expected 2 stage requests, got %d", len(stageReqs))
	}
	commentReq := stageReqs[0]
	if commentReq.Connector != "github" || commentReq.Operation != "comment" ||
		commentReq.Target != prRefStr || commentReq.BoxID != "pr-stage-1" ||
		commentReq.RepoDir != "/repo" || commentReq.SlotKey != "pr-comment:pr-stage-1" {
		t.Fatalf("unexpected comment stage request: %+v", commentReq)
	}
	var commentPayload map[string]any
	if err := json.Unmarshal(commentReq.Payload, &commentPayload); err != nil {
		t.Fatalf("decode comment payload: %v", err)
	}
	if len(commentPayload) != 2 || commentPayload["repo"] != repoSlug {
		t.Fatalf("unexpected comment payload keys/values: %+v", commentPayload)
	}
	commentBody, _ := commentPayload["body"].(string)
	for _, want := range []string{"verified", prRefStr, "pr-stage-1", "prop-0", "rules-digest", "evidence-digest", "hello.txt"} {
		if !strings.Contains(commentBody, want) {
			t.Fatalf("comment body missing %q:\n%s", want, commentBody)
		}
	}
	statusReq := stageReqs[1]
	if statusReq.Connector != "github" || statusReq.Operation != "status" ||
		statusReq.Target != repoSlug+"@"+commitSHA || statusReq.BoxID != "pr-stage-1" ||
		statusReq.RepoDir != "/repo" || statusReq.SlotKey != "pr-status:aion/judge:pr-stage-1" {
		t.Fatalf("unexpected status stage request: %+v", statusReq)
	}
	var statusPayload map[string]any
	if err := json.Unmarshal(statusReq.Payload, &statusPayload); err != nil {
		t.Fatalf("decode status payload: %v", err)
	}
	if len(statusPayload) != 4 ||
		statusPayload["repo"] != repoSlug ||
		statusPayload["state"] != "success" ||
		statusPayload["context"] != "aion/judge" {
		t.Fatalf("unexpected status payload: %+v", statusPayload)
	}
	if desc, _ := statusPayload["description"].(string); !strings.Contains(desc, "verified") || !strings.Contains(desc, "pr-stage-1") {
		t.Fatalf("unexpected status description: %q", desc)
	}
	var report PRCheckReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out.String())
	}
	if len(report.StagedDrafts) != 2 {
		t.Fatalf("report missing staged drafts: %+v", report)
	}
	if report.StagedDrafts[0].ID != "d-comment" || report.StagedDrafts[0].Operation != "comment" ||
		report.StagedDrafts[0].Target != prRefStr || report.StagedDrafts[0].Status != "draft" {
		t.Fatalf("unexpected comment draft receipt: %+v", report.StagedDrafts[0])
	}
	if report.StagedDrafts[1].ID != "d-status" || report.StagedDrafts[1].Operation != "status" ||
		report.StagedDrafts[1].Target != repoSlug+"@"+commitSHA || report.StagedDrafts[1].Status != "draft" {
		t.Fatalf("unexpected status draft receipt: %+v", report.StagedDrafts[1])
	}

	// Text output renders staged drafts.
	stageReqs = nil
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), baseArgs(
		"--stage-comment", "--stage-status", "aion/judge", "--commit-sha", commitSHA,
	), getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr check staged text expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	for _, want := range []string{
		"staged_drafts:     2",
		"id=d-comment operation=comment target=owner/repo#42 status=draft",
		"id=d-status operation=status target=owner/repo@" + commitSHA + " status=draft",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("text output missing %q:\n%s", want, out.String())
		}
	}

	// Markdown output renders staged drafts.
	stageReqs = nil
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), baseArgs(
		"--stage-comment", "--stage-status", "aion/judge", "--commit-sha", commitSHA, "--format", "markdown",
	), getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr check staged markdown expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	for _, want := range []string{
		"### Staged Drafts",
		"| ID | Operation | Target | Status |",
		"| d-comment | comment | owner/repo#42 | draft |",
		"| d-status | status | owner/repo@" + commitSHA + " | draft |",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("markdown output missing %q:\n%s", want, out.String())
		}
	}

	// PR ref inferred from --connector github --target pr-diff:...
	stageReqs = nil
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true",
		"--connector", "github", "--target", "pr-diff:" + prRefStr,
		"--branch", "pr-stage-2", "--stage-comment", "--format", "json",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pr check staged via target expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if len(stageReqs) != 1 || stageReqs[0].Operation != "comment" || stageReqs[0].Target != prRefStr ||
		stageReqs[0].SlotKey != "pr-comment:pr-stage-2" {
		t.Fatalf("unexpected inferred-ref stage request: %+v", stageReqs)
	}

	// pruned_scar: exit 1, failure status draft, comment draft still staged.
	mode = "pruned_scar"
	stageReqs = nil
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), baseArgs(
		"--stage-comment", "--stage-status", "aion/judge", "--commit-sha", commitSHA, "--format", "json",
	), getenv, &out, &errBuf)
	if code != 1 {
		t.Fatalf("pr check staged pruned_scar expected 1, got %d (stderr=%s)", code, errBuf.String())
	}
	if len(stageReqs) != 2 {
		t.Fatalf("expected 2 stage requests for pruned_scar, got %d", len(stageReqs))
	}
	var prunedStatus map[string]any
	if err := json.Unmarshal(stageReqs[1].Payload, &prunedStatus); err != nil {
		t.Fatalf("decode pruned status payload: %v", err)
	}
	if prunedStatus["state"] != "failure" || prunedStatus["context"] != "aion/judge" || prunedStatus["repo"] != repoSlug {
		t.Fatalf("unexpected pruned status payload: %+v", prunedStatus)
	}
	if desc, _ := prunedStatus["description"].(string); !strings.Contains(desc, "pruned") || !strings.Contains(desc, "protected path modified") {
		t.Fatalf("unexpected pruned status description: %q", desc)
	}
	var prunedComment map[string]any
	if err := json.Unmarshal(stageReqs[0].Payload, &prunedComment); err != nil {
		t.Fatalf("decode pruned comment payload: %v", err)
	}
	prunedBody, _ := prunedComment["body"].(string)
	for _, want := range []string{"pruned_scar", "protected path modified"} {
		if !strings.Contains(prunedBody, want) {
			t.Fatalf("pruned comment body missing %q:\n%s", want, prunedBody)
		}
	}
	report = PRCheckReport{}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode pruned report: %v\n%s", err, out.String())
	}
	if report.Status != "pruned_scar" || len(report.StagedDrafts) != 2 {
		t.Fatalf("unexpected pruned report: %+v", report)
	}

	// Staging failure after Evolve surfaces an error (exit 1).
	mode = "verified"
	stageFail = true
	stageReqs = nil
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), baseArgs(
		"--stage-comment", "--format", "json",
	), getenv, &out, &errBuf)
	if code != 1 {
		t.Fatalf("pr check stage failure expected 1, got %d (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "stage github comment draft") {
		t.Fatalf("expected clear staging error, got stderr=%q", errBuf.String())
	}
}

func TestCLIPRCheckStagingFailClosed(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	getenv := envForURL(srv.URL)
	patchPath := writeSamplePatch(t)
	const sha = "0123456789abcdef0123456789abcdef01234567"

	cases := []struct {
		name string
		args []string
	}{
		{"pr missing number", []string{"--pr", "owner/repo"}},
		{"pr zero number", []string{"--pr", "owner/repo#0"}},
		{"pr negative number", []string{"--pr", "owner/repo#-1"}},
		{"pr non-numeric number", []string{"--pr", "owner/repo#abc"}},
		{"pr missing repo", []string{"--pr", "owner#42"}},
		{"pr dotdot owner", []string{"--pr", "../repo#42"}},
		{"pr dotdot repo", []string{"--pr", "owner/..#42"}},
		{"pr extra slash", []string{"--pr", "owner/repo/extra#42"}},
		{"pr extra hash", []string{"--pr", "owner/repo#42#1"}},
		{"pr invalid chars", []string{"--pr", "owner/re po#42"}},
		{"pr overflow number", []string{"--pr", "owner/repo#999999999999999999999999999999"}},
		{"pr with patch conflict", []string{"--pr", "owner/repo#42", "--patch", patchPath}},
		{"pr with target conflict", []string{"--pr", "owner/repo#42", "--target", "pr-diff:owner/repo#42"}},
		{"pr with non-github connector", []string{"--pr", "owner/repo#42", "--connector", "git"}},
		{"stage-status without commit-sha", []string{"--pr", "owner/repo#42", "--stage-status", "aion/judge"}},
		{"stage-status empty context", []string{"--pr", "owner/repo#42", "--stage-status", "", "--commit-sha", sha}},
		{"stage-status ESC control char", []string{"--pr", "owner/repo#42", "--stage-status", "aion\x1bjudge", "--commit-sha", sha}},
		{"stage-status DEL control char", []string{"--pr", "owner/repo#42", "--stage-status", "aion\x7fjudge", "--commit-sha", sha}},
		{"stage-status leading tab", []string{"--pr", "owner/repo#42", "--stage-status", "\taion/judge", "--commit-sha", sha}},
		{"stage-status trailing tab", []string{"--pr", "owner/repo#42", "--stage-status", "aion/judge\t", "--commit-sha", sha}},
		{"stage-status leading newline", []string{"--pr", "owner/repo#42", "--stage-status", "\naion/judge", "--commit-sha", sha}},
		{"stage-status trailing newline", []string{"--pr", "owner/repo#42", "--stage-status", "aion/judge\n", "--commit-sha", sha}},
		{"stage-status bad short sha", []string{"--pr", "owner/repo#42", "--stage-status", "aion/judge", "--commit-sha", "abc123"}},
		{"stage-status bad long sha", []string{"--pr", "owner/repo#42", "--stage-status", "aion/judge", "--commit-sha", strings.Repeat("a", 41)}},
		{"stage-status non-hex sha", []string{"--pr", "owner/repo#42", "--stage-status", "aion/judge", "--commit-sha", strings.Repeat("z", 40)}},
		{"commit-sha without stage-status", []string{"--pr", "owner/repo#42", "--commit-sha", sha}},
		{"explicit empty commit-sha without stage-status", []string{"--pr", "owner/repo#42", "--commit-sha", ""}},
		{"explicit empty pr with patch", []string{"--pr", "", "--patch", patchPath}},
		{"explicit empty pr alone", []string{"--pr", ""}},
		{"stage-comment with patch and no pr ref", []string{"--patch", patchPath, "--stage-comment"}},
		{"stage-status with patch and no pr ref", []string{"--patch", patchPath, "--stage-status", "aion/judge", "--commit-sha", sha}},
		{"stage-comment with non-pr-diff github target", []string{"--connector", "github", "--target", "owner/repo#42", "--stage-comment"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requests = 0
			args := append([]string{"pr", "check", "--repo", "/repo", "--rule", "true"}, tc.args...)
			var out, errBuf bytes.Buffer
			code := runCLI(context.Background(), args, getenv, &out, &errBuf)
			if code != 2 {
				t.Fatalf("expected exit 2, got %d (stderr=%s)", code, errBuf.String())
			}
			if requests != 0 {
				t.Fatalf("expected zero backend HTTP requests on invalid flags, got %d", requests)
			}
		})
	}
}

func TestCLIPRCheckPartialStagingFailurePreservesReportAndDrafts(t *testing.T) {
	const (
		commitSHA = "0123456789abcdef0123456789abcdef01234567"
		prRefStr  = "owner/repo#42"
	)
	var stageOps []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-auto"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/observe":
			_ = json.NewEncoder(w).Encode(client.GateObserveResponse{
				ProvenanceSHA256: "prov-pr-42",
				TaintWatermark:   2,
				Data:             samplePatch,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/evolve":
			var req client.EvolveRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(client.EvolveResponse{
				Status:   "verified",
				BranchID: req.BranchID,
				Proof: &client.JudgeProof{
					Base:            "base-0",
					ProposalDigest:  "prop-0",
					RuleSuiteDigest: "rules-digest",
					EvidenceDigest:  "evidence-digest",
					Brief:           client.JudgeBrief{FilesChanged: []string{"hello.txt"}, TaintLevel: 2},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/stage":
			var req client.GateStageRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			stageOps = append(stageOps, req.Operation)
			if req.Operation == "status" {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "status outbox unavailable"})
				return
			}
			_ = json.NewEncoder(w).Encode(client.GateDraft{
				ID:            "d-comment",
				BoxID:         req.BoxID,
				Connector:     req.Connector,
				Operation:     req.Operation,
				Target:        req.Target,
				SlotKey:       req.SlotKey,
				PayloadSHA256: "payload-sha",
				Status:        "draft",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	getenv := envForURL(srv.URL)

	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{
		"pr", "check", "--repo", "/repo", "--rule", "true",
		"--pr", prRefStr, "--branch", "pr-partial-1",
		"--stage-comment", "--stage-status", "aion/judge", "--commit-sha", commitSHA,
		"--format", "json",
	}, getenv, &out, &errBuf)
	if code != 1 {
		t.Fatalf("partial staging failure expected exit 1, got %d (stderr=%s)", code, errBuf.String())
	}
	if len(stageOps) != 2 || stageOps[0] != "comment" || stageOps[1] != "status" {
		t.Fatalf("expected comment then status stage attempts, got %v", stageOps)
	}
	if !strings.Contains(errBuf.String(), "stage github status draft") {
		t.Fatalf("expected status staging error on stderr, got %q", errBuf.String())
	}
	var report PRCheckReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("stdout report missing or invalid after partial staging failure: %v\n%s", err, out.String())
	}
	if report.Status != "verified" || report.BranchID != "pr-partial-1" {
		t.Fatalf("stdout report lost judge verification fields: %+v", report)
	}
	if len(report.StagedDrafts) != 1 ||
		report.StagedDrafts[0].ID != "d-comment" ||
		report.StagedDrafts[0].Operation != "comment" ||
		report.StagedDrafts[0].Target != prRefStr {
		t.Fatalf("stdout report missing already-staged comment draft: %+v", report.StagedDrafts)
	}
}

func TestCLIPRRaceExplicitEmptyPRFailsClosed(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	getenv := envForURL(srv.URL)
	patchPath := writeSamplePatch(t)

	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{
		"pr", "race", "--repo", "/repo", "--rule", "true",
		"--pr", "", "--patch", patchPath, "--cmd", "b1=echo 1",
	}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("pr race explicit empty --pr expected exit 2, got %d (stderr=%s)", code, errBuf.String())
	}
	if requests != 0 {
		t.Fatalf("expected zero backend HTTP requests on explicit empty --pr, got %d", requests)
	}
}
