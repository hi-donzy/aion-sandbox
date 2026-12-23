package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hi-donzy/aion-sandbox/internal/client"
)

func TestCLIVersion(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"version"}, func(string) string { return "" }, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if strings.TrimSpace(out.String()) != "aion-sandbox 0.1.2" {
		t.Fatalf("unexpected version output: %q", out.String())
	}
}

func TestCLIStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok", AuthRequired: true})
		case "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{
				OS:         "AionOS",
				Kernel:     "Bole",
				Version:    "0.1.2",
				JudgeMode:  "air-gapped-microvm",
				JudgeID:    "judge-0",
				BaseState:  "base-0",
				LogEntries: 3,
			})
		case "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{
				{RingID: "ring-abc", DeviceLabel: "watch", PublicKeyHex: "0011"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	env := map[string]string{
		"BOLE_REMOTE": srv.URL,
		"BOLE_TOKEN":  "tok",
	}
	getenv := func(k string) string { return env[k] }

	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"status"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	got := out.String()
	for _, want := range []string{"AionOS / Bole 0.1.2", "air-gapped-microvm", "ring-abc"} {
		if !strings.Contains(got, want) {
			t.Fatalf("status output missing %q:\n%s", want, got)
		}
	}
}

func TestCLIRunPassAndScar(t *testing.T) {
	var mode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/rings" {
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-auto"}})
			return
		}
		if r.URL.Path != "/v2/evolve" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if mode == "pass" {
			_ = json.NewEncoder(w).Encode(client.EvolveResponse{
				Status:   "verified",
				BranchID: "box-1234",
				Driver:   "microvm",
				Proof: &client.JudgeProof{
					Base:           "base-0",
					ProposalDigest: "prop-deadbeef",
					ProbeOutput:    "all tests passed",
					Brief: client.JudgeBrief{
						FilesChanged: []string{"main.go"},
						TaintLevel:   0,
					},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(client.EvolveResponse{
			Status:   "pruned",
			BranchID: "box-9999",
			Scar: &client.Scar{
				DiffDigest: "diff-bad",
				Reason:     "clean-room rule failed",
				Output:     "FAIL TestFoo",
			},
		})
	}))
	defer srv.Close()

	getenv := func(k string) string {
		if k == "BOLE_REMOTE" {
			return srv.URL
		}
		return ""
	}

	// Pass case.
	mode = "pass"
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"run", "--repo", "/repo", "--rule", "go test ./...", "--", "echo", "hi"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 on verified proof, got %d (stderr=%s)", code, errBuf.String())
	}
	for _, want := range []string{"box-1234", "base-0", "prop-deadbeef", "main.go", "all tests passed"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("run pass output missing %q:\n%s", want, out.String())
		}
	}

	// Scar case.
	mode = "scar"
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"run", "--repo", "/repo", "--rule", "go test ./...", "--", "echo", "hi"}, getenv, &out, &errBuf)
	if code == 0 {
		t.Fatal("expected non-zero exit code on Scar rejection")
	}
	for _, want := range []string{"pruned", "clean-room rule failed", "FAIL TestFoo"} {
		if !strings.Contains(errBuf.String(), want) {
			t.Fatalf("run scar stderr missing %q:\n%s", want, errBuf.String())
		}
	}

	// Missing required flags.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"run", "--repo", "/repo"}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for missing flags, got %d", code)
	}
}

func TestCLIRunRingSelectionAndCommandQuoting(t *testing.T) {
	var (
		rings   []client.RingIdentity
		lastReq client.EvolveRequest
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/rings":
			_ = json.NewEncoder(w).Encode(rings)
		case "/v2/evolve":
			_ = json.NewDecoder(r.Body).Decode(&lastReq)
			_ = json.NewEncoder(w).Encode(client.EvolveResponse{
				Status:   "verified",
				BranchID: "box-1",
				Proof:    &client.JudgeProof{Base: "b0", ProposalDigest: "p0"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	getenv := func(k string) string {
		if k == "BOLE_REMOTE" {
			return srv.URL
		}
		return ""
	}

	// 1. Auto-select single enrolled ring + multi-arg quoting.
	rings = []client.RingIdentity{{RingID: "ring-solo"}}
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"run", "--repo", "/repo", "--rule", "true", "--", "sh", "-c", "echo a b"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if lastReq.Goal.IssuedByRing != "ring-solo" {
		t.Fatalf("expected auto-selected ring-solo, got %q", lastReq.Goal.IssuedByRing)
	}
	if lastReq.Command != "sh -c 'echo a b'" {
		t.Fatalf("expected quoted command %q, got %q", "sh -c 'echo a b'", lastReq.Command)
	}

	// 2. Explicit --ring-id + single-arg verbatim command + multi-arg with single quotes.
	rings = nil
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"run", "--ring-id", "ring-explicit", "--repo", "/repo", "--rule", "true", "--", "echo a b"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 with explicit --ring-id, got %d (stderr=%s)", code, errBuf.String())
	}
	if lastReq.Goal.IssuedByRing != "ring-explicit" {
		t.Fatalf("expected ring-explicit, got %q", lastReq.Goal.IssuedByRing)
	}
	if lastReq.Command != "echo a b" {
		t.Fatalf("expected single-arg verbatim %q, got %q", "echo a b", lastReq.Command)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"run", "--ring-id", "ring-explicit", "--repo", "/repo", "--rule", "true", "--", "sh", "-c", "echo 'hi'"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if lastReq.Command != `sh -c 'echo '\''hi'\'''` {
		t.Fatalf("unexpected single-quote escaping: %q", lastReq.Command)
	}

	// 3. 0 rings enrolled -> actionable error.
	rings = nil
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"run", "--repo", "/repo", "--rule", "true", "--", "echo", "hi"}, getenv, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "aion-sandbox ring") {
		t.Fatalf("expected exit 1 with enrollment hint, got code=%d stderr=%q", code, errBuf.String())
	}

	// 4. >1 rings enrolled -> ambiguity error asking for --ring-id.
	rings = []client.RingIdentity{{RingID: "ring-1"}, {RingID: "ring-2"}}
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"run", "--repo", "/repo", "--rule", "true", "--", "echo", "hi"}, getenv, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "--ring-id") {
		t.Fatalf("expected exit 1 with --ring-id hint, got code=%d stderr=%q", code, errBuf.String())
	}
}

func TestCLIDiff(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v2/diff" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		q := r.URL.Query()
		switch q.Get("branch") {
		case "branch-1":
			if q.Get("repoDir") != "/repo" {
				t.Errorf("expected repoDir=/repo, got %q", q.Get("repoDir"))
			}
			if q.Get("maxBytes") != "8192" {
				t.Errorf("expected maxBytes=8192, got %q", q.Get("maxBytes"))
			}
			_ = json.NewEncoder(w).Encode(client.DiffResponse{
				BranchID:       "branch-1",
				Revision:       "r3",
				Base:           "base-abc",
				DiffDigest:     "dd-123",
				ProposalDigest: "prop-456",
				TotalFiles:     2,
				TotalAdditions: 5,
				TotalDeletions: 2,
				Truncated:      true,
				Files: []client.FileDiffView{
					{
						Path:      "src/main.go",
						Op:        "modify",
						OldSize:   100,
						NewSize:   120,
						Additions: 5,
						Deletions: 2,
						Unified:   "--- a/src/main.go\n+++ b/src/main.go\n@@ -1,2 +1,5 @@\n+line\n",
					},
					{
						Path:      "assets/logo.png",
						Op:        "add",
						NewSize:   512,
						Binary:    true,
						Truncated: true,
						Note:      "binary asset omitted",
					},
				},
			})
		case "conflict":
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "base drift"})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unknown candidate"})
		}
	}))
	defer srv.Close()

	getenv := func(k string) string {
		if k == "BOLE_REMOTE" {
			return srv.URL
		}
		return ""
	}

	// 1. Human output.
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"diff", "--repo", "/repo", "--branch", "branch-1", "--max-bytes", "8192"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	got := out.String()
	for _, want := range []string{
		"branch:      branch-1",
		"revision:    r3",
		"base:        base-abc",
		"diff_digest: dd-123",
		"files:       2 (+5 / -2)",
		"truncated:   true",
		"=== [MODIFY] src/main.go (100 -> 120 bytes, +5/-2) ===",
		"+line",
		"=== [ADD] assets/logo.png (0 -> 512 bytes, +0/-0) ===",
		"[binary file]",
		"[file diff truncated]",
		"note: binary asset omitted",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("diff output missing %q:\n%s", want, got)
		}
	}

	// 2. JSON output.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"diff", "--repo", "/repo", "--branch", "branch-1", "--max-bytes", "8192", "--json"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 for --json, got %d (stderr=%s)", code, errBuf.String())
	}
	var parsed client.DiffResponse
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid --json output: %v\n%s", err, out.String())
	}
	if parsed.DiffDigest != "dd-123" || len(parsed.Files) != 2 {
		t.Fatalf("unexpected parsed diff JSON: %+v", parsed)
	}

	// 3. Missing --branch returns exit 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"diff", "--repo", "/repo"}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for missing --branch, got %d", code)
	}

	// 4. Server 409 conflict returns exit 1.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"diff", "--repo", "/repo", "--branch", "conflict"}, getenv, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "409") {
		t.Fatalf("expected exit 1 with 409 error, got code=%d stderr=%q", code, errBuf.String())
	}
}

func TestCLIRaceComposeBranches(t *testing.T) {
	var lastRace client.RaceAPIPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-auto", DeviceLabel: "dev"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/branches":
			_ = json.NewEncoder(w).Encode(client.BranchesResponse{
				Revision: "r4",
				Base:     "base-123",
				GateURL:  "http://127.0.0.1:49984",
				Branches: []client.BranchProgress{
					{BranchID: "b1", Phase: "running", Driver: "pivot-container", DurationMS: 450, FilesChanged: 1, TaintLevel: 0},
					{BranchID: "b2", Phase: "pruned", Driver: "pivot-container", DurationMS: 300, ScarReason: "test failed"},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/race":
			if err := json.NewDecoder(r.Body).Decode(&lastRace); err != nil {
				t.Fatalf("decode race: %v", err)
			}
			if lastRace.Race.Goal.Rules.Command == "fail-all" {
				_ = json.NewEncoder(w).Encode(client.RaceResult{
					GoalID:      "g-fail",
					JudgeMode:   "auto",
					PrunedCount: 2,
					Outcomes: []client.BranchOutcome{
						{BranchID: "b1", Driver: "pivot-container", Status: "pruned", DurationMS: 50, ScarReason: "exit 1"},
					},
					DurationMS: 60,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(client.RaceResult{
				GoalID:         "g-ok",
				JudgeMode:      "human",
				WinnerBranchID: "b1",
				WinnerFrozen:   true,
				Survivors: []client.SurvivorCandidate{
					{BranchID: "b1", Driver: "pivot-container", DurationMS: 80, Frozen: true},
				},
				Outcomes: []client.BranchOutcome{
					{BranchID: "b1", Driver: "pivot-container", Status: "survivor", DurationMS: 80},
				},
				DurationMS: 90,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/compose":
			var req client.ComposeRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode compose: %v", err)
			}
			switch req.Branch1 {
			case "conflict":
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "non-orthogonal overlap"})
			case "pruned":
				_ = json.NewEncoder(w).Encode(client.ComposeResponse{
					Status: "pruned",
					Scar:   &client.Scar{Reason: "residual > 0", DiffDigest: "dd-bad"},
				})
			default:
				_ = json.NewEncoder(w).Encode(client.ComposeResponse{
					Status:   "verified",
					BranchID: "compose-12",
					Proof: &client.JudgeProof{
						Base:           "base-123",
						ProposalDigest: "prop-12",
						DiffDigest:     "diff-12",
						Brief:          client.JudgeBrief{FilesChanged: []string{"a.go", "b.go"}, TaintLevel: 0},
					},
				})
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	getenv := func(k string) string {
		if k == "BOLE_REMOTE" {
			return srv.URL
		}
		return ""
	}

	// 1. Race Mode A (--cmd repeatable).
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{
		"race", "--repo", "/repo", "--rule", "go test ./...",
		"--cmd", "b1=echo 1", "--cmd", "b2=echo 2", "--keep-all", "--freeze",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("race Mode A expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if lastRace.Race.Goal.IssuedByRing != "ring-auto" || len(lastRace.Race.Candidates) != 2 || !lastRace.Race.KeepAllSurvivors || !lastRace.Race.FreezeWinner {
		t.Fatalf("unexpected Mode A race payload: %+v", lastRace)
	}
	if !strings.Contains(out.String(), "winner:       b1 (frozen=true)") {
		t.Fatalf("unexpected race output:\n%s", out.String())
	}

	// 2. Race Mode B (--count N -- <cmd...>).
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"race", "--repo", "/repo", "--rule", "go test ./...", "--count", "3", "--", "sh", "-c", "echo 'hi'",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("race Mode B expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if lastRace.Race.Count != 3 || len(lastRace.Race.Candidates) != 1 || lastRace.Race.Candidates[0].Command != `sh -c 'echo '\''hi'\'''` {
		t.Fatalf("unexpected Mode B race payload: %+v", lastRace)
	}

	// 3. Race with 0 survivors exits non-zero.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"race", "--repo", "/repo", "--rule", "fail-all", "--", "false",
	}, getenv, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 when 0 survivors pass, got %d", code)
	}

	// 4. Race mutually exclusive flags return exit 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"race", "--repo", "/repo", "--rule", "true", "--cmd", "b1=echo 1", "--", "echo", "2",
	}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for mutually exclusive --cmd and positional cmd, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"race", "--repo", "/repo", "--rule", "true", "--count", "3", "--cmd", "b1=echo 1",
	}, getenv, &out, &errBuf)
	if code != 2 || !strings.Contains(errBuf.String(), "--count and --cmd are mutually exclusive") {
		t.Fatalf("expected exit 2 for --count + --cmd, got code=%d err=%q", code, errBuf.String())
	}

	// 5. Compose verified.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"compose", "--repo", "/repo", "--b1", "b1", "--b2", "b2", "--out", "compose-12"}, getenv, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "branch:          compose-12") {
		t.Fatalf("compose verified failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 6. Compose pruned -> exit 1.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"compose", "--repo", "/repo", "--b1", "pruned", "--b2", "b2"}, getenv, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "residual > 0") {
		t.Fatalf("compose pruned expected exit 1: code=%d err=%q", code, errBuf.String())
	}

	// 7. Compose 409 conflict -> exit 1.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"compose", "--repo", "/repo", "--b1", "conflict", "--b2", "b2"}, getenv, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "409") {
		t.Fatalf("compose 409 expected exit 1: code=%d err=%q", code, errBuf.String())
	}

	// 7b. Compose b1 == b2 rejected client-side with exit 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"compose", "--repo", "/repo", "--b1", "b1", "--b2", "b1"}, getenv, &out, &errBuf)
	if code != 2 || !strings.Contains(errBuf.String(), "distinct") {
		t.Fatalf("compose b1 == b2 expected exit 2: code=%d err=%q", code, errBuf.String())
	}

	// 8. Branches table & JSON.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"branches", "--repo", "/repo"}, getenv, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "gate_url: http://127.0.0.1:49984") || !strings.Contains(out.String(), "pivot-container") {
		t.Fatalf("branches failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"branches", "--repo", "/repo", "--json"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("branches --json failed: code=%d err=%q", code, errBuf.String())
	}
	var br client.BranchesResponse
	if err := json.Unmarshal(out.Bytes(), &br); err != nil || br.Revision != "r4" || len(br.Branches) != 2 {
		t.Fatalf("unexpected branches --json output: err=%v br=%+v", err, br)
	}
}

func TestCLIPendingLogDiscard(t *testing.T) {
	var lastDiscard client.DiscardRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/pending":
			_ = json.NewEncoder(w).Encode(client.PendingResponse{
				Revision: "rev-9",
				Base:     "base-abc",
				Candidates: []client.CandidateSummary{
					{
						BranchID: "cand-1",
						GoalID:   "goal-1",
						Proof: client.JudgeProof{
							DiffDigest:     "0123456789abcdef0000",
							ProposalDigest: "fedcba98765432100000",
							Brief: client.JudgeBrief{
								FilesChanged: []string{"a.go", "b.go"},
								TaintLevel:   1,
								RuleID:       "cli-rule",
							},
						},
					},
				},
				Obligations: []any{"point-a-1"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/log":
			entries := make([]client.LogEntry, 0, 25)
			baseTime := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)
			for i := 1; i <= 25; i++ {
				kind := "COMMITTED"
				if i%2 == 0 {
					kind = "SCAR"
				}
				entries = append(entries, client.LogEntry{
					Seq:        uint64(i),
					Kind:       kind,
					TaskID:     fmt.Sprintf("task-%02d", i),
					BaseState:  "base-abc",
					DiffDigest: "abcdef1234567890",
					Summary:    fmt.Sprintf("entry %d", i),
					CreatedAt:  baseTime.Add(time.Duration(i) * time.Minute),
				})
			}
			_ = json.NewEncoder(w).Encode(entries)
		case r.Method == http.MethodPost && r.URL.Path == "/v2/discard":
			if err := json.NewDecoder(r.Body).Decode(&lastDiscard); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(client.DiscardResponse{
				Status:   "discarded",
				BranchID: lastDiscard.BranchID,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	getenv := func(k string) string {
		if k == "BOLE_REMOTE" {
			return srv.URL
		}
		return ""
	}

	// 1. pending table & --json.
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"pending", "--repo", "/repo"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pending expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	for _, want := range []string{"rev-9", "base-abc", "cand-1", "goal-1", "a.go,b.go", "cli-rule", "0123456789ab", "fedcba987654", "obligations: 1", "point-a-1"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("pending output missing %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"pending", "--repo", "/repo", "--json"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pending --json expected 0, got %d", code)
	}
	var pend client.PendingResponse
	if err := json.Unmarshal(out.Bytes(), &pend); err != nil || pend.Revision != "rev-9" || len(pend.Candidates) != 1 {
		t.Fatalf("unexpected pending --json: err=%v pend=%+v", err, pend)
	}

	// 2. log defaults to latest 20 entries, --limit 0 shows all 25, --limit -1 exits 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"log", "--repo", "/repo"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("log expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if strings.Contains(out.String(), "task-05") || !strings.Contains(out.String(), "task-06") || !strings.Contains(out.String(), "task-25") {
		t.Fatalf("log default --limit 20 should show seq 6..25:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "abcdef123456") || !strings.Contains(out.String(), "SCAR") {
		t.Fatalf("log output missing digest/kind:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"log", "--repo", "/repo", "--limit", "0", "--json"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("log --limit 0 --json expected 0, got %d", code)
	}
	var allEntries []client.LogEntry
	if err := json.Unmarshal(out.Bytes(), &allEntries); err != nil || len(allEntries) != 25 {
		t.Fatalf("expected 25 log entries with --limit 0, got err=%v len=%d", err, len(allEntries))
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"log", "--repo", "/repo", "--limit", "-1"}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("log --limit -1 expected exit 2, got %d", code)
	}

	// 3. discard requires --branch (exit 2), succeeds and records Scar.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"discard", "--repo", "/repo"}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("discard without --branch expected exit 2, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"discard", "--repo", "/repo", "--branch", "cand-1", "--reason", "superseded"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("discard expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if lastDiscard.BranchID != "cand-1" || lastDiscard.Reason != "superseded" || lastDiscard.RepoDir != "/repo" {
		t.Fatalf("unexpected discard request: %+v", lastDiscard)
	}
	if !strings.Contains(out.String(), "cand-1") || !strings.Contains(out.String(), "Scar") {
		t.Fatalf("unexpected discard output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"discard", "--repo", "/repo", "--branch", "cand-2", "--json"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("discard --json expected 0, got %d", code)
	}
	var discResp client.DiscardResponse
	if err := json.Unmarshal(out.Bytes(), &discResp); err != nil || discResp.BranchID != "cand-2" || discResp.Status != "discarded" {
		t.Fatalf("unexpected discard --json: err=%v resp=%+v", err, discResp)
	}
}

func TestCLITokenNeverExposedInUsageOutput(t *testing.T) {
	const secret = "super_secret_token_value"
	env := map[string]string{
		"BOLE_TOKEN": secret,
	}
	getenv := func(k string) string { return env[k] }

	cases := [][]string{
		{"run", "--help"},
		{"run", "--definitely-not-a-flag"},
		{"--definitely-not-a-flag"},
		{"mcp", "--print-codex"},
		{"mcp", "--print-claude"},
	}
	for _, args := range cases {
		var out, errBuf bytes.Buffer
		_ = runCLI(context.Background(), args, getenv, &out, &errBuf)
		if strings.Contains(out.String(), secret) {
			t.Fatalf("args %v leaked BOLE_TOKEN in stdout:\n%s", args, out.String())
		}
		if strings.Contains(errBuf.String(), secret) {
			t.Fatalf("args %v leaked BOLE_TOKEN in stderr:\n%s", args, errBuf.String())
		}
	}

	// BOLE_TOKEN must still authenticate requests when --token is not passed.
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok", AuthRequired: true})
		case "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{OS: "AionOS", Kernel: "Bole", Version: "0.1.2"})
		case "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	env["BOLE_REMOTE"] = srv.URL
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"status"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("status with BOLE_TOKEN expected exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if gotAuth != "Bearer "+secret {
		t.Fatalf("expected Authorization header from BOLE_TOKEN, got %q", gotAuth)
	}
}

func TestCLIExplicitEmptyTokenClearsEnvTokenForTokenFile(t *testing.T) {
	const (
		envSecret  = "env_secret_tok"
		fileSecret = "file_tok"
	)
	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenPath, []byte(fileSecret+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	var auths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok", AuthRequired: true})
		case "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{OS: "AionOS", Kernel: "Bole", Version: "0.1.2"})
		case "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	env := map[string]string{
		"BOLE_REMOTE": srv.URL,
		"BOLE_TOKEN":  envSecret,
	}
	getenv := func(k string) string { return env[k] }

	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"status", "--help"}, getenv, &out, &errBuf)
	if strings.Contains(out.String()+errBuf.String(), envSecret) {
		t.Fatalf("status --help leaked BOLE_TOKEN:\nstdout=%s\nstderr=%s", out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"status", "--token=", "--token-file", tokenPath}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("status with explicit empty --token and --token-file expected exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if len(auths) == 0 {
		t.Fatal("expected at least one authenticated request")
	}
	for _, auth := range auths {
		if auth != "Bearer "+fileSecret {
			t.Fatalf("expected Authorization header from token file %q, got %q", "Bearer "+fileSecret, auth)
		}
		if strings.Contains(auth, envSecret) {
			t.Fatalf("Authorization header used BOLE_TOKEN instead of token file: %q", auth)
		}
	}
}
