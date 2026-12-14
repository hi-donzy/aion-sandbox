package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hi-donzy/aion-sandbox/internal/client"
)

func TestCLIVersion(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"version"}, func(string) string { return "" }, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "aion-sandbox 0.1.0-dev") {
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
				Version:    "0.1.1",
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
	for _, want := range []string{"AionOS / Bole 0.1.1", "air-gapped-microvm", "ring-abc"} {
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
		rings      []client.RingIdentity
		lastReq    client.EvolveRequest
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
