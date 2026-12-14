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
