package client_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/hi-donzy/aion-sandbox/internal/client"
)

func generateTestCAAndServerCert(t *testing.T) (caPEM []byte, serverCert tls.Certificate) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-bole-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	serverCert = tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}
	return caPEM, serverCert
}

func TestTLS13ExclusiveCAPinning(t *testing.T) {
	ca1PEM, srvCert1 := generateTestCAAndServerCert(t)
	ca2PEM, _ := generateTestCAAndServerCert(t)

	dir := t.TempDir()
	ca1Path := filepath.Join(dir, "ca1.pem")
	ca2Path := filepath.Join(dir, "ca2.pem")
	if err := os.WriteFile(ca1Path, ca1PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca2Path, ca2PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	var observedTLSVersion uint16
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			observedTLSVersion = r.TLS.Version
		}
		_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok"})
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert1},
	}
	srv.StartTLS()
	defer srv.Close()

	// Matching CA succeeds with TLS 1.3.
	cli, err := client.New(client.Config{
		RemoteURL:  srv.URL,
		CACertPath: ca1Path,
	})
	if err != nil {
		t.Fatalf("client.New matching CA: %v", err)
	}
	h, err := cli.Health(context.Background())
	if err != nil {
		t.Fatalf("Health with matching CA failed: %v", err)
	}
	if h.Status != "ok" {
		t.Fatalf("expected status ok, got %q", h.Status)
	}
	if observedTLSVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 (0x%x), got 0x%x", tls.VersionTLS13, observedTLSVersion)
	}

	// Wrong CA fails closed.
	wrongCLI, err := client.New(client.Config{
		RemoteURL:  srv.URL,
		CACertPath: ca2Path,
	})
	if err != nil {
		t.Fatalf("client.New wrong CA: %v", err)
	}
	if _, err := wrongCLI.Health(context.Background()); err == nil {
		t.Fatal("expected TLS verification failure with wrong CA, got nil")
	}

	// Missing CA on https:// fails closed.
	if _, err := client.New(client.Config{RemoteURL: srv.URL}); err == nil {
		t.Fatal("expected error when https:// is used without CA cert")
	}

	// Non-loopback http:// fails closed.
	if _, err := client.New(client.Config{RemoteURL: "http://example.com:8080"}); err == nil {
		t.Fatal("expected error when http:// is used for non-loopback host")
	}
}

func TestClientTokenAndWireMethods(t *testing.T) {
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "token")
	if err := os.WriteFile(tokPath, []byte("  secret-token-123 \n"), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer secret-token-123" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "missing or invalid token"})
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{OS: "AionOS", Kernel: "Bole", JudgeMode: "air-gapped-microvm"})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-abc", DeviceLabel: "watch", PublicKeyHex: "deadbeef"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/rings":
			var id client.RingIdentity
			_ = json.NewDecoder(r.Body).Decode(&id)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(client.EnrollRingResponse{Enrolled: id})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/pending":
			_ = json.NewEncoder(w).Encode(client.PendingResponse{Revision: "r1", Base: "base-1"})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/log":
			_ = json.NewEncoder(w).Encode([]client.LogEntry{{Seq: 1, Kind: "SEAL", Summary: "ok"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/evolve":
			_ = json.NewEncoder(w).Encode(client.EvolveResponse{Status: "verified", BranchID: "b1"})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/collapse":
			_ = json.NewEncoder(w).Encode(client.CollapseResponse{NewRevision: "r2", NewBase: "base-2"})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/discard":
			_ = json.NewEncoder(w).Encode(client.DiscardResponse{Status: "discarded", BranchID: "b1"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli, err := client.New(client.Config{
		RemoteURL: srv.URL,
		TokenFile: tokPath,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	ctx := context.Background()
	if arch, err := cli.Architecture(ctx); err != nil || arch.Kernel != "Bole" {
		t.Fatalf("Architecture: %+v, err=%v", arch, err)
	}
	if rings, err := cli.ListRings(ctx); err != nil || len(rings) != 1 {
		t.Fatalf("ListRings: %+v, err=%v", rings, err)
	}
	if enr, err := cli.EnrollRing(ctx, client.RingIdentity{RingID: "r2", PublicKeyHex: "cafe"}); err != nil || enr.Enrolled.RingID != "r2" {
		t.Fatalf("EnrollRing: %+v, err=%v", enr, err)
	}
	if pend, err := cli.Pending(ctx, "/repo"); err != nil || pend.Revision != "r1" {
		t.Fatalf("Pending: %+v, err=%v", pend, err)
	}
	if logs, err := cli.Log(ctx, "/repo"); err != nil || len(logs) != 1 {
		t.Fatalf("Log: %+v, err=%v", logs, err)
	}
	if ev, err := cli.Evolve(ctx, client.EvolveRequest{RepoDir: "/repo", Command: "true"}); err != nil || ev.Status != "verified" {
		t.Fatalf("Evolve: %+v, err=%v", ev, err)
	}
	if col, err := cli.Collapse(ctx, client.CollapseRequest{RepoDir: "/repo", BranchID: "b1"}); err != nil || col.NewBase != "base-2" {
		t.Fatalf("Collapse: %+v, err=%v", col, err)
	}
	if disc, err := cli.Discard(ctx, client.DiscardRequest{RepoDir: "/repo", BranchID: "b1", Reason: "no"}); err != nil || disc.Status != "discarded" {
		t.Fatalf("Discard: %+v, err=%v", disc, err)
	}

	// Verify 401 APIError surfacing when token is wrong.
	badCLI, err := client.New(client.Config{RemoteURL: srv.URL, Token: "wrong"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = badCLI.Architecture(ctx)
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized || !strings.Contains(apiErr.Message, "invalid token") {
		t.Fatalf("expected 401 APIError, got %v", err)
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	var hitTarget bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirected" {
			hitTarget = true
			_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok"})
			return
		}
		http.Redirect(w, r, "/redirected", http.StatusFound)
	}))
	defer srv.Close()

	cli, err := client.New(client.Config{RemoteURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	_, err = cli.Health(context.Background())
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 APIError without following redirect, got %v", err)
	}
	if hitTarget {
		t.Fatal("client followed HTTP redirect when redirects must be disabled")
	}
}

func TestClientDiff(t *testing.T) {
	var hitCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount++
		if r.Method != http.MethodGet || r.URL.Path != "/v2/diff" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		q := r.URL.Query()
		switch q.Get("branch") {
		case "branch-1":
			if got := q.Get("repoDir"); got != "/repo with spaces" {
				t.Errorf("unexpected repoDir query param: %q", got)
			}
			if got := q.Get("maxBytes"); got != "4096" {
				t.Errorf("unexpected maxBytes query param: %q", got)
			}
			_ = json.NewEncoder(w).Encode(client.DiffResponse{
				BranchID:       "branch-1",
				Revision:       "r1",
				Base:           "base-sha",
				DiffDigest:     "diff-sha",
				ProposalDigest: "prop-sha",
				TotalFiles:     1,
				TotalAdditions: 2,
				TotalDeletions: 1,
				Files: []client.FileDiffView{
					{
						Path:      "src/main.go",
						Op:        "modify",
						SHA256:    "file-sha",
						OldSize:   10,
						NewSize:   20,
						Additions: 2,
						Deletions: 1,
						Unified:   "--- a/src/main.go\n+++ b/src/main.go\n@@ -1 +1 @@\n-old\n+new\n",
					},
				},
			})
		case "branch-nomax":
			if q.Has("maxBytes") {
				t.Errorf("expected maxBytes to be omitted when <= 0, got %q", q.Get("maxBytes"))
			}
			if q.Has("repoDir") {
				t.Errorf("expected repoDir to be omitted when empty, got %q", q.Get("repoDir"))
			}
			_ = json.NewEncoder(w).Encode(client.DiffResponse{BranchID: "branch-nomax"})
		case "unknown":
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unknown candidate"})
		case "drifted":
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "base drift or diff_digest mismatch"})
		case "forbidden":
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "forbidden"})
		default:
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid branch"})
		}
	}))
	defer srv.Close()

	cli, err := client.New(client.Config{RemoteURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Empty / whitespace branch fails closed client-side without hitting server.
	if _, err := cli.Diff(ctx, "/repo", "   ", 0); err == nil {
		t.Fatal("expected error for empty branch")
	}
	if hitCount != 0 {
		t.Fatalf("expected 0 server hits for empty branch, got %d", hitCount)
	}

	// Valid diff with repoDir and maxBytes.
	diff, err := cli.Diff(ctx, "/repo with spaces", "branch-1", 4096)
	if err != nil {
		t.Fatalf("Diff branch-1: %v", err)
	}
	if diff.BranchID != "branch-1" || diff.DiffDigest != "diff-sha" || len(diff.Files) != 1 || diff.Files[0].Op != "modify" {
		t.Fatalf("unexpected DiffResponse: %+v", diff)
	}

	// Valid diff without repoDir or maxBytes.
	if _, err := cli.Diff(ctx, "", "branch-nomax", 0); err != nil {
		t.Fatalf("Diff branch-nomax: %v", err)
	}

	// Structured *APIError status codes preserved (400, 403, 404, 409).
	for _, tc := range []struct {
		branch string
		want   int
	}{
		{"bad", http.StatusBadRequest},
		{"forbidden", http.StatusForbidden},
		{"unknown", http.StatusNotFound},
		{"drifted", http.StatusConflict},
	} {
		_, err := cli.Diff(ctx, "/repo", tc.branch, 0)
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != tc.want {
			t.Fatalf("branch %q: expected APIError %d, got %v", tc.branch, tc.want, err)
		}
	}
}

func TestClientBranchesRaceCompose(t *testing.T) {
	var hitCompose int
	var hitRace int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/branches":
			if got := r.URL.Query().Get("repoDir"); got != "/repo/path" {
				t.Errorf("unexpected repoDir: %q", got)
			}
			_ = json.NewEncoder(w).Encode(client.BranchesResponse{
				Revision: "r3",
				Base:     "base-sha",
				GateURL:  "http://127.0.0.1:49984",
				Branches: []client.BranchProgress{
					{
						BranchID:     "race-1",
						GoalID:       "goal-1",
						Driver:       "pivot-container",
						Phase:        "running",
						Base:         "base-sha",
						DurationMS:   1000,
						TaintLevel:   0,
						FilesChanged: 2,
					},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/race":
			hitRace++
			var payload client.RaceAPIPayload
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatalf("decode race payload: %v", err)
			}
			if payload.RepoDir != "/repo/path" || len(payload.Race.Candidates) != 2 {
				t.Fatalf("unexpected race payload: %+v", payload)
			}
			_ = json.NewEncoder(w).Encode(client.RaceResult{
				GoalID:         "goal-1",
				JudgeMode:      "human",
				WinnerBranchID: "b1",
				Survivors: []client.SurvivorCandidate{
					{BranchID: "b1", Driver: "pivot-container", DurationMS: 120, Frozen: true, FreezeMS: 42},
					{BranchID: "b2", Driver: "pivot-container", DurationMS: 140, Frozen: true, FreezeMS: 44},
				},
				Outcomes: []client.BranchOutcome{
					{BranchID: "b1", Driver: "pivot-container", Status: "survivor", DurationMS: 120},
					{BranchID: "b2", Driver: "pivot-container", Status: "survivor", DurationMS: 140},
				},
				DurationMS: 150,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/compose":
			hitCompose++
			var req client.ComposeRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode compose payload: %v", err)
			}
			if req.Branch1 == "overlap-1" {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "non-orthogonal write sets overlap on main.go"})
				return
			}
			if req.Branch1 == "pruned-1" {
				_ = json.NewEncoder(w).Encode(client.ComposeResponse{
					Status: "pruned",
					Scar:   &client.Scar{Reason: "judge residual failed"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(client.ComposeResponse{
				Status:   "verified",
				BranchID: "compose-abcd",
				Proof: &client.JudgeProof{
					JudgeID:        "judge-1",
					ProposalDigest: "prop-sha",
					DiffDigest:     "diff-sha",
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli, err := client.New(client.Config{RemoteURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Branches
	br, err := cli.Branches(ctx, "/repo/path")
	if err != nil {
		t.Fatalf("Branches: %v", err)
	}
	if br.Revision != "r3" || br.GateURL != "http://127.0.0.1:49984" || len(br.Branches) != 1 || br.Branches[0].Phase != "running" {
		t.Fatalf("unexpected BranchesResponse: %+v", br)
	}

	// Race validation: empty candidates fails closed without hitting server.
	if _, err := cli.Race(ctx, client.RaceAPIPayload{RepoDir: "/repo/path"}); err == nil {
		t.Fatal("expected error for empty race candidates")
	}
	if hitRace != 0 {
		t.Fatalf("expected 0 race server hits, got %d", hitRace)
	}

	// Valid Race
	raceRes, err := cli.Race(ctx, client.RaceAPIPayload{
		RepoDir: "/repo/path",
		Race: client.RaceRequest{
			Goal: client.Goal{ID: "goal-1"},
			Candidates: []client.RaceCandidate{
				{BranchID: "b1", Command: "echo 1"},
				{BranchID: "b2", Command: "echo 2"},
			},
			KeepAllSurvivors: true,
			FreezeWinner:     true,
		},
	})
	if err != nil {
		t.Fatalf("Race: %v", err)
	}
	if raceRes.JudgeMode != "human" || len(raceRes.Survivors) != 2 || raceRes.WinnerBranchID != "b1" {
		t.Fatalf("unexpected RaceResult: %+v", raceRes)
	}

	// Compose validation: empty branch_1 or branch_2 fails closed client-side.
	if _, err := cli.Compose(ctx, client.ComposeRequest{Branch1: "  ", Branch2: "b2"}); err == nil {
		t.Fatal("expected error for empty branch_1")
	}
	if _, err := cli.Compose(ctx, client.ComposeRequest{Branch1: "b1", Branch2: ""}); err == nil {
		t.Fatal("expected error for empty branch_2")
	}
	if hitCompose != 0 {
		t.Fatalf("expected 0 compose server hits on invalid input, got %d", hitCompose)
	}

	// Valid Compose
	compRes, err := cli.Compose(ctx, client.ComposeRequest{RepoDir: "/repo/path", Branch1: "b1", Branch2: "b2"})
	if err != nil {
		t.Fatalf("Compose verified: %v", err)
	}
	if compRes.Status != "verified" || compRes.BranchID != "compose-abcd" || compRes.Proof == nil {
		t.Fatalf("unexpected ComposeResponse: %+v", compRes)
	}

	// Pruned Compose
	prunedRes, err := cli.Compose(ctx, client.ComposeRequest{RepoDir: "/repo/path", Branch1: "pruned-1", Branch2: "b2"})
	if err != nil {
		t.Fatalf("Compose pruned: %v", err)
	}
	if prunedRes.Status != "pruned" || prunedRes.Scar == nil {
		t.Fatalf("unexpected pruned ComposeResponse: %+v", prunedRes)
	}

	// 409 Conflict Compose
	_, err = cli.Compose(ctx, client.ComposeRequest{RepoDir: "/repo/path", Branch1: "overlap-1", Branch2: "b2"})
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 APIError, got %v", err)
	}
}

func TestClientVerifyAndGateObserve(t *testing.T) {
	var verifyHits, gateHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/verify":
			verifyHits++
			var req client.VerifyRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.RepoDir != "/repo/path" {
				t.Errorf("unexpected repo_dir: %q", req.RepoDir)
			}
			switch req.BranchID {
			case "branch-ok":
				_ = json.NewEncoder(w).Encode(client.VerifyResponse{
					Status:   "verified",
					BranchID: "branch-ok",
					Proof: &client.JudgeProof{
						JudgeID:         "judge-1",
						Base:            "base-1",
						ProposalDigest:  "prop-1",
						GoalID:          "goal-1",
						GoalDigest:      "goal-digest",
						RuleSuiteDigest: "rules-digest",
						EvidenceDigest:  "evidence-digest",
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
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "unknown branch"})
			}
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/observe":
			gateHits++
			var req client.GateObserveRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.RepoDir != "/repo/path" || req.BoxID != "pr-abcd" || req.Connector != "github" || req.Target != "owner/repo#1" {
				t.Errorf("unexpected gate observe request: %+v", req)
			}
			_ = json.NewEncoder(w).Encode(client.GateObserveResponse{
				ProvenanceSHA256: "prov-sha-256",
				TaintWatermark:   2,
				Data:             "diff --git a/a.go b/a.go\n",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli, err := client.New(client.Config{RemoteURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Empty branch_id fails closed client-side without hitting server.
	if _, err := cli.Verify(ctx, client.VerifyRequest{RepoDir: "/repo/path", BranchID: "   "}); err == nil {
		t.Fatal("expected error for empty branch_id")
	}
	if verifyHits != 0 {
		t.Fatalf("expected 0 verify server hits for empty branch_id, got %d", verifyHits)
	}

	// Verified.
	verRes, err := cli.Verify(ctx, client.VerifyRequest{RepoDir: "/repo/path", BranchID: "branch-ok"})
	if err != nil {
		t.Fatalf("Verify verified: %v", err)
	}
	if verRes.Status != "verified" || verRes.BranchID != "branch-ok" || verRes.Proof == nil ||
		verRes.Proof.GoalDigest != "goal-digest" || verRes.Proof.RuleSuiteDigest != "rules-digest" || verRes.Proof.EvidenceDigest != "evidence-digest" {
		t.Fatalf("unexpected VerifyResponse: %+v", verRes)
	}

	// Pruned.
	prunedRes, err := cli.Verify(ctx, client.VerifyRequest{RepoDir: "/repo/path", BranchID: "branch-pruned"})
	if err != nil {
		t.Fatalf("Verify pruned: %v", err)
	}
	if prunedRes.Status != "pruned" || prunedRes.Scar == nil || prunedRes.Scar.Reason != "clean-room rule failed" {
		t.Fatalf("unexpected pruned VerifyResponse: %+v", prunedRes)
	}

	// 409 Conflict preserved as *APIError.
	_, err = cli.Verify(ctx, client.VerifyRequest{RepoDir: "/repo/path", BranchID: "branch-stale"})
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict || apiErr.Message != "BASE_MOVED" {
		t.Fatalf("expected 409 BASE_MOVED APIError, got %v", err)
	}

	// GateObserve validation fails closed without hitting server.
	if _, err := cli.GateObserve(ctx, client.GateObserveRequest{RepoDir: "/repo/path", Connector: "  ", Target: "owner/repo#1"}); err == nil {
		t.Fatal("expected error for empty connector")
	}
	if _, err := cli.GateObserve(ctx, client.GateObserveRequest{RepoDir: "/repo/path", Connector: "github", Target: "  "}); err == nil {
		t.Fatal("expected error for empty target")
	}
	if gateHits != 0 {
		t.Fatalf("expected 0 gate server hits for invalid input, got %d", gateHits)
	}

	// Happy path.
	gateRes, err := cli.GateObserve(ctx, client.GateObserveRequest{
		RepoDir:   "/repo/path",
		BoxID:     "pr-abcd",
		Connector: "github",
		Target:    "owner/repo#1",
	})
	if err != nil {
		t.Fatalf("GateObserve: %v", err)
	}
	if gateRes.ProvenanceSHA256 != "prov-sha-256" || gateRes.TaintWatermark != 2 || !strings.Contains(gateRes.Data, "diff --git") {
		t.Fatalf("unexpected GateObserveResponse: %+v", gateRes)
	}
}

func TestRuleSuiteAndJudgeProofContractJSON(t *testing.T) {
	suite := client.RuleSuite{
		ID:              "pr-check-rule",
		Command:         "go test ./...",
		ProtectedPaths:  []string{"Makefile"},
		PinnedBasePaths: []string{"Makefile", ".github/workflows/ci.yml"},
		AllowedPrefixes: []string{"internal/"},
	}
	suiteJSON, err := json.Marshal(suite)
	if err != nil {
		t.Fatalf("marshal RuleSuite: %v", err)
	}
	for _, want := range []string{`"pinned_base_paths":["Makefile",".github/workflows/ci.yml"]`, `"protected_paths":["Makefile"]`} {
		if !strings.Contains(string(suiteJSON), want) {
			t.Fatalf("RuleSuite JSON missing %s: %s", want, suiteJSON)
		}
	}
	var suiteBack client.RuleSuite
	if err := json.Unmarshal(suiteJSON, &suiteBack); err != nil {
		t.Fatalf("unmarshal RuleSuite: %v", err)
	}
	if len(suiteBack.PinnedBasePaths) != 2 || suiteBack.PinnedBasePaths[0] != "Makefile" {
		t.Fatalf("unexpected PinnedBasePaths round-trip: %+v", suiteBack.PinnedBasePaths)
	}

	proof := client.JudgeProof{
		JudgeID:         "judge-1",
		Base:            "base-0",
		ProposalDigest:  "prop-0",
		GoalID:          "goal-1",
		GoalDigest:      "goal-digest",
		RuleSuiteDigest: "rule-digest",
		EvidenceDigest:  "evidence-digest",
	}
	proofJSON, err := json.Marshal(proof)
	if err != nil {
		t.Fatalf("marshal JudgeProof: %v", err)
	}
	for _, want := range []string{
		`"goal_id":"goal-1"`,
		`"goal_digest":"goal-digest"`,
		`"rule_suite_digest":"rule-digest"`,
		`"evidence_digest":"evidence-digest"`,
	} {
		if !strings.Contains(string(proofJSON), want) {
			t.Fatalf("JudgeProof JSON missing %s: %s", want, proofJSON)
		}
	}
	var proofBack client.JudgeProof
	if err := json.Unmarshal(proofJSON, &proofBack); err != nil {
		t.Fatalf("unmarshal JudgeProof: %v", err)
	}
	if proofBack.GoalID != "goal-1" || proofBack.GoalDigest != "goal-digest" ||
		proofBack.RuleSuiteDigest != "rule-digest" || proofBack.EvidenceDigest != "evidence-digest" {
		t.Fatalf("unexpected JudgeProof round-trip: %+v", proofBack)
	}

	// Omitempty: absent contract fields are not emitted.
	emptyProofJSON, err := json.Marshal(client.JudgeProof{JudgeID: "j"})
	if err != nil {
		t.Fatal(err)
	}
	for _, unwanted := range []string{"goal_id", "goal_digest", "rule_suite_digest", "evidence_digest"} {
		if strings.Contains(string(emptyProofJSON), unwanted) {
			t.Fatalf("expected %q to be omitted, got %s", unwanted, emptyProofJSON)
		}
	}
}

func TestClientHandoffInspectAndHandoff(t *testing.T) {
	var inspectHits, handoffHits int
	var lastHandoff client.HandoffRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/handoff":
			inspectHits++
			q := r.URL.Query()
			if q.Get("taskID") == "forbidden" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "AdminToken required for handoff inspection"})
				return
			}
			if got := q.Get("repoDir"); got != "/repo with spaces" {
				t.Errorf("unexpected repoDir query param: %q", got)
			}
			if got := q.Get("taskID"); got != "task-1" {
				t.Errorf("unexpected taskID query param: %q", got)
			}
			if got := q.Get("clearance"); got != "2" {
				t.Errorf("unexpected clearance query param: %q", got)
			}
			_ = json.NewEncoder(w).Encode(client.HandoffView{
				TaskID:       "task-1",
				CursorSeq:    17,
				MaxClearance: 3,
				Facts:        []client.LogEntry{{Seq: 10, Kind: "FACT", Summary: "fact"}},
				Scars:        []client.LogEntry{{Seq: 11, Kind: "SCAR", Summary: "scar"}},
				PendingActs:  []client.LogEntry{{Seq: 12, Kind: "PENDING", Summary: "pending"}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/handoff":
			handoffHits++
			var req client.HandoffRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			lastHandoff = req
			if req.GoalID == "goal-step-failed" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status": "step_failed",
					"driver": "microvm",
					"handoff": map[string]any{
						"goal_id":         req.GoalID,
						"from_agent":      req.FromAgent,
						"to_agent":        req.ToAgent,
						"generation":      3,
						"new_branch_id":   "box-handoff-partial",
						"memory_dir":      "/memory/task-1",
						"taint_watermark": 1,
						"steps_remaining": 12,
						"log_cursor_seq":  42,
					},
					"output": "step failed output",
					"error":  "follow-up command failed",
				})
				return
			}
			if req.GoalID == "goal-step-failed-no-receipt" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status": "step_failed",
					"error":  "follow-up command failed",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(client.HandoffResponse{
				Status:   "verified",
				BranchID: "box-handoff-1",
				Driver:   "microvm",
				Handoff: client.HandoffReceipt{
					GoalID:         req.GoalID,
					FromAgent:      req.FromAgent,
					ToAgent:        req.ToAgent,
					Generation:     2,
					NewBranchID:    "box-handoff-1",
					MemoryDir:      "/memory/task-1",
					TaintWatermark: 1,
					StepsRemaining: 30,
					LogCursorSeq:   42,
				},
				Proof: &client.JudgeProof{Base: "base-0", ProposalDigest: "prop-1"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli, err := client.New(client.Config{RemoteURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Negative clearance rejected client-side without hitting the server.
	if _, err := cli.HandoffInspect(ctx, "/repo", "task-1", -1); err == nil {
		t.Fatal("expected error for negative clearance")
	}
	if inspectHits != 0 {
		t.Fatalf("expected 0 inspect server hits for invalid clearance, got %d", inspectHits)
	}

	// Inspect happy path.
	view, err := cli.HandoffInspect(ctx, "/repo with spaces", "task-1", 2)
	if err != nil {
		t.Fatalf("HandoffInspect: %v", err)
	}
	if view.TaskID != "task-1" || view.CursorSeq != 17 || view.MaxClearance != 3 ||
		len(view.Facts) != 1 || len(view.Scars) != 1 || len(view.PendingActs) != 1 {
		t.Fatalf("unexpected HandoffView: %+v", view)
	}

	// Inspect 403 surfaces as *APIError and IsForbidden.
	_, err = cli.HandoffInspect(ctx, "/repo", "forbidden", 0)
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 APIError, got %v", err)
	}
	if !client.IsForbidden(err) {
		t.Fatal("expected IsForbidden to be true for 403 APIError")
	}
	if client.IsForbidden(nil) {
		t.Fatal("expected IsForbidden to be false for nil")
	}
	if client.IsForbidden(errors.New("plain error")) {
		t.Fatal("expected IsForbidden to be false for non-APIError")
	}

	// Handoff validation fails closed without hitting server.
	if _, err := cli.Handoff(ctx, client.HandoffRequest{ToAgent: "agent-b", ToClearance: 0}); err == nil {
		t.Fatal("expected error for missing goal_id")
	}
	if _, err := cli.Handoff(ctx, client.HandoffRequest{GoalID: "goal-1", ToClearance: 0}); err == nil {
		t.Fatal("expected error for missing to_agent")
	}
	if _, err := cli.Handoff(ctx, client.HandoffRequest{GoalID: "goal-1", ToAgent: "agent-b", ToClearance: -1}); err == nil {
		t.Fatal("expected error for negative to_clearance")
	}
	if handoffHits != 0 {
		t.Fatalf("expected 0 handoff server hits for invalid input, got %d", handoffHits)
	}

	// Handoff happy path.
	resp, err := cli.Handoff(ctx, client.HandoffRequest{
		RepoDir:     "/repo",
		GoalID:      "goal-1",
		FromAgent:   "agent-a",
		ToAgent:     "agent-b",
		ToClearance: 2,
		NewBranchID: "box-handoff-1",
		ImageName:   "dev-alpine",
		Command:     "echo hi",
	})
	if err != nil {
		t.Fatalf("Handoff: %v", err)
	}
	if lastHandoff.GoalID != "goal-1" || lastHandoff.ToAgent != "agent-b" || lastHandoff.ToClearance != 2 {
		t.Fatalf("unexpected HandoffRequest sent: %+v", lastHandoff)
	}
	if resp.Status != "verified" || resp.Handoff.Generation != 2 || resp.Handoff.LogCursorSeq != 42 || resp.Proof == nil {
		t.Fatalf("unexpected HandoffResponse: %+v", resp)
	}

	// 422 step_failed preserves the completed handoff receipt alongside the error.
	partial, err := cli.Handoff(ctx, client.HandoffRequest{
		RepoDir: "/repo", GoalID: "goal-step-failed", ToAgent: "agent-b", ToClearance: 1, Command: "false",
	})
	if err == nil {
		t.Fatal("expected error for 422 step_failed handoff")
	}
	var apiErr422 *client.APIError
	if !errors.As(err, &apiErr422) || apiErr422.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 APIError, got %v", err)
	}
	if partial == nil {
		t.Fatal("expected partial HandoffResponse for 422 step_failed")
	}
	if partial.Status != "step_failed" || partial.Driver != "microvm" ||
		partial.Handoff.NewBranchID != "box-handoff-partial" || partial.Handoff.Generation != 3 ||
		partial.Output != "step failed output" || partial.Error != "follow-up command failed" {
		t.Fatalf("unexpected partial HandoffResponse: %+v", partial)
	}

	// 422 step_failed with no new_branch_id still returns the decoded response per contract,
	// while callers must check NewBranchID before treating it as a completed receipt.
	noReceipt, err := cli.Handoff(ctx, client.HandoffRequest{
		RepoDir: "/repo", GoalID: "goal-step-failed-no-receipt", ToAgent: "agent-b", ToClearance: 1,
	})
	if err == nil {
		t.Fatal("expected error for 422 without receipt")
	}
	if noReceipt == nil || noReceipt.Status != "step_failed" || noReceipt.Handoff.NewBranchID != "" {
		t.Fatalf("unexpected 422 step_failed response without receipt: %+v", noReceipt)
	}
}

func TestClientSchedulesAndGateStage(t *testing.T) {
	var listHits, addHits, runHits, stageHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/schedules":
			listHits++
			if r.URL.Query().Get("repoDir") == "/forbidden" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "AdminToken required for schedules"})
				return
			}
			if got := r.URL.Query().Get("repoDir"); got != "/repo/path" {
				t.Errorf("unexpected repoDir query param: %q", got)
			}
			_ = json.NewEncoder(w).Encode([]client.CronJob{
				{
					ID:              "nightly",
					Name:            "Nightly",
					IntervalSeconds: 3600,
					ImageName:       "dev-alpine",
					Command:         "go test ./...",
					Enabled:         true,
					RunCount:        4,
					LastStatus:      "verified",
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/schedules":
			addHits++
			var req client.AddScheduleRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.RepoDir != "/repo/path" || req.Job.Command != "go test ./..." || req.Job.IntervalSeconds != 60 {
				t.Errorf("unexpected AddScheduleRequest: %+v", req)
			}
			job := req.Job
			job.ID = "job-new"
			_ = json.NewEncoder(w).Encode(job)
		case r.Method == http.MethodPost && r.URL.Path == "/v2/schedules/run":
			runHits++
			var req client.RunScheduleRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.JobID == "forbidden" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "AdminToken required"})
				return
			}
			_ = json.NewEncoder(w).Encode(client.CronJob{
				ID:         req.JobID,
				Name:       "Nightly",
				RunCount:   5,
				LastStatus: "verified",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/stage":
			stageHits++
			var req client.GateStageRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.BoxID != "box-1" || req.Connector != "email" || req.Operation != "send" ||
				req.Target != "alice@example.com" || req.SlotKey != "slot-1" {
				t.Errorf("unexpected GateStageRequest: %+v", req)
			}
			if string(req.Payload) != `{"subject":"hi"}` {
				t.Errorf("unexpected payload: %s", req.Payload)
			}
			_ = json.NewEncoder(w).Encode(client.GateDraft{
				ID:             "draft-1",
				Seq:            7,
				BoxID:          req.BoxID,
				Connector:      req.Connector,
				Operation:      req.Operation,
				Target:         req.Target,
				SlotKey:        req.SlotKey,
				IdempotencyKey: "idem-1",
				PayloadSHA256:  "payload-sha",
				Metadata:       map[string]string{"source": "test"},
				Status:         "staged",
				Receipt:        "rcpt-1",
				CreatedAt:      time.Now().UTC(),
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli, err := client.New(client.Config{RemoteURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// ListSchedules happy path + 403.
	jobs, err := cli.ListSchedules(ctx, "/repo/path")
	if err != nil {
		t.Fatalf("ListSchedules: %v", err)
	}
	if len(jobs) != 1 || jobs[0].ID != "nightly" || jobs[0].RunCount != 4 {
		t.Fatalf("unexpected schedules: %+v", jobs)
	}
	_, err = cli.ListSchedules(ctx, "/forbidden")
	if !client.IsForbidden(err) {
		t.Fatalf("expected forbidden error for /forbidden schedules, got %v", err)
	}

	// AddSchedule validation fails closed without hitting server.
	if _, err := cli.AddSchedule(ctx, client.AddScheduleRequest{RepoDir: "/repo/path", Job: client.CronJob{IntervalSeconds: 60}}); err == nil {
		t.Fatal("expected error for missing command")
	}
	if _, err := cli.AddSchedule(ctx, client.AddScheduleRequest{RepoDir: "/repo/path", Job: client.CronJob{Command: "true", IntervalSeconds: 0}}); err == nil {
		t.Fatal("expected error for non-positive interval")
	}
	if addHits != 0 {
		t.Fatalf("expected 0 add schedule hits for invalid input, got %d", addHits)
	}
	added, err := cli.AddSchedule(ctx, client.AddScheduleRequest{
		RepoDir: "/repo/path",
		Job: client.CronJob{
			Name:            "Nightly",
			IntervalSeconds: 60,
			Command:         "go test ./...",
			Enabled:         true,
		},
	})
	if err != nil {
		t.Fatalf("AddSchedule: %v", err)
	}
	if added.ID != "job-new" || added.IntervalSeconds != 60 {
		t.Fatalf("unexpected added job: %+v", added)
	}

	// RunSchedule validation + happy path + 403.
	if _, err := cli.RunSchedule(ctx, client.RunScheduleRequest{RepoDir: "/repo/path", JobID: "  "}); err == nil {
		t.Fatal("expected error for empty job_id")
	}
	if runHits != 0 {
		t.Fatalf("expected 0 run schedule hits for invalid input, got %d", runHits)
	}
	ran, err := cli.RunSchedule(ctx, client.RunScheduleRequest{RepoDir: "/repo/path", JobID: "nightly"})
	if err != nil {
		t.Fatalf("RunSchedule: %v", err)
	}
	if ran.ID != "nightly" || ran.RunCount != 5 {
		t.Fatalf("unexpected ran job: %+v", ran)
	}
	if _, err := cli.RunSchedule(ctx, client.RunScheduleRequest{RepoDir: "/repo/path", JobID: "forbidden"}); !client.IsForbidden(err) {
		t.Fatalf("expected forbidden error for forbidden run, got %v", err)
	}

	// GateStage validation fails closed without hitting server.
	validPayload := json.RawMessage(`{"subject":"hi"}`)
	invalidCases := []client.GateStageRequest{
		{RepoDir: "/repo", Connector: "email", Operation: "send", Target: "a", Payload: validPayload},
		{RepoDir: "/repo", BoxID: "box-1", Operation: "send", Target: "a", Payload: validPayload},
		{RepoDir: "/repo", BoxID: "box-1", Connector: "email", Target: "a", Payload: validPayload},
		{RepoDir: "/repo", BoxID: "box-1", Connector: "email", Operation: "send", Payload: validPayload},
		{RepoDir: "/repo", BoxID: "box-1", Connector: "email", Operation: "send", Target: "a", Payload: nil},
		{RepoDir: "/repo", BoxID: "box-1", Connector: "email", Operation: "send", Target: "a", Payload: json.RawMessage("   ")},
		{RepoDir: "/repo", BoxID: "box-1", Connector: "email", Operation: "send", Target: "a", Payload: json.RawMessage("null")},
		{RepoDir: "/repo", BoxID: "box-1", Connector: "email", Operation: "send", Target: "a", Payload: json.RawMessage(`{"broken":`)},
	}
	for i, req := range invalidCases {
		if _, err := cli.GateStage(ctx, req); err == nil {
			t.Fatalf("case %d: expected validation error for %+v", i, req)
		}
	}
	if stageHits != 0 {
		t.Fatalf("expected 0 gate stage hits for invalid input, got %d", stageHits)
	}
	draft, err := cli.GateStage(ctx, client.GateStageRequest{
		RepoDir:   "/repo",
		BoxID:     "box-1",
		Connector: "email",
		Operation: "send",
		Target:    "alice@example.com",
		SlotKey:   "slot-1",
		Payload:   validPayload,
	})
	if err != nil {
		t.Fatalf("GateStage: %v", err)
	}
	if draft.ID != "draft-1" || draft.Seq != 7 || draft.PayloadSHA256 != "payload-sha" ||
		draft.Metadata["source"] != "test" || draft.Status != "staged" || draft.Receipt != "rcpt-1" {
		t.Fatalf("unexpected GateDraft: %+v", draft)
	}
}

func TestVerifyDiffDigest(t *testing.T) {
	files := []client.FileDiffView{
		{Path: "z/last.go", Op: "add", SHA256: "sha-z"},
		{Path: "a/first.go", Op: "modify", SHA256: "sha-a"},
		{Path: `dir\win.txt`, Op: "delete", SHA256: "sha-w"},
	}
	// Canonical digest hashes files sorted ascending by path with slash-normalized paths:
	// "base=base-abc\nmodify:a/first.go:sha-a\ndelete:dir/win.txt:sha-w\nadd:z/last.go:sha-z\n"
	const expectedHex = "8445f22454460d8129c101129f3018cb7192dad00360e1417b700db46e4f0cd8"

	resp := &client.DiffResponse{
		Base:       "base-abc",
		DiffDigest: "  " + strings.ToUpper(expectedHex) + " \n",
		Files:      files,
	}
	if err := client.VerifyDiffDigest(resp); err != nil {
		t.Fatalf("VerifyDiffDigest matching digest failed: %v", err)
	}

	// VerifyDiffDigest must not mutate the caller's file ordering.
	if resp.Files[0].Path != "z/last.go" {
		t.Fatal("VerifyDiffDigest mutated response files slice order")
	}

	// Tampered file digest fails closed.
	tampered := *resp
	tampered.Files = append([]client.FileDiffView(nil), files...)
	tampered.Files[0].SHA256 = "evil"
	if err := client.VerifyDiffDigest(&tampered); err == nil {
		t.Fatal("expected mismatch error for tampered file sha256")
	}

	// Tampered base fails closed.
	tamperedBase := *resp
	tamperedBase.Base = "base-evil"
	if err := client.VerifyDiffDigest(&tamperedBase); err == nil {
		t.Fatal("expected mismatch error for tampered base")
	}

	// Tampered op fails closed.
	tamperedOp := *resp
	tamperedOp.Files = append([]client.FileDiffView(nil), files...)
	tamperedOp.Files[0].Op = "modify"
	if err := client.VerifyDiffDigest(&tamperedOp); err == nil {
		t.Fatal("expected mismatch error for tampered op")
	}

	// Missing/empty digest or nil response fails closed.
	if err := client.VerifyDiffDigest(nil); err == nil {
		t.Fatal("expected error for nil response")
	}
	if err := client.VerifyDiffDigest(&client.DiffResponse{Base: "base-abc"}); err == nil {
		t.Fatal("expected error for missing diff_digest")
	}
	if err := client.VerifyDiffDigest(&client.DiffResponse{Base: "base-abc", DiffDigest: "   "}); err == nil {
		t.Fatal("expected error for whitespace diff_digest")
	}

	// Canonical digest over arbitrary entries, matching the wire algorithm, so the
	// invalid-path cases below would pass a digest check alone.
	canonicalDigest := func(base string, entries []client.FileDiffView) string {
		sorted := append([]client.FileDiffView(nil), entries...)
		sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
		h := sha256.New()
		fmt.Fprintf(h, "base=%s\n", base)
		for _, f := range sorted {
			fmt.Fprintf(h, "%s:%s:%s\n", f.Op, strings.ReplaceAll(f.Path, `\`, "/"), f.SHA256)
		}
		return hex.EncodeToString(h.Sum(nil))
	}

	// Empty and whitespace-only file paths fail closed.
	for _, badPath := range []string{"", "   "} {
		badFiles := []client.FileDiffView{{Path: badPath, Op: "modify", SHA256: "sha-a"}}
		bad := &client.DiffResponse{
			Base:       "base-abc",
			DiffDigest: canonicalDigest("base-abc", badFiles),
			Files:      badFiles,
		}
		err := client.VerifyDiffDigest(bad)
		if err == nil {
			t.Fatalf("expected error for empty file path %q", badPath)
		}
		if !strings.Contains(err.Error(), "empty file path") || strings.Contains(err.Error(), "diff_digest mismatch") {
			t.Fatalf("expected empty file path error for %q, got: %v", badPath, err)
		}
	}

	// Duplicate file paths fail closed (including slash-normalized collisions).
	for _, dupFiles := range [][]client.FileDiffView{
		{
			{Path: "a/first.go", Op: "modify", SHA256: "sha-a"},
			{Path: "a/first.go", Op: "add", SHA256: "sha-b"},
		},
		{
			{Path: "dir/win.txt", Op: "delete", SHA256: "sha-w"},
			{Path: `dir\win.txt`, Op: "delete", SHA256: "sha-w"},
		},
	} {
		dup := &client.DiffResponse{
			Base:       "base-abc",
			DiffDigest: canonicalDigest("base-abc", dupFiles),
			Files:      dupFiles,
		}
		err := client.VerifyDiffDigest(dup)
		if err == nil {
			t.Fatalf("expected error for duplicate file paths: %+v", dupFiles)
		}
		if !strings.Contains(err.Error(), "duplicate file path") || strings.Contains(err.Error(), "diff_digest mismatch") {
			t.Fatalf("expected duplicate file path error for %+v, got: %v", dupFiles, err)
		}
	}
}

func TestClientOutbox(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Method != http.MethodGet || r.URL.Path != "/v2/gate/outbox" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		q := r.URL.Query()
		if q.Get("repoDir") == "/forbidden" {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "AdminToken required for outbox"})
			return
		}
		switch q.Get("box_id") {
		case "box-1":
			if got := q.Get("repoDir"); got != "/repo with spaces" {
				t.Errorf("unexpected repoDir query param: %q", got)
			}
			if got := q.Get("status"); got != "pending" {
				t.Errorf("unexpected status query param: %q", got)
			}
			_, _ = w.Write([]byte(`{"repo_dir":"/repo with spaces","items":[{"id":"item-1","seq":3,"box_id":"box-1","connector":"email","operation":"send","target":"alice@example.com","slot_key":"slot-1","idempotency_key":"idem-1","payload_sha256":"payload-sha","metadata":{"source":"test"},"status":"pending","receipt":"rcpt-1","created_at":"2026-01-02T03:04:05Z","tx_id":"tx-1","preview":"email send to alice@example.com"}],"proxy_staged":[{"action_id":"act-1","box_id":"box-1","method":"POST","url":"https://api.example.com/v1/send","host":"api.example.com","status":"staged","created_at":"2026-01-02T03:04:05Z"}],"counts":{"draft":1,"pending":2,"attempted":3,"unknown":4,"acked":5,"cancelled":6}}`))
		case "":
			if q.Has("repoDir") || q.Has("box_id") || q.Has("status") {
				t.Errorf("expected all optional query params omitted, got %q", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"repo_dir":"","items":[],"proxy_staged":[],"counts":{"draft":0,"pending":0,"attempted":0,"unknown":0,"acked":0,"cancelled":0}}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unexpected box_id"})
		}
	}))
	defer srv.Close()

	cli, err := client.New(client.Config{RemoteURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Success with query encoding.
	resp, err := cli.Outbox(ctx, "/repo with spaces", "box-1", "pending")
	if err != nil {
		t.Fatalf("Outbox: %v", err)
	}
	if resp.RepoDir != "/repo with spaces" || len(resp.Items) != 1 || len(resp.ProxyStaged) != 1 {
		t.Fatalf("unexpected OutboxResponse: %+v", resp)
	}
	item := resp.Items[0]
	if item.ID != "item-1" || item.Seq != 3 || item.BoxID != "box-1" || item.Connector != "email" ||
		item.Operation != "send" || item.Target != "alice@example.com" || item.SlotKey != "slot-1" ||
		item.IdempotencyKey != "idem-1" || item.PayloadSHA256 != "payload-sha" ||
		item.Metadata["source"] != "test" || item.Status != "pending" || item.Receipt != "rcpt-1" ||
		item.TxID != "tx-1" || item.Preview != "email send to alice@example.com" {
		t.Fatalf("unexpected OutboxItem: %+v", item)
	}
	staged := resp.ProxyStaged[0]
	if staged.ActionID != "act-1" || staged.BoxID != "box-1" || staged.Method != "POST" ||
		staged.URL != "https://api.example.com/v1/send" || staged.Host != "api.example.com" || staged.Status != "staged" {
		t.Fatalf("unexpected ProxyStagedItem: %+v", staged)
	}
	if resp.Counts != (client.OutboxCounts{Draft: 1, Pending: 2, Attempted: 3, Unknown: 4, Acked: 5, Cancelled: 6}) {
		t.Fatalf("unexpected OutboxCounts: %+v", resp.Counts)
	}

	// Empty filters omit all query params.
	if _, err := cli.Outbox(ctx, "", "", ""); err != nil {
		t.Fatalf("Outbox without filters: %v", err)
	}

	// 403 surfaces as *APIError and IsForbidden.
	_, err = cli.Outbox(ctx, "/forbidden", "", "")
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden || !strings.Contains(apiErr.Message, "AdminToken required") {
		t.Fatalf("expected 403 AdminToken APIError, got %v", err)
	}
	if !client.IsForbidden(err) {
		t.Fatal("expected IsForbidden to be true for 403 outbox error")
	}
	if hits != 3 {
		t.Fatalf("expected 3 outbox server hits, got %d", hits)
	}
}

func TestHandoffScheduleGateWireContractJSON(t *testing.T) {
	req := client.HandoffRequest{
		RepoDir:     "/repo",
		GoalID:      "goal-1",
		ToAgent:     "agent-b",
		ToClearance: 1,
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "from_agent") || strings.Contains(string(b), "new_branch_id") || strings.Contains(string(b), "image_name") || strings.Contains(string(b), "command") {
		t.Fatalf("expected omitempty handoff fields to be absent: %s", b)
	}
	for _, want := range []string{`"repo_dir":"/repo"`, `"goal_id":"goal-1"`, `"to_agent":"agent-b"`, `"to_clearance":1`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("HandoffRequest JSON missing %s: %s", want, b)
		}
	}

	stage := client.GateStageRequest{
		RepoDir:   "/repo",
		BoxID:     "box-1",
		Connector: "email",
		Operation: "send",
		Target:    "a@example.com",
		Payload:   json.RawMessage(`{"k":1}`),
	}
	sb, err := json.Marshal(stage)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"payload":{"k":1}`, `"box_id":"box-1"`, `"connector":"email"`, `"operation":"send"`, `"target":"a@example.com"`} {
		if !strings.Contains(string(sb), want) {
			t.Fatalf("GateStageRequest JSON missing %s: %s", want, sb)
		}
	}
	if strings.Contains(string(sb), "slot_key") {
		t.Fatalf("expected omitempty slot_key to be absent: %s", sb)
	}

	// HandoffView response decoding.
	raw := `{"task_id":"t1","cursor_seq":9,"max_clearance":2,"facts":[{"seq":1,"kind":"FACT","summary":"f","taint_level":0,"prev_hash":"p","entry_hash":"e","created_at":"2026-01-01T00:00:00Z"}],"scars":[],"pending_actions":[]}`
	var view client.HandoffView
	if err := json.Unmarshal([]byte(raw), &view); err != nil {
		t.Fatal(err)
	}
	if view.TaskID != "t1" || view.CursorSeq != 9 || view.MaxClearance != 2 || len(view.Facts) != 1 || view.Facts[0].Seq != 1 {
		t.Fatalf("unexpected HandoffView decode: %+v", view)
	}
}
