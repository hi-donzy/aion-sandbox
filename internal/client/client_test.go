package client_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
