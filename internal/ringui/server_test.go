package ringui_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hi-donzy/aion-sandbox/internal/client"
	"github.com/hi-donzy/aion-sandbox/internal/ringui"
)

func TestValidateLoopbackListen(t *testing.T) {
	valid := []string{"127.0.0.1:49990", "localhost:49990", "[::1]:49990"}
	for _, addr := range valid {
		if err := ringui.ValidateLoopbackListen(addr); err != nil {
			t.Errorf("expected %q to be valid, got %v", addr, err)
		}
	}

	invalid := []string{"", ":49990", "0.0.0.0:49990", "192.0.2.5:49990", "example.com:49990"}
	for _, addr := range invalid {
		if err := ringui.ValidateLoopbackListen(addr); err == nil {
			t.Errorf("expected %q to be rejected", addr)
		}
	}
}

func TestRingUISecurityAndProxying(t *testing.T) {
	boled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer super-secret-bole-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok", AuthRequired: true})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{OS: "AionOS", Kernel: "Bole", BaseState: "base-0"})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-1", PublicKeyHex: "aa"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/rings":
			var id client.RingIdentity
			_ = json.NewDecoder(r.Body).Decode(&id)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(client.EnrollRingResponse{Enrolled: id})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/pending":
			_ = json.NewEncoder(w).Encode(client.PendingResponse{Revision: "r1", Base: "base-0"})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/diff":
			q := r.URL.Query()
			switch q.Get("branch") {
			case "b1":
				if q.Get("repoDir") != "/r" || q.Get("maxBytes") != "2048" {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "unexpected query params"})
					return
				}
				_ = json.NewEncoder(w).Encode(client.DiffResponse{
					BranchID:       "b1",
					Revision:       "r1",
					Base:           "base-0",
					DiffDigest:     "dd-1",
					ProposalDigest: "prop-1",
					TotalFiles:     1,
					TotalAdditions: 3,
					TotalDeletions: 1,
					Files: []client.FileDiffView{
						{Path: "main.go", Op: "modify", Additions: 3, Deletions: 1, Unified: "@@ -1 +1 @@\n-a\n+b\n"},
					},
				})
			case "missing":
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "unknown candidate"})
			case "drifted":
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "base drift"})
			default:
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid branch"})
			}
		case r.Method == http.MethodGet && r.URL.Path == "/v2/log":
			_ = json.NewEncoder(w).Encode([]client.LogEntry{{Seq: 1, Kind: "GOAL", Summary: "started"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/collapse":
			_ = json.NewEncoder(w).Encode(client.CollapseResponse{NewBase: "base-1"})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/discard":
			_ = json.NewEncoder(w).Encode(client.DiscardResponse{Status: "discarded", BranchID: "b1"})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/verify":
			var req client.VerifyRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			switch req.BranchID {
			case "b1":
				_ = json.NewEncoder(w).Encode(client.VerifyResponse{
					Status:   "verified",
					BranchID: "b1",
					Proof: &client.JudgeProof{
						Base:            "base-0",
						ProposalDigest:  "prop-1",
						GoalID:          "goal-1",
						GoalDigest:      "gd-1",
						RuleSuiteDigest: "rd-1",
						EvidenceDigest:  "ed-1",
					},
				})
			case "stale":
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "BASE_MOVED"})
			default:
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "unknown candidate"})
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer boled.Close()

	cli, err := client.New(client.Config{
		RemoteURL: boled.URL,
		Token:     "super-secret-bole-token",
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := ringui.NewServer(cli, "127.0.0.1:49990")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Static asset + CSP headers + no token leak.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status=%d", rec.Code)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") ||
		!strings.Contains(csp, "base-uri 'none'") ||
		!strings.Contains(csp, "form-action 'self'") {
		t.Fatalf("unexpected CSP header: %q", csp)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options: nosniff")
	}

	for _, asset := range []string{"/ring_crypto.js", "/app.js", "/style.css"} {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990"+asset, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d", asset, w.Code)
		}
	}

	// 2. Non-loopback Host header rejected.
	badHostReq := httptest.NewRequest(http.MethodGet, "http://evil.example:49990/api/status", nil)
	badHostRec := httptest.NewRecorder()
	h.ServeHTTP(badHostRec, badHostReq)
	if badHostRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host, got %d", badHostRec.Code)
	}

	// 3. CSRF Origin check on POST /api/* (must match http://<r.Host> exactly).
	for _, origin := range []string{
		"",
		"https://evil.example",
		"http://127.0.0.1:9999",
		"https://127.0.0.1:49990",
		"http://localhost:49990",
	} {
		postReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/discard", strings.NewReader(`{"branch_id":"b1"}`))
		if origin != "" {
			postReq.Header.Set("Origin", origin)
		}
		postRec := httptest.NewRecorder()
		h.ServeHTTP(postRec, postReq)
		if postRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for Origin=%q, got %d", origin, postRec.Code)
		}
	}

	// 4. GET /api/status succeeds and never leaks BOLE_TOKEN.
	stReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/api/status", nil)
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET /api/status=%d body=%s", stRec.Code, stRec.Body.String())
	}
	if strings.Contains(stRec.Body.String(), "super-secret-bole-token") {
		t.Fatal("BOLE_TOKEN leaked in /api/status response")
	}

	// 5. POST /api/rings, /api/collapse, /api/discard with loopback Origin succeed.
	enrollReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/rings", strings.NewReader(`{"ring_id":"ring-x","device_label":"browser","public_key_hex":"abcd"}`))
	enrollReq.Header.Set("Origin", "http://127.0.0.1:49990")
	enrollRec := httptest.NewRecorder()
	h.ServeHTTP(enrollRec, enrollReq)
	if enrollRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/rings=%d body=%s", enrollRec.Code, enrollRec.Body.String())
	}

	colReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/collapse", strings.NewReader(`{"repo_dir":"/r","branch_id":"b1","seal":{"signature_hex":"ff"}}`))
	colReq.Header.Set("Origin", "http://127.0.0.1:49990")
	colRec := httptest.NewRecorder()
	h.ServeHTTP(colRec, colReq)
	if colRec.Code != http.StatusOK {
		t.Fatalf("POST /api/collapse=%d body=%s", colRec.Code, colRec.Body.String())
	}

	discReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/discard", strings.NewReader(`{"repo_dir":"/r","branch_id":"b1","reason":"nope"}`))
	discReq.Header.Set("Origin", "http://127.0.0.1:49990")
	discRec := httptest.NewRecorder()
	h.ServeHTTP(discRec, discReq)
	if discRec.Code != http.StatusOK {
		t.Fatalf("POST /api/discard=%d body=%s", discRec.Code, discRec.Body.String())
	}

	// 6. GET /api/diff: success, missing branch (400), invalid maxBytes (400), 404/409 propagation, non-loopback Host (403).
	diffOKReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/api/diff?repoDir=/r&branch=b1&maxBytes=2048", nil)
	diffOKRec := httptest.NewRecorder()
	h.ServeHTTP(diffOKRec, diffOKReq)
	if diffOKRec.Code != http.StatusOK {
		t.Fatalf("GET /api/diff=%d body=%s", diffOKRec.Code, diffOKRec.Body.String())
	}
	if strings.Contains(diffOKRec.Body.String(), "super-secret-bole-token") {
		t.Fatal("BOLE_TOKEN leaked in /api/diff response")
	}
	var diffOut client.DiffResponse
	if err := json.Unmarshal(diffOKRec.Body.Bytes(), &diffOut); err != nil {
		t.Fatalf("decode /api/diff: %v", err)
	}
	if diffOut.DiffDigest != "dd-1" || len(diffOut.Files) != 1 {
		t.Fatalf("unexpected /api/diff payload: %+v", diffOut)
	}

	for _, tc := range []struct {
		url  string
		host string
		want int
	}{
		{"http://127.0.0.1:49990/api/diff?repoDir=/r", "", http.StatusBadRequest},
		{"http://127.0.0.1:49990/api/diff?repoDir=/r&branch=b1&maxBytes=-5", "", http.StatusBadRequest},
		{"http://127.0.0.1:49990/api/diff?repoDir=/r&branch=missing", "", http.StatusNotFound},
		{"http://127.0.0.1:49990/api/diff?repoDir=/r&branch=drifted", "", http.StatusConflict},
		{"http://evil.example:49990/api/diff?branch=b1", "evil.example:49990", http.StatusForbidden},
	} {
		r := httptest.NewRequest(http.MethodGet, tc.url, nil)
		if tc.host != "" {
			r.Host = tc.host
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("GET %s: expected %d, got %d (body=%s)", tc.url, tc.want, w.Code, w.Body.String())
		}
	}

	// 7. Embedded UI asset sanity: Day 2 diff review hooks present, zero innerHTML.
	appReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/app.js", nil)
	appRec := httptest.NewRecorder()
	h.ServeHTTP(appRec, appReq)
	if appRec.Code != http.StatusOK {
		t.Fatalf("GET /app.js status=%d", appRec.Code)
	}
	appJS := appRec.Body.String()
	if strings.Contains(appJS, "innerHTML") {
		t.Fatal("app.js must not use innerHTML")
	}
	for _, want := range []string{"/api/diff", "DIGEST VERIFIED", "DIGEST MISMATCH", "Discard (Record Scar)", "/api/verify", "Re-verify", "goal_digest", "rule_suite_digest", "evidence_digest"} {
		if !strings.Contains(appJS, want) {
			t.Fatalf("embedded app.js missing %q", want)
		}
	}

	// 8. POST /api/verify: happy path, CSRF rejection, validation, and 409 forwarding.
	verifyReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/verify", strings.NewReader(`{"repo_dir":"/r","branch_id":"b1"}`))
	verifyReq.Header.Set("Origin", "http://127.0.0.1:49990")
	verifyRec := httptest.NewRecorder()
	h.ServeHTTP(verifyRec, verifyReq)
	if verifyRec.Code != http.StatusOK {
		t.Fatalf("POST /api/verify=%d body=%s", verifyRec.Code, verifyRec.Body.String())
	}
	var verifyOut client.VerifyResponse
	if err := json.Unmarshal(verifyRec.Body.Bytes(), &verifyOut); err != nil {
		t.Fatalf("decode /api/verify: %v", err)
	}
	if verifyOut.Status != "verified" || verifyOut.Proof == nil ||
		verifyOut.Proof.GoalDigest != "gd-1" || verifyOut.Proof.RuleSuiteDigest != "rd-1" || verifyOut.Proof.EvidenceDigest != "ed-1" {
		t.Fatalf("unexpected /api/verify payload: %+v", verifyOut)
	}
	if strings.Contains(verifyRec.Body.String(), "super-secret-bole-token") {
		t.Fatal("BOLE_TOKEN leaked in /api/verify response")
	}

	for _, origin := range []string{"", "https://evil.example", "http://127.0.0.1:9999"} {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/verify", strings.NewReader(`{"repo_dir":"/r","branch_id":"b1"}`))
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("POST /api/verify Origin=%q expected 403, got %d", origin, w.Code)
		}
	}

	emptyBranchReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/verify", strings.NewReader(`{"repo_dir":"/r","branch_id":"  "}`))
	emptyBranchReq.Header.Set("Origin", "http://127.0.0.1:49990")
	emptyBranchRec := httptest.NewRecorder()
	h.ServeHTTP(emptyBranchRec, emptyBranchReq)
	if emptyBranchRec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/verify empty branch expected 400, got %d body=%s", emptyBranchRec.Code, emptyBranchRec.Body.String())
	}

	staleReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/verify", strings.NewReader(`{"repo_dir":"/r","branch_id":"stale"}`))
	staleReq.Header.Set("Origin", "http://127.0.0.1:49990")
	staleRec := httptest.NewRecorder()
	h.ServeHTTP(staleRec, staleReq)
	if staleRec.Code != http.StatusConflict || !strings.Contains(staleRec.Body.String(), "BASE_MOVED") {
		t.Fatalf("POST /api/verify stale expected 409 BASE_MOVED, got %d body=%s", staleRec.Code, staleRec.Body.String())
	}
}

func TestRingCryptoJSCanonicalSealV3Vector(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available in PATH; skipping cross-language WebCrypto Ed25519 test")
	}

	rawJS, err := os.ReadFile(filepath.Join("static", "ring_crypto.js"))
	if err != nil {
		t.Fatal(err)
	}
	cryptoMJSPath := filepath.Join(t.TempDir(), "ring_crypto.mjs")
	if err := os.WriteFile(cryptoMJSPath, rawJS, 0o600); err != nil {
		t.Fatal(err)
	}
	moduleSlash := filepath.ToSlash(cryptoMJSPath)
	if !strings.HasPrefix(moduleSlash, "/") {
		moduleSlash = "/" + moduleSlash
	}
	moduleURL := "file://" + moduleSlash

	script := `
import { generateEphemeralWebCryptoRing, signRingSeal } from "` + moduleURL + `";

const handle = await generateEphemeralWebCryptoRing("test-node-ring");
const proof = {
  judge_id: "judge-1",
  revision: "r7",
  base: "base-abc",
  diff_digest: "dd1",
  draft_digest: "dr1",
  proposal_digest: "prop-999",
  brief: {
    policy_version: "policy-v3.1",
    revision: "r7",
    base: "base-abc",
    files_changed: ["a.go", "b.go"],
    draft_previews: ["email:user@example.com"],
    taint_level: 1,
    rule_id: "cli-rule",
    residual_count: 0,
    summary_digest: "sum-123"
  },
  probe_output: "PASS",
  signature_hex: "proofsig-deadbeef",
  verified_at: "2026-01-01T00:00:00Z"
};
const seal = await signRingSeal(handle.privateKey, handle.identity, proof, "apv-fixed123", 300, 1700000000);
console.log(JSON.stringify({ identity: handle.identity, seal }));
`

	cmd := exec.Command(nodeBin, "--input-type=module", "-e", script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("node execution failed: %v\nstderr: %s", err, stderr.String())
	}

	var out struct {
		Identity client.RingIdentity `json:"identity"`
		Seal     client.RingSeal     `json:"seal"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("decode node output: %v\nraw: %s", err, stdout.String())
	}

	canonicalView := "policy=policy-v3.1\nrevision=r7\nbase=base-abc\ntaint=1\nrule=cli-rule\nresidual=0\nfiles=2\nf:a.go\nf:b.go\noutbox=1\nd:email:user@example.com\n"
	viewSum := sha256.Sum256([]byte(canonicalView))
	expectedDisplayDigest := hex.EncodeToString(viewSum[:])
	if out.Seal.DisplayDigest != expectedDisplayDigest {
		t.Fatalf("display_digest mismatch:\n got: %s\nwant: %s", out.Seal.DisplayDigest, expectedDisplayDigest)
	}

	payload := "aios-ring-seal-v3|" +
		out.Identity.RingID + "|" +
		"r7|" +
		"base-abc|" +
		"prop-999|" +
		"proofsig-deadbeef|" +
		"policy-v3.1|" +
		expectedDisplayDigest + "|" +
		"apv-fixed123|" +
		"1700000300"

	pubBytes, err := hex.DecodeString(out.Identity.PublicKeyHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		t.Fatalf("invalid public_key_hex: %v (len=%d)", err, len(pubBytes))
	}
	sigBytes, err := hex.DecodeString(out.Seal.SignatureHex)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		t.Fatalf("invalid signature_hex: %v (len=%d)", err, len(sigBytes))
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), []byte(payload), sigBytes) {
		t.Fatalf("Go ed25519.Verify failed for JS-signed aios-ring-seal-v3 payload %q", payload)
	}

	// Verify requireUserPresence fails closed when neither WebAuthn nor window.confirm is available.
	presenceScript := `
import { generateEphemeralWebCryptoRing, requireUserPresence } from "` + moduleURL + `";
const handle = await generateEphemeralWebCryptoRing("test-node-ring");
try {
  await requireUserPresence(handle.identity, { brief: { base: "b0", files_changed: [], draft_previews: [], taint_level: 0, residual_count: 0 } });
  process.exit(1);
} catch (err) {
  console.log(err.message);
}
`
	pCmd := exec.Command(nodeBin, "--input-type=module", "-e", presenceScript)
	var pOut, pErr bytes.Buffer
	pCmd.Stdout = &pOut
	pCmd.Stderr = &pErr
	if err := pCmd.Run(); err != nil {
		t.Fatalf("requireUserPresence fail-closed check failed: %v (stdout=%s stderr=%s)", err, pOut.String(), pErr.String())
	}
	if !strings.Contains(pOut.String(), "human presence verification unavailable") {
		t.Fatalf("unexpected error message from requireUserPresence: %q", pOut.String())
	}
}

func TestRingUIRaceComposeBranches(t *testing.T) {
	boled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/branches":
			_ = json.NewEncoder(w).Encode(client.BranchesResponse{
				Revision: "r5",
				Base:     "base-5",
				GateURL:  "http://127.0.0.1:49984",
				Branches: []client.BranchProgress{
					{BranchID: "race-1", Phase: "running", Driver: "pivot-container", DurationMS: 200},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/race":
			var req client.RaceAPIPayload
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(client.RaceResult{
				GoalID:         "g-ui",
				JudgeMode:      "human",
				WinnerBranchID: "b1",
				Survivors:      []client.SurvivorCandidate{{BranchID: "b1", Driver: "pivot-container"}},
				Outcomes:       []client.BranchOutcome{{BranchID: "b1", Status: "survivor"}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/compose":
			var req client.ComposeRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.Branch1 == "conflict" {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "non-orthogonal overlap"})
				return
			}
			_ = json.NewEncoder(w).Encode(client.ComposeResponse{
				Status:   "verified",
				BranchID: "compose-ui",
				Proof:    &client.JudgeProof{Base: "base-5", DiffDigest: "dd-ui"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer boled.Close()

	cli, err := client.New(client.Config{RemoteURL: boled.URL})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ringui.NewServer(cli, "127.0.0.1:49990")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. GET /api/branches succeeds; POST /api/branches -> 405.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/api/branches?repoDir=/r", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "http://127.0.0.1:49984") {
		t.Fatalf("GET /api/branches failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	postBranches := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/branches", nil)
	postBranches.Header.Set("Origin", "http://127.0.0.1:49990")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, postBranches)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /api/branches, got %d", rec.Code)
	}

	// 2. Cross-port Origin rejected with 403 on POST /api/race and POST /api/compose.
	for _, path := range []string{"/api/race", "/api/compose"} {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990"+path, strings.NewReader(`{}`))
		r.Header.Set("Origin", "http://127.0.0.1:9999")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("POST %s cross-port Origin expected 403, got %d", path, w.Code)
		}
	}

	// 3. Valid POST /api/race.
	raceBody := `{"repo_dir":"/r","race":{"goal":{"rules":{"id":"r1","command":"go test ./..."}},"candidates":[{"branch_id":"b1","command":"echo 1"}]}}`
	raceReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/race", strings.NewReader(raceBody))
	raceReq.Header.Set("Origin", "http://127.0.0.1:49990")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, raceReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"winner_branch_id":"b1"`) {
		t.Fatalf("POST /api/race failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 4. POST /api/compose verified & 409 conflict propagation.
	compReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/compose", strings.NewReader(`{"repo_dir":"/r","branch_1":"b1","branch_2":"b2"}`))
	compReq.Header.Set("Origin", "http://127.0.0.1:49990")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, compReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"branch_id":"compose-ui"`) {
		t.Fatalf("POST /api/compose failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	conflictReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/compose", strings.NewReader(`{"repo_dir":"/r","branch_1":"conflict","branch_2":"b2"}`))
	conflictReq.Header.Set("Origin", "http://127.0.0.1:49990")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, conflictReq)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "non-orthogonal overlap") {
		t.Fatalf("POST /api/compose conflict expected 409, got %d body=%s", rec.Code, rec.Body.String())
	}

	sameBranchReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/compose", strings.NewReader(`{"repo_dir":"/r","branch_1":"b1","branch_2":"b1"}`))
	sameBranchReq.Header.Set("Origin", "http://127.0.0.1:49990")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, sameBranchReq)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "distinct") {
		t.Fatalf("POST /api/compose same branch expected 400, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 5. Embedded app.js includes Day 3 endpoints and zero innerHTML.
	appReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/app.js", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, appReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /app.js status=%d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "innerHTML") {
		t.Fatal("app.js must not use innerHTML")
	}
	for _, want := range []string{"/api/branches", "/api/race", "/api/compose"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("app.js missing %q", want)
		}
	}
}

func TestRingUISchedulesAndHandoff(t *testing.T) {
	boled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/schedules":
			if r.URL.Query().Get("repoDir") == "/forbidden" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "AdminToken required for schedules"})
				return
			}
			if got := r.URL.Query().Get("repoDir"); got != "/r" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "unexpected repoDir"})
				return
			}
			_ = json.NewEncoder(w).Encode([]client.CronJob{
				{ID: "nightly", Name: "Nightly", IntervalSeconds: 3600, Enabled: true, RunCount: 3, LastStatus: "verified"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/schedules/run":
			var req client.RunScheduleRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.JobID == "forbidden" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "AdminToken required for schedules"})
				return
			}
			_ = json.NewEncoder(w).Encode(client.CronJob{
				ID:         req.JobID,
				Name:       "Nightly",
				RunCount:   4,
				LastStatus: "verified",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/handoff":
			q := r.URL.Query()
			if q.Get("taskID") == "forbidden" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "AdminToken required for handoff inspection"})
				return
			}
			if q.Get("repoDir") != "/r" || q.Get("taskID") != "t1" || q.Get("clearance") != "2" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "unexpected handoff query"})
				return
			}
			_ = json.NewEncoder(w).Encode(client.HandoffView{
				TaskID:       "t1",
				CursorSeq:    9,
				MaxClearance: 3,
				Facts:        []client.LogEntry{{Seq: 1, Kind: "FACT", Summary: "fact"}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer boled.Close()

	cli, err := client.New(client.Config{RemoteURL: boled.URL, Token: "super-secret-bole-token"})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ringui.NewServer(cli, "127.0.0.1:49990")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. GET /api/schedules happy path, method check, and 403 pass-through.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/api/schedules?repoDir=/r", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/schedules=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "super-secret-bole-token") {
		t.Fatal("BOLE_TOKEN leaked in /api/schedules response")
	}
	var jobs []client.CronJob
	if err := json.Unmarshal(rec.Body.Bytes(), &jobs); err != nil {
		t.Fatalf("decode /api/schedules: %v", err)
	}
	if len(jobs) != 1 || jobs[0].ID != "nightly" || jobs[0].RunCount != 3 {
		t.Fatalf("unexpected /api/schedules payload: %+v", jobs)
	}

	forbiddenReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/api/schedules?repoDir=/forbidden", nil)
	forbiddenRec := httptest.NewRecorder()
	h.ServeHTTP(forbiddenRec, forbiddenReq)
	if forbiddenRec.Code != http.StatusForbidden || !strings.Contains(forbiddenRec.Body.String(), "AdminToken required") {
		t.Fatalf("GET /api/schedules forbidden expected 403 pass-through, got %d body=%s", forbiddenRec.Code, forbiddenRec.Body.String())
	}

	postSchedules := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/schedules", nil)
	postSchedules.Header.Set("Origin", "http://127.0.0.1:49990")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, postSchedules)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /api/schedules, got %d", rec.Code)
	}

	// 2. POST /api/schedules/run: happy path, validation, CSRF, and 403 pass-through.
	runReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/schedules/run", strings.NewReader(`{"repo_dir":"/r","job_id":"nightly"}`))
	runReq.Header.Set("Origin", "http://127.0.0.1:49990")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, runReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"run_count":4`) {
		t.Fatalf("POST /api/schedules/run failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	badRun := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/schedules/run", strings.NewReader(`{"repo_dir":"/r","job_id":"  "}`))
	badRun.Header.Set("Origin", "http://127.0.0.1:49990")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, badRun)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/schedules/run empty job_id expected 400, got %d", rec.Code)
	}

	noOrigin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/schedules/run", strings.NewReader(`{"repo_dir":"/r","job_id":"nightly"}`))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, noOrigin)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /api/schedules/run missing Origin expected 403, got %d", rec.Code)
	}

	runForbidden := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/schedules/run", strings.NewReader(`{"repo_dir":"/r","job_id":"forbidden"}`))
	runForbidden.Header.Set("Origin", "http://127.0.0.1:49990")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, runForbidden)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "AdminToken required") {
		t.Fatalf("POST /api/schedules/run forbidden expected 403 pass-through, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 3. GET /api/handoff: happy path, validation, method check, and 403 pass-through.
	handoffReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/api/handoff?repoDir=/r&taskID=t1&clearance=2", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, handoffReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/handoff=%d body=%s", rec.Code, rec.Body.String())
	}
	var view client.HandoffView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode /api/handoff: %v", err)
	}
	if view.TaskID != "t1" || view.CursorSeq != 9 || view.MaxClearance != 3 || len(view.Facts) != 1 {
		t.Fatalf("unexpected /api/handoff payload: %+v", view)
	}

	badClearance := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/api/handoff?repoDir=/r&taskID=t1&clearance=-1", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, badClearance)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("GET /api/handoff negative clearance expected 400, got %d", rec.Code)
	}

	handoffForbidden := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/api/handoff?repoDir=/r&taskID=forbidden", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, handoffForbidden)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "AdminToken required") {
		t.Fatalf("GET /api/handoff forbidden expected 403 pass-through, got %d body=%s", rec.Code, rec.Body.String())
	}

	postHandoff := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/handoff", nil)
	postHandoff.Header.Set("Origin", "http://127.0.0.1:49990")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, postHandoff)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /api/handoff, got %d", rec.Code)
	}

	// 4. Embedded UI contains schedules panel hooks and graceful 403 notice, zero innerHTML.
	idxReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, idxReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Autonomous Schedules") {
		t.Fatalf("embedded index.html missing Autonomous Schedules panel: code=%d", rec.Code)
	}
	appReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/app.js", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, appReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /app.js status=%d", rec.Code)
	}
	appJS := rec.Body.String()
	if strings.Contains(appJS, "innerHTML") {
		t.Fatal("app.js must not use innerHTML")
	}
	for _, want := range []string{
		"/api/schedules", "/api/schedules/run", "Run Now", "Admin token required for schedules",
		"schedulesReqSeq", "runScheduleNow(job.id, repoDir, btn)",
		`res.last_status === "verified"`, "repoDir === state.repoDir",
	} {
		if !strings.Contains(appJS, want) {
			t.Fatalf("app.js missing %q", want)
		}
	}
}

func TestRingUIOutbox(t *testing.T) {
	boled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		if q.Get("repoDir") != "/r" || q.Get("box_id") != "box-1" || q.Get("status") != "pending" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unexpected outbox query"})
			return
		}
		_ = json.NewEncoder(w).Encode(client.OutboxResponse{
			RepoDir: "/r",
			Items: []client.OutboxItem{
				{
					ID:            "item-1",
					Seq:           2,
					BoxID:         "box-1",
					Connector:     "email",
					Operation:     "send",
					Target:        "alice@example.com",
					SlotKey:       "slot-1",
					PayloadSHA256: "payload-sha",
					Status:        "pending",
					Preview:       "email send to alice@example.com",
				},
			},
			ProxyStaged: []client.ProxyStagedItem{
				{
					ActionID: "act-1",
					BoxID:    "box-1",
					Method:   "POST",
					URL:      "https://api.example.com/v1/send",
					Host:     "api.example.com",
					Status:   "staged",
				},
			},
			Counts: client.OutboxCounts{Draft: 1, Pending: 1, Attempted: 0, Unknown: 0, Acked: 2, Cancelled: 0},
		})
	}))
	defer boled.Close()

	cli, err := client.New(client.Config{RemoteURL: boled.URL, Token: "super-secret-bole-token"})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ringui.NewServer(cli, "127.0.0.1:49990")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. GET /api/outbox forwards query params and returns outbox payload without leaking token.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/api/outbox?repoDir=/r&box_id=box-1&status=pending", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/outbox=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "super-secret-bole-token") {
		t.Fatal("BOLE_TOKEN leaked in /api/outbox response")
	}
	var out client.OutboxResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode /api/outbox: %v", err)
	}
	if out.RepoDir != "/r" || len(out.Items) != 1 || out.Items[0].BoxID != "box-1" ||
		len(out.ProxyStaged) != 1 || out.Counts.Pending != 1 || out.Counts.Acked != 2 {
		t.Fatalf("unexpected /api/outbox payload: %+v", out)
	}

	// 2. POST /api/outbox is rejected with 405.
	postReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:49990/api/outbox", nil)
	postReq.Header.Set("Origin", "http://127.0.0.1:49990")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, postReq)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /api/outbox, got %d", rec.Code)
	}

	// 3. 403 from boled passes through with AdminToken message.
	forbiddenReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/api/outbox?repoDir=/forbidden", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, forbiddenReq)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "AdminToken required") {
		t.Fatalf("GET /api/outbox forbidden expected 403 pass-through, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 4. Embedded UI contains Gate Outbox Preview card and XSS-safe outbox hooks.
	idxReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, idxReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Gate Outbox Preview") ||
		!strings.Contains(rec.Body.String(), "aion-guard ring") ||
		!strings.Contains(rec.Body.String(), "http://127.0.0.1:49991") {
		t.Fatalf("embedded index.html missing Gate Outbox Preview panel: code=%d", rec.Code)
	}
	appReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:49990/app.js", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, appReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /app.js status=%d", rec.Code)
	}
	appJS := rec.Body.String()
	if strings.Contains(appJS, "innerHTML") {
		t.Fatal("app.js must not use innerHTML")
	}
	for _, want := range []string{
		"/api/outbox", "outboxReqSeq", "Admin token required for detailed Outbox metadata",
		"item.box_id === cand.branch_id", "brief.draft_previews",
	} {
		if !strings.Contains(appJS, want) {
			t.Fatalf("app.js missing %q", want)
		}
	}
}
