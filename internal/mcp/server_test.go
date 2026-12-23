package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hi-donzy/aion-sandbox/internal/client"
)

func diffDigest(base string, files []client.FileDiffView) string {
	sorted := append([]client.FileDiffView(nil), files...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	h := sha256.New()
	fmt.Fprintf(h, "base=%s\n", base)
	for _, f := range sorted {
		fmt.Fprintf(h, "%s:%s:%s\n", f.Op, f.Path, f.SHA256)
	}
	return hex.EncodeToString(h.Sum(nil))
}

type fakeBoled struct {
	mu sync.Mutex

	lastEvolve  client.EvolveRequest
	lastRace    client.RaceAPIPayload
	lastHandoff client.HandoffRequest
	lastCompose client.ComposeRequest
	lastStage   client.GateStageRequest
	lastDiscard client.DiscardRequest

	goodDiff client.DiffResponse
}

func newFakeBoled(t *testing.T) (*httptest.Server, *fakeBoled) {
	t.Helper()
	fb := &fakeBoled{}
	diffFiles := []client.FileDiffView{
		{Path: "src/b.go", Op: "modify", SHA256: "sha-b", Unified: "@@ -1 +1 @@\n-a\n+b\n"},
		{Path: "src/a.go", Op: "add", SHA256: "sha-a", Unified: "@@ -0,0 +1 @@\n+new\n"},
	}
	fb.goodDiff = client.DiffResponse{
		BranchID:       "good",
		Revision:       "r1",
		Base:           "base-0",
		DiffDigest:     diffDigest("base-0", diffFiles),
		ProposalDigest: "prop-1",
		TotalFiles:     2,
		Files:          diffFiles,
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{
				OS: "AionOS", Kernel: "Bole", Version: "0.1.4", BaseState: "base-0",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-auto"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/pending":
			_ = json.NewEncoder(w).Encode(client.PendingResponse{Revision: "r1", Base: "base-0"})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/log":
			_ = json.NewEncoder(w).Encode([]client.LogEntry{{Seq: 1, Kind: "GOAL", Summary: "started"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/branches":
			_ = json.NewEncoder(w).Encode(client.BranchesResponse{
				Revision: "r1",
				Base:     "base-0",
				Branches: []client.BranchProgress{{BranchID: "b1", Phase: "verified"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/diff":
			switch r.URL.Query().Get("branch") {
			case "good":
				_ = json.NewEncoder(w).Encode(fb.goodDiff)
			case "tampered":
				tampered := fb.goodDiff
				tampered.BranchID = "tampered"
				tampered.DiffDigest = strings.Repeat("0", 64)
				_ = json.NewEncoder(w).Encode(tampered)
			default:
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "unknown branch"})
			}
		case r.Method == http.MethodPost && r.URL.Path == "/v2/verify":
			var req client.VerifyRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(client.VerifyResponse{
				Status:   "verified",
				BranchID: req.BranchID,
				Proof:    &client.JudgeProof{Base: "base-0", ProposalDigest: "prop-1"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/evolve":
			var req client.EvolveRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			fb.mu.Lock()
			fb.lastEvolve = req
			fb.mu.Unlock()
			_ = json.NewEncoder(w).Encode(client.EvolveResponse{
				Status:   "verified",
				BranchID: "box-evolve",
				Proof:    &client.JudgeProof{Base: "base-0", ProposalDigest: "prop-e"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/race":
			var req client.RaceAPIPayload
			_ = json.NewDecoder(r.Body).Decode(&req)
			fb.mu.Lock()
			fb.lastRace = req
			fb.mu.Unlock()
			_ = json.NewEncoder(w).Encode(client.RaceResult{
				GoalID:         "goal-race",
				JudgeMode:      "human",
				WinnerBranchID: "b1",
				Outcomes:       []client.BranchOutcome{{BranchID: "b1", Status: "survivor"}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/handoff":
			var req client.HandoffRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			fb.mu.Lock()
			fb.lastHandoff = req
			fb.mu.Unlock()
			if req.GoalID == "goal-step-failed" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status": "step_failed",
					"driver": "microvm",
					"handoff": map[string]any{
						"goal_id":         req.GoalID,
						"from_agent":      req.FromAgent,
						"to_agent":        req.ToAgent,
						"generation":      1,
						"new_branch_id":   "box-handoff-partial",
						"memory_dir":      "/memory",
						"taint_watermark": 1,
						"steps_remaining": 10,
						"log_cursor_seq":  5,
					},
					"output": "step failed output",
					"error":  "follow-up command failed",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(client.HandoffResponse{
				Status:   "verified",
				BranchID: "box-handoff",
				Handoff: client.HandoffReceipt{
					GoalID:         req.GoalID,
					FromAgent:      req.FromAgent,
					ToAgent:        req.ToAgent,
					Generation:     1,
					NewBranchID:    "box-handoff",
					MemoryDir:      "/memory",
					TaintWatermark: 1,
					StepsRemaining: 10,
					LogCursorSeq:   5,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/compose":
			var req client.ComposeRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			fb.mu.Lock()
			fb.lastCompose = req
			fb.mu.Unlock()
			_ = json.NewEncoder(w).Encode(client.ComposeResponse{
				Status:   "verified",
				BranchID: "compose-1",
				Proof:    &client.JudgeProof{Base: "base-0", ProposalDigest: "prop-c"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/discard":
			var req client.DiscardRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			fb.mu.Lock()
			fb.lastDiscard = req
			fb.mu.Unlock()
			_ = json.NewEncoder(w).Encode(client.DiscardResponse{Status: "discarded", BranchID: req.BranchID})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/observe":
			_ = json.NewEncoder(w).Encode(client.GateObserveResponse{
				ProvenanceSHA256: "prov-sha",
				TaintWatermark:   1,
				Data:             "observed",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/stage":
			var req client.GateStageRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			fb.mu.Lock()
			fb.lastStage = req
			fb.mu.Unlock()
			_ = json.NewEncoder(w).Encode(client.GateDraft{
				ID:            "draft-1",
				Seq:           3,
				BoxID:         req.BoxID,
				Connector:     req.Connector,
				Operation:     req.Operation,
				Target:        req.Target,
				SlotKey:       req.SlotKey,
				PayloadSHA256: "payload-sha",
				Status:        "staged",
				CreatedAt:     time.Now().UTC(),
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, fb
}

type testResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    string `json:"data"`
	} `json:"error"`
}

func decodeLines(t *testing.T, raw string) []testResponse {
	t.Helper()
	var out []testResponse
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r testResponse
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("decode response line %q: %v", line, err)
		}
		out = append(out, r)
	}
	return out
}

func runSession(t *testing.T, srv *Server, lines ...string) []testResponse {
	t.Helper()
	var out bytes.Buffer
	input := strings.Join(lines, "\n") + "\n"
	if err := srv.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	return decodeLines(t, out.String())
}

func callTool(t *testing.T, srv *Server, name string, args any) testResponse {
	t.Helper()
	argBytes, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	params := map[string]any{
		"name":      name,
		"arguments": json.RawMessage(argBytes),
	}
	paramsBytes, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	req := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":` + string(paramsBytes) + `}`
	resps := runSession(t, srv, req)
	if len(resps) != 1 {
		t.Fatalf("expected 1 response, got %d", len(resps))
	}
	return resps[0]
}

func decodeToolContent(t *testing.T, resp testResponse) (isError bool, text string) {
	t.Helper()
	if resp.Error != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", resp.Error)
	}
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(resp.Result, &res); err != nil {
		t.Fatalf("decode tool result: %v (raw=%s)", err, resp.Result)
	}
	if len(res.Content) != 1 || res.Content[0].Type != "text" {
		t.Fatalf("unexpected tool content: %+v", res.Content)
	}
	return res.IsError, res.Content[0].Text
}

func TestInitializePingToolsListAndNotifications(t *testing.T) {
	boled, _ := newFakeBoled(t)
	cli, err := client.New(client.Config{RemoteURL: boled.URL})
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Client: cli, Version: "0.1.2"}

	resps := runSession(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
	)
	if len(resps) != 3 {
		t.Fatalf("expected 3 responses (notifications ignored), got %d: %+v", len(resps), resps)
	}

	// initialize
	var initRes struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Tools map[string]any `json:"tools"`
		} `json:"capabilities"`
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(resps[0].Result, &initRes); err != nil {
		t.Fatalf("decode initialize: %v", err)
	}
	if initRes.ProtocolVersion != "2024-11-05" || initRes.Capabilities.Tools == nil ||
		initRes.ServerInfo.Name != "aion-sandbox-mcp" || initRes.ServerInfo.Version != "0.1.2" {
		t.Fatalf("unexpected initialize result: %+v", initRes)
	}
	if string(resps[0].ID) != "1" {
		t.Fatalf("unexpected initialize id: %s", resps[0].ID)
	}

	// ping
	if string(resps[1].ID) != "2" || resps[1].Error != nil || len(resps[1].Result) == 0 {
		t.Fatalf("unexpected ping response: %+v", resps[1])
	}

	// tools/list: strictly 13 proposal-only & read-only tools.
	var listRes struct {
		Tools []struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(resps[2].Result, &listRes); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	wantNames := []string{
		"bole_status", "bole_pending", "bole_log", "bole_branches", "bole_diff",
		"bole_verify", "bole_evolve", "bole_race", "bole_handoff", "bole_compose",
		"bole_discard", "bole_gate_observe", "bole_gate_stage",
	}
	if len(listRes.Tools) != len(wantNames) {
		t.Fatalf("expected exactly %d tools, got %d", len(wantNames), len(listRes.Tools))
	}
	got := map[string]bool{}
	for _, tool := range listRes.Tools {
		got[tool.Name] = true
		if tool.Description == "" || tool.InputSchema == nil {
			t.Fatalf("tool %q missing description or inputSchema", tool.Name)
		}
		lower := strings.ToLower(tool.Name)
		for _, forbidden := range []string{"collapse", "dispatch", "enroll", "schedule", "approval", "ring"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("forbidden privileged tool exposed: %q", tool.Name)
			}
		}
	}
	for _, want := range wantNames {
		if !got[want] {
			t.Fatalf("missing expected tool %q", want)
		}
	}

	// Default version fallback.
	defSrv := &Server{Client: cli}
	defResps := runSession(t, defSrv, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	var defInit struct {
		ServerInfo struct {
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(defResps[0].Result, &defInit); err != nil {
		t.Fatal(err)
	}
	if defInit.ServerInfo.Version != "0.1.2" {
		t.Fatalf("expected default version 0.1.2, got %q", defInit.ServerInfo.Version)
	}
}

func TestProtocolErrors(t *testing.T) {
	boled, _ := newFakeBoled(t)
	cli, err := client.New(client.Config{RemoteURL: boled.URL})
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Client: cli, Version: "0.1.2"}

	// Parse error (-32700) still returns a response with id null.
	resps := runSession(t, srv, `{"jsonrpc":"2.0","id":1,`)
	if len(resps) != 1 || resps[0].Error == nil || resps[0].Error.Code != -32700 {
		t.Fatalf("expected parse error -32700, got %+v", resps)
	}
	if string(resps[0].ID) != "null" {
		t.Fatalf("expected null id for parse error, got %s", resps[0].ID)
	}

	// Method not found (-32601).
	resps = runSession(t, srv, `{"jsonrpc":"2.0","id":2,"method":"bogus/method"}`)
	if len(resps) != 1 || resps[0].Error == nil || resps[0].Error.Code != -32601 {
		t.Fatalf("expected method not found -32601, got %+v", resps)
	}

	// Invalid params (-32602): missing params, unknown tool, missing required arg, wrong type.
	cases := []string{
		`{"jsonrpc":"2.0","id":3,"method":"tools/call"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"bole_pending","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"bole_diff","arguments":{"repoDir":"/repo","branchID":"good","maxBytes":-1}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"bole_pending","arguments":"not-an-object"}}`,
	}
	for _, c := range cases {
		resps = runSession(t, srv, c)
		if len(resps) != 1 || resps[0].Error == nil || resps[0].Error.Code != -32602 {
			t.Fatalf("case %s: expected -32602, got %+v", c, resps)
		}
	}

	// Tool runtime error surfaces as isError result, not JSON-RPC error.
	resp := callTool(t, srv, "bole_diff", map[string]any{"repoDir": "/repo", "branchID": "missing"})
	isErr, text := decodeToolContent(t, resp)
	if !isErr || !strings.Contains(text, "404") {
		t.Fatalf("expected isError 404 result, got isError=%v text=%q", isErr, text)
	}
}

func TestInvalidRequestEnvelopeNeverInvokesTools(t *testing.T) {
	var hits int
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{OS: "AionOS", Kernel: "Bole"})
	}))
	defer backend.Close()

	cli, err := client.New(client.Config{RemoteURL: backend.URL})
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Client: cli, Version: "0.1.2"}

	cases := []struct {
		line   string
		wantID string
	}{
		{`{"jsonrpc":"1.0","id":1,"method":"ping"}`, "1"},
		{`{"jsonrpc":"1.0","id":"abc","method":"ping"}`, `"abc"`},
		{`{"id":1,"method":"ping"}`, "1"},
		{`{"jsonrpc":"1.0","id":1,"method":"tools/call","params":{"name":"bole_status","arguments":{}}}`, "1"},
		{`{"jsonrpc":"1.0","method":"tools/call","params":{"name":"bole_status","arguments":{}}}`, "null"},
		{`{"id":1,"method":"tools/call","params":{"name":"bole_status","arguments":{}}}`, "1"},
		{`{"jsonrpc":"2.0","id":1,"method":""}`, "1"},
		{`{"jsonrpc":"2.0","id":1,"method":"   "}`, "1"},
		{`{"jsonrpc":"2.0","id":{},"method":"ping"}`, "null"},
		{`{"jsonrpc":"2.0","id":[],"method":"ping"}`, "null"},
		{`{"jsonrpc":"2.0","id":true,"method":"ping"}`, "null"},
		{`{"jsonrpc":"2.0","id":false,"method":"ping"}`, "null"},
		{`{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{"name":"bole_status","arguments":{}}}`, "null"},
		{`{"jsonrpc":"2.0","id":true,"method":"tools/call","params":{"name":"bole_status","arguments":{}}}`, "null"},
		{`{"jsonrpc":"2.0","id":[],"method":"tools/call","params":{"name":"bole_status","arguments":{}}}`, "null"},
		{`{"jsonrpc":"1.0","method":"ping"}`, "null"},
	}
	for _, tc := range cases {
		resps := runSession(t, srv, tc.line)
		if len(resps) != 1 {
			t.Fatalf("case %s: expected 1 response, got %d: %+v", tc.line, len(resps), resps)
		}
		r := resps[0]
		if r.Error == nil || r.Error.Code != -32600 {
			t.Fatalf("case %s: expected -32600 Invalid Request, got %+v", tc.line, r)
		}
		if string(r.ID) != tc.wantID {
			t.Fatalf("case %s: expected id %s, got %s", tc.line, tc.wantID, r.ID)
		}
	}
	if hits != 0 {
		t.Fatalf("invalid JSON-RPC envelopes invoked backend %d times", hits)
	}
}

func TestHandoffStepFailedPreservesReceipt(t *testing.T) {
	boled, _ := newFakeBoled(t)
	cli, err := client.New(client.Config{RemoteURL: boled.URL})
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Client: cli, Version: "0.1.2"}

	resp := callTool(t, srv, "bole_handoff", map[string]any{
		"repoDir": "/repo", "goalID": "goal-step-failed", "toAgent": "agent-b", "toClearance": 1,
		"command": "false",
	})
	isErr, text := decodeToolContent(t, resp)
	if !isErr {
		t.Fatalf("expected isError true for step_failed handoff, got text=%s", text)
	}
	for _, want := range []string{`"status":"step_failed"`, `"new_branch_id":"box-handoff-partial"`, "follow-up command failed"} {
		if !strings.Contains(text, want) {
			t.Fatalf("step_failed tool text missing %q: %s", want, text)
		}
	}
}

func TestToolCallsHappyPaths(t *testing.T) {
	boled, fb := newFakeBoled(t)
	cli, err := client.New(client.Config{RemoteURL: boled.URL})
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Client: cli, Version: "0.1.2"}

	// bole_status
	isErr, text := decodeToolContent(t, callTool(t, srv, "bole_status", map[string]any{}))
	if isErr || !strings.Contains(text, `"kernel":"Bole"`) {
		t.Fatalf("bole_status failed: isErr=%v text=%s", isErr, text)
	}

	// bole_pending / bole_log / bole_branches
	for _, tool := range []string{"bole_pending", "bole_log", "bole_branches"} {
		isErr, text = decodeToolContent(t, callTool(t, srv, tool, map[string]any{"repoDir": "/repo"}))
		if isErr || !strings.Contains(text, "r1") && !strings.Contains(text, "GOAL") {
			t.Fatalf("%s failed: isErr=%v text=%s", tool, isErr, text)
		}
	}

	// bole_diff (valid digest)
	isErr, text = decodeToolContent(t, callTool(t, srv, "bole_diff", map[string]any{
		"repoDir": "/repo", "branchID": "good", "maxBytes": 4096,
	}))
	if isErr || !strings.Contains(text, `"diff_digest":"`) || !strings.Contains(text, "src/a.go") {
		t.Fatalf("bole_diff failed: isErr=%v text=%s", isErr, text)
	}

	// bole_diff tampered digest must fail closed with isError true.
	isErr, text = decodeToolContent(t, callTool(t, srv, "bole_diff", map[string]any{
		"repoDir": "/repo", "branchID": "tampered",
	}))
	if !isErr || !strings.Contains(text, "digest") {
		t.Fatalf("expected tampered diff isError, got isErr=%v text=%s", isErr, text)
	}

	// bole_verify
	isErr, text = decodeToolContent(t, callTool(t, srv, "bole_verify", map[string]any{
		"repoDir": "/repo", "branchID": "b1",
	}))
	if isErr || !strings.Contains(text, `"status":"verified"`) {
		t.Fatalf("bole_verify failed: isErr=%v text=%s", isErr, text)
	}

	// bole_evolve (ring auto-resolved, default imageName dev-alpine, quota populated)
	isErr, text = decodeToolContent(t, callTool(t, srv, "bole_evolve", map[string]any{
		"repoDir":         "/repo",
		"command":         "echo hi",
		"objective":       "obj",
		"ruleCmd":         "go test ./...",
		"explicitNA":      false,
		"highRisk":        true,
		"protectedPaths":  []string{"Makefile"},
		"pinnedBasePaths": []string{"go.mod"},
		"allowedPrefixes": []string{"internal/"},
	}))
	if isErr || !strings.Contains(text, `"status":"verified"`) {
		t.Fatalf("bole_evolve failed: isErr=%v text=%s", isErr, text)
	}
	fb.mu.Lock()
	ev := fb.lastEvolve
	fb.mu.Unlock()
	if ev.RepoDir != "/repo" || ev.Command != "echo hi" || ev.ImageName != "dev-alpine" ||
		ev.Goal.IssuedByRing != "ring-auto" || !ev.Goal.HighRisk || ev.Goal.Objective != "obj" ||
		ev.Goal.Rules.Command != "go test ./..." || ev.Goal.Rules.ID != "mcp-evolve-rule" ||
		len(ev.Goal.Rules.ProtectedPaths) != 1 || len(ev.Goal.Rules.PinnedBasePaths) != 1 || len(ev.Goal.Rules.AllowedPrefixes) != 1 ||
		ev.Goal.Quota.MaxSteps != client.DefaultQuota().MaxSteps {
		t.Fatalf("unexpected evolve request: %+v", ev)
	}

	// bole_race with command+count (default count 2, default image)
	isErr, text = decodeToolContent(t, callTool(t, srv, "bole_race", map[string]any{
		"repoDir": "/repo", "command": "echo race", "ruleCmd": "true",
	}))
	if isErr || !strings.Contains(text, `"winner_branch_id":"b1"`) {
		t.Fatalf("bole_race command failed: isErr=%v text=%s", isErr, text)
	}
	fb.mu.Lock()
	race := fb.lastRace
	fb.mu.Unlock()
	if race.RepoDir != "/repo" || race.Race.Count != 2 || len(race.Race.Candidates) != 1 ||
		race.Race.Candidates[0].Command != "echo race" || race.Race.Candidates[0].ImageName != "dev-alpine" ||
		race.Race.Goal.IssuedByRing != "ring-auto" {
		t.Fatalf("unexpected race payload (single): %+v", race)
	}

	// bole_race with explicit commands list
	isErr, text = decodeToolContent(t, callTool(t, srv, "bole_race", map[string]any{
		"repoDir": "/repo", "commands": []string{"echo a", "echo b"}, "keepAllSurvivors": true, "freezeWinner": true,
	}))
	if isErr || !strings.Contains(text, `"winner_branch_id":"b1"`) {
		t.Fatalf("bole_race commands failed: isErr=%v text=%s", isErr, text)
	}
	fb.mu.Lock()
	race = fb.lastRace
	fb.mu.Unlock()
	if len(race.Race.Candidates) != 2 || race.Race.Count != 0 || !race.Race.KeepAllSurvivors || !race.Race.FreezeWinner {
		t.Fatalf("unexpected race payload (multi): %+v", race)
	}

	// bole_handoff
	isErr, text = decodeToolContent(t, callTool(t, srv, "bole_handoff", map[string]any{
		"repoDir": "/repo", "goalID": "goal-1", "toAgent": "agent-b", "toClearance": 2,
		"fromAgent": "agent-a", "newBranchID": "box-h", "imageName": "dev-alpine", "command": "echo next",
	}))
	if isErr || !strings.Contains(text, `"status":"verified"`) {
		t.Fatalf("bole_handoff failed: isErr=%v text=%s", isErr, text)
	}
	fb.mu.Lock()
	ho := fb.lastHandoff
	fb.mu.Unlock()
	if ho.GoalID != "goal-1" || ho.ToAgent != "agent-b" || ho.ToClearance != 2 || ho.FromAgent != "agent-a" ||
		ho.NewBranchID != "box-h" || ho.ImageName != "dev-alpine" || ho.Command != "echo next" {
		t.Fatalf("unexpected handoff request: %+v", ho)
	}

	// bole_compose
	isErr, text = decodeToolContent(t, callTool(t, srv, "bole_compose", map[string]any{
		"repoDir": "/repo", "branch1": "b1", "branch2": "b2", "mergedBranchID": "m1",
		"readSet1": []string{"a"}, "readSet2": []string{"b"},
	}))
	if isErr || !strings.Contains(text, `"branch_id":"compose-1"`) {
		t.Fatalf("bole_compose failed: isErr=%v text=%s", isErr, text)
	}
	fb.mu.Lock()
	comp := fb.lastCompose
	fb.mu.Unlock()
	if comp.Branch1 != "b1" || comp.Branch2 != "b2" || comp.MergedBranchID != "m1" ||
		comp.ReadSet1 == nil || (*comp.ReadSet1)[0] != "a" || comp.ReadSet2 == nil || (*comp.ReadSet2)[0] != "b" {
		t.Fatalf("unexpected compose request: %+v", comp)
	}

	// bole_discard
	isErr, text = decodeToolContent(t, callTool(t, srv, "bole_discard", map[string]any{
		"repoDir": "/repo", "branchID": "b1", "reason": "nope",
	}))
	if isErr || !strings.Contains(text, `"status":"discarded"`) {
		t.Fatalf("bole_discard failed: isErr=%v text=%s", isErr, text)
	}
	fb.mu.Lock()
	disc := fb.lastDiscard
	fb.mu.Unlock()
	if disc.BranchID != "b1" || disc.Reason != "nope" {
		t.Fatalf("unexpected discard request: %+v", disc)
	}

	// bole_gate_observe
	isErr, text = decodeToolContent(t, callTool(t, srv, "bole_gate_observe", map[string]any{
		"repoDir": "/repo", "boxID": "box-1", "connector": "email", "target": "a@example.com",
	}))
	if isErr || !strings.Contains(text, `"provenance_sha256":"prov-sha"`) {
		t.Fatalf("bole_gate_observe failed: isErr=%v text=%s", isErr, text)
	}

	// bole_gate_stage
	isErr, text = decodeToolContent(t, callTool(t, srv, "bole_gate_stage", map[string]any{
		"repoDir": "/repo", "boxID": "box-1", "connector": "email", "operation": "send",
		"target": "a@example.com", "slotKey": "slot-1", "payload": map[string]any{"subject": "hi"},
	}))
	if isErr || !strings.Contains(text, `"id":"draft-1"`) {
		t.Fatalf("bole_gate_stage failed: isErr=%v text=%s", isErr, text)
	}
	fb.mu.Lock()
	stage := fb.lastStage
	fb.mu.Unlock()
	if stage.BoxID != "box-1" || stage.Connector != "email" || stage.Operation != "send" ||
		stage.Target != "a@example.com" || stage.SlotKey != "slot-1" ||
		!strings.Contains(string(stage.Payload), `"subject":"hi"`) {
		t.Fatalf("unexpected gate stage request: %+v", stage)
	}
}

func TestToolArgumentValidation(t *testing.T) {
	boled, _ := newFakeBoled(t)
	cli, err := client.New(client.Config{RemoteURL: boled.URL})
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Client: cli, Version: "0.1.2"}

	// Missing required / invalid arguments must map to JSON-RPC -32602.
	badCalls := []struct {
		name string
		args map[string]any
	}{
		{"bole_pending", map[string]any{}},
		{"bole_log", map[string]any{}},
		{"bole_branches", map[string]any{}},
		{"bole_diff", map[string]any{"repoDir": "/repo"}},
		{"bole_diff", map[string]any{"repoDir": "/repo", "branchID": "good", "maxBytes": -5}},
		{"bole_verify", map[string]any{"repoDir": "/repo"}},
		{"bole_evolve", map[string]any{"repoDir": "/repo"}},
		{"bole_evolve", map[string]any{"command": "true"}},
		{"bole_race", map[string]any{"repoDir": "/repo"}},
		{"bole_race", map[string]any{"repoDir": "/repo", "command": "true", "commands": []string{"a"}}},
		{"bole_race", map[string]any{"repoDir": "/repo", "command": "true", "count": 0}},
		{"bole_race", map[string]any{"repoDir": "/repo", "command": "true", "count": 9}},
		{"bole_race", map[string]any{"repoDir": "/repo", "commands": []string{" "}}},
		{"bole_handoff", map[string]any{"repoDir": "/repo", "goalID": "g", "toAgent": "a"}},
		{"bole_handoff", map[string]any{"repoDir": "/repo", "goalID": "g", "toAgent": "a", "toClearance": -1}},
		{"bole_handoff", map[string]any{"repoDir": "/repo", "goalID": "g", "toClearance": 0}},
		{"bole_compose", map[string]any{"repoDir": "/repo", "branch1": "b1"}},
		{"bole_discard", map[string]any{"repoDir": "/repo"}},
		{"bole_gate_observe", map[string]any{"repoDir": "/repo", "boxID": "b", "connector": "c"}},
		{"bole_gate_stage", map[string]any{"repoDir": "/repo", "boxID": "b", "connector": "c", "operation": "o", "target": "t"}},
		{"bole_gate_stage", map[string]any{"repoDir": "/repo", "boxID": "b", "connector": "c", "operation": "o", "target": "t", "payload": nil}},
	}
	for _, tc := range badCalls {
		resp := callTool(t, srv, tc.name, tc.args)
		if resp.Error == nil || resp.Error.Code != -32602 {
			t.Fatalf("tool %s args %+v: expected -32602, got %+v", tc.name, tc.args, resp)
		}
	}

	// Valid JSON scalar/string payload is accepted.
	resp := callTool(t, srv, "bole_gate_stage", map[string]any{
		"repoDir": "/repo", "boxID": "b", "connector": "c", "operation": "o", "target": "t", "payload": "hello",
	})
	if isErr, text := decodeToolContent(t, resp); isErr {
		t.Fatalf("expected string payload accepted, got isError: %s", text)
	}
}
