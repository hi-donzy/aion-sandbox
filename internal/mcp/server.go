// Package mcp implements a pure-stdlib newline-delimited JSON-RPC 2.0 stdio
// MCP bridge exposing strictly proposal-only and read-only boled tools.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/hi-donzy/aion-sandbox/internal/client"
)

const (
	protocolVersion = "2024-11-05"
	defaultVersion  = "0.1.1"
	serverName      = "aion-sandbox-mcp"

	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
)

// Server serves the MCP JSON-RPC 2.0 protocol over newline-delimited stdio.
type Server struct {
	Client  *client.Client
	Version string
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data,omitempty"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolCallResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

type toolDef struct {
	Name        string
	Description string
	InputSchema map[string]any
	Handler     func(ctx context.Context, rawArgs json.RawMessage) (any, error)
}

// paramError marks invalid MCP tool arguments (mapped to JSON-RPC -32602).
type paramError struct {
	msg string
}

func (e *paramError) Error() string { return e.msg }

func badParams(format string, args ...any) error {
	return &paramError{msg: fmt.Sprintf(format, args...)}
}

func (s *Server) version() string {
	if v := strings.TrimSpace(s.Version); v != "" {
		return v
	}
	return defaultVersion
}

// ServeStdio reads newline-delimited JSON-RPC messages from in and writes
// responses to out until in reaches EOF or ctx is cancelled.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	if s.Client == nil {
		return errors.New("mcp: client is required")
	}
	if in == nil {
		return errors.New("mcp: input reader is required")
	}
	if out == nil {
		return errors.New("mcp: output writer is required")
	}

	type readResult struct {
		line []byte
		err  error
	}
	lines := make(chan readResult)
	go func() {
		r := bufio.NewReader(in)
		for {
			line, err := r.ReadBytes('\n')
			if len(line) > 0 {
				select {
				case lines <- readResult{line: line}:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				select {
				case lines <- readResult{err: err}:
				case <-ctx.Done():
					return
				}
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		case res := <-lines:
			if len(bytes.TrimSpace(res.line)) > 0 {
				if err := s.handleLine(ctx, res.line, out); err != nil {
					return err
				}
			}
			if res.err != nil {
				if errors.Is(res.err, io.EOF) {
					return nil
				}
				return res.err
			}
		}
	}
}

func (s *Server) handleLine(ctx context.Context, line []byte, out io.Writer) error {
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      nil,
			Error:   &rpcError{Code: codeParseError, Message: "Parse error"},
		})
	}

	if reason := validateEnvelope(req); reason != "" {
		respID := req.ID
		if !isValidRPCID(respID) {
			respID = nil
		}
		return writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      respID,
			Error:   &rpcError{Code: codeInvalidRequest, Message: "Invalid Request", Data: reason},
		})
	}

	// Notifications (missing or null id) never receive a response.
	if isNotificationID(req.ID) {
		return nil
	}

	switch req.Method {
	case "initialize":
		return writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    serverName,
					"version": s.version(),
				},
			},
		})
	case "ping":
		return writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		})
	case "tools/list":
		return writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.toolList()},
		})
	case "tools/call":
		return s.handleToolsCall(ctx, req, out)
	default:
		return writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: codeMethodNotFound, Message: "Method not found"},
		})
	}
}

func isNotificationID(id json.RawMessage) bool {
	trimmed := bytes.TrimSpace(id)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

func isValidRPCID(id json.RawMessage) bool {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	if trimmed[0] == '"' {
		return true
	}
	var num json.Number
	return json.Unmarshal(trimmed, &num) == nil
}

func validateEnvelope(req rpcRequest) string {
	if req.JSONRPC != "2.0" {
		return `jsonrpc must be "2.0"`
	}
	if strings.TrimSpace(req.Method) == "" {
		return "method is required"
	}
	if !isValidRPCID(req.ID) {
		return "id must be a string, number, or null"
	}
	return ""
}

func (s *Server) handleToolsCall(ctx context.Context, req rpcRequest, out io.Writer) error {
	var params toolCallParams
	if len(bytes.TrimSpace(req.Params)) == 0 {
		return writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: codeInvalidParams, Message: "Invalid params", Data: "params are required"},
		})
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: codeInvalidParams, Message: "Invalid params", Data: "invalid params: " + err.Error()},
		})
	}
	name := strings.TrimSpace(params.Name)
	if name == "" {
		return writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: codeInvalidParams, Message: "Invalid params", Data: "tool name is required"},
		})
	}

	var def *toolDef
	for _, t := range s.tools() {
		if t.Name == name {
			tool := t
			def = &tool
			break
		}
	}
	if def == nil {
		return writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: codeInvalidParams, Message: "Invalid params", Data: fmt.Sprintf("unknown tool %q", name)},
		})
	}

	result, err := def.Handler(ctx, params.Arguments)
	if err != nil {
		var pe *paramError
		if errors.As(err, &pe) {
			return writeResponse(out, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: codeInvalidParams, Message: "Invalid params", Data: pe.Error()},
			})
		}
		text := err.Error()
		if partial, ok := result.(string); ok && strings.TrimSpace(partial) != "" {
			text = partial + "\n" + text
		}
		return writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: toolCallResult{
				Content: []toolContent{{Type: "text", Text: text}},
				IsError: true,
			},
		})
	}

	payload, err := json.Marshal(result)
	if err != nil {
		return writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: toolCallResult{
				Content: []toolContent{{Type: "text", Text: fmt.Sprintf("encode tool result: %v", err)}},
				IsError: true,
			},
		})
	}
	return writeResponse(out, rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: toolCallResult{
			Content: []toolContent{{Type: "text", Text: string(payload)}},
		},
	})
}

func writeResponse(out io.Writer, resp rpcResponse) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("mcp: marshal response: %w", err)
	}
	data = append(data, '\n')
	if _, err := out.Write(data); err != nil {
		return fmt.Errorf("mcp: write response: %w", err)
	}
	return nil
}

func (s *Server) toolList() []map[string]any {
	defs := s.tools()
	list := make([]map[string]any, 0, len(defs))
	for _, d := range defs {
		list = append(list, map[string]any{
			"name":        d.Name,
			"description": d.Description,
			"inputSchema": d.InputSchema,
		})
	}
	return list
}

func (s *Server) tools() []toolDef {
	return []toolDef{
		{
			Name:        "bole_status",
			Description: "Read boled architecture, kernel, judge mode, and base state.",
			InputSchema: objSchema(map[string]any{}),
			Handler:     s.toolStatus,
		},
		{
			Name:        "bole_pending",
			Description: "List pending verified candidate branches and Point-A obligations.",
			InputSchema: objSchema(map[string]any{
				"repoDir": strProp("Target repository directory on boled."),
			}, "repoDir"),
			Handler: s.toolPending,
		},
		{
			Name:        "bole_log",
			Description: "Read the immutable COMMITTED / SCAR ledger log.",
			InputSchema: objSchema(map[string]any{
				"repoDir": strProp("Target repository directory on boled."),
			}, "repoDir"),
			Handler: s.toolLog,
		},
		{
			Name:        "bole_branches",
			Description: "List live and recent branch execution phases.",
			InputSchema: objSchema(map[string]any{
				"repoDir": strProp("Target repository directory on boled."),
			}, "repoDir"),
			Handler: s.toolBranches,
		},
		{
			Name:        "bole_diff",
			Description: "Fetch a digest-verified unified diff for a pending branch (fails closed on digest mismatch).",
			InputSchema: objSchema(map[string]any{
				"repoDir":  strProp("Target repository directory on boled."),
				"branchID": strProp("Pending candidate branch ID."),
				"maxBytes": intProp("Optional maximum diff bytes to return (>= 0)."),
			}, "repoDir", "branchID"),
			Handler: s.toolDiff,
		},
		{
			Name:        "bole_verify",
			Description: "Re-verify a pending candidate branch through clean-room Judge.",
			InputSchema: objSchema(map[string]any{
				"repoDir":  strProp("Target repository directory on boled."),
				"branchID": strProp("Candidate branch ID to re-verify."),
			}, "repoDir", "branchID"),
			Handler: s.toolVerify,
		},
		{
			Name:        "bole_evolve",
			Description: "Propose a sandboxed candidate run via /v2/evolve (never seals or collapses).",
			InputSchema: objSchema(map[string]any{
				"repoDir":         strProp("Target repository directory on boled."),
				"command":         strProp("Agent command to execute inside the sandbox."),
				"ringID":          strProp("Optional enrolled Ring ID (auto-resolved when omitted)."),
				"branchID":        strProp("Optional candidate branch ID."),
				"imageName":       strProp("Optional sandbox image name (default dev-alpine)."),
				"objective":       strProp("Optional goal objective description."),
				"ruleCmd":         strProp("Clean-room Judge verification command."),
				"explicitNA":      boolProp("Mark the rule suite as explicitly N/A."),
				"highRisk":        boolProp("Mark the goal as high risk."),
				"protectedPaths":  strArrayProp("Protected paths that the proposal may not modify."),
				"pinnedBasePaths": strArrayProp("Base-pinned paths that the proposal may not modify."),
				"allowedPrefixes": strArrayProp("Allowed write path prefixes."),
			}, "repoDir", "command"),
			Handler: s.toolEvolve,
		},
		{
			Name:        "bole_race",
			Description: "Propose N competing candidate branches in parallel via /v2/race (never seals or collapses).",
			InputSchema: objSchema(map[string]any{
				"repoDir":          strProp("Target repository directory on boled."),
				"commands":         strArrayProp("Explicit list of competing candidate commands."),
				"command":          strProp("Single command replicated across count branches."),
				"count":            intProp("Number of parallel branches (1..8, default 2) when using command."),
				"ringID":           strProp("Optional enrolled Ring ID (auto-resolved when omitted)."),
				"imageName":        strProp("Optional sandbox image name (default dev-alpine)."),
				"objective":        strProp("Optional goal objective description."),
				"ruleCmd":          strProp("Clean-room Judge verification command."),
				"explicitNA":       boolProp("Mark the rule suite as explicitly N/A."),
				"highRisk":         boolProp("Mark the goal as high risk."),
				"keepAllSurvivors": boolProp("Keep all clean-room survivors for Human Judge comparison."),
				"freezeWinner":     boolProp("Freeze surviving boxes immediately."),
				"protectedPaths":   strArrayProp("Protected paths that proposals may not modify."),
				"pinnedBasePaths":  strArrayProp("Base-pinned paths that proposals may not modify."),
				"allowedPrefixes":  strArrayProp("Allowed write path prefixes."),
			}, "repoDir"),
			Handler: s.toolRace,
		},
		{
			Name:        "bole_handoff",
			Description: "Hand a goal off to another agent via /v2/handoff.",
			InputSchema: objSchema(map[string]any{
				"repoDir":     strProp("Target repository directory on boled."),
				"goalID":      strProp("Goal ID being handed off."),
				"toAgent":     strProp("Receiving agent name."),
				"toClearance": intProp("Clearance level granted to the receiving agent (>= 0)."),
				"fromAgent":   strProp("Optional sending agent name."),
				"newBranchID": strProp("Optional new candidate branch ID."),
				"imageName":   strProp("Optional sandbox image name."),
				"command":     strProp("Optional command for the receiving agent."),
			}, "repoDir", "goalID", "toAgent", "toClearance"),
			Handler: s.toolHandoff,
		},
		{
			Name:        "bole_compose",
			Description: "Merge two orthogonal verified candidate branches via /v2/compose.",
			InputSchema: objSchema(map[string]any{
				"repoDir":        strProp("Target repository directory on boled."),
				"branch1":        strProp("First verified candidate branch ID."),
				"branch2":        strProp("Second verified candidate branch ID."),
				"mergedBranchID": strProp("Optional merged branch ID."),
				"readSet1":       strArrayProp("Optional read set for branch 1."),
				"readSet2":       strArrayProp("Optional read set for branch 2."),
			}, "repoDir", "branch1", "branch2"),
			Handler: s.toolCompose,
		},
		{
			Name:        "bole_discard",
			Description: "Discard a pending candidate branch and record a Scar.",
			InputSchema: objSchema(map[string]any{
				"repoDir":  strProp("Target repository directory on boled."),
				"branchID": strProp("Pending candidate branch ID to discard."),
				"reason":   strProp("Optional Scar reason."),
			}, "repoDir", "branchID"),
			Handler: s.toolDiscard,
		},
		{
			Name:        "bole_gate_observe",
			Description: "Observe tainted connector data with provenance via /v2/gate/observe.",
			InputSchema: objSchema(map[string]any{
				"repoDir":   strProp("Target repository directory on boled."),
				"boxID":     strProp("Box / branch ID performing the observation."),
				"connector": strProp("Zero-key gate connector name."),
				"target":    strProp("Zero-key gate target."),
			}, "repoDir", "boxID", "connector", "target"),
			Handler: s.toolGateObserve,
		},
		{
			Name:        "bole_gate_stage",
			Description: "Stage a gated outbox draft via /v2/gate/stage.",
			InputSchema: objSchema(map[string]any{
				"repoDir":   strProp("Target repository directory on boled."),
				"boxID":     strProp("Box / branch ID staging the draft."),
				"connector": strProp("Gate connector name."),
				"operation": strProp("Gate operation name."),
				"target":    strProp("Gate operation target."),
				"slotKey":   strProp("Optional idempotency slot key."),
				"payload":   map[string]any{"description": "Non-empty, non-null JSON payload."},
			}, "repoDir", "boxID", "connector", "operation", "target", "payload"),
			Handler: s.toolGateStage,
		},
	}
}

func objSchema(props map[string]any, required ...string) map[string]any {
	schema := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func intProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func strArrayProp(desc string) map[string]any {
	return map[string]any{
		"type":        "array",
		"items":       map[string]any{"type": "string"},
		"description": desc,
	}
}

func decodeArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return badParams("invalid arguments: %v", err)
	}
	return nil
}

func requireArg(name, value string) error {
	if strings.TrimSpace(value) == "" {
		return badParams("missing required argument %q", name)
	}
	return nil
}

func resolveRingID(ctx context.Context, cli *client.Client, explicit string) (string, error) {
	if id := strings.TrimSpace(explicit); id != "" {
		return id, nil
	}
	rings, err := cli.ListRings(ctx)
	if err != nil {
		return "", fmt.Errorf("list enrolled rings: %w", err)
	}
	switch len(rings) {
	case 0:
		return "", errors.New("no Rings enrolled on boled; enroll a Ring or pass ringID")
	case 1:
		return rings[0].RingID, nil
	default:
		ids := make([]string, 0, len(rings))
		for _, r := range rings {
			ids = append(ids, r.RingID)
		}
		return "", fmt.Errorf("multiple Rings enrolled (%s); pass ringID", strings.Join(ids, ", "))
	}
}

func (s *Server) toolStatus(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	return s.Client.Architecture(ctx)
}

type repoArgs struct {
	RepoDir string `json:"repoDir"`
}

func (s *Server) toolPending(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args repoArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if err := requireArg("repoDir", args.RepoDir); err != nil {
		return nil, err
	}
	return s.Client.Pending(ctx, strings.TrimSpace(args.RepoDir))
}

func (s *Server) toolLog(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args repoArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if err := requireArg("repoDir", args.RepoDir); err != nil {
		return nil, err
	}
	return s.Client.Log(ctx, strings.TrimSpace(args.RepoDir))
}

func (s *Server) toolBranches(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args repoArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if err := requireArg("repoDir", args.RepoDir); err != nil {
		return nil, err
	}
	return s.Client.Branches(ctx, strings.TrimSpace(args.RepoDir))
}

type diffArgs struct {
	RepoDir  string `json:"repoDir"`
	BranchID string `json:"branchID"`
	MaxBytes int    `json:"maxBytes"`
}

func (s *Server) toolDiff(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args diffArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if err := requireArg("repoDir", args.RepoDir); err != nil {
		return nil, err
	}
	if err := requireArg("branchID", args.BranchID); err != nil {
		return nil, err
	}
	if args.MaxBytes < 0 {
		return nil, badParams("maxBytes must be >= 0")
	}
	resp, err := s.Client.Diff(ctx, strings.TrimSpace(args.RepoDir), strings.TrimSpace(args.BranchID), args.MaxBytes)
	if err != nil {
		return nil, err
	}
	if err := client.VerifyDiffDigest(resp); err != nil {
		return nil, fmt.Errorf("diff digest verification failed: %w", err)
	}
	return resp, nil
}

type verifyArgs struct {
	RepoDir  string `json:"repoDir"`
	BranchID string `json:"branchID"`
}

func (s *Server) toolVerify(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args verifyArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if err := requireArg("repoDir", args.RepoDir); err != nil {
		return nil, err
	}
	if err := requireArg("branchID", args.BranchID); err != nil {
		return nil, err
	}
	return s.Client.Verify(ctx, client.VerifyRequest{
		RepoDir:  strings.TrimSpace(args.RepoDir),
		BranchID: strings.TrimSpace(args.BranchID),
	})
}

type evolveArgs struct {
	RepoDir         string   `json:"repoDir"`
	Command         string   `json:"command"`
	RingID          string   `json:"ringID"`
	BranchID        string   `json:"branchID"`
	ImageName       string   `json:"imageName"`
	Objective       string   `json:"objective"`
	RuleCmd         string   `json:"ruleCmd"`
	ExplicitNA      bool     `json:"explicitNA"`
	HighRisk        bool     `json:"highRisk"`
	ProtectedPaths  []string `json:"protectedPaths"`
	PinnedBasePaths []string `json:"pinnedBasePaths"`
	AllowedPrefixes []string `json:"allowedPrefixes"`
}

func (s *Server) toolEvolve(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args evolveArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if err := requireArg("repoDir", args.RepoDir); err != nil {
		return nil, err
	}
	if err := requireArg("command", args.Command); err != nil {
		return nil, err
	}
	ringID, err := resolveRingID(ctx, s.Client, args.RingID)
	if err != nil {
		return nil, err
	}
	imageName := strings.TrimSpace(args.ImageName)
	if imageName == "" {
		imageName = "dev-alpine"
	}
	objective := strings.TrimSpace(args.Objective)
	if objective == "" {
		objective = "aion-sandbox MCP evolve"
	}
	return s.Client.Evolve(ctx, client.EvolveRequest{
		RepoDir:   strings.TrimSpace(args.RepoDir),
		BranchID:  strings.TrimSpace(args.BranchID),
		ImageName: imageName,
		Command:   strings.TrimSpace(args.Command),
		Goal: client.Goal{
			Objective: objective,
			Rules: client.RuleSuite{
				ID:              "mcp-evolve-rule",
				Command:         args.RuleCmd,
				ExplicitNA:      args.ExplicitNA,
				ProtectedPaths:  args.ProtectedPaths,
				PinnedBasePaths: args.PinnedBasePaths,
				AllowedPrefixes: args.AllowedPrefixes,
			},
			HighRisk:     args.HighRisk,
			Quota:        client.DefaultQuota(),
			IssuedByRing: ringID,
			IssuedAt:     time.Now().UTC(),
		},
	})
}

type raceArgs struct {
	RepoDir          string   `json:"repoDir"`
	Commands         []string `json:"commands"`
	Command          string   `json:"command"`
	Count            *int     `json:"count"`
	RingID           string   `json:"ringID"`
	ImageName        string   `json:"imageName"`
	Objective        string   `json:"objective"`
	RuleCmd          string   `json:"ruleCmd"`
	ExplicitNA       bool     `json:"explicitNA"`
	HighRisk         bool     `json:"highRisk"`
	KeepAllSurvivors bool     `json:"keepAllSurvivors"`
	FreezeWinner     bool     `json:"freezeWinner"`
	ProtectedPaths   []string `json:"protectedPaths"`
	PinnedBasePaths  []string `json:"pinnedBasePaths"`
	AllowedPrefixes  []string `json:"allowedPrefixes"`
}

func (s *Server) toolRace(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args raceArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if err := requireArg("repoDir", args.RepoDir); err != nil {
		return nil, err
	}
	imageName := strings.TrimSpace(args.ImageName)
	if imageName == "" {
		imageName = "dev-alpine"
	}
	objective := strings.TrimSpace(args.Objective)
	if objective == "" {
		objective = "aion-sandbox MCP race"
	}

	var candidates []client.RaceCandidate
	var reqCount int
	if len(args.Commands) > 0 {
		if strings.TrimSpace(args.Command) != "" {
			return nil, badParams("use either commands or command+count, not both")
		}
		for i, cmd := range args.Commands {
			cmd = strings.TrimSpace(cmd)
			if cmd == "" {
				return nil, badParams("commands[%d] must not be empty", i)
			}
			candidates = append(candidates, client.RaceCandidate{
				ImageName: imageName,
				Command:   cmd,
			})
		}
	} else {
		cmd := strings.TrimSpace(args.Command)
		if cmd == "" {
			return nil, badParams("missing required argument %q or %q", "command", "commands")
		}
		count := 2
		if args.Count != nil {
			count = *args.Count
		}
		if count < 1 || count > 8 {
			return nil, badParams("count must be between 1 and 8")
		}
		candidates = []client.RaceCandidate{{
			ImageName: imageName,
			Command:   cmd,
		}}
		reqCount = count
	}

	ringID, err := resolveRingID(ctx, s.Client, args.RingID)
	if err != nil {
		return nil, err
	}
	return s.Client.Race(ctx, client.RaceAPIPayload{
		RepoDir: strings.TrimSpace(args.RepoDir),
		Race: client.RaceRequest{
			Goal: client.Goal{
				Objective: objective,
				Rules: client.RuleSuite{
					ID:              "mcp-race-rule",
					Command:         args.RuleCmd,
					ExplicitNA:      args.ExplicitNA,
					ProtectedPaths:  args.ProtectedPaths,
					PinnedBasePaths: args.PinnedBasePaths,
					AllowedPrefixes: args.AllowedPrefixes,
				},
				HighRisk:     args.HighRisk,
				Quota:        client.DefaultQuota(),
				IssuedByRing: ringID,
				IssuedAt:     time.Now().UTC(),
			},
			Candidates:       candidates,
			Count:            reqCount,
			KeepAllSurvivors: args.KeepAllSurvivors,
			FreezeWinner:     args.FreezeWinner,
		},
	})
}

type handoffArgs struct {
	RepoDir     string `json:"repoDir"`
	GoalID      string `json:"goalID"`
	FromAgent   string `json:"fromAgent"`
	ToAgent     string `json:"toAgent"`
	ToClearance *int   `json:"toClearance"`
	NewBranchID string `json:"newBranchID"`
	ImageName   string `json:"imageName"`
	Command     string `json:"command"`
}

func (s *Server) toolHandoff(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args handoffArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if err := requireArg("repoDir", args.RepoDir); err != nil {
		return nil, err
	}
	if err := requireArg("goalID", args.GoalID); err != nil {
		return nil, err
	}
	if err := requireArg("toAgent", args.ToAgent); err != nil {
		return nil, err
	}
	if args.ToClearance == nil {
		return nil, badParams("missing required argument %q", "toClearance")
	}
	if *args.ToClearance < 0 {
		return nil, badParams("toClearance must be >= 0")
	}
	resp, err := s.Client.Handoff(ctx, client.HandoffRequest{
		RepoDir:     strings.TrimSpace(args.RepoDir),
		GoalID:      strings.TrimSpace(args.GoalID),
		FromAgent:   strings.TrimSpace(args.FromAgent),
		ToAgent:     strings.TrimSpace(args.ToAgent),
		ToClearance: *args.ToClearance,
		NewBranchID: strings.TrimSpace(args.NewBranchID),
		ImageName:   strings.TrimSpace(args.ImageName),
		Command:     strings.TrimSpace(args.Command),
	})
	if resp != nil && err != nil {
		raw, marshalErr := json.Marshal(resp)
		if marshalErr != nil {
			return nil, err
		}
		return string(raw), err
	}
	return resp, err
}

type composeArgs struct {
	RepoDir        string    `json:"repoDir"`
	Branch1        string    `json:"branch1"`
	Branch2        string    `json:"branch2"`
	MergedBranchID string    `json:"mergedBranchID"`
	ReadSet1       *[]string `json:"readSet1"`
	ReadSet2       *[]string `json:"readSet2"`
}

func (s *Server) toolCompose(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args composeArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if err := requireArg("repoDir", args.RepoDir); err != nil {
		return nil, err
	}
	if err := requireArg("branch1", args.Branch1); err != nil {
		return nil, err
	}
	if err := requireArg("branch2", args.Branch2); err != nil {
		return nil, err
	}
	return s.Client.Compose(ctx, client.ComposeRequest{
		RepoDir:        strings.TrimSpace(args.RepoDir),
		Branch1:        strings.TrimSpace(args.Branch1),
		Branch2:        strings.TrimSpace(args.Branch2),
		MergedBranchID: strings.TrimSpace(args.MergedBranchID),
		ReadSet1:       args.ReadSet1,
		ReadSet2:       args.ReadSet2,
	})
}

type discardArgs struct {
	RepoDir  string `json:"repoDir"`
	BranchID string `json:"branchID"`
	Reason   string `json:"reason"`
}

func (s *Server) toolDiscard(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args discardArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if err := requireArg("repoDir", args.RepoDir); err != nil {
		return nil, err
	}
	if err := requireArg("branchID", args.BranchID); err != nil {
		return nil, err
	}
	return s.Client.Discard(ctx, client.DiscardRequest{
		RepoDir:  strings.TrimSpace(args.RepoDir),
		BranchID: strings.TrimSpace(args.BranchID),
		Reason:   args.Reason,
	})
}

type gateObserveArgs struct {
	RepoDir   string `json:"repoDir"`
	BoxID     string `json:"boxID"`
	Connector string `json:"connector"`
	Target    string `json:"target"`
}

func (s *Server) toolGateObserve(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args gateObserveArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if err := requireArg("repoDir", args.RepoDir); err != nil {
		return nil, err
	}
	if err := requireArg("boxID", args.BoxID); err != nil {
		return nil, err
	}
	if err := requireArg("connector", args.Connector); err != nil {
		return nil, err
	}
	if err := requireArg("target", args.Target); err != nil {
		return nil, err
	}
	return s.Client.GateObserve(ctx, client.GateObserveRequest{
		RepoDir:   strings.TrimSpace(args.RepoDir),
		BoxID:     strings.TrimSpace(args.BoxID),
		Connector: strings.TrimSpace(args.Connector),
		Target:    strings.TrimSpace(args.Target),
	})
}

type gateStageArgs struct {
	RepoDir   string          `json:"repoDir"`
	BoxID     string          `json:"boxID"`
	Connector string          `json:"connector"`
	Operation string          `json:"operation"`
	Target    string          `json:"target"`
	SlotKey   string          `json:"slotKey"`
	Payload   json.RawMessage `json:"payload"`
}

func (s *Server) toolGateStage(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args gateStageArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if err := requireArg("repoDir", args.RepoDir); err != nil {
		return nil, err
	}
	if err := requireArg("boxID", args.BoxID); err != nil {
		return nil, err
	}
	if err := requireArg("connector", args.Connector); err != nil {
		return nil, err
	}
	if err := requireArg("operation", args.Operation); err != nil {
		return nil, err
	}
	if err := requireArg("target", args.Target); err != nil {
		return nil, err
	}
	payload := bytes.TrimSpace(args.Payload)
	if len(payload) == 0 {
		return nil, badParams("missing required argument %q", "payload")
	}
	if bytes.Equal(payload, []byte("null")) {
		return nil, badParams("payload must be a non-null JSON value")
	}
	if !json.Valid(payload) {
		return nil, badParams("payload must be valid JSON")
	}
	return s.Client.GateStage(ctx, client.GateStageRequest{
		RepoDir:   strings.TrimSpace(args.RepoDir),
		BoxID:     strings.TrimSpace(args.BoxID),
		Connector: strings.TrimSpace(args.Connector),
		Operation: strings.TrimSpace(args.Operation),
		Target:    strings.TrimSpace(args.Target),
		SlotKey:   strings.TrimSpace(args.SlotKey),
		Payload:   json.RawMessage(payload),
	})
}
