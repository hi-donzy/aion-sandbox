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

func TestCLIMCPPrintSnippets(t *testing.T) {
	env := map[string]string{
		"BOLE_REMOTE":     "https://boled.example:49983",
		"BOLE_CA_CERT":    `/etc/boled/ca.crt`,
		"BOLE_TOKEN_FILE": `/etc/boled/agent.token`,
		"BOLE_TOKEN":      "super-secret-raw-token-value",
	}
	getenv := func(k string) string { return env[k] }

	// Codex TOML snippet.
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"mcp", "--print-codex"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("mcp --print-codex exit=%d stderr=%s", code, errBuf.String())
	}
	tomlOut := out.String()
	for _, want := range []string{
		"[mcp_servers.aion_sandbox]",
		`args = ["mcp"]`,
		"[mcp_servers.aion_sandbox.env]",
		`BOLE_REMOTE = "https://boled.example:49983"`,
		`BOLE_CA_CERT = "/etc/boled/ca.crt"`,
		`BOLE_TOKEN_FILE = "/etc/boled/agent.token"`,
	} {
		if !strings.Contains(tomlOut, want) {
			t.Fatalf("codex snippet missing %q:\n%s", want, tomlOut)
		}
	}
	if !strings.Contains(tomlOut, "command = \"") {
		t.Fatalf("codex snippet missing command line:\n%s", tomlOut)
	}
	if strings.Contains(tomlOut, "super-secret-raw-token-value") {
		t.Fatalf("codex snippet leaked raw BOLE_TOKEN:\n%s", tomlOut)
	}

	// Claude Code JSON snippet.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"mcp", "--print-claude"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("mcp --print-claude exit=%d stderr=%s", code, errBuf.String())
	}
	claudeOut := out.String()
	if strings.Contains(claudeOut, "super-secret-raw-token-value") {
		t.Fatalf("claude snippet leaked raw BOLE_TOKEN:\n%s", claudeOut)
	}
	var parsed struct {
		MCPServers map[string]struct {
			Command string            `json:"command"`
			Args    []string          `json:"args"`
			Env     map[string]string `json:"env"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(claudeOut), &parsed); err != nil {
		t.Fatalf("claude snippet is not valid JSON: %v\n%s", err, claudeOut)
	}
	srv, ok := parsed.MCPServers["aion-sandbox"]
	if !ok {
		t.Fatalf("claude snippet missing aion-sandbox server: %s", claudeOut)
	}
	if srv.Command == "" || len(srv.Args) != 1 || srv.Args[0] != "mcp" {
		t.Fatalf("unexpected claude command/args: %+v", srv)
	}
	if srv.Env["BOLE_REMOTE"] != "https://boled.example:49983" ||
		srv.Env["BOLE_CA_CERT"] != "/etc/boled/ca.crt" ||
		srv.Env["BOLE_TOKEN_FILE"] != "/etc/boled/agent.token" {
		t.Fatalf("unexpected claude env: %+v", srv.Env)
	}
	if _, hasToken := srv.Env["BOLE_TOKEN"]; hasToken {
		t.Fatalf("claude snippet must never include BOLE_TOKEN env: %+v", srv.Env)
	}
}

func TestCLIMCPPrintDefaultPlaceholders(t *testing.T) {
	getenv := func(string) string { return "" }

	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"mcp", "--print-codex"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("mcp --print-codex exit=%d stderr=%s", code, errBuf.String())
	}
	for _, want := range []string{
		`BOLE_REMOTE = "https://127.0.0.1:49983"`,
		`BOLE_CA_CERT = "/path/to/boled-ca.crt"`,
		`BOLE_TOKEN_FILE = "/path/to/boled-agent.token"`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("default codex snippet missing %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"mcp", "--print-claude"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("mcp --print-claude exit=%d stderr=%s", code, errBuf.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("default claude snippet invalid JSON: %v\n%s", err, out.String())
	}
	for _, want := range []string{"https://127.0.0.1:49983", "/path/to/boled-ca.crt", "/path/to/boled-agent.token"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("default claude snippet missing %q:\n%s", want, out.String())
		}
	}
}

func TestCLIMCPMutuallyExclusiveFlags(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"mcp", "--print-codex", "--print-claude"}, func(string) string { return "" }, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 when both print flags set, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "mutually exclusive") {
		t.Fatalf("expected mutually exclusive error, got %q", errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("expected no stdout on usage error, got %q", out.String())
	}
}

func TestMCPFormatSnippetsWindowsEscaping(t *testing.T) {
	exe := `C:\Program Files\aion-sandbox\aion-sandbox.exe`
	env := mcpSnippetEnv{
		Remote:    "https://127.0.0.1:49983",
		CACert:    `C:\Users\agent\boled-ca.crt`,
		TokenFile: `C:\Users\agent\boled-agent.token`,
	}

	tomlOut := formatCodexSnippet(exe, env)
	for _, want := range []string{
		`command = "C:\\Program Files\\aion-sandbox\\aion-sandbox.exe"`,
		`BOLE_CA_CERT = "C:\\Users\\agent\\boled-ca.crt"`,
		`BOLE_TOKEN_FILE = "C:\\Users\\agent\\boled-agent.token"`,
	} {
		if !strings.Contains(tomlOut, want) {
			t.Fatalf("codex Windows escaping missing %q:\n%s", want, tomlOut)
		}
	}
	// No lone unescaped backslash in TOML string values.
	if strings.Contains(strings.ReplaceAll(tomlOut, `\\`, ""), `\`) {
		t.Fatalf("codex TOML contains unescaped backslash:\n%s", tomlOut)
	}

	claudeOut, err := formatClaudeSnippet(exe, env)
	if err != nil {
		t.Fatalf("formatClaudeSnippet: %v", err)
	}
	if strings.Contains(strings.ReplaceAll(claudeOut, `\\`, ""), `\`) {
		t.Fatalf("claude JSON contains unescaped backslash:\n%s", claudeOut)
	}
	var parsed struct {
		MCPServers map[string]struct {
			Command string            `json:"command"`
			Env     map[string]string `json:"env"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(claudeOut), &parsed); err != nil {
		t.Fatalf("claude snippet invalid JSON: %v\n%s", err, claudeOut)
	}
	srv := parsed.MCPServers["aion-sandbox"]
	if srv.Command != exe {
		t.Fatalf("claude command round-trip mismatch: got %q want %q", srv.Command, exe)
	}
	if srv.Env["BOLE_CA_CERT"] != env.CACert || srv.Env["BOLE_TOKEN_FILE"] != env.TokenFile {
		t.Fatalf("claude env round-trip mismatch: %+v", srv.Env)
	}
}

func TestCLIMCPStdioBridge(t *testing.T) {
	boled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{
				OS: "AionOS", Kernel: "Bole", Version: "0.1.4", BaseState: "base-0",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer boled.Close()

	env := map[string]string{"BOLE_REMOTE": boled.URL}
	getenv := func(k string) string { return env[k] }

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"bole_status","arguments":{}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	var shared sharedFlags
	code := runMCPWithIO(context.Background(), nil, shared, getenv, strings.NewReader(input), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("mcp stdio exit=%d stderr=%s", code, stderr.String())
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 responses, got %d:\n%s", len(lines), stdout.String())
	}
	if !strings.Contains(lines[0], `"protocolVersion":"2024-11-05"`) ||
		!strings.Contains(lines[0], `"name":"aion-sandbox-mcp"`) ||
		!strings.Contains(lines[0], `"version":"0.1.2"`) {
		t.Fatalf("unexpected initialize response: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"bole_status"`) || !strings.Contains(lines[1], `"bole_handoff"`) {
		t.Fatalf("unexpected tools/list response: %s", lines[1])
	}
	if !strings.Contains(lines[2], `\"kernel\":\"Bole\"`) {
		t.Fatalf("unexpected bole_status tool response: %s", lines[2])
	}
}
