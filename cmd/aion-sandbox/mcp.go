package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/hi-donzy/aion-sandbox/internal/mcp"
)

type mcpSnippetEnv struct {
	Remote    string
	CACert    string
	TokenFile string
}

func mcpSnippetValues(shared sharedFlags) mcpSnippetEnv {
	remote := strings.TrimSpace(shared.remote)
	if remote == "" {
		remote = "https://127.0.0.1:49983"
	}
	caCert := strings.TrimSpace(shared.caCert)
	if caCert == "" {
		caCert = "/path/to/boled-ca.crt"
	}
	tokenFile := strings.TrimSpace(shared.tokenFile)
	if tokenFile == "" {
		tokenFile = "/path/to/boled-agent.token"
	}
	return mcpSnippetEnv{
		Remote:    remote,
		CACert:    caCert,
		TokenFile: tokenFile,
	}
}

func resolveExecutablePath() string {
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		return exe
	}
	return "aion-sandbox"
}

func tomlQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, "\\u%04x", r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func formatCodexSnippet(executable string, env mcpSnippetEnv) string {
	var b strings.Builder
	b.WriteString("[mcp_servers.aion_sandbox]\n")
	b.WriteString("command = ")
	b.WriteString(tomlQuote(executable))
	b.WriteString("\n")
	b.WriteString("args = [\"mcp\"]\n")
	b.WriteString("\n")
	b.WriteString("[mcp_servers.aion_sandbox.env]\n")
	b.WriteString("BOLE_REMOTE = ")
	b.WriteString(tomlQuote(env.Remote))
	b.WriteString("\n")
	b.WriteString("BOLE_CA_CERT = ")
	b.WriteString(tomlQuote(env.CACert))
	b.WriteString("\n")
	b.WriteString("BOLE_TOKEN_FILE = ")
	b.WriteString(tomlQuote(env.TokenFile))
	b.WriteString("\n")
	return b.String()
}

type claudeMCPServer struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
}

type claudeMCPConfig struct {
	MCPServers map[string]claudeMCPServer `json:"mcpServers"`
}

func formatClaudeSnippet(executable string, env mcpSnippetEnv) (string, error) {
	cfg := claudeMCPConfig{
		MCPServers: map[string]claudeMCPServer{
			"aion-sandbox": {
				Command: executable,
				Args:    []string{"mcp"},
				Env: map[string]string{
					"BOLE_REMOTE":     env.Remote,
					"BOLE_CA_CERT":    env.CACert,
					"BOLE_TOKEN_FILE": env.TokenFile,
				},
			},
		},
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data) + "\n", nil
}

func runMCP(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	return runMCPWithIO(ctx, args, shared, getenv, os.Stdin, stdout, stderr)
}

func runMCPWithIO(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	var printCodex, printClaude bool
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.BoolVar(&printCodex, "print-codex", false, "print ready-to-paste Codex TOML MCP server config and exit")
	fs.BoolVar(&printClaude, "print-claude", false, "print ready-to-paste Claude Code JSON MCP server config and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(fs.Args()) > 0 {
		fmt.Fprintln(stderr, "error: unexpected positional arguments for mcp")
		return 2
	}
	if printCodex && printClaude {
		fmt.Fprintln(stderr, "error: --print-codex and --print-claude are mutually exclusive")
		return 2
	}

	if printCodex || printClaude {
		env := mcpSnippetValues(shared)
		exe := resolveExecutablePath()
		if printCodex {
			fmt.Fprint(stdout, formatCodexSnippet(exe, env))
			return 0
		}
		snippet, err := formatClaudeSnippet(exe, env)
		if err != nil {
			fmt.Fprintf(stderr, "error: format snippet: %v\n", err)
			return 1
		}
		fmt.Fprint(stdout, snippet)
		return 0
	}

	cli, err := shared.newClient(5 * time.Minute)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	srv := mcp.Server{Client: cli, Version: version}
	if err := srv.ServeStdio(ctx, stdin, stdout); err != nil {
		fmt.Fprintf(stderr, "error: mcp server failed: %v\n", err)
		return 1
	}
	return 0
}
