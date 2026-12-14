package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hi-donzy/aion-sandbox/internal/client"
	"github.com/hi-donzy/aion-sandbox/internal/ringui"
)

const version = "0.1.0-dev"

type sharedFlags struct {
	remote    string
	caCert    string
	token     string
	tokenFile string
}

func bindSharedFlags(fs *flag.FlagSet, s *sharedFlags, getenv func(string) string) {
	if s.remote == "" {
		s.remote = getenv("BOLE_REMOTE")
	}
	if s.caCert == "" {
		s.caCert = getenv("BOLE_CA_CERT")
	}
	if s.token == "" {
		s.token = getenv("BOLE_TOKEN")
	}
	if s.tokenFile == "" {
		s.tokenFile = getenv("BOLE_TOKEN_FILE")
	}
	fs.StringVar(&s.remote, "remote", s.remote, "boled remote URL (env: BOLE_REMOTE)")
	fs.StringVar(&s.caCert, "ca-cert", s.caCert, "pinned CA certificate PEM path (env: BOLE_CA_CERT)")
	fs.StringVar(&s.token, "token", s.token, "bearer token (env: BOLE_TOKEN)")
	fs.StringVar(&s.tokenFile, "token-file", s.tokenFile, "path to bearer token file (env: BOLE_TOKEN_FILE)")
}

func (s sharedFlags) newClient(timeout time.Duration) (*client.Client, error) {
	return client.New(client.Config{
		RemoteURL:  s.remote,
		CACertPath: s.caCert,
		Token:      s.token,
		TokenFile:  s.tokenFile,
		Timeout:    timeout,
	})
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(runCLI(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func runCLI(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	var shared sharedFlags
	rootFS := flag.NewFlagSet("aion-sandbox", flag.ContinueOnError)
	rootFS.SetOutput(stderr)
	bindSharedFlags(rootFS, &shared, getenv)
	rootFS.Usage = func() {
		printUsage(stderr)
	}
	if err := rootFS.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	rest := rootFS.Args()
	if len(rest) == 0 {
		printUsage(stderr)
		return 2
	}

	sub := rest[0]
	subArgs := rest[1:]

	switch sub {
	case "version":
		fmt.Fprintf(stdout, "aion-sandbox %s\n", version)
		return 0
	case "status":
		return runStatus(ctx, subArgs, shared, getenv, stdout, stderr)
	case "run":
		return runEvolve(ctx, subArgs, shared, getenv, stdout, stderr)
	case "diff":
		return runDiff(ctx, subArgs, shared, getenv, stdout, stderr)
	case "ring":
		return runRing(ctx, subArgs, shared, getenv, stdout, stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", sub)
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: aion-sandbox <subcommand> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  status    Verify pinned TLS 1.3 connectivity and print boled status")
	fmt.Fprintln(w, "  run       Execute a zero-credential sandboxed run via /v2/evolve")
	fmt.Fprintln(w, "  diff      Fetch digest-verified unified diff for a pending branch")
	fmt.Fprintln(w, "  ring      Start the local loopback Secure Context Ring UI server")
	fmt.Fprintln(w, "  version   Print version information")
}

func runStatus(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	cli, err := shared.newClient(30 * time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	health, err := cli.Health(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "error: health check failed: %v\n", err)
		return 1
	}
	arch, err := cli.Architecture(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "error: architecture query failed: %v\n", err)
		return 1
	}
	rings, err := cli.ListRings(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "error: list rings failed: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "remote:       %s\n", cli.BaseURL())
	fmt.Fprintf(stdout, "status:       %s (auth_required=%v)\n", health.Status, health.AuthRequired)
	fmt.Fprintf(stdout, "kernel:       %s / %s %s\n", arch.OS, arch.Kernel, arch.Version)
	fmt.Fprintf(stdout, "judge_mode:   %s (judge_id=%s)\n", arch.JudgeMode, arch.JudgeID)
	fmt.Fprintf(stdout, "base_state:   %s (log_entries=%d)\n", arch.BaseState, arch.LogEntries)
	fmt.Fprintf(stdout, "rings:        %d enrolled\n", len(rings))
	for _, r := range rings {
		fmt.Fprintf(stdout, "  - %s (%s) pub=%s\n", r.RingID, r.DeviceLabel, r.PublicKeyHex)
	}
	return 0
}

func runEvolve(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var (
		repoDir   string
		ruleCmd   string
		branchID  string
		imageName string
		objective string
		ringID    string
		timeout   time.Duration
	)
	ringID = strings.TrimSpace(getenv("BOLE_RING_ID"))
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.StringVar(&repoDir, "repo", "", "target repository directory on boled")
	fs.StringVar(&ruleCmd, "rule", "", "clean-room Judge verification command")
	fs.StringVar(&branchID, "branch", "", "optional candidate branch ID")
	fs.StringVar(&imageName, "image", "", "optional sandbox image name")
	fs.StringVar(&objective, "objective", "", "optional goal objective description")
	fs.StringVar(&ringID, "ring-id", ringID, "enrolled Ring ID (env: BOLE_RING_ID)")
	fs.DurationVar(&timeout, "timeout", 5*time.Minute, "wall-clock timeout for sandboxed run")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	agentCmd := formatAgentCommand(fs.Args())
	if strings.TrimSpace(repoDir) == "" || strings.TrimSpace(ruleCmd) == "" || agentCmd == "" {
		fmt.Fprintln(stderr, "error: --repo, --rule, and -- <agent-cmd...> are required")
		return 2
	}

	cli, err := shared.newClient(timeout + 15*time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resolvedRingID, err := resolveRingID(runCtx, cli, ringID)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	quota := client.DefaultQuota()
	quota.MaxWallTime = timeout

	if objective == "" {
		objective = "aion-sandbox CLI run"
	}

	req := client.EvolveRequest{
		RepoDir:   repoDir,
		BranchID:  branchID,
		ImageName: imageName,
		Command:   agentCmd,
		Goal: client.Goal{
			Objective: objective,
			Rules: client.RuleSuite{
				ID:      "cli-rule",
				Command: ruleCmd,
			},
			Quota:        quota,
			IssuedByRing: resolvedRingID,
			IssuedAt:     time.Now().UTC(),
		},
	}

	resp, err := cli.Evolve(runCtx, req)
	if err != nil {
		fmt.Fprintf(stderr, "error: evolve failed: %v\n", err)
		var apiErr *client.APIError
		if errors.As(err, &apiErr) && strings.TrimSpace(apiErr.Output) != "" {
			fmt.Fprintf(stderr, "output:\n%s\n", strings.TrimSpace(apiErr.Output))
		}
		return 1
	}

	if resp.Status == "verified" && resp.Proof != nil {
		p := resp.Proof
		fmt.Fprintf(stdout, "status:          %s\n", resp.Status)
		fmt.Fprintf(stdout, "branch:          %s\n", resp.BranchID)
		fmt.Fprintf(stdout, "base:            %s\n", p.Base)
		fmt.Fprintf(stdout, "proposal_digest: %s\n", p.ProposalDigest)
		fmt.Fprintf(stdout, "files_changed:   %s\n", strings.Join(p.Brief.FilesChanged, ", "))
		fmt.Fprintf(stdout, "taint_level:     %d\n", p.Brief.TaintLevel)
		if strings.TrimSpace(p.ProbeOutput) != "" {
			fmt.Fprintf(stdout, "probe_output:\n%s\n", strings.TrimSpace(p.ProbeOutput))
		}
		return 0
	}

	fmt.Fprintf(stderr, "status:          %s (branch=%s)\n", resp.Status, resp.BranchID)
	if resp.Scar != nil {
		fmt.Fprintf(stderr, "scar_reason:     %s\n", resp.Scar.Reason)
		fmt.Fprintf(stderr, "scar_diff:       %s\n", resp.Scar.DiffDigest)
		if strings.TrimSpace(resp.Scar.Output) != "" {
			fmt.Fprintf(stderr, "scar_output:\n%s\n", strings.TrimSpace(resp.Scar.Output))
		}
	} else if resp.Error != "" {
		fmt.Fprintf(stderr, "rejection:       %s\n", resp.Error)
	}
	if strings.TrimSpace(resp.Output) != "" {
		fmt.Fprintf(stderr, "box_output:\n%s\n", strings.TrimSpace(resp.Output))
	}
	return 1
}

func runDiff(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var (
		repoDir  string
		branch   string
		maxBytes int
		jsonOut  bool
	)
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.StringVar(&repoDir, "repo", "", "target repository directory on boled")
	fs.StringVar(&branch, "branch", "", "pending candidate branch ID")
	fs.IntVar(&maxBytes, "max-bytes", 0, "optional max diff bytes to return")
	fs.BoolVar(&jsonOut, "json", false, "output indented JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if strings.TrimSpace(branch) == "" {
		fmt.Fprintln(stderr, "error: --branch is required")
		return 2
	}
	if maxBytes < 0 {
		fmt.Fprintln(stderr, "error: --max-bytes must be >= 0")
		return 2
	}

	cli, err := shared.newClient(30 * time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	diffCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	resp, err := cli.Diff(diffCtx, repoDir, branch, maxBytes)
	if err != nil {
		fmt.Fprintf(stderr, "error: diff failed: %v\n", err)
		return 1
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(resp); err != nil {
			fmt.Fprintf(stderr, "error: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "branch:      %s\n", resp.BranchID)
	fmt.Fprintf(stdout, "revision:    %s\n", resp.Revision)
	fmt.Fprintf(stdout, "base:        %s\n", resp.Base)
	fmt.Fprintf(stdout, "diff_digest: %s\n", resp.DiffDigest)
	fmt.Fprintf(stdout, "files:       %d (+%d / -%d)\n", resp.TotalFiles, resp.TotalAdditions, resp.TotalDeletions)
	if resp.Truncated {
		fmt.Fprintln(stdout, "truncated:   true (diff output truncated to max-bytes)")
	}

	for _, f := range resp.Files {
		op := strings.ToUpper(strings.TrimSpace(f.Op))
		if op == "" {
			op = "MODIFY"
		}
		fmt.Fprintf(stdout, "\n=== [%s] %s (%d -> %d bytes, +%d/-%d) ===\n", op, f.Path, f.OldSize, f.NewSize, f.Additions, f.Deletions)
		if f.Binary {
			fmt.Fprintln(stdout, "[binary file]")
		}
		if f.Truncated {
			fmt.Fprintln(stdout, "[file diff truncated]")
		}
		if strings.TrimSpace(f.Note) != "" {
			fmt.Fprintf(stdout, "note: %s\n", strings.TrimSpace(f.Note))
		}
		if strings.TrimSpace(f.Unified) != "" {
			fmt.Fprint(stdout, f.Unified)
			if !strings.HasSuffix(f.Unified, "\n") {
				fmt.Fprintln(stdout)
			}
		}
	}
	return 0
}

func runRing(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var listenAddr string
	fs := flag.NewFlagSet("ring", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.StringVar(&listenAddr, "listen", "127.0.0.1:49990", "loopback listen address for Secure Context UI")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	cli, err := shared.newClient(60 * time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	srv, err := ringui.NewServer(cli, listenAddr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	err = srv.ListenAndServe(ctx, func(actualAddr string) {
		fmt.Fprintf(stdout, "Sovereign Ring UI listening on http://%s\n", actualAddr)
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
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
		return "", errors.New("no Rings enrolled on boled; enroll a Ring via `aion-sandbox ring` or pass --ring-id")
	case 1:
		return rings[0].RingID, nil
	default:
		ids := make([]string, 0, len(rings))
		for _, r := range rings {
			ids = append(ids, r.RingID)
		}
		return "", fmt.Errorf("multiple Rings enrolled (%s); pass --ring-id or set BOLE_RING_ID", strings.Join(ids, ", "))
	}
}

func formatAgentCommand(args []string) string {
	if len(args) == 0 {
		return ""
	}
	if len(args) == 1 {
		return strings.TrimSpace(args[0])
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = posixQuote(a)
	}
	return strings.TrimSpace(strings.Join(quoted, " "))
}

func posixQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		isSafe := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			strings.ContainsRune("_@%+=:,./-", rune(c))
		if !isSafe {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
