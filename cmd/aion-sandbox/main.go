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
	"text/tabwriter"
	"time"

	"github.com/hi-donzy/aion-sandbox/internal/client"
	"github.com/hi-donzy/aion-sandbox/internal/ringui"
)

const version = "0.1.2"

type sharedFlags struct {
	remote    string
	caCert    string
	token     string
	tokenSet  bool
	tokenFile string
	envToken  string
}

// tokenFlag binds --token without ever exposing a secret as a flag default.
// String intentionally returns "" so --help and parse errors cannot print a token.
type tokenFlag struct {
	s *sharedFlags
}

func (f tokenFlag) String() string { return "" }

func (f tokenFlag) Set(v string) error {
	f.s.token = v
	f.s.tokenSet = true
	return nil
}

func bindSharedFlags(fs *flag.FlagSet, s *sharedFlags, getenv func(string) string) {
	if s.remote == "" {
		s.remote = getenv("BOLE_REMOTE")
	}
	if s.caCert == "" {
		s.caCert = getenv("BOLE_CA_CERT")
	}
	if s.tokenFile == "" {
		s.tokenFile = getenv("BOLE_TOKEN_FILE")
	}
	if s.envToken == "" {
		s.envToken = getenv("BOLE_TOKEN")
	}
	fs.StringVar(&s.remote, "remote", s.remote, "boled remote URL (env: BOLE_REMOTE)")
	fs.StringVar(&s.caCert, "ca-cert", s.caCert, "pinned CA certificate PEM path (env: BOLE_CA_CERT)")
	// Never use the token value as the flag default so --help and parse errors
	// cannot print a secret. tokenSet distinguishes an explicit --token="" from
	// an omitted flag so an explicit empty value can clear BOLE_TOKEN.
	fs.Var(tokenFlag{s: s}, "token", "bearer token (env: BOLE_TOKEN)")
	fs.StringVar(&s.tokenFile, "token-file", s.tokenFile, "path to bearer token file (env: BOLE_TOKEN_FILE)")
}

func (s sharedFlags) resolveToken() string {
	if s.tokenSet {
		return s.token
	}
	return s.envToken
}

func (s sharedFlags) newClient(timeout time.Duration) (*client.Client, error) {
	return client.New(client.Config{
		RemoteURL:  s.remote,
		CACertPath: s.caCert,
		Token:      s.resolveToken(),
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
	case "race":
		return runRace(ctx, subArgs, shared, getenv, stdout, stderr)
	case "verify":
		return runVerify(ctx, subArgs, shared, getenv, stdout, stderr)
	case "pr":
		return runPR(ctx, subArgs, shared, getenv, stdout, stderr)
	case "compose":
		return runCompose(ctx, subArgs, shared, getenv, stdout, stderr)
	case "branches":
		return runBranches(ctx, subArgs, shared, getenv, stdout, stderr)
	case "pending":
		return runPending(ctx, subArgs, shared, getenv, stdout, stderr)
	case "diff":
		return runDiff(ctx, subArgs, shared, getenv, stdout, stderr)
	case "discard":
		return runDiscard(ctx, subArgs, shared, getenv, stdout, stderr)
	case "log":
		return runLog(ctx, subArgs, shared, getenv, stdout, stderr)
	case "ring":
		return runRing(ctx, subArgs, shared, getenv, stdout, stderr)
	case "mcp":
		return runMCP(ctx, subArgs, shared, getenv, stdout, stderr)
	case "handoff":
		return runHandoff(ctx, subArgs, shared, getenv, stdout, stderr)
	case "schedule":
		return runSchedule(ctx, subArgs, shared, getenv, stdout, stderr)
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
	fmt.Fprintln(w, "  race      Execute N competing branches in parallel via /v2/race")
	fmt.Fprintln(w, "  verify    Re-verify a pending candidate branch via /v2/verify")
	fmt.Fprintln(w, "  pr        Verify untrusted PR patches (pr check / pr race)")
	fmt.Fprintln(w, "  pending   List pending verified candidates and Point-A obligations")
	fmt.Fprintln(w, "  diff      Fetch digest-verified unified diff for a pending branch")
	fmt.Fprintln(w, "  compose   Merge two orthogonal verified branches via /v2/compose")
	fmt.Fprintln(w, "  branches  List live/recent branch execution phases via /v2/branches")
	fmt.Fprintln(w, "  discard   Discard a pending candidate branch and record a Scar")
	fmt.Fprintln(w, "  log       Print recent COMMITTED / SCAR ledger entries")
	fmt.Fprintln(w, "  ring      Start the local loopback Secure Context Ring UI server")
	fmt.Fprintln(w, "  mcp       Run the built-in stdio MCP bridge (proposal-only tools)")
	fmt.Fprintln(w, "  handoff   Inspect or perform agent-to-agent handoff via /v2/handoff")
	fmt.Fprintln(w, "  schedule  Manage autonomous scheduled jobs via /v2/schedules")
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
		pinBase   stringSliceFlag
		protect   stringSliceFlag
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
	fs.Var(&pinBase, "pin-base", "base-pinned path that the proposal may not modify (repeatable)")
	fs.Var(&protect, "protect", "protected path that the proposal may not modify (repeatable)")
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
				ID:              "cli-rule",
				Command:         ruleCmd,
				ProtectedPaths:  []string(protect),
				PinnedBasePaths: []string(pinBase),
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

func runVerify(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var (
		repoDir string
		branch  string
		jsonOut bool
		timeout time.Duration
	)
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.StringVar(&repoDir, "repo", "", "target repository directory on boled")
	fs.StringVar(&branch, "branch", "", "candidate branch ID to re-verify")
	fs.BoolVar(&jsonOut, "json", false, "output indented JSON")
	fs.DurationVar(&timeout, "timeout", 60*time.Second, "wall-clock timeout for verify")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	repoDir = strings.TrimSpace(repoDir)
	branch = strings.TrimSpace(branch)
	if repoDir == "" || branch == "" {
		fmt.Fprintln(stderr, "error: --repo and --branch are required")
		return 2
	}

	cli, err := shared.newClient(timeout + 15*time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	verifyCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resp, err := cli.Verify(verifyCtx, client.VerifyRequest{
		RepoDir:  repoDir,
		BranchID: branch,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: verify failed: %v\n", err)
		var apiErr *client.APIError
		if errors.As(err, &apiErr) && strings.TrimSpace(apiErr.Output) != "" {
			fmt.Fprintf(stderr, "output:\n%s\n", strings.TrimSpace(apiErr.Output))
		}
		return 1
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(resp); err != nil {
			fmt.Fprintf(stderr, "error: encode json: %v\n", err)
			return 1
		}
		if resp.Status == "verified" {
			return 0
		}
		return 1
	}

	if resp.Status == "verified" {
		fmt.Fprintf(stdout, "status:          %s\n", resp.Status)
		fmt.Fprintf(stdout, "branch:          %s\n", resp.BranchID)
		if resp.Proof != nil {
			p := resp.Proof
			fmt.Fprintf(stdout, "base:            %s\n", p.Base)
			fmt.Fprintf(stdout, "proposal_digest: %s\n", p.ProposalDigest)
			if p.GoalDigest != "" {
				fmt.Fprintf(stdout, "goal_digest:     %s\n", p.GoalDigest)
			}
			if p.RuleSuiteDigest != "" {
				fmt.Fprintf(stdout, "rule_suite_digest: %s\n", p.RuleSuiteDigest)
			}
			if p.EvidenceDigest != "" {
				fmt.Fprintf(stdout, "evidence_digest: %s\n", p.EvidenceDigest)
			}
			fmt.Fprintf(stdout, "files_changed:   %s\n", strings.Join(p.Brief.FilesChanged, ", "))
			fmt.Fprintf(stdout, "taint_level:     %d\n", p.Brief.TaintLevel)
			if strings.TrimSpace(p.ProbeOutput) != "" {
				fmt.Fprintf(stdout, "probe_output:\n%s\n", strings.TrimSpace(p.ProbeOutput))
			}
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
	}
	return 1
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

func runRace(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var (
		repoDir string
		ruleCmd string
		count   int
		cmdSpec stringSliceFlag
		keepAll bool
		freeze  bool
		ringID  string
		timeout time.Duration
		jsonOut bool
		pinBase stringSliceFlag
		protect stringSliceFlag
	)
	ringID = strings.TrimSpace(getenv("BOLE_RING_ID"))
	fs := flag.NewFlagSet("race", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.StringVar(&repoDir, "repo", "", "target repository directory on boled")
	fs.StringVar(&ruleCmd, "rule", "", "clean-room Judge verification command")
	fs.IntVar(&count, "count", 2, "number of parallel branches (1..8) when using -- <cmd...>")
	fs.Var(&cmdSpec, "cmd", "competing candidate in <branch=command> format (repeatable)")
	fs.BoolVar(&keepAll, "keep-all", false, "keep all clean-room survivors for Human Judge comparison")
	fs.BoolVar(&freeze, "freeze", false, "freeze surviving box(es) immediately")
	fs.StringVar(&ringID, "ring-id", ringID, "enrolled Ring ID (env: BOLE_RING_ID)")
	fs.DurationVar(&timeout, "timeout", 5*time.Minute, "wall-clock timeout for race")
	fs.BoolVar(&jsonOut, "json", false, "output indented JSON")
	fs.Var(&pinBase, "pin-base", "base-pinned path that proposals may not modify (repeatable)")
	fs.Var(&protect, "protect", "protected path that proposals may not modify (repeatable)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if strings.TrimSpace(repoDir) == "" || strings.TrimSpace(ruleCmd) == "" {
		fmt.Fprintln(stderr, "error: --repo and --rule are required")
		return 2
	}

	positional := fs.Args()
	if len(cmdSpec) > 0 && len(positional) > 0 {
		fmt.Fprintln(stderr, "error: --cmd and positional -- <cmd...> are mutually exclusive")
		return 2
	}

	countSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "count" {
			countSet = true
		}
	})
	if len(cmdSpec) > 0 && countSet {
		fmt.Fprintln(stderr, "error: --count and --cmd are mutually exclusive")
		return 2
	}

	var candidates []client.RaceCandidate
	var reqCount int
	if len(cmdSpec) > 0 {
		for _, spec := range cmdSpec {
			branch, cmd, ok := strings.Cut(spec, "=")
			branch = strings.TrimSpace(branch)
			cmd = strings.TrimSpace(cmd)
			if !ok || branch == "" || cmd == "" {
				fmt.Fprintf(stderr, "error: invalid --cmd %q (expected <branch=command>)\n", spec)
				return 2
			}
			candidates = append(candidates, client.RaceCandidate{
				BranchID: branch,
				Command:  cmd,
			})
		}
	} else {
		singleCmd := formatAgentCommand(positional)
		if singleCmd == "" {
			fmt.Fprintln(stderr, "error: either --cmd <branch=command> or -- <cmd...> is required")
			return 2
		}
		if count < 1 || count > 8 {
			fmt.Fprintln(stderr, "error: --count must be between 1 and 8")
			return 2
		}
		candidates = []client.RaceCandidate{{Command: singleCmd}}
		reqCount = count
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

	res, err := cli.Race(runCtx, client.RaceAPIPayload{
		RepoDir: repoDir,
		Race: client.RaceRequest{
			Goal: client.Goal{
				Objective: "aion-sandbox CLI race",
				Rules: client.RuleSuite{
					ID:              "cli-race-rule",
					Command:         ruleCmd,
					ProtectedPaths:  []string(protect),
					PinnedBasePaths: []string(pinBase),
				},
				Quota:        quota,
				IssuedByRing: resolvedRingID,
				IssuedAt:     time.Now().UTC(),
			},
			Candidates:       candidates,
			Count:            reqCount,
			KeepAllSurvivors: keepAll,
			FreezeWinner:     freeze,
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: race failed: %v\n", err)
		return 1
	}

	passed := res.WinnerBranchID != "" || len(res.Survivors) > 0
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintf(stderr, "error: encode json: %v\n", err)
			return 1
		}
		if !passed {
			return 1
		}
		return 0
	}

	winner := res.WinnerBranchID
	if winner == "" {
		winner = "none"
	}
	fmt.Fprintf(stdout, "goal_id:      %s\n", res.GoalID)
	fmt.Fprintf(stdout, "judge_mode:   %s\n", res.JudgeMode)
	fmt.Fprintf(stdout, "winner:       %s (frozen=%v)\n", winner, res.WinnerFrozen)
	fmt.Fprintf(stdout, "pruned_count: %d\n", res.PrunedCount)
	fmt.Fprintf(stdout, "duration_ms:  %d\n", res.DurationMS)
	if len(res.Survivors) > 0 {
		names := make([]string, 0, len(res.Survivors))
		for _, s := range res.Survivors {
			names = append(names, s.BranchID)
		}
		fmt.Fprintf(stdout, "survivors:    %s\n", strings.Join(names, ", "))
	}

	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "\nBRANCH\tSTATUS\tDRIVER\tDURATION_MS\tSCAR_REASON")
	for _, o := range res.Outcomes {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", o.BranchID, o.Status, o.Driver, o.DurationMS, o.ScarReason)
	}
	_ = tw.Flush()

	if !passed {
		return 1
	}
	return 0
}

func runCompose(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var (
		repoDir string
		b1      string
		b2      string
		outID   string
		jsonOut bool
	)
	fs := flag.NewFlagSet("compose", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.StringVar(&repoDir, "repo", "", "target repository directory on boled")
	fs.StringVar(&b1, "b1", "", "first verified candidate branch ID")
	fs.StringVar(&b2, "b2", "", "second verified candidate branch ID")
	fs.StringVar(&outID, "out", "", "optional merged branch ID")
	fs.BoolVar(&jsonOut, "json", false, "output indented JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	b1Trim := strings.TrimSpace(b1)
	b2Trim := strings.TrimSpace(b2)
	if b1Trim == "" || b2Trim == "" {
		fmt.Fprintln(stderr, "error: --b1 and --b2 are required")
		return 2
	}
	if b1Trim == b2Trim {
		fmt.Fprintln(stderr, "error: --b1 and --b2 must be distinct branches")
		return 2
	}

	cli, err := shared.newClient(60 * time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	compCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	resp, err := cli.Compose(compCtx, client.ComposeRequest{
		RepoDir:        repoDir,
		Branch1:        b1Trim,
		Branch2:        b2Trim,
		MergedBranchID: strings.TrimSpace(outID),
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: compose failed: %v\n", err)
		return 1
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(resp); err != nil {
			fmt.Fprintf(stderr, "error: encode json: %v\n", err)
			return 1
		}
		if resp.Status != "verified" {
			return 1
		}
		return 0
	}

	if resp.Status == "verified" && resp.Proof != nil {
		p := resp.Proof
		fmt.Fprintf(stdout, "status:          %s\n", resp.Status)
		fmt.Fprintf(stdout, "branch:          %s\n", resp.BranchID)
		fmt.Fprintf(stdout, "base:            %s\n", p.Base)
		fmt.Fprintf(stdout, "proposal_digest: %s\n", p.ProposalDigest)
		fmt.Fprintf(stdout, "diff_digest:     %s\n", p.DiffDigest)
		fmt.Fprintf(stdout, "files_changed:   %s\n", strings.Join(p.Brief.FilesChanged, ", "))
		fmt.Fprintf(stdout, "taint_level:     %d\n", p.Brief.TaintLevel)
		if strings.TrimSpace(p.ProbeOutput) != "" {
			fmt.Fprintf(stdout, "probe_output:\n%s\n", strings.TrimSpace(p.ProbeOutput))
		}
		return 0
	}

	fmt.Fprintf(stderr, "status:          %s\n", resp.Status)
	if resp.Scar != nil {
		fmt.Fprintf(stderr, "scar_reason:     %s\n", resp.Scar.Reason)
		fmt.Fprintf(stderr, "scar_diff:       %s\n", resp.Scar.DiffDigest)
		if strings.TrimSpace(resp.Scar.Output) != "" {
			fmt.Fprintf(stderr, "scar_output:\n%s\n", strings.TrimSpace(resp.Scar.Output))
		}
	}
	return 1
}

func runBranches(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var (
		repoDir string
		jsonOut bool
	)
	fs := flag.NewFlagSet("branches", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.StringVar(&repoDir, "repo", "", "target repository directory on boled")
	fs.BoolVar(&jsonOut, "json", false, "output indented JSON")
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

	brCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	resp, err := cli.Branches(brCtx, repoDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: branches failed: %v\n", err)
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

	gate := strings.TrimSpace(resp.GateURL)
	if gate == "" {
		gate = "disabled"
	}
	fmt.Fprintf(stdout, "revision: %s\n", resp.Revision)
	fmt.Fprintf(stdout, "base:     %s\n", resp.Base)
	fmt.Fprintf(stdout, "gate_url: %s\n", gate)

	if len(resp.Branches) == 0 {
		fmt.Fprintln(stdout, "branches: none")
		return 0
	}

	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "\nBRANCH_ID\tPHASE\tDRIVER\tDURATION_MS\tFILES_CHANGED\tTAINT_LEVEL\tSCAR_REASON")
	for _, b := range resp.Branches {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%d\t%s\n",
			b.BranchID, b.Phase, b.Driver, b.DurationMS, b.FilesChanged, b.TaintLevel, b.ScarReason)
	}
	_ = tw.Flush()
	return 0
}

func runPending(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var (
		repoDir string
		jsonOut bool
	)
	fs := flag.NewFlagSet("pending", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.StringVar(&repoDir, "repo", "", "target repository directory on boled")
	fs.BoolVar(&jsonOut, "json", false, "output indented JSON")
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

	pendCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	resp, err := cli.Pending(pendCtx, repoDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: pending failed: %v\n", err)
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

	fmt.Fprintf(stdout, "revision:    %s\n", resp.Revision)
	fmt.Fprintf(stdout, "base:        %s\n", resp.Base)

	if len(resp.Candidates) == 0 {
		fmt.Fprintln(stdout, "candidates:  none")
	} else {
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "\nBRANCH_ID\tGOAL_ID\tFILES\tTAINT_LEVEL\tRULE_ID\tDIFF_DIGEST\tPROPOSAL_DIGEST")
		for _, c := range resp.Candidates {
			files := "-"
			if len(c.Proof.Brief.FilesChanged) > 0 {
				files = strings.Join(c.Proof.Brief.FilesChanged, ",")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\t%s\n",
				c.BranchID,
				c.GoalID,
				files,
				c.Proof.Brief.TaintLevel,
				c.Proof.Brief.RuleID,
				shortDigest(c.Proof.DiffDigest),
				shortDigest(c.Proof.ProposalDigest),
			)
		}
		_ = tw.Flush()
	}

	fmt.Fprintf(stdout, "\nobligations: %d\n", len(resp.Obligations))
	for _, ob := range resp.Obligations {
		if b, err := json.Marshal(ob); err == nil {
			fmt.Fprintf(stdout, "  - %s\n", string(b))
		} else {
			fmt.Fprintf(stdout, "  - %v\n", ob)
		}
	}
	return 0
}

func runLog(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var (
		repoDir string
		limit   int
		jsonOut bool
	)
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.StringVar(&repoDir, "repo", "", "target repository directory on boled")
	fs.IntVar(&limit, "limit", 20, "maximum number of recent entries to display (0 for all)")
	fs.BoolVar(&jsonOut, "json", false, "output indented JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if limit < 0 {
		fmt.Fprintln(stderr, "error: --limit must be >= 0")
		return 2
	}

	cli, err := shared.newClient(30 * time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	logCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	entries, err := cli.Log(logCtx, repoDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: log failed: %v\n", err)
		return 1
	}

	if limit > 0 && len(entries) > limit {
		entries = entries[len(entries)-limit:]
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(entries); err != nil {
			fmt.Fprintf(stderr, "error: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	if len(entries) == 0 {
		fmt.Fprintln(stdout, "log: empty")
		return 0
	}

	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "SEQ\tKIND\tTASK_ID\tBASE_STATE\tDIFF_DIGEST\tTIMESTAMP\tSUMMARY")
	for _, e := range entries {
		ts := ""
		if !e.CreatedAt.IsZero() {
			ts = e.CreatedAt.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
			e.Seq,
			e.Kind,
			e.TaskID,
			e.BaseState,
			shortDigest(e.DiffDigest),
			ts,
			e.Summary,
		)
	}
	_ = tw.Flush()
	return 0
}

func runDiscard(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var (
		repoDir string
		branch  string
		reason  string
		jsonOut bool
	)
	fs := flag.NewFlagSet("discard", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.StringVar(&repoDir, "repo", "", "target repository directory on boled")
	fs.StringVar(&branch, "branch", "", "pending candidate branch ID to discard")
	fs.StringVar(&reason, "reason", "", "optional Scar reason")
	fs.BoolVar(&jsonOut, "json", false, "output indented JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	branchTrim := strings.TrimSpace(branch)
	if branchTrim == "" {
		fmt.Fprintln(stderr, "error: --branch is required")
		return 2
	}

	cli, err := shared.newClient(30 * time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	discardCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	resp, err := cli.Discard(discardCtx, client.DiscardRequest{
		RepoDir:  repoDir,
		BranchID: branchTrim,
		Reason:   reason,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: discard failed: %v\n", err)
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

	fmt.Fprintf(stdout, "status:   %s\n", resp.Status)
	fmt.Fprintf(stdout, "branch:   %s\n", resp.BranchID)
	if strings.TrimSpace(reason) != "" {
		fmt.Fprintf(stdout, "reason:   %s\n", strings.TrimSpace(reason))
	}
	fmt.Fprintln(stdout, "note:     branch discarded and Scar recorded")
	return 0
}

func shortDigest(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	return d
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
