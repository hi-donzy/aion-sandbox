package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/hi-donzy/aion-sandbox/internal/client"
)

const maxPatchBytes = 2 * 1024 * 1024 // 2 MiB

// inputError marks a local input/usage validation failure (exit 2) as opposed to
// a remote boled/runtime failure (exit 1).
type inputError struct {
	err error
}

func (e *inputError) Error() string { return e.err.Error() }
func (e *inputError) Unwrap() error { return e.err }

func inputErr(err error) error { return &inputError{err: err} }

type patchSource struct {
	Source           string
	Patch            []byte
	ProvenanceSHA256 string
	TaintWatermark   int
}

// PRCheckReport is the structured result of `aion-sandbox pr check`.
type PRCheckReport struct {
	Status           string             `json:"status"`
	BranchID         string             `json:"branch_id"`
	RepoDir          string             `json:"repo_dir"`
	Source           string             `json:"source"`
	PinnedBasePaths  []string           `json:"pinned_base_paths,omitempty"`
	ProtectedPaths   []string           `json:"protected_paths,omitempty"`
	ProvenanceSHA256 string             `json:"provenance_sha256,omitempty"`
	TaintWatermark   int                `json:"taint_watermark"`
	Driver           string             `json:"driver,omitempty"`
	Proof            *client.JudgeProof `json:"proof,omitempty"`
	Scar             *client.Scar       `json:"scar,omitempty"`
	StagedDrafts     []client.GateDraft `json:"staged_drafts,omitempty"`
}

// PRRaceReport is the structured result of `aion-sandbox pr race`.
type PRRaceReport struct {
	Status           string                     `json:"status"`
	GoalID           string                     `json:"goal_id"`
	JudgeMode        string                     `json:"judge_mode,omitempty"`
	BranchID         string                     `json:"branch_id,omitempty"`
	RepoDir          string                     `json:"repo_dir"`
	Source           string                     `json:"source"`
	PinnedBasePaths  []string                   `json:"pinned_base_paths,omitempty"`
	ProtectedPaths   []string                   `json:"protected_paths,omitempty"`
	ProvenanceSHA256 string                     `json:"provenance_sha256,omitempty"`
	TaintWatermark   int                        `json:"taint_watermark"`
	WinnerBranchID   string                     `json:"winner_branch_id,omitempty"`
	WinnerFrozen     bool                       `json:"winner_frozen,omitempty"`
	WinnerProof      *client.JudgeProof         `json:"winner_proof,omitempty"`
	Survivors        []client.SurvivorCandidate `json:"survivors,omitempty"`
	PrunedCount      int                        `json:"pruned_count"`
	Outcomes         []client.BranchOutcome     `json:"outcomes,omitempty"`
	DurationMS       int64                      `json:"duration_ms"`
}

func runPR(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printPRUsage(stderr)
		return 2
	}
	switch args[0] {
	case "check":
		return runPRCheck(ctx, args[1:], shared, getenv, stdout, stderr)
	case "race":
		return runPRRace(ctx, args[1:], shared, getenv, stdout, stderr)
	case "help", "-h", "--help":
		printPRUsage(stdout)
		return 2
	default:
		fmt.Fprintf(stderr, "unknown pr subcommand %q\n\n", args[0])
		printPRUsage(stderr)
		return 2
	}
}

func printPRUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: aion-sandbox pr <check|race> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  check   Verify a PR patch (or gate-observed diff) through clean-room Judge")
	fmt.Fprintln(w, "  race    Race competing strategies on a PR patch via /v2/race")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Input modes (mutually exclusive):")
	fmt.Fprintln(w, "  --patch <file>                         Local unified diff / git patch (<= 2 MiB, no NUL)")
	fmt.Fprintln(w, "  --pr <owner>/<repo>#<number>           Zero-key GitHub PR diff shorthand (--connector defaults to github)")
	fmt.Fprintln(w, "  --connector <name> --target <target>   Zero-key /v2/gate/observe fetch with provenance")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Pre-Point-A GitHub Outbox staging (pr check only; drafts require human Seal in Ring UI):")
	fmt.Fprintln(w, "  --stage-comment                        Stage a Markdown verification summary comment draft")
	fmt.Fprintln(w, "  --stage-status <context>               Stage a GitHub commit status draft (requires --commit-sha)")
	fmt.Fprintln(w, "  --commit-sha <sha>                     40 or 64 hex commit SHA required by --stage-status")
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%0*x", nBytes*2, time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func validatePatchSourceFlags(patchFile, connector, target string) error {
	patchSet := strings.TrimSpace(patchFile) != ""
	connSet := strings.TrimSpace(connector) != ""
	targSet := strings.TrimSpace(target) != ""
	if patchSet && (connSet || targSet) {
		return errors.New("--patch and --connector/--target are mutually exclusive")
	}
	if !patchSet && !connSet && !targSet {
		return errors.New("either --patch <file>, --pr <owner>/<repo>#<number>, or --connector <name> --target <target> is required")
	}
	if !patchSet && (!connSet || !targSet) {
		return errors.New("--connector and --target must be provided together")
	}
	return nil
}

// prRef is a validated GitHub pull request reference <owner>/<repo>#<number>.
type prRef struct {
	Owner  string
	Repo   string
	Number int
}

func (r prRef) String() string {
	return fmt.Sprintf("%s/%s#%d", r.Owner, r.Repo, r.Number)
}

func (r prRef) RepoSlug() string {
	return r.Owner + "/" + r.Repo
}

func (r prRef) DiffTarget() string {
	return "pr-diff:" + r.String()
}

func validPRRefSegment(name, seg string) error {
	if seg == "" || seg == "." || seg == ".." {
		return fmt.Errorf("invalid PR %s %q", name, seg)
	}
	for _, c := range seg {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' {
			continue
		}
		return fmt.Errorf("invalid PR %s %q: only [A-Za-z0-9_.-] allowed", name, seg)
	}
	return nil
}

// parsePRRef strictly validates <owner>/<repo>#<positive-int>.
func parsePRRef(raw string) (prRef, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return prRef{}, errors.New("--pr must not be empty")
	}
	repoPart, numPart, ok := strings.Cut(s, "#")
	if !ok || repoPart == "" || numPart == "" {
		return prRef{}, fmt.Errorf("invalid --pr %q (expected <owner>/<repo>#<number>)", s)
	}
	owner, repo, ok := strings.Cut(repoPart, "/")
	if !ok || strings.Contains(repo, "/") {
		return prRef{}, fmt.Errorf("invalid --pr %q (expected <owner>/<repo>#<number>)", s)
	}
	if err := validPRRefSegment("owner", owner); err != nil {
		return prRef{}, fmt.Errorf("invalid --pr %q: %w", s, err)
	}
	if err := validPRRefSegment("repo", repo); err != nil {
		return prRef{}, fmt.Errorf("invalid --pr %q: %w", s, err)
	}
	for _, c := range numPart {
		if c < '0' || c > '9' {
			return prRef{}, fmt.Errorf("invalid --pr %q: PR number must be a positive integer", s)
		}
	}
	num, err := strconv.Atoi(numPart)
	if err != nil || num <= 0 {
		return prRef{}, fmt.Errorf("invalid --pr %q: PR number must be a positive integer", s)
	}
	return prRef{Owner: owner, Repo: repo, Number: num}, nil
}

// resolvePatchSourceFlags validates the mutually exclusive input mode flags and
// returns the effective patch/connector/target values plus the parsed PR ref
// when --pr shorthand is used.
func resolvePatchSourceFlags(patchFile, connector, target, pr string, prSet bool) (string, string, string, *prRef, error) {
	patchFile = strings.TrimSpace(patchFile)
	connector = strings.TrimSpace(connector)
	target = strings.TrimSpace(target)
	pr = strings.TrimSpace(pr)

	if prSet && pr == "" {
		return "", "", "", nil, errors.New("--pr must not be empty")
	}
	if pr != "" {
		if patchFile != "" || target != "" {
			return "", "", "", nil, errors.New("--pr is mutually exclusive with --patch and --target")
		}
		ref, err := parsePRRef(pr)
		if err != nil {
			return "", "", "", nil, err
		}
		if connector != "" && connector != "github" {
			return "", "", "", nil, fmt.Errorf("--pr only supports --connector github (got %q)", connector)
		}
		return "", "github", ref.DiffTarget(), &ref, nil
	}

	if err := validatePatchSourceFlags(patchFile, connector, target); err != nil {
		return "", "", "", nil, err
	}
	return patchFile, connector, target, nil, nil
}

// prStagingPlan captures validated pre-Point-A GitHub outbox staging flags.
type prStagingPlan struct {
	Ref         prRef
	Comment     bool
	StatusCtx   string
	CommitSHA   string
	StageStatus bool
}

type githubCommentPayload struct {
	Repo string `json:"repo"`
	Body string `json:"body"`
}

type githubStatusPayload struct {
	Repo        string `json:"repo"`
	State       string `json:"state"`
	Context     string `json:"context"`
	Description string `json:"description"`
}

func isHexSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// buildPRStagingPlan validates all staging flags up front (fail closed, exit 2)
// before any backend call is made.
func buildPRStagingPlan(stageComment bool, stageStatus string, stageStatusSet bool, commitSHA string, commitSHASet bool, connector, target string, ref *prRef) (*prStagingPlan, error) {
	if stageStatusSet {
		for _, r := range stageStatus {
			if r < 0x20 || r == 0x7f {
				return nil, fmt.Errorf("invalid --stage-status context %q (must be <= 100 chars, no control characters)", stageStatus)
			}
		}
	}
	stageStatus = strings.TrimSpace(stageStatus)
	commitSHA = strings.TrimSpace(commitSHA)

	if (commitSHASet || commitSHA != "") && !stageStatusSet {
		return nil, errors.New("--commit-sha requires --stage-status")
	}
	if !stageComment && !stageStatusSet {
		return nil, nil
	}

	var resolved prRef
	switch {
	case ref != nil:
		resolved = *ref
	case strings.TrimSpace(connector) == "github" && strings.HasPrefix(strings.TrimSpace(target), "pr-diff:"):
		parsed, err := parsePRRef(strings.TrimPrefix(strings.TrimSpace(target), "pr-diff:"))
		if err != nil {
			return nil, fmt.Errorf("cannot resolve PR reference from --target: %w", err)
		}
		resolved = parsed
	default:
		return nil, errors.New("--stage-comment/--stage-status require --pr <owner>/<repo>#<number> (or --connector github --target pr-diff:<owner>/<repo>#<number>)")
	}

	plan := &prStagingPlan{
		Ref:         resolved,
		Comment:     stageComment,
		StatusCtx:   stageStatus,
		CommitSHA:   commitSHA,
		StageStatus: stageStatusSet,
	}
	if stageStatusSet {
		if stageStatus == "" {
			return nil, errors.New("--stage-status requires a non-empty status context")
		}
		if len(stageStatus) > 100 {
			return nil, fmt.Errorf("invalid --stage-status context %q (must be <= 100 chars, no control characters)", stageStatus)
		}
		if commitSHA == "" {
			return nil, errors.New("--stage-status requires --commit-sha <40-or-64-hex-sha>")
		}
		if !isHexSHA(commitSHA) {
			return nil, fmt.Errorf("invalid --commit-sha %q (must be 40 or 64 hex characters)", commitSHA)
		}
	}
	return plan, nil
}

func buildPRCommentBody(r PRCheckReport, ref prRef) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### aion-sandbox PR verification: %s\n\n", r.Status)
	fmt.Fprintf(&b, "- PR: `%s`\n", ref.String())
	fmt.Fprintf(&b, "- Branch: `%s`\n", r.BranchID)
	fmt.Fprintf(&b, "- Source: `%s`\n", r.Source)
	if r.ProvenanceSHA256 != "" {
		fmt.Fprintf(&b, "- Provenance: `%s`\n", r.ProvenanceSHA256)
	}
	fmt.Fprintf(&b, "- Taint watermark: %d\n", r.TaintWatermark)
	if r.Proof != nil {
		p := r.Proof
		if p.ProposalDigest != "" {
			fmt.Fprintf(&b, "- Proposal digest: `%s`\n", p.ProposalDigest)
		}
		if p.RuleSuiteDigest != "" {
			fmt.Fprintf(&b, "- Rule suite digest: `%s`\n", p.RuleSuiteDigest)
		}
		if p.EvidenceDigest != "" {
			fmt.Fprintf(&b, "- Evidence digest: `%s`\n", p.EvidenceDigest)
		}
		fmt.Fprintf(&b, "- Taint level: %d\n", p.Brief.TaintLevel)
		if len(p.Brief.FilesChanged) > 0 {
			fmt.Fprintf(&b, "- Files changed: %s\n", strings.Join(p.Brief.FilesChanged, ", "))
		}
	}
	if r.Scar != nil {
		fmt.Fprintf(&b, "- Scar reason: %s\n", strings.Join(strings.Fields(r.Scar.Reason), " "))
		if r.Scar.DiffDigest != "" {
			fmt.Fprintf(&b, "- Diff digest: `%s`\n", r.Scar.DiffDigest)
		}
	}
	b.WriteString("\nStaged outbox draft: no GitHub write occurs until a human signs the Seal in Ring UI.\n")
	return b.String()
}

func buildPRStatusDescription(r PRCheckReport) string {
	var desc string
	if r.Status == "verified" {
		desc = fmt.Sprintf("aion-sandbox verified branch %s", r.BranchID)
	} else if r.Scar != nil && strings.TrimSpace(r.Scar.Reason) != "" {
		desc = fmt.Sprintf("aion-sandbox pruned branch %s: %s", r.BranchID, r.Scar.Reason)
	} else {
		desc = fmt.Sprintf("aion-sandbox pruned branch %s", r.BranchID)
	}
	desc = strings.Join(strings.Fields(desc), " ")
	if rs := []rune(desc); len(rs) > 140 {
		desc = string(rs[:137]) + "..."
	}
	return desc
}

func stagePRDrafts(ctx context.Context, cli *client.Client, repoDir string, plan *prStagingPlan, report PRCheckReport) ([]client.GateDraft, error) {
	var drafts []client.GateDraft
	if plan == nil {
		return nil, nil
	}
	if plan.Comment {
		payload, err := json.Marshal(githubCommentPayload{
			Repo: plan.Ref.RepoSlug(),
			Body: buildPRCommentBody(report, plan.Ref),
		})
		if err != nil {
			return drafts, fmt.Errorf("encode comment draft payload: %w", err)
		}
		draft, err := cli.GateStage(ctx, client.GateStageRequest{
			RepoDir:   repoDir,
			BoxID:     report.BranchID,
			Connector: "github",
			Operation: "comment",
			Target:    plan.Ref.String(),
			SlotKey:   "pr-comment:" + report.BranchID,
			Payload:   payload,
		})
		if err != nil {
			return drafts, fmt.Errorf("stage github comment draft: %w", err)
		}
		drafts = append(drafts, *draft)
	}
	if plan.StageStatus {
		state := "failure"
		if report.Status == "verified" {
			state = "success"
		}
		payload, err := json.Marshal(githubStatusPayload{
			Repo:        plan.Ref.RepoSlug(),
			State:       state,
			Context:     plan.StatusCtx,
			Description: buildPRStatusDescription(report),
		})
		if err != nil {
			return drafts, fmt.Errorf("encode status draft payload: %w", err)
		}
		draft, err := cli.GateStage(ctx, client.GateStageRequest{
			RepoDir:   repoDir,
			BoxID:     report.BranchID,
			Connector: "github",
			Operation: "status",
			Target:    plan.Ref.RepoSlug() + "@" + plan.CommitSHA,
			SlotKey:   "pr-status:" + plan.StatusCtx + ":" + report.BranchID,
			Payload:   payload,
		})
		if err != nil {
			return drafts, fmt.Errorf("stage github status draft: %w", err)
		}
		drafts = append(drafts, *draft)
	}
	return drafts, nil
}

func validatePatchBytes(data []byte) error {
	if len(data) > maxPatchBytes {
		return fmt.Errorf("patch data exceeds %d bytes", maxPatchBytes)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return errors.New("patch data contains NUL byte (0x00)")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return errors.New("patch data is empty")
	}
	return nil
}

func readPatchFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read patch file %q: %w", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPatchBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read patch file %q: %w", path, err)
	}
	if err := validatePatchBytes(data); err != nil {
		return nil, fmt.Errorf("patch file %q: %w", path, err)
	}
	return data, nil
}

func ingestPatch(ctx context.Context, cli *client.Client, repoDir, branchID, patchFile, connector, target string) (*patchSource, error) {
	if err := validatePatchSourceFlags(patchFile, connector, target); err != nil {
		return nil, inputErr(err)
	}
	if strings.TrimSpace(patchFile) == "" {
		conn := strings.TrimSpace(connector)
		targ := strings.TrimSpace(target)
		res, err := cli.GateObserve(ctx, client.GateObserveRequest{
			RepoDir:   repoDir,
			BoxID:     branchID,
			Connector: conn,
			Target:    targ,
		})
		if err != nil {
			return nil, fmt.Errorf("gate observe: %w", err)
		}
		data := []byte(res.Data)
		if err := validatePatchBytes(data); err != nil {
			return nil, inputErr(fmt.Errorf("gate observe data: %w", err))
		}
		return &patchSource{
			Source:           fmt.Sprintf("connector:%s:%s", conn, targ),
			Patch:            data,
			ProvenanceSHA256: res.ProvenanceSHA256,
			TaintWatermark:   res.TaintWatermark,
		}, nil
	}
	path := strings.TrimSpace(patchFile)
	data, err := readPatchFile(path)
	if err != nil {
		return nil, inputErr(err)
	}
	return &patchSource{
		Source: "patch:" + path,
		Patch:  data,
	}, nil
}

// buildPatchApplyCommand produces a POSIX sh command that base64-decodes patchBytes
// into a temp file, applies it cleanly, and removes the temp file via trap before
// postCmd (if non-empty) runs. All apply work and cleanup happen inside a dedicated
// subshell so postCmd cannot redirect cleanup (e.g. by reassigning p) or bypass it
// (e.g. via exec). Base64 is pure ASCII and requires no shell escaping.
func buildPatchApplyCommand(patchBytes []byte, postCmd string) (string, error) {
	if len(patchBytes) == 0 {
		return "", errors.New("patch is empty")
	}
	if bytes.IndexByte(patchBytes, 0) >= 0 {
		return "", errors.New("patch contains NUL byte (0x00)")
	}
	encoded := base64.StdEncoding.EncodeToString(patchBytes)
	var b strings.Builder
	b.WriteString("(\n")
	b.WriteString("p=$(mktemp) || exit 1\n")
	b.WriteString("trap 'rm -f \"$p\"' EXIT INT TERM\n")
	b.WriteString("printf '%s' '")
	b.WriteString(encoded)
	b.WriteString("' | base64 -d > \"$p\" || exit 1\n")
	b.WriteString("if command -v git >/dev/null 2>&1; then\n")
	b.WriteString("  git apply --check \"$p\" && git apply \"$p\" || exit 1\n")
	b.WriteString("elif command -v patch >/dev/null 2>&1; then\n")
	b.WriteString("  if patch --version >/dev/null 2>&1; then\n")
	b.WriteString("    patch -p1 --batch --forward --no-backup-if-mismatch -i \"$p\" || exit 1\n")
	b.WriteString("  else\n")
	b.WriteString("    patch -p1 -N -i \"$p\" || exit 1\n")
	b.WriteString("  fi\n")
	b.WriteString("else\n")
	b.WriteString("  printf 'patch apply failed: neither git nor patch is installed\\n' >&2\n")
	b.WriteString("  exit 127\n")
	b.WriteString("fi\n")
	b.WriteString(")")
	if strings.TrimSpace(postCmd) != "" {
		b.WriteString(" && (\n")
		b.WriteString(postCmd)
		b.WriteString("\n)")
	}
	b.WriteString("\n")
	return b.String(), nil
}

func resolvePRFormat(fs *flag.FlagSet, format string, jsonOut bool) (string, error) {
	formatSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "format" {
			formatSet = true
		}
	})
	if jsonOut {
		if formatSet && strings.TrimSpace(format) != "json" {
			return "", errors.New("--json conflicts with --format")
		}
		format = "json"
	}
	format = strings.ToLower(strings.TrimSpace(format))
	switch format {
	case "text", "json", "markdown":
		return format, nil
	default:
		return "", fmt.Errorf("invalid --format %q (must be text, json, or markdown)", format)
	}
}

func runPRCheck(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var (
		repoDir      string
		ruleCmd      string
		patchFile    string
		connector    string
		target       string
		pr           string
		stageComment bool
		stageStatus  string
		commitSHA    string
		branchID     string
		imageName    string
		objective    string
		ringID       string
		format       string
		timeout      time.Duration
		pinBase      stringSliceFlag
		protect      stringSliceFlag
		allowPrefix  stringSliceFlag
		jsonOut      bool
	)
	ringID = strings.TrimSpace(getenv("BOLE_RING_ID"))
	objective = "Verify untrusted PR patch"
	branchID = "pr-" + randomHex(4)

	fs := flag.NewFlagSet("pr check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.StringVar(&repoDir, "repo", "", "target repository directory on boled")
	fs.StringVar(&ruleCmd, "rule", "", "clean-room Judge verification command")
	fs.StringVar(&patchFile, "patch", "", "path to local unified diff / git patch file")
	fs.StringVar(&pr, "pr", "", "GitHub PR reference <owner>/<repo>#<number> (zero-key via connector github)")
	fs.StringVar(&connector, "connector", "", "zero-key gate connector name")
	fs.StringVar(&target, "target", "", "zero-key gate target")
	fs.BoolVar(&stageComment, "stage-comment", false, "stage a GitHub verification summary comment draft (pre-Point-A outbox)")
	fs.StringVar(&stageStatus, "stage-status", "", "stage a GitHub commit status draft with this context (requires --commit-sha)")
	fs.StringVar(&commitSHA, "commit-sha", "", "commit SHA (40 or 64 hex) for --stage-status")
	fs.Var(&pinBase, "pin-base", "base-pinned path that PR patches may not modify (repeatable)")
	fs.Var(&protect, "protect", "protected path that candidates may not modify (repeatable)")
	fs.Var(&allowPrefix, "allow-prefix", "allowed write path prefix (repeatable)")
	fs.StringVar(&branchID, "branch", branchID, "candidate branch ID")
	fs.StringVar(&imageName, "image", "", "optional sandbox image name")
	fs.StringVar(&objective, "objective", objective, "goal objective description")
	fs.StringVar(&ringID, "ring-id", ringID, "enrolled Ring ID (env: BOLE_RING_ID)")
	fs.DurationVar(&timeout, "timeout", 5*time.Minute, "wall-clock timeout for verification")
	fs.StringVar(&format, "format", "text", "output format: text, json, or markdown")
	fs.BoolVar(&jsonOut, "json", false, "alias for --format json")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(fs.Args()) > 0 {
		fmt.Fprintln(stderr, "error: unexpected positional arguments for pr check")
		return 2
	}
	format, err := resolvePRFormat(fs, format, jsonOut)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	repoDir = strings.TrimSpace(repoDir)
	ruleCmd = strings.TrimSpace(ruleCmd)
	branchID = strings.TrimSpace(branchID)
	if repoDir == "" || ruleCmd == "" {
		fmt.Fprintln(stderr, "error: --repo and --rule are required")
		return 2
	}
	if branchID == "" {
		fmt.Fprintln(stderr, "error: --branch must not be empty")
		return 2
	}
	var prSet, stageStatusSet, commitSHASet bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "pr":
			prSet = true
		case "stage-status":
			stageStatusSet = true
		case "commit-sha":
			commitSHASet = true
		}
	})
	resolvedPatch, resolvedConnector, resolvedTarget, prRef, err := resolvePatchSourceFlags(patchFile, connector, target, pr, prSet)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	stagingPlan, err := buildPRStagingPlan(stageComment, stageStatus, stageStatusSet, commitSHA, commitSHASet, resolvedConnector, resolvedTarget, prRef)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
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

	src, err := ingestPatch(runCtx, cli, repoDir, branchID, resolvedPatch, resolvedConnector, resolvedTarget)
	if err != nil {
		var ie *inputError
		fmt.Fprintf(stderr, "error: %v\n", err)
		if errors.As(err, &ie) {
			return 2
		}
		return 1
	}

	applyCmd, err := buildPatchApplyCommand(src.Patch, "")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	quota := client.DefaultQuota()
	quota.MaxWallTime = timeout
	if strings.TrimSpace(objective) == "" {
		objective = "Verify untrusted PR patch"
	}

	resp, err := cli.Evolve(runCtx, client.EvolveRequest{
		RepoDir:   repoDir,
		BranchID:  branchID,
		ImageName: strings.TrimSpace(imageName),
		Command:   applyCmd,
		Goal: client.Goal{
			Objective: objective,
			Rules: client.RuleSuite{
				ID:              "pr-check-rule",
				Command:         ruleCmd,
				ProtectedPaths:  []string(protect),
				PinnedBasePaths: []string(pinBase),
				AllowedPrefixes: []string(allowPrefix),
			},
			Quota:        quota,
			IssuedByRing: resolvedRingID,
			IssuedAt:     time.Now().UTC(),
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: pr check failed: %v\n", err)
		var apiErr *client.APIError
		if errors.As(err, &apiErr) && strings.TrimSpace(apiErr.Output) != "" {
			fmt.Fprintf(stderr, "output:\n%s\n", strings.TrimSpace(apiErr.Output))
		}
		return 1
	}

	report := PRCheckReport{
		Status:           resp.Status,
		BranchID:         resp.BranchID,
		RepoDir:          repoDir,
		Source:           src.Source,
		PinnedBasePaths:  []string(pinBase),
		ProtectedPaths:   []string(protect),
		ProvenanceSHA256: src.ProvenanceSHA256,
		TaintWatermark:   src.TaintWatermark,
		Driver:           resp.Driver,
		Proof:            resp.Proof,
		Scar:             resp.Scar,
	}
	if strings.TrimSpace(report.BranchID) == "" {
		report.BranchID = branchID
	}
	var stageErr error
	if stagingPlan != nil {
		drafts, err := stagePRDrafts(runCtx, cli, repoDir, stagingPlan, report)
		report.StagedDrafts = drafts
		if err != nil {
			stageErr = err
			fmt.Fprintf(stderr, "error: %v\n", err)
		}
	}
	if err := renderPRCheckReport(stdout, format, report); err != nil {
		fmt.Fprintf(stderr, "error: render report: %v\n", err)
		return 1
	}
	if stageErr != nil {
		return 1
	}
	if report.Status == "verified" {
		return 0
	}
	return 1
}

func runPRRace(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var (
		repoDir     string
		ruleCmd     string
		patchFile   string
		connector   string
		target      string
		pr          string
		branchID    string
		ringID      string
		format      string
		timeout     time.Duration
		count       int
		cmdSpec     stringSliceFlag
		keepAll     bool
		freeze      bool
		jsonOut     bool
		pinBase     stringSliceFlag
		protect     stringSliceFlag
		allowPrefix stringSliceFlag
	)
	ringID = strings.TrimSpace(getenv("BOLE_RING_ID"))
	branchID = "pr-race-" + randomHex(4)

	fs := flag.NewFlagSet("pr race", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.StringVar(&repoDir, "repo", "", "target repository directory on boled")
	fs.StringVar(&ruleCmd, "rule", "", "clean-room Judge verification command")
	fs.StringVar(&patchFile, "patch", "", "path to local unified diff / git patch file")
	fs.StringVar(&pr, "pr", "", "GitHub PR reference <owner>/<repo>#<number> (zero-key via connector github)")
	fs.StringVar(&connector, "connector", "", "zero-key gate connector name")
	fs.StringVar(&target, "target", "", "zero-key gate target")
	fs.Var(&pinBase, "pin-base", "base-pinned path that PR patches may not modify (repeatable)")
	fs.Var(&protect, "protect", "protected path that candidates may not modify (repeatable)")
	fs.Var(&allowPrefix, "allow-prefix", "allowed write path prefix (repeatable)")
	fs.StringVar(&branchID, "branch", branchID, "branch/box ID prefix for gate observation")
	fs.StringVar(&ringID, "ring-id", ringID, "enrolled Ring ID (env: BOLE_RING_ID)")
	fs.DurationVar(&timeout, "timeout", 5*time.Minute, "wall-clock timeout for race")
	fs.IntVar(&count, "count", 2, "number of parallel branches (1..8) when using -- <cmd...>")
	fs.Var(&cmdSpec, "cmd", "competing strategy in <branch=command> format (repeatable)")
	fs.BoolVar(&keepAll, "keep-all", false, "keep all clean-room survivors for Human Judge comparison")
	fs.BoolVar(&freeze, "freeze", false, "freeze surviving box(es) immediately")
	fs.StringVar(&format, "format", "text", "output format: text, json, or markdown")
	fs.BoolVar(&jsonOut, "json", false, "alias for --format json")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	format, err := resolvePRFormat(fs, format, jsonOut)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	repoDir = strings.TrimSpace(repoDir)
	ruleCmd = strings.TrimSpace(ruleCmd)
	branchID = strings.TrimSpace(branchID)
	if repoDir == "" || ruleCmd == "" {
		fmt.Fprintln(stderr, "error: --repo and --rule are required")
		return 2
	}
	if branchID == "" {
		fmt.Fprintln(stderr, "error: --branch must not be empty")
		return 2
	}
	prSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "pr" {
			prSet = true
		}
	})
	resolvedPatch, resolvedConnector, resolvedTarget, _, err := resolvePatchSourceFlags(patchFile, connector, target, pr, prSet)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	positional := fs.Args()
	if len(cmdSpec) > 0 && len(positional) > 0 {
		fmt.Fprintln(stderr, "error: --cmd and positional -- <cmd...> are mutually exclusive")
		return 2
	}
	if len(cmdSpec) == 0 && len(positional) == 0 {
		fmt.Fprintln(stderr, "error: either --cmd <branch=command> or -- <cmd...> is required")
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
	if count < 1 || count > 8 {
		fmt.Fprintln(stderr, "error: --count must be between 1 and 8")
		return 2
	}

	type strategy struct {
		branchID string
		command  string
	}
	var strategies []strategy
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
			strategies = append(strategies, strategy{branchID: branch, command: cmd})
		}
	} else {
		singleCmd := formatAgentCommand(positional)
		if singleCmd == "" {
			fmt.Fprintln(stderr, "error: either --cmd <branch=command> or -- <cmd...> is required")
			return 2
		}
		strategies = []strategy{{command: singleCmd}}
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

	src, err := ingestPatch(runCtx, cli, repoDir, branchID, resolvedPatch, resolvedConnector, resolvedTarget)
	if err != nil {
		var ie *inputError
		fmt.Fprintf(stderr, "error: %v\n", err)
		if errors.As(err, &ie) {
			return 2
		}
		return 1
	}

	candidates := make([]client.RaceCandidate, 0, len(strategies))
	for _, s := range strategies {
		wrapped, err := buildPatchApplyCommand(src.Patch, s.command)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		candidates = append(candidates, client.RaceCandidate{
			BranchID: s.branchID,
			Command:  wrapped,
		})
	}

	quota := client.DefaultQuota()
	quota.MaxWallTime = timeout

	res, err := cli.Race(runCtx, client.RaceAPIPayload{
		RepoDir: repoDir,
		Race: client.RaceRequest{
			Goal: client.Goal{
				Objective: "Verify untrusted PR patch race",
				Rules: client.RuleSuite{
					ID:              "pr-race-rule",
					Command:         ruleCmd,
					ProtectedPaths:  []string(protect),
					PinnedBasePaths: []string(pinBase),
					AllowedPrefixes: []string(allowPrefix),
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
		fmt.Fprintf(stderr, "error: pr race failed: %v\n", err)
		return 1
	}

	passed := res.WinnerProof != nil || len(res.Survivors) > 0
	status := "pruned"
	if passed {
		status = "verified"
	}
	report := PRRaceReport{
		Status:           status,
		GoalID:           res.GoalID,
		JudgeMode:        res.JudgeMode,
		BranchID:         branchID,
		RepoDir:          repoDir,
		Source:           src.Source,
		PinnedBasePaths:  []string(pinBase),
		ProtectedPaths:   []string(protect),
		ProvenanceSHA256: src.ProvenanceSHA256,
		TaintWatermark:   src.TaintWatermark,
		WinnerBranchID:   res.WinnerBranchID,
		WinnerFrozen:     res.WinnerFrozen,
		WinnerProof:      res.WinnerProof,
		Survivors:        res.Survivors,
		PrunedCount:      res.PrunedCount,
		Outcomes:         res.Outcomes,
		DurationMS:       res.DurationMS,
	}
	if err := renderPRRaceReport(stdout, format, report); err != nil {
		fmt.Fprintf(stderr, "error: render report: %v\n", err)
		return 1
	}
	if passed {
		return 0
	}
	return 1
}

func renderPRCheckReport(w io.Writer, format string, r PRCheckReport) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case "markdown":
		return renderPRCheckMarkdown(w, r)
	default:
		return renderPRCheckText(w, r)
	}
}

func renderPRCheckText(w io.Writer, r PRCheckReport) error {
	fmt.Fprintf(w, "status:            %s\n", r.Status)
	fmt.Fprintf(w, "branch:            %s\n", r.BranchID)
	fmt.Fprintf(w, "repo_dir:          %s\n", r.RepoDir)
	fmt.Fprintf(w, "source:            %s\n", r.Source)
	if r.ProvenanceSHA256 != "" {
		fmt.Fprintf(w, "provenance_sha256: %s\n", r.ProvenanceSHA256)
	}
	fmt.Fprintf(w, "taint_watermark:   %d\n", r.TaintWatermark)
	if len(r.PinnedBasePaths) > 0 {
		fmt.Fprintf(w, "pinned_base_paths: %s\n", strings.Join(r.PinnedBasePaths, ", "))
	}
	if len(r.ProtectedPaths) > 0 {
		fmt.Fprintf(w, "protected_paths:   %s\n", strings.Join(r.ProtectedPaths, ", "))
	}
	if r.Driver != "" {
		fmt.Fprintf(w, "driver:            %s\n", r.Driver)
	}
	if r.Proof != nil {
		p := r.Proof
		fmt.Fprintf(w, "base:              %s\n", p.Base)
		fmt.Fprintf(w, "proposal_digest:   %s\n", p.ProposalDigest)
		if p.GoalID != "" {
			fmt.Fprintf(w, "goal_id:           %s\n", p.GoalID)
		}
		if p.GoalDigest != "" {
			fmt.Fprintf(w, "goal_digest:       %s\n", p.GoalDigest)
		}
		if p.RuleSuiteDigest != "" {
			fmt.Fprintf(w, "rule_suite_digest: %s\n", p.RuleSuiteDigest)
		}
		if p.EvidenceDigest != "" {
			fmt.Fprintf(w, "evidence_digest:   %s\n", p.EvidenceDigest)
		}
		fmt.Fprintf(w, "files_changed:     %s\n", strings.Join(p.Brief.FilesChanged, ", "))
		fmt.Fprintf(w, "taint_level:       %d\n", p.Brief.TaintLevel)
		if strings.TrimSpace(p.ProbeOutput) != "" {
			fmt.Fprintf(w, "probe_output:\n%s\n", strings.TrimSpace(p.ProbeOutput))
		}
	}
	if r.Scar != nil {
		fmt.Fprintf(w, "scar_reason:       %s\n", r.Scar.Reason)
		fmt.Fprintf(w, "scar_diff:         %s\n", r.Scar.DiffDigest)
		if r.Scar.ProposalDigest != "" {
			fmt.Fprintf(w, "scar_proposal:     %s\n", r.Scar.ProposalDigest)
		}
		if strings.TrimSpace(r.Scar.Output) != "" {
			fmt.Fprintf(w, "scar_output:\n%s\n", strings.TrimSpace(r.Scar.Output))
		}
	}
	if len(r.StagedDrafts) > 0 {
		fmt.Fprintf(w, "staged_drafts:     %d\n", len(r.StagedDrafts))
		for _, d := range r.StagedDrafts {
			fmt.Fprintf(w, "  draft:           id=%s operation=%s target=%s status=%s\n", d.ID, d.Operation, d.Target, d.Status)
		}
	}
	return nil
}

func renderPRCheckMarkdown(w io.Writer, r PRCheckReport) error {
	fmt.Fprintln(w, "## aion-sandbox PR Verification")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Field | Value |")
	fmt.Fprintln(w, "| --- | --- |")
	row := func(k, v string) {
		fmt.Fprintf(w, "| %s | %s |\n", mdCell(k), mdCell(v))
	}
	row("Verdict", r.Status)
	row("Branch", r.BranchID)
	row("Source", r.Source)
	if r.ProvenanceSHA256 != "" {
		row("Provenance SHA256", r.ProvenanceSHA256)
	}
	row("Taint Watermark", fmt.Sprintf("%d", r.TaintWatermark))

	base, proposal, ruleSuite, evidence := "--", "--", "--", "--"
	files, taint, scarReason := "--", "--", "--"
	if r.Proof != nil {
		p := r.Proof
		if p.Base != "" {
			base = p.Base
		}
		if p.ProposalDigest != "" {
			proposal = p.ProposalDigest
		}
		if p.RuleSuiteDigest != "" {
			ruleSuite = p.RuleSuiteDigest
		}
		if p.EvidenceDigest != "" {
			evidence = p.EvidenceDigest
		}
		if len(p.Brief.FilesChanged) > 0 {
			files = strings.Join(p.Brief.FilesChanged, ", ")
		}
		taint = fmt.Sprintf("%d", p.Brief.TaintLevel)
	}
	if r.Scar != nil {
		if r.Scar.Base != "" {
			base = r.Scar.Base
		}
		if r.Scar.ProposalDigest != "" {
			proposal = r.Scar.ProposalDigest
		}
		if r.Scar.Reason != "" {
			scarReason = r.Scar.Reason
		}
	}
	row("Base", base)
	row("Proposal Digest", proposal)
	row("Rule Suite Digest", ruleSuite)
	row("Evidence Digest", evidence)
	row("Files Changed", files)
	row("Taint Level", taint)
	if r.Scar != nil {
		row("Scar Reason", scarReason)
	}
	if len(r.StagedDrafts) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "### Staged Drafts")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| ID | Operation | Target | Status |")
		fmt.Fprintln(w, "| --- | --- | --- | --- |")
		for _, d := range r.StagedDrafts {
			fmt.Fprintf(w, "| %s | %s | %s | %s |\n",
				mdCell(d.ID), mdCell(d.Operation), mdCell(d.Target), mdCell(d.Status))
		}
	}
	return nil
}

func renderPRRaceReport(w io.Writer, format string, r PRRaceReport) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case "markdown":
		return renderPRRaceMarkdown(w, r)
	default:
		return renderPRRaceText(w, r)
	}
}

func renderPRRaceText(w io.Writer, r PRRaceReport) error {
	winner := r.WinnerBranchID
	if winner == "" {
		winner = "none"
	}
	fmt.Fprintf(w, "status:            %s\n", r.Status)
	fmt.Fprintf(w, "goal_id:           %s\n", r.GoalID)
	fmt.Fprintf(w, "judge_mode:        %s\n", r.JudgeMode)
	fmt.Fprintf(w, "winner:            %s (frozen=%v)\n", winner, r.WinnerFrozen)
	fmt.Fprintf(w, "pruned_count:      %d\n", r.PrunedCount)
	fmt.Fprintf(w, "duration_ms:       %d\n", r.DurationMS)
	fmt.Fprintf(w, "repo_dir:          %s\n", r.RepoDir)
	fmt.Fprintf(w, "source:            %s\n", r.Source)
	if r.ProvenanceSHA256 != "" {
		fmt.Fprintf(w, "provenance_sha256: %s\n", r.ProvenanceSHA256)
	}
	fmt.Fprintf(w, "taint_watermark:   %d\n", r.TaintWatermark)
	if len(r.PinnedBasePaths) > 0 {
		fmt.Fprintf(w, "pinned_base_paths: %s\n", strings.Join(r.PinnedBasePaths, ", "))
	}
	if len(r.ProtectedPaths) > 0 {
		fmt.Fprintf(w, "protected_paths:   %s\n", strings.Join(r.ProtectedPaths, ", "))
	}
	if len(r.Survivors) > 0 {
		names := make([]string, 0, len(r.Survivors))
		for _, s := range r.Survivors {
			names = append(names, s.BranchID)
		}
		fmt.Fprintf(w, "survivors:         %s\n", strings.Join(names, ", "))
	}
	if r.WinnerProof != nil {
		p := r.WinnerProof
		fmt.Fprintf(w, "base:              %s\n", p.Base)
		fmt.Fprintf(w, "proposal_digest:   %s\n", p.ProposalDigest)
		if p.RuleSuiteDigest != "" {
			fmt.Fprintf(w, "rule_suite_digest: %s\n", p.RuleSuiteDigest)
		}
		if p.EvidenceDigest != "" {
			fmt.Fprintf(w, "evidence_digest:   %s\n", p.EvidenceDigest)
		}
		fmt.Fprintf(w, "files_changed:     %s\n", strings.Join(p.Brief.FilesChanged, ", "))
		fmt.Fprintf(w, "taint_level:       %d\n", p.Brief.TaintLevel)
	}

	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "\nBRANCH\tSTATUS\tDRIVER\tDURATION_MS\tSCAR_REASON")
	for _, o := range r.Outcomes {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", o.BranchID, o.Status, o.Driver, o.DurationMS, o.ScarReason)
	}
	return tw.Flush()
}

func renderPRRaceMarkdown(w io.Writer, r PRRaceReport) error {
	fmt.Fprintln(w, "## aion-sandbox PR Race")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Field | Value |")
	fmt.Fprintln(w, "| --- | --- |")
	row := func(k, v string) {
		fmt.Fprintf(w, "| %s | %s |\n", mdCell(k), mdCell(v))
	}
	winner := r.WinnerBranchID
	if winner == "" {
		winner = "none"
	}
	row("Verdict", r.Status)
	row("Goal ID", r.GoalID)
	row("Judge Mode", r.JudgeMode)
	row("Winner", winner)
	survivors := "--"
	if len(r.Survivors) > 0 {
		names := make([]string, 0, len(r.Survivors))
		for _, s := range r.Survivors {
			names = append(names, s.BranchID)
		}
		survivors = strings.Join(names, ", ")
	}
	row("Survivors", survivors)
	row("Pruned Count", fmt.Sprintf("%d", r.PrunedCount))
	row("Duration (ms)", fmt.Sprintf("%d", r.DurationMS))
	row("Source", r.Source)
	if r.ProvenanceSHA256 != "" {
		row("Provenance SHA256", r.ProvenanceSHA256)
	}
	row("Taint Watermark", fmt.Sprintf("%d", r.TaintWatermark))
	if r.WinnerProof != nil {
		p := r.WinnerProof
		row("Winner Base", p.Base)
		row("Winner Proposal Digest", p.ProposalDigest)
		row("Winner Rule Suite Digest", p.RuleSuiteDigest)
		row("Winner Evidence Digest", p.EvidenceDigest)
		row("Winner Files Changed", strings.Join(p.Brief.FilesChanged, ", "))
		row("Winner Taint Level", fmt.Sprintf("%d", p.Brief.TaintLevel))
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, "### Branch Outcomes")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Branch | Status | Driver | Duration (ms) | Scar Reason |")
	fmt.Fprintln(w, "| --- | --- | --- | --- | --- |")
	for _, o := range r.Outcomes {
		fmt.Fprintf(w, "| %s | %s | %s | %d | %s |\n",
			mdCell(o.BranchID), mdCell(o.Status), mdCell(o.Driver), o.DurationMS, mdCell(o.ScarReason))
	}
	return nil
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
