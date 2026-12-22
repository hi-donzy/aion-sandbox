package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/hi-donzy/aion-sandbox/internal/client"
)

const (
	handoffInspectForbiddenHint = "GET /v2/handoff requires an AdminToken on boled; the configured token is not authorized for handoff inspection"
	scheduleForbiddenHint       = "schedules require an AdminToken on boled (HTTP 403); the configured token is not authorized for /v2/schedules"
)

func runHandoff(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var (
		repoDir   string
		inspect   bool
		taskID    string
		goalID    string
		fromAgent string
		toAgent   string
		clearance int
		branchID  string
		imageName string
		jsonOut   bool
	)
	fs := flag.NewFlagSet("handoff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.StringVar(&repoDir, "repo", "", "target repository directory on boled")
	fs.BoolVar(&inspect, "inspect", false, "inspect the handoff view via GET /v2/handoff instead of performing a handoff")
	fs.StringVar(&taskID, "task", "", "task ID for --inspect")
	fs.StringVar(&goalID, "goal", "", "goal ID being handed off")
	fs.StringVar(&fromAgent, "from", "", "optional sending agent name")
	fs.StringVar(&toAgent, "to", "", "receiving agent name")
	fs.IntVar(&clearance, "clearance", 0, "clearance level (>= 0)")
	fs.StringVar(&branchID, "branch", "", "optional new candidate branch ID")
	fs.StringVar(&imageName, "image", "", "optional sandbox image name")
	fs.BoolVar(&jsonOut, "json", false, "output indented JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if clearance < 0 {
		fmt.Fprintln(stderr, "error: --clearance must be >= 0")
		return 2
	}

	if inspect {
		if len(fs.Args()) > 0 {
			fmt.Fprintln(stderr, "error: unexpected positional arguments for handoff --inspect")
			return 2
		}
		return runHandoffInspect(ctx, shared, strings.TrimSpace(repoDir), strings.TrimSpace(taskID), clearance, jsonOut, stdout, stderr)
	}

	goalTrim := strings.TrimSpace(goalID)
	toTrim := strings.TrimSpace(toAgent)
	if goalTrim == "" || toTrim == "" {
		fmt.Fprintln(stderr, "error: --goal and --to are required (or use --inspect)")
		return 2
	}
	agentCmd := formatAgentCommand(fs.Args())

	cli, err := shared.newClient(5*time.Minute + 15*time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	runCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	resp, err := cli.Handoff(runCtx, client.HandoffRequest{
		RepoDir:     strings.TrimSpace(repoDir),
		GoalID:      goalTrim,
		FromAgent:   strings.TrimSpace(fromAgent),
		ToAgent:     toTrim,
		ToClearance: clearance,
		NewBranchID: strings.TrimSpace(branchID),
		ImageName:   strings.TrimSpace(imageName),
		Command:     agentCmd,
	})
	if err != nil {
		if resp != nil && resp.Handoff.NewBranchID != "" {
			if jsonOut {
				enc := json.NewEncoder(stdout)
				enc.SetIndent("", "  ")
				if encErr := enc.Encode(resp); encErr != nil {
					fmt.Fprintf(stderr, "error: encode json: %v\n", encErr)
					return 1
				}
				fmt.Fprintf(stderr, "warning: handoff completed (new_branch_id=%s) but follow-up step failed: %v; do not retry handoff blindly\n", resp.Handoff.NewBranchID, err)
				return 1
			}
			h := resp.Handoff
			fmt.Fprintf(stdout, "status:          %s\n", resp.Status)
			fmt.Fprintf(stdout, "goal_id:         %s\n", h.GoalID)
			fmt.Fprintf(stdout, "new_branch_id:   %s\n", h.NewBranchID)
			fmt.Fprintf(stdout, "generation:      %d\n", h.Generation)
			fmt.Fprintf(stdout, "steps_remaining: %d\n", h.StepsRemaining)
			fmt.Fprintf(stdout, "memory_dir:      %s\n", h.MemoryDir)
			if strings.TrimSpace(resp.Output) != "" {
				fmt.Fprintf(stdout, "output:\n%s\n", strings.TrimSpace(resp.Output))
			}
			fmt.Fprintf(stderr, "warning: handoff completed (new_branch_id=%s) but follow-up step failed: %v; do not retry handoff blindly\n", h.NewBranchID, err)
			return 1
		}
		fmt.Fprintf(stderr, "error: handoff failed: %v\n", err)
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
		if strings.TrimSpace(resp.Error) != "" {
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "status:          %s\n", resp.Status)
	if resp.BranchID != "" {
		fmt.Fprintf(stdout, "branch:          %s\n", resp.BranchID)
	}
	if resp.Driver != "" {
		fmt.Fprintf(stdout, "driver:          %s\n", resp.Driver)
	}
	h := resp.Handoff
	fmt.Fprintf(stdout, "goal_id:         %s\n", h.GoalID)
	fmt.Fprintf(stdout, "from_agent:      %s\n", h.FromAgent)
	fmt.Fprintf(stdout, "to_agent:        %s\n", h.ToAgent)
	fmt.Fprintf(stdout, "generation:      %d\n", h.Generation)
	fmt.Fprintf(stdout, "new_branch_id:   %s\n", h.NewBranchID)
	fmt.Fprintf(stdout, "memory_dir:      %s\n", h.MemoryDir)
	fmt.Fprintf(stdout, "taint_watermark: %d\n", h.TaintWatermark)
	fmt.Fprintf(stdout, "steps_remaining: %d\n", h.StepsRemaining)
	fmt.Fprintf(stdout, "log_cursor_seq:  %d\n", h.LogCursorSeq)
	if resp.Proof != nil {
		fmt.Fprintf(stdout, "base:            %s\n", resp.Proof.Base)
		fmt.Fprintf(stdout, "proposal_digest: %s\n", resp.Proof.ProposalDigest)
	}
	if resp.Scar != nil {
		fmt.Fprintf(stderr, "scar_reason:     %s\n", resp.Scar.Reason)
	}
	if strings.TrimSpace(resp.Error) != "" {
		fmt.Fprintf(stderr, "error: %s\n", strings.TrimSpace(resp.Error))
		return 1
	}
	if strings.TrimSpace(resp.Output) != "" {
		fmt.Fprintf(stdout, "output:\n%s\n", strings.TrimSpace(resp.Output))
	}
	return 0
}

func runHandoffInspect(ctx context.Context, shared sharedFlags, repoDir, taskID string, clearance int, jsonOut bool, stdout, stderr io.Writer) int {
	cli, err := shared.newClient(45 * time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	inspectCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	view, err := cli.HandoffInspect(inspectCtx, repoDir, taskID, clearance)
	if err != nil {
		if client.IsForbidden(err) {
			fmt.Fprintf(stderr, "error: %s\n", handoffInspectForbiddenHint)
			fmt.Fprintf(stderr, "detail: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "error: handoff inspect failed: %v\n", err)
		return 1
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(view); err != nil {
			fmt.Fprintf(stderr, "error: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "task_id:         %s\n", view.TaskID)
	fmt.Fprintf(stdout, "cursor_seq:      %d\n", view.CursorSeq)
	fmt.Fprintf(stdout, "max_clearance:   %d\n", view.MaxClearance)
	fmt.Fprintf(stdout, "facts:           %d\n", len(view.Facts))
	fmt.Fprintf(stdout, "scars:           %d\n", len(view.Scars))
	fmt.Fprintf(stdout, "pending_actions: %d\n", len(view.PendingActs))
	for _, e := range view.Facts {
		fmt.Fprintf(stdout, "  fact  [%d] %s %s\n", e.Seq, e.Kind, e.Summary)
	}
	for _, e := range view.Scars {
		fmt.Fprintf(stdout, "  scar  [%d] %s %s\n", e.Seq, e.Kind, e.Summary)
	}
	for _, e := range view.PendingActs {
		fmt.Fprintf(stdout, "  act   [%d] %s %s\n", e.Seq, e.Kind, e.Summary)
	}
	return 0
}

func runSchedule(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printScheduleUsage(stderr)
		return 2
	}
	switch args[0] {
	case "list":
		return runScheduleList(ctx, args[1:], shared, getenv, stdout, stderr)
	case "add":
		return runScheduleAdd(ctx, args[1:], shared, getenv, stdout, stderr)
	case "run":
		return runScheduleRun(ctx, args[1:], shared, getenv, stdout, stderr)
	case "help", "-h", "--help":
		printScheduleUsage(stdout)
		return 2
	default:
		fmt.Fprintf(stderr, "unknown schedule subcommand %q\n\n", args[0])
		printScheduleUsage(stderr)
		return 2
	}
}

func printScheduleUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: aion-sandbox schedule <list|add|run> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  list   List scheduled jobs via GET /v2/schedules")
	fmt.Fprintln(w, "  add    Register a new scheduled job via POST /v2/schedules")
	fmt.Fprintln(w, "  run    Trigger a scheduled job immediately via POST /v2/schedules/run")
}

func runScheduleList(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var (
		repoDir string
		jsonOut bool
	)
	fs := flag.NewFlagSet("schedule list", flag.ContinueOnError)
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
	if len(fs.Args()) > 0 {
		fmt.Fprintln(stderr, "error: unexpected positional arguments for schedule list")
		return 2
	}

	cli, err := shared.newClient(45 * time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	listCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	jobs, err := cli.ListSchedules(listCtx, strings.TrimSpace(repoDir))
	if err != nil {
		if client.IsForbidden(err) {
			fmt.Fprintf(stderr, "error: %s\n", scheduleForbiddenHint)
			fmt.Fprintf(stderr, "detail: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "error: list schedules failed: %v\n", err)
		return 1
	}
	if jobs == nil {
		jobs = []client.CronJob{}
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(jobs); err != nil {
			fmt.Fprintf(stderr, "error: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tENABLED\tINTERVAL\tRUNS\tLAST_STATUS\tLAST_RUN")
	for _, j := range jobs {
		lastRun := "-"
		if !j.LastRunAt.IsZero() {
			lastRun = j.LastRunAt.UTC().Format(time.RFC3339)
		}
		lastStatus := strings.TrimSpace(j.LastStatus)
		if lastStatus == "" {
			lastStatus = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%v\t%ds\t%d\t%s\t%s\n",
			j.ID, j.Name, j.Enabled, j.IntervalSeconds, j.RunCount, lastStatus, lastRun)
	}
	_ = tw.Flush()
	return 0
}

func runScheduleAdd(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var (
		repoDir    string
		jobID      string
		name       string
		interval   int
		ruleCmd    string
		explicitNA bool
		pinBase    stringSliceFlag
		protect    stringSliceFlag
		allowPref  stringSliceFlag
		imageName  string
		objective  string
		ringID     string
		enabled    bool
		highRisk   bool
		jsonOut    bool
	)
	ringID = strings.TrimSpace(getenv("BOLE_RING_ID"))
	fs := flag.NewFlagSet("schedule add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.StringVar(&repoDir, "repo", "", "target repository directory on boled")
	fs.StringVar(&jobID, "id", "", "optional scheduled job ID")
	fs.StringVar(&name, "name", "", "optional scheduled job name")
	fs.IntVar(&interval, "interval", 0, "run interval in seconds (> 0)")
	fs.StringVar(&ruleCmd, "rule", "", "clean-room Judge verification command")
	fs.BoolVar(&explicitNA, "explicit-na", false, "mark the rule suite as explicitly N/A")
	fs.Var(&pinBase, "pin-base", "base-pinned path that the proposal may not modify (repeatable)")
	fs.Var(&protect, "protect", "protected path that the proposal may not modify (repeatable)")
	fs.Var(&allowPref, "allow-prefix", "allowed write path prefix (repeatable)")
	fs.StringVar(&imageName, "image", "dev-alpine", "sandbox image name")
	fs.StringVar(&objective, "objective", "", "goal objective description")
	fs.StringVar(&ringID, "ring-id", ringID, "enrolled Ring ID (env: BOLE_RING_ID)")
	fs.BoolVar(&enabled, "enabled", true, "whether the scheduled job is enabled")
	fs.BoolVar(&highRisk, "high-risk", false, "mark the goal as high risk")
	fs.BoolVar(&jsonOut, "json", false, "output indented JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if interval <= 0 {
		fmt.Fprintln(stderr, "error: --interval must be > 0")
		return 2
	}
	agentCmd := formatAgentCommand(fs.Args())
	if agentCmd == "" {
		fmt.Fprintln(stderr, "error: -- <cmd...> is required")
		return 2
	}
	imageName = strings.TrimSpace(imageName)
	if imageName == "" {
		imageName = "dev-alpine"
	}
	objective = strings.TrimSpace(objective)
	if objective == "" {
		objective = "aion-sandbox scheduled job"
	}

	cli, err := shared.newClient(45 * time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	addCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	resolvedRingID, err := resolveRingID(addCtx, cli, ringID)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	job, err := cli.AddSchedule(addCtx, client.AddScheduleRequest{
		RepoDir: strings.TrimSpace(repoDir),
		Job: client.CronJob{
			ID:              strings.TrimSpace(jobID),
			Name:            strings.TrimSpace(name),
			IntervalSeconds: interval,
			ImageName:       imageName,
			Command:         agentCmd,
			Goal: client.Goal{
				Objective: objective,
				Rules: client.RuleSuite{
					ID:              "schedule-rule",
					Command:         ruleCmd,
					ExplicitNA:      explicitNA,
					ProtectedPaths:  []string(protect),
					PinnedBasePaths: []string(pinBase),
					AllowedPrefixes: []string(allowPref),
				},
				HighRisk:     highRisk,
				Quota:        client.DefaultQuota(),
				IssuedByRing: resolvedRingID,
				IssuedAt:     time.Now().UTC(),
			},
			Enabled: enabled,
		},
	})
	if err != nil {
		if client.IsForbidden(err) {
			fmt.Fprintf(stderr, "error: %s\n", scheduleForbiddenHint)
			fmt.Fprintf(stderr, "detail: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "error: add schedule failed: %v\n", err)
		return 1
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(job); err != nil {
			fmt.Fprintf(stderr, "error: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "id:               %s\n", job.ID)
	fmt.Fprintf(stdout, "name:             %s\n", job.Name)
	fmt.Fprintf(stdout, "interval_seconds: %d\n", job.IntervalSeconds)
	fmt.Fprintf(stdout, "image:            %s\n", job.ImageName)
	fmt.Fprintf(stdout, "enabled:          %v\n", job.Enabled)
	fmt.Fprintf(stdout, "command:          %s\n", job.Command)
	if job.Goal.IssuedByRing != "" {
		fmt.Fprintf(stdout, "ring_id:          %s\n", job.Goal.IssuedByRing)
	}
	return 0
}

func runScheduleRun(ctx context.Context, args []string, shared sharedFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	var (
		repoDir string
		jobID   string
		jsonOut bool
	)
	fs := flag.NewFlagSet("schedule run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindSharedFlags(fs, &shared, getenv)
	fs.StringVar(&repoDir, "repo", "", "target repository directory on boled")
	fs.StringVar(&jobID, "id", "", "scheduled job ID to run immediately")
	fs.BoolVar(&jsonOut, "json", false, "output indented JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(fs.Args()) > 0 {
		fmt.Fprintln(stderr, "error: unexpected positional arguments for schedule run")
		return 2
	}
	jobTrim := strings.TrimSpace(jobID)
	if jobTrim == "" {
		fmt.Fprintln(stderr, "error: --id is required")
		return 2
	}

	cli, err := shared.newClient(5*time.Minute + 15*time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	runCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	job, err := cli.RunSchedule(runCtx, client.RunScheduleRequest{
		RepoDir: strings.TrimSpace(repoDir),
		JobID:   jobTrim,
	})
	if err != nil {
		if client.IsForbidden(err) {
			fmt.Fprintf(stderr, "error: %s\n", scheduleForbiddenHint)
			fmt.Fprintf(stderr, "detail: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "error: run schedule failed: %v\n", err)
		return 1
	}

	// Strict equality (no trimming), matching the Ring UI's res.last_status === "verified".
	rawStatus := job.LastStatus
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(job); err != nil {
			fmt.Fprintf(stderr, "error: encode json: %v\n", err)
			return 1
		}
		if rawStatus != "verified" {
			return 1
		}
		return 0
	}

	lastRun := "-"
	if !job.LastRunAt.IsZero() {
		lastRun = job.LastRunAt.UTC().Format(time.RFC3339)
	}
	lastStatus := strings.TrimSpace(rawStatus)
	if lastStatus == "" {
		lastStatus = "-"
	}
	fmt.Fprintf(stdout, "id:         %s\n", job.ID)
	fmt.Fprintf(stdout, "name:       %s\n", job.Name)
	fmt.Fprintf(stdout, "run_count:  %d\n", job.RunCount)
	fmt.Fprintf(stdout, "last_run:   %s\n", lastRun)
	fmt.Fprintf(stdout, "status:     %s\n", lastStatus)
	summary := strings.TrimSpace(job.LastSummary)
	if summary != "" {
		fmt.Fprintf(stdout, "summary:    %s\n", summary)
	}
	if rawStatus != "verified" {
		statusDesc := strings.TrimSpace(rawStatus)
		if statusDesc == "" {
			statusDesc = "unknown"
		}
		if summary != "" {
			fmt.Fprintf(stderr, "error: schedule %s failed: %s (%s)\n", job.ID, statusDesc, summary)
		} else {
			fmt.Fprintf(stderr, "error: schedule %s failed: %s\n", job.ID, statusDesc)
		}
		return 1
	}
	return 0
}
