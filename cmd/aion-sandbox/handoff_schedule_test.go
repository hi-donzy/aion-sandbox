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

func TestCLIHandoffInspect(t *testing.T) {
	var inspectHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v2/handoff" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		inspectHits++
		q := r.URL.Query()
		if q.Get("taskID") == "forbidden" {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "AdminToken required for handoff inspection"})
			return
		}
		if q.Get("repoDir") != "/repo" || q.Get("taskID") != "task-1" || q.Get("clearance") != "2" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unexpected query params"})
			return
		}
		_ = json.NewEncoder(w).Encode(client.HandoffView{
			TaskID:       "task-1",
			CursorSeq:    17,
			MaxClearance: 3,
			Facts:        []client.LogEntry{{Seq: 10, Kind: "FACT", Summary: "fact one"}},
			Scars:        []client.LogEntry{{Seq: 11, Kind: "SCAR", Summary: "scar one"}},
			PendingActs:  []client.LogEntry{{Seq: 12, Kind: "PENDING", Summary: "pending one"}},
		})
	}))
	defer srv.Close()

	getenv := func(k string) string {
		if k == "BOLE_REMOTE" {
			return srv.URL
		}
		return ""
	}

	// Negative clearance rejected client-side (exit 2) without hitting server.
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"handoff", "--inspect", "--repo", "/repo", "--task", "task-1", "--clearance", "-1"}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for negative clearance, got %d", code)
	}
	if inspectHits != 0 {
		t.Fatalf("expected 0 server hits for negative clearance, got %d", inspectHits)
	}

	// Text output.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"handoff", "--inspect", "--repo", "/repo", "--task", "task-1", "--clearance", "2"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("handoff --inspect exit=%d stderr=%s", code, errBuf.String())
	}
	for _, want := range []string{"task_id:", "task-1", "cursor_seq:", "17", "max_clearance:", "3", "facts:", "1", "scars:", "1", "pending_actions:", "1", "fact one"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("handoff inspect output missing %q:\n%s", want, out.String())
		}
	}

	// JSON output.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"handoff", "--inspect", "--repo", "/repo", "--task", "task-1", "--clearance", "2", "--json"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("handoff --inspect --json exit=%d stderr=%s", code, errBuf.String())
	}
	var view client.HandoffView
	if err := json.Unmarshal(out.Bytes(), &view); err != nil {
		t.Fatalf("decode inspect json: %v\n%s", err, out.String())
	}
	if view.TaskID != "task-1" || view.CursorSeq != 17 || len(view.Facts) != 1 {
		t.Fatalf("unexpected inspect json: %+v", view)
	}

	// 403 AdminToken hint.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"handoff", "--inspect", "--repo", "/repo", "--task", "forbidden"}, getenv, &out, &errBuf)
	if code == 0 {
		t.Fatal("expected non-zero exit for 403 handoff inspect")
	}
	for _, want := range []string{"AdminToken", "GET /v2/handoff"} {
		if !strings.Contains(errBuf.String(), want) {
			t.Fatalf("403 hint missing %q: %s", want, errBuf.String())
		}
	}
}

func TestCLIHandoffLive(t *testing.T) {
	var lastReq client.HandoffRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v2/handoff" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&lastReq); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(client.HandoffResponse{
			Status:   "verified",
			BranchID: "box-handoff-1",
			Driver:   "microvm",
			Handoff: client.HandoffReceipt{
				GoalID:         lastReq.GoalID,
				FromAgent:      lastReq.FromAgent,
				ToAgent:        lastReq.ToAgent,
				Generation:     2,
				NewBranchID:    "box-handoff-1",
				MemoryDir:      "/memory/task-1",
				TaintWatermark: 1,
				StepsRemaining: 30,
				LogCursorSeq:   42,
			},
		})
	}))
	defer srv.Close()

	getenv := func(k string) string {
		if k == "BOLE_REMOTE" {
			return srv.URL
		}
		return ""
	}

	// Missing required flags.
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"handoff", "--repo", "/repo"}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for missing --goal/--to, got %d", code)
	}

	// Live handoff with trailing command.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"handoff", "--repo", "/repo", "--goal", "goal-1", "--from", "agent-a", "--to", "agent-b",
		"--clearance", "2", "--branch", "box-handoff-1", "--image", "dev-alpine",
		"--", "sh", "-c", "echo hi",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("handoff live exit=%d stderr=%s", code, errBuf.String())
	}
	if lastReq.RepoDir != "/repo" || lastReq.GoalID != "goal-1" || lastReq.FromAgent != "agent-a" ||
		lastReq.ToAgent != "agent-b" || lastReq.ToClearance != 2 || lastReq.NewBranchID != "box-handoff-1" ||
		lastReq.ImageName != "dev-alpine" || lastReq.Command != "sh -c 'echo hi'" {
		t.Fatalf("unexpected HandoffRequest: %+v", lastReq)
	}
	for _, want := range []string{
		"status:", "verified", "box-handoff-1", "goal-1", "agent-a", "agent-b",
		"generation:", "2", "memory_dir:", "/memory/task-1", "log_cursor_seq:", "42",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("handoff output missing %q:\n%s", want, out.String())
		}
	}

	// JSON output.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"handoff", "--repo", "/repo", "--goal", "goal-1", "--to", "agent-b", "--json",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("handoff --json exit=%d stderr=%s", code, errBuf.String())
	}
	var resp client.HandoffResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode handoff json: %v\n%s", err, out.String())
	}
	if resp.Status != "verified" || resp.Handoff.GoalID != "goal-1" || resp.Handoff.Generation != 2 {
		t.Fatalf("unexpected handoff json: %+v", resp)
	}
}

func TestCLIScheduleListAddRun(t *testing.T) {
	var (
		lastAdd client.AddScheduleRequest
		lastRun client.RunScheduleRequest
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-auto"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/schedules":
			if r.URL.Query().Get("repoDir") == "/forbidden" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "AdminToken required for schedules"})
				return
			}
			_ = json.NewEncoder(w).Encode([]client.CronJob{
				{
					ID:              "nightly",
					Name:            "Nightly",
					IntervalSeconds: 3600,
					ImageName:       "dev-alpine",
					Command:         "go test ./...",
					Enabled:         true,
					RunCount:        4,
					LastStatus:      "verified",
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/schedules":
			if err := json.NewDecoder(r.Body).Decode(&lastAdd); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if lastAdd.RepoDir == "/forbidden" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "AdminToken required"})
				return
			}
			job := lastAdd.Job
			job.ID = "job-new"
			_ = json.NewEncoder(w).Encode(job)
		case r.Method == http.MethodPost && r.URL.Path == "/v2/schedules/run":
			if err := json.NewDecoder(r.Body).Decode(&lastRun); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if lastRun.JobID == "forbidden" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "AdminToken required"})
				return
			}
			_ = json.NewEncoder(w).Encode(client.CronJob{
				ID:          lastRun.JobID,
				Name:        "Nightly",
				RunCount:    5,
				LastStatus:  "verified",
				LastSummary: "all good",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	getenv := func(k string) string {
		if k == "BOLE_REMOTE" {
			return srv.URL
		}
		return ""
	}

	// --- schedule list ---
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"schedule", "list", "--repo", "/repo"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("schedule list exit=%d stderr=%s", code, errBuf.String())
	}
	listOut := out.String()
	for _, want := range []string{"ID", "NAME", "ENABLED", "INTERVAL", "RUNS", "LAST_STATUS", "LAST_RUN", "nightly", "Nightly", "3600s", "verified"} {
		if !strings.Contains(listOut, want) {
			t.Fatalf("schedule list output missing %q:\n%s", want, listOut)
		}
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"schedule", "list", "--repo", "/repo", "--json"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("schedule list --json exit=%d stderr=%s", code, errBuf.String())
	}
	var jobs []client.CronJob
	if err := json.Unmarshal(out.Bytes(), &jobs); err != nil {
		t.Fatalf("decode schedule list json: %v\n%s", err, out.String())
	}
	if len(jobs) != 1 || jobs[0].ID != "nightly" || jobs[0].RunCount != 4 {
		t.Fatalf("unexpected schedule list json: %+v", jobs)
	}

	// 403 hint on list.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"schedule", "list", "--repo", "/forbidden"}, getenv, &out, &errBuf)
	if code == 0 {
		t.Fatal("expected non-zero exit for 403 schedule list")
	}
	for _, want := range []string{"AdminToken", "403"} {
		if !strings.Contains(errBuf.String(), want) {
			t.Fatalf("schedule 403 hint missing %q: %s", want, errBuf.String())
		}
	}

	// --- schedule add ---
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"schedule", "add", "--repo", "/repo", "--interval", "0", "--", "echo", "hi"}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for non-positive interval, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"schedule", "add", "--repo", "/repo", "--interval", "60"}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for missing command, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"schedule", "add", "--repo", "/repo", "--id", "nightly", "--name", "Nightly",
		"--interval", "60", "--rule", "go test ./...", "--explicit-na",
		"--pin-base", "go.mod", "--protect", "Makefile", "--allow-prefix", "internal/",
		"--image", "dev-alpine", "--objective", "nightly tests", "--high-risk", "--json",
		"--", "echo", "hi",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("schedule add exit=%d stderr=%s", code, errBuf.String())
	}
	if lastAdd.RepoDir != "/repo" || lastAdd.Job.ID != "nightly" || lastAdd.Job.Name != "Nightly" ||
		lastAdd.Job.IntervalSeconds != 60 || lastAdd.Job.ImageName != "dev-alpine" ||
		lastAdd.Job.Command != "echo hi" || !lastAdd.Job.Enabled || !lastAdd.Job.Goal.HighRisk ||
		lastAdd.Job.Goal.Objective != "nightly tests" || lastAdd.Job.Goal.IssuedByRing != "ring-auto" ||
		lastAdd.Job.Goal.Rules.Command != "go test ./..." || !lastAdd.Job.Goal.Rules.ExplicitNA ||
		len(lastAdd.Job.Goal.Rules.PinnedBasePaths) != 1 || len(lastAdd.Job.Goal.Rules.ProtectedPaths) != 1 ||
		len(lastAdd.Job.Goal.Rules.AllowedPrefixes) != 1 {
		t.Fatalf("unexpected AddScheduleRequest: %+v", lastAdd)
	}
	var added client.CronJob
	if err := json.Unmarshal(out.Bytes(), &added); err != nil {
		t.Fatalf("decode schedule add json: %v\n%s", err, out.String())
	}
	if added.ID != "job-new" || added.IntervalSeconds != 60 {
		t.Fatalf("unexpected added job json: %+v", added)
	}

	// Add with default image and text output.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"schedule", "add", "--repo", "/repo", "--interval", "120", "--ring-id", "ring-explicit", "--", "echo", "ok",
	}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("schedule add text exit=%d stderr=%s", code, errBuf.String())
	}
	if lastAdd.Job.ImageName != "dev-alpine" || lastAdd.Job.Goal.IssuedByRing != "ring-explicit" {
		t.Fatalf("expected default image and explicit ring: %+v", lastAdd.Job)
	}
	for _, want := range []string{"id:", "job-new", "interval_seconds:", "120", "image:", "dev-alpine", "command:", "echo ok"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("schedule add text output missing %q:\n%s", want, out.String())
		}
	}

	// Add 403 hint.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"schedule", "add", "--repo", "/forbidden", "--interval", "60", "--ring-id", "r", "--", "true",
	}, getenv, &out, &errBuf)
	if code == 0 {
		t.Fatal("expected non-zero exit for 403 schedule add")
	}
	if !strings.Contains(errBuf.String(), "AdminToken") {
		t.Fatalf("schedule add 403 hint missing AdminToken: %s", errBuf.String())
	}

	// --- schedule run ---
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"schedule", "run", "--repo", "/repo"}, getenv, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for missing --id, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"schedule", "run", "--repo", "/repo", "--id", "nightly"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("schedule run exit=%d stderr=%s", code, errBuf.String())
	}
	if lastRun.RepoDir != "/repo" || lastRun.JobID != "nightly" {
		t.Fatalf("unexpected RunScheduleRequest: %+v", lastRun)
	}
	for _, want := range []string{"id:", "nightly", "run_count:", "5", "status:", "verified", "summary:", "all good"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("schedule run output missing %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"schedule", "run", "--repo", "/repo", "--id", "nightly", "--json"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("schedule run --json exit=%d stderr=%s", code, errBuf.String())
	}
	var ran client.CronJob
	if err := json.Unmarshal(out.Bytes(), &ran); err != nil {
		t.Fatalf("decode schedule run json: %v\n%s", err, out.String())
	}
	if ran.ID != "nightly" || ran.RunCount != 5 {
		t.Fatalf("unexpected schedule run json: %+v", ran)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"schedule", "run", "--repo", "/repo", "--id", "forbidden"}, getenv, &out, &errBuf)
	if code == 0 {
		t.Fatal("expected non-zero exit for 403 schedule run")
	}
	if !strings.Contains(errBuf.String(), "AdminToken") {
		t.Fatalf("schedule run 403 hint missing AdminToken: %s", errBuf.String())
	}

	// Dispatch usage errors.
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"schedule"}, getenv, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for missing schedule subcommand, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"schedule", "bogus"}, getenv, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for unknown schedule subcommand, got %d", code)
	}
}

func TestCLIScheduleRunFailedStatuses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v2/schedules/run" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req client.RunScheduleRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// boled returns HTTP 200 with a non-verified last_status when the job fails.
		status := req.JobID
		if req.JobID == "padded" {
			status = " verified "
		}
		_ = json.NewEncoder(w).Encode(client.CronJob{
			ID:          req.JobID,
			Name:        "Nightly",
			RunCount:    9,
			LastStatus:  status,
			LastSummary: "summary-" + req.JobID,
		})
	}))
	defer srv.Close()

	getenv := func(k string) string {
		if k == "BOLE_REMOTE" {
			return srv.URL
		}
		return ""
	}

	// Verified returns exit 0 in both text and JSON modes.
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"schedule", "run", "--repo", "/repo", "--id", "verified"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("schedule run verified text exit=%d stderr=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"schedule", "run", "--repo", "/repo", "--id", "verified", "--json"}, getenv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("schedule run verified --json exit=%d stderr=%s", code, errBuf.String())
	}

	// Whitespace-padded "verified" must fail closed (strict equality, no trimming).
	for _, args := range [][]string{
		{"schedule", "run", "--repo", "/repo", "--id", "padded"},
		{"schedule", "run", "--repo", "/repo", "--id", "padded", "--json"},
	} {
		out.Reset()
		errBuf.Reset()
		code = runCLI(context.Background(), args, getenv, &out, &errBuf)
		if code != 1 {
			t.Fatalf("schedule run %v expected exit 1 for padded status, got %d (stdout=%s stderr=%s)", args, code, out.String(), errBuf.String())
		}
	}

	for _, status := range []string{"bind_failed", "step_failed", "pruned_scar"} {
		// Text mode: prints the job summary AND exits 1 with a concise stderr failure line.
		out.Reset()
		errBuf.Reset()
		code = runCLI(context.Background(), []string{"schedule", "run", "--repo", "/repo", "--id", status}, getenv, &out, &errBuf)
		if code != 1 {
			t.Fatalf("schedule run %s text expected exit 1, got %d (stderr=%s)", status, code, errBuf.String())
		}
		for _, want := range []string{"id:", status, "run_count:", "9", "status:", status, "summary:", "summary-" + status} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("schedule run %s text output missing %q:\n%s", status, want, out.String())
			}
		}
		if !strings.Contains(errBuf.String(), "failed") || !strings.Contains(errBuf.String(), status) {
			t.Fatalf("schedule run %s text stderr missing failure line: %q", status, errBuf.String())
		}

		// JSON mode: still prints the full job JSON AND exits 1.
		out.Reset()
		errBuf.Reset()
		code = runCLI(context.Background(), []string{"schedule", "run", "--repo", "/repo", "--id", status, "--json"}, getenv, &out, &errBuf)
		if code != 1 {
			t.Fatalf("schedule run %s --json expected exit 1, got %d (stderr=%s)", status, code, errBuf.String())
		}
		var job client.CronJob
		if err := json.Unmarshal(out.Bytes(), &job); err != nil {
			t.Fatalf("decode schedule run %s json: %v\n%s", status, err, out.String())
		}
		if job.ID != status || job.LastStatus != status || job.LastSummary != "summary-"+status {
			t.Fatalf("unexpected schedule run %s json: %+v", status, job)
		}
	}
}

func TestCLIHandoffStepFailedPreservesReceipt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v2/handoff" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "step_failed",
			"driver": "microvm",
			"handoff": map[string]any{
				"goal_id":         "goal-1",
				"from_agent":      "agent-a",
				"to_agent":        "agent-b",
				"generation":      3,
				"new_branch_id":   "box-h2",
				"memory_dir":      "/memory/task-1",
				"taint_watermark": 1,
				"steps_remaining": 12,
				"log_cursor_seq":  7,
			},
			"output": "follow-up output",
			"error":  "follow-up command failed: exit status 1",
		})
	}))
	defer srv.Close()

	getenv := func(k string) string {
		if k == "BOLE_REMOTE" {
			return srv.URL
		}
		return ""
	}

	// Text mode: receipt on stdout, warning on stderr, exit 1.
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{
		"handoff", "--repo", "/repo", "--goal", "goal-1", "--to", "agent-b", "--clearance", "2", "--", "sh", "-c", "false",
	}, getenv, &out, &errBuf)
	if code != 1 {
		t.Fatalf("handoff step_failed text expected exit 1, got %d (stderr=%s)", code, errBuf.String())
	}
	for _, want := range []string{
		"status:", "step_failed", "goal_id:", "goal-1", "new_branch_id:", "box-h2",
		"generation:", "3", "steps_remaining:", "12", "memory_dir:", "/memory/task-1",
		"output:", "follow-up output",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("handoff step_failed text stdout missing %q:\n%s", want, out.String())
		}
	}
	for _, want := range []string{"warning:", "follow-up step failed", "do not retry handoff"} {
		if !strings.Contains(errBuf.String(), want) {
			t.Fatalf("handoff step_failed text stderr missing %q: %s", want, errBuf.String())
		}
	}

	// JSON mode: full receipt JSON on stdout, exit 1.
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"handoff", "--repo", "/repo", "--goal", "goal-1", "--to", "agent-b", "--clearance", "2", "--json", "--", "sh", "-c", "false",
	}, getenv, &out, &errBuf)
	if code != 1 {
		t.Fatalf("handoff step_failed --json expected exit 1, got %d (stderr=%s)", code, errBuf.String())
	}
	var resp client.HandoffResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode handoff step_failed json: %v\n%s", err, out.String())
	}
	if resp.Status != "step_failed" || resp.Handoff.NewBranchID != "box-h2" ||
		resp.Handoff.Generation != 3 || resp.Output != "follow-up output" {
		t.Fatalf("unexpected handoff step_failed json: %+v", resp)
	}
}
