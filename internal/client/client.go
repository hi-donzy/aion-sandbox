package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxResponseBytes = 16 << 20 // 16 MiB

// Config configures a pinned TLS 1.3 boled /v2/* client.
type Config struct {
	RemoteURL  string
	CACertPath string
	Token      string
	TokenFile  string
	Timeout    time.Duration
}

// Client communicates with boled exclusively over its public HTTPS /v2/* wire protocol.
type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client
}

// New constructs a fail-closed boled client.
// Remote https:// URLs require a valid PEM CA certificate file and pin TLS 1.3 exclusively to it.
// Remote http:// URLs are rejected unless the host is loopback (127.0.0.1, ::1, or localhost).
func New(cfg Config) (*Client, error) {
	rawURL := strings.TrimSpace(cfg.RemoteURL)
	if rawURL == "" {
		return nil, errors.New("client: remote URL is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("client: invalid remote URL: %w", err)
	}
	if u.Host == "" {
		return nil, errors.New("client: remote URL must include host")
	}

	var tlsCfg *tls.Config
	switch strings.ToLower(u.Scheme) {
	case "https":
		caPath := strings.TrimSpace(cfg.CACertPath)
		if caPath == "" {
			return nil, errors.New("client: https remote requires CA certificate pinning (--ca-cert / BOLE_CA_CERT)")
		}
		pemBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("client: read CA cert %q: %w", caPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("client: no valid PEM certificates found in %q", caPath)
		}
		tlsCfg = &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
		}
	case "http":
		if !IsLoopbackHost(u.Hostname()) {
			return nil, fmt.Errorf("client: plaintext http:// is forbidden for non-loopback host %q (use https:// with --ca-cert)", u.Hostname())
		}
	default:
		return nil, fmt.Errorf("client: unsupported URL scheme %q (must be https or loopback http)", u.Scheme)
	}

	token, err := resolveToken(cfg.Token, cfg.TokenFile)
	if err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}

	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: 10 * time.Second,
	}

	return &Client{
		baseURL: strings.TrimRight(u.String(), "/"),
		token:   token,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// BaseURL returns the normalized base URL of the remote boled daemon.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// IsLoopbackHost reports whether host is localhost or a loopback IP address.
func IsLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	h = strings.Trim(h, "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func resolveToken(token, tokenFile string) (string, error) {
	if t := strings.TrimSpace(token); t != "" {
		return t, nil
	}
	if tf := strings.TrimSpace(tokenFile); tf != "" {
		b, err := os.ReadFile(tf)
		if err != nil {
			return "", fmt.Errorf("client: read token file %q: %w", tf, err)
		}
		t := strings.TrimSpace(string(b))
		if t == "" {
			return "", fmt.Errorf("client: token file %q is empty", tf)
		}
		return t, nil
	}
	return "", nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, respBody any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		data, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("client: marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("client: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return fmt.Errorf("client: read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{
			StatusCode: resp.StatusCode,
			RawBody:    strings.TrimSpace(string(raw)),
		}
		var errPayload struct {
			Error  string `json:"error"`
			Output string `json:"output"`
		}
		if json.Unmarshal(raw, &errPayload) == nil {
			apiErr.Message = errPayload.Error
			apiErr.Output = errPayload.Output
		}
		return apiErr
	}

	if respBody != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, respBody); err != nil {
			return fmt.Errorf("client: decode response from %s: %w", path, err)
		}
	}
	return nil
}

// Health queries GET /health.
func (c *Client) Health(ctx context.Context) (*HealthResponse, error) {
	var out HealthResponse
	if err := c.doJSON(ctx, http.MethodGet, "/health", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Architecture queries GET /v2/architecture.
func (c *Client) Architecture(ctx context.Context) (*ArchitectureResponse, error) {
	var out ArchitectureResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v2/architecture", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListRings queries GET /v2/rings.
func (c *Client) ListRings(ctx context.Context) ([]RingIdentity, error) {
	var out []RingIdentity
	if err := c.doJSON(ctx, http.MethodGet, "/v2/rings", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// EnrollRing submits POST /v2/rings.
func (c *Client) EnrollRing(ctx context.Context, id RingIdentity) (*EnrollRingResponse, error) {
	var out EnrollRingResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v2/rings", id, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Pending queries GET /v2/pending.
func (c *Client) Pending(ctx context.Context, repoDir string) (*PendingResponse, error) {
	path := "/v2/pending"
	if repoDir != "" {
		path += "?repoDir=" + url.QueryEscape(repoDir)
	}
	var out PendingResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Log queries GET /v2/log.
func (c *Client) Log(ctx context.Context, repoDir string) ([]LogEntry, error) {
	path := "/v2/log"
	if repoDir != "" {
		path += "?repoDir=" + url.QueryEscape(repoDir)
	}
	var out []LogEntry
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Evolve submits POST /v2/evolve.
func (c *Client) Evolve(ctx context.Context, req EvolveRequest) (*EvolveResponse, error) {
	var out EvolveResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v2/evolve", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Verify submits POST /v2/verify to re-verify a candidate branch against the current base.
func (c *Client) Verify(ctx context.Context, req VerifyRequest) (*VerifyResponse, error) {
	if strings.TrimSpace(req.BranchID) == "" {
		return nil, errors.New("client: branch_id is required")
	}
	var out VerifyResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v2/verify", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GateObserve submits POST /v2/gate/observe to fetch tainted connector data with provenance.
func (c *Client) GateObserve(ctx context.Context, req GateObserveRequest) (*GateObserveResponse, error) {
	if strings.TrimSpace(req.Connector) == "" {
		return nil, errors.New("client: connector is required")
	}
	if strings.TrimSpace(req.Target) == "" {
		return nil, errors.New("client: target is required")
	}
	var out GateObserveResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v2/gate/observe", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Collapse submits POST /v2/collapse.
func (c *Client) Collapse(ctx context.Context, req CollapseRequest) (*CollapseResponse, error) {
	var out CollapseResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v2/collapse", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Discard submits POST /v2/discard.
func (c *Client) Discard(ctx context.Context, req DiscardRequest) (*DiscardResponse, error) {
	var out DiscardResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v2/discard", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Diff queries GET /v2/diff for a pending candidate branch.
func (c *Client) Diff(ctx context.Context, repoDir, branch string, maxBytes int) (*DiffResponse, error) {
	b := strings.TrimSpace(branch)
	if b == "" {
		return nil, errors.New("client: branch is required")
	}
	q := url.Values{}
	if repoDir != "" {
		q.Set("repoDir", repoDir)
	}
	q.Set("branch", b)
	if maxBytes > 0 {
		q.Set("maxBytes", strconv.Itoa(maxBytes))
	}
	var out DiffResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v2/diff?"+q.Encode(), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Branches queries GET /v2/branches.
func (c *Client) Branches(ctx context.Context, repoDir string) (*BranchesResponse, error) {
	path := "/v2/branches"
	if repoDir != "" {
		path += "?repoDir=" + url.QueryEscape(repoDir)
	}
	var out BranchesResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Race submits POST /v2/race.
func (c *Client) Race(ctx context.Context, req RaceAPIPayload) (*RaceResult, error) {
	if len(req.Race.Candidates) == 0 {
		return nil, errors.New("client: race requires at least one candidate")
	}
	var out RaceResult
	if err := c.doJSON(ctx, http.MethodPost, "/v2/race", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Compose submits POST /v2/compose.
func (c *Client) Compose(ctx context.Context, req ComposeRequest) (*ComposeResponse, error) {
	req.Branch1 = strings.TrimSpace(req.Branch1)
	req.Branch2 = strings.TrimSpace(req.Branch2)
	if req.Branch1 == "" || req.Branch2 == "" {
		return nil, errors.New("client: branch_1 and branch_2 are required")
	}
	var out ComposeResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v2/compose", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// HandoffInspect queries GET /v2/handoff to inspect the handoff view for a task.
func (c *Client) HandoffInspect(ctx context.Context, repoDir, taskID string, clearance int) (*HandoffView, error) {
	if clearance < 0 {
		return nil, errors.New("client: clearance must be >= 0")
	}
	q := url.Values{}
	if repoDir != "" {
		q.Set("repoDir", repoDir)
	}
	if taskID != "" {
		q.Set("taskID", taskID)
	}
	q.Set("clearance", strconv.Itoa(clearance))
	var out HandoffView
	if err := c.doJSON(ctx, http.MethodGet, "/v2/handoff?"+q.Encode(), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Handoff submits POST /v2/handoff to hand a goal off to another agent.
func (c *Client) Handoff(ctx context.Context, req HandoffRequest) (*HandoffResponse, error) {
	if strings.TrimSpace(req.GoalID) == "" {
		return nil, errors.New("client: goal_id is required")
	}
	if strings.TrimSpace(req.ToAgent) == "" {
		return nil, errors.New("client: to_agent is required")
	}
	if req.ToClearance < 0 {
		return nil, errors.New("client: to_clearance must be >= 0")
	}
	var out HandoffResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v2/handoff", req, &out); err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnprocessableEntity && strings.TrimSpace(apiErr.RawBody) != "" {
			var partial HandoffResponse
			if json.Unmarshal([]byte(apiErr.RawBody), &partial) == nil &&
				(partial.Handoff.NewBranchID != "" || partial.Status == "step_failed") {
				return &partial, err
			}
		}
		return nil, err
	}
	return &out, nil
}

// ListSchedules queries GET /v2/schedules.
func (c *Client) ListSchedules(ctx context.Context, repoDir string) ([]CronJob, error) {
	path := "/v2/schedules"
	if repoDir != "" {
		path += "?repoDir=" + url.QueryEscape(repoDir)
	}
	var out []CronJob
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// AddSchedule submits POST /v2/schedules to register a cron job.
func (c *Client) AddSchedule(ctx context.Context, req AddScheduleRequest) (*CronJob, error) {
	if strings.TrimSpace(req.Job.Command) == "" {
		return nil, errors.New("client: schedule job command is required")
	}
	if req.Job.IntervalSeconds <= 0 {
		return nil, errors.New("client: schedule job interval_seconds must be > 0")
	}
	var out CronJob
	if err := c.doJSON(ctx, http.MethodPost, "/v2/schedules", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RunSchedule submits POST /v2/schedules/run to trigger a scheduled job immediately.
func (c *Client) RunSchedule(ctx context.Context, req RunScheduleRequest) (*CronJob, error) {
	if strings.TrimSpace(req.JobID) == "" {
		return nil, errors.New("client: job_id is required")
	}
	var out CronJob
	if err := c.doJSON(ctx, http.MethodPost, "/v2/schedules/run", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GateStage submits POST /v2/gate/stage to stage a gated outbox draft.
func (c *Client) GateStage(ctx context.Context, req GateStageRequest) (*GateDraft, error) {
	if strings.TrimSpace(req.BoxID) == "" {
		return nil, errors.New("client: box_id is required")
	}
	if strings.TrimSpace(req.Connector) == "" {
		return nil, errors.New("client: connector is required")
	}
	if strings.TrimSpace(req.Operation) == "" {
		return nil, errors.New("client: operation is required")
	}
	if strings.TrimSpace(req.Target) == "" {
		return nil, errors.New("client: target is required")
	}
	trimmedPayload := bytes.TrimSpace(req.Payload)
	if len(trimmedPayload) == 0 || bytes.Equal(trimmedPayload, []byte("null")) {
		return nil, errors.New("client: payload must be a non-empty JSON value")
	}
	if !json.Valid(trimmedPayload) {
		return nil, errors.New("client: payload must be valid JSON")
	}
	req.Payload = json.RawMessage(trimmedPayload)
	var out GateDraft
	if err := c.doJSON(ctx, http.MethodPost, "/v2/gate/stage", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Outbox queries GET /v2/gate/outbox with optional repoDir, box_id, and status filters.
func (c *Client) Outbox(ctx context.Context, repoDir, boxID, status string) (*OutboxResponse, error) {
	q := url.Values{}
	if repoDir != "" {
		q.Set("repoDir", repoDir)
	}
	if boxID != "" {
		q.Set("box_id", boxID)
	}
	if status != "" {
		q.Set("status", status)
	}
	path := "/v2/gate/outbox"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var out OutboxResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// IsForbidden reports whether err wraps an *APIError with HTTP 403 Forbidden.
func IsForbidden(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden
}

func normalizeDiffPath(p string) string {
	return strings.ReplaceAll(p, `\`, "/")
}

// VerifyDiffDigest recomputes the canonical diff digest byte-for-byte matching
// boled and fails closed on any mismatch.
func VerifyDiffDigest(resp *DiffResponse) error {
	if resp == nil {
		return errors.New("client: nil diff response")
	}
	expected := strings.ToLower(strings.TrimSpace(resp.DiffDigest))
	if expected == "" {
		return errors.New("client: diff response is missing diff_digest")
	}
	files := make([]FileDiffView, len(resp.Files))
	copy(files, resp.Files)
	seenPaths := make(map[string]struct{}, len(files))
	for _, f := range files {
		if strings.TrimSpace(f.Path) == "" {
			return errors.New("client: diff response contains an empty file path")
		}
		norm := normalizeDiffPath(f.Path)
		if _, dup := seenPaths[norm]; dup {
			return fmt.Errorf("client: diff response contains duplicate file path %q", f.Path)
		}
		seenPaths[norm] = struct{}{}
	}
	sort.SliceStable(files, func(i, j int) bool {
		return files[i].Path < files[j].Path
	})
	h := sha256.New()
	fmt.Fprintf(h, "base=%s\n", resp.Base)
	for _, f := range files {
		fmt.Fprintf(h, "%s:%s:%s\n", f.Op, normalizeDiffPath(f.Path), f.SHA256)
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if actual != expected {
		return fmt.Errorf("client: diff_digest mismatch: computed %s, response %s", actual, expected)
	}
	return nil
}
