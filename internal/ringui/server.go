package ringui

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hi-donzy/aion-sandbox/internal/client"
)

//go:embed static/*
var staticFS embed.FS

const (
	cspHeader = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	maxReqLen = 4 << 20 // 4 MiB
)

// Server is the local loopback Secure Context Ring BFF and static UI server.
// It proxies /api/* to boled via internal/client without ever exposing BOLE_TOKEN to the browser.
type Server struct {
	client     *client.Client
	listenAddr string
	handler    http.Handler
}

// ValidateLoopbackListen ensures listenAddr binds strictly to a loopback interface.
func ValidateLoopbackListen(listenAddr string) error {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		return errors.New("ringui: listen address is required")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("ringui: invalid listen address %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("ringui: listen address %q must include a port", addr)
	}
	if host == "" {
		return fmt.Errorf("ringui: refusing wildcard bind %q (must be loopback 127.0.0.1, ::1, or localhost)", addr)
	}
	if !client.IsLoopbackHost(host) {
		return fmt.Errorf("ringui: refusing non-loopback listen host %q (Secure Context requires 127.0.0.1, ::1, or localhost)", host)
	}
	return nil
}

// NewServer constructs a fail-closed loopback Ring UI server.
func NewServer(cli *client.Client, listenAddr string) (*Server, error) {
	if cli == nil {
		return nil, errors.New("ringui: client is required")
	}
	if err := ValidateLoopbackListen(listenAddr); err != nil {
		return nil, err
	}

	subStatic, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, fmt.Errorf("ringui: embedded static fs: %w", err)
	}

	s := &Server{
		client:     cli,
		listenAddr: listenAddr,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/rings", s.handleRings)
	mux.HandleFunc("/api/pending", s.handlePending)
	mux.HandleFunc("/api/branches", s.handleBranches)
	mux.HandleFunc("/api/race", s.handleRace)
	mux.HandleFunc("/api/verify", s.handleVerify)
	mux.HandleFunc("/api/compose", s.handleCompose)
	mux.HandleFunc("/api/diff", s.handleDiff)
	mux.HandleFunc("/api/log", s.handleLog)
	mux.HandleFunc("/api/collapse", s.handleCollapse)
	mux.HandleFunc("/api/discard", s.handleDiscard)
	mux.HandleFunc("/api/schedules", s.handleSchedules)
	mux.HandleFunc("/api/schedules/run", s.handleScheduleRun)
	mux.HandleFunc("/api/handoff", s.handleHandoff)
	mux.HandleFunc("/api/outbox", s.handleOutbox)
	mux.Handle("/", http.FileServer(http.FS(subStatic)))

	s.handler = s.securityMiddleware(mux)
	return s, nil
}

// Handler returns the HTTP handler with security middleware applied.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// ListenAndServe binds the loopback listener and serves until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context, onReady func(actualAddr string)) error {
	if err := ValidateLoopbackListen(s.listenAddr); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return fmt.Errorf("ringui: listen %s: %w", s.listenAddr, err)
	}

	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if onReady != nil {
			onReady(ln.Addr().String())
		}
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", cspHeader)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")

		if !isLoopbackHostHeader(r.Host) {
			writeJSONError(w, http.StatusForbidden, "forbidden: non-loopback Host header")
			return
		}

		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
			if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete {
				if !isExactSameOrigin(r.Header.Get("Origin"), r.Host) {
					writeJSONError(w, http.StatusForbidden, "forbidden: missing or mismatched Origin header")
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func isLoopbackHostHeader(hostHeader string) bool {
	h := strings.TrimSpace(hostHeader)
	if h == "" {
		return false
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return client.IsLoopbackHost(h)
}

func isExactSameOrigin(origin, reqHost string) bool {
	o := strings.TrimSpace(origin)
	h := strings.TrimSpace(reqHost)
	if o == "" || h == "" || !isLoopbackHostHeader(h) {
		return false
	}
	return o == "http://"+h
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	health, err := s.client.Health(r.Context())
	if err != nil {
		writeProxyError(w, err)
		return
	}
	arch, err := s.client.Architecture(r.Context())
	if err != nil {
		writeProxyError(w, err)
		return
	}
	rings, err := s.client.ListRings(r.Context())
	if err != nil {
		writeProxyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"remote":       s.client.BaseURL(),
		"health":       health,
		"architecture": arch,
		"rings":        rings,
	})
}

func (s *Server) handleRings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rings, err := s.client.ListRings(r.Context())
		if err != nil {
			writeProxyError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rings)
	case http.MethodPost:
		var id client.RingIdentity
		if err := decodeJSONBody(r, &id); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if strings.TrimSpace(id.RingID) == "" || strings.TrimSpace(id.PublicKeyHex) == "" {
			writeJSONError(w, http.StatusBadRequest, "ring_id and public_key_hex are required")
			return
		}
		res, err := s.client.EnrollRing(r.Context(), id)
		if err != nil {
			writeProxyError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, res)
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "use GET or POST")
	}
}

func (s *Server) handlePending(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	repoDir := r.URL.Query().Get("repoDir")
	res, err := s.client.Pending(r.Context(), repoDir)
	if err != nil {
		writeProxyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBranches(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	repoDir := r.URL.Query().Get("repoDir")
	res, err := s.client.Branches(r.Context(), repoDir)
	if err != nil {
		writeProxyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRace(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	var req client.RaceAPIPayload
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Race.Candidates) == 0 {
		writeJSONError(w, http.StatusBadRequest, "race requires at least one candidate")
		return
	}
	if strings.TrimSpace(req.Race.Goal.Rules.Command) == "" {
		writeJSONError(w, http.StatusBadRequest, "race goal rules.command is required")
		return
	}
	res, err := s.client.Race(r.Context(), req)
	if err != nil {
		writeProxyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	var req client.VerifyRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.BranchID = strings.TrimSpace(req.BranchID)
	if req.BranchID == "" {
		writeJSONError(w, http.StatusBadRequest, "branch_id is required")
		return
	}
	res, err := s.client.Verify(r.Context(), req)
	if err != nil {
		writeProxyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleCompose(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	var req client.ComposeRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	b1 := strings.TrimSpace(req.Branch1)
	b2 := strings.TrimSpace(req.Branch2)
	if b1 == "" || b2 == "" {
		writeJSONError(w, http.StatusBadRequest, "branch_1 and branch_2 are required")
		return
	}
	if b1 == b2 {
		writeJSONError(w, http.StatusBadRequest, "branch_1 and branch_2 must be distinct")
		return
	}
	req.Branch1 = b1
	req.Branch2 = b2
	res, err := s.client.Compose(r.Context(), req)
	if err != nil {
		writeProxyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDiff(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	q := r.URL.Query()
	repoDir := q.Get("repoDir")
	branch := strings.TrimSpace(q.Get("branch"))
	if branch == "" {
		writeJSONError(w, http.StatusBadRequest, "branch is required")
		return
	}
	var maxBytes int
	if rawMax := strings.TrimSpace(q.Get("maxBytes")); rawMax != "" {
		n, err := strconv.Atoi(rawMax)
		if err != nil || n < 0 {
			writeJSONError(w, http.StatusBadRequest, "maxBytes must be a non-negative integer")
			return
		}
		maxBytes = n
	}
	res, err := s.client.Diff(r.Context(), repoDir, branch, maxBytes)
	if err != nil {
		writeProxyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	repoDir := r.URL.Query().Get("repoDir")
	res, err := s.client.Log(r.Context(), repoDir)
	if err != nil {
		writeProxyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleCollapse(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	var req client.CollapseRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.BranchID) == "" || strings.TrimSpace(req.Seal.SignatureHex) == "" {
		writeJSONError(w, http.StatusBadRequest, "branch_id and signed seal are required")
		return
	}
	res, err := s.client.Collapse(r.Context(), req)
	if err != nil {
		writeProxyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDiscard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	var req client.DiscardRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.BranchID) == "" {
		writeJSONError(w, http.StatusBadRequest, "branch_id is required")
		return
	}
	res, err := s.client.Discard(r.Context(), req)
	if err != nil {
		writeProxyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSchedules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	repoDir := r.URL.Query().Get("repoDir")
	res, err := s.client.ListSchedules(r.Context(), repoDir)
	if err != nil {
		writeProxyError(w, err)
		return
	}
	if res == nil {
		res = []client.CronJob{}
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleScheduleRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	var req client.RunScheduleRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.JobID = strings.TrimSpace(req.JobID)
	if req.JobID == "" {
		writeJSONError(w, http.StatusBadRequest, "job_id is required")
		return
	}
	res, err := s.client.RunSchedule(r.Context(), req)
	if err != nil {
		writeProxyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleHandoff(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	q := r.URL.Query()
	repoDir := q.Get("repoDir")
	taskID := q.Get("taskID")
	clearance := 0
	if rawClearance := strings.TrimSpace(q.Get("clearance")); rawClearance != "" {
		n, err := strconv.Atoi(rawClearance)
		if err != nil || n < 0 {
			writeJSONError(w, http.StatusBadRequest, "clearance must be a non-negative integer")
			return
		}
		clearance = n
	}
	res, err := s.client.HandoffInspect(r.Context(), repoDir, taskID, clearance)
	if err != nil {
		writeProxyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOutbox(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	q := r.URL.Query()
	res, err := s.client.Outbox(r.Context(), q.Get("repoDir"), q.Get("box_id"), q.Get("status"))
	if err != nil {
		writeProxyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func decodeJSONBody(r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, maxReqLen)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func writeProxyError(w http.ResponseWriter, err error) {
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		msg := apiErr.Message
		if msg == "" {
			msg = apiErr.RawBody
		}
		if msg == "" {
			msg = apiErr.Error()
		}
		writeJSONError(w, apiErr.StatusCode, msg)
		return
	}
	writeJSONError(w, http.StatusBadGateway, err.Error())
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
