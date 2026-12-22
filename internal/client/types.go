package client

import (
	"encoding/json"
	"fmt"
	"time"
)

// HealthResponse mirrors GET /health from boled.
type HealthResponse struct {
	Status             string `json:"status"`
	AuthRequired       bool   `json:"authRequired"`
	AuthorityKeyID     string `json:"authorityKeyID,omitempty"`
	SignatureAlgorithm string `json:"signatureAlgorithm,omitempty"`
}

// ArchitectureResponse mirrors GET /v2/architecture from boled.
type ArchitectureResponse struct {
	OS             string   `json:"os"`
	Kernel         string   `json:"kernel"`
	Version        string   `json:"version"`
	Modules        []string `json:"modules"`
	Signals        []string `json:"signals"`
	Drivers        []string `json:"drivers"`
	MicroVMReady   bool     `json:"microVMReady"`
	ContainerReady bool     `json:"containerReady"`
	JudgeMode      string   `json:"judgeMode"`
	PairedRings    int      `json:"pairedRings"`
	JudgeID        string   `json:"judgeID"`
	BaseState      string   `json:"baseState"`
	LogEntries     int      `json:"logEntries"`
	GateURL        string   `json:"gate_url,omitempty"`
}

// RingIdentity is the public key identity enrolled with boled (never contains private key).
type RingIdentity struct {
	RingID       string `json:"ring_id"`
	DeviceLabel  string `json:"device_label"`
	PublicKeyHex string `json:"public_key_hex"`
}

// EnrollRingResponse mirrors POST /v2/rings from boled.
type EnrollRingResponse struct {
	Enrolled RingIdentity `json:"enrolled"`
}

// RuleSuite defines the immutable acceptance standard guarded by Judge.
type RuleSuite struct {
	ID              string   `json:"id"`
	PolicyVersion   string   `json:"policy_version,omitempty"`
	Command         string   `json:"command"`
	ExplicitNA      bool     `json:"explicit_na,omitempty"`
	ProtectedPaths  []string `json:"protected_paths"`
	PinnedBasePaths []string `json:"pinned_base_paths,omitempty"`
	AllowedPrefixes []string `json:"allowed_prefixes,omitempty"`
}

// Quota defines physical resource limits for a sandboxed Box execution.
type Quota struct {
	MaxSteps      int           `json:"max_steps"`
	MaxTokens     int           `json:"max_tokens"`
	MaxCostMicros int64         `json:"max_cost_micros"`
	MaxWallTime   time.Duration `json:"max_wall_time"`
	MaxDiskBytes  int64         `json:"max_disk_bytes"`
}

// DefaultQuota returns conservative default resource limits for a Box run.
func DefaultQuota() Quota {
	return Quota{
		MaxSteps:      32,
		MaxTokens:     128_000,
		MaxCostMicros: 1_000_000,
		MaxWallTime:   5 * time.Minute,
		MaxDiskBytes:  256 * 1024 * 1024,
	}
}

// Goal represents a Ring-dispatched task specification for POST /v2/evolve.
type Goal struct {
	ID           string    `json:"id"`
	Objective    string    `json:"objective"`
	AllowedHosts []string  `json:"allowed_hosts,omitempty"`
	Rules        RuleSuite `json:"rules"`
	HighRisk     bool      `json:"high_risk"`
	Quota        Quota     `json:"quota"`
	IssuedByRing string    `json:"issued_by_ring"`
	IssuedAt     time.Time `json:"issued_at"`
}

// JudgeBrief is the decision-injective summary rendered for human Ring signing.
type JudgeBrief struct {
	PolicyVersion string   `json:"policy_version"`
	Revision      string   `json:"revision,omitempty"`
	Base          string   `json:"base"`
	FilesChanged  []string `json:"files_changed"`
	DraftPreviews []string `json:"draft_previews"`
	TaintLevel    int      `json:"taint_level"`
	RuleID        string   `json:"rule_id"`
	ResidualCount int      `json:"residual_count"`
	DisplayDigest string   `json:"display_digest"`
	SummaryDigest string   `json:"summary_digest"`
}

// JudgeProof is emitted by Judge when clean-room verification passes with 0 residuals.
type JudgeProof struct {
	JudgeID         string     `json:"judge_id"`
	Revision        string     `json:"revision,omitempty"`
	Base            string     `json:"base"`
	DiffDigest      string     `json:"diff_digest"`
	DraftDigest     string     `json:"draft_digest"`
	ProposalDigest  string     `json:"proposal_digest"`
	GoalID          string     `json:"goal_id,omitempty"`
	GoalDigest      string     `json:"goal_digest,omitempty"`
	RuleSuiteDigest string     `json:"rule_suite_digest,omitempty"`
	EvidenceDigest  string     `json:"evidence_digest,omitempty"`
	Brief           JudgeBrief `json:"brief"`
	ProbeOutput     string     `json:"probe_output"`
	SignatureHex    string     `json:"signature_hex"`
	VerifiedAt      time.Time  `json:"verified_at"`
}

// Scar captures why Judge pruned a failed candidate branch.
type Scar struct {
	Base           string    `json:"base"`
	DiffDigest     string    `json:"diff_digest"`
	ProposalDigest string    `json:"proposal_digest,omitempty"`
	Reason         string    `json:"reason"`
	Output         string    `json:"output,omitempty"`
	PrunedAt       time.Time `json:"pruned_at"`
}

// CandidateSummary represents a verified branch awaiting a Ring Seal.
type CandidateSummary struct {
	BranchID     string     `json:"branch_id"`
	GoalID       string     `json:"goal_id"`
	ComposedFrom []string   `json:"composed_from,omitempty"`
	Proof        JudgeProof `json:"proof"`
	ReadSet      []string   `json:"read_set,omitempty"`
	ReadSetKnown bool       `json:"read_set_known"`
}

// PendingResponse mirrors GET /v2/pending from boled.
type PendingResponse struct {
	Revision    string             `json:"revision"`
	Base        string             `json:"base"`
	Candidates  []CandidateSummary `json:"candidates"`
	Obligations []any              `json:"obligations"`
}

// LogEntry mirrors an immutable ledger entry returned by GET /v2/log.
type LogEntry struct {
	SchemaVersion int       `json:"schema_version,omitempty"`
	Seq           uint64    `json:"seq"`
	Kind          string    `json:"kind"`
	TaskID        string    `json:"task_id,omitempty"`
	TxID          string    `json:"tx_id,omitempty"`
	WalTxID       string    `json:"wal_tx_id,omitempty"`
	Revision      string    `json:"revision,omitempty"`
	BaseState     string    `json:"base_state,omitempty"`
	DiffDigest    string    `json:"diff_digest,omitempty"`
	ApprovalID    string    `json:"approval_id,omitempty"`
	ActionID      string    `json:"action_id,omitempty"`
	SlotKey       string    `json:"slot_key,omitempty"`
	SlotKnown     bool      `json:"slot_known,omitempty"`
	Status        string    `json:"status,omitempty"`
	Summary       string    `json:"summary"`
	Provenance    string    `json:"provenance_sha256,omitempty"`
	TaintLevel    int       `json:"taint_level"`
	PrevHash      string    `json:"prev_hash"`
	EntryHash     string    `json:"entry_hash"`
	CreatedAt     time.Time `json:"created_at"`
}

// EvolveRequest is the payload for POST /v2/evolve.
type EvolveRequest struct {
	RepoDir   string `json:"repo_dir"`
	BranchID  string `json:"branch_id,omitempty"`
	ImageName string `json:"image_name,omitempty"`
	Command   string `json:"command"`
	Goal      Goal   `json:"goal"`
}

// EvolveResponse is the payload returned by POST /v2/evolve.
type EvolveResponse struct {
	Status   string      `json:"status"`
	BranchID string      `json:"branch_id"`
	Driver   string      `json:"driver"`
	Output   string      `json:"output"`
	Error    string      `json:"error,omitempty"`
	Proof    *JudgeProof `json:"proof,omitempty"`
	Scar     *Scar       `json:"scar,omitempty"`
}

// VerifyRequest is the payload for POST /v2/verify.
type VerifyRequest struct {
	RepoDir  string `json:"repo_dir"`
	BranchID string `json:"branch_id"`
}

// VerifyResponse is the payload returned by POST /v2/verify.
type VerifyResponse struct {
	Status   string      `json:"status"`
	BranchID string      `json:"branch_id"`
	Proof    *JudgeProof `json:"proof,omitempty"`
	Scar     *Scar       `json:"scar,omitempty"`
}

// GateObserveRequest is the payload for POST /v2/gate/observe.
type GateObserveRequest struct {
	RepoDir   string `json:"repo_dir"`
	BoxID     string `json:"box_id,omitempty"`
	Connector string `json:"connector"`
	Target    string `json:"target"`
}

// GateObserveResponse is the payload returned by POST /v2/gate/observe.
type GateObserveResponse struct {
	ProvenanceSHA256 string `json:"provenance_sha256"`
	TaintWatermark   int    `json:"taint_watermark"`
	Data             string `json:"data"`
}

// RingSeal is the Ed25519 signature over canonical aios-ring-seal-v3| payload.
type RingSeal struct {
	RingID         string    `json:"ring_id"`
	Revision       string    `json:"revision"`
	Base           string    `json:"base"`
	ProposalDigest string    `json:"proposal_digest"`
	ProofSigHex    string    `json:"proof_sig_hex"`
	PolicyVersion  string    `json:"policy_version"`
	DisplayDigest  string    `json:"display_digest"`
	SummaryDigest  string    `json:"summary_digest"`
	ApprovalID     string    `json:"approval_id"`
	ExpiresAt      time.Time `json:"expires_at"`
	SignatureHex   string    `json:"signature_hex"`
	SealedAt       time.Time `json:"sealed_at"`
}

// CollapseRequest is the payload for POST /v2/collapse.
type CollapseRequest struct {
	RepoDir  string   `json:"repo_dir"`
	TxID     string   `json:"tx_id,omitempty"`
	BranchID string   `json:"branch_id"`
	Seal     RingSeal `json:"seal"`
}

// CollapseResponse is the payload returned by POST /v2/collapse.
type CollapseResponse struct {
	TxID        string            `json:"tx_id,omitempty"`
	NewRevision string            `json:"new_revision,omitempty"`
	NewBase     string            `json:"new_base"`
	Receipts    map[string]string `json:"receipts,omitempty"`
	Errors      map[string]string `json:"delivery_errors,omitempty"`
}

// DiscardRequest is the payload for POST /v2/discard.
type DiscardRequest struct {
	RepoDir  string `json:"repo_dir"`
	BranchID string `json:"branch_id"`
	Reason   string `json:"reason"`
}

// DiscardResponse is the payload returned by POST /v2/discard.
type DiscardResponse struct {
	Status   string `json:"status"`
	BranchID string `json:"branch_id"`
}

// FileDiffView represents a single file's digest-verified diff returned by GET /v2/diff.
type FileDiffView struct {
	Path      string `json:"path"`
	Op        string `json:"op"`
	SHA256    string `json:"sha256"`
	OldSize   int64  `json:"old_size"`
	NewSize   int64  `json:"new_size"`
	Additions int    `json:"additions"`
	Deletions int    `json:"deletions"`
	Binary    bool   `json:"binary"`
	Truncated bool   `json:"truncated"`
	Note      string `json:"note"`
	Unified   string `json:"unified"`
}

// DiffResponse mirrors GET /v2/diff from boled.
type DiffResponse struct {
	BranchID       string         `json:"branch_id"`
	Revision       string         `json:"revision"`
	Base           string         `json:"base"`
	DiffDigest     string         `json:"diff_digest"`
	ProposalDigest string         `json:"proposal_digest"`
	TotalFiles     int            `json:"total_files"`
	TotalAdditions int            `json:"total_additions"`
	TotalDeletions int            `json:"total_deletions"`
	Truncated      bool           `json:"truncated"`
	Files          []FileDiffView `json:"files"`
}

// BranchProgress mirrors live or recent branch execution state from GET /v2/branches.
type BranchProgress struct {
	BranchID     string    `json:"branch_id"`
	GoalID       string    `json:"goal_id,omitempty"`
	Driver       string    `json:"driver,omitempty"`
	Phase        string    `json:"phase"`
	Base         string    `json:"base,omitempty"`
	StartedAt    time.Time `json:"started_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	DurationMS   int64     `json:"duration_ms"`
	ScarReason   string    `json:"scar_reason,omitempty"`
	TaintLevel   int       `json:"taint_level"`
	FilesChanged int       `json:"files_changed"`
}

// BranchesResponse mirrors GET /v2/branches from boled.
type BranchesResponse struct {
	Revision string           `json:"revision"`
	Base     string           `json:"base"`
	GateURL  string           `json:"gate_url,omitempty"`
	Branches []BranchProgress `json:"branches"`
}

// RaceCandidate defines one parallel world branch in an N-way speculative race.
type RaceCandidate struct {
	BranchID  string `json:"branch_id"`
	ImageName string `json:"image_name,omitempty"`
	Command   string `json:"command"`
}

// RaceRequest dispatches N competing branches from the same Base in parallel.
type RaceRequest struct {
	Goal             Goal            `json:"goal"`
	Candidates       []RaceCandidate `json:"candidates"`
	Count            int             `json:"count,omitempty"`
	KeepAllSurvivors bool            `json:"keep_all_survivors,omitempty"`
	FreezeWinner     bool            `json:"freeze_winner"`
}

// RaceAPIPayload is the request body for POST /v2/race.
type RaceAPIPayload struct {
	RepoDir string      `json:"repo_dir"`
	Race    RaceRequest `json:"race"`
}

// SurvivorCandidate holds one clean-room-verified branch ready for human comparison & Seal.
type SurvivorCandidate struct {
	BranchID   string     `json:"branch_id"`
	Driver     string     `json:"driver"`
	DurationMS int64      `json:"duration_ms"`
	Output     string     `json:"output"`
	Frozen     bool       `json:"frozen"`
	FreezeMS   int64      `json:"freeze_ms,omitempty"`
	Proof      JudgeProof `json:"proof"`
}

// BranchOutcome summarizes what happened to one competing branch during Race.
type BranchOutcome struct {
	BranchID   string `json:"branch_id"`
	Driver     string `json:"driver"`
	Status     string `json:"status"`
	DurationMS int64  `json:"duration_ms"`
	Output     string `json:"output,omitempty"`
	ScarReason string `json:"scar_reason,omitempty"`
}

// RaceResult reports the winning Proof (auto mode) or all surviving candidates (human mode).
type RaceResult struct {
	GoalID         string              `json:"goal_id"`
	JudgeMode      string              `json:"judge_mode"`
	WinnerBranchID string              `json:"winner_branch_id,omitempty"`
	WinnerFrozen   bool                `json:"winner_frozen"`
	FreezeMS       int64               `json:"freeze_ms,omitempty"`
	WinnerProof    *JudgeProof         `json:"winner_proof,omitempty"`
	Survivors      []SurvivorCandidate `json:"survivors,omitempty"`
	PrunedCount    int                 `json:"pruned_count"`
	Outcomes       []BranchOutcome     `json:"outcomes"`
	DurationMS     int64               `json:"duration_ms"`
}

// ComposeRequest is the payload for POST /v2/compose.
type ComposeRequest struct {
	RepoDir        string    `json:"repo_dir"`
	Branch1        string    `json:"branch_1"`
	Branch2        string    `json:"branch_2"`
	MergedBranchID string    `json:"merged_branch_id,omitempty"`
	ReadSet1       *[]string `json:"read_set_1,omitempty"`
	ReadSet2       *[]string `json:"read_set_2,omitempty"`
}

// ComposeResponse is the payload returned by POST /v2/compose.
type ComposeResponse struct {
	Status   string      `json:"status"`
	BranchID string      `json:"branch_id,omitempty"`
	Proof    *JudgeProof `json:"proof,omitempty"`
	Scar     *Scar       `json:"scar,omitempty"`
}

// HandoffView mirrors GET /v2/handoff from boled.
type HandoffView struct {
	TaskID       string     `json:"task_id"`
	CursorSeq    uint64     `json:"cursor_seq"`
	MaxClearance int        `json:"max_clearance"`
	Facts        []LogEntry `json:"facts"`
	Scars        []LogEntry `json:"scars"`
	PendingActs  []LogEntry `json:"pending_actions"`
}

// HandoffRequest is the payload for POST /v2/handoff.
type HandoffRequest struct {
	RepoDir     string `json:"repo_dir"`
	GoalID      string `json:"goal_id"`
	FromAgent   string `json:"from_agent,omitempty"`
	ToAgent     string `json:"to_agent"`
	ToClearance int    `json:"to_clearance"`
	NewBranchID string `json:"new_branch_id,omitempty"`
	ImageName   string `json:"image_name,omitempty"`
	Command     string `json:"command,omitempty"`
}

// HandoffReceipt is the structured handoff receipt returned by POST /v2/handoff.
type HandoffReceipt struct {
	GoalID         string `json:"goal_id"`
	FromAgent      string `json:"from_agent"`
	ToAgent        string `json:"to_agent"`
	Generation     int    `json:"generation"`
	NewBranchID    string `json:"new_branch_id"`
	MemoryDir      string `json:"memory_dir"`
	TaintWatermark int    `json:"taint_watermark"`
	StepsRemaining int    `json:"steps_remaining"`
	LogCursorSeq   uint64 `json:"log_cursor_seq"`
}

// HandoffResponse is the payload returned by POST /v2/handoff.
type HandoffResponse struct {
	Status   string         `json:"status"`
	BranchID string         `json:"branch_id,omitempty"`
	Driver   string         `json:"driver,omitempty"`
	Handoff  HandoffReceipt `json:"handoff"`
	Output   string         `json:"output,omitempty"`
	Proof    *JudgeProof    `json:"proof,omitempty"`
	Scar     *Scar          `json:"scar,omitempty"`
	Error    string         `json:"error,omitempty"`
}

// CronJob mirrors a scheduled job managed via /v2/schedules.
type CronJob struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	IntervalSeconds int       `json:"interval_seconds"`
	ImageName       string    `json:"image_name"`
	Command         string    `json:"command"`
	Goal            Goal      `json:"goal"`
	Enabled         bool      `json:"enabled"`
	RunCount        int       `json:"run_count"`
	LastRunAt       time.Time `json:"last_run_at,omitempty"`
	LastStatus      string    `json:"last_status,omitempty"`
	LastSummary     string    `json:"last_summary,omitempty"`
}

// AddScheduleRequest is the payload for POST /v2/schedules.
type AddScheduleRequest struct {
	RepoDir string  `json:"repo_dir"`
	Job     CronJob `json:"job"`
}

// RunScheduleRequest is the payload for POST /v2/schedules/run.
type RunScheduleRequest struct {
	RepoDir string `json:"repo_dir"`
	JobID   string `json:"job_id"`
}

// GateStageRequest is the payload for POST /v2/gate/stage.
type GateStageRequest struct {
	RepoDir   string          `json:"repo_dir"`
	BoxID     string          `json:"box_id"`
	Connector string          `json:"connector"`
	Operation string          `json:"operation"`
	Target    string          `json:"target"`
	SlotKey   string          `json:"slot_key,omitempty"`
	Payload   json.RawMessage `json:"payload"`
}

// GateDraft mirrors a staged gate draft returned by POST /v2/gate/stage.
type GateDraft struct {
	ID             string            `json:"id"`
	Seq            uint64            `json:"seq,omitempty"`
	BoxID          string            `json:"box_id"`
	Connector      string            `json:"connector"`
	Operation      string            `json:"operation"`
	Target         string            `json:"target"`
	SlotKey        string            `json:"slot_key,omitempty"`
	IdempotencyKey string            `json:"idempotency_key,omitempty"`
	PayloadSHA256  string            `json:"payload_sha256"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	Status         string            `json:"status"`
	Receipt        string            `json:"receipt,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
}

// OutboxItem mirrors one Gate outbox item returned by GET /v2/gate/outbox.
type OutboxItem struct {
	ID             string            `json:"id"`
	Seq            uint64            `json:"seq"`
	BoxID          string            `json:"box_id"`
	Connector      string            `json:"connector"`
	Operation      string            `json:"operation"`
	Target         string            `json:"target"`
	SlotKey        string            `json:"slot_key,omitempty"`
	IdempotencyKey string            `json:"idempotency_key,omitempty"`
	PayloadSHA256  string            `json:"payload_sha256"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	Status         string            `json:"status"`
	Receipt        string            `json:"receipt,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	TxID           string            `json:"tx_id,omitempty"`
	Preview        string            `json:"preview,omitempty"`
}

// ProxyStagedItem mirrors one proxy-staged request returned by GET /v2/gate/outbox.
type ProxyStagedItem struct {
	ActionID  string    `json:"action_id"`
	BoxID     string    `json:"box_id"`
	Method    string    `json:"method"`
	URL       string    `json:"url"`
	Host      string    `json:"host"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

// OutboxCounts summarizes outbox items by lifecycle status.
type OutboxCounts struct {
	Draft     int `json:"draft"`
	Pending   int `json:"pending"`
	Attempted int `json:"attempted"`
	Unknown   int `json:"unknown"`
	Acked     int `json:"acked"`
	Cancelled int `json:"cancelled"`
}

// OutboxResponse mirrors GET /v2/gate/outbox from boled.
type OutboxResponse struct {
	RepoDir     string            `json:"repo_dir"`
	Items       []OutboxItem      `json:"items"`
	ProxyStaged []ProxyStagedItem `json:"proxy_staged,omitempty"`
	Counts      OutboxCounts      `json:"counts"`
}

// APIError represents an HTTP error response from boled.
type APIError struct {
	StatusCode int
	Message    string
	Output     string
	RawBody    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("boled HTTP %d: %s", e.StatusCode, e.Message)
	}
	if e.RawBody != "" {
		return fmt.Sprintf("boled HTTP %d: %s", e.StatusCode, e.RawBody)
	}
	return fmt.Sprintf("boled HTTP %d", e.StatusCode)
}
