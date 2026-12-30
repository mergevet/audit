// Package model contains the shared, dependency-free data types used across
// the autonomous audit engine. It intentionally has no imports outside the
// standard library so every engine package can depend on it without cycles.
package model

import "time"

// Exploration node types.
const (
	NodeGoal     = "goal"
	NodeIntent   = "intent"
	NodeFact     = "fact"
	NodeFinding  = "finding"
	NodeHint     = "hint"
	NodePatch    = "patch"
	NodeRetest   = "retest"
	NodeApproval = "approval"
)

// Exploration edge types.
const (
	EdgeSpawns      = "spawns"
	EdgeDerivedFrom = "derived_from"
	EdgeYields      = "yields"
	EdgeProves      = "proves"
	EdgeRefutes     = "refutes"
	EdgeRetests     = "retests"
	EdgeFixes       = "fixes"
	EdgeRequires    = "requires"
)

// Asset node types.
const (
	AssetRootDomain     = "root_domain"
	AssetSubdomain      = "subdomain"
	AssetIP             = "ip"
	AssetService        = "service"
	AssetApp            = "app"
	AssetEndpoint       = "endpoint"
	AssetRepo           = "repo"
	AssetMobileApp      = "mobile_app"
	AssetRole           = "role"
	AssetMCPServer      = "mcp_server"
	AssetCloudResource  = "cloud_resource"
	AssetRuntimeService = "runtime_service"
)

// Task and intent lifecycle values.
const (
	StatusPending      = "pending"
	StatusClaimed      = "claimed"
	StatusRunning      = "running"
	StatusDone         = "done"
	StatusFailed       = "failed"
	StatusBlocked      = "blocked"
	StatusPaused       = "paused"
	StatusPanicked     = "panicked"
	StatusDraft        = "draft"
	StatusVerified     = "verified"
	StatusRefuted      = "refuted"
	StatusInconclusive = "inconclusive"
)

// Node is a vertex in the per-task exploration graph.
type Node struct {
	ID        string         `json:"id"`
	Type      string         `json:"type"`
	Title     string         `json:"title,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}

// Edge connects two exploration nodes.
type Edge struct {
	ID        string    `json:"id,omitempty"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	Type      string    `json:"type"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

// Anchor links an exploration node to an asset (and optionally a role).
type Anchor struct {
	NodeID    string    `json:"node_id"`
	AssetID   string    `json:"asset_id"`
	Role      string    `json:"role,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

// Asset is a vertex in the shared per-program asset graph.
type Asset struct {
	ID        string         `json:"id"`
	Program   string         `json:"program"`
	Type      string         `json:"type"`
	Key       string         `json:"key"`
	Value     string         `json:"value,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}

// AssetEdge connects two assets.
type AssetEdge struct {
	From      string    `json:"from"`
	To        string    `json:"to"`
	Type      string    `json:"type"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

// AssetGraph is the shared graph for one program.
type AssetGraph struct {
	Program   string            `json:"program"`
	Version   int               `json:"version"`
	Assets    map[string]*Asset `json:"assets"`
	Edges     []AssetEdge       `json:"edges"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// ExplorationGraph is the per-task graph of reasoning and results.
type ExplorationGraph struct {
	TaskID    string           `json:"task_id"`
	Program   string           `json:"program"`
	Version   int              `json:"version"`
	Nodes     map[string]*Node `json:"nodes"`
	Edges     []Edge           `json:"edges"`
	Anchors   []Anchor         `json:"anchors"`
	UpdatedAt time.Time        `json:"updated_at"`
}

// TodoItem is one entry in the planner's persistent per-task todolist.
type TodoItem struct {
	ID        string   `json:"id"`
	Text      string   `json:"text"`
	Status    string   `json:"status"`
	IntentID  string   `json:"intent_id,omitempty"`
	DependsOn []string `json:"depends_on,omitempty"`
}

// Intent is one unit of work claimed by a worker.
type Intent struct {
	ID            string         `json:"id"`
	TaskID        string         `json:"task_id,omitempty"`
	GoalID        string         `json:"goal_id,omitempty"`
	Title         string         `json:"title"`
	WorkerType    string         `json:"worker_type"`
	AssetIDs      []string       `json:"asset_ids,omitempty"`
	Objective     string         `json:"objective,omitempty"`
	ProofCriteria string         `json:"proof_criteria,omitempty"`
	Inputs        map[string]any `json:"inputs,omitempty"`
	Result        map[string]any `json:"result,omitempty"`
	DependsOn     []string       `json:"depends_on,omitempty"`
	Status        string         `json:"status"`
	ClaimedBy     string         `json:"claimed_by,omitempty"`
	LeaseUntil    *time.Time     `json:"lease_until,omitempty"`
	Attempts      int            `json:"attempts,omitempty"`
	MaxTurns      int            `json:"max_turns,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
}

// Verification records the result of an independent re-exploit.
type Verification struct {
	Verdict     string    `json:"verdict"`
	ProofLevel  string    `json:"proof_level,omitempty"`
	Notes       string    `json:"notes,omitempty"`
	EvidenceIDs []string  `json:"evidence_ids,omitempty"`
	Requests    []any     `json:"requests,omitempty"`
	Worker      string    `json:"worker,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// RetestResult records a patch/retest check.
type RetestResult struct {
	Status     string           `json:"status"`
	Checks     []map[string]any `json:"checks,omitempty"`
	BypassHits []string         `json:"bypass_hits,omitempty"`
	Notes      string           `json:"notes,omitempty"`
	CreatedAt  time.Time        `json:"created_at"`
}

// Finding is a candidate vulnerability recorded in the exploration graph.
type Finding struct {
	ID           string        `json:"id"`
	TaskID       string        `json:"task_id,omitempty"`
	Program      string        `json:"program,omitempty"`
	Title        string        `json:"title"`
	Description  string        `json:"description,omitempty"`
	Severity     string        `json:"severity,omitempty"`
	Category     string        `json:"category,omitempty"`
	CWE          string        `json:"cwe,omitempty"`
	CVSS         string        `json:"cvss,omitempty"`
	AssetID      string        `json:"asset_id,omitempty"`
	Endpoint     string        `json:"endpoint,omitempty"`
	Role         string        `json:"role,omitempty"`
	ReproSteps   string        `json:"repro_steps,omitempty"`
	Impact       string        `json:"impact,omitempty"`
	Remediation  string        `json:"remediation,omitempty"`
	EvidenceIDs  []string      `json:"evidence_ids,omitempty"`
	Status       string        `json:"status,omitempty"`
	ProofLevel   string        `json:"proof_level,omitempty"`
	Verified     bool          `json:"verified,omitempty"`
	Verification *Verification `json:"verification,omitempty"`
	Retest       *RetestResult `json:"retest,omitempty"`
	Patch        *PatchResult  `json:"patch,omitempty"`
	CreatedAt    time.Time     `json:"created_at"`
	UpdatedAt    time.Time     `json:"updated_at"`
}

// PatchResult describes an AutoFix patch/PR and its test status.
type PatchResult struct {
	Branch      string    `json:"branch,omitempty"`
	PRURL       string    `json:"pr_url,omitempty"`
	PatchFile   string    `json:"patch_file,omitempty"`
	Diff        string    `json:"diff,omitempty"`
	Repo        string    `json:"repo,omitempty"`
	Files       []string  `json:"files,omitempty"`
	TestsPassed *bool     `json:"tests_passed,omitempty"`
	TestOutput  string    `json:"test_output,omitempty"`
	Status      string    `json:"status,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// TraceEntry is one append-only worker trace event.
type TraceEntry struct {
	Time       time.Time      `json:"time"`
	Worker     string         `json:"worker"`
	IntentID   string         `json:"intent_id,omitempty"`
	Kind       string         `json:"kind"`
	Tool       string         `json:"tool,omitempty"`
	Input      map[string]any `json:"input,omitempty"`
	Output     any            `json:"output,omitempty"`
	EvidenceID string         `json:"evidence_id,omitempty"`
	Tokens     int            `json:"tokens,omitempty"`
	Turns      int            `json:"turns,omitempty"`
	Error      string         `json:"error,omitempty"`
}

// Approval is a human-in-the-loop gate.
type Approval struct {
	ID          string         `json:"id"`
	TaskID      string         `json:"task_id,omitempty"`
	Kind        string         `json:"kind"`
	Title       string         `json:"title"`
	Description string         `json:"description,omitempty"`
	Status      string         `json:"status"` // pending | approved | rejected
	RequestedBy string         `json:"requested_by,omitempty"`
	DecidedBy   string         `json:"decided_by,omitempty"`
	Reason      string         `json:"reason,omitempty"`
	Payload     map[string]any `json:"payload,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
	DecidedAt   *time.Time     `json:"decided_at,omitempty"`
}

// Control holds pause/panic/drain flags for a running task.
type Control struct {
	Paused        bool      `json:"paused,omitempty"`
	Panicked      bool      `json:"panicked,omitempty"`
	Drained       bool      `json:"drained,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	KillSandboxes bool      `json:"kill_sandboxes,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// BudgetConfig configures task and per-intent limits.
type BudgetConfig struct {
	TaskTokens             int `json:"task_tokens,omitempty"`
	TaskTurns              int `json:"task_turns,omitempty"`
	IntentTokens           int `json:"intent_tokens,omitempty"`
	IntentTurns            int `json:"intent_turns,omitempty"`
	IntentWallClockSeconds int `json:"intent_wall_clock_seconds,omitempty"`
	Concurrency            int `json:"concurrency,omitempty"`
	WrapUpReserveTokens    int `json:"wrap_up_reserve_tokens,omitempty"`
}

// IntentUsage tracks spend for one intent.
type IntentUsage struct {
	Tokens int `json:"tokens,omitempty"`
	Turns  int `json:"turns,omitempty"`
}

// BudgetUsage is the persisted spend record.
type BudgetUsage struct {
	Tokens    int                    `json:"tokens,omitempty"`
	Turns     int                    `json:"turns,omitempty"`
	PerIntent map[string]IntentUsage `json:"per_intent,omitempty"`
}

// TaskState is the persisted state of a task (planner todolist, controls,
// findings mirror and budget).
type TaskState struct {
	ID          string               `json:"id"`
	Program     string               `json:"program"`
	Goal        string               `json:"goal"`
	Description string               `json:"description,omitempty"`
	Status      string               `json:"status"`
	CreatedAt   time.Time            `json:"created_at"`
	UpdatedAt   time.Time            `json:"updated_at"`
	Budget      BudgetConfig         `json:"budget,omitempty"`
	Usage       BudgetUsage          `json:"usage,omitempty"`
	Todo        []TodoItem           `json:"todo,omitempty"`
	Intents     map[string]*Intent   `json:"intents,omitempty"`
	Approvals   map[string]*Approval `json:"approvals,omitempty"`
	Control     Control              `json:"control,omitempty"`
	Findings    map[string]*Finding  `json:"findings,omitempty"`
	Metadata    map[string]any       `json:"metadata,omitempty"`
}
