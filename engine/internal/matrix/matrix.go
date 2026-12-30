// Package matrix runs a per-role access-control matrix against a set of
// targets and reports BOLA (object-level), BFLA (function-level), anonymous
// access and MFA step-up bypass findings with supporting HTTP evidence.
package matrix

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/mergevet/audit/engine/internal/roles"
)

// Finding kinds produced by the matrix runner.
const (
	KindBOLA            = "bola"
	KindBFLA            = "bfla"
	KindMFABypass       = "mfa_step_up_bypass"
	KindMFAStepUpFailed = "mfa_step_up_failed"
	KindUnexpectedAllow = "unexpected_allow"
	KindUnexpectedDeny  = "unexpected_deny"
	KindUnexpectedCode  = "unexpected_status"
	KindMissingMarker   = "missing_marker"
	KindRequestError    = "request_error"
)

// Expected access values.
const (
	AccessAllow = "allow"
	AccessDeny  = "deny"
	AccessAny   = "any"
)

// HTTPDoer is the injectable HTTP client interface.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// ScopeFunc optionally filters role/target pairs before any request is sent.
// Returning false records a skipped cell and emits a "skip" event.
type ScopeFunc func(target Target, role roles.Role) bool

// EventCallback receives progress events. It is optional and synchronous.
type EventCallback func(event Event)

// Target is one resource or endpoint to probe.
type Target struct {
	ID           string            `json:"id"`
	Name         string            `json:"name,omitempty"`
	URL          string            `json:"url"`
	Method       string            `json:"method,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	Body         any               `json:"body,omitempty"`
	Owner        string            `json:"owner,omitempty"`         // role id/type that owns the resource
	RequiredRole string            `json:"required_role,omitempty"` // role id/type allowed by function-level policy
	AdminOnly    bool              `json:"admin_only,omitempty"`
	Protected    bool              `json:"protected,omitempty"`
	RequiresMFA  bool              `json:"requires_mfa,omitempty"`
	MFA          bool              `json:"mfa,omitempty"` // alias for RequiresMFA
	Marker       string            `json:"marker,omitempty"`
	Kind         string            `json:"kind,omitempty"` // optional hint: bola|bfla|auth|mfa|public
}

func (t Target) requiresMFA() bool { return t.RequiresMFA || t.MFA }

// Expectation overrides the inferred access expectation for a role/target
// pair. Target may be a target id, "*", or empty (all targets).
type Expectation struct {
	Role   string `json:"role"`
	Target string `json:"target,omitempty"`
	Access string `json:"access,omitempty"` // allow|deny|any
	Status int    `json:"status,omitempty"` // optional exact HTTP status
	Marker string `json:"marker,omitempty"` // optional body marker
}

// MFASessions holds sessions captured before and after an MFA challenge for
// step-up bypass testing.
type MFASessions struct {
	Before *roles.Session `json:"before,omitempty"`
	After  *roles.Session `json:"after,omitempty"`
}

// Config configures one matrix run.
type Config struct {
	BaseURL      string                    `json:"base_url,omitempty"`
	Roles        []roles.Role              `json:"roles"`
	Targets      []Target                  `json:"targets"`
	Expectations []Expectation             `json:"expectations,omitempty"`
	Sessions     map[string]*roles.Session `json:"sessions,omitempty"` // role ref -> pre-authenticated session
	MFASessions  map[string]MFASessions    `json:"mfa_sessions,omitempty"`
	Client       HTTPDoer                  `json:"-"`
	Scope        ScopeFunc                 `json:"-"`
	Callback     EventCallback             `json:"-"`
	MaxBodyBytes int64                     `json:"max_body_bytes,omitempty"`
}

// Event is emitted to Config.Callback.
type Event struct {
	Type     string   `json:"type"` // skip | request | finding
	Role     string   `json:"role,omitempty"`
	RoleType string   `json:"role_type,omitempty"`
	Target   string   `json:"target,omitempty"`
	Phase    string   `json:"phase,omitempty"`
	Cell     *Cell    `json:"cell,omitempty"`
	Finding  *Finding `json:"finding,omitempty"`
}

// Cell is the observed outcome for one role/target (or MFA phase) probe.
type Cell struct {
	Role         string `json:"role"`
	RoleType     string `json:"role_type,omitempty"`
	Target       string `json:"target"`
	Owner        string `json:"owner,omitempty"`
	Phase        string `json:"phase,omitempty"` // "" | before_mfa | after_mfa
	URL          string `json:"url,omitempty"`
	Method       string `json:"method,omitempty"`
	Status       int    `json:"status"`
	Allowed      bool   `json:"allowed"`
	MarkerHit    bool   `json:"marker_hit,omitempty"`
	Expected     string `json:"expected,omitempty"`
	ExpectSource string `json:"expect_source,omitempty"` // inferred | explicit | mfa
	Match        *bool  `json:"match,omitempty"`
	Verdict      string `json:"verdict,omitempty"` // ok | finding kind | out_of_scope
	Skipped      bool   `json:"skipped,omitempty"`
	Error        string `json:"error,omitempty"`
	EvidenceID   string `json:"evidence_id,omitempty"`
	DurationMS   int64  `json:"duration_ms,omitempty"`
	BodyBytes    int    `json:"body_bytes,omitempty"`
}

// Finding is a matrix finding ready to be converted into a graph finding.
type Finding struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Severity    string    `json:"severity"`
	Category    string    `json:"category,omitempty"`
	CWE         string    `json:"cwe,omitempty"`
	Role        string    `json:"role"`
	RoleType    string    `json:"role_type,omitempty"`
	Target      string    `json:"target"`
	Owner       string    `json:"owner,omitempty"`
	URL         string    `json:"url,omitempty"`
	Method      string    `json:"method,omitempty"`
	Phase       string    `json:"phase,omitempty"`
	Status      int       `json:"status,omitempty"`
	Expected    string    `json:"expected,omitempty"`
	EvidenceID  string    `json:"evidence_id,omitempty"`
	EvidenceIDs []string  `json:"evidence_ids,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// RequestRecord is a redacted HTTP request snapshot.
type RequestRecord struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// ResponseRecord is a bounded HTTP response snapshot.
type ResponseRecord struct {
	Status    int               `json:"status"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      string            `json:"body,omitempty"`
	BodyBytes int               `json:"body_bytes,omitempty"`
	Truncated bool              `json:"truncated,omitempty"`
}

// Evidence is one captured request/response exchange attached to a finding.
type Evidence struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"`
	Role      string         `json:"role,omitempty"`
	Target    string         `json:"target,omitempty"`
	Phase     string         `json:"phase,omitempty"`
	Request   RequestRecord  `json:"request"`
	Response  ResponseRecord `json:"response"`
	CreatedAt time.Time      `json:"created_at"`
}

// Summary aggregates result counters.
type Summary struct {
	Roles    int            `json:"roles"`
	Targets  int            `json:"targets"`
	Cells    int            `json:"cells"`
	Requests int            `json:"requests"`
	Skipped  int            `json:"skipped,omitempty"`
	Errors   int            `json:"errors,omitempty"`
	Findings int            `json:"findings"`
	ByKind   map[string]int `json:"by_kind,omitempty"`
}

// Result is returned by Run.
type Result struct {
	Cells    []Cell     `json:"cells"`
	Evidence []Evidence `json:"evidence"`
	Summary  Summary    `json:"summary"`
	findings []Finding
}

// Findings returns the findings produced by the run.
func (r Result) Findings() []Finding {
	out := make([]Finding, len(r.findings))
	copy(out, r.findings)
	return out
}

// MarshalJSON includes the unexported findings slice as "findings".
func (r Result) MarshalJSON() ([]byte, error) {
	type alias Result
	findings := r.findings
	if findings == nil {
		findings = []Finding{}
	}
	return json.Marshal(struct {
		alias
		Findings []Finding `json:"findings"`
	}{alias: alias(r), Findings: findings})
}

// UnmarshalJSON restores the unexported findings slice.
func (r *Result) UnmarshalJSON(data []byte) error {
	type alias Result
	var raw struct {
		*alias
		Findings []Finding `json:"findings"`
	}
	raw.alias = (*alias)(r)
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	r.findings = raw.Findings
	return nil
}
