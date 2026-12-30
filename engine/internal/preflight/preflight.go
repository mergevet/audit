// Package preflight runs task/engagement preflight checks: program scope,
// LLM configuration (env variable presence only, never values), optional
// provider/sandbox/proxy configuration and health, test roles/accounts,
// active panic/control flags, and budget sanity.
//
// Run isolates each check (panic recovery and timeout) so one failing
// callback cannot abort the report.
package preflight

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/mergevet/audit/engine/internal/budget"
	"github.com/mergevet/audit/engine/internal/control"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/scope"
	"github.com/mergevet/audit/engine/internal/store"
)

// Check statuses.
const (
	StatusPass = "pass"
	StatusWarn = "warn"
	StatusFail = "fail"
)

// LLMEnvVars are the environment variable names required for an LLM. Only
// presence is checked; values are never included in results.
var LLMEnvVars = []string{"AUDIT_LLM_BASE_URL", "AUDIT_LLM_MODEL", "AUDIT_LLM_API_KEY"}

// DefaultCheckTimeout bounds each check when Options.CheckTimeout is unset.
const DefaultCheckTimeout = 30 * time.Second

// Result is the outcome of one preflight check.
type Result struct {
	Name    string         `json:"name"`
	Status  string         `json:"status"`
	Message string         `json:"message,omitempty"`
	Details map[string]any `json:"details,omitempty"`
}

// Check is a named preflight check.
type Check struct {
	Name        string                                `json:"name"`
	Description string                                `json:"description,omitempty"`
	Run         func(context.Context, Options) Result `json:"-"`
}

// Options configures a preflight run. Callback fields are optional: nil means
// "not configured" and the check reports pass with a note.
type Options struct {
	Store  *store.Store
	TaskID string
	Scope  scope.Scope
	Budget *model.BudgetConfig
	// Env looks up environment variables (defaults to os.Getenv).
	Env func(string) string

	// Optional injection points.
	Providers   func(context.Context) error
	Sandbox     func(context.Context) error
	Proxy       func(context.Context) error
	ProxyHealth func(context.Context) error
	Roles       func(context.Context) ([]string, error)

	// CheckTimeout bounds each check (default DefaultCheckTimeout).
	CheckTimeout time.Duration
	// Now overrides the report timestamp (tests).
	Now func() time.Time
	// Extra appends custom checks after the defaults.
	Extra []Check
}

// Counts summarizes results by status.
type Counts struct {
	Pass int `json:"pass"`
	Warn int `json:"warn"`
	Fail int `json:"fail"`
}

// Report is the aggregated preflight result.
type Report struct {
	GeneratedAt time.Time `json:"generated_at"`
	Status      string    `json:"status"`
	OK          bool      `json:"ok"`
	Counts      Counts    `json:"counts"`
	Results     []Result  `json:"results"`
}

// ---------------------------------------------------------------------------
// Individual checks.
// ---------------------------------------------------------------------------

// CheckScope validates that the program scope has at least one usable
// in-scope entry.
func CheckScope(s scope.Scope) Result {
	canonical := s.Canonical()
	if len(canonical.In) == 0 {
		if len(s.In) > 0 {
			return Result{Name: "scope", Status: StatusFail, Message: "program scope has no valid in-scope entries"}
		}
		return Result{Name: "scope", Status: StatusFail, Message: "program scope has no in-scope entries"}
	}
	return Result{
		Name:    "scope",
		Status:  StatusPass,
		Message: fmt.Sprintf("scope has %d in-scope and %d out-of-scope entries", len(canonical.In), len(canonical.Out)),
		Details: map[string]any{"in": len(canonical.In), "out": len(canonical.Out)},
	}
}

// CheckLLM validates that the LLM env variables are present. Only variable
// names appear in the result.
func CheckLLM(env func(string) string) Result {
	if env == nil {
		env = os.Getenv
	}
	var missing []string
	for _, name := range LLMEnvVars {
		if strings.TrimSpace(env(name)) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return Result{
			Name:    "llm",
			Status:  StatusFail,
			Message: "missing LLM env: " + strings.Join(missing, ", "),
			Details: map[string]any{"missing": missing, "vars": append([]string(nil), LLMEnvVars...)},
		}
	}
	return Result{
		Name:    "llm",
		Status:  StatusPass,
		Message: "LLM configured (" + strings.Join(LLMEnvVars, ", ") + ")",
		Details: map[string]any{"vars": append([]string(nil), LLMEnvVars...)},
	}
}

// CheckBudget validates a budget config. A nil config means defaults apply
// and is reported as pass.
func CheckBudget(cfg *model.BudgetConfig) Result {
	if cfg == nil {
		return Result{Name: "budget", Status: StatusPass, Message: "budget not provided; defaults apply"}
	}
	var failures, warnings []string
	neg := func(field string, value int) {
		if value < 0 {
			failures = append(failures, fmt.Sprintf("%s is negative (%d)", field, value))
		}
	}
	neg("task_tokens", cfg.TaskTokens)
	neg("task_turns", cfg.TaskTurns)
	neg("intent_tokens", cfg.IntentTokens)
	neg("intent_turns", cfg.IntentTurns)
	neg("intent_wall_clock_seconds", cfg.IntentWallClockSeconds)
	neg("concurrency", cfg.Concurrency)
	neg("wrap_up_reserve_tokens", cfg.WrapUpReserveTokens)

	if cfg.TaskTokens > 0 && cfg.WrapUpReserveTokens > cfg.TaskTokens {
		failures = append(failures, fmt.Sprintf("wrap_up_reserve_tokens (%d) exceeds task_tokens (%d)", cfg.WrapUpReserveTokens, cfg.TaskTokens))
	}
	if cfg.TaskTokens > 0 && cfg.IntentTokens > cfg.TaskTokens {
		warnings = append(warnings, fmt.Sprintf("intent_tokens (%d) exceeds task_tokens (%d)", cfg.IntentTokens, cfg.TaskTokens))
	}
	if cfg.TaskTurns > 0 && cfg.IntentTurns > cfg.TaskTurns {
		warnings = append(warnings, fmt.Sprintf("intent_turns (%d) exceeds task_turns (%d)", cfg.IntentTurns, cfg.TaskTurns))
	}

	resolved := budget.ResolveConfig(*cfg)
	details := map[string]any{
		"task_tokens":               resolved.TaskTokens,
		"task_turns":                resolved.TaskTurns,
		"intent_tokens":             resolved.IntentTokens,
		"intent_turns":              resolved.IntentTurns,
		"intent_wall_clock_seconds": resolved.IntentWallClockSeconds,
		"concurrency":               resolved.Concurrency,
		"wrap_up_reserve_tokens":    resolved.WrapUpReserveTokens,
	}
	switch {
	case len(failures) > 0:
		msg := strings.Join(failures, "; ")
		if len(warnings) > 0 {
			msg += "; " + strings.Join(warnings, "; ")
		}
		return Result{Name: "budget", Status: StatusFail, Message: msg, Details: details}
	case len(warnings) > 0:
		return Result{Name: "budget", Status: StatusWarn, Message: strings.Join(warnings, "; "), Details: details}
	default:
		return Result{
			Name:    "budget",
			Status:  StatusPass,
			Message: fmt.Sprintf("budget sane (task_tokens=%d task_turns=%d concurrency=%d)", resolved.TaskTokens, resolved.TaskTurns, resolved.Concurrency),
			Details: details,
		}
	}
}

// CheckControl validates that no panic/drain/pause control flag is active for
// the task (or globally).
func CheckControl(s *store.Store, taskID string) Result {
	if s == nil {
		return Result{Name: "control", Status: StatusPass, Message: "no store configured"}
	}
	if global, err := control.ReadGlobalPanic(s); err != nil {
		return Result{Name: "control", Status: StatusFail, Message: "cannot read global panic marker: " + err.Error()}
	} else if global.Panicked {
		msg := "global panic active"
		if global.Reason != "" {
			msg += ": " + global.Reason
		}
		return Result{Name: "control", Status: StatusFail, Message: msg, Details: map[string]any{"global_panic": true}}
	}
	if strings.TrimSpace(taskID) == "" {
		return Result{Name: "control", Status: StatusPass, Message: "no task id; task control not checked"}
	}
	c, err := control.Read(s, taskID)
	if err != nil {
		return Result{Name: "control", Status: StatusFail, Message: "cannot read task control: " + err.Error()}
	}
	details := map[string]any{"paused": c.Paused, "panicked": c.Panicked, "drained": c.Drained}
	switch {
	case c.Panicked:
		msg := "task panic active"
		if c.Reason != "" {
			msg += ": " + c.Reason
		}
		return Result{Name: "control", Status: StatusFail, Message: msg, Details: details}
	case c.Drained:
		msg := "task is draining"
		if c.Reason != "" {
			msg += ": " + c.Reason
		}
		return Result{Name: "control", Status: StatusWarn, Message: msg, Details: details}
	case c.Paused:
		msg := "task is paused"
		if c.Reason != "" {
			msg += ": " + c.Reason
		}
		return Result{Name: "control", Status: StatusWarn, Message: msg, Details: details}
	default:
		return Result{Name: "control", Status: StatusPass, Message: "no active control flags", Details: details}
	}
}

// CheckCallback runs an optional status callback. nil means not configured
// and reports pass.
func CheckCallback(name string, ctx context.Context, fn func(context.Context) error) Result {
	if fn == nil {
		return Result{Name: name, Status: StatusPass, Message: "not configured (optional)"}
	}
	if err := fn(ctx); err != nil {
		return Result{Name: name, Status: StatusFail, Message: err.Error()}
	}
	return Result{Name: name, Status: StatusPass, Message: name + " ok"}
}

// checkRoles validates that at least one test role/account is configured.
func checkRoles(ctx context.Context, fn func(context.Context) ([]string, error)) Result {
	if fn == nil {
		return Result{Name: "roles", Status: StatusPass, Message: "not configured (optional)"}
	}
	roles, err := fn(ctx)
	if err != nil {
		return Result{Name: "roles", Status: StatusFail, Message: "roles check failed: " + err.Error()}
	}
	seen := map[string]bool{}
	count := 0
	for _, role := range roles {
		role = strings.TrimSpace(role)
		if role == "" || seen[role] {
			continue
		}
		seen[role] = true
		count++
	}
	if count == 0 {
		return Result{Name: "roles", Status: StatusFail, Message: "no test roles/accounts configured"}
	}
	return Result{
		Name:    "roles",
		Status:  StatusPass,
		Message: fmt.Sprintf("%d test role(s)/account(s) configured", count),
		Details: map[string]any{"count": count},
	}
}

// DefaultChecks returns the built-in preflight checks in execution order.
func DefaultChecks() []Check {
	return []Check{
		{
			Name:        "scope",
			Description: "program scope has in-scope entries",
			Run:         func(_ context.Context, o Options) Result { return CheckScope(o.Scope) },
		},
		{
			Name:        "llm",
			Description: "LLM env configuration present (names only)",
			Run:         func(_ context.Context, o Options) Result { return CheckLLM(o.Env) },
		},
		{
			Name:        "budget",
			Description: "budget config is sane",
			Run:         func(_ context.Context, o Options) Result { return CheckBudget(o.Budget) },
		},
		{
			Name:        "control",
			Description: "no active panic/pause/drain control flags",
			Run:         func(_ context.Context, o Options) Result { return CheckControl(o.Store, o.TaskID) },
		},
		{
			Name:        "providers",
			Description: "providers configured (optional)",
			Run: func(ctx context.Context, o Options) Result {
				return CheckCallback("providers", ctx, o.Providers)
			},
		},
		{
			Name:        "sandbox",
			Description: "sandbox configured (optional)",
			Run: func(ctx context.Context, o Options) Result {
				return CheckCallback("sandbox", ctx, o.Sandbox)
			},
		},
		{
			Name:        "proxy",
			Description: "proxy configured (optional)",
			Run: func(ctx context.Context, o Options) Result {
				return CheckCallback("proxy", ctx, o.Proxy)
			},
		},
		{
			Name:        "proxy_health",
			Description: "proxy health callback (optional)",
			Run: func(ctx context.Context, o Options) Result {
				return CheckCallback("proxy_health", ctx, o.ProxyHealth)
			},
		},
		{
			Name:        "roles",
			Description: "test roles/accounts present",
			Run: func(ctx context.Context, o Options) Result {
				return checkRoles(ctx, o.Roles)
			},
		},
	}
}

// ---------------------------------------------------------------------------
// Runner and report formatting.
// ---------------------------------------------------------------------------

// Run executes the default checks plus Options.Extra. Each check is isolated:
// panics become fail results, and each check is bounded by CheckTimeout.
func Run(ctx context.Context, opts Options) Report {
	if ctx == nil {
		ctx = context.Background()
	}
	checks := DefaultChecks()
	checks = append(checks, opts.Extra...)

	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	report := Report{
		GeneratedAt: now().UTC(),
		Results:     make([]Result, 0, len(checks)),
	}
	for _, check := range checks {
		result := runCheck(ctx, check, opts)
		report.Results = append(report.Results, result)
		switch result.Status {
		case StatusPass:
			report.Counts.Pass++
		case StatusWarn:
			report.Counts.Warn++
		default:
			report.Counts.Fail++
		}
	}
	switch {
	case report.Counts.Fail > 0:
		report.Status = StatusFail
	case report.Counts.Warn > 0:
		report.Status = StatusWarn
	default:
		report.Status = StatusPass
	}
	report.OK = report.Counts.Fail == 0
	return report
}

func runCheck(ctx context.Context, check Check, opts Options) Result {
	name := strings.TrimSpace(check.Name)
	if name == "" {
		name = "unnamed"
	}
	timeout := opts.CheckTimeout
	if timeout <= 0 {
		timeout = DefaultCheckTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	done := make(chan Result, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- Result{Name: name, Status: StatusFail, Message: fmt.Sprintf("check panicked: %v", r)}
			}
		}()
		if check.Run == nil {
			done <- Result{Name: name, Status: StatusFail, Message: "check has no Run function"}
			return
		}
		done <- check.Run(cctx, opts)
	}()

	var result Result
	select {
	case result = <-done:
	case <-cctx.Done():
		if errors.Is(cctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return Result{Name: name, Status: StatusFail, Message: fmt.Sprintf("check timed out after %s", timeout)}
		}
		return Result{Name: name, Status: StatusFail, Message: "check canceled: " + cctx.Err().Error()}
	}
	if result.Name == "" {
		result.Name = name
	}
	switch result.Status {
	case StatusPass, StatusWarn, StatusFail:
	default:
		if result.Message == "" {
			result.Message = "check returned unknown status"
		} else {
			result.Message = "unknown status: " + result.Message
		}
		result.Status = StatusFail
	}
	return result
}

// Text renders the report as human-readable lines.
func (r Report) Text() string { return FormatText(r) }

// FormatText renders the report as human-readable lines.
func FormatText(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "preflight: %s (pass=%d warn=%d fail=%d) generated=%s\n",
		strings.ToUpper(r.Status), r.Counts.Pass, r.Counts.Warn, r.Counts.Fail, r.GeneratedAt.Format(time.RFC3339))
	for _, result := range r.Results {
		fmt.Fprintf(&b, "  [%s] %s", strings.ToUpper(result.Status), result.Name)
		if result.Message != "" {
			fmt.Fprintf(&b, ": %s", result.Message)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// JSON renders the report as indented JSON.
func (r Report) JSON() ([]byte, error) { return FormatJSON(r, true) }

// FormatJSON renders the report as JSON, optionally indented.
func FormatJSON(r Report, pretty bool) ([]byte, error) {
	if r.Results == nil {
		r.Results = []Result{}
	}
	var (
		data []byte
		err  error
	)
	if pretty {
		data, err = json.MarshalIndent(r, "", "  ")
	} else {
		data, err = json.Marshal(r)
	}
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// ExitCode returns 0 unless a check failed.
func (r Report) ExitCode() int {
	if r.Counts.Fail > 0 {
		return 1
	}
	return 0
}

// SortedNames returns the check names in the report in sorted order (useful
// for stable diagnostics).
func (r Report) SortedNames() []string {
	names := make([]string, 0, len(r.Results))
	for _, result := range r.Results {
		names = append(names, result.Name)
	}
	sort.Strings(names)
	return names
}
