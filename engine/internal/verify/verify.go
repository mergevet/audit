// Package verify implements an independent re-exploit verifier for findings.
//
// A Verifier deliberately ignores prior worker reasoning stored in the
// exploration graph: it builds a fresh prompt containing only the finding
// statement, its evidence and the program scope, asks an injectable LLM for a
// reproduction plan (or uses deterministic steps), executes the plan with a
// fresh context and compares the expected observations with what was observed.
package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
)

// Verification verdicts.
const (
	VerdictConfirmed    = "confirmed"
	VerdictRefuted      = "refuted"
	VerdictInconclusive = "inconclusive"
)

// Verification proof levels.
const (
	ProofObserved    = "observed"
	ProofReproduced  = "reproduced"
	ProofReexploited = "reexploited"
)

// Check/step kinds.
const (
	KindHTTP    = "http"
	KindCommand = "command"
	KindScript  = "script"
	KindPoC     = "poc"
)

const (
	defaultTimeout   = 30 * time.Second
	maxEvidenceChars = 4000
	maxOutputChars   = 4000
	maxHTTPBody      = 1 << 20
)

// Message is one chat message passed to an LLM.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// LLM is the minimal chat-completions interface required by the verifier.
type LLM interface {
	Complete(ctx context.Context, messages []Message) (string, error)
}

// LLMFunc adapts a function to LLM.
type LLMFunc func(ctx context.Context, messages []Message) (string, error)

// Complete implements LLM.
func (f LLMFunc) Complete(ctx context.Context, messages []Message) (string, error) {
	return f(ctx, messages)
}

// HTTPDoer is the minimal HTTP client interface (satisfied by *http.Client).
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// RunRequest describes one executable verification step.
type RunRequest struct {
	Kind     string            `json:"kind,omitempty"`
	Name     string            `json:"name,omitempty"`
	Method   string            `json:"method,omitempty"`
	URL      string            `json:"url,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
	Body     string            `json:"body,omitempty"`
	Command  string            `json:"command,omitempty"`
	Language string            `json:"language,omitempty"`
	Code     string            `json:"code,omitempty"`
	Dir      string            `json:"dir,omitempty"`
	Env      map[string]string `json:"env,omitempty"`
	Timeout  time.Duration     `json:"timeout,omitempty"`
}

// RunResult is the observation returned by a Runner or sandbox callback.
type RunResult struct {
	Kind       string            `json:"kind,omitempty"`
	Name       string            `json:"name,omitempty"`
	Method     string            `json:"method,omitempty"`
	URL        string            `json:"url,omitempty"`
	StatusCode int               `json:"status_code,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	Stdout     string            `json:"stdout,omitempty"`
	Stderr     string            `json:"stderr,omitempty"`
	ExitCode   int               `json:"exit_code,omitempty"`
	Duration   time.Duration     `json:"duration,omitempty"`
	Error      string            `json:"error,omitempty"`
}

// Output returns the combined textual output of a run.
func (r RunResult) Output() string {
	parts := make([]string, 0, 3)
	if r.Body != "" {
		parts = append(parts, r.Body)
	}
	if r.Stdout != "" {
		parts = append(parts, r.Stdout)
	}
	if r.Stderr != "" {
		parts = append(parts, r.Stderr)
	}
	return strings.Join(parts, "\n")
}

// Runner executes a PoC, command or HTTP request. Implementations must honor
// the context they receive (the verifier passes a fresh per-step context).
type Runner interface {
	Run(ctx context.Context, req RunRequest) (RunResult, error)
}

// RunnerFunc adapts a function to Runner.
type RunnerFunc func(ctx context.Context, req RunRequest) (RunResult, error)

// Run implements Runner.
func (f RunnerFunc) Run(ctx context.Context, req RunRequest) (RunResult, error) {
	return f(ctx, req)
}

// SandboxFunc is the optional sandbox execution callback. When set on the
// Verifier it is used for "poc"/"script" (and "sandbox") steps.
type SandboxFunc func(ctx context.Context, req RunRequest) (RunResult, error)

// Expectation is the deterministic comparison criteria for a run result.
type Expectation struct {
	Status         int               `json:"status,omitempty"`
	StatusIn       []int             `json:"status_in,omitempty"`
	Contains       []string          `json:"contains,omitempty"`
	NotContains    []string          `json:"not_contains,omitempty"`
	Regex          []string          `json:"regex,omitempty"`
	HeaderContains map[string]string `json:"header_contains,omitempty"`
	ExitCode       *int              `json:"exit_code,omitempty"`
}

// IntPtr returns a pointer to v (useful for Expectation.ExitCode).
func IntPtr(v int) *int { return &v }

// Step is one deterministic reproduction step.
type Step struct {
	Name       string            `json:"name,omitempty"`
	Kind       string            `json:"kind,omitempty"`
	Method     string            `json:"method,omitempty"`
	URL        string            `json:"url,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	Command    string            `json:"command,omitempty"`
	Language   string            `json:"language,omitempty"`
	Code       string            `json:"code,omitempty"`
	Dir        string            `json:"dir,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	Timeout    time.Duration     `json:"timeout,omitempty"`
	TimeoutMS  int               `json:"timeout_ms,omitempty"`
	Expect     *Expectation      `json:"expect,omitempty"`
	ProofLevel string            `json:"proof_level,omitempty"`
}

// Plan is the reproduction plan produced by the LLM or supplied manually.
type Plan struct {
	Summary    string       `json:"summary,omitempty"`
	Steps      []Step       `json:"steps,omitempty"`
	Expect     *Expectation `json:"expect,omitempty"`
	ProofLevel string       `json:"proof_level,omitempty"`
}

// Options tunes one verification run.
type Options struct {
	// Plan, when non-nil, is used instead of asking the LLM.
	Plan *Plan
	// Steps, when non-empty, is used as a deterministic plan when Plan is nil.
	Steps []Step
	// Expected is the default expectation applied to steps without their own.
	Expected *Expectation
	// ProofLevel overrides the computed proof level.
	ProofLevel string
	// Timeout is the default per-step timeout.
	Timeout time.Duration
	// Worker is recorded on the verification record.
	Worker string
	// EvidenceIDs are additional evidence IDs to include in the prompt and
	// verification record.
	EvidenceIDs []string
	// ExtraEvidence are additional raw evidence strings for the prompt.
	ExtraEvidence []string
	// SkipVerified makes VerifyAll skip findings already marked verified.
	SkipVerified bool
}

// Verifier is the independent re-exploit verifier.
type Verifier struct {
	Store   *store.Store
	LLM     LLM
	Runner  Runner
	HTTP    HTTPDoer
	Sandbox SandboxFunc
	Worker  string
	Timeout time.Duration
}

// New returns a Verifier backed by st.
func New(st *store.Store) *Verifier {
	return &Verifier{Store: st, Worker: "verify"}
}

// VerifyFinding independently re-exploits findingID in taskID, writes the
// resulting model.Verification onto the finding in both task state and the
// exploration graph, and returns it.
func (v *Verifier) VerifyFinding(ctx context.Context, taskID, findingID string, opts Options) (*model.Verification, error) {
	if v == nil || v.Store == nil {
		return nil, errors.New("verify: nil store")
	}
	if strings.TrimSpace(taskID) == "" {
		return nil, errors.New("verify: taskID is required")
	}
	if strings.TrimSpace(findingID) == "" {
		return nil, errors.New("verify: findingID is required")
	}
	state, err := v.Store.LoadTaskState(taskID)
	if err != nil {
		return nil, err
	}
	g, err := v.Store.LoadExplorationGraph(taskID)
	if err != nil {
		return nil, err
	}
	finding := locateFinding(state, g, taskID, findingID)
	if finding == nil {
		return nil, fmt.Errorf("verify: finding %q not found in task %q", findingID, taskID)
	}

	now := time.Now().UTC()
	verification := v.runVerification(ctx, state, finding, opts)
	worker := firstNonEmpty(opts.Worker, v.Worker, "verify")
	verification.Worker = worker
	verification.CreatedAt = now
	if len(verification.EvidenceIDs) == 0 {
		verification.EvidenceIDs = mergeIDs(finding.EvidenceIDs, opts.EvidenceIDs)
	}

	finding.Verification = verification
	switch verification.Verdict {
	case VerdictConfirmed:
		finding.Status = model.StatusVerified
		finding.Verified = true
	case VerdictRefuted:
		finding.Status = model.StatusRefuted
		finding.Verified = false
	default:
		finding.Status = model.StatusInconclusive
		finding.Verified = false
	}
	finding.ProofLevel = verification.ProofLevel
	finding.UpdatedAt = now
	if finding.TaskID == "" {
		finding.TaskID = taskID
	}
	if finding.Program == "" {
		finding.Program = state.Program
	}

	if state.Findings == nil {
		state.Findings = map[string]*model.Finding{}
	}
	state.Findings[finding.ID] = finding
	node := graph.RecordFindingNode(g, finding)
	if node != nil {
		if node.Data == nil {
			node.Data = map[string]any{}
		}
		// The graph helper keeps a compact verification summary; store the
		// complete record (including observed requests) on the node.
		node.Data["verification"] = verificationToMap(verification)
		node.Data["status"] = finding.Status
		node.Data["verified"] = finding.Verified
		node.Data["proof_level"] = finding.ProofLevel
		node.UpdatedAt = now
		g.UpdatedAt = now
	}
	if err := v.Store.SaveTaskState(state); err != nil {
		return nil, err
	}
	if err := v.Store.SaveExplorationGraph(g); err != nil {
		return nil, err
	}
	_ = v.Store.AppendEvent(taskID, map[string]any{
		"kind":        "verification",
		"finding_id":  finding.ID,
		"verdict":     verification.Verdict,
		"proof_level": verification.ProofLevel,
		"worker":      worker,
	})
	return verification, nil
}

// VerifyAll verifies every finding known to taskID (task state and exploration
// graph), returning results keyed by finding ID. Individual failures are
// collected with errors.Join.
func (v *Verifier) VerifyAll(ctx context.Context, taskID string, opts Options) (map[string]*model.Verification, error) {
	if v == nil || v.Store == nil {
		return nil, errors.New("verify: nil store")
	}
	state, err := v.Store.LoadTaskState(taskID)
	if err != nil {
		return nil, err
	}
	g, err := v.Store.LoadExplorationGraph(taskID)
	if err != nil {
		return nil, err
	}
	ids := map[string]struct{}{}
	for id, f := range state.Findings {
		if f == nil {
			continue
		}
		if opts.SkipVerified && f.Verified {
			continue
		}
		ids[id] = struct{}{}
	}
	for id, node := range g.Nodes {
		if node == nil || node.Type != model.NodeFinding {
			continue
		}
		if _, ok := ids[id]; ok {
			continue
		}
		if opts.SkipVerified {
			if verified, _ := node.Data["verified"].(bool); verified {
				continue
			}
		}
		ids[id] = struct{}{}
	}
	ordered := make([]string, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Strings(ordered)

	out := make(map[string]*model.Verification, len(ordered))
	var errs []error
	for _, id := range ordered {
		ver, err := v.VerifyFinding(ctx, taskID, id, opts)
		if err != nil {
			errs = append(errs, fmt.Errorf("finding %s: %w", id, err))
			continue
		}
		out[id] = ver
	}
	return out, errors.Join(errs...)
}

func (v *Verifier) runVerification(ctx context.Context, state *model.TaskState, finding *model.Finding, opts Options) *model.Verification {
	ver := &model.Verification{
		Verdict:     VerdictInconclusive,
		EvidenceIDs: mergeIDs(finding.EvidenceIDs, opts.EvidenceIDs),
	}
	plan, err := v.resolvePlan(ctx, state, finding, opts)
	if err != nil {
		ver.Notes = "failed to build reproduction plan: " + err.Error()
		return ver
	}
	if plan == nil || len(plan.Steps) == 0 {
		ver.Notes = "no reproduction steps available"
		return ver
	}
	defaultExpect := opts.Expected
	if defaultExpect == nil {
		defaultExpect = plan.Expect
	}

	requests := make([]any, 0, len(plan.Steps))
	evaluated := 0
	failed := 0
	errored := 0
	var failureNotes []string
	for i, step := range plan.Steps {
		name := step.Name
		if name == "" {
			name = fmt.Sprintf("step-%d", i+1)
		}
		req := stepRunRequest(step, name, opts)
		res, runErr := v.execute(ctx, req, step, opts)
		record := stepRecord(step, name, req, res)
		if runErr != nil {
			errored++
			record["passed"] = false
			record["error"] = runErr.Error()
			requests = append(requests, record)
			failureNotes = append(failureNotes, fmt.Sprintf("%s: execution error: %v", name, runErr))
			continue
		}
		if res.Error != "" {
			errored++
			record["passed"] = false
			record["error"] = res.Error
			requests = append(requests, record)
			failureNotes = append(failureNotes, fmt.Sprintf("%s: %s", name, res.Error))
			continue
		}
		expect := step.Expect
		if expect == nil {
			expect = defaultExpect
		}
		ok, reasons := evaluateStep(expect, step, res)
		evaluated++
		record["passed"] = ok
		if !ok {
			failed++
			record["reasons"] = reasons
			failureNotes = append(failureNotes, fmt.Sprintf("%s: %s", name, strings.Join(reasons, "; ")))
		}
		requests = append(requests, record)
	}
	ver.Requests = requests

	switch {
	case failed > 0:
		ver.Verdict = VerdictRefuted
		ver.ProofLevel = ProofObserved
		ver.Notes = fmt.Sprintf("refuted: %d/%d step(s) did not match expected observation", failed, len(plan.Steps))
	case errored > 0 || evaluated == 0:
		ver.Verdict = VerdictInconclusive
		if evaluated > 0 {
			ver.ProofLevel = ProofObserved
		}
		ver.Notes = fmt.Sprintf("inconclusive: %d step(s) passed, %d could not be executed", evaluated, errored)
	default:
		ver.Verdict = VerdictConfirmed
		ver.ProofLevel = computeProofLevel(opts, plan, plan.Steps)
		ver.Notes = fmt.Sprintf("confirmed: all %d step(s) matched expected observation", len(plan.Steps))
	}
	if len(failureNotes) > 0 {
		ver.Notes += "; " + strings.Join(failureNotes, "; ")
	}
	ver.Notes = truncate(ver.Notes, maxOutputChars)
	return ver
}

func computeProofLevel(opts Options, plan *Plan, steps []Step) string {
	if level := normalizeProofLevel(opts.ProofLevel); level != "" {
		return level
	}
	if level := normalizeProofLevel(plan.ProofLevel); level != "" {
		return level
	}
	for _, step := range steps {
		if level := normalizeProofLevel(step.ProofLevel); level != "" {
			return level
		}
	}
	for _, step := range steps {
		switch strings.ToLower(strings.TrimSpace(step.Kind)) {
		case "poc", "exploit", "script":
			return ProofReexploited
		}
	}
	return ProofReproduced
}

func normalizeProofLevel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case ProofObserved:
		return ProofObserved
	case ProofReproduced:
		return ProofReproduced
	case ProofReexploited:
		return ProofReexploited
	default:
		return ""
	}
}

func (v *Verifier) resolvePlan(ctx context.Context, state *model.TaskState, finding *model.Finding, opts Options) (*Plan, error) {
	if opts.Plan != nil {
		return opts.Plan, nil
	}
	if len(opts.Steps) > 0 {
		return &Plan{Steps: opts.Steps}, nil
	}
	if v.LLM == nil {
		return nil, errors.New("no deterministic steps and no LLM configured")
	}
	system := "You are an independent security verifier. Reproduce or refute the finding using only the finding statement, evidence and scope. Do not assume prior worker reasoning. " +
		"Reply with ONLY JSON: {\"summary\":\"...\",\"proof_level\":\"reproduced\",\"steps\":[{\"kind\":\"http|command|script|poc\",\"name\":\"...\",\"method\":\"GET\",\"url\":\"...\",\"headers\":{},\"body\":\"...\",\"command\":\"...\",\"language\":\"python\",\"code\":\"...\",\"expect\":{\"status\":200,\"status_in\":[],\"contains\":[],\"not_contains\":[],\"regex\":[],\"header_contains\":{},\"exit_code\":0}}],\"expect\":{}}"
	user := v.buildPrompt(state, finding, opts)
	text, err := v.LLM.Complete(ctx, []Message{{Role: "system", Content: system}, {Role: "user", Content: user}})
	if err != nil {
		return nil, err
	}
	return ParsePlan(text)
}

// buildPrompt renders the fresh verifier prompt: only the finding statement,
// its evidence and the program scope. Exploration-graph reasoning nodes are
// intentionally not included.
func (v *Verifier) buildPrompt(state *model.TaskState, finding *model.Finding, opts Options) string {
	var b strings.Builder
	b.WriteString("Independently verify the following security finding.\n\n")
	b.WriteString("=== SCOPE ===\n")
	if state != nil {
		if state.Program != "" {
			fmt.Fprintf(&b, "program: %s\n", state.Program)
		}
		if state.Metadata != nil {
			keys := make([]string, 0, len(state.Metadata))
			for k := range state.Metadata {
				if isScopeKey(k) {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(&b, "%s: %s\n", k, compactJSON(state.Metadata[k]))
			}
		}
	}
	if finding.AssetID != "" {
		fmt.Fprintf(&b, "asset: %s\n", finding.AssetID)
	}
	if finding.Endpoint != "" {
		fmt.Fprintf(&b, "endpoint: %s\n", finding.Endpoint)
	}
	if finding.Role != "" {
		fmt.Fprintf(&b, "role: %s\n", finding.Role)
	}
	b.WriteString("\n=== FINDING ===\n")
	fmt.Fprintf(&b, "id: %s\n", finding.ID)
	if finding.Title != "" {
		fmt.Fprintf(&b, "title: %s\n", finding.Title)
	}
	if finding.Description != "" {
		fmt.Fprintf(&b, "description: %s\n", finding.Description)
	}
	if finding.Severity != "" {
		fmt.Fprintf(&b, "severity: %s\n", finding.Severity)
	}
	if finding.Category != "" {
		fmt.Fprintf(&b, "category: %s\n", finding.Category)
	}
	if finding.CWE != "" {
		fmt.Fprintf(&b, "cwe: %s\n", finding.CWE)
	}
	if finding.Impact != "" {
		fmt.Fprintf(&b, "impact: %s\n", finding.Impact)
	}
	if finding.ReproSteps != "" {
		fmt.Fprintf(&b, "reported_repro_steps: %s\n", finding.ReproSteps)
	}
	ids := mergeIDs(finding.EvidenceIDs, opts.EvidenceIDs)
	if len(ids) > 0 {
		b.WriteString("\n=== EVIDENCE ===\n")
		fmt.Fprintf(&b, "evidence_ids: %s\n", strings.Join(ids, ", "))
	}
	taskID := ""
	if state != nil {
		taskID = state.ID
	}
	for _, ev := range evidenceText(v.Store, taskID, finding, opts.EvidenceIDs, opts.ExtraEvidence) {
		b.WriteString(ev)
		b.WriteString("\n")
	}
	return b.String()
}

func isScopeKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "scope", "scope_in", "scope_out", "in_scope", "out_of_scope",
		"program_scope", "target", "targets", "base_url", "domains":
		return true
	}
	return strings.Contains(strings.ToLower(key), "scope")
}

func evidenceText(st *store.Store, taskID string, finding *model.Finding, extraIDs []string, extraEvidence []string) []string {
	var out []string
	seen := map[string]bool{}
	ids := mergeIDs(finding.EvidenceIDs, extraIDs)
	for _, id := range ids {
		if seen[id] || st == nil {
			continue
		}
		seen[id] = true
		data, err := os.ReadFile(st.EvidencePath(taskID, id))
		if err != nil {
			continue
		}
		out = append(out, fmt.Sprintf("evidence %s:\n%s", id, truncate(strings.TrimSpace(string(data)), maxEvidenceChars)))
	}
	for _, ev := range extraEvidence {
		if ev = strings.TrimSpace(ev); ev != "" {
			out = append(out, truncate(ev, maxEvidenceChars))
		}
	}
	return out
}

// ParsePlan extracts a Plan from LLM text (raw JSON, fenced JSON, a bare step
// array, or a plan wrapped in a "plan" object).
func ParsePlan(text string) (*Plan, error) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return nil, errors.New("verify: empty LLM response")
	}
	for _, candidate := range jsonCandidates(trimmed) {
		if plan, ok := parsePlanBytes([]byte(candidate)); ok {
			return plan, nil
		}
	}
	return nil, errors.New("verify: no reproduction plan JSON found in LLM response")
}

func jsonCandidates(text string) []string {
	var out []string
	// Fenced blocks first.
	for _, block := range fencedBlocks(text) {
		out = append(out, strings.TrimSpace(block))
	}
	out = append(out, text)
	if i, j, ok := firstJSONSpan(text); ok {
		out = append(out, strings.TrimSpace(text[i:j+1]))
	}
	return out
}

func firstJSONSpan(text string) (int, int, bool) {
	start := strings.IndexAny(text, "{[")
	if start < 0 {
		return 0, 0, false
	}
	depth := 0
	inString := false
	escaped := false
	for i := start; i < len(text); i++ {
		c := text[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return start, i, true
			}
		}
	}
	return start, len(text) - 1, true
}

func fencedBlocks(text string) []string {
	var blocks []string
	var cur []string
	inFence := false
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "```") {
			if inFence {
				blocks = append(blocks, strings.Join(cur, "\n"))
				cur = nil
				inFence = false
			} else {
				inFence = true
			}
			continue
		}
		if inFence {
			cur = append(cur, line)
		}
	}
	return blocks
}

func parsePlanBytes(data []byte) (*Plan, bool) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, false
	}
	// Bare array of steps.
	if trimmed[0] == '[' {
		if steps, ok := parseStepArray(trimmed); ok {
			return &Plan{Steps: steps}, true
		}
		return nil, false
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, false
	}
	if nested, ok := raw["plan"]; ok {
		if plan, ok := parsePlanBytes(nested); ok {
			return plan, true
		}
	}
	var plan Plan
	if err := json.Unmarshal(trimmed, &plan); err != nil {
		plan = Plan{}
	}
	if plan.Steps == nil {
		// Allow {"steps":[...]} where Step decoding failed, including string
		// steps (treated as shell commands).
		var alt struct {
			Steps json.RawMessage `json:"steps"`
		}
		if err := json.Unmarshal(trimmed, &alt); err == nil && len(alt.Steps) > 0 {
			if steps, ok := parseStepArray(alt.Steps); ok {
				plan.Steps = steps
			}
		}
	}
	if len(plan.Steps) == 0 {
		return nil, false
	}
	return &plan, true
}

func parseStepArray(data []byte) ([]Step, bool) {
	var elems []json.RawMessage
	if err := json.Unmarshal(data, &elems); err != nil {
		return nil, false
	}
	var steps []Step
	for _, elem := range elems {
		var s string
		if json.Unmarshal(elem, &s) == nil {
			if strings.TrimSpace(s) != "" {
				steps = append(steps, Step{Kind: KindCommand, Command: s})
			}
			continue
		}
		var step Step
		if json.Unmarshal(elem, &step) == nil {
			steps = append(steps, step)
		}
	}
	return steps, len(steps) > 0
}

func stepRunRequest(step Step, name string, opts Options) RunRequest {
	timeout := step.Timeout
	if timeout == 0 && step.TimeoutMS > 0 {
		timeout = time.Duration(step.TimeoutMS) * time.Millisecond
	}
	if timeout == 0 {
		timeout = opts.Timeout
	}
	return RunRequest{
		Kind:     normalizeKind(step),
		Name:     name,
		Method:   step.Method,
		URL:      step.URL,
		Headers:  step.Headers,
		Body:     step.Body,
		Command:  step.Command,
		Language: step.Language,
		Code:     step.Code,
		Dir:      step.Dir,
		Env:      step.Env,
		Timeout:  timeout,
	}
}

func normalizeKind(step Step) string {
	kind := strings.ToLower(strings.TrimSpace(step.Kind))
	switch kind {
	case "request", "replay":
		return KindHTTP
	case "shell":
		return KindCommand
	case "exploit", "sandbox":
		return KindPoC
	}
	if kind != "" {
		return kind
	}
	switch {
	case step.URL != "" || step.Method != "":
		return KindHTTP
	case step.Command != "":
		return KindCommand
	case step.Code != "":
		return KindScript
	default:
		return ""
	}
}

func (v *Verifier) execute(ctx context.Context, req RunRequest, step Step, opts Options) (RunResult, error) {
	timeout := req.Timeout
	if timeout == 0 {
		timeout = opts.Timeout
	}
	if timeout == 0 {
		timeout = v.Timeout
	}
	if timeout == 0 {
		timeout = defaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	kind := req.Kind
	if v.Sandbox != nil && (kind == KindPoC || kind == KindScript || kind == "sandbox") {
		return v.Sandbox(runCtx, req)
	}
	if v.Runner != nil {
		return v.Runner.Run(runCtx, req)
	}
	switch kind {
	case KindHTTP:
		return runHTTP(runCtx, v.HTTP, req)
	case KindCommand:
		return runCommand(runCtx, req)
	case KindScript, KindPoC:
		return runScript(runCtx, req)
	case "":
		return RunResult{}, errors.New("verify: empty step kind")
	default:
		return RunResult{}, fmt.Errorf("verify: unsupported step kind %q", kind)
	}
}

func runHTTP(ctx context.Context, doer HTTPDoer, rr RunRequest) (RunResult, error) {
	if strings.TrimSpace(rr.URL) == "" {
		return RunResult{}, errors.New("verify: http step requires a url")
	}
	method := strings.ToUpper(strings.TrimSpace(rr.Method))
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if rr.Body != "" {
		body = strings.NewReader(rr.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rr.URL, body)
	if err != nil {
		return RunResult{}, err
	}
	for k, val := range rr.Headers {
		req.Header.Set(k, val)
	}
	if doer == nil {
		doer = http.DefaultClient
	}
	started := time.Now()
	res := RunResult{Kind: KindHTTP, Name: rr.Name, Method: method, URL: rr.URL}
	resp, err := doer.Do(req)
	if err != nil {
		res.Duration = time.Since(started)
		res.Error = err.Error()
		return res, err
	}
	defer resp.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBody))
	res.Duration = time.Since(started)
	if readErr != nil {
		res.Error = readErr.Error()
		return res, readErr
	}
	res.StatusCode = resp.StatusCode
	res.Headers = flattenHeaders(resp.Header)
	res.Body = string(data)
	return res, nil
}

func runCommand(ctx context.Context, rr RunRequest) (RunResult, error) {
	if strings.TrimSpace(rr.Command) == "" {
		return RunResult{}, errors.New("verify: command step requires a command")
	}
	return runProcess(ctx, rr, "sh", "-c", rr.Command)
}

func runScript(ctx context.Context, rr RunRequest) (RunResult, error) {
	if strings.TrimSpace(rr.Code) == "" {
		return RunResult{}, errors.New("verify: script step requires code")
	}
	var cmd string
	var args []string
	switch strings.ToLower(strings.TrimSpace(rr.Language)) {
	case "javascript", "js", "node":
		cmd, args = "node", []string{"-e", rr.Code}
	case "bash", "sh", "shell":
		cmd, args = "bash", []string{"-lc", rr.Code}
	case "", "python", "python3", "py":
		cmd, args = "python3", []string{"-c", rr.Code}
	default:
		return RunResult{}, fmt.Errorf("verify: unsupported script language %q", rr.Language)
	}
	return runProcess(ctx, rr, cmd, args...)
}

func runProcess(ctx context.Context, rr RunRequest, name string, args ...string) (RunResult, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if rr.Dir != "" {
		cmd.Dir = rr.Dir
	}
	cmd.Env = append(os.Environ(), envPairs(rr.Env)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	started := time.Now()
	err := cmd.Run()
	res := RunResult{
		Kind:     rr.Kind,
		Name:     rr.Name,
		Stdout:   truncate(stdout.String(), maxOutputChars),
		Stderr:   truncate(stderr.String(), maxOutputChars),
		Duration: time.Since(started),
	}
	if err == nil {
		res.ExitCode = 0
		return res, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
		if ctx.Err() != nil {
			res.Error = ctx.Err().Error()
			return res, ctx.Err()
		}
		return res, nil
	}
	res.Error = err.Error()
	return res, err
}

func envPairs(env map[string]string) []string {
	if len(env) == 0 {
		return nil
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+env[k])
	}
	return out
}

func flattenHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	for k, vals := range h {
		out[strings.ToLower(k)] = strings.Join(vals, ", ")
	}
	return out
}

// EvaluateExpectation deterministically compares exp with res, returning
// whether it matched and the list of mismatch reasons.
func EvaluateExpectation(exp *Expectation, res RunResult) (bool, []string) {
	if exp == nil {
		return true, nil
	}
	var reasons []string
	if exp.Status != 0 && res.StatusCode != exp.Status {
		reasons = append(reasons, fmt.Sprintf("status: expected %d, got %d", exp.Status, res.StatusCode))
	}
	if len(exp.StatusIn) > 0 {
		found := false
		for _, s := range exp.StatusIn {
			if res.StatusCode == s {
				found = true
				break
			}
		}
		if !found {
			reasons = append(reasons, fmt.Sprintf("status: expected one of %v, got %d", exp.StatusIn, res.StatusCode))
		}
	}
	output := res.Output()
	for _, needle := range exp.Contains {
		if needle != "" && !strings.Contains(output, needle) {
			reasons = append(reasons, fmt.Sprintf("output missing %q", needle))
		}
	}
	for _, needle := range exp.NotContains {
		if needle != "" && strings.Contains(output, needle) {
			reasons = append(reasons, fmt.Sprintf("output unexpectedly contains %q", needle))
		}
	}
	for _, pattern := range exp.Regex {
		re, err := regexp.Compile(pattern)
		if err != nil {
			reasons = append(reasons, fmt.Sprintf("invalid regex %q: %v", pattern, err))
			continue
		}
		if !re.MatchString(output) {
			reasons = append(reasons, fmt.Sprintf("output does not match regex %q", pattern))
		}
	}
	for name, want := range exp.HeaderContains {
		got, ok := headerValue(res.Headers, name)
		if !ok {
			reasons = append(reasons, fmt.Sprintf("header %q missing", name))
		} else if !strings.Contains(got, want) {
			reasons = append(reasons, fmt.Sprintf("header %q: expected to contain %q, got %q", name, want, got))
		}
	}
	if exp.ExitCode != nil && res.ExitCode != *exp.ExitCode {
		reasons = append(reasons, fmt.Sprintf("exit_code: expected %d, got %d", *exp.ExitCode, res.ExitCode))
	}
	sort.Strings(reasons)
	return len(reasons) == 0, reasons
}

func headerValue(headers map[string]string, name string) (string, bool) {
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

func evaluateStep(exp *Expectation, step Step, res RunResult) (bool, []string) {
	if exp != nil {
		return EvaluateExpectation(exp, res)
	}
	kind := normalizeKind(step)
	if kind == KindHTTP {
		if res.StatusCode >= 200 && res.StatusCode < 400 {
			return true, nil
		}
		return false, []string{fmt.Sprintf("unexpected HTTP status %d", res.StatusCode)}
	}
	if res.ExitCode != 0 {
		return false, []string{fmt.Sprintf("unexpected exit code %d", res.ExitCode)}
	}
	return true, nil
}

func stepRecord(step Step, name string, req RunRequest, res RunResult) map[string]any {
	rec := map[string]any{
		"name":   name,
		"kind":   req.Kind,
		"method": req.Method,
		"url":    req.URL,
	}
	if req.Command != "" {
		rec["command"] = req.Command
	}
	if req.Code != "" {
		rec["code"] = truncate(req.Code, 1000)
		rec["language"] = req.Language
	}
	if req.Headers != nil {
		rec["headers"] = req.Headers
	}
	if res.StatusCode != 0 {
		rec["status_code"] = res.StatusCode
	}
	if res.ExitCode != 0 {
		rec["exit_code"] = res.ExitCode
	}
	if res.Body != "" {
		rec["body"] = truncate(res.Body, maxOutputChars)
	}
	if res.Stdout != "" {
		rec["stdout"] = truncate(res.Stdout, maxOutputChars)
	}
	if res.Stderr != "" {
		rec["stderr"] = truncate(res.Stderr, maxOutputChars)
	}
	if res.Duration > 0 {
		rec["duration_ms"] = res.Duration.Milliseconds()
	}
	if res.Error != "" {
		rec["error"] = res.Error
	}
	return rec
}

func locateFinding(state *model.TaskState, g *model.ExplorationGraph, taskID, findingID string) *model.Finding {
	var finding *model.Finding
	if state != nil && state.Findings != nil {
		if f := state.Findings[findingID]; f != nil {
			cp := *f
			finding = &cp
		}
	}
	var node *model.Node
	if g != nil {
		node = g.Nodes[findingID]
	}
	if finding == nil && node != nil && node.Type == model.NodeFinding {
		finding = graph.FindingFromNode(node)
		if raw, ok := node.Data["evidence_ids"]; ok {
			finding.EvidenceIDs = toStringSlice(raw)
		}
	}
	if finding == nil {
		return nil
	}
	if finding.ID == "" {
		finding.ID = findingID
	}
	if finding.TaskID == "" {
		finding.TaskID = taskID
	}
	if node != nil && node.Type == model.NodeFinding {
		if finding.Title == "" {
			finding.Title = node.Title
		}
		if finding.EvidenceIDs == nil {
			if raw, ok := node.Data["evidence_ids"]; ok {
				finding.EvidenceIDs = toStringSlice(raw)
			}
		}
	}
	return finding
}

func toStringSlice(v any) []string {
	switch value := v.(type) {
	case []string:
		return append([]string(nil), value...)
	case []any:
		out := make([]string, 0, len(value))
		for _, item := range value {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func mergeIDs(lists ...[]string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, list := range lists {
		for _, id := range list {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out
}

func verificationToMap(v *model.Verification) map[string]any {
	m := map[string]any{
		"verdict":     v.Verdict,
		"proof_level": v.ProofLevel,
		"notes":       v.Notes,
		"worker":      v.Worker,
		"created_at":  v.CreatedAt,
	}
	if len(v.EvidenceIDs) > 0 {
		m["evidence_ids"] = v.EvidenceIDs
	}
	if len(v.Requests) > 0 {
		m["requests"] = v.Requests
	}
	return m
}

func compactJSON(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(data)
}

func truncate(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max] + "...(truncated)"
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
