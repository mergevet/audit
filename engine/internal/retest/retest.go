// Package retest verifies whether a finding is fixed after a remediation.
//
// A Retester runs the baseline/original checks plus optional bypass variants
// (altered payload, method or headers), compares each observation against the
// expected criteria, records the verdict on the finding, and appends a
// model.NodeRetest node linked with a model.EdgeRetests edge to the task's
// exploration graph.
package retest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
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

// Retest statuses.
const (
	StatusFixed             = "fixed"
	StatusStillReproducible = "still_reproducible"
	StatusRegressed         = "regressed"
	StatusInconclusive      = "inconclusive"
)

// Check kinds.
const (
	KindHTTP    = "http"
	KindCommand = "command"
	KindScript  = "script"
	KindPoC     = "poc"
)

const (
	defaultTimeout = 30 * time.Second
	maxHTTPBody    = 1 << 20
	maxOutputChars = 4000
)

// HTTPDoer is the minimal HTTP client interface (satisfied by *http.Client).
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// RunRequest describes one executable retest check.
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

// Runner executes a command or script check.
type Runner interface {
	Run(ctx context.Context, req RunRequest) (RunResult, error)
}

// RunnerFunc adapts a function to Runner.
type RunnerFunc func(ctx context.Context, req RunRequest) (RunResult, error)

// Run implements Runner.
func (f RunnerFunc) Run(ctx context.Context, req RunRequest) (RunResult, error) {
	return f(ctx, req)
}

// SandboxFunc is the optional sandbox execution callback used for "script"/
// "poc" checks, checks with Sandbox set, or when no Runner is configured.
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

// Check is one baseline retest request/command.
type Check struct {
	Name string `json:"name,omitempty"`
	// Kind is http|replay, command|shell, or script|poc. It is inferred from
	// URL/Command/Code when empty.
	Kind    string            `json:"kind,omitempty"`
	Sandbox bool              `json:"sandbox,omitempty"`
	Method  string            `json:"method,omitempty"`
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	Command string            `json:"command,omitempty"`
	// Language/Code describe a sandbox script check.
	Language string            `json:"language,omitempty"`
	Code     string            `json:"code,omitempty"`
	Dir      string            `json:"dir,omitempty"`
	Env      map[string]string `json:"env,omitempty"`
	Timeout  time.Duration     `json:"timeout,omitempty"`
	// Expect is the observation that indicates the vulnerability is still
	// reproducible (used when Request.Expected is nil and Fixed is nil).
	Expect *Expectation `json:"expect,omitempty"`
	// Fixed overrides Request.Expected for this check: the observation that
	// means the fix is effective.
	Fixed *Expectation `json:"fixed,omitempty"`
}

// Variant alters a baseline check (payload, method, headers, …) to look for a
// bypass of the fix.
type Variant struct {
	Name          string            `json:"name,omitempty"`
	CheckName     string            `json:"check_name,omitempty"`
	Method        string            `json:"method,omitempty"`
	URL           string            `json:"url,omitempty"`
	Path          string            `json:"path,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	RemoveHeaders []string          `json:"remove_headers,omitempty"`
	Body          string            `json:"body,omitempty"`
	RemoveBody    bool              `json:"remove_body,omitempty"`
	Command       string            `json:"command,omitempty"`
	Language      string            `json:"language,omitempty"`
	Code          string            `json:"code,omitempty"`
	// Expect/Fixed optionally override the vulnerable/fixed criteria for the
	// variant.
	Expect *Expectation `json:"expect,omitempty"`
	Fixed  *Expectation `json:"fixed,omitempty"`
}

// Request configures one retest run.
type Request struct {
	TaskID    string `json:"task_id"`
	FindingID string `json:"finding_id"`
	Checks    []Check
	// BypassVariants are applied to each matching baseline check (all checks
	// when Variant.CheckName is empty).
	BypassVariants []Variant
	// Expected describes the observation that means the fix is effective. It
	// is applied to every baseline check and bypass variant. When Expected is
	// nil, Request.Vulnerable/Check.Expect/Variant.Expect are used instead as
	// the observation that indicates the vulnerability still reproduces.
	Expected   *Expectation
	Vulnerable *Expectation
	Timeout    time.Duration
	Worker     string
}

// Retester checks findings after a fix and updates task state and graph.
type Retester struct {
	Store   *store.Store
	HTTP    HTTPDoer
	Runner  Runner
	Sandbox SandboxFunc
	Worker  string
	Timeout time.Duration
}

// New returns a Retester backed by st.
func New(st *store.Store) *Retester {
	return &Retester{Store: st, Worker: "retest"}
}

// Retest runs the request's baseline checks and bypass variants, classifies
// the outcome, writes the result onto the finding, appends a retest node with
// an edgeRetests edge to the exploration graph, and returns the result.
func (r *Retester) Retest(ctx context.Context, req Request) (*model.RetestResult, error) {
	if r == nil || r.Store == nil {
		return nil, errors.New("retest: nil store")
	}
	if strings.TrimSpace(req.TaskID) == "" {
		return nil, errors.New("retest: TaskID is required")
	}
	if strings.TrimSpace(req.FindingID) == "" {
		return nil, errors.New("retest: FindingID is required")
	}
	state, err := r.Store.LoadTaskState(req.TaskID)
	if err != nil {
		return nil, err
	}
	g, err := r.Store.LoadExplorationGraph(req.TaskID)
	if err != nil {
		return nil, err
	}
	finding := locateFinding(state, g, req.TaskID, req.FindingID)
	if finding == nil {
		return nil, fmt.Errorf("retest: finding %q not found in task %q", req.FindingID, req.TaskID)
	}
	wasFixed := finding.Status == StatusFixed || (finding.Retest != nil && finding.Retest.Status == StatusFixed)

	result := r.evaluate(ctx, req, wasFixed)
	result.CreatedAt = time.Now().UTC()
	worker := strings.TrimSpace(req.Worker)
	if worker == "" {
		worker = firstNonEmpty(r.Worker, "retest")
	}

	finding.Retest = result
	finding.Status = result.Status
	finding.UpdatedAt = result.CreatedAt
	if finding.TaskID == "" {
		finding.TaskID = req.TaskID
	}
	if finding.Program == "" {
		finding.Program = state.Program
	}
	if state.Findings == nil {
		state.Findings = map[string]*model.Finding{}
	}
	state.Findings[finding.ID] = finding

	graph.RecordFindingNode(g, finding)
	title := "retest: " + firstNonEmpty(finding.Title, finding.ID)
	data := map[string]any{
		"finding_id":  finding.ID,
		"status":      result.Status,
		"notes":       result.Notes,
		"bypass_hits": result.BypassHits,
		"checks":      result.Checks,
		"worker":      worker,
	}
	node := graph.AddNode(g, model.NodeRetest, title, data)
	if node != nil {
		graph.AddEdge(g, node.ID, finding.ID, model.EdgeRetests)
	}
	if err := r.Store.SaveTaskState(state); err != nil {
		return nil, err
	}
	if err := r.Store.SaveExplorationGraph(g); err != nil {
		return nil, err
	}
	_ = r.Store.AppendEvent(req.TaskID, map[string]any{
		"kind":       "retest",
		"finding_id": finding.ID,
		"status":     result.Status,
		"node_id":    nodeID(node),
		"worker":     worker,
	})
	return result, nil
}

// RetestFinding is an alias for Retest.
func (r *Retester) RetestFinding(ctx context.Context, req Request) (*model.RetestResult, error) {
	return r.Retest(ctx, req)
}

func nodeID(n *model.Node) string {
	if n == nil {
		return ""
	}
	return n.ID
}

func (r *Retester) evaluate(ctx context.Context, req Request, wasFixed bool) *model.RetestResult {
	result := &model.RetestResult{}
	var records []map[string]any

	baselineTotal := len(req.Checks)
	baselineConclusive := 0
	baselineVuln := 0
	baselineFixed := 0
	bypassErrors := 0
	var hitOrder []string
	seenHits := map[string]bool{}

CheckLoop:
	for i, check := range req.Checks {
		name := strings.TrimSpace(check.Name)
		if name == "" {
			name = fmt.Sprintf("check-%d", i+1)
		}
		check.Name = name
		res, err := r.execute(ctx, req, check, &Variant{})
		if err != nil {
			records = append(records, checkRecord(check, name, true, "", res, err, false, []string{err.Error()}, false))
			continue CheckLoop
		}
		if res.Error != "" {
			records = append(records, checkRecord(check, name, true, "", res, retestError(res.Error), false, []string{res.Error}, false))
			continue CheckLoop
		}
		vulnerable, reasons, conclusive := judge(req, check, res)
		if conclusive {
			baselineConclusive++
			if vulnerable {
				baselineVuln++
			} else {
				baselineFixed++
			}
		}
		records = append(records, checkRecord(check, name, true, "", res, nil, vulnerable, reasons, conclusive))
	}

	for vi, variant := range req.BypassVariants {
		vname := strings.TrimSpace(variant.Name)
		if vname == "" {
			vname = fmt.Sprintf("variant-%d", vi+1)
		}
		applied := 0
		hit := false
		for i, base := range req.Checks {
			baseName := strings.TrimSpace(base.Name)
			if baseName == "" {
				baseName = fmt.Sprintf("check-%d", i+1)
				base.Name = baseName
			}
			if variant.CheckName != "" && variant.CheckName != baseName {
				continue
			}
			applied++
			vcheck := ApplyVariant(base, variant)
			res, err := r.execute(ctx, req, vcheck, &variant)
			recName := vname + "@" + baseName
			if err != nil {
				bypassErrors++
				records = append(records, checkRecord(vcheck, recName, false, vname, res, err, false, []string{err.Error()}, false))
				continue
			}
			if res.Error != "" {
				bypassErrors++
				records = append(records, checkRecord(vcheck, recName, false, vname, res, retestError(res.Error), false, []string{res.Error}, false))
				continue
			}
			vulnerable, reasons, conclusive := judge(req, vcheck, res)
			if conclusive && vulnerable {
				hit = true
			}
			if !conclusive {
				bypassErrors++
			}
			records = append(records, checkRecord(vcheck, recName, false, vname, res, nil, vulnerable, reasons, conclusive))
		}
		if applied == 0 {
			bypassErrors++
		}
		if hit && !seenHits[vname] {
			seenHits[vname] = true
			hitOrder = append(hitOrder, vname)
		}
	}
	result.Checks = records
	if len(hitOrder) > 0 {
		result.BypassHits = hitOrder
	}

	switch {
	case baselineTotal == 0:
		result.Status = StatusInconclusive
	case baselineVuln > 0:
		if wasFixed {
			result.Status = StatusRegressed
		} else {
			result.Status = StatusStillReproducible
		}
	case baselineConclusive < baselineTotal:
		result.Status = StatusInconclusive
	case len(hitOrder) > 0:
		result.Status = StatusStillReproducible
	case bypassErrors > 0:
		result.Status = StatusInconclusive
	default:
		result.Status = StatusFixed
	}

	var notes strings.Builder
	fmt.Fprintf(&notes, "baseline: %d vulnerable, %d fixed, %d inconclusive of %d check(s)", baselineVuln, baselineFixed, baselineTotal-baselineConclusive, baselineTotal)
	if len(hitOrder) > 0 {
		fmt.Fprintf(&notes, "; bypass hits: %s", strings.Join(hitOrder, ", "))
	}
	if bypassErrors > 0 {
		fmt.Fprintf(&notes, "; bypass errors/inconclusive: %d", bypassErrors)
	}
	result.Notes = notes.String()
	return result
}

func retestError(msg string) error { return errors.New(msg) }

// judge decides whether res shows the vulnerability still reproducing.
func judge(req Request, check Check, res RunResult) (vulnerable bool, reasons []string, conclusive bool) {
	fixedExp := check.Fixed
	if fixedExp == nil {
		fixedExp = req.Expected
	}
	if fixedExp != nil {
		ok, rs := EvaluateExpectation(fixedExp, res)
		if ok {
			return false, []string{"matched fixed expectation"}, true
		}
		return true, rs, true
	}
	vulnExp := check.Expect
	if vulnExp == nil {
		vulnExp = req.Vulnerable
	}
	if vulnExp != nil {
		ok, rs := EvaluateExpectation(vulnExp, res)
		if ok {
			return true, []string{"matched vulnerable expectation"}, true
		}
		return false, rs, true
	}
	return false, []string{"no expectation criteria provided"}, false
}

func (r *Retester) execute(ctx context.Context, req Request, check Check, variant *Variant) (RunResult, error) {
	timeout := check.Timeout
	if timeout == 0 {
		timeout = req.Timeout
	}
	if timeout == 0 {
		timeout = r.Timeout
	}
	if timeout == 0 {
		timeout = defaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	kind := checkKind(check)
	rr := RunRequest{
		Kind:     kind,
		Name:     check.Name,
		Method:   check.Method,
		URL:      check.URL,
		Headers:  check.Headers,
		Body:     check.Body,
		Command:  check.Command,
		Language: check.Language,
		Code:     check.Code,
		Dir:      check.Dir,
		Env:      check.Env,
		Timeout:  timeout,
	}
	_ = variant
	switch kind {
	case KindHTTP:
		return doHTTP(runCtx, r.HTTP, rr)
	case KindScript, KindPoC:
		if r.Sandbox != nil && (check.Sandbox || r.Runner == nil) {
			return r.Sandbox(runCtx, rr)
		}
		if r.Runner != nil {
			return r.Runner.Run(runCtx, rr)
		}
		if r.Sandbox != nil {
			return r.Sandbox(runCtx, rr)
		}
		return doScript(runCtx, rr)
	case KindCommand:
		if check.Sandbox && r.Sandbox != nil {
			return r.Sandbox(runCtx, rr)
		}
		if r.Runner != nil {
			return r.Runner.Run(runCtx, rr)
		}
		if check.Sandbox && r.Sandbox != nil {
			return r.Sandbox(runCtx, rr)
		}
		return doCommand(runCtx, rr)
	default:
		return RunResult{}, fmt.Errorf("retest: unsupported check kind %q", kind)
	}
}

func checkKind(c Check) string {
	kind := strings.ToLower(strings.TrimSpace(c.Kind))
	switch kind {
	case "replay", "request":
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
	case c.URL != "" || c.Method != "":
		return KindHTTP
	case c.Command != "":
		return KindCommand
	case c.Code != "":
		return KindScript
	default:
		return ""
	}
}

func doHTTP(ctx context.Context, doer HTTPDoer, rr RunRequest) (RunResult, error) {
	if strings.TrimSpace(rr.URL) == "" {
		return RunResult{}, errors.New("retest: http check requires a URL")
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
	for k, v := range rr.Headers {
		req.Header.Set(k, v)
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

func doCommand(ctx context.Context, rr RunRequest) (RunResult, error) {
	if strings.TrimSpace(rr.Command) == "" {
		return RunResult{}, errors.New("retest: command check requires a command")
	}
	return runProcess(ctx, rr, "sh", "-c", rr.Command)
}

func doScript(ctx context.Context, rr RunRequest) (RunResult, error) {
	if strings.TrimSpace(rr.Code) == "" {
		return RunResult{}, errors.New("retest: script check requires code")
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
		return RunResult{}, fmt.Errorf("retest: unsupported script language %q", rr.Language)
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
// whether it matched and the sorted list of mismatch reasons.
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

// ApplyVariant returns a copy of check with variant's overrides applied. It
// never mutates the input check or its header/env maps.
func ApplyVariant(check Check, variant Variant) Check {
	out := check
	out.Headers = cloneStringMap(check.Headers)
	out.Env = cloneStringMap(check.Env)
	if variant.Method != "" {
		out.Method = variant.Method
	}
	if variant.URL != "" {
		out.URL = variant.URL
	}
	if variant.Path != "" && out.URL != "" {
		if u, err := url.Parse(out.URL); err == nil {
			u.Path = variant.Path
			out.URL = u.String()
		}
	}
	for k, v := range variant.Headers {
		setHeader(out.Headers, k, v)
	}
	for _, k := range variant.RemoveHeaders {
		deleteHeader(out.Headers, k)
	}
	if variant.RemoveBody {
		out.Body = ""
	}
	if variant.Body != "" {
		out.Body = variant.Body
	}
	if variant.Command != "" {
		out.Command = variant.Command
	}
	if variant.Language != "" {
		out.Language = variant.Language
	}
	if variant.Code != "" {
		out.Code = variant.Code
	}
	if variant.Expect != nil {
		out.Expect = variant.Expect
	}
	if variant.Fixed != nil {
		out.Fixed = variant.Fixed
	}
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return map[string]string{}
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func setHeader(headers map[string]string, name, value string) {
	deleteHeader(headers, name)
	headers[name] = value
}

func deleteHeader(headers map[string]string, name string) {
	for k := range headers {
		if strings.EqualFold(k, name) {
			delete(headers, k)
		}
	}
}

func checkRecord(check Check, name string, baseline bool, variant string, res RunResult, err error, vulnerable bool, reasons []string, conclusive bool) map[string]any {
	rec := map[string]any{
		"name":       name,
		"kind":       checkKind(check),
		"baseline":   baseline,
		"vulnerable": vulnerable,
		"conclusive": conclusive,
	}
	if variant != "" {
		rec["variant"] = variant
	}
	if check.Method != "" {
		rec["method"] = strings.ToUpper(check.Method)
	}
	if check.URL != "" {
		rec["url"] = check.URL
	}
	if check.Command != "" {
		rec["command"] = check.Command
	}
	if check.Code != "" {
		rec["language"] = check.Language
		rec["code"] = truncate(check.Code, 1000)
	}
	if res.StatusCode != 0 {
		rec["status_code"] = res.StatusCode
	}
	kind := checkKind(check)
	if kind == KindCommand || kind == KindScript || kind == KindPoC || res.ExitCode != 0 {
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
	if err != nil {
		rec["error"] = err.Error()
	} else if res.Error != "" {
		rec["error"] = res.Error
	}
	if len(reasons) > 0 {
		rec["reasons"] = reasons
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
		if finding.Retest == nil {
			if raw, ok := node.Data["retest"].(map[string]any); ok {
				if status, _ := raw["status"].(string); status != "" {
					finding.Retest = &model.RetestResult{Status: status}
				}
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
