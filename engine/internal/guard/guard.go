// Package guard implements tool-call policy evaluation: allow/deny rules,
// approval gates for sensitive methods/paths, optional blocklisted host
// suffixes, and an injectable Judge for model-assisted decisions.
package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Decision rules reported in Decision.Rule.
const (
	RuleAllow          = "allow"
	RuleDefault        = "default"
	RuleDeny           = "deny"
	RuleAllowList      = "allowlist"
	RuleBlocklist      = "blocklist"
	RuleApprovalMethod = "require_approval_method"
	RuleApprovalPath   = "require_approval_path"
	RuleJudge          = "judge"
	RuleJudgeError     = "judge_error"
	RuleInvalid        = "invalid"
)

// DefaultApprovalMethods are the HTTP methods that require human approval when
// Policy.RequireApprovalMethods is nil (not explicitly configured).
var DefaultApprovalMethods = []string{"DELETE", "PATCH", "PUT"}

// Policy configures tool-call decisions.
//
// Allow and Deny hold tool or method patterns:
//
//	"http.request"        tool glob (case-insensitive, '*' and '?' wildcards)
//	"DELETE"              HTTP method
//	"POST /api/*"         method + path glob
//
// Deny wins over Allow. A non-empty Allow list makes the policy default-deny
// for anything that does not match. RequireApprovalMethods nil means
// DefaultApprovalMethods; set an explicit empty slice to disable method gates.
type Policy struct {
	Allow                  []string `json:"allow,omitempty"`
	Deny                   []string `json:"deny,omitempty"`
	RequireApprovalMethods []string `json:"require_approval_methods,omitempty"`
	RequireApprovalPaths   []string `json:"require_approval_paths,omitempty"`
	BlocklistSuffixes      []string `json:"blocklist_suffixes,omitempty"`
	FailClosed             bool     `json:"fail_closed,omitempty"`
}

// Decision is the result of evaluating a tool call against a policy.
type Decision struct {
	Allowed       bool   `json:"allowed"`
	NeedsApproval bool   `json:"needs_approval,omitempty"`
	Reason        string `json:"reason,omitempty"`
	Rule          string `json:"rule,omitempty"`
}

// Proceed reports whether the call may run immediately without human input.
func (d Decision) Proceed() bool { return d.Allowed && !d.NeedsApproval }

// Judge optionally contributes a decision (e.g. an LLM reviewer). An error
// from Judge triggers fail-closed approval when Policy.FailClosed is set.
type Judge interface {
	Evaluate(tool string, input map[string]any) (Decision, error)
}

// DefaultPolicy returns a policy with default approval methods and fail-closed
// enabled.
func DefaultPolicy() Policy {
	return Policy{
		RequireApprovalMethods: append([]string(nil), DefaultApprovalMethods...),
		FailClosed:             true,
	}
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// Effective returns a copy of the policy with defaults applied (nil
// RequireApprovalMethods becomes DefaultApprovalMethods).
func (p Policy) Effective() Policy {
	out := p
	out.Allow = cloneStrings(p.Allow)
	out.Deny = cloneStrings(p.Deny)
	out.RequireApprovalPaths = cloneStrings(p.RequireApprovalPaths)
	out.BlocklistSuffixes = cloneStrings(p.BlocklistSuffixes)
	if p.RequireApprovalMethods == nil {
		out.RequireApprovalMethods = append([]string(nil), DefaultApprovalMethods...)
	} else {
		out.RequireApprovalMethods = cloneStrings(p.RequireApprovalMethods)
	}
	return out
}

// Pipeline combines a policy with an optional judge.
type Pipeline struct {
	Policy Policy
	Judge  Judge
}

// NewPipeline returns a pipeline for policy and judge.
func NewPipeline(policy Policy, judge Judge) *Pipeline {
	return &Pipeline{Policy: policy, Judge: judge}
}

// Evaluate evaluates a tool call against policy without a judge.
func Evaluate(policy Policy, tool string, input map[string]any) Decision {
	return Pipeline{Policy: policy}.Evaluate(tool, input)
}

// Evaluate runs the policy pipeline:
//  1. deny patterns (and blocklisted host suffixes) reject the call;
//  2. a non-empty allow list rejects non-matching calls;
//  3. configured approval methods/paths mark the call as needing approval;
//  4. the optional judge is consulted; a judge error yields NeedsApproval when
//     FailClosed is set.
func (p Pipeline) Evaluate(tool string, input map[string]any) Decision {
	policy := p.Policy.Effective()
	subj := buildSubject(tool, input)
	if subj.tool == "" {
		return Decision{Allowed: false, Rule: RuleInvalid, Reason: "empty tool name"}
	}

	// 1. Deny list (wins over everything).
	for _, pattern := range policy.Deny {
		if matchPattern(pattern, subj) {
			return Decision{Allowed: false, Rule: RuleDeny, Reason: fmt.Sprintf("denied by pattern %q", pattern)}
		}
	}

	// Blocklisted host suffixes.
	for _, host := range subj.hosts {
		if suffix, ok := matchBlocklist(policy.BlocklistSuffixes, host); ok {
			return Decision{Allowed: false, Rule: RuleBlocklist, Reason: fmt.Sprintf("host %s matches blocklisted suffix %q", host, suffix)}
		}
	}

	// 2. Allow list (default-deny when configured).
	rule := RuleDefault
	if len(policy.Allow) > 0 {
		matched := false
		for _, pattern := range policy.Allow {
			if matchPattern(pattern, subj) {
				matched = true
				rule = RuleAllow
				break
			}
		}
		if !matched {
			return Decision{Allowed: false, Rule: RuleAllowList, Reason: fmt.Sprintf("tool %q is not in the allowlist", subj.tool)}
		}
	}

	// 3. Approval gates.
	var reasons []string
	needsApproval := false
	for _, method := range policy.RequireApprovalMethods {
		if subj.method != "" && globMatch(strings.TrimSpace(method), subj.method) {
			needsApproval = true
			rule = RuleApprovalMethod
			reasons = append(reasons, fmt.Sprintf("method %s requires approval", subj.method))
			break
		}
	}
	for _, pattern := range policy.RequireApprovalPaths {
		if pattern == "" {
			continue
		}
		if matchPath(pattern, subj.paths) {
			needsApproval = true
			if rule != RuleApprovalMethod {
				rule = RuleApprovalPath
			}
			reasons = append(reasons, fmt.Sprintf("path matches approval pattern %q", pattern))
			break
		}
	}

	decision := Decision{
		Allowed:       true,
		NeedsApproval: needsApproval,
		Rule:          rule,
		Reason:        strings.Join(reasons, "; "),
	}

	// 4. Optional judge.
	if p.Judge != nil {
		verdict, err := p.Judge.Evaluate(subj.tool, input)
		if err != nil {
			if policy.FailClosed {
				return Decision{
					Allowed:       true,
					NeedsApproval: true,
					Rule:          RuleJudgeError,
					Reason:        "judge error (fail-closed): " + err.Error(),
				}
			}
			if decision.Reason == "" {
				decision.Reason = "judge error ignored: " + err.Error()
			} else {
				decision.Reason += "; judge error ignored: " + err.Error()
			}
			if decision.Rule == RuleDefault {
				decision.Rule = RuleJudgeError
			}
			return decision
		}
		if !verdict.Allowed {
			reason := verdict.Reason
			if reason == "" {
				reason = "denied by judge"
			}
			if verdict.Rule != "" {
				reason = verdict.Rule + ": " + reason
			}
			return Decision{
				Allowed:       false,
				NeedsApproval: verdict.NeedsApproval,
				Rule:          RuleJudge,
				Reason:        reason,
			}
		}
		if verdict.NeedsApproval && !decision.NeedsApproval {
			decision.NeedsApproval = true
			decision.Rule = RuleJudge
			if verdict.Reason != "" {
				decision.Reason = verdict.Reason
			} else {
				decision.Reason = "judge requires approval"
			}
		}
	}
	return decision
}

// ---------------------------------------------------------------------------
// Subject extraction.
// ---------------------------------------------------------------------------

type subject struct {
	tool   string
	method string
	paths  []string
	hosts  []string
}

func stringValue(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v), true
	case fmt.Stringer:
		return strings.TrimSpace(v.String()), true
	}
	return "", false
}

func firstString(input map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := stringValue(input[key]); ok && v != "" {
			return v
		}
	}
	return ""
}

func buildSubject(tool string, input map[string]any) subject {
	s := subject{tool: strings.TrimSpace(tool)}
	if input == nil {
		return s
	}
	s.method = strings.ToUpper(firstString(input, "method", "http_method", "verb"))
	rawTargets := []string{}
	for _, key := range []string{"path", "url", "endpoint", "target", "uri"} {
		if v, ok := stringValue(input[key]); ok && v != "" {
			rawTargets = append(rawTargets, v)
		}
	}
	seen := map[string]bool{}
	addPath := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		s.paths = append(s.paths, p)
	}
	for _, raw := range rawTargets {
		addPath(raw)
		if strings.Contains(raw, "://") {
			if u, err := url.Parse(raw); err == nil {
				p := u.EscapedPath()
				if p == "" {
					p = u.Path
				}
				if u.RawQuery != "" {
					p += "?" + u.RawQuery
				}
				addPath(p)
				addPath(u.Path)
			}
		} else if idx := strings.IndexAny(raw, "?#"); idx > 0 {
			addPath(raw[:idx])
		}
	}
	// Hosts: explicit host plus URL authorities.
	for _, key := range []string{"host", "hostname"} {
		if v, ok := stringValue(input[key]); ok && v != "" {
			s.hosts = append(s.hosts, strings.ToLower(strings.TrimSuffix(v, ".")))
		}
	}
	for _, key := range []string{"url", "endpoint", "target", "uri"} {
		raw, ok := stringValue(input[key])
		if !ok || raw == "" {
			continue
		}
		if !strings.Contains(raw, "://") {
			raw = "https://" + raw
		}
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			s.hosts = append(s.hosts, strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")))
		}
	}
	return s
}

func matchBlocklist(suffixes []string, host string) (string, bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return "", false
	}
	for _, raw := range suffixes {
		suffix := strings.ToLower(strings.TrimSpace(raw))
		suffix = strings.TrimPrefix(suffix, ".")
		if suffix == "" {
			continue
		}
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return suffix, true
		}
	}
	return "", false
}

// ---------------------------------------------------------------------------
// Pattern matching.
// ---------------------------------------------------------------------------

func matchPattern(pattern string, subj subject) bool {
	fields := strings.Fields(pattern)
	switch len(fields) {
	case 0:
		return false
	case 1:
		p := fields[0]
		if globMatch(p, subj.tool) {
			return true
		}
		if subj.method != "" && globMatch(p, subj.method) {
			return true
		}
		return false
	default:
		methodPattern := fields[0]
		pathPattern := strings.Join(fields[1:], " ")
		if subj.method == "" || !globMatch(methodPattern, subj.method) {
			return false
		}
		return matchPath(pathPattern, subj.paths)
	}
}

func matchPath(pattern string, paths []string) bool {
	if pattern == "" {
		return false
	}
	for _, candidate := range paths {
		if globMatch(pattern, candidate) {
			return true
		}
		if !strings.HasPrefix(candidate, "/") && globMatch(pattern, "/"+candidate) {
			return true
		}
		if strings.HasPrefix(pattern, "/") && !strings.HasPrefix(candidate, "/") && globMatch(pattern, "/"+candidate) {
			return true
		}
	}
	return false
}

// globMatch performs case-insensitive wildcard matching where '*' matches any
// sequence (including empty and '/') and '?' matches any single rune.
func globMatch(pattern, value string) bool {
	p := []rune(strings.ToLower(strings.TrimSpace(pattern)))
	v := []rune(strings.ToLower(strings.TrimSpace(value)))
	pi, vi := 0, 0
	star := -1
	mark := 0
	for vi < len(v) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == v[vi]):
			pi++
			vi++
		case pi < len(p) && p[pi] == '*':
			star = pi
			mark = vi
			pi++
		case star != -1:
			pi = star + 1
			mark++
			vi = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// ---------------------------------------------------------------------------
// Policy construction helpers.
// ---------------------------------------------------------------------------

func listFromAny(value any) []string {
	switch v := value.(type) {
	case nil:
		return nil
	case string:
		return splitInfoList(v)
	case []string:
		return cloneStrings(v)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	default:
		if s, ok := stringValue(value); ok {
			return splitInfoList(s)
		}
	}
	return nil
}

func splitInfoList(value string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	}) {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func firstKey(m map[string]any, keys ...string) (any, bool) {
	for _, key := range keys {
		if value, ok := m[key]; ok {
			return value, true
		}
	}
	return nil, false
}

func parseBoolValue(value any, fallback bool) bool {
	switch v := value.(type) {
	case bool:
		return v
	case string:
		if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			return b
		}
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "yes", "on", "y":
			return true
		case "no", "off", "n":
			return false
		}
	case float64:
		return v != 0
	case int:
		return v != 0
	}
	return fallback
}

// PolicyFromJSON builds a policy from a JSON object. Missing
// require_approval_methods defaults to DefaultApprovalMethods; an explicit
// empty array disables that gate. Missing fail_closed defaults to true.
func PolicyFromJSON(data []byte) (Policy, error) {
	var generic any
	if err := json.Unmarshal(data, &generic); err != nil {
		return Policy{}, fmt.Errorf("guard: invalid policy json: %w", err)
	}
	m, ok := generic.(map[string]any)
	if !ok {
		return Policy{}, errors.New("guard: policy must be a JSON object")
	}
	if inner, ok := m["guard"].(map[string]any); ok {
		m = inner
	}
	return policyFromMap(m)
}

// PolicyFromMap builds a policy from a map with the same keys as the JSON
// form. Missing keys use the same defaults as PolicyFromJSON.
func PolicyFromMap(m map[string]any) (Policy, error) {
	if m == nil {
		return Policy{}, errors.New("guard: policy map is nil")
	}
	return policyFromMap(m)
}

func policyFromMap(m map[string]any) (Policy, error) {
	p := Policy{FailClosed: true}
	if value, ok := firstKey(m, "allow", "allow_tools"); ok {
		p.Allow = listFromAny(value)
	}
	if value, ok := firstKey(m, "deny", "deny_tools"); ok {
		p.Deny = listFromAny(value)
	}
	if value, ok := firstKey(m, "require_approval_methods", "approval_methods"); ok {
		if value == nil {
			p.RequireApprovalMethods = append([]string(nil), DefaultApprovalMethods...)
		} else {
			p.RequireApprovalMethods = listFromAny(value)
			if p.RequireApprovalMethods == nil {
				p.RequireApprovalMethods = []string{}
			}
			for i, method := range p.RequireApprovalMethods {
				p.RequireApprovalMethods[i] = strings.ToUpper(method)
			}
		}
	} else {
		p.RequireApprovalMethods = append([]string(nil), DefaultApprovalMethods...)
	}
	if value, ok := firstKey(m, "require_approval_paths", "approval_paths"); ok {
		p.RequireApprovalPaths = listFromAny(value)
	}
	if value, ok := firstKey(m, "blocklist_suffixes", "blocklist", "suffixes"); ok {
		p.BlocklistSuffixes = listFromAny(value)
	}
	if value, ok := firstKey(m, "fail_closed"); ok {
		p.FailClosed = parseBoolValue(value, true)
	}
	return p, nil
}

// PolicyFromEnv builds a policy from AUDIT_GUARD_* environment variables.
// env defaults to os.Getenv when nil.
//
// Recognized variables: AUDIT_GUARD_ALLOW, AUDIT_GUARD_DENY,
// AUDIT_GUARD_APPROVAL_METHODS (use "none" to disable the default method
// gate), AUDIT_GUARD_APPROVAL_PATHS, AUDIT_GUARD_BLOCKLIST_SUFFIXES,
// AUDIT_GUARD_FAIL_CLOSED (default true).
func PolicyFromEnv(env func(string) string) Policy {
	if env == nil {
		env = os.Getenv
	}
	p := Policy{
		FailClosed:             true,
		RequireApprovalMethods: append([]string(nil), DefaultApprovalMethods...),
	}
	p.Allow = splitInfoList(env("AUDIT_GUARD_ALLOW"))
	p.Deny = splitInfoList(env("AUDIT_GUARD_DENY"))
	if raw := strings.TrimSpace(env("AUDIT_GUARD_APPROVAL_METHODS")); raw != "" {
		switch strings.ToLower(raw) {
		case "none", "off", "-":
			p.RequireApprovalMethods = []string{}
		default:
			methods := splitInfoList(raw)
			for i, method := range methods {
				methods[i] = strings.ToUpper(method)
			}
			p.RequireApprovalMethods = methods
		}
	}
	p.RequireApprovalPaths = splitInfoList(env("AUDIT_GUARD_APPROVAL_PATHS"))
	p.BlocklistSuffixes = splitInfoList(env("AUDIT_GUARD_BLOCKLIST_SUFFIXES"))
	if raw := strings.TrimSpace(env("AUDIT_GUARD_FAIL_CLOSED")); raw != "" {
		p.FailClosed = parseBoolValue(raw, true)
	}
	return p
}
