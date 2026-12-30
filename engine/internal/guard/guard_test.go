package guard_test

import (
	"errors"
	"testing"

	"github.com/mergevet/audit/engine/internal/guard"
)

func TestDefaultPolicyApprovalMethods(t *testing.T) {
	p := guard.DefaultPolicy()
	if !p.FailClosed {
		t.Fatal("default policy should fail closed")
	}

	d := guard.Evaluate(p, "http.request", map[string]any{"method": "DELETE", "url": "https://api.acme.test/users/1"})
	if !d.Allowed || !d.NeedsApproval || d.Rule != guard.RuleApprovalMethod {
		t.Fatalf("DELETE should need approval: %+v", d)
	}
	if d.Proceed() {
		t.Fatal("DELETE should not proceed without approval")
	}

	d = guard.Evaluate(p, "http.request", map[string]any{"method": "PATCH", "path": "/users/1"})
	if !d.Allowed || !d.NeedsApproval {
		t.Fatalf("PATCH should need approval: %+v", d)
	}
	d = guard.Evaluate(p, "http.request", map[string]any{"method": "PUT", "path": "/users/1"})
	if !d.Allowed || !d.NeedsApproval {
		t.Fatalf("PUT should need approval: %+v", d)
	}
	d = guard.Evaluate(p, "http.request", map[string]any{"method": "get", "url": "https://api.acme.test/users"})
	if !d.Allowed || d.NeedsApproval || d.Rule != guard.RuleDefault {
		t.Fatalf("GET should be allowed without approval: %+v", d)
	}
	if !d.Proceed() {
		t.Fatal("GET should proceed")
	}

	// Zero-value policy still applies default approval methods.
	d = guard.Evaluate(guard.Policy{}, "http.request", map[string]any{"method": "DELETE"})
	if !d.NeedsApproval {
		t.Fatalf("zero policy should use default approval methods: %+v", d)
	}

	// Explicit empty method list disables the method gate.
	p2 := guard.Policy{RequireApprovalMethods: []string{}}
	d = guard.Evaluate(p2, "http.request", map[string]any{"method": "DELETE"})
	if !d.Allowed || d.NeedsApproval {
		t.Fatalf("explicit empty methods should disable approval gate: %+v", d)
	}

	// Custom method list.
	p3 := guard.Policy{RequireApprovalMethods: []string{"POST"}}
	if d := guard.Evaluate(p3, "http.request", map[string]any{"method": "DELETE"}); d.NeedsApproval {
		t.Fatalf("DELETE should not need approval with custom methods: %+v", d)
	}
	if d := guard.Evaluate(p3, "http.request", map[string]any{"method": "POST"}); !d.NeedsApproval {
		t.Fatalf("POST should need approval with custom methods: %+v", d)
	}
}

func TestDenyAllowAndBlocklist(t *testing.T) {
	policy := guard.Policy{
		Allow:                  []string{"http.*", "shell.exec"},
		Deny:                   []string{"DELETE", "POST /admin/*", "shell.rm"},
		RequireApprovalMethods: []string{},
		BlocklistSuffixes:      []string{".gov", "edu"},
	}

	// allowlist match
	if d := guard.Evaluate(policy, "http.request", map[string]any{"method": "GET", "url": "https://api.acme.test/"}); !d.Allowed || d.Rule != guard.RuleAllow {
		t.Fatalf("expected allowed by allowlist: %+v", d)
	}
	// deny wins over allow
	d := guard.Evaluate(policy, "http.request", map[string]any{"method": "DELETE", "url": "https://api.acme.test/x"})
	if d.Allowed || d.Rule != guard.RuleDeny {
		t.Fatalf("DELETE should be denied: %+v", d)
	}
	// method + path deny pattern
	d = guard.Evaluate(policy, "http.request", map[string]any{"method": "POST", "url": "https://api.acme.test/admin/users"})
	if d.Allowed || d.Rule != guard.RuleDeny {
		t.Fatalf("POST /admin/* should be denied: %+v", d)
	}
	if d := guard.Evaluate(policy, "http.request", map[string]any{"method": "POST", "url": "https://api.acme.test/public"}); !d.Allowed {
		t.Fatalf("POST /public should be allowed: %+v", d)
	}
	// tool glob deny
	d = guard.Evaluate(policy, "shell.rm", map[string]any{"path": "/tmp/x"})
	if d.Allowed || d.Rule != guard.RuleDeny {
		t.Fatalf("shell.rm should be denied: %+v", d)
	}
	// allowlist miss
	d = guard.Evaluate(policy, "browser.open", map[string]any{"url": "https://api.acme.test"})
	if d.Allowed || d.Rule != guard.RuleAllowList {
		t.Fatalf("browser.open should fail allowlist: %+v", d)
	}
	// blocklisted suffixes
	d = guard.Evaluate(policy, "http.request", map[string]any{"method": "GET", "url": "https://www.agency.gov/"})
	if d.Allowed || d.Rule != guard.RuleBlocklist {
		t.Fatalf("gov host should be blocklisted: %+v", d)
	}
	d = guard.Evaluate(policy, "http.request", map[string]any{"method": "GET", "url": "https://uni.edu/x"})
	if d.Allowed || d.Rule != guard.RuleBlocklist {
		t.Fatalf("edu host should be blocklisted: %+v", d)
	}
	if d := guard.Evaluate(policy, "http.request", map[string]any{"method": "GET", "url": "https://notgov.example/"}); !d.Allowed {
		t.Fatalf("notgov.example should not match .gov: %+v", d)
	}
	// explicit host input
	d = guard.Evaluate(policy, "http.request", map[string]any{"method": "GET", "host": "x.gov"})
	if d.Allowed || d.Rule != guard.RuleBlocklist {
		t.Fatalf("explicit host should be blocklisted: %+v", d)
	}
	// empty tool always denied
	d = guard.Evaluate(policy, "  ", nil)
	if d.Allowed || d.Rule != guard.RuleInvalid {
		t.Fatalf("empty tool should be rejected: %+v", d)
	}
}

func TestRequireApprovalPaths(t *testing.T) {
	policy := guard.Policy{
		RequireApprovalMethods: []string{},
		RequireApprovalPaths:   []string{"/admin/*", "*/billing/*"},
	}
	d := guard.Evaluate(policy, "http.request", map[string]any{"method": "POST", "url": "https://api.acme.test/admin/users"})
	if !d.Allowed || !d.NeedsApproval || d.Rule != guard.RuleApprovalPath {
		t.Fatalf("admin path should need approval: %+v", d)
	}
	d = guard.Evaluate(policy, "http.request", map[string]any{"method": "GET", "path": "/v1/billing/invoices"})
	if !d.Allowed || !d.NeedsApproval || d.Rule != guard.RuleApprovalPath {
		t.Fatalf("billing path should need approval: %+v", d)
	}
	if d := guard.Evaluate(policy, "http.request", map[string]any{"method": "GET", "url": "https://api.acme.test/public"}); d.NeedsApproval || !d.Allowed {
		t.Fatalf("public path should not need approval: %+v", d)
	}
}

type judgeFunc func(tool string, input map[string]any) (guard.Decision, error)

func (f judgeFunc) Evaluate(tool string, input map[string]any) (guard.Decision, error) {
	return f(tool, input)
}

func TestJudgePipeline(t *testing.T) {
	base := guard.Policy{RequireApprovalMethods: []string{}, FailClosed: true}

	// judge error -> fail-closed approval
	p := guard.NewPipeline(base, judgeFunc(func(string, map[string]any) (guard.Decision, error) {
		return guard.Decision{}, errors.New("model unavailable")
	}))
	d := p.Evaluate("http.request", map[string]any{"method": "GET", "url": "https://api.acme.test/"})
	if !d.Allowed || !d.NeedsApproval || d.Rule != guard.RuleJudgeError {
		t.Fatalf("judge error should fail closed to approval: %+v", d)
	}

	// judge error with FailClosed=false -> allowed, error noted
	open := guard.Policy{RequireApprovalMethods: []string{}, FailClosed: false}
	p = guard.NewPipeline(open, judgeFunc(func(string, map[string]any) (guard.Decision, error) {
		return guard.Decision{}, errors.New("model unavailable")
	}))
	d = p.Evaluate("http.request", map[string]any{"method": "GET"})
	if !d.Allowed || d.NeedsApproval || d.Rule != guard.RuleJudgeError {
		t.Fatalf("open judge error should allow: %+v", d)
	}

	// judge deny
	p = guard.NewPipeline(base, judgeFunc(func(string, map[string]any) (guard.Decision, error) {
		return guard.Decision{Allowed: false, Rule: "suspicious", Reason: "looks like exfil"}, nil
	}))
	d = p.Evaluate("http.request", map[string]any{"method": "GET"})
	if d.Allowed || d.Rule != guard.RuleJudge {
		t.Fatalf("judge deny should reject: %+v", d)
	}

	// judge requires approval
	p = guard.NewPipeline(base, judgeFunc(func(string, map[string]any) (guard.Decision, error) {
		return guard.Decision{Allowed: true, NeedsApproval: true, Reason: "sensitive"}, nil
	}))
	d = p.Evaluate("http.request", map[string]any{"method": "GET"})
	if !d.Allowed || !d.NeedsApproval || d.Rule != guard.RuleJudge {
		t.Fatalf("judge approval should gate: %+v", d)
	}

	// deny still wins over judge (judge not called)
	called := false
	p = guard.NewPipeline(guard.Policy{Deny: []string{"http.request"}, RequireApprovalMethods: []string{}}, judgeFunc(func(string, map[string]any) (guard.Decision, error) {
		called = true
		return guard.Decision{Allowed: true}, nil
	}))
	d = p.Evaluate("http.request", map[string]any{"method": "GET"})
	if d.Allowed || called {
		t.Fatalf("deny should short-circuit judge: d=%+v called=%v", d, called)
	}
}

func TestPolicyFromJSON(t *testing.T) {
	p, err := guard.PolicyFromJSON([]byte(`{
		"allow": ["http.*"],
		"deny": "DELETE",
		"require_approval_paths": ["/admin/*"],
		"blocklist_suffixes": [".gov"],
		"fail_closed": false
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Allow) != 1 || len(p.Deny) != 1 || p.FailClosed {
		t.Fatalf("unexpected policy: %+v", p)
	}
	if len(p.RequireApprovalMethods) != 3 || p.RequireApprovalMethods[0] != "DELETE" {
		t.Fatalf("missing approval methods should default: %+v", p.RequireApprovalMethods)
	}
	if len(p.RequireApprovalPaths) != 1 || len(p.BlocklistSuffixes) != 1 {
		t.Fatalf("unexpected paths/suffixes: %+v", p)
	}

	// explicit empty array disables method approval; fail_closed defaults true
	p, err = guard.PolicyFromJSON([]byte(`{"require_approval_methods": []}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.RequireApprovalMethods == nil || len(p.RequireApprovalMethods) != 0 {
		t.Fatalf("explicit empty methods should stay empty: %#v", p.RequireApprovalMethods)
	}
	if !p.FailClosed {
		t.Fatal("fail_closed should default to true")
	}
	if d := guard.Evaluate(p, "http.request", map[string]any{"method": "DELETE"}); d.NeedsApproval {
		t.Fatalf("explicit empty methods should disable gate: %+v", d)
	}

	// wrapper object and uppercase methods
	p, err = guard.PolicyFromJSON([]byte(`{"guard":{"require_approval_methods":["post"]}}`))
	if err != nil || len(p.RequireApprovalMethods) != 1 || p.RequireApprovalMethods[0] != "POST" {
		t.Fatalf("wrapper/normalize failed: %+v err=%v", p, err)
	}

	if _, err := guard.PolicyFromJSON([]byte(`not json`)); err == nil {
		t.Fatal("expected error for invalid json")
	}
	if _, err := guard.PolicyFromJSON([]byte(`[]`)); err == nil {
		t.Fatal("expected error for non-object json")
	}
}

func TestPolicyFromEnv(t *testing.T) {
	p := guard.PolicyFromEnv(func(string) string { return "" })
	if len(p.RequireApprovalMethods) != len(guard.DefaultApprovalMethods) || !p.FailClosed {
		t.Fatalf("env defaults wrong: %+v", p)
	}

	env := map[string]string{
		"AUDIT_GUARD_ALLOW":              "http.*, shell.exec",
		"AUDIT_GUARD_DENY":               "DELETE\nPOST /admin/*",
		"AUDIT_GUARD_APPROVAL_METHODS":   "post,patch",
		"AUDIT_GUARD_APPROVAL_PATHS":     "/billing/*",
		"AUDIT_GUARD_BLOCKLIST_SUFFIXES": ".gov,.edu",
		"AUDIT_GUARD_FAIL_CLOSED":        "false",
	}
	p = guard.PolicyFromEnv(func(k string) string { return env[k] })
	if len(p.Allow) != 2 || len(p.Deny) != 2 {
		t.Fatalf("env allow/deny wrong: %+v", p)
	}
	if len(p.RequireApprovalMethods) != 2 || p.RequireApprovalMethods[0] != "POST" || p.RequireApprovalMethods[1] != "PATCH" {
		t.Fatalf("env methods wrong: %+v", p.RequireApprovalMethods)
	}
	if p.FailClosed || len(p.RequireApprovalPaths) != 1 || len(p.BlocklistSuffixes) != 2 {
		t.Fatalf("env misc wrong: %+v", p)
	}

	// "none" disables default methods
	p = guard.PolicyFromEnv(func(k string) string {
		if k == "AUDIT_GUARD_APPROVAL_METHODS" {
			return "none"
		}
		return ""
	})
	if p.RequireApprovalMethods == nil || len(p.RequireApprovalMethods) != 0 {
		t.Fatalf("none should disable methods: %#v", p.RequireApprovalMethods)
	}
}

func TestGlobAndPathHelpers(t *testing.T) {
	policy := guard.Policy{
		Allow:                  []string{"http.?equest", "db.*"},
		Deny:                   []string{"shell.exec"},
		RequireApprovalMethods: []string{},
	}
	if d := guard.Evaluate(policy, "http.request", map[string]any{"url": "https://x.test/"}); !d.Allowed {
		t.Fatalf("? glob failed: %+v", d)
	}
	if d := guard.Evaluate(policy, "http.requests", map[string]any{"url": "https://x.test/"}); d.Allowed {
		t.Fatalf("? glob should match one rune: %+v", d)
	}
	// paths from bare host/path input
	policy.RequireApprovalPaths = []string{"/api/v*/key*"}
	d := guard.Evaluate(policy, "db.query", map[string]any{"path": "/api/v1/keys"})
	if !d.Allowed || !d.NeedsApproval || d.Rule != guard.RuleApprovalPath {
		t.Fatalf("glob path approval failed: %+v", d)
	}
	d = guard.Evaluate(policy, "db.query", map[string]any{"path": "/api/v1/other"})
	if !d.Allowed || d.NeedsApproval {
		t.Fatalf("non-matching path should not need approval: %+v", d)
	}
}
