package preflight_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mergevet/audit/engine/internal/control"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/preflight"
	"github.com/mergevet/audit/engine/internal/scope"
	"github.com/mergevet/audit/engine/internal/store"
)

func envMap(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func okEnv() map[string]string {
	return map[string]string{
		"AUDIT_LLM_BASE_URL": "https://llm.example/v1",
		"AUDIT_LLM_MODEL":    "test-model",
		"AUDIT_LLM_API_KEY":  "sk-test-secret-value",
	}
}

func okBudget() *model.BudgetConfig {
	return &model.BudgetConfig{
		TaskTokens: 100000, TaskTurns: 30,
		IntentTokens: 20000, IntentTurns: 8,
		IntentWallClockSeconds: 600, Concurrency: 2,
		WrapUpReserveTokens: 5000,
	}
}

func okRoles(context.Context) ([]string, error) { return []string{"user", "admin"}, nil }
func okCallback(context.Context) error          { return nil }

func validOptions(t *testing.T) preflight.Options {
	t.Helper()
	return preflight.Options{
		Store:       store.New(t.TempDir()),
		TaskID:      "task-1",
		Scope:       scope.Scope{In: []string{"*.acme.test"}, Out: []string{"admin.acme.test"}},
		Budget:      okBudget(),
		Env:         envMap(okEnv()),
		Providers:   okCallback,
		Sandbox:     okCallback,
		Proxy:       okCallback,
		ProxyHealth: okCallback,
		Roles:       okRoles,
	}
}

func resultByName(t *testing.T, report preflight.Report, name string) preflight.Result {
	t.Helper()
	for _, result := range report.Results {
		if result.Name == name {
			return result
		}
	}
	t.Fatalf("result %q not found in %+v", name, report.Results)
	return preflight.Result{}
}

func TestRunAllPass(t *testing.T) {
	opts := validOptions(t)
	fixed := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	opts.Now = func() time.Time { return fixed }
	report := preflight.Run(context.Background(), opts)

	if !report.OK || report.Status != preflight.StatusPass {
		t.Fatalf("expected pass report: %+v", report)
	}
	if report.Counts.Pass != 9 || report.Counts.Warn != 0 || report.Counts.Fail != 0 {
		t.Fatalf("unexpected counts: %+v", report.Counts)
	}
	if len(report.Results) != 9 {
		t.Fatalf("expected 9 results, got %d", len(report.Results))
	}
	if !report.GeneratedAt.Equal(fixed) {
		t.Fatalf("GeneratedAt = %v, want %v", report.GeneratedAt, fixed)
	}
	for _, result := range report.Results {
		if result.Status != preflight.StatusPass {
			t.Fatalf("check %s should pass: %+v", result.Name, result)
		}
		if result.Message == "" {
			t.Fatalf("check %s should have a message", result.Name)
		}
	}
	if report.ExitCode() != 0 {
		t.Fatalf("exit code = %d", report.ExitCode())
	}
	names := report.SortedNames()
	if len(names) != 9 {
		t.Fatalf("SortedNames = %v", names)
	}
}

func TestScopeCheck(t *testing.T) {
	if r := preflight.CheckScope(scope.Scope{}); r.Status != preflight.StatusFail {
		t.Fatalf("empty scope should fail: %+v", r)
	}
	if r := preflight.CheckScope(scope.Scope{In: []string{"bad.*.test"}}); r.Status != preflight.StatusFail {
		t.Fatalf("only invalid entries should fail: %+v", r)
	}
	r := preflight.CheckScope(scope.Scope{In: []string{"*.acme.test"}, Out: []string{"admin.acme.test"}})
	if r.Status != preflight.StatusPass {
		t.Fatalf("valid scope should pass: %+v", r)
	}
	if r.Details["in"] != 1 || r.Details["out"] != 1 {
		t.Fatalf("unexpected details: %+v", r.Details)
	}
}

func TestLLMCheckNamesOnlyNoSecrets(t *testing.T) {
	env := okEnv()
	env["AUDIT_LLM_API_KEY"] = "sk-super-secret-12345"
	if r := preflight.CheckLLM(envMap(env)); r.Status != preflight.StatusPass {
		t.Fatalf("configured LLM should pass: %+v", r)
	}

	env["AUDIT_LLM_MODEL"] = "   "
	r := preflight.CheckLLM(envMap(env))
	if r.Status != preflight.StatusFail {
		t.Fatalf("missing model should fail: %+v", r)
	}
	if !strings.Contains(r.Message, "AUDIT_LLM_MODEL") || strings.Contains(r.Message, "AUDIT_LLM_API_KEY") {
		t.Fatalf("message should name only missing vars: %q", r.Message)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "sk-super-secret-12345") || strings.Contains(r.Message, "sk-super-secret-12345") {
		t.Fatalf("secret value leaked: %s", raw)
	}
	if r.Details["missing"] == nil {
		t.Fatalf("missing details absent: %+v", r.Details)
	}
}

func TestBudgetCheck(t *testing.T) {
	if r := preflight.CheckBudget(nil); r.Status != preflight.StatusPass {
		t.Fatalf("nil budget should pass: %+v", r)
	}
	if r := preflight.CheckBudget(okBudget()); r.Status != preflight.StatusPass {
		t.Fatalf("sane budget should pass: %+v", r)
	}
	negative := okBudget()
	negative.TaskTokens = -1
	if r := preflight.CheckBudget(negative); r.Status != preflight.StatusFail {
		t.Fatalf("negative budget should fail: %+v", r)
	}
	reserve := okBudget()
	reserve.WrapUpReserveTokens = 200000
	if r := preflight.CheckBudget(reserve); r.Status != preflight.StatusFail {
		t.Fatalf("reserve > task tokens should fail: %+v", r)
	}
	warn := okBudget()
	warn.IntentTokens = 500000
	if r := preflight.CheckBudget(warn); r.Status != preflight.StatusWarn {
		t.Fatalf("intent > task tokens should warn: %+v", r)
	}
	warn = okBudget()
	warn.IntentTurns = 100
	if r := preflight.CheckBudget(warn); r.Status != preflight.StatusWarn {
		t.Fatalf("intent turns > task turns should warn: %+v", r)
	}
}

func TestControlCheck(t *testing.T) {
	s := store.New(t.TempDir())
	if r := preflight.CheckControl(s, "task-c"); r.Status != preflight.StatusPass {
		t.Fatalf("clean control should pass: %+v", r)
	}
	if r := preflight.CheckControl(nil, "task-c"); r.Status != preflight.StatusPass {
		t.Fatalf("nil store should pass: %+v", r)
	}

	if err := control.Pause(s, "task-c", "hold"); err != nil {
		t.Fatal(err)
	}
	r := preflight.CheckControl(s, "task-c")
	if r.Status != preflight.StatusWarn || !strings.Contains(r.Message, "paused") || !strings.Contains(r.Message, "hold") {
		t.Fatalf("paused should warn: %+v", r)
	}

	if err := control.Reset(s, "task-c"); err != nil {
		t.Fatal(err)
	}
	if err := control.Drain(s, "task-c", "finish"); err != nil {
		t.Fatal(err)
	}
	if r := preflight.CheckControl(s, "task-c"); r.Status != preflight.StatusWarn || !strings.Contains(r.Message, "draining") {
		t.Fatalf("drain should warn: %+v", r)
	}

	if err := control.Panic(s, "task-c", "boom", true); err != nil {
		t.Fatal(err)
	}
	r = preflight.CheckControl(s, "task-c")
	if r.Status != preflight.StatusFail || !strings.Contains(r.Message, "panic") || !strings.Contains(r.Message, "boom") {
		t.Fatalf("panic should fail: %+v", r)
	}

	// Global panic fails even with no task id.
	_ = control.Reset(s, "task-c")
	if err := control.PanicAll(s, "kill switch"); err != nil {
		t.Fatal(err)
	}
	if r := preflight.CheckControl(s, ""); r.Status != preflight.StatusFail || !strings.Contains(r.Message, "global panic") {
		t.Fatalf("global panic should fail: %+v", r)
	}
	_ = control.ClearGlobalPanic(s)
}

func TestRunFailuresAndWarnings(t *testing.T) {
	s := store.New(t.TempDir())
	env := okEnv()
	delete(env, "AUDIT_LLM_API_KEY")
	opts := preflight.Options{
		Store:       s,
		TaskID:      "task-f",
		Scope:       scope.Scope{},
		Budget:      nil,
		Env:         envMap(env),
		Providers:   func(context.Context) error { return errors.New("provider down") },
		Sandbox:     nil,
		Proxy:       nil,
		ProxyHealth: func(context.Context) error { return errors.New("proxy unreachable") },
		Roles:       func(context.Context) ([]string, error) { return nil, nil },
	}
	if err := control.Pause(s, "task-f", "hold"); err != nil {
		t.Fatal(err)
	}
	report := preflight.Run(context.Background(), opts)
	if report.OK || report.Status != preflight.StatusFail {
		t.Fatalf("expected fail report: %+v", report)
	}
	if report.ExitCode() != 1 {
		t.Fatalf("expected exit code 1: %+v", report)
	}
	if r := resultByName(t, report, "scope"); r.Status != preflight.StatusFail {
		t.Fatalf("scope should fail: %+v", r)
	}
	if r := resultByName(t, report, "llm"); r.Status != preflight.StatusFail || !strings.Contains(r.Message, "AUDIT_LLM_API_KEY") {
		t.Fatalf("llm should fail: %+v", r)
	}
	if r := resultByName(t, report, "budget"); r.Status != preflight.StatusPass {
		t.Fatalf("nil budget should pass: %+v", r)
	}
	if r := resultByName(t, report, "control"); r.Status != preflight.StatusWarn {
		t.Fatalf("paused task should warn: %+v", r)
	}
	if r := resultByName(t, report, "providers"); r.Status != preflight.StatusFail || !strings.Contains(r.Message, "provider down") {
		t.Fatalf("providers should fail: %+v", r)
	}
	if r := resultByName(t, report, "sandbox"); r.Status != preflight.StatusPass || !strings.Contains(r.Message, "optional") {
		t.Fatalf("nil sandbox should pass as optional: %+v", r)
	}
	if r := resultByName(t, report, "proxy_health"); r.Status != preflight.StatusFail {
		t.Fatalf("proxy health should fail: %+v", r)
	}
	if r := resultByName(t, report, "roles"); r.Status != preflight.StatusFail || !strings.Contains(r.Message, "no test roles") {
		t.Fatalf("empty roles should fail: %+v", r)
	}
	if report.Counts.Warn != 1 {
		t.Fatalf("expected exactly one warning: %+v", report.Counts)
	}
}

func TestRolesCheck(t *testing.T) {
	opts := validOptions(t)
	opts.Roles = func(context.Context) ([]string, error) { return []string{"user", "user", " admin ", ""}, nil }
	report := preflight.Run(context.Background(), opts)
	r := resultByName(t, report, "roles")
	if r.Status != preflight.StatusPass || !strings.Contains(r.Message, "2 test role") {
		t.Fatalf("roles dedupe failed: %+v", r)
	}

	opts.Roles = func(context.Context) ([]string, error) { return nil, errors.New("vault locked") }
	report = preflight.Run(context.Background(), opts)
	if r := resultByName(t, report, "roles"); r.Status != preflight.StatusFail || !strings.Contains(r.Message, "vault locked") {
		t.Fatalf("roles error should fail: %+v", r)
	}
}

func TestPanicIsolationAndOrdering(t *testing.T) {
	opts := validOptions(t)
	opts.Extra = []preflight.Check{
		{Name: "boom", Run: func(context.Context, preflight.Options) preflight.Result {
			panic("kaboom")
		}},
		{Name: "after_boom", Run: func(context.Context, preflight.Options) preflight.Result {
			return preflight.Result{Status: preflight.StatusPass, Message: "still ran"}
		}},
		{Name: "nil_run"},
		{Name: "weird_status", Run: func(context.Context, preflight.Options) preflight.Result {
			return preflight.Result{Status: "bogus", Message: "huh"}
		}},
	}
	report := preflight.Run(context.Background(), opts)
	if report.Status != preflight.StatusFail || report.OK {
		t.Fatalf("expected fail: %+v", report)
	}
	boom := resultByName(t, report, "boom")
	if boom.Status != preflight.StatusFail || !strings.Contains(boom.Message, "kaboom") {
		t.Fatalf("panic not captured: %+v", boom)
	}
	after := resultByName(t, report, "after_boom")
	if after.Status != preflight.StatusPass || after.Message != "still ran" {
		t.Fatalf("check after panic should still run: %+v", after)
	}
	if r := resultByName(t, report, "nil_run"); r.Status != preflight.StatusFail {
		t.Fatalf("nil Run should fail: %+v", r)
	}
	if r := resultByName(t, report, "weird_status"); r.Status != preflight.StatusFail {
		t.Fatalf("unknown status should normalize to fail: %+v", r)
	}
	if report.Counts.Fail != 3 || report.Counts.Pass != 10 {
		t.Fatalf("unexpected counts: %+v", report.Counts)
	}
}

func TestCheckTimeout(t *testing.T) {
	opts := validOptions(t)
	opts.CheckTimeout = 30 * time.Millisecond
	opts.Extra = []preflight.Check{
		{Name: "hang", Run: func(context.Context, preflight.Options) preflight.Result {
			time.Sleep(300 * time.Millisecond)
			return preflight.Result{Status: preflight.StatusPass}
		}},
	}
	start := time.Now()
	report := preflight.Run(context.Background(), opts)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout was not enforced, took %s", elapsed)
	}
	r := resultByName(t, report, "hang")
	if r.Status != preflight.StatusFail || !strings.Contains(r.Message, "timed out") {
		t.Fatalf("hang should time out: %+v", r)
	}
}

func TestFormatTextAndJSON(t *testing.T) {
	opts := validOptions(t)
	opts.Scope = scope.Scope{}
	report := preflight.Run(context.Background(), opts)

	text := report.Text()
	if text != preflight.FormatText(report) {
		t.Fatal("Text and FormatText differ")
	}
	for _, want := range []string{"preflight: FAIL", "[FAIL] scope", "[PASS] llm", "pass=", "fail="} {
		if !strings.Contains(text, want) {
			t.Fatalf("text missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "sk-test-secret-value") {
		t.Fatalf("text leaked secret:\n%s", text)
	}

	raw, err := report.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "sk-test-secret-value") {
		t.Fatalf("json leaked secret: %s", raw)
	}
	var decoded preflight.Report
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json decode: %v\n%s", err, raw)
	}
	if decoded.Status != preflight.StatusFail || decoded.OK || len(decoded.Results) != len(report.Results) {
		t.Fatalf("json round-trip mismatch: %+v", decoded)
	}
	if decoded.Counts != report.Counts {
		t.Fatalf("json counts mismatch: %+v vs %+v", decoded.Counts, report.Counts)
	}

	compact, err := preflight.FormatJSON(report, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(compact), "\n") != 1 {
		t.Fatalf("compact json should be one line: %s", compact)
	}
}
