package budget_test

import (
	"testing"
	"time"

	"github.com/mergevet/audit/engine/internal/budget"
	"github.com/mergevet/audit/engine/internal/model"
)

func TestConfigFromEnvAndResolve(t *testing.T) {
	env := map[string]string{
		"AUDIT_TASK_BUDGET_TOKENS": "1000",
		"AUDIT_TASK_BUDGET_TURNS":  "5",
		"AUDIT_WORKERS":            "4",
	}
	cfg := budget.ConfigFromEnv(func(k string) string { return env[k] })
	if cfg.TaskTokens != 1000 || cfg.TaskTurns != 5 || cfg.Concurrency != 4 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.IntentTokens != budget.DefaultIntentTokens || cfg.IntentTurns != budget.DefaultIntentTurns {
		t.Fatalf("expected default intent budget: %+v", cfg)
	}
	resolved := budget.ResolveConfig(model.BudgetConfig{TaskTokens: 100, WrapUpReserveTokens: 500})
	if resolved.WrapUpReserveTokens > 50 {
		t.Fatalf("reserve should clamp to half task budget: %+v", resolved)
	}
	if resolved.Concurrency != budget.DefaultConcurrency {
		t.Fatalf("expected default concurrency: %+v", resolved)
	}
}

func TestTrackerAccountingAndLimits(t *testing.T) {
	usage := &model.BudgetUsage{}
	tracker := budget.NewTracker(model.BudgetConfig{
		TaskTokens: 1000, TaskTurns: 4, IntentTokens: 500, IntentTurns: 2,
		WrapUpReserveTokens: 100, IntentWallClockSeconds: 30, Concurrency: 2,
	}, usage)

	if !tracker.CanStartPlanner(100, 200) {
		t.Fatal("planner should fit")
	}
	tracker.AddTaskUsage(100, 1)
	tracker.AddIntentUsage("i1", 300, 1)
	if tracker.RemainingTokens() != 600 || tracker.RemainingTurns() != 2 {
		t.Fatalf("unexpected remaining: tokens=%d turns=%d", tracker.RemainingTokens(), tracker.RemainingTurns())
	}
	if tracker.IntentExhausted("i1") {
		t.Fatal("intent should not be exhausted yet")
	}
	tracker.AddIntentUsage("i1", 250, 1)
	if !tracker.IntentExhausted("i1") {
		t.Fatal("intent should be exhausted after token overrun")
	}
	if tracker.InWrapUp() {
		t.Fatal("task should not be in wrap-up yet")
	}
	tracker.AddIntentUsage("i2", 500, 1)
	if !tracker.InWrapUp() {
		t.Fatalf("expected wrap-up with remaining=%d", tracker.RemainingTokens())
	}
	if tracker.CanStartIntent(100) {
		t.Fatal("expected no new intent when remaining <= reserve")
	}
	if !tracker.Truncated() {
		t.Fatal("task should be truncated after token overrun")
	}
	tracker.AddTaskUsage(100, 2)
	if !tracker.Truncated() {
		t.Fatal("expected truncated after turn overrun")
	}
	start := time.Now()
	if !tracker.Deadline(start).After(start.Add(29 * time.Second)) {
		t.Fatal("expected 30s deadline")
	}
}
