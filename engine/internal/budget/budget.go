// Package budget provides task and per-intent token, turn and wall-clock
// accounting for the planner-worker engine.
package budget

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mergevet/audit/engine/internal/model"
)

const (
	DefaultTaskTokens             = 200000
	DefaultTaskTurns              = 60
	DefaultIntentTokens           = 50000
	DefaultIntentTurns            = 10
	DefaultIntentWallClockSeconds = 1200
	DefaultConcurrency            = 3
	DefaultWrapUpReserveTokens    = 10000
)

// ConfigFromEnv builds a budget config from defaults and AUDIT_* env overrides.
func ConfigFromEnv(env func(string) string) model.BudgetConfig {
	if env == nil {
		env = os.Getenv
	}
	cfg := model.BudgetConfig{
		TaskTokens:             envInt(env, "AUDIT_TASK_BUDGET_TOKENS", DefaultTaskTokens),
		TaskTurns:              envInt(env, "AUDIT_TASK_BUDGET_TURNS", DefaultTaskTurns),
		IntentTokens:           envInt(env, "AUDIT_INTENT_BUDGET_TOKENS", DefaultIntentTokens),
		IntentTurns:            envInt(env, "AUDIT_INTENT_BUDGET_TURNS", DefaultIntentTurns),
		IntentWallClockSeconds: envInt(env, "AUDIT_INTENT_WALL_CLOCK_SECONDS", DefaultIntentWallClockSeconds),
		Concurrency:            envInt(env, "AUDIT_WORKERS", DefaultConcurrency),
		WrapUpReserveTokens:    envInt(env, "AUDIT_WRAP_UP_RESERVE_TOKENS", DefaultWrapUpReserveTokens),
	}
	return ResolveConfig(cfg)
}

// ResolveConfig fills zero fields with defaults and clamps silly values.
func ResolveConfig(cfg model.BudgetConfig) model.BudgetConfig {
	if cfg.TaskTokens <= 0 {
		cfg.TaskTokens = DefaultTaskTokens
	}
	if cfg.TaskTurns <= 0 {
		cfg.TaskTurns = DefaultTaskTurns
	}
	if cfg.IntentTokens <= 0 {
		cfg.IntentTokens = DefaultIntentTokens
	}
	if cfg.IntentTurns <= 0 {
		cfg.IntentTurns = DefaultIntentTurns
	}
	if cfg.IntentWallClockSeconds <= 0 {
		cfg.IntentWallClockSeconds = DefaultIntentWallClockSeconds
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = DefaultConcurrency
	}
	if cfg.WrapUpReserveTokens < 0 {
		cfg.WrapUpReserveTokens = 0
	}
	if cfg.WrapUpReserveTokens > cfg.TaskTokens {
		cfg.WrapUpReserveTokens = cfg.TaskTokens / 2
	}
	return cfg
}

func envInt(env func(string) string, key string, fallback int) int {
	raw := strings.TrimSpace(env(key))
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		return fallback
	}
	return value
}

// Tracker mutates a persisted model.BudgetUsage under a mutex.
type Tracker struct {
	mu     sync.Mutex
	Config model.BudgetConfig
	Usage  *model.BudgetUsage
}

// NewTracker creates a tracker bound to usage.
func NewTracker(cfg model.BudgetConfig, usage *model.BudgetUsage) *Tracker {
	if usage.PerIntent == nil {
		usage.PerIntent = map[string]model.IntentUsage{}
	}
	return &Tracker{Config: ResolveConfig(cfg), Usage: usage}
}

// RemainingTokens returns task tokens left.
func (t *Tracker) RemainingTokens() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Config.TaskTokens - t.Usage.Tokens
}

// RemainingTurns returns task turns left.
func (t *Tracker) RemainingTurns() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Config.TaskTurns - t.Usage.Turns
}

// InWrapUp reports whether remaining task tokens are inside the wrap-up reserve.
func (t *Tracker) InWrapUp() bool {
	return t.RemainingTokens() <= t.Config.WrapUpReserveTokens
}

// CanStartPlanner reports whether the planner budget and next worker fit.
func (t *Tracker) CanStartPlanner(plannerEstimate, workerEstimate int) bool {
	remaining := t.RemainingTokens()
	if remaining <= 0 || t.RemainingTurns() <= 0 {
		return false
	}
	if plannerEstimate <= 0 {
		plannerEstimate = 1000
	}
	if workerEstimate <= 0 {
		workerEstimate = 5000
	}
	return remaining >= plannerEstimate+workerEstimate
}

// CanStartIntent reports whether one intent's estimated tokens fit the task
// budget and whether the task is not already past the hard limit.
func (t *Tracker) CanStartIntent(estimate int) bool {
	if estimate <= 0 {
		estimate = 5000
	}
	remaining := t.RemainingTokens()
	if remaining <= 0 || t.RemainingTurns() <= 0 {
		return false
	}
	return remaining >= estimate || remaining > t.Config.WrapUpReserveTokens
}

// AddTaskUsage records top-level planner spend.
func (t *Tracker) AddTaskUsage(tokens, turns int) {
	if tokens < 0 {
		tokens = 0
	}
	if turns < 0 {
		turns = 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Usage.Tokens += tokens
	t.Usage.Turns += turns
}

// AddIntentUsage records worker spend for one intent.
func (t *Tracker) AddIntentUsage(intentID string, tokens, turns int) {
	if tokens < 0 {
		tokens = 0
	}
	if turns < 0 {
		turns = 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Usage.Tokens += tokens
	t.Usage.Turns += turns
	per := t.Usage.PerIntent[intentID]
	per.Tokens += tokens
	per.Turns += turns
	t.Usage.PerIntent[intentID] = per
}

// IntentUsage returns recorded usage for intentID.
func (t *Tracker) IntentUsage(intentID string) model.IntentUsage {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Usage.PerIntent[intentID]
}

// IntentRemaining returns remaining token and turn allowance for an intent.
func (t *Tracker) IntentRemaining(intentID string) (tokens, turns int) {
	used := t.IntentUsage(intentID)
	return t.Config.IntentTokens - used.Tokens, t.Config.IntentTurns - used.Turns
}

// IntentExhausted reports whether the intent has no token or turn budget left.
func (t *Tracker) IntentExhausted(intentID string) bool {
	tokens, turns := t.IntentRemaining(intentID)
	return tokens <= 0 || turns <= 0
}

// Truncated reports whether the task has exceeded its hard token or turn cap.
func (t *Tracker) Truncated() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Usage.Tokens > t.Config.TaskTokens || t.Usage.Turns > t.Config.TaskTurns
}

// Deadline returns a wall-clock deadline for an intent started at start.
func (t *Tracker) Deadline(start time.Time) time.Time {
	return start.Add(time.Duration(t.Config.IntentWallClockSeconds) * time.Second)
}
