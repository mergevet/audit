// Package engine wires the planner-worker loop, guards and stored state into
// a runnable task workflow.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mergevet/audit/engine/internal/budget"
	"github.com/mergevet/audit/engine/internal/control"
	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/llm"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/planner"
	"github.com/mergevet/audit/engine/internal/scope"
	"github.com/mergevet/audit/engine/internal/store"
	"github.com/mergevet/audit/engine/internal/tools"
	"github.com/mergevet/audit/engine/internal/worker"
)

// RunOptions controls one task run.
type RunOptions struct {
	TaskID            string
	Program           string
	Goal              string
	RepoRoot          string
	Deterministic     bool
	MaxRounds         int
	VerifyFindings    bool
	Verify            func(ctx context.Context, taskID string) (map[string]*model.Verification, error)
	WorkerID          string
	MaxIntentsPerTick int
	ContextDir        string
}

// RunSummary is the compact result of a task run.
type RunSummary struct {
	TaskID   string `json:"task_id"`
	Program  string `json:"program"`
	Status   string `json:"status"`
	Rounds   int    `json:"rounds"`
	Intents  int    `json:"intents"`
	Pending  int    `json:"pending"`
	Findings int    `json:"findings"`
	Verified int    `json:"verified"`
	Tokens   int    `json:"tokens"`
	Turns    int    `json:"turns"`
}

// Runner drives planner ticks and worker executions against a store.
type Runner struct {
	Store *store.Store
	mu    sync.Mutex
}

// NewRunner returns a Runner backed by s.
func NewRunner(s *store.Store) *Runner {
	if s == nil {
		s = store.Default()
	}
	return &Runner{Store: s}
}

// RunTask creates or resumes a task and runs the planner-worker loop until the
// goal is proven, budget is exhausted, cancelled/panicked, or max rounds is hit.
func (r *Runner) RunTask(ctx context.Context, opts RunOptions) (*RunSummary, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if r == nil || r.Store == nil {
		return nil, errors.New("engine: nil runner/store")
	}
	if strings.TrimSpace(opts.Program) == "" {
		return nil, errors.New("engine: program is required")
	}
	repoRoot := opts.RepoRoot
	if repoRoot == "" {
		repoRoot = "."
	}

	taskID := strings.TrimSpace(opts.TaskID)
	if taskID == "" {
		taskID = store.NewID("task")
	}
	state, err := r.Store.LoadTaskState(taskID)
	if err != nil {
		return nil, err
	}
	state.Program = opts.Program
	if strings.TrimSpace(opts.Goal) != "" {
		state.Goal = opts.Goal
	}
	if state.Goal == "" {
		state.Goal = fmt.Sprintf("Audit %s and prove reproducible findings", opts.Program)
	}
	if state.Status == "" || state.Status == model.StatusPending {
		state.Status = model.StatusRunning
	}
	if state.Budget.TaskTokens == 0 {
		state.Budget = budget.ConfigFromEnv(nil)
	} else {
		state.Budget = budget.ResolveConfig(state.Budget)
	}
	if state.CreatedAt.IsZero() {
		state.CreatedAt = time.Now().UTC()
	}
	if err := r.Store.SaveTaskState(state); err != nil {
		return nil, err
	}

	assets, err := r.Store.LoadAssetGraph(opts.Program)
	if err != nil {
		return nil, err
	}
	if len(assets.Assets) == 0 {
		if err := SeedProgramAssets(r.Store, repoRoot, opts.Program, assets); err != nil {
			return nil, err
		}
	}
	collected, ctxErr := prepareContext(ctx, r.Store, repoRoot, opts.Program, opts.ContextDir, assets)
	if ctxErr == nil && collected != nil {
		_ = r.Store.SaveAssetGraph(assets)
	}
	if err := r.Store.SaveAssetGraph(assets); err != nil {
		return nil, err
	}
	exploration, err := r.Store.LoadExplorationGraph(taskID)
	if err != nil {
		return nil, err
	}
	exploration.Program = opts.Program

	var client *llm.Client
	if !opts.Deterministic {
		if c, err := llm.NewClientFromEnv(); err == nil {
			client = c
		}
	}
	tracker := budget.NewTracker(state.Budget, &state.Usage)
	plannerObj := planner.New(r.Store, client, tracker)
	if opts.MaxIntentsPerTick > 0 {
		plannerObj.MaxIntentsPerTick = opts.MaxIntentsPerTick
	}
	if _, err := plannerObj.EnsureGoals(ctx, state, assets, exploration); err != nil {
		return nil, err
	}
	if err := r.Store.SaveExplorationGraph(exploration); err != nil {
		return nil, err
	}

	registry := tools.NewRegistry()
	registerEngineTools(registry, repoRoot, opts.Program, collected)
	workerID := opts.WorkerID
	if workerID == "" {
		workerID = "worker-" + store.NewID("")
	}
	wrapRegistryWithGuard(registry, r.Store, taskID, workerID, repoRoot, opts.Program)
	httpClient, cleanupEgress, egressErr := r.setupTaskEgress(ctx, taskID, opts.Program, repoRoot)
	if egressErr == nil && cleanupEgress != nil {
		defer cleanupEgress()
	}
	w := worker.New(workerID, r.Store, client, registry, tracker)
	w.Env = &tools.Env{Store: r.Store, Program: opts.Program, TaskID: taskID, WorkerID: workerID, RepoRoot: repoRoot, ReadRoot: repoRoot, HTTPClient: httpClient}

	maxRounds := opts.MaxRounds
	if maxRounds <= 0 {
		maxRounds = 20
	}
	summary := &RunSummary{TaskID: taskID, Program: opts.Program}
	for round := 0; round < maxRounds; round++ {
		if err := ctx.Err(); err != nil {
			state.Status = model.StatusPaused
			break
		}
		if err := applyControl(r.Store, taskID, state); err != nil {
			return nil, err
		}
		if state.Control.Panicked {
			state.Status = model.StatusPanicked
			break
		}
		if state.Control.Paused {
			if err := control.WaitWhilePaused(ctx, r.Store, taskID, 150*time.Millisecond); err != nil {
				state.Status = model.StatusPaused
				break
			}
			if err := applyControl(r.Store, taskID, state); err != nil {
				return nil, err
			}
			if state.Control.Panicked {
				state.Status = model.StatusPanicked
				break
			}
		}

		created, done, err := plannerObj.Tick(ctx, state, assets, exploration)
		if err != nil {
			return nil, err
		}
		summary.Rounds++
		if state.Control.Drained && created == 0 && done {
			break
		}

		// Claim and execute intents. Worker mutations are serialized per task so
		// concurrent runs cannot clobber shared JSON state.
		for {
			if err := ctx.Err(); err != nil {
				state.Status = model.StatusPaused
				break
			}
			if err := applyControl(r.Store, taskID, state); err != nil {
				return nil, err
			}
			if state.Control.Panicked {
				state.Status = model.StatusPanicked
				break
			}
			if state.Control.Paused {
				if err := control.WaitWhilePaused(ctx, r.Store, taskID, 150*time.Millisecond); err != nil {
					state.Status = model.StatusPaused
					break
				}
				continue
			}
			r.mu.Lock()
			intent := w.ClaimNext(state)
			if intent != nil {
				err = w.RunIntent(ctx, state, assets, exploration, intent)
			}
			r.mu.Unlock()
			if intent == nil {
				break
			}
			if err != nil {
				state.Status = model.StatusFailed
				_ = r.Store.SaveTaskState(state)
				return nil, err
			}
			if state.Control.Drained {
				break
			}
		}

		if done && summary.Pending == 0 && !hasPendingIntents(state) {
			break
		}
		if created == 0 && !hasPendingIntents(state) {
			break
		}
	}

	if opts.VerifyFindings && opts.Verify != nil {
		if _, err := opts.Verify(ctx, taskID); err == nil {
			if refreshed, err := r.Store.LoadTaskState(taskID); err == nil {
				state = refreshed
			}
			if refreshed, err := r.Store.LoadExplorationGraph(taskID); err == nil {
				exploration = refreshed
			}
		}
	}
	if state.Status == model.StatusRunning || state.Status == "" {
		if state.Control.Panicked {
			state.Status = model.StatusPanicked
		} else if state.Control.Drained {
			state.Status = model.StatusDone
		} else {
			state.Status = model.StatusDone
		}
	}
	_ = r.Store.SaveTaskState(state)
	_ = r.Store.SaveExplorationGraph(exploration)
	_ = r.Store.AppendEvent(taskID, map[string]any{
		"type": "task_finished", "status": state.Status, "findings": len(state.Findings),
	})

	summary.Status = state.Status
	summary.Intents = len(state.Intents)
	for _, intent := range state.Intents {
		if intent != nil && (intent.Status == model.StatusPending || intent.Status == model.StatusClaimed) {
			summary.Pending++
		}
	}
	for _, finding := range state.Findings {
		summary.Findings++
		if finding != nil && finding.Verified {
			summary.Verified++
		}
	}
	summary.Tokens = state.Usage.Tokens
	summary.Turns = state.Usage.Turns
	return summary, nil
}

func applyControl(s *store.Store, taskID string, state *model.TaskState) error {
	c, err := control.Read(s, taskID)
	if err != nil {
		return err
	}
	state.Control = c
	if gp, err := control.ReadGlobalPanic(s); err == nil && gp.Panicked && !state.Control.Panicked {
		state.Control.Panicked = true
		state.Control.Reason = gp.Reason
		state.Control.KillSandboxes = gp.KillSandboxes
	}
	return nil
}

func hasPendingIntents(state *model.TaskState) bool {
	if state == nil {
		return false
	}
	for _, intent := range state.Intents {
		if intent != nil && (intent.Status == "" || intent.Status == model.StatusPending || intent.Status == model.StatusClaimed) {
			return true
		}
	}
	return false
}

// SeedProgramAssets populates the asset graph from programs/<slug>.json scope
// entries and optional assets/roles lists.
func SeedProgramAssets(s *store.Store, repoRoot, programSlug string, assets *model.AssetGraph) error {
	if assets == nil {
		return errors.New("engine: nil asset graph")
	}
	if assets.Assets == nil {
		assets.Assets = map[string]*model.Asset{}
	}
	root := repoRoot
	if root == "" {
		root = "."
	}
	file := filepath.Join(root, "programs", programSlug+".json")
	data, err := os.ReadFile(file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("engine: parse %s: %w", file, err)
	}
	if explicit, ok := raw["assets"].([]any); ok {
		for _, item := range explicit {
			switch value := item.(type) {
			case string:
				addSeedAsset(assets, value)
			case map[string]any:
				typ, _ := value["type"].(string)
				val, _ := value["value"].(string)
				if typ == "" {
					typ = model.AssetEndpoint
				}
				if val != "" {
					graph.UpsertAsset(assets, typ, "", val, map[string]any{"source": "program"})
				}
			}
		}
	}
	if scopeObj, ok := raw["scope"].(map[string]any); ok {
		if entries, ok := scopeObj["in"].([]any); ok {
			for _, item := range entries {
				text, ok := item.(string)
				if !ok {
					continue
				}
				if strings.HasPrefix(text, "http://") || strings.HasPrefix(text, "https://") {
					patterns, _ := scope.ParseTolerantEntry(text)
					host := ""
					if len(patterns) > 0 {
						host = patterns[0]
					}
					if host != "" && !strings.Contains(text, host) {
						host = ""
					}
					// Keep the full endpoint (minus trailing slash) as an endpoint
					// asset and also record the host root it belongs to.
					addSeedAsset(assets, strings.TrimSpace(text))
					if parsed, err := url.Parse(strings.TrimSpace(text)); err == nil && parsed.Hostname() != "" {
						addSeedAsset(assets, parsed.Hostname())
					}
					continue
				}
				patterns, _ := scope.ParseTolerantEntry(text)
				for _, pattern := range patterns {
					addSeedAsset(assets, pattern)
				}
			}
		}
	}
	if roles, ok := raw["roles"].([]any); ok {
		for _, item := range roles {
			if name, ok := item.(string); ok && strings.TrimSpace(name) != "" {
				graph.UpsertAsset(assets, model.AssetRole, "", name, map[string]any{"source": "program"})
			} else if m, ok := item.(map[string]any); ok {
				if name, _ := m["name"].(string); name != "" {
					graph.UpsertAsset(assets, model.AssetRole, "", name, m)
				}
			}
		}
	}
	if accounts, ok := raw["accounts"].(map[string]any); ok {
		for name := range accounts {
			graph.UpsertAsset(assets, model.AssetRole, "", name, map[string]any{"source": "program"})
		}
	}
	return nil
}

func addSeedAsset(assets *model.AssetGraph, raw string) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return
	}
	value = strings.TrimSuffix(value, "/")
	if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
		graph.UpsertAsset(assets, model.AssetEndpoint, "", value, map[string]any{"source": "scope"})
		return
	}
	if strings.Contains(value, "*") && strings.HasPrefix(value, "*.") {
		graph.UpsertAsset(assets, model.AssetRootDomain, "", strings.TrimPrefix(value, "*."), map[string]any{"source": "scope", "wildcard": true})
		return
	}
	if strings.Contains(value, "/") {
		// CIDR is represented as ip asset with the raw value preserved.
		graph.UpsertAsset(assets, model.AssetIP, "", value, map[string]any{"source": "scope"})
		return
	}
	graph.UpsertAsset(assets, model.AssetRootDomain, "", value, map[string]any{"source": "scope"})
}
