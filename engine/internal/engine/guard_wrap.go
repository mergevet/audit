package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mergevet/audit/engine/internal/approval"
	"github.com/mergevet/audit/engine/internal/guard"
	"github.com/mergevet/audit/engine/internal/store"
	"github.com/mergevet/audit/engine/internal/tools"
)

type guardedTool struct {
	inner    tools.Tool
	pipeline *guard.Pipeline
	store    *store.Store
	taskID   string
	workerID string
}

func (g guardedTool) Name() string               { return g.inner.Name() }
func (g guardedTool) Description() string        { return g.inner.Description() }
func (g guardedTool) Parameters() map[string]any { return g.inner.Parameters() }

func (g guardedTool) Run(ctx context.Context, env *tools.Env, input map[string]any) (any, error) {
	decision := g.pipeline.Evaluate(g.Name(), input)
	if !decision.Allowed {
		reason := decision.Reason
		if reason == "" {
			reason = "denied by guard policy"
		}
		return nil, fmt.Errorf("guard denied %s: %s", g.Name(), reason)
	}
	if decision.NeedsApproval && g.store != nil && g.taskID != "" {
		reqDesc := decision.Reason
		if reqDesc == "" {
			reqDesc = "tool call requires approval"
		}
		auto := strings.ToLower(strings.TrimSpace(os.Getenv("AUDIT_GUARD_AUTO_APPROVE")))
		autoApprove := auto == "1" || auto == "true" || auto == "yes"
		record, err := approval.Request(g.store, g.taskID, "tool_call", "Approve "+g.Name(), reqDesc, map[string]any{
			"tool": g.Name(), "input": input, "rule": decision.Rule, "worker": g.workerID,
		})
		if err != nil {
			return nil, err
		}
		if autoApprove {
			if _, err := approval.Decide(g.store, g.taskID, record.ID, true, "auto", "AUDIT_GUARD_AUTO_APPROVE"); err != nil {
				return nil, err
			}
		} else {
			decided, err := approval.Wait(ctx, g.store, g.taskID, record.ID, 200*time.Millisecond)
			if err != nil {
				return nil, err
			}
			if decided == nil || decided.Status != approval.StatusApproved {
				reason := "rejected"
				if decided != nil && decided.Reason != "" {
					reason = decided.Reason
				}
				return nil, fmt.Errorf("approval rejected for %s: %s", g.Name(), reason)
			}
		}
	}
	return g.inner.Run(ctx, env, input)
}

func programGuardPolicy(root, program string) guard.Policy {
	file := filepath.Join(root, "programs", program+".json")
	if data, err := os.ReadFile(file); err == nil {
		var raw map[string]any
		if json.Unmarshal(data, &raw) == nil {
			if g, ok := raw["guard"].(map[string]any); ok {
				if policy, err := guard.PolicyFromMap(g); err == nil {
					return policy.Effective()
				}
			}
		}
	}
	return guard.PolicyFromEnv(nil).Effective()
}

func wrapRegistryWithGuard(registry *tools.Registry, s *store.Store, taskID, workerID, root, program string) {
	if registry == nil {
		return
	}
	policy := programGuardPolicy(root, program)
	pipeline := guard.NewPipeline(policy, nil)
	for _, info := range registry.List() {
		inner, ok := registry.Get(info.Name)
		if !ok {
			continue
		}
		_ = registry.Register(guardedTool{
			inner: inner, pipeline: pipeline, store: s, taskID: taskID, workerID: workerID,
		})
	}
}
