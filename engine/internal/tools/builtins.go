package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
	"github.com/mergevet/audit/engine/internal/traces"
)

func toolGraphOverview(ctx context.Context, env *Env, input map[string]any) (any, error) {
	if env == nil || env.Store == nil {
		return nil, errors.New("graph_overview: no store configured")
	}
	taskID := stringInput(input, "task_id", env.TaskID)
	if taskID == "" {
		return nil, errors.New("graph_overview: task_id is required")
	}
	state, err := env.Store.LoadTaskState(taskID)
	if err != nil {
		return nil, err
	}
	exploration, err := env.Store.LoadExplorationGraph(taskID)
	if err != nil {
		return nil, err
	}
	program := stringInput(input, "program", env.Program)
	if program == "" {
		program = state.Program
	}
	var assets *model.AssetGraph
	if program != "" {
		if assets, err = env.Store.LoadAssetGraph(program); err != nil {
			return nil, err
		}
	}
	overview := graph.Overview(assets, exploration)
	coverage := graph.Coverage(assets, exploration)
	intentsByStatus := map[string]int{}
	for _, intent := range state.Intents {
		status := intent.Status
		if status == "" {
			status = model.StatusPending
		}
		intentsByStatus[status]++
	}
	return map[string]any{
		"task_id":           taskID,
		"program":           program,
		"goal":              state.Goal,
		"state_status":      state.Status,
		"overview":          overview,
		"coverage":          coverage,
		"intents_by_status": intentsByStatus,
		"intent_count":      len(state.Intents),
		"todo_count":        len(state.Todo),
		"findings":          len(state.Findings),
	}, nil
}

func toolListAssets(ctx context.Context, env *Env, input map[string]any) (any, error) {
	if env == nil || env.Store == nil {
		return nil, errors.New("list_assets: no store configured")
	}
	program := stringInput(input, "program", env.Program)
	if program == "" && env.TaskID != "" {
		if state, err := env.Store.LoadTaskState(env.TaskID); err == nil {
			program = state.Program
		}
	}
	if program == "" {
		return nil, errors.New("list_assets: program is required")
	}
	assets, err := env.Store.LoadAssetGraph(program)
	if err != nil {
		return nil, err
	}
	exploration, _ := env.Store.LoadExplorationGraph(env.TaskID)
	anchored := graph.AssetCoverageCounts(exploration)
	typeFilter := stringInput(input, "type", "")
	if typeFilter == "" {
		typeFilter = stringInput(input, "asset_type", "")
	}
	query := strings.ToLower(strings.TrimSpace(stringInput(input, "query", "")))
	limit := intInput(input, "limit", 100)
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	var list []*model.Asset
	counts := map[string]int{}
	for _, asset := range assets.Assets {
		counts[asset.Type]++
		if typeFilter != "" && asset.Type != typeFilter {
			continue
		}
		if query != "" {
			if !strings.Contains(strings.ToLower(asset.Key), query) &&
				!strings.Contains(strings.ToLower(asset.Value), query) &&
				!strings.Contains(strings.ToLower(asset.ID), query) {
				continue
			}
		}
		list = append(list, asset)
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Type != list[j].Type {
			return list[i].Type < list[j].Type
		}
		if list[i].Key != list[j].Key {
			return list[i].Key < list[j].Key
		}
		if list[i].Value != list[j].Value {
			return list[i].Value < list[j].Value
		}
		return list[i].ID < list[j].ID
	})
	total := len(list)
	if len(list) > limit {
		list = list[:limit]
	}
	items := make([]map[string]any, 0, len(list))
	for _, asset := range list {
		items = append(items, map[string]any{
			"id":           asset.ID,
			"type":         asset.Type,
			"key":          asset.Key,
			"value":        asset.Value,
			"data":         asset.Data,
			"tested":       anchored[asset.ID] > 0,
			"anchor_count": anchored[asset.ID],
		})
	}
	return map[string]any{
		"program": program,
		"total":   total,
		"count":   len(items),
		"counts":  counts,
		"assets":  items,
	}, nil
}

func toolNodeDetail(ctx context.Context, env *Env, input map[string]any) (any, error) {
	if env == nil || env.Store == nil {
		return nil, errors.New("node_detail: no store configured")
	}
	taskID := stringInput(input, "task_id", env.TaskID)
	if taskID == "" {
		return nil, errors.New("node_detail: task_id is required")
	}
	id := stringInput(input, "id", "")
	if id == "" {
		id = stringInput(input, "node_id", "")
	}
	if id == "" {
		return nil, errors.New("node_detail: id is required")
	}
	exploration, err := env.Store.LoadExplorationGraph(taskID)
	if err != nil {
		return nil, err
	}
	node, edges, anchors, ok := graph.NodeDetail(exploration, id)
	if !ok {
		return nil, fmt.Errorf("node_detail: node %q not found", id)
	}
	return map[string]any{
		"task_id": taskID,
		"node":    node,
		"edges":   edges,
		"anchors": anchors,
	}, nil
}

func toolRecordFact(ctx context.Context, env *Env, input map[string]any) (any, error) {
	if env == nil || env.Store == nil {
		return nil, errors.New("record_fact: no store configured")
	}
	taskID := stringInput(input, "task_id", env.TaskID)
	if taskID == "" {
		return nil, errors.New("record_fact: task_id is required")
	}
	text := stringInput(input, "text", "")
	if text == "" {
		text = stringInput(input, "content", "")
	}
	if text == "" {
		text = stringInput(input, "detail", "")
	}
	title := stringInput(input, "title", "")
	if title == "" {
		title = shortTitle(text, 80)
	}
	if title == "" {
		return nil, errors.New("record_fact: title or text is required")
	}
	var node *model.Node
	err := withTaskLock(env.Store, taskID, func() error {
		exploration, err := env.Store.LoadExplorationGraph(taskID)
		if err != nil {
			return err
		}
		data := map[string]any{}
		if provided, ok := input["data"].(map[string]any); ok {
			for k, v := range provided {
				data[k] = v
			}
		}
		if text != "" {
			data["text"] = text
			data["content"] = text
		}
		for _, key := range []string{"source", "asset_id", "role", "intent_id"} {
			if value := stringInput(input, key, ""); value != "" {
				data[key] = value
			}
		}
		if env.WorkerID != "" {
			data["worker"] = env.WorkerID
		}
		node = graph.AddNodeWithID(exploration, stringInput(input, "id", ""), model.NodeFact, title, data)
		if assetID := stringInput(input, "asset_id", ""); assetID != "" {
			graph.AddAnchor(exploration, node.ID, assetID, stringInput(input, "role", ""))
		}
		if intentID := stringInput(input, "intent_id", ""); intentID != "" && exploration.Nodes[intentID] != nil {
			graph.AddEdge(exploration, intentID, node.ID, model.EdgeYields)
		}
		return env.Store.SaveExplorationGraph(exploration)
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"fact": node, "node_id": node.ID}, nil
}

func toolAddHint(ctx context.Context, env *Env, input map[string]any) (any, error) {
	if env == nil || env.Store == nil {
		return nil, errors.New("add_hint: no store configured")
	}
	taskID := stringInput(input, "task_id", env.TaskID)
	if taskID == "" {
		return nil, errors.New("add_hint: task_id is required")
	}
	text := stringInput(input, "text", "")
	if text == "" {
		text = stringInput(input, "hint", "")
	}
	if text == "" {
		text = stringInput(input, "title", "")
	}
	if strings.TrimSpace(text) == "" {
		return nil, errors.New("add_hint: text is required")
	}
	title := stringInput(input, "title", "")
	if title == "" {
		title = shortTitle(text, 80)
	}
	var node *model.Node
	err := withTaskLock(env.Store, taskID, func() error {
		exploration, err := env.Store.LoadExplorationGraph(taskID)
		if err != nil {
			return err
		}
		data := map[string]any{"text": text}
		for _, key := range []string{"target", "asset_id", "role", "intent_id"} {
			if value := stringInput(input, key, ""); value != "" {
				data[key] = value
			}
		}
		if env.WorkerID != "" {
			data["worker"] = env.WorkerID
		}
		node = graph.AddNodeWithID(exploration, stringInput(input, "id", ""), model.NodeHint, title, data)
		if assetID := stringInput(input, "asset_id", ""); assetID != "" {
			graph.AddAnchor(exploration, node.ID, assetID, stringInput(input, "role", ""))
		}
		return env.Store.SaveExplorationGraph(exploration)
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"hint": node, "node_id": node.ID}, nil
}

func toolReportFinding(ctx context.Context, env *Env, input map[string]any) (any, error) {
	if env == nil || env.Store == nil {
		return nil, errors.New("report_finding: no store configured")
	}
	taskID := stringInput(input, "task_id", env.TaskID)
	if taskID == "" {
		return nil, errors.New("report_finding: task_id is required")
	}
	title := strings.TrimSpace(stringInput(input, "title", ""))
	if title == "" {
		return nil, errors.New("report_finding: title is required")
	}
	var (
		finding *model.Finding
		node    *model.Node
	)
	err := withTaskLock(env.Store, taskID, func() error {
		state, err := env.Store.LoadTaskState(taskID)
		if err != nil {
			return err
		}
		exploration, err := env.Store.LoadExplorationGraph(taskID)
		if err != nil {
			return err
		}
		id := stringInput(input, "id", "")
		if id == "" {
			// Dedupe by title + asset/endpoint when the model re-reports a finding.
			for existingID, existing := range state.Findings {
				if existing != nil && existing.Title == title &&
					existing.AssetID == stringInput(input, "asset_id", "") &&
					existing.Endpoint == stringInput(input, "endpoint", "") {
					id = existingID
					break
				}
			}
		}
		if id == "" {
			id = store.NewID("finding")
		}
		now := time.Now().UTC()
		finding = &model.Finding{
			ID:          id,
			TaskID:      taskID,
			Program:     state.Program,
			Title:       title,
			Description: stringInput(input, "description", ""),
			Severity:    stringInput(input, "severity", ""),
			Category:    stringInput(input, "category", ""),
			CWE:         stringInput(input, "cwe", ""),
			CVSS:        stringInput(input, "cvss", ""),
			AssetID:     stringInput(input, "asset_id", ""),
			Endpoint:    stringInput(input, "endpoint", ""),
			Role:        stringInput(input, "role", ""),
			ReproSteps:  stringInput(input, "repro_steps", ""),
			Impact:      stringInput(input, "impact", ""),
			Remediation: stringInput(input, "remediation", ""),
			EvidenceIDs: stringSliceInput(input, "evidence_ids"),
			Status:      stringInput(input, "status", model.StatusDraft),
			ProofLevel:  stringInput(input, "proof_level", ""),
			Verified:    boolInput(input, "verified"),
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if existing := state.Findings[id]; existing != nil {
			if finding.CreatedAt.IsZero() {
				finding.CreatedAt = existing.CreatedAt
			}
			if finding.Description == "" {
				finding.Description = existing.Description
			}
		}
		node = graph.RecordFindingNode(exploration, finding)
		if finding.AssetID != "" {
			graph.AddAnchor(exploration, finding.ID, finding.AssetID, finding.Role)
		}
		if intentID := stringInput(input, "intent_id", ""); intentID != "" {
			if exploration.Nodes[intentID] != nil {
				graph.AddEdge(exploration, intentID, finding.ID, model.EdgeYields)
			}
		}
		state.Findings[finding.ID] = finding
		if err := env.Store.SaveExplorationGraph(exploration); err != nil {
			return err
		}
		return env.Store.SaveTaskState(state)
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"finding": finding, "node": node}, nil
}

func toolAddIntent(ctx context.Context, env *Env, input map[string]any) (any, error) {
	if env == nil || env.Store == nil {
		return nil, errors.New("add_intent: no store configured")
	}
	taskID := stringInput(input, "task_id", env.TaskID)
	if taskID == "" {
		return nil, errors.New("add_intent: task_id is required")
	}
	title := strings.TrimSpace(stringInput(input, "title", ""))
	if title == "" {
		return nil, errors.New("add_intent: title is required")
	}
	var intent *model.Intent
	err := withTaskLock(env.Store, taskID, func() error {
		state, err := env.Store.LoadTaskState(taskID)
		if err != nil {
			return err
		}
		exploration, err := env.Store.LoadExplorationGraph(taskID)
		if err != nil {
			return err
		}
		id := stringInput(input, "id", "")
		if id == "" {
			id = store.NewID("intent")
		}
		if state.Intents[id] != nil {
			return fmt.Errorf("add_intent: intent %q already exists", id)
		}
		now := time.Now().UTC()
		goalID := stringInput(input, "goal_id", "")
		if goalID == "" {
			goalID = firstGoalID(exploration)
		}
		intent = &model.Intent{
			ID:            id,
			TaskID:        taskID,
			GoalID:        goalID,
			Title:         title,
			WorkerType:    stringInput(input, "worker_type", "general"),
			AssetIDs:      stringSliceInput(input, "asset_ids"),
			Objective:     stringInput(input, "objective", ""),
			ProofCriteria: stringInput(input, "proof_criteria", ""),
			Inputs:        mapInput(input, "inputs"),
			DependsOn:     stringSliceInput(input, "depends_on"),
			Status:        model.StatusPending,
			MaxTurns:      intInput(input, "max_turns", 0),
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		state.Intents[intent.ID] = intent
		node := graph.AddNodeWithID(exploration, intent.ID, model.NodeIntent, intent.Title, intentNodeData(intent))
		for _, assetID := range intent.AssetIDs {
			graph.AddAnchor(exploration, node.ID, assetID, "")
		}
		if intent.GoalID != "" && exploration.Nodes[intent.GoalID] != nil {
			graph.AddEdge(exploration, intent.GoalID, node.ID, model.EdgeSpawns)
		}
		if !hasTodoForIntent(state.Todo, intent.ID) {
			state.Todo = append(state.Todo, model.TodoItem{
				ID:        "todo-" + intent.ID,
				Text:      intent.Title,
				Status:    model.StatusPending,
				IntentID:  intent.ID,
				DependsOn: append([]string(nil), intent.DependsOn...),
			})
		}
		if err := env.Store.SaveExplorationGraph(exploration); err != nil {
			return err
		}
		return env.Store.SaveTaskState(state)
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"intent": intent}, nil
}

func toolProveGoal(ctx context.Context, env *Env, input map[string]any) (any, error) {
	if env == nil || env.Store == nil {
		return nil, errors.New("prove_goal: no store configured")
	}
	taskID := stringInput(input, "task_id", env.TaskID)
	if taskID == "" {
		return nil, errors.New("prove_goal: task_id is required")
	}
	status := strings.ToLower(strings.TrimSpace(stringInput(input, "status", "proven")))
	if status == "" {
		status = "proven"
	}
	var node *model.Node
	err := withTaskLock(env.Store, taskID, func() error {
		exploration, err := env.Store.LoadExplorationGraph(taskID)
		if err != nil {
			return err
		}
		goalID := stringInput(input, "goal_id", "")
		if goalID == "" {
			var goals []*model.Node
			for _, candidate := range exploration.Nodes {
				if candidate.Type == model.NodeGoal {
					goals = append(goals, candidate)
				}
			}
			sort.Slice(goals, func(i, j int) bool { return goals[i].ID < goals[j].ID })
			for _, goal := range goals {
				if !isProvenStatus(goalStatus(goal)) {
					goalID = goal.ID
					break
				}
			}
			if goalID == "" && len(goals) > 0 {
				goalID = goals[0].ID
			}
		}
		if goalID == "" {
			return errors.New("prove_goal: no goal found; run EnsureGoals first")
		}
		node = exploration.Nodes[goalID]
		if node == nil {
			return fmt.Errorf("prove_goal: goal %q not found", goalID)
		}
		if node.Type != model.NodeGoal {
			return fmt.Errorf("prove_goal: node %q is type %q, not goal", goalID, node.Type)
		}
		if node.Data == nil {
			node.Data = map[string]any{}
		}
		node.Data["status"] = status
		node.Data["proven"] = isProvenStatus(status)
		if proof := stringInput(input, "proof", ""); proof != "" {
			node.Data["proof"] = proof
		}
		if notes := stringInput(input, "notes", ""); notes != "" {
			node.Data["notes"] = notes
		}
		if evidence := stringSliceInput(input, "evidence_ids"); len(evidence) > 0 {
			node.Data["evidence_ids"] = evidence
		}
		node.Data["proved_at"] = time.Now().UTC().Format(time.RFC3339)
		if env.WorkerID != "" {
			node.Data["proved_by"] = env.WorkerID
		}
		node.UpdatedAt = time.Now().UTC()
		return env.Store.SaveExplorationGraph(exploration)
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"goal_id": node.ID, "status": status, "node": node}, nil
}

func toolSearchTraces(ctx context.Context, env *Env, input map[string]any) (any, error) {
	if env == nil || env.Store == nil {
		return nil, errors.New("search_traces: no store configured")
	}
	taskID := stringInput(input, "task_id", env.TaskID)
	if taskID == "" {
		return nil, errors.New("search_traces: task_id is required")
	}
	query := stringInput(input, "query", "")
	limit := intInput(input, "limit", 20)
	hits, err := traces.SearchTraces(env.Store, taskID, query, limit)
	if err != nil {
		return nil, err
	}
	if hits == nil {
		hits = []traces.Hit{}
	}
	return map[string]any{
		"task_id": taskID,
		"query":   query,
		"count":   len(hits),
		"hits":    hits,
	}, nil
}

func withTaskLock(s *store.Store, taskID string, fn func() error) error {
	if s == nil {
		return errors.New("nil store")
	}
	return s.WithLock("task-"+taskID+":graph", fn)
}

func intentNodeData(intent *model.Intent) map[string]any {
	data := map[string]any{
		"intent_id":      intent.ID,
		"title":          intent.Title,
		"worker_type":    intent.WorkerType,
		"status":         intent.Status,
		"objective":      intent.Objective,
		"proof_criteria": intent.ProofCriteria,
		"goal_id":        intent.GoalID,
		"asset_ids":      intent.AssetIDs,
		"depends_on":     intent.DependsOn,
		"inputs":         intent.Inputs,
		"created_by":     "tool:add_intent",
	}
	if intent.MaxTurns > 0 {
		data["max_turns"] = intent.MaxTurns
	}
	return data
}

func firstGoalID(exploration *model.ExplorationGraph) string {
	if exploration == nil {
		return ""
	}
	var ids []string
	for id, node := range exploration.Nodes {
		if node.Type == model.NodeGoal {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		return ""
	}
	return ids[0]
}

func hasTodoForIntent(todo []model.TodoItem, intentID string) bool {
	for _, item := range todo {
		if item.IntentID == intentID {
			return true
		}
	}
	return false
}

func goalStatus(node *model.Node) string {
	if node == nil || node.Data == nil {
		return ""
	}
	if status, ok := node.Data["status"].(string); ok {
		return strings.ToLower(status)
	}
	return ""
}

func isProvenStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "proven", "verified", "done", "complete", "completed", "closed", "passed":
		return true
	}
	return false
}

func shortTitle(text string, max int) string {
	text = strings.TrimSpace(text)
	if idx := strings.IndexAny(text, "\r\n"); idx >= 0 {
		text = strings.TrimSpace(text[:idx])
	}
	if max > 0 && len(text) > max {
		return strings.TrimSpace(text[:max])
	}
	return text
}

func stringInput(input map[string]any, key, fallback string) string {
	value, ok := input[key]
	if !ok || value == nil {
		return fallback
	}
	switch v := value.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return fallback
		}
		return v
	case json.Number:
		return v.String()
	default:
		return fmt.Sprint(v)
	}
}

func intInput(input map[string]any, key string, fallback int) int {
	value, ok := input[key]
	if !ok || value == nil {
		return fallback
	}
	switch v := value.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case json.Number:
		if parsed, err := v.Int64(); err == nil {
			return int(parsed)
		}
	case string:
		var parsed int
		if _, err := fmt.Sscanf(strings.TrimSpace(v), "%d", &parsed); err == nil {
			return parsed
		}
	}
	return fallback
}

func boolInput(input map[string]any, key string) bool {
	value, ok := input[key]
	if !ok || value == nil {
		return false
	}
	switch v := value.(type) {
	case bool:
		return v
	case string:
		lower := strings.ToLower(strings.TrimSpace(v))
		return lower == "true" || lower == "1" || lower == "yes"
	case float64:
		return v != 0
	case int:
		return v != 0
	}
	return false
}

func stringSliceInput(input map[string]any, key string) []string {
	value, ok := input[key]
	if !ok || value == nil {
		return nil
	}
	switch v := value.(type) {
	case []string:
		return append([]string(nil), v...)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if item == nil {
				continue
			}
			if s, ok := item.(string); ok {
				if strings.TrimSpace(s) != "" {
					out = append(out, s)
				}
				continue
			}
			out = append(out, fmt.Sprint(item))
		}
		return out
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		var out []string
		for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '\n' }) {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		return out
	}
	return nil
}

func mapInput(input map[string]any, key string) map[string]any {
	value, ok := input[key]
	if !ok || value == nil {
		return nil
	}
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, val := range v {
			out[k] = val
		}
		return out
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(v), &out); err == nil {
			return out
		}
	}
	return nil
}
