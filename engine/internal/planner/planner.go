// Package planner maintains goals, the persistent todo list and intent
// creation for the autonomous audit engine. It can use an LLM to propose
// intents and falls back to a deterministic coverage-driven planner.
package planner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mergevet/audit/engine/internal/budget"
	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/llm"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
)

const (
	defaultMaxIntentsPerTick = 5
	defaultMaxGoals          = 3
)

// Planner reviews coverage and creates intents. Only the planner creates
// intent nodes.
type Planner struct {
	Store             *store.Store
	LLM               *llm.Client
	Budget            *budget.Tracker
	MaxIntentsPerTick int
	MaxGoals          int
}

// New builds a Planner. Any argument may be nil (a nil LLM selects the
// deterministic planner).
func New(s *store.Store, client *llm.Client, tracker *budget.Tracker) *Planner {
	return &Planner{
		Store:             s,
		LLM:               client,
		Budget:            tracker,
		MaxIntentsPerTick: defaultMaxIntentsPerTick,
		MaxGoals:          defaultMaxGoals,
	}
}

// NewPlanner is an alias for New.
func NewPlanner(s *store.Store, client *llm.Client, tracker *budget.Tracker) *Planner {
	return New(s, client, tracker)
}

// EnsureGoals creates goal node(s) when the exploration graph has none. It
// returns the number of goals created.
func (p *Planner) EnsureGoals(ctx context.Context, state *model.TaskState, assets *model.AssetGraph, exploration *model.ExplorationGraph) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if state == nil {
		return 0, errors.New("planner: nil state")
	}
	if exploration == nil {
		return 0, errors.New("planner: nil exploration graph")
	}
	if state.Intents == nil {
		state.Intents = map[string]*model.Intent{}
	}
	if len(goalNodes(exploration)) > 0 {
		return 0, nil
	}
	tracker := p.trackerFor(state)
	defer p.syncUsage(state, tracker)

	var specs []goalSpec
	if p.LLM != nil {
		specs = p.llmGoals(ctx, state, assets, exploration, tracker)
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
	}
	if len(specs) == 0 {
		specs = []goalSpec{deterministicGoal(state)}
	}
	maxGoals := p.MaxGoals
	if maxGoals <= 0 {
		maxGoals = defaultMaxGoals
	}
	if len(specs) > maxGoals {
		specs = specs[:maxGoals]
	}
	seen := map[string]bool{}
	created := 0
	for _, spec := range specs {
		title := strings.TrimSpace(spec.Title)
		if title == "" {
			continue
		}
		key := strings.ToLower(title)
		if seen[key] {
			continue
		}
		seen[key] = true
		goal := &model.Node{
			ID:        goalNodeID(state.ID, title),
			Type:      model.NodeGoal,
			Title:     title,
			CreatedAt: time.Now().UTC(),
			UpdatedAt: time.Now().UTC(),
			Data: map[string]any{
				"status":         "open",
				"goal":           state.Goal,
				"description":    firstString(spec.Description, state.Description),
				"proof_criteria": spec.ProofCriteria,
				"task_id":        state.ID,
				"created_by":     spec.CreatedBy,
			},
		}
		if goal.Data["created_by"] == "" {
			goal.Data["created_by"] = "planner"
		}
		if existing := exploration.Nodes[goal.ID]; existing != nil {
			continue
		}
		exploration.Nodes[goal.ID] = goal
		exploration.UpdatedAt = goal.CreatedAt
		created++
	}
	if created > 0 {
		if err := p.persist(state, exploration); err != nil {
			return created, err
		}
	}
	return created, nil
}

type goalSpec struct {
	Title         string
	Description   string
	ProofCriteria string
	CreatedBy     string
}

func deterministicGoal(state *model.TaskState) goalSpec {
	title := strings.TrimSpace(state.Goal)
	if title == "" {
		if state.Program != "" {
			title = "Complete audit of " + state.Program
		} else {
			title = "Complete audit task " + state.ID
		}
	}
	description := strings.TrimSpace(state.Description)
	if description == "" {
		description = "Explore assets, test surfaces, and record verified findings."
	}
	return goalSpec{
		Title:         title,
		Description:   description,
		ProofCriteria: "Verified finding(s) or documented coverage with proof for the goal.",
		CreatedBy:     "planner",
	}
}

func (p *Planner) llmGoals(ctx context.Context, state *model.TaskState, assets *model.AssetGraph, exploration *model.ExplorationGraph, tracker *budget.Tracker) []goalSpec {
	coverage := graph.Coverage(assets, exploration)
	contextData := map[string]any{
		"goal":            state.Goal,
		"description":     state.Description,
		"program":         state.Program,
		"asset_counts":    coverage.AssetCountsByType,
		"untested_assets": coverage.UntestedAssets,
		"finding_count":   coverage.FindingCount,
	}
	encoded, _ := json.MarshalIndent(contextData, "", "  ")
	messages := []llm.Message{
		{Role: "system", Content: "You plan security audit tasks. Return only JSON, no prose."},
		{Role: "user", Content: fmt.Sprintf("Task context:\n%s\n\nReturn JSON of the form {\"goals\":[{\"title\":\"...\",\"description\":\"...\",\"proof_criteria\":\"...\"}]} with 1-3 concrete, testable goals.", encoded)},
	}
	maxTokens := 800
	resp, err := p.LLM.Chat(ctx, messages, llm.ChatOptions{MaxTokens: maxTokens})
	if err != nil {
		return nil
	}
	if tracker != nil && resp != nil {
		tracker.AddTaskUsage(estimateTokens(resp), 1)
	}
	if resp == nil {
		return nil
	}
	raw, ok := llm.ExtractJSON(resp.Content)
	if !ok {
		return nil
	}
	var wrapper struct {
		Goals []struct {
			Title         string `json:"title"`
			Description   string `json:"description"`
			ProofCriteria string `json:"proof_criteria"`
		} `json:"goals"`
	}
	if err := json.Unmarshal([]byte(raw), &wrapper); err != nil || len(wrapper.Goals) == 0 {
		var list []struct {
			Title         string `json:"title"`
			Description   string `json:"description"`
			ProofCriteria string `json:"proof_criteria"`
		}
		if err := json.Unmarshal([]byte(raw), &list); err != nil {
			return nil
		}
		for _, item := range list {
			if strings.TrimSpace(item.Title) != "" {
				wrapper.Goals = append(wrapper.Goals, item)
			}
		}
	}
	var specs []goalSpec
	for _, item := range wrapper.Goals {
		title := strings.TrimSpace(item.Title)
		if title == "" {
			continue
		}
		specs = append(specs, goalSpec{
			Title:         title,
			Description:   strings.TrimSpace(item.Description),
			ProofCriteria: strings.TrimSpace(item.ProofCriteria),
			CreatedBy:     "planner:llm",
		})
	}
	return specs
}

// Tick reviews coverage and the todo list, creates 0..N intents and returns the
// number created plus whether the planner is done (goal proven or budget
// exhausted).
func (p *Planner) Tick(ctx context.Context, state *model.TaskState, assets *model.AssetGraph, exploration *model.ExplorationGraph) (int, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if state == nil {
		return 0, false, errors.New("planner: nil state")
	}
	if exploration == nil {
		return 0, false, errors.New("planner: nil exploration graph")
	}
	if state.Intents == nil {
		state.Intents = map[string]*model.Intent{}
	}
	tracker := p.trackerFor(state)
	defer p.syncUsage(state, tracker)

	if len(goalNodes(exploration)) == 0 {
		if _, err := p.EnsureGoals(ctx, state, assets, exploration); err != nil {
			return 0, false, err
		}
	}
	changed := syncTodos(state)
	done := taskDone(state, exploration) || budgetExhausted(tracker)
	if done {
		if changed {
			_ = p.persist(state, exploration)
		}
		return 0, true, nil
	}

	maxNew := p.MaxIntentsPerTick
	if maxNew <= 0 {
		maxNew = defaultMaxIntentsPerTick
	}
	coveredAssets, typeReviews, titles := existingIntentIndex(state)
	created := 0

	usedLLM := false
	if p.LLM != nil && !tracker.InWrapUp() {
		specs, ok := p.llmIntents(ctx, state, assets, exploration, tracker, maxNew, coveredAssets, titles)
		if ctx.Err() != nil {
			return 0, false, ctx.Err()
		}
		if ok {
			usedLLM = true
			for _, spec := range specs {
				if created >= maxNew {
					break
				}
				if !tracker.CanStartIntent(0) {
					break
				}
				if p.createIntent(state, exploration, spec) != nil {
					created++
					changed = true
					titles[strings.ToLower(strings.TrimSpace(spec.Title))] = true
					if len(spec.AssetIDs) > 0 {
						coveredAssets[spec.AssetIDs[0]] = true
					}
				}
			}
		}
	}

	if !usedLLM || created == 0 {
		// Deterministic fallback: cover untested assets first, then perform
		// per-type reviews once everything is anchored.
		untested := graph.UntestedAssets(assets, exploration)
		sort.SliceStable(untested, func(i, j int) bool {
			if untested[i].Type != untested[j].Type {
				return untested[i].Type < untested[j].Type
			}
			if untested[i].Key != untested[j].Key {
				return untested[i].Key < untested[j].Key
			}
			if untested[i].Value != untested[j].Value {
				return untested[i].Value < untested[j].Value
			}
			return untested[i].ID < untested[j].ID
		})
		for _, asset := range untested {
			if created >= maxNew || !tracker.CanStartIntent(0) {
				break
			}
			if asset == nil || coveredAssets[asset.ID] {
				continue
			}
			spec := deterministicAssetSpec(asset)
			if p.createIntent(state, exploration, spec) != nil {
				created++
				changed = true
				coveredAssets[asset.ID] = true
				titles[strings.ToLower(spec.Title)] = true
			}
		}
		if len(untested) == 0 && assets != nil {
			byType := map[string][]*model.Asset{}
			for _, asset := range assets.Assets {
				if asset != nil {
					byType[asset.Type] = append(byType[asset.Type], asset)
				}
			}
			typesWithIntent := map[string]bool{}
			for _, intent := range state.Intents {
				if intent == nil || intent.Status == model.StatusFailed {
					continue
				}
				for _, assetID := range intent.AssetIDs {
					if asset := assets.Assets[assetID]; asset != nil {
						typesWithIntent[asset.Type] = true
					}
				}
				if intent.Inputs != nil {
					if assetType, ok := intent.Inputs["asset_type"].(string); ok && assetType != "" {
						typesWithIntent[assetType] = true
					}
				}
			}
			types := make([]string, 0, len(byType))
			for assetType := range byType {
				types = append(types, assetType)
			}
			sort.Strings(types)
			for _, assetType := range types {
				if created >= maxNew || !tracker.CanStartIntent(0) {
					break
				}
				if typeReviews[assetType] || typesWithIntent[assetType] {
					continue
				}
				group := byType[assetType]
				sort.SliceStable(group, func(i, j int) bool {
					if group[i].Key != group[j].Key {
						return group[i].Key < group[j].Key
					}
					return group[i].ID < group[j].ID
				})
				ids := make([]string, 0, len(group))
				for _, asset := range group {
					ids = append(ids, asset.ID)
				}
				spec := intentSpec{
					Title:         fmt.Sprintf("Review %s assets (%d)", assetType, len(group)),
					WorkerType:    WorkerTypeForAsset(assetType),
					Objective:     fmt.Sprintf("Review all %s assets for vulnerabilities and coverage gaps.", assetType),
					ProofCriteria: "Record facts or findings for the reviewed asset type.",
					AssetIDs:      ids,
					Inputs: map[string]any{
						"kind":        "type_review",
						"asset_type":  assetType,
						"asset_count": len(group),
						"mode":        "deterministic",
					},
				}
				if p.createIntent(state, exploration, spec) != nil {
					created++
					changed = true
					typeReviews[assetType] = true
					titles[strings.ToLower(spec.Title)] = true
				}
			}
		}
	}

	if created > 0 || changed {
		if err := p.persist(state, exploration); err != nil {
			return created, false, err
		}
	}
	done = taskDone(state, exploration) || budgetExhausted(tracker)
	return created, done, nil
}

type intentSpec struct {
	ID            string
	Title         string
	WorkerType    string
	Objective     string
	ProofCriteria string
	AssetIDs      []string
	DependsOn     []string
	Inputs        map[string]any
	GoalID        string
	MaxTurns      int
}

func deterministicAssetSpec(asset *model.Asset) intentSpec {
	workerType := WorkerTypeForAsset(asset.Type)
	value := strings.TrimSpace(asset.Value)
	if value == "" {
		value = strings.TrimSpace(asset.Key)
	}
	if value == "" {
		value = asset.ID
	}
	verb := "Test"
	switch workerType {
	case "recon":
		verb = "Recon"
	case "code":
		verb = "Review code"
	case "access":
		verb = "Test access"
	case "mcp":
		verb = "Test MCP"
	case "mobile":
		verb = "Test mobile"
	}
	return intentSpec{
		Title:         fmt.Sprintf("%s %s %s", verb, asset.Type, value),
		WorkerType:    workerType,
		Objective:     fmt.Sprintf("Explore %s asset %q and record grounded facts, hints and findings.", asset.Type, value),
		ProofCriteria: fmt.Sprintf("Record at least one fact or finding anchored to asset %s.", asset.ID),
		AssetIDs:      []string{asset.ID},
		Inputs: map[string]any{
			"asset_id":    asset.ID,
			"asset_type":  asset.Type,
			"asset_key":   asset.Key,
			"asset_value": asset.Value,
			"mode":        "deterministic",
		},
	}
}

// WorkerTypeForAsset maps an asset type to the default worker specialization.
func WorkerTypeForAsset(assetType string) string {
	switch assetType {
	case model.AssetRootDomain, model.AssetSubdomain, model.AssetIP, model.AssetService:
		return "recon"
	case model.AssetEndpoint, model.AssetApp, model.AssetRuntimeService:
		return "web"
	case model.AssetRepo:
		return "code"
	case model.AssetRole:
		return "access"
	case model.AssetMCPServer:
		return "mcp"
	case model.AssetMobileApp:
		return "mobile"
	case model.AssetCloudResource:
		return "cloud"
	default:
		return "recon"
	}
}

func (p *Planner) createIntent(state *model.TaskState, exploration *model.ExplorationGraph, spec intentSpec) *model.Intent {
	title := strings.TrimSpace(spec.Title)
	if title == "" {
		return nil
	}
	if state.Intents == nil {
		state.Intents = map[string]*model.Intent{}
	}
	id := strings.TrimSpace(spec.ID)
	if id == "" || state.Intents[id] != nil {
		id = store.NewID("intent")
	}
	goalID := strings.TrimSpace(spec.GoalID)
	if goalID == "" {
		goalID = firstGoalID(exploration)
	}
	workerType := strings.TrimSpace(spec.WorkerType)
	if workerType == "" {
		workerType = "recon"
	}
	dependsOn := resolveDependsOn(state, spec.DependsOn)
	now := time.Now().UTC()
	intent := &model.Intent{
		ID:            id,
		TaskID:        state.ID,
		GoalID:        goalID,
		Title:         title,
		WorkerType:    workerType,
		AssetIDs:      append([]string(nil), spec.AssetIDs...),
		Objective:     spec.Objective,
		ProofCriteria: spec.ProofCriteria,
		Inputs:        cloneMap(spec.Inputs),
		DependsOn:     dependsOn,
		Status:        model.StatusPending,
		MaxTurns:      spec.MaxTurns,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	state.Intents[intent.ID] = intent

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
		"created_by":     "planner",
	}
	if intent.MaxTurns > 0 {
		data["max_turns"] = intent.MaxTurns
	}
	node := graph.AddNodeWithID(exploration, intent.ID, model.NodeIntent, intent.Title, data)
	for _, assetID := range intent.AssetIDs {
		graph.AddAnchor(exploration, node.ID, assetID, "")
	}
	if goalID != "" && exploration.Nodes[goalID] != nil {
		graph.AddEdge(exploration, goalID, node.ID, model.EdgeSpawns)
	}
	if !hasTodo(state.Todo, intent.ID) {
		state.Todo = append(state.Todo, model.TodoItem{
			ID:        "todo-" + intent.ID,
			Text:      intent.Title,
			Status:    model.StatusPending,
			IntentID:  intent.ID,
			DependsOn: append([]string(nil), intent.DependsOn...),
		})
	}
	return intent
}

func resolveDependsOn(state *model.TaskState, deps []string) []string {
	if len(deps) == 0 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, dep := range deps {
		dep = strings.TrimSpace(dep)
		if dep == "" {
			continue
		}
		resolved := dep
		if state.Intents[dep] == nil {
			for _, todo := range state.Todo {
				if todo.ID == dep && todo.IntentID != "" {
					resolved = todo.IntentID
					break
				}
			}
		}
		if state.Intents[resolved] == nil {
			continue
		}
		if seen[resolved] {
			continue
		}
		seen[resolved] = true
		out = append(out, resolved)
	}
	return out
}

func (p *Planner) llmIntents(ctx context.Context, state *model.TaskState, assets *model.AssetGraph, exploration *model.ExplorationGraph, tracker *budget.Tracker, maxNew int, coveredAssets map[string]bool, titles map[string]bool) ([]intentSpec, bool) {
	coverage := graph.Coverage(assets, exploration)
	var assetBriefs []map[string]any
	if assets != nil {
		list := make([]*model.Asset, 0, len(assets.Assets))
		for _, asset := range assets.Assets {
			if asset != nil {
				list = append(list, asset)
			}
		}
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].Type != list[j].Type {
				return list[i].Type < list[j].Type
			}
			if list[i].Key != list[j].Key {
				return list[i].Key < list[j].Key
			}
			return list[i].ID < list[j].ID
		})
		for i, asset := range list {
			if i >= 50 {
				break
			}
			assetBriefs = append(assetBriefs, map[string]any{
				"id": asset.ID, "type": asset.Type, "key": asset.Key, "value": asset.Value,
			})
		}
	}
	var todoBriefs []map[string]any
	for _, item := range state.Todo {
		todoBriefs = append(todoBriefs, map[string]any{"id": item.ID, "text": item.Text, "status": item.Status, "intent_id": item.IntentID})
	}
	remainingTokens := 0
	if tracker != nil {
		remainingTokens = tracker.RemainingTokens()
	}
	contextData := map[string]any{
		"task_id":          state.ID,
		"goal":             state.Goal,
		"description":      state.Description,
		"program":          state.Program,
		"coverage":         coverage,
		"assets":           assetBriefs,
		"todo":             todoBriefs,
		"max_new_intents":  maxNew,
		"remaining_tokens": remainingTokens,
	}
	encoded, _ := json.MarshalIndent(contextData, "", "  ")
	messages := []llm.Message{
		{Role: "system", Content: "You are the planner of a security audit engine. Return only JSON, no prose."},
		{Role: "user", Content: fmt.Sprintf("Review the task state and coverage and propose up to %d new intents that do not duplicate existing work. Worker types: recon, web, api, code, access, mcp, mobile, cloud, general. Return JSON {\"intents\":[{\"title\":\"...\",\"worker_type\":\"...\",\"objective\":\"...\",\"proof_criteria\":\"...\",\"asset_ids\":[\"...\"],\"depends_on\":[\"...\"],\"inputs\":{}}]}.\n\nContext:\n%s", maxNew, encoded)},
	}
	resp, err := p.LLM.Chat(ctx, messages, llm.ChatOptions{MaxTokens: 1200})
	if err != nil {
		return nil, false
	}
	if tracker != nil && resp != nil {
		tracker.AddTaskUsage(estimateTokens(resp), 1)
	}
	if resp == nil {
		return nil, false
	}
	raw, ok := llm.ExtractJSON(resp.Content)
	if !ok {
		return nil, false
	}
	var parsed any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil, false
	}
	var items []any
	switch v := parsed.(type) {
	case map[string]any:
		list, exists := v["intents"]
		if !exists {
			return nil, false
		}
		items, _ = list.([]any)
	case []any:
		items = v
	default:
		return nil, false
	}
	assetIDs := map[string]string{}
	if assets != nil {
		for id, asset := range assets.Assets {
			if asset == nil {
				continue
			}
			assetIDs[id] = id
			assetIDs[strings.ToLower(strings.TrimSpace(asset.Key))] = id
			assetIDs[strings.ToLower(strings.TrimSpace(asset.Value))] = id
		}
	}
	var specs []intentSpec
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		title := strings.TrimSpace(asString(m["title"]))
		if title == "" {
			continue
		}
		titleKey := strings.ToLower(title)
		if titles[titleKey] {
			continue
		}
		spec := intentSpec{
			Title:         title,
			WorkerType:    strings.TrimSpace(firstNonEmpty(asString(m["worker_type"]), asString(m["worker"]), "recon")),
			Objective:     asString(m["objective"]),
			ProofCriteria: asString(m["proof_criteria"]),
			DependsOn:     asStringSlice(m["depends_on"]),
			MaxTurns:      asInt(m["max_turns"]),
		}
		if inputs, ok := m["inputs"].(map[string]any); ok {
			spec.Inputs = cloneMap(inputs)
		}
		validAssets := 0
		for _, rawID := range asStringSlice(m["asset_ids"]) {
			resolved := rawID
			if assets != nil {
				if id, exists := assetIDs[rawID]; exists {
					resolved = id
				} else if id, exists := assetIDs[strings.ToLower(strings.TrimSpace(rawID))]; exists {
					resolved = id
				} else {
					continue
				}
			}
			spec.AssetIDs = append(spec.AssetIDs, resolved)
			validAssets++
		}
		if spec.WorkerType == "" {
			if assets != nil && len(spec.AssetIDs) > 0 {
				if asset := assets.Assets[spec.AssetIDs[0]]; asset != nil {
					spec.WorkerType = WorkerTypeForAsset(asset.Type)
				}
			}
			if spec.WorkerType == "" {
				spec.WorkerType = "recon"
			}
		}
		if len(spec.AssetIDs) > 0 && coveredAssets[spec.AssetIDs[0]] && assetFullyCovered(spec.AssetIDs, coveredAssets) {
			continue
		}
		titles[titleKey] = true
		specs = append(specs, spec)
		if len(specs) >= maxNew {
			break
		}
	}
	return specs, true
}

func assetFullyCovered(ids []string, covered map[string]bool) bool {
	if len(ids) == 0 {
		return false
	}
	for _, id := range ids {
		if !covered[id] {
			return false
		}
	}
	return true
}

func existingIntentIndex(state *model.TaskState) (coveredAssets map[string]bool, typeReviews map[string]bool, titles map[string]bool) {
	coveredAssets = map[string]bool{}
	typeReviews = map[string]bool{}
	titles = map[string]bool{}
	for _, intent := range state.Intents {
		if intent == nil {
			continue
		}
		if intent.Status == model.StatusFailed {
			continue
		}
		titles[strings.ToLower(strings.TrimSpace(intent.Title))] = true
		for _, id := range intent.AssetIDs {
			coveredAssets[id] = true
		}
		if assetID, ok := intent.Inputs["asset_id"].(string); ok && assetID != "" {
			coveredAssets[assetID] = true
		}
		if intent.Inputs != nil {
			if kind, _ := intent.Inputs["kind"].(string); kind == "type_review" {
				if assetType, ok := intent.Inputs["asset_type"].(string); ok {
					typeReviews[assetType] = true
				}
			}
		}
	}
	return coveredAssets, typeReviews, titles
}

func syncTodos(state *model.TaskState) bool {
	changed := false
	seen := map[string]bool{}
	for i := range state.Todo {
		item := &state.Todo[i]
		if item.IntentID == "" {
			continue
		}
		seen[item.IntentID] = true
		if intent := state.Intents[item.IntentID]; intent != nil {
			status := intent.Status
			if status == "" {
				status = model.StatusPending
			}
			if item.Status != status {
				item.Status = status
				changed = true
			}
		}
	}
	ids := make([]string, 0, len(state.Intents))
	for id := range state.Intents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if seen[id] {
			continue
		}
		intent := state.Intents[id]
		if intent == nil {
			continue
		}
		status := intent.Status
		if status == "" {
			status = model.StatusPending
		}
		state.Todo = append(state.Todo, model.TodoItem{
			ID:        "todo-" + intent.ID,
			Text:      intent.Title,
			Status:    status,
			IntentID:  intent.ID,
			DependsOn: append([]string(nil), intent.DependsOn...),
		})
		changed = true
	}
	return changed
}

func hasTodo(todo []model.TodoItem, intentID string) bool {
	for _, item := range todo {
		if item.IntentID == intentID {
			return true
		}
	}
	return false
}

func goalNodes(exploration *model.ExplorationGraph) []*model.Node {
	if exploration == nil {
		return nil
	}
	var goals []*model.Node
	for _, node := range exploration.Nodes {
		if node != nil && node.Type == model.NodeGoal {
			goals = append(goals, node)
		}
	}
	sort.Slice(goals, func(i, j int) bool { return goals[i].ID < goals[j].ID })
	return goals
}

func firstGoalID(exploration *model.ExplorationGraph) string {
	goals := goalNodes(exploration)
	if len(goals) == 0 {
		return ""
	}
	return goals[0].ID
}

func goalProven(node *model.Node) bool {
	if node == nil || node.Data == nil {
		return false
	}
	if proven, ok := node.Data["proven"].(bool); ok && proven {
		return true
	}
	status, _ := node.Data["status"].(string)
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "proven", "verified", "done", "complete", "completed", "closed", "passed":
		return true
	}
	return false
}

func taskDone(state *model.TaskState, exploration *model.ExplorationGraph) bool {
	if state != nil && state.Status == model.StatusDone {
		return true
	}
	goals := goalNodes(exploration)
	if len(goals) == 0 {
		return false
	}
	for _, goal := range goals {
		if !goalProven(goal) {
			return false
		}
	}
	return true
}

func budgetExhausted(tracker *budget.Tracker) bool {
	if tracker == nil {
		return false
	}
	return tracker.Truncated() || tracker.RemainingTokens() <= 0 || tracker.RemainingTurns() <= 0
}

func (p *Planner) trackerFor(state *model.TaskState) *budget.Tracker {
	if p.Budget != nil {
		return p.Budget
	}
	return budget.NewTracker(state.Budget, &state.Usage)
}

func (p *Planner) syncUsage(state *model.TaskState, tracker *budget.Tracker) {
	if state == nil || tracker == nil || tracker.Usage == nil {
		return
	}
	state.Usage = *tracker.Usage
}

func (p *Planner) persist(state *model.TaskState, exploration *model.ExplorationGraph) error {
	if p.Store == nil {
		return nil
	}
	if err := p.Store.SaveExplorationGraph(exploration); err != nil {
		return err
	}
	return p.Store.SaveTaskState(state)
}

func goalNodeID(taskID, title string) string {
	sum := sha256.Sum256([]byte(taskID + "|" + strings.ToLower(strings.TrimSpace(title))))
	return "goal-" + hex.EncodeToString(sum[:6])
}

func estimateTokens(resp *llm.Response) int {
	if resp == nil {
		return 0
	}
	if resp.Usage.TotalTokens > 0 {
		return resp.Usage.TotalTokens
	}
	if total := resp.Usage.PromptTokens + resp.Usage.CompletionTokens; total > 0 {
		return total
	}
	tokens := len(resp.Content)/4 + 1
	for _, call := range resp.ToolCalls {
		tokens += (len(call.Function.Name)+len(call.Function.Arguments))/4 + 2
	}
	if tokens < 1 {
		tokens = 1
	}
	return tokens
}

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func firstString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	return firstString(values...)
}

func asString(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

func asStringSlice(value any) []string {
	switch v := value.(type) {
	case []string:
		return append([]string(nil), v...)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if item == nil {
				continue
			}
			if s := asString(item); strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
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

func asInt(value any) int {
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
	return 0
}
