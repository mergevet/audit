package planner_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mergevet/audit/engine/internal/budget"
	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/llm"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/planner"
	"github.com/mergevet/audit/engine/internal/store"
)

func loadState(t *testing.T, s *store.Store, id string) *model.TaskState {
	t.Helper()
	state, err := s.LoadTaskState(id)
	if err != nil {
		t.Fatal(err)
	}
	state.Program = "acme"
	state.Goal = "Find auth bugs"
	state.Budget = model.BudgetConfig{TaskTokens: 100000, TaskTurns: 50, IntentTokens: 10000, IntentTurns: 10}
	return state
}

func TestEnsureGoalsDeterministicAndIdempotent(t *testing.T) {
	s := store.New(t.TempDir())
	state := loadState(t, s, "task-1")
	exp := graph.NewExplorationGraph("task-1", "acme")
	p := planner.New(s, nil, nil)
	created, err := p.EnsureGoals(context.Background(), state, graph.NewAssetGraph("acme"), exp)
	if err != nil {
		t.Fatal(err)
	}
	if created != 1 {
		t.Fatalf("expected 1 goal, got %d", created)
	}
	goals := 0
	for _, node := range exp.Nodes {
		if node.Type == model.NodeGoal {
			goals++
			if node.Data["status"] != "open" || node.Title != "Find auth bugs" {
				t.Fatalf("unexpected goal node: %+v", node)
			}
		}
	}
	if goals != 1 {
		t.Fatalf("expected 1 goal node, got %d", goals)
	}
	created, err = p.EnsureGoals(context.Background(), state, graph.NewAssetGraph("acme"), exp)
	if err != nil || created != 0 {
		t.Fatalf("expected idempotent EnsureGoals, created=%d err=%v", created, err)
	}
	stored, err := s.LoadExplorationGraph("task-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(stored.Nodes) != 1 {
		t.Fatalf("expected persisted goal node, got %+v", stored.Nodes)
	}
}

func TestTickDeterministicCreatesIntentsAndRespectsCoverage(t *testing.T) {
	s := store.New(t.TempDir())
	state := loadState(t, s, "task-1")
	assets := graph.NewAssetGraph("acme")
	root := graph.UpsertAsset(assets, model.AssetRootDomain, "", "acme.test", nil)
	endpoint := graph.UpsertAsset(assets, model.AssetEndpoint, "", "https://acme.test/login", nil)
	repo := graph.UpsertAsset(assets, model.AssetRepo, "", "github.com/acme/app", nil)
	role := graph.UpsertAsset(assets, model.AssetRole, "", "admin", nil)
	mcp := graph.UpsertAsset(assets, model.AssetMCPServer, "", "mcp.acme.test", nil)
	mobile := graph.UpsertAsset(assets, model.AssetMobileApp, "", "com.acme.app", nil)
	exp := graph.NewExplorationGraph("task-1", "acme")
	p := planner.New(s, nil, nil)
	p.MaxIntentsPerTick = 10
	if _, err := p.EnsureGoals(context.Background(), state, assets, exp); err != nil {
		t.Fatal(err)
	}
	created, done, err := p.Tick(context.Background(), state, assets, exp)
	if err != nil {
		t.Fatal(err)
	}
	if created != 6 || done {
		t.Fatalf("expected 6 intents and not done, got created=%d done=%v", created, done)
	}
	wantTypes := map[string]string{
		root.ID:     "recon",
		endpoint.ID: "web",
		repo.ID:     "code",
		role.ID:     "access",
		mcp.ID:      "mcp",
		mobile.ID:   "mobile",
	}
	intentByAsset := map[string]*model.Intent{}
	for _, intent := range state.Intents {
		if intent.Status != model.StatusPending || intent.GoalID == "" {
			t.Fatalf("unexpected intent: %+v", intent)
		}
		if len(intent.AssetIDs) != 1 {
			t.Fatalf("expected one asset per deterministic intent, got %+v", intent.AssetIDs)
		}
		intentByAsset[intent.AssetIDs[0]] = intent
		node := exp.Nodes[intent.ID]
		if node == nil || node.Type != model.NodeIntent {
			t.Fatalf("missing intent node for %s", intent.ID)
		}
	}
	for assetID, wantType := range wantTypes {
		intent := intentByAsset[assetID]
		if intent == nil {
			t.Fatalf("missing intent for asset %s", assetID)
		}
		if intent.WorkerType != wantType {
			t.Fatalf("asset %s: expected worker %q, got %q", assetID, wantType, intent.WorkerType)
		}
	}
	if len(state.Todo) != 6 {
		t.Fatalf("expected 6 todo items, got %d", len(state.Todo))
	}
	anchors := 0
	for _, anchor := range exp.Anchors {
		if exp.Nodes[anchor.NodeID] != nil && exp.Nodes[anchor.NodeID].Type == model.NodeIntent {
			anchors++
		}
	}
	if anchors != 6 {
		t.Fatalf("expected 6 intent anchors, got %d", anchors)
	}
	spawns := 0
	for _, edge := range exp.Edges {
		if edge.Type == model.EdgeSpawns {
			spawns++
		}
	}
	if spawns != 6 {
		t.Fatalf("expected 6 spawns edges, got %d", spawns)
	}

	// Second tick must not duplicate work.
	created, done, err = p.Tick(context.Background(), state, assets, exp)
	if err != nil {
		t.Fatal(err)
	}
	if created != 0 || done {
		t.Fatalf("expected no duplicate intents, created=%d done=%v", created, done)
	}

	// Marking the goal proven makes the planner done.
	for _, node := range exp.Nodes {
		if node.Type == model.NodeGoal {
			node.Data["status"] = "proven"
		}
	}
	created, done, err = p.Tick(context.Background(), state, assets, exp)
	if err != nil {
		t.Fatal(err)
	}
	if created != 0 || !done {
		t.Fatalf("expected done after goal proven, created=%d done=%v", created, done)
	}
}

func TestTickTypeReviewForAnchoredAssetWithoutIntent(t *testing.T) {
	s := store.New(t.TempDir())
	state := loadState(t, s, "task-1")
	assets := graph.NewAssetGraph("acme")
	root := graph.UpsertAsset(assets, model.AssetRootDomain, "", "acme.test", nil)
	exp := graph.NewExplorationGraph("task-1", "acme")
	fact := graph.AddNode(exp, model.NodeFact, "Scope", map[string]any{"text": "acme.test"})
	graph.AddAnchor(exp, fact.ID, root.ID, "")
	p := planner.New(s, nil, nil)
	if _, err := p.EnsureGoals(context.Background(), state, assets, exp); err != nil {
		t.Fatal(err)
	}
	created, _, err := p.Tick(context.Background(), state, assets, exp)
	if err != nil {
		t.Fatal(err)
	}
	if created != 1 {
		t.Fatalf("expected type review intent, got %d", created)
	}
	for _, intent := range state.Intents {
		if intent.Inputs["kind"] != "type_review" || intent.Inputs["asset_type"] != model.AssetRootDomain {
			t.Fatalf("unexpected type review intent: %+v", intent)
		}
		if intent.WorkerType != "recon" || len(intent.AssetIDs) != 1 || intent.AssetIDs[0] != root.ID {
			t.Fatalf("unexpected type review mapping: %+v", intent)
		}
	}
}

func TestTickBudgetExhaustion(t *testing.T) {
	s := store.New(t.TempDir())
	state := loadState(t, s, "task-1")
	state.Budget = model.BudgetConfig{TaskTokens: 100, TaskTurns: 5, IntentTokens: 50, IntentTurns: 2, WrapUpReserveTokens: 10}
	state.Usage = model.BudgetUsage{Tokens: 120, Turns: 1}
	assets := graph.NewAssetGraph("acme")
	graph.UpsertAsset(assets, model.AssetEndpoint, "", "https://acme.test", nil)
	exp := graph.NewExplorationGraph("task-1", "acme")
	p := planner.New(s, nil, nil)
	if _, err := p.EnsureGoals(context.Background(), state, assets, exp); err != nil {
		t.Fatal(err)
	}
	created, done, err := p.Tick(context.Background(), state, assets, exp)
	if err != nil {
		t.Fatal(err)
	}
	if created != 0 || !done {
		t.Fatalf("expected done with no intents on exhausted budget, created=%d done=%v", created, done)
	}
	// A tracker bound externally is respected too.
	state.Usage = model.BudgetUsage{}
	tracker := budget.NewTracker(state.Budget, &state.Usage)
	tracker.AddTaskUsage(95, 1)
	p2 := planner.New(s, nil, tracker)
	created, done, err = p2.Tick(context.Background(), state, assets, exp)
	if err != nil {
		t.Fatal(err)
	}
	if created != 0 || done {
		t.Fatalf("expected no intent creation inside wrap-up, created=%d done=%v", created, done)
	}
}

func TestTickWithLLMCreatesIntentsAndAccountsUsage(t *testing.T) {
	var calls int
	var requestBody map[string]any
	var endpointID string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_ = json.NewDecoder(r.Body).Decode(&requestBody)
		content := `{"intents":[{"title":"Test login with LLM","worker_type":"api","objective":"probe login","proof_criteria":"finding","asset_ids":["` + endpointID + `"],"depends_on":["intent-existing"],"inputs":{"custom":true}}]}`
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"prompt_tokens": 20, "completion_tokens": 5, "total_tokens": 25},
		})
	}))
	defer server.Close()
	client, err := llm.NewClient(llm.Config{Profiles: []llm.Profile{{Name: "p", BaseURL: server.URL, Model: "m"}}}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(t.TempDir())
	state := loadState(t, s, "task-1")
	assets := graph.NewAssetGraph("acme")
	endpoint := graph.UpsertAsset(assets, model.AssetEndpoint, "", "https://acme.test/login", nil)
	endpointID = endpoint.ID
	exp := graph.NewExplorationGraph("task-1", "acme")
	existing := &model.Intent{ID: "intent-existing", TaskID: "task-1", Title: "Existing work", WorkerType: "recon", Status: model.StatusPending}
	state.Intents["intent-existing"] = existing
	goal := graph.AddNode(exp, model.NodeGoal, "Find auth bugs", map[string]any{"status": "open"})
	tracker := budget.NewTracker(state.Budget, &state.Usage)
	p := planner.New(s, client, tracker)
	p.MaxIntentsPerTick = 3
	created, done, err := p.Tick(context.Background(), state, assets, exp)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || created != 1 || done {
		t.Fatalf("expected 1 LLM intent, calls=%d created=%d done=%v", calls, created, done)
	}
	var createdIntent *model.Intent
	for id, intent := range state.Intents {
		if id != "intent-existing" {
			createdIntent = intent
		}
	}
	if createdIntent == nil {
		t.Fatal("missing created intent")
	}
	if createdIntent.WorkerType != "api" || createdIntent.Title != "Test login with LLM" {
		t.Fatalf("unexpected intent: %+v", createdIntent)
	}
	if len(createdIntent.AssetIDs) != 1 || createdIntent.AssetIDs[0] != endpoint.ID {
		t.Fatalf("expected asset id resolution, got %+v", createdIntent.AssetIDs)
	}
	if len(createdIntent.DependsOn) != 1 || createdIntent.DependsOn[0] != "intent-existing" {
		t.Fatalf("expected dependency preserved, got %+v", createdIntent.DependsOn)
	}
	if createdIntent.Inputs["custom"] != true {
		t.Fatalf("expected inputs preserved, got %+v", createdIntent.Inputs)
	}
	if createdIntent.GoalID != goal.ID {
		t.Fatalf("expected goal link %s, got %s", goal.ID, createdIntent.GoalID)
	}
	if state.Usage.Tokens < 25 || state.Usage.Turns < 1 {
		t.Fatalf("expected planner usage accounted, got %+v", state.Usage)
	}
	todoFound := false
	for _, item := range state.Todo {
		if item.IntentID == createdIntent.ID {
			todoFound = true
			if len(item.DependsOn) != 1 || item.DependsOn[0] != "intent-existing" {
				t.Fatalf("todo lost dependency: %+v", item)
			}
		}
	}
	if !todoFound {
		t.Fatalf("missing todo item for created intent")
	}
}

func TestEnsureGoalsFromLLMJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content := "```json\n{\"goals\":[{\"title\":\"Goal A\",\"description\":\"desc A\",\"proof_criteria\":\"proof A\"},{\"title\":\"Goal B\"}]}\n```"
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"total_tokens": 12},
		})
	}))
	defer server.Close()
	client, err := llm.NewClient(llm.Config{Profiles: []llm.Profile{{Name: "p", BaseURL: server.URL, Model: "m"}}}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(t.TempDir())
	state := loadState(t, s, "task-1")
	exp := graph.NewExplorationGraph("task-1", "acme")
	p := planner.New(s, client, nil)
	created, err := p.EnsureGoals(context.Background(), state, graph.NewAssetGraph("acme"), exp)
	if err != nil {
		t.Fatal(err)
	}
	if created != 2 {
		t.Fatalf("expected 2 goals from LLM, got %d", created)
	}
	exp2 := graph.NewExplorationGraph("task-1", "acme")
	for _, node := range exp.Nodes {
		if node.Type == model.NodeGoal {
			exp2.Nodes[node.ID] = node
		}
	}
	titles := []string{}
	for _, node := range exp2.Nodes {
		if strings.TrimSpace(node.Title) != "" {
			titles = append(titles, node.Title)
		}
	}
	if len(titles) != 2 {
		t.Fatalf("unexpected goals: %v", titles)
	}
	if state.Usage.Tokens != 12 {
		t.Fatalf("expected usage recorded, got %+v", state.Usage)
	}
}
