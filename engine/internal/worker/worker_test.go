package worker_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/llm"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
	"github.com/mergevet/audit/engine/internal/tools"
	"github.com/mergevet/audit/engine/internal/traces"
	"github.com/mergevet/audit/engine/internal/worker"
)

func newTaskState(t *testing.T, s *store.Store) *model.TaskState {
	t.Helper()
	state, err := s.LoadTaskState("task-1")
	if err != nil {
		t.Fatal(err)
	}
	state.Program = "acme"
	state.Goal = "Find auth bugs"
	state.Budget = model.BudgetConfig{TaskTokens: 10000, TaskTurns: 20, IntentTokens: 5000, IntentTurns: 10}
	return state
}

func newAssets(t *testing.T, s *store.Store) *model.AssetGraph {
	t.Helper()
	assets := graph.NewAssetGraph("acme")
	graph.UpsertAsset(assets, model.AssetEndpoint, "", "https://acme.test/login", nil)
	if err := s.SaveAssetGraph(assets); err != nil {
		t.Fatal(err)
	}
	return assets
}

func TestClaimNextHonorsDependenciesAndControl(t *testing.T) {
	s := store.New(t.TempDir())
	state := newTaskState(t, s)
	base := time.Now().UTC()
	state.Intents["a"] = &model.Intent{ID: "a", TaskID: "task-1", Title: "A", WorkerType: "recon", Status: model.StatusPending, CreatedAt: base}
	state.Intents["b"] = &model.Intent{ID: "b", TaskID: "task-1", Title: "B", WorkerType: "web", Status: model.StatusPending, DependsOn: []string{"a"}, CreatedAt: base.Add(time.Second)}
	state.Todo = []model.TodoItem{
		{ID: "todo-a", Text: "A", Status: model.StatusPending, IntentID: "a"},
		{ID: "todo-b", Text: "B", Status: model.StatusPending, IntentID: "b", DependsOn: []string{"a"}},
	}
	if err := s.SaveTaskState(state); err != nil {
		t.Fatal(err)
	}
	w1 := worker.New("w1", s, nil, nil, nil)
	w2 := worker.New("w2", s, nil, nil, nil)

	claimed := w1.ClaimNext(state)
	if claimed == nil || claimed.ID != "a" {
		t.Fatalf("expected intent a, got %+v", claimed)
	}
	if claimed.Status != model.StatusClaimed || claimed.ClaimedBy != "w1" || claimed.Attempts != 1 || claimed.LeaseUntil == nil {
		t.Fatalf("unexpected claim fields: %+v", claimed)
	}
	if got := w2.ClaimNext(state); got != nil {
		t.Fatalf("expected b blocked by dependency, got %+v", got)
	}
	claimed.Status = model.StatusDone
	got := w2.ClaimNext(state)
	if got == nil || got.ID != "b" || got.ClaimedBy != "w2" {
		t.Fatalf("expected b after dependency done, got %+v", got)
	}
	state.Control.Paused = true
	state.Intents["c"] = &model.Intent{ID: "c", Title: "C", Status: model.StatusPending}
	if got := w1.ClaimNext(state); got != nil {
		t.Fatalf("expected no claims while paused, got %+v", got)
	}
	reloaded, err := s.LoadTaskState("task-1")
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Intents["a"] == nil || reloaded.Intents["a"].Status != model.StatusDone {
		t.Fatalf("expected state persisted, got %+v", reloaded.Intents["a"])
	}
}

func TestScriptedIntentUsesStepsAndWritesFindingsFactsTraces(t *testing.T) {
	s := store.New(t.TempDir())
	state := newTaskState(t, s)
	assets := newAssets(t, s)
	endpoint := assets.Assets[firstAssetID(assets)]
	if endpoint == nil {
		t.Fatal("missing endpoint asset")
	}
	exp := graph.NewExplorationGraph("task-1", "acme")
	goal := graph.AddNode(exp, model.NodeGoal, "Find auth bugs", map[string]any{"status": "open"})
	intent := &model.Intent{
		ID: "intent-1", TaskID: "task-1", GoalID: goal.ID, Title: "Test login", WorkerType: "web",
		AssetIDs: []string{endpoint.ID}, Status: model.StatusPending,
		Inputs: map[string]any{
			"steps": []any{
				map[string]any{"tool": "report_finding", "input": map[string]any{
					"title": "Login bypass", "severity": "high", "asset_id": endpoint.ID, "intent_id": "intent-1",
				}},
				map[string]any{"tool": "record_fact", "input": map[string]any{
					"title": "Login response", "text": "GET /login returned 200", "asset_id": endpoint.ID,
				}},
				map[string]any{"tool": "prove_goal", "input": map[string]any{"goal_id": goal.ID}},
			},
		},
	}
	state.Intents[intent.ID] = intent
	state.Todo = []model.TodoItem{{ID: "todo-intent-1", Text: intent.Title, Status: model.StatusPending, IntentID: intent.ID}}
	graph.AddNodeWithID(exp, intent.ID, model.NodeIntent, intent.Title, map[string]any{"status": model.StatusPending})
	graph.AddAnchor(exp, intent.ID, endpoint.ID, "")
	if err := s.SaveTaskState(state); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveExplorationGraph(exp); err != nil {
		t.Fatal(err)
	}

	w := worker.New("worker-1", s, nil, tools.NewRegistry(), nil)
	if err := w.RunIntent(context.Background(), state, assets, exp, intent); err != nil {
		t.Fatal(err)
	}
	if intent.Status != model.StatusDone || intent.ClaimedBy != "" || intent.LeaseUntil != nil {
		t.Fatalf("unexpected final intent: %+v", intent)
	}
	if intent.Result["reason"] != "done" || intent.Result["mode"] != "scripted" {
		t.Fatalf("unexpected result: %+v", intent.Result)
	}
	if state.Findings["finding-missing"] != nil || len(state.Findings) != 1 {
		t.Fatalf("expected one finding mirrored into state, got %+v", state.Findings)
	}
	if len(exp.Nodes) < 5 {
		t.Fatalf("expected goal, intent, finding, fact and outcome nodes, got %d", len(exp.Nodes))
	}
	if state.Todo[0].Status != model.StatusDone {
		t.Fatalf("expected todo done, got %+v", state.Todo[0])
	}
	persisted, err := s.LoadTaskState("task-1")
	if err != nil {
		t.Fatal(err)
	}
	if persisted.Intents["intent-1"] == nil || persisted.Intents["intent-1"].Status != model.StatusDone || len(persisted.Findings) != 1 {
		t.Fatalf("unexpected persisted state: intents=%+v findings=%d", persisted.Intents, len(persisted.Findings))
	}
	entries, err := traces.Read(s, "task-1", "worker-1")
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, entry := range entries {
		kinds[entry.Kind]++
		if entry.IntentID != intent.ID {
			t.Fatalf("trace missing intent id: %+v", entry)
		}
	}
	if kinds["tool"] != 3 || kinds["intent_done"] != 1 {
		t.Fatalf("unexpected trace kinds: %+v", kinds)
	}
	hits, err := traces.SearchTraces(s, "task-1", "Login bypass", 5)
	if err != nil || len(hits) == 0 {
		t.Fatalf("expected trace search hits, hits=%v err=%v", hits, err)
	}
}

func firstAssetID(assets *model.AssetGraph) string {
	for id := range assets.Assets {
		return id
	}
	return ""
}

func TestScriptedDefaultStepAndToolError(t *testing.T) {
	s := store.New(t.TempDir())
	state := newTaskState(t, s)
	assets := newAssets(t, s)
	exp := graph.NewExplorationGraph("task-1", "acme")
	intent := &model.Intent{ID: "intent-default", TaskID: "task-1", Title: "Default", WorkerType: "recon", Status: model.StatusPending}
	state.Intents[intent.ID] = intent
	if err := s.SaveTaskState(state); err != nil {
		t.Fatal(err)
	}
	w := worker.New("w", s, nil, tools.NewRegistry(), nil)
	if err := w.RunIntent(context.Background(), state, assets, exp, intent); err != nil {
		t.Fatal(err)
	}
	if intent.Status != model.StatusDone {
		t.Fatalf("default step should succeed, got %+v", intent)
	}
	steps, _ := intent.Result["steps"].([]any)
	if len(steps) != 1 || steps[0].(map[string]any)["tool"] != "graph_overview" {
		t.Fatalf("expected default graph_overview step, got %+v", intent.Result["steps"])
	}

	failIntent := &model.Intent{
		ID: "intent-fail", TaskID: "task-1", Title: "Fail", WorkerType: "web", Status: model.StatusPending,
		Inputs: map[string]any{"steps": []any{map[string]any{"tool": "nope", "input": map[string]any{}}}},
	}
	state.Intents[failIntent.ID] = failIntent
	err := w.RunIntent(context.Background(), state, assets, exp, failIntent)
	if err == nil {
		t.Fatal("expected tool error")
	}
	if failIntent.Status != model.StatusFailed || failIntent.Result["reason"] != "tool_error" || failIntent.ClaimedBy != "" {
		t.Fatalf("unexpected failed intent: %+v", failIntent)
	}
}

func TestWorkerStopsOnBudgetMaxTurnsControlAndContext(t *testing.T) {
	s := store.New(t.TempDir())
	assets := newAssets(t, s)
	reg := tools.NewRegistry()
	var calls int32
	if err := reg.RegisterFunc("fake_tool", "fake", nil, func(ctx context.Context, env *tools.Env, input map[string]any) (any, error) {
		atomic.AddInt32(&calls, 1)
		return map[string]any{"ok": true}, nil
	}); err != nil {
		t.Fatal(err)
	}
	twoSteps := []any{
		map[string]any{"tool": "fake_tool", "input": map[string]any{}},
		map[string]any{"tool": "fake_tool", "input": map[string]any{}},
	}

	// Max turns stops before the second step.
	state := newTaskState(t, s)
	exp := graph.NewExplorationGraph("task-1", "acme")
	intent := &model.Intent{ID: "max-turns", TaskID: "task-1", Title: "Max", Status: model.StatusPending, Inputs: map[string]any{"steps": twoSteps}}
	state.Intents[intent.ID] = intent
	w := worker.New("w", s, nil, reg, nil)
	w.MaxTurns = 1
	if err := w.RunIntent(context.Background(), state, assets, exp, intent); err != nil {
		t.Fatal(err)
	}
	if intent.Status != model.StatusFailed || intent.Result["reason"] != "max_turns" {
		t.Fatalf("expected max_turns failure, got %+v", intent)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("expected one tool call, got %d", calls)
	}

	// Intent turn budget stops the loop.
	state2 := newTaskState(t, s)
	state2.Budget.IntentTurns = 1
	exp2 := graph.NewExplorationGraph("task-1", "acme")
	intent2 := &model.Intent{ID: "intent-budget", TaskID: "task-1", Title: "Budget", Status: model.StatusPending, MaxTurns: 5, Inputs: map[string]any{"steps": twoSteps}}
	state2.Intents[intent2.ID] = intent2
	w2 := worker.New("w2", s, nil, reg, nil)
	if err := w2.RunIntent(context.Background(), state2, assets, exp2, intent2); err != nil {
		t.Fatal(err)
	}
	if intent2.Status != model.StatusFailed || intent2.Result["reason"] != "intent_budget" {
		t.Fatalf("expected intent_budget failure, got %+v", intent2)
	}

	// Task budget exhaustion stops before any tool call.
	state3 := newTaskState(t, s)
	state3.Budget.TaskTokens = 10
	state3.Usage = model.BudgetUsage{Tokens: 10}
	exp3 := graph.NewExplorationGraph("task-1", "acme")
	atomic.StoreInt32(&calls, 0)
	intent3 := &model.Intent{ID: "task-budget", TaskID: "task-1", Title: "TaskBudget", Status: model.StatusPending, Inputs: map[string]any{"steps": twoSteps}}
	state3.Intents[intent3.ID] = intent3
	w3 := worker.New("w3", s, nil, reg, nil)
	if err := w3.RunIntent(context.Background(), state3, assets, exp3, intent3); err != nil {
		t.Fatal(err)
	}
	if intent3.Status != model.StatusFailed || intent3.Result["reason"] != "task_budget" || atomic.LoadInt32(&calls) != 0 {
		t.Fatalf("expected task_budget failure without tool calls, intent=%+v calls=%d", intent3, calls)
	}

	// Control cancellation stops before running.
	state4 := newTaskState(t, s)
	state4.Control.Panicked = true
	exp4 := graph.NewExplorationGraph("task-1", "acme")
	intent4 := &model.Intent{ID: "control", TaskID: "task-1", Title: "Control", Status: model.StatusPending, Inputs: map[string]any{"steps": twoSteps}}
	state4.Intents[intent4.ID] = intent4
	w4 := worker.New("w4", s, nil, reg, nil)
	if err := w4.RunIntent(context.Background(), state4, assets, exp4, intent4); err != nil {
		t.Fatal(err)
	}
	if intent4.Status != model.StatusFailed || intent4.Result["reason"] != "control_panicked" {
		t.Fatalf("expected control_panicked, got %+v", intent4)
	}

	// Context cancellation stops cleanly.
	state5 := newTaskState(t, s)
	exp5 := graph.NewExplorationGraph("task-1", "acme")
	intent5 := &model.Intent{ID: "ctx", TaskID: "task-1", Title: "Ctx", Status: model.StatusPending, Inputs: map[string]any{"steps": twoSteps}}
	state5.Intents[intent5.ID] = intent5
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w5 := worker.New("w5", s, nil, reg, nil)
	if err := w5.RunIntent(ctx, state5, assets, exp5, intent5); err != nil {
		t.Fatal(err)
	}
	if intent5.Status != model.StatusFailed || intent5.Result["reason"] != "context_canceled" {
		t.Fatalf("expected context_canceled, got %+v", intent5)
	}
}

func TestWorkerLLMToolLoopAndError(t *testing.T) {
	var requests int32
	var secondRequest map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&requests, 1)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if n == 2 {
			secondRequest = body
		}
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role": "assistant", "content": "",
						"tool_calls": []any{map[string]any{
							"id": "call_1", "type": "function",
							"function": map[string]any{"name": "probe", "arguments": `{"target":"/login"}`},
						}},
					},
					"finish_reason": "tool_calls",
				}},
				"usage": map[string]any{"prompt_tokens": 6, "completion_tokens": 4, "total_tokens": 10},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"message":       map[string]any{"role": "assistant", "content": "all done"},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{"total_tokens": 7},
		})
	}))
	defer server.Close()
	client, err := llm.NewClient(llm.Config{Profiles: []llm.Profile{{Name: "p", BaseURL: server.URL, Model: "m"}}}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	reg := tools.NewRegistry()
	var probeInput map[string]any
	if err := reg.RegisterFunc("probe", "probe endpoint", nil, func(ctx context.Context, env *tools.Env, input map[string]any) (any, error) {
		probeInput = input
		return map[string]any{"status": 200, "note": "reachable"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	s := store.New(t.TempDir())
	state := newTaskState(t, s)
	assets := newAssets(t, s)
	exp := graph.NewExplorationGraph("task-1", "acme")
	intent := &model.Intent{ID: "intent-llm", TaskID: "task-1", Title: "LLM loop", WorkerType: "web", Status: model.StatusPending}
	state.Intents[intent.ID] = intent
	if err := s.SaveTaskState(state); err != nil {
		t.Fatal(err)
	}
	w := worker.New("worker-llm", s, client, reg, nil)
	if err := w.RunIntent(context.Background(), state, assets, exp, intent); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&requests) != 2 {
		t.Fatalf("expected 2 LLM requests, got %d", requests)
	}
	if probeInput["target"] != "/login" {
		t.Fatalf("unexpected probe input: %+v", probeInput)
	}
	if intent.Status != model.StatusDone || intent.Result["response"] != "all done" {
		t.Fatalf("unexpected intent result: %+v", intent)
	}
	if intent.Result["turns"] != 2 || intent.Result["tokens"] != 17 {
		t.Fatalf("unexpected turns/tokens: %+v", intent.Result)
	}
	if state.Usage.Tokens != 17 || state.Usage.PerIntent[intent.ID].Tokens != 17 {
		t.Fatalf("unexpected usage accounting: %+v", state.Usage)
	}
	// Second request must include tool defs and the tool result message.
	if _, ok := secondRequest["tools"].([]any); !ok {
		t.Fatalf("expected tools in LLM request: %+v", secondRequest)
	}
	messages, _ := secondRequest["messages"].([]any)
	foundToolResult := false
	for _, raw := range messages {
		msg, _ := raw.(map[string]any)
		if msg["role"] == "tool" {
			foundToolResult = true
			if msg["tool_call_id"] != "call_1" || !strings.Contains(msg["content"].(string), "reachable") {
				t.Fatalf("unexpected tool result message: %+v", msg)
			}
		}
	}
	if !foundToolResult {
		t.Fatalf("missing tool result in messages: %+v", messages)
	}
	entries, err := traces.Read(s, "task-1", "worker-llm")
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, entry := range entries {
		kinds[entry.Kind]++
	}
	if kinds["llm_response"] != 2 || kinds["tool"] != 1 || kinds["intent_done"] != 1 {
		t.Fatalf("unexpected trace kinds: %+v", kinds)
	}

	// LLM failure marks the intent failed and returns an error.
	failServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer failServer.Close()
	failClient, err := llm.NewClient(llm.Config{Profiles: []llm.Profile{{Name: "p", BaseURL: failServer.URL, Model: "m"}}}, failServer.Client())
	if err != nil {
		t.Fatal(err)
	}
	failIntent := &model.Intent{ID: "intent-fail-llm", TaskID: "task-1", Title: "Fail LLM", Status: model.StatusPending}
	state.Intents[failIntent.ID] = failIntent
	wFail := worker.New("worker-fail", s, failClient, tools.NewRegistry(), nil)
	err = wFail.RunIntent(context.Background(), state, assets, graph.NewExplorationGraph("task-1", "acme"), failIntent)
	if err == nil || !errors.Is(err, err) {
		t.Fatalf("expected LLM error, got %v", err)
	}
	if failIntent.Status != model.StatusFailed || failIntent.Result["reason"] != "llm_error" || failIntent.ClaimedBy != "" {
		t.Fatalf("unexpected failed LLM intent: %+v", failIntent)
	}
}

func TestWorkerJSONContentFallbackToolCall(t *testing.T) {
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&requests, 1)
		var content string
		if n == 1 {
			content = `{"tool":"probe","arguments":{"value":42}}`
		} else {
			content = "done via fallback"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": content}}},
		})
	}))
	defer server.Close()
	client, err := llm.NewClient(llm.Config{Profiles: []llm.Profile{{Name: "p", BaseURL: server.URL, Model: "m"}}}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	reg := tools.NewRegistry()
	called := false
	if err := reg.RegisterFunc("probe", "probe", nil, func(ctx context.Context, env *tools.Env, input map[string]any) (any, error) {
		called = true
		return map[string]any{"ok": input["value"] == float64(42)}, nil
	}); err != nil {
		t.Fatal(err)
	}
	s := store.New(t.TempDir())
	state := newTaskState(t, s)
	assets := newAssets(t, s)
	intent := &model.Intent{ID: "intent-fallback", TaskID: "task-1", Title: "Fallback", Status: model.StatusPending}
	state.Intents[intent.ID] = intent
	w := worker.New("w-fallback", s, client, reg, nil)
	if err := w.RunIntent(context.Background(), state, assets, graph.NewExplorationGraph("task-1", "acme"), intent); err != nil {
		t.Fatal(err)
	}
	if !called || intent.Status != model.StatusDone || intent.Result["response"] != "done via fallback" {
		t.Fatalf("fallback tool loop failed: called=%v intent=%+v", called, intent)
	}
}
