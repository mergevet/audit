package tools_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
	"github.com/mergevet/audit/engine/internal/tools"
	"github.com/mergevet/audit/engine/internal/traces"
)

func setupEnv(t *testing.T) (*store.Store, *tools.Env, *model.AssetGraph, *model.ExplorationGraph) {
	t.Helper()
	s := store.New(t.TempDir())
	state := &model.TaskState{ID: "task-1", Program: "acme", Goal: "Find auth bugs", Status: model.StatusPending}
	if err := s.SaveTaskState(state); err != nil {
		t.Fatal(err)
	}
	assets := graph.NewAssetGraph("acme")
	graph.UpsertAsset(assets, model.AssetRootDomain, "", "acme.test", nil)
	graph.UpsertAsset(assets, model.AssetEndpoint, "", "https://acme.test/login", map[string]any{"method": "GET"})
	if err := s.SaveAssetGraph(assets); err != nil {
		t.Fatal(err)
	}
	exploration := graph.NewExplorationGraph("task-1", "acme")
	goal := graph.AddNode(exploration, model.NodeGoal, "Find auth bugs", map[string]any{"status": "open"})
	_ = goal
	if err := s.SaveExplorationGraph(exploration); err != nil {
		t.Fatal(err)
	}
	env := &tools.Env{Store: s, Program: "acme", TaskID: "task-1", WorkerID: "w1"}
	return s, env, assets, exploration
}

func TestRegistryListAndRun(t *testing.T) {
	reg := tools.NewRegistry()
	list := reg.List()
	if len(list) < 10 {
		t.Fatalf("expected built-in tools, got %d", len(list))
	}
	names := reg.Names()
	joined := strings.Join(names, ",")
	for _, want := range []string{"graph_overview", "list_assets", "record_fact", "add_hint", "report_finding", "add_intent", "prove_goal", "search_traces", "node_detail", "audit_cli", "http_request", "read_file"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing built-in tool %q in %s", want, joined)
		}
	}
	defs := reg.Definitions()
	if len(defs) != len(list) || defs[0].Type != "function" || defs[0].Function.Name == "" {
		t.Fatalf("bad definitions: %+v", defs)
	}
	if _, err := reg.Run(context.Background(), &tools.Env{}, "does_not_exist", nil); err == nil {
		t.Fatal("expected unknown tool error")
	}
	if err := reg.RegisterFunc("echo", "echo input", nil, func(ctx context.Context, env *tools.Env, input map[string]any) (any, error) {
		return map[string]any{"echo": input["value"]}, nil
	}); err != nil {
		t.Fatal(err)
	}
	out, err := reg.Run(context.Background(), &tools.Env{}, "echo", map[string]any{"value": "hi"})
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["echo"] != "hi" {
		t.Fatalf("unexpected output: %+v", out)
	}
	if err := reg.RegisterFunc("boom", "panics", nil, func(ctx context.Context, env *tools.Env, input map[string]any) (any, error) {
		panic("kaboom")
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Run(context.Background(), &tools.Env{}, "boom", nil); err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("expected panic recovery error, got %v", err)
	}
	if err := reg.RegisterFunc("badjson", "non serializable", nil, func(ctx context.Context, env *tools.Env, input map[string]any) (any, error) {
		return func() {}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Run(context.Background(), &tools.Env{}, "badjson", nil); err == nil {
		t.Fatal("expected non-JSON output error")
	}
}

func TestGraphAndReportBuiltins(t *testing.T) {
	s, env, _, _ := setupEnv(t)
	reg := tools.NewRegistry()
	ctx := context.Background()

	overviewOut, err := reg.Run(ctx, env, "graph_overview", nil)
	if err != nil {
		t.Fatal(err)
	}
	overview := overviewOut.(map[string]any)
	if overview["task_id"] != "task-1" || overview["program"] != "acme" {
		t.Fatalf("unexpected overview: %+v", overview)
	}

	assetsOut, err := reg.Run(ctx, env, "list_assets", map[string]any{"type": model.AssetEndpoint, "query": "login"})
	if err != nil {
		t.Fatal(err)
	}
	assetsMap := assetsOut.(map[string]any)
	if assetsMap["count"].(int) != 1 {
		t.Fatalf("expected 1 endpoint asset, got %+v", assetsMap)
	}
	assetID := assetsMap["assets"].([]map[string]any)[0]["id"].(string)

	factOut, err := reg.Run(ctx, env, "record_fact", map[string]any{
		"title": "Login returns 200", "text": "GET /login -> 200", "asset_id": assetID, "source": "http",
	})
	if err != nil {
		t.Fatal(err)
	}
	factNode := factOut.(map[string]any)["fact"].(*model.Node)
	if factNode.Type != model.NodeFact {
		t.Fatalf("unexpected fact node: %+v", factNode)
	}
	detailOut, err := reg.Run(ctx, env, "node_detail", map[string]any{"id": factNode.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(detailOut.(map[string]any)["anchors"].([]model.Anchor)) != 1 {
		t.Fatalf("expected fact anchor, got %+v", detailOut)
	}

	hintOut, err := reg.Run(ctx, env, "add_hint", map[string]any{"text": "Check IDOR on /api/users", "asset_id": assetID})
	if err != nil {
		t.Fatal(err)
	}
	hintNode := hintOut.(map[string]any)["hint"].(*model.Node)
	if hintNode.Type != model.NodeHint {
		t.Fatalf("unexpected hint: %+v", hintNode)
	}

	findingOut, err := reg.Run(ctx, env, "report_finding", map[string]any{
		"title": "Auth bypass", "description": "token accepted", "severity": "high",
		"asset_id": assetID, "endpoint": "/login", "evidence_ids": []any{"ev-1"}, "verified": true,
		"repro_steps": "1. send token",
	})
	if err != nil {
		t.Fatal(err)
	}
	finding := findingOut.(map[string]any)["finding"].(*model.Finding)
	if finding.ID == "" || finding.Title != "Auth bypass" || !finding.Verified || len(finding.EvidenceIDs) != 1 {
		t.Fatalf("unexpected finding: %+v", finding)
	}
	// Reporting the same finding again dedupes by title+asset+endpoint.
	findingOut2, err := reg.Run(ctx, env, "report_finding", map[string]any{
		"title": "Auth bypass", "asset_id": assetID, "endpoint": "/login", "severity": "critical",
	})
	if err != nil {
		t.Fatal(err)
	}
	finding2 := findingOut2.(map[string]any)["finding"].(*model.Finding)
	if finding2.ID != finding.ID {
		t.Fatalf("expected deduped finding id %s, got %s", finding.ID, finding2.ID)
	}

	intentOut, err := reg.Run(ctx, env, "add_intent", map[string]any{
		"title": "Test admin panel", "worker_type": "web", "asset_ids": []any{assetID},
		"depends_on": []any{"missing-dep"}, "inputs": map[string]any{"x": "y"},
	})
	if err != nil {
		t.Fatal(err)
	}
	intent := intentOut.(map[string]any)["intent"].(*model.Intent)
	state, err := s.LoadTaskState("task-1")
	if err != nil {
		t.Fatal(err)
	}
	if state.Intents[intent.ID] == nil || len(state.Findings) != 1 || len(state.Todo) != 1 {
		t.Fatalf("unexpected state after tools: intents=%d findings=%d todo=%d", len(state.Intents), len(state.Findings), len(state.Todo))
	}
	if state.Todo[0].IntentID != intent.ID || state.Todo[0].Status != model.StatusPending {
		t.Fatalf("unexpected todo: %+v", state.Todo[0])
	}

	proveOut, err := reg.Run(ctx, env, "prove_goal", map[string]any{"proof": "verified finding", "evidence_ids": []any{"ev-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if proveOut.(map[string]any)["status"] != "proven" {
		t.Fatalf("unexpected prove result: %+v", proveOut)
	}
	exp, err := s.LoadExplorationGraph("task-1")
	if err != nil {
		t.Fatal(err)
	}
	proven := false
	for _, node := range exp.Nodes {
		if node.Type == model.NodeGoal {
			if status, _ := node.Data["status"].(string); status == "proven" {
				proven = true
			}
		}
	}
	if !proven {
		t.Fatalf("expected goal to be marked proven: %+v", exp.Nodes)
	}

	// search_traces sees traces written by another worker.
	rec := traces.NewRecorder(s, "task-1", "other-worker")
	if err := rec.Record("tool", "http_request", map[string]any{"url": "/login"}, map[string]any{"body": "unauthorized bypass"}, nil); err != nil {
		t.Fatal(err)
	}
	traceOut, err := reg.Run(ctx, env, "search_traces", map[string]any{"query": "bypass", "limit": 5})
	if err != nil {
		t.Fatal(err)
	}
	if traceOut.(map[string]any)["count"].(int) != 1 {
		t.Fatalf("expected one trace hit, got %+v", traceOut)
	}
}

func TestAuditCLITool(t *testing.T) {
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeNode := filepath.Join(repo, "fake-node")
	script := "#!/bin/sh\nprintf '{\"args\":'\nprintf '\"%s\"' \"$@\"\nprintf '}'\n"
	if err := os.WriteFile(fakeNode, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	env := &tools.Env{RepoRoot: repo, NodeBin: fakeNode, TaskID: "t", WorkerID: "w"}
	reg := tools.NewRegistry()
	out, err := reg.Run(context.Background(), env, "audit_cli", map[string]any{
		"args": []any{"recon", "run", "--target", "acme.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	result := out.(map[string]any)
	if result["exit_code"].(int) != 0 || result["ok"] != true {
		t.Fatalf("unexpected audit_cli result: %+v", result)
	}
	stdout := result["stdout"].(string)
	if !strings.Contains(stdout, "src/cli.js") || !strings.Contains(stdout, "--target") || !strings.Contains(stdout, "--json") {
		t.Fatalf("expected cli args with --json, got %q", stdout)
	}
	cmd := result["command"].([]string)
	if cmd[len(cmd)-1] != "--json" {
		t.Fatalf("expected --json last, got %v", cmd)
	}

	failNode := filepath.Join(repo, "fail-node")
	if err := os.WriteFile(failNode, []byte("#!/bin/sh\necho nope >&2\nexit 7\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	env.NodeBin = failNode
	out, err = reg.Run(context.Background(), env, "audit_cli", map[string]any{"args": "status", "raw": true})
	if err != nil {
		t.Fatal(err)
	}
	result = out.(map[string]any)
	if result["exit_code"].(int) != 7 || result["ok"] != false || !strings.Contains(result["stderr"].(string), "nope") {
		t.Fatalf("unexpected failing cli result: %+v", result)
	}
	if cmd, _ := result["command"].([]string); len(cmd) > 0 && cmd[len(cmd)-1] == "--json" {
		t.Fatalf("raw mode should not append --json: %v", cmd)
	}
}

func TestHTTPRequestAndReadFile(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Test", "yes")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"method": r.Method, "path": r.URL.Path, "header": r.Header.Get("X-Custom"),
			"body": string(body),
		})
	}))
	defer server.Close()
	root := t.TempDir()
	filePath := filepath.Join(root, "notes.txt")
	if err := os.WriteFile(filePath, []byte("hello world from file"), 0o644); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(filepath.Dir(root), "secret.txt")
	if err := os.WriteFile(secret, []byte("top secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	env := &tools.Env{RepoRoot: root, HTTPClient: server.Client()}
	reg := tools.NewRegistry()

	out, err := reg.Run(context.Background(), env, "http_request", map[string]any{
		"method": "POST", "url": server.URL + "/api", "headers": map[string]any{"X-Custom": "abc"},
		"body": map[string]any{"hello": "world"},
	})
	if err != nil {
		t.Fatal(err)
	}
	httpResult := out.(map[string]any)
	if httpResult["status"].(int) != 200 || httpResult["headers"].(map[string]string)["X-Test"] != "yes" {
		t.Fatalf("unexpected http result: %+v", httpResult)
	}
	if !strings.Contains(httpResult["body"].(string), `"method":"POST"`) || !strings.Contains(httpResult["body"].(string), "abc") {
		t.Fatalf("unexpected http body: %s", httpResult["body"])
	}

	readOut, err := reg.Run(context.Background(), env, "read_file", map[string]any{"path": "notes.txt", "max_bytes": 5})
	if err != nil {
		t.Fatal(err)
	}
	readResult := readOut.(map[string]any)
	if readResult["content"] != "hello" || readResult["truncated"] != true || readResult["path"] != "notes.txt" {
		t.Fatalf("unexpected read result: %+v", readResult)
	}
	if _, err := reg.Run(context.Background(), env, "read_file", map[string]any{"path": "../secret.txt"}); err == nil {
		t.Fatal("expected traversal error")
	}
	if _, err := reg.Run(context.Background(), env, "read_file", map[string]any{"path": filepath.Base(secret)}); err == nil {
		t.Fatal("expected missing file error")
	}
	if _, err := reg.Run(context.Background(), env, "http_request", map[string]any{"url": "ftp://example.com"}); err == nil {
		t.Fatal("expected invalid scheme error")
	}
}

func TestToolErrorsAreReturned(t *testing.T) {
	_, env, _, _ := setupEnv(t)
	reg := tools.NewRegistry()
	if _, err := reg.Run(context.Background(), env, "record_fact", map[string]any{}); err == nil {
		t.Fatal("expected record_fact validation error")
	}
	if _, err := reg.Run(context.Background(), env, "node_detail", map[string]any{"id": "missing"}); err == nil {
		t.Fatal("expected missing node error")
	}
	if _, err := reg.Run(context.Background(), env, "prove_goal", map[string]any{"goal_id": "missing"}); err == nil {
		t.Fatal("expected missing goal error")
	}
	if err := (*tools.Registry)(nil).Register(nil); err == nil {
		t.Fatal("expected nil register error")
	}
	_ = errors.Is
}
