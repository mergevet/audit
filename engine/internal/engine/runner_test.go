package engine_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mergevet/audit/engine/internal/budget"
	"github.com/mergevet/audit/engine/internal/engine"
	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
)

func writeProgram(t *testing.T, root, slug string, body map[string]any) {
	t.Helper()
	dir := filepath.Join(root, "programs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, slug+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRunTaskScriptedWorkerWritesFinding(t *testing.T) {
	root := t.TempDir()
	writeProgram(t, root, "demo", map[string]any{
		"slug": "demo", "name": "Demo",
		"scope": map[string]any{"in": []string{"https://app.demo.test/", "*.demo.test"}, "out": []string{}},
		"roles": []string{"anonymous", "admin"},
	})
	s := store.New(filepath.Join(root, "state"))
	now := time.Now().UTC()
	state := &model.TaskState{
		ID: "task-demo", Program: "demo", Goal: "find bugs", Status: model.StatusRunning,
		Budget: budget.ConfigFromEnv(func(string) string { return "" }),
		Intents: map[string]*model.Intent{
			"intent-1": {
				ID: "intent-1", Title: "probe login", WorkerType: "web", Status: model.StatusPending,
				Inputs: map[string]any{"steps": []any{
					map[string]any{"tool": "report_finding", "input": map[string]any{
						"id": "finding-1", "title": "Auth bypass", "severity": "high",
						"category": "access-control", "endpoint": "https://app.demo.test/login",
						"description": "missing check",
					}},
				}},
				CreatedAt: now, UpdatedAt: now,
			},
		},
		Approvals: map[string]*model.Approval{}, Findings: map[string]*model.Finding{},
	}
	if err := s.SaveTaskState(state); err != nil {
		t.Fatal(err)
	}
	exploration := graph.NewExplorationGraph("task-demo", "demo")
	graph.AddNodeWithID(exploration, "goal-1", model.NodeGoal, "find bugs", map[string]any{"status": "proven"})
	if err := s.SaveExplorationGraph(exploration); err != nil {
		t.Fatal(err)
	}
	runner := engine.NewRunner(s)
	summary, err := runner.RunTask(context.Background(), engine.RunOptions{
		TaskID: "task-demo", Program: "demo", Goal: "find bugs", RepoRoot: root,
		Deterministic: true, MaxRounds: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Findings != 1 {
		t.Fatalf("expected 1 finding, got %d (summary=%+v)", summary.Findings, summary)
	}
	if summary.Intents != 1 {
		t.Fatalf("expected 1 intent, got %d", summary.Intents)
	}
	loaded, err := s.LoadTaskState("task-demo")
	if err != nil {
		t.Fatal(err)
	}
	finding := loaded.Findings["finding-1"]
	if finding == nil || finding.Title != "Auth bypass" {
		t.Fatalf("expected finding saved, got %+v", loaded.Findings)
	}
	expLoaded, err := s.LoadExplorationGraph("task-demo")
	if err != nil {
		t.Fatal(err)
	}
	if expLoaded.Nodes["finding-1"] == nil {
		t.Fatal("expected finding node in exploration graph")
	}
	assets, err := s.LoadAssetGraph("demo")
	if err != nil {
		t.Fatal(err)
	}
	if len(assets.Assets) == 0 {
		t.Fatal("expected seeded program assets")
	}
	workers, _ := s.ListTraceWorkers("task-demo")
	if len(workers) == 0 {
		t.Fatal("expected a worker trace")
	}
}

func TestRunTaskRespectsPanic(t *testing.T) {
	root := t.TempDir()
	writeProgram(t, root, "demo", map[string]any{"slug": "demo", "scope": map[string]any{"in": []string{"demo.test"}}})
	s := store.New(filepath.Join(root, "state"))
	state := &model.TaskState{ID: "task-p", Program: "demo", Goal: "x", Status: model.StatusRunning}
	if err := s.SaveTaskState(state); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(s.TaskDir("task-p"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctrl := `{"panicked":true,"reason":"test panic"}`
	if err := os.WriteFile(filepath.Join(s.TaskDir("task-p"), "control.json"), []byte(ctrl), 0o644); err != nil {
		t.Fatal(err)
	}
	summary, err := engine.NewRunner(s).RunTask(context.Background(), engine.RunOptions{
		TaskID: "task-p", Program: "demo", RepoRoot: root, Deterministic: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Status != model.StatusPanicked {
		t.Fatalf("expected panicked status, got %s", summary.Status)
	}
}

func TestSeedProgramAssets(t *testing.T) {
	root := t.TempDir()
	writeProgram(t, root, "demo", map[string]any{
		"slug":     "demo",
		"scope":    map[string]any{"in": []string{"*.demo.test", "https://api.demo.test/v1", "10.0.0.0/24"}},
		"roles":    []string{"anonymous"},
		"accounts": map[string]any{"admin": map[string]any{"username": "a"}},
	})
	assets := graph.NewAssetGraph("demo")
	if err := engine.SeedProgramAssets(store.New(filepath.Join(root, "state")), root, "demo", assets); err != nil {
		t.Fatal(err)
	}
	types := map[string]int{}
	for _, asset := range assets.Assets {
		types[asset.Type]++
	}
	if types[model.AssetRootDomain] < 1 || types[model.AssetEndpoint] < 1 || types[model.AssetIP] < 1 || types[model.AssetRole] < 2 {
		t.Fatalf("unexpected seeded types: %+v", types)
	}
}
