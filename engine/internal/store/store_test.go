package store_test

import (
	"testing"

	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
)

func TestStoreRoundTripAndAppend(t *testing.T) {
	root := t.TempDir()
	s := store.New(root)

	state, err := s.LoadTaskState("task-1")
	if err != nil {
		t.Fatal(err)
	}
	if state.ID != "task-1" || state.Intents == nil || state.Findings == nil {
		t.Fatalf("unexpected empty state: %+v", state)
	}
	state.Program = "acme"
	state.Goal = "test everything"
	state.Status = model.StatusPending
	state.Intents["i1"] = &model.Intent{ID: "i1", Title: "test login", Status: model.StatusPending}
	if err := s.SaveTaskState(state); err != nil {
		t.Fatal(err)
	}
	loaded, err := s.LoadTaskState("task-1")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Goal != "test everything" || loaded.Intents["i1"].Title != "test login" {
		t.Fatalf("state did not round-trip: %+v", loaded)
	}

	assets := graph.NewAssetGraph("acme")
	graph.UpsertAsset(assets, model.AssetRootDomain, "", "acme.test", nil)
	if err := s.SaveAssetGraph(assets); err != nil {
		t.Fatal(err)
	}
	again, err := s.LoadAssetGraph("acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Assets) != 1 {
		t.Fatalf("expected 1 asset, got %d", len(again.Assets))
	}

	exp := graph.NewExplorationGraph("task-1", "acme")
	graph.AddNode(exp, model.NodeGoal, "goal", map[string]any{"status": "open"})
	if err := s.SaveExplorationGraph(exp); err != nil {
		t.Fatal(err)
	}
	expLoaded, err := s.LoadExplorationGraph("task-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(expLoaded.Nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(expLoaded.Nodes))
	}

	if err := s.AppendEvent("task-1", map[string]any{"type": "node_added"}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendEvent("task-1", map[string]any{"type": "task_done"}); err != nil {
		t.Fatal(err)
	}
	events, err := readLines(s.EventsPath("task-1"))
	if err != nil || len(events) != 2 {
		t.Fatalf("expected 2 events, got %d (%v)", len(events), err)
	}

	if err := s.AppendTrace("task-1", "worker-1", model.TraceEntry{Kind: "tool", Tool: "scan"}); err != nil {
		t.Fatal(err)
	}
	trace, err := s.ReadTrace("task-1", "worker-1")
	if err != nil || len(trace) != 1 || trace[0].Tool != "scan" {
		t.Fatalf("unexpected trace: %+v (%v)", trace, err)
	}
	workers, err := s.ListTraceWorkers("task-1")
	if err != nil || len(workers) != 1 || workers[0] != "worker-1" {
		t.Fatalf("unexpected workers: %+v (%v)", workers, err)
	}

	if err := s.WithLock("task-1", func() error {
		return s.AppendEvent("task-1", map[string]any{"type": "locked"})
	}); err != nil {
		t.Fatal(err)
	}
	ids, err := s.ListTasks()
	if err != nil || len(ids) != 1 || ids[0] != "task-1" {
		t.Fatalf("unexpected tasks: %+v (%v)", ids, err)
	}

	if err := s.SaveEvidence("task-1", "ev1", map[string]any{"status": 200}); err != nil {
		t.Fatal(err)
	}
	if _, err := readFile(s.EvidencePath("task-1", "ev1")); err != nil {
		t.Fatal(err)
	}
}

func readLines(path string) ([]string, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}
	var lines []string
	start := 0
	for i, ch := range data {
		if ch == '\n' {
			if i > start {
				lines = append(lines, data[start:i])
			}
			start = i + 1
		}
	}
	return lines, nil
}

func readFile(path string) (string, error) {
	data, err := osReadFile(path)
	return string(data), err
}
