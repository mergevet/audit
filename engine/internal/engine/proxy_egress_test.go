package engine_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mergevet/audit/engine/internal/budget"
	"github.com/mergevet/audit/engine/internal/engine"
	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
)

func TestRunTaskHTTPRequestThroughRecordingProxy(t *testing.T) {
	t.Setenv("AUDIT_URNETWORK_API_KEY", "")
	t.Setenv("AUDIT_PROXY_API_KEY", "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"path":"/ok"}`))
	}))
	defer server.Close()
	addr := strings.TrimPrefix(server.URL, "http://")

	root := t.TempDir()
	writeProgram(t, root, "demo", map[string]any{
		"slug": "demo", "name": "Demo", "scope": map[string]any{"in": []string{addr}},
	})
	s := store.New(filepath.Join(root, "state"))
	now := time.Now().UTC()
	state := &model.TaskState{
		ID: "task-http", Program: "demo", Goal: "probe", Status: model.StatusRunning,
		Budget: budget.ConfigFromEnv(func(string) string { return "" }),
		Intents: map[string]*model.Intent{
			"i1": {
				ID: "i1", Title: "fetch", WorkerType: "web", Status: model.StatusPending,
				Inputs: map[string]any{"steps": []any{
					map[string]any{"tool": "http_request", "input": map[string]any{
						"method": "GET", "url": server.URL + "/ok",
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
	exp := graph.NewExplorationGraph("task-http", "demo")
	graph.AddNodeWithID(exp, "goal-1", model.NodeGoal, "probe", map[string]any{"status": "proven"})
	if err := s.SaveExplorationGraph(exp); err != nil {
		t.Fatal(err)
	}
	summary, err := engine.NewRunner(s).RunTask(context.Background(), engine.RunOptions{
		TaskID: "task-http", Program: "demo", RepoRoot: root, Deterministic: true, MaxRounds: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Turns == 0 {
		t.Fatalf("expected tool turn, summary=%+v", summary)
	}
	workers, _ := s.ListTraceWorkers("task-http")
	if len(workers) == 0 {
		t.Fatal("expected worker trace")
	}
	entries, err := s.ReadTrace("task-http", workers[0])
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected trace entries, got %d (%v)", len(entries), err)
	}
	var found bool
	for _, entry := range entries {
		if entry.Tool == "http_request" {
			found = true
			if entry.Error != "" {
				t.Fatalf("http_request error: %s", entry.Error)
			}
		}
	}
	if !found {
		t.Fatalf("expected http_request trace, got %+v", entries)
	}
	evidence := filepath.Join(s.Root, "proxy", "evidence", "proxy.jsonl")
	if data, err := os.ReadFile(evidence); err != nil || !strings.Contains(string(data), "/ok") {
		t.Fatalf("expected recorded proxy evidence at %s: %v %q", evidence, err, string(data))
	}
}
