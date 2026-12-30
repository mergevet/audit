package traces_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
	"github.com/mergevet/audit/engine/internal/traces"
)

func TestRecorderAppendReadAndSearch(t *testing.T) {
	s := store.New(t.TempDir())
	w1 := traces.NewRecorder(s, "task-1", "worker-1").ForIntent("intent-1")
	if err := w1.RecordTool("http_request", map[string]any{"url": "https://acme.test/login"}, map[string]any{"status": 200}, nil); err != nil {
		t.Fatal(err)
	}
	if err := w1.Append(model.TraceEntry{Kind: "llm_response", Output: map[string]any{"content": "checking idor on /api/users"}}); err != nil {
		t.Fatal(err)
	}
	w2 := traces.NewRecorder(s, "task-1", "worker-2")
	if err := w2.RecordTool("read_file", map[string]any{"path": "src/auth.js"}, map[string]any{"content": "secret sauce"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := w2.Append(model.TraceEntry{Kind: "tool", Tool: "http_request", Error: "timeout on /api/users"}); err != nil {
		t.Fatal(err)
	}

	entries, err := traces.Read(s, "task-1", "worker-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if entries[0].IntentID != "intent-1" || entries[0].Worker != "worker-1" || entries[0].Time.IsZero() {
		t.Fatalf("recorder did not fill defaults: %+v", entries[0])
	}

	all, err := traces.ReadAll(s, "task-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 4 {
		t.Fatalf("expected 4 entries across workers, got %d", len(all))
	}

	hits, err := traces.SearchTraces(s, "task-1", "idor", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].Worker != "worker-1" {
		t.Fatalf("expected one idor hit in worker-1, got %+v", hits)
	}
	if hits[0].Score <= 0 {
		t.Fatalf("expected positive score, got %+v", hits[0])
	}

	hits, err = traces.SearchTraces(s, "task-1", "api users", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("expected two /api/users hits, got %+v", hits)
	}

	hits, err = traces.SearchTraces(s, "task-1", "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("expected empty query limited to 2, got %d", len(hits))
	}
	if !hits[0].Entry.Time.After(hits[1].Entry.Time) && !hits[0].Entry.Time.Equal(hits[1].Entry.Time) {
		t.Fatalf("expected newest first, got %+v", hits)
	}

	hits, err = traces.SearchTraces(s, "task-1", "nonexistent-token-xyz", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 0 {
		t.Fatalf("expected no hits, got %+v", hits)
	}
}

func TestSearchTracesToleratesCorruptLinesAndMissingWorkers(t *testing.T) {
	s := store.New(t.TempDir())
	path := s.TracePath("task-2", "w")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	content := "not-json-but-mentions-needle\n" +
		`{"time":"` + now.Format(time.RFC3339) + `","worker":"w","kind":"tool","tool":"graph_overview","output":"needle found"}` + "\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	hits, err := traces.SearchTraces(s, "task-2", "needle", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("expected both raw and parsed lines to match, got %+v", hits)
	}
	hits, err = traces.SearchTraces(s, "no-task", "x", 10)
	if err != nil || len(hits) != 0 {
		t.Fatalf("expected empty result for missing task: hits=%+v err=%v", hits, err)
	}
}
