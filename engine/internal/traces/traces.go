// Package traces records and searches per-worker append-only JSONL traces.
package traces

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
)

// Recorder appends trace entries for one worker. It is safe for concurrent
// use within the process.
type Recorder struct {
	Store    *store.Store
	TaskID   string
	WorkerID string
	IntentID string

	mu sync.Mutex
}

// NewRecorder creates a Recorder for taskID/workerID.
func NewRecorder(s *store.Store, taskID, workerID string) *Recorder {
	return &Recorder{Store: s, TaskID: taskID, WorkerID: workerID}
}

// ForIntent returns a shallow copy bound to intentID.
func (r *Recorder) ForIntent(intentID string) *Recorder {
	if r == nil {
		return nil
	}
	return &Recorder{
		Store:    r.Store,
		TaskID:   r.TaskID,
		WorkerID: r.WorkerID,
		IntentID: intentID,
	}
}

// Append writes one trace entry, filling in worker/intent/time defaults.
func (r *Recorder) Append(entry model.TraceEntry) error {
	if r == nil || r.Store == nil {
		return nil
	}
	if entry.Time.IsZero() {
		entry.Time = time.Now().UTC()
	}
	if entry.Worker == "" {
		entry.Worker = r.WorkerID
	}
	if entry.IntentID == "" {
		entry.IntentID = r.IntentID
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.Store.AppendTrace(r.TaskID, r.WorkerID, entry)
}

// Record is a convenience wrapper for appending a trace entry.
func (r *Recorder) Record(kind, tool string, input map[string]any, output any, err error) error {
	entry := model.TraceEntry{Kind: kind, Tool: tool, Input: input, Output: output}
	if err != nil {
		entry.Error = err.Error()
	}
	return r.Append(entry)
}

// RecordTool records a tool invocation.
func (r *Recorder) RecordTool(tool string, input map[string]any, output any, err error) error {
	return r.Record("tool", tool, input, output, err)
}

// Read returns entries for one worker trace file.
func Read(s *store.Store, taskID, workerID string) ([]model.TraceEntry, error) {
	if s == nil {
		return nil, errors.New("traces: nil store")
	}
	return s.ReadTrace(taskID, workerID)
}

// ReadAll returns trimmed entries across every worker trace file for a task.
func ReadAll(s *store.Store, taskID string) ([]model.TraceEntry, error) {
	if s == nil {
		return nil, errors.New("traces: nil store")
	}
	workers, err := s.ListTraceWorkers(taskID)
	if err != nil {
		return nil, err
	}
	sort.Strings(workers)
	var out []model.TraceEntry
	for _, worker := range workers {
		entries, err := s.ReadTrace(taskID, worker)
		if err != nil {
			return nil, err
		}
		out = append(out, entries...)
	}
	return out, nil
}

// Hit is one trace search result.
type Hit struct {
	Worker string           `json:"worker"`
	Score  float64          `json:"score"`
	Entry  model.TraceEntry `json:"entry"`
}

// SearchTraces scans every worker trace file for taskID and returns entries
// matching query, ranked by a simple token/substring score. An empty query
// returns the most recent entries.
func SearchTraces(s *store.Store, taskID, query string, limit int) ([]Hit, error) {
	if s == nil {
		return nil, errors.New("traces: nil store")
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 500 {
		limit = 500
	}
	workers, err := s.ListTraceWorkers(taskID)
	if err != nil {
		return nil, err
	}
	sort.Strings(workers)
	query = strings.ToLower(strings.TrimSpace(query))
	tokens := tokenize(query)
	var hits []Hit
	for _, worker := range workers {
		path := s.TracePath(taskID, worker)
		entries, raws, err := readTraceFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		for i, entry := range entries {
			score := scoreEntry(raws[i], entry, query, tokens)
			if query != "" && score <= 0 {
				continue
			}
			if query == "" {
				score = 1
			}
			hits = append(hits, Hit{Worker: worker, Score: score, Entry: entry})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		if !hits[i].Entry.Time.Equal(hits[j].Entry.Time) {
			return hits[i].Entry.Time.After(hits[j].Entry.Time)
		}
		return hits[i].Worker < hits[j].Worker
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits, nil
}

func readTraceFile(path string) ([]model.TraceEntry, []string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var entries []model.TraceEntry
	var raws []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry model.TraceEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			// Tolerate a corrupt line by keeping the raw text searchable.
			entry = model.TraceEntry{Kind: "raw"}
		}
		entries = append(entries, entry)
		raws = append(raws, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	return entries, raws, nil
}

func scoreEntry(raw string, entry model.TraceEntry, query string, tokens []string) float64 {
	if query == "" {
		return 1
	}
	lower := strings.ToLower(raw)
	score := 0.0
	if strings.Contains(lower, query) {
		score += 10
	}
	for _, token := range tokens {
		if token == "" {
			continue
		}
		count := strings.Count(lower, token)
		if count > 5 {
			count = 5
		}
		score += float64(count) * 2
		if strings.EqualFold(entry.Tool, token) {
			score += 3
		}
		if strings.EqualFold(entry.Kind, token) {
			score += 2
		}
	}
	return score
}

func tokenize(text string) []string {
	if text == "" {
		return nil
	}
	seen := map[string]bool{}
	var tokens []string
	var b strings.Builder
	flush := func() {
		if b.Len() == 0 {
			return
		}
		token := b.String()
		b.Reset()
		if !seen[token] {
			seen[token] = true
			tokens = append(tokens, token)
		}
	}
	for _, r := range text {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return tokens
}
