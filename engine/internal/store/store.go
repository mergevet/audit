// Package store persists engine state as plain JSON and JSONL files under the
// gitignored state directory. Writes are atomic and cross-process safe.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/mergevet/audit/engine/internal/model"
)

// Store is a file-backed state store rooted at a directory.
type Store struct {
	Root string
}

// DefaultRoot resolves the state directory from AUDIT_STATE_DIR or ./state.
func DefaultRoot() string {
	if value := strings.TrimSpace(os.Getenv("AUDIT_STATE_DIR")); value != "" {
		return value
	}
	return filepath.Join(".", "state")
}

// New returns a Store rooted at root (DefaultRoot when empty).
func New(root string) *Store {
	if strings.TrimSpace(root) == "" {
		root = DefaultRoot()
	}
	return &Store{Root: filepath.Clean(root)}
}

// Default returns a Store rooted at DefaultRoot().
func Default() *Store { return New("") }

var unsafeName = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func safeName(value string) string {
	name := strings.Trim(unsafeName.ReplaceAllString(value, "-"), "-.")
	if name == "" {
		return "default"
	}
	return name
}

func (s *Store) taskDir(taskID string) string {
	return filepath.Join(s.Root, "tasks", safeName(taskID))
}

func (s *Store) AssetGraphPath(program string) string {
	return filepath.Join(s.Root, "assets", safeName(program)+".json")
}

func (s *Store) TaskStatePath(taskID string) string {
	return filepath.Join(s.taskDir(taskID), "task.json")
}

func (s *Store) ExplorationGraphPath(taskID string) string {
	return filepath.Join(s.taskDir(taskID), "graph.json")
}

func (s *Store) EventsPath(taskID string) string {
	return filepath.Join(s.taskDir(taskID), "events.jsonl")
}

func (s *Store) TracesDir(taskID string) string {
	return filepath.Join(s.taskDir(taskID), "traces")
}

func (s *Store) TracePath(taskID, workerID string) string {
	return filepath.Join(s.TracesDir(taskID), safeName(workerID)+".jsonl")
}

func (s *Store) TaskDir(taskID string) string { return s.taskDir(taskID) }

// NewID returns a short random identifier with an optional prefix.
func NewID(prefix string) string {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}
	id := hex.EncodeToString(buf)
	if prefix == "" {
		return id
	}
	return prefix + "-" + id
}

func atomicWrite(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func readJSON(path string, dest any, empty func() error) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if empty != nil {
			return empty()
		}
		return nil
	}
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		if empty != nil {
			return empty()
		}
		return nil
	}
	return json.Unmarshal(data, dest)
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return atomicWrite(path, data)
}

// WithLock runs fn while holding an exclusive advisory lock for key.
func (s *Store) WithLock(key string, fn func() error) error {
	lockPath := filepath.Join(s.Root, ".locks", safeName(key)+".lock")
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

// LoadAssetGraph loads (or creates an empty) asset graph for program.
func (s *Store) LoadAssetGraph(program string) (*model.AssetGraph, error) {
	g := &model.AssetGraph{}
	err := readJSON(s.AssetGraphPath(program), g, func() error {
		g.Program = program
		g.Version = 1
		g.Assets = map[string]*model.Asset{}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if g.Program == "" {
		g.Program = program
	}
	if g.Assets == nil {
		g.Assets = map[string]*model.Asset{}
	}
	return g, nil
}

// SaveAssetGraph atomically stores the asset graph.
func (s *Store) SaveAssetGraph(g *model.AssetGraph) error {
	if g == nil {
		return errors.New("nil asset graph")
	}
	if g.Assets == nil {
		g.Assets = map[string]*model.Asset{}
	}
	g.UpdatedAt = time.Now().UTC()
	if g.Version == 0 {
		g.Version = 1
	}
	return writeJSON(s.AssetGraphPath(g.Program), g)
}

// LoadExplorationGraph loads (or creates an empty) exploration graph for taskID.
func (s *Store) LoadExplorationGraph(taskID string) (*model.ExplorationGraph, error) {
	g := &model.ExplorationGraph{}
	err := readJSON(s.ExplorationGraphPath(taskID), g, func() error {
		g.TaskID = taskID
		g.Version = 1
		g.Nodes = map[string]*model.Node{}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if g.TaskID == "" {
		g.TaskID = taskID
	}
	if g.Nodes == nil {
		g.Nodes = map[string]*model.Node{}
	}
	return g, nil
}

// SaveExplorationGraph atomically stores the exploration graph.
func (s *Store) SaveExplorationGraph(g *model.ExplorationGraph) error {
	if g == nil {
		return errors.New("nil exploration graph")
	}
	if g.Nodes == nil {
		g.Nodes = map[string]*model.Node{}
	}
	g.UpdatedAt = time.Now().UTC()
	if g.Version == 0 {
		g.Version = 1
	}
	return writeJSON(s.ExplorationGraphPath(g.TaskID), g)
}

// LoadTaskState loads (or creates an empty) task state.
func (s *Store) LoadTaskState(taskID string) (*model.TaskState, error) {
	state := &model.TaskState{}
	err := readJSON(s.TaskStatePath(taskID), state, func() error {
		state.ID = taskID
		state.CreatedAt = time.Now().UTC()
		state.Status = model.StatusPending
		return nil
	})
	if err != nil {
		return nil, err
	}
	if state.ID == "" {
		state.ID = taskID
	}
	if state.Intents == nil {
		state.Intents = map[string]*model.Intent{}
	}
	if state.Approvals == nil {
		state.Approvals = map[string]*model.Approval{}
	}
	if state.Findings == nil {
		state.Findings = map[string]*model.Finding{}
	}
	if state.Usage.PerIntent == nil {
		state.Usage.PerIntent = map[string]model.IntentUsage{}
	}
	return state, nil
}

// SaveTaskState atomically stores task state.
func (s *Store) SaveTaskState(state *model.TaskState) error {
	if state == nil {
		return errors.New("nil task state")
	}
	if state.ID == "" {
		return errors.New("task state has no id")
	}
	state.UpdatedAt = time.Now().UTC()
	if state.CreatedAt.IsZero() {
		state.CreatedAt = state.UpdatedAt
	}
	if state.Intents == nil {
		state.Intents = map[string]*model.Intent{}
	}
	if state.Approvals == nil {
		state.Approvals = map[string]*model.Approval{}
	}
	if state.Findings == nil {
		state.Findings = map[string]*model.Finding{}
	}
	if state.Usage.PerIntent == nil {
		state.Usage.PerIntent = map[string]model.IntentUsage{}
	}
	return writeJSON(s.TaskStatePath(state.ID), state)
}

// AppendEvent appends one JSON line to the task event log.
func (s *Store) AppendEvent(taskID string, event map[string]any) error {
	if event == nil {
		event = map[string]any{}
	}
	if _, ok := event["time"]; !ok {
		event["time"] = time.Now().UTC()
	}
	line, err := json.Marshal(event)
	if err != nil {
		return err
	}
	path := s.EventsPath(taskID)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// AppendTrace appends one trace entry for workerID.
func (s *Store) AppendTrace(taskID, workerID string, entry model.TraceEntry) error {
	if entry.Time.IsZero() {
		entry.Time = time.Now().UTC()
	}
	if entry.Worker == "" {
		entry.Worker = workerID
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	path := s.TracePath(taskID, workerID)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// ReadTrace reads trace entries for one worker; missing file yields nil.
func (s *Store) ReadTrace(taskID, workerID string) ([]model.TraceEntry, error) {
	data, err := os.ReadFile(s.TracePath(taskID, workerID))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []model.TraceEntry
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry model.TraceEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, nil
}

// ListTraceWorkers lists worker trace files for a task.
func (s *Store) ListTraceWorkers(taskID string) ([]string, error) {
	dir := s.TracesDir(taskID)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	workers := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".jsonl") {
			continue
		}
		workers = append(workers, strings.TrimSuffix(entry.Name(), ".jsonl"))
	}
	return workers, nil
}

// ListTasks lists task IDs that have a task.json file.
func (s *Store) ListTasks() ([]string, error) {
	dir := filepath.Join(s.Root, "tasks")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, entry.Name(), "task.json")); err == nil {
			ids = append(ids, entry.Name())
		}
	}
	return ids, nil
}

// EvidencePath returns the path for evidence file id.
func (s *Store) EvidencePath(taskID, id string) string {
	return filepath.Join(s.taskDir(taskID), "evidence", safeName(id)+".json")
}

// SaveEvidence writes an evidence payload.
func (s *Store) SaveEvidence(taskID, id string, payload any) error {
	return writeJSON(s.EvidencePath(taskID, id), payload)
}
