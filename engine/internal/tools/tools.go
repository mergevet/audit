// Package tools defines the tool interface, registry and built-in tools used
// by planner/worker agents. Tool outputs are always JSON-serializable values.
package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/mergevet/audit/engine/internal/llm"
	"github.com/mergevet/audit/engine/internal/store"
)

// Tool is a callable capability exposed to the worker LLM.
type Tool interface {
	Name() string
	Description() string
	Parameters() map[string]any
	Run(ctx context.Context, env *Env, input map[string]any) (any, error)
}

// ToolFunc is the function signature for FuncTool.
type ToolFunc func(ctx context.Context, env *Env, input map[string]any) (any, error)

// FuncTool adapts a function into a Tool.
type FuncTool struct {
	ToolName        string
	ToolDescription string
	Schema          map[string]any
	Fn              ToolFunc
}

func (t FuncTool) Name() string               { return t.ToolName }
func (t FuncTool) Description() string        { return t.ToolDescription }
func (t FuncTool) Parameters() map[string]any { return t.Schema }
func (t FuncTool) Run(ctx context.Context, env *Env, input map[string]any) (any, error) {
	if t.Fn == nil {
		return nil, fmt.Errorf("tool %s has no implementation", t.ToolName)
	}
	return t.Fn(ctx, env, input)
}

// Env is the runtime environment passed to tools.
type Env struct {
	Store      *store.Store
	Program    string
	TaskID     string
	WorkerID   string
	HTTPClient *http.Client
	NodeBin    string
	RepoRoot   string
	ReadRoot   string
}

// ToolInfo is a compact tool description for listing and LLM definitions.
type ToolInfo struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters,omitempty"`
}

// Registry holds a named set of tools and is safe for concurrent use.
type Registry struct {
	mu    sync.RWMutex
	tools map[string]Tool
}

// NewRegistry returns a registry pre-populated with all built-in tools.
func NewRegistry() *Registry {
	r := NewEmptyRegistry()
	RegisterBuiltins(r)
	return r
}

// NewEmptyRegistry returns a registry with no tools.
func NewEmptyRegistry() *Registry {
	return &Registry{tools: map[string]Tool{}}
}

// Register adds or replaces a tool.
func (r *Registry) Register(tool Tool) error {
	if r == nil {
		return errors.New("tools: nil registry")
	}
	if tool == nil {
		return errors.New("tools: nil tool")
	}
	name := strings.TrimSpace(tool.Name())
	if name == "" {
		return errors.New("tools: tool name is empty")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tools == nil {
		r.tools = map[string]Tool{}
	}
	r.tools[name] = tool
	return nil
}

// RegisterFunc registers a function backed tool.
func (r *Registry) RegisterFunc(name, description string, parameters map[string]any, fn ToolFunc) error {
	return r.Register(FuncTool{
		ToolName:        name,
		ToolDescription: description,
		Schema:          parameters,
		Fn:              fn,
	})
}

// Get returns a tool by name.
func (r *Registry) Get(name string) (Tool, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	tool, ok := r.tools[name]
	return tool, ok
}

// List returns tool metadata sorted by name.
func (r *Registry) List() []ToolInfo {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	names := make([]string, 0, len(r.tools))
	for name := range r.tools {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]ToolInfo, 0, len(names))
	for _, name := range names {
		tool := r.tools[name]
		out = append(out, ToolInfo{
			Name:        tool.Name(),
			Description: tool.Description(),
			Parameters:  tool.Parameters(),
		})
	}
	r.mu.RUnlock()
	return out
}

// Names returns registered tool names sorted alphabetically.
func (r *Registry) Names() []string {
	list := r.List()
	names := make([]string, 0, len(list))
	for _, info := range list {
		names = append(names, info.Name)
	}
	return names
}

// Definitions converts the registry into OpenAI tool definitions.
func (r *Registry) Definitions() []llm.ToolDef {
	list := r.List()
	defs := make([]llm.ToolDef, 0, len(list))
	for _, info := range list {
		defs = append(defs, llm.NewToolDef(info.Name, info.Description, info.Parameters))
	}
	return defs
}

// Run invokes the named tool with input, recovering panics and verifying the
// result can be encoded as JSON.
func (r *Registry) Run(ctx context.Context, env *Env, name string, input map[string]any) (any, error) {
	if r == nil {
		return nil, errors.New("tools: nil registry")
	}
	tool, ok := r.Get(name)
	if !ok {
		return nil, fmt.Errorf("unknown tool %q", name)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if input == nil {
		input = map[string]any{}
	}
	if env == nil {
		env = &Env{}
	}
	var (
		output any
		err    error
	)
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				err = fmt.Errorf("tool %s panicked: %v", name, recovered)
			}
		}()
		output, err = tool.Run(ctx, env, input)
	}()
	if err != nil {
		return nil, err
	}
	if _, marshalErr := json.Marshal(output); marshalErr != nil {
		return nil, fmt.Errorf("tool %s returned non-JSON-serializable output: %w", name, marshalErr)
	}
	return output, nil
}

// RegisterBuiltins registers all built-in tools into r.
func RegisterBuiltins(r *Registry) {
	if r == nil {
		return
	}
	for _, tool := range builtinTools() {
		_ = r.Register(tool)
	}
}

var defaultRegistry = NewRegistry()

// DefaultRegistry returns the process-wide registry preloaded with built-ins.
func DefaultRegistry() *Registry { return defaultRegistry }

// Register adds a tool to the default registry.
func Register(tool Tool) error { return defaultRegistry.Register(tool) }

// List returns tools from the default registry sorted by name.
func List() []ToolInfo { return defaultRegistry.List() }

// Run invokes a tool from the default registry.
func Run(ctx context.Context, env *Env, name string, input map[string]any) (any, error) {
	return defaultRegistry.Run(ctx, env, name, input)
}

func builtinTools() []Tool {
	return []Tool{
		FuncTool{
			ToolName:        "graph_overview",
			ToolDescription: "Summarize the exploration graph, coverage, intents and findings for the task.",
			Schema: objectSchema(map[string]any{
				"task_id": map[string]any{"type": "string", "description": "Task id (defaults to current task)."},
				"program": map[string]any{"type": "string", "description": "Program slug (defaults to current program)."},
			}),
			Fn: toolGraphOverview,
		},
		FuncTool{
			ToolName:        "list_assets",
			ToolDescription: "List assets in the program asset graph with optional type filtering.",
			Schema: objectSchema(map[string]any{
				"program": map[string]any{"type": "string"},
				"type":    map[string]any{"type": "string", "description": "Asset type filter, e.g. endpoint or root_domain."},
				"query":   map[string]any{"type": "string", "description": "Case-insensitive substring filter on key/value."},
				"limit":   map[string]any{"type": "integer", "description": "Maximum assets to return (default 100)."},
			}),
			Fn: toolListAssets,
		},
		FuncTool{
			ToolName:        "node_detail",
			ToolDescription: "Return one exploration node with its edges and anchors.",
			Schema: objectSchema(map[string]any{
				"id":      map[string]any{"type": "string", "description": "Exploration node id."},
				"node_id": map[string]any{"type": "string", "description": "Alias for id."},
			}, "id"),
			Fn: toolNodeDetail,
		},
		FuncTool{
			ToolName:        "record_fact",
			ToolDescription: "Record a verified observation as a fact node in the exploration graph.",
			Schema: objectSchema(map[string]any{
				"title":     map[string]any{"type": "string", "description": "Short fact title."},
				"text":      map[string]any{"type": "string", "description": "Fact detail/text."},
				"content":   map[string]any{"type": "string", "description": "Alias for text."},
				"source":    map[string]any{"type": "string"},
				"asset_id":  map[string]any{"type": "string"},
				"role":      map[string]any{"type": "string"},
				"intent_id": map[string]any{"type": "string"},
				"data":      map[string]any{"type": "object"},
			}, "title"),
			Fn: toolRecordFact,
		},
		FuncTool{
			ToolName:        "add_hint",
			ToolDescription: "Add a hint or follow-up idea to the exploration graph.",
			Schema: objectSchema(map[string]any{
				"text":     map[string]any{"type": "string", "description": "Hint text."},
				"hint":     map[string]any{"type": "string", "description": "Alias for text."},
				"target":   map[string]any{"type": "string", "description": "Optional target/asset reference."},
				"asset_id": map[string]any{"type": "string"},
				"role":     map[string]any{"type": "string"},
			}),
			Fn: toolAddHint,
		},
		FuncTool{
			ToolName:        "report_finding",
			ToolDescription: "Report a candidate vulnerability finding and mirror it into task state.",
			Schema: objectSchema(map[string]any{
				"id":           map[string]any{"type": "string"},
				"title":        map[string]any{"type": "string"},
				"description":  map[string]any{"type": "string"},
				"severity":     map[string]any{"type": "string"},
				"category":     map[string]any{"type": "string"},
				"cwe":          map[string]any{"type": "string"},
				"cvss":         map[string]any{"type": "string"},
				"asset_id":     map[string]any{"type": "string"},
				"endpoint":     map[string]any{"type": "string"},
				"role":         map[string]any{"type": "string"},
				"repro_steps":  map[string]any{"type": "string"},
				"impact":       map[string]any{"type": "string"},
				"remediation":  map[string]any{"type": "string"},
				"evidence_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"status":       map[string]any{"type": "string"},
				"proof_level":  map[string]any{"type": "string"},
				"verified":     map[string]any{"type": "boolean"},
				"intent_id":    map[string]any{"type": "string"},
			}, "title"),
			Fn: toolReportFinding,
		},
		FuncTool{
			ToolName:        "add_intent",
			ToolDescription: "Queue a new intent node for a worker to execute.",
			Schema: objectSchema(map[string]any{
				"title":          map[string]any{"type": "string"},
				"worker_type":    map[string]any{"type": "string"},
				"objective":      map[string]any{"type": "string"},
				"proof_criteria": map[string]any{"type": "string"},
				"asset_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"depends_on":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"inputs":         map[string]any{"type": "object"},
				"goal_id":        map[string]any{"type": "string"},
				"max_turns":      map[string]any{"type": "integer"},
			}, "title"),
			Fn: toolAddIntent,
		},
		FuncTool{
			ToolName:        "prove_goal",
			ToolDescription: "Mark a goal as proven so the planner can finish the task.",
			Schema: objectSchema(map[string]any{
				"goal_id":      map[string]any{"type": "string", "description": "Goal node id (defaults to first open goal)."},
				"status":       map[string]any{"type": "string", "description": "Status to set (default proven)."},
				"proof":        map[string]any{"type": "string"},
				"notes":        map[string]any{"type": "string"},
				"evidence_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			}),
			Fn: toolProveGoal,
		},
		FuncTool{
			ToolName:        "search_traces",
			ToolDescription: "Search worker traces for this task (including other workers).",
			Schema: objectSchema(map[string]any{
				"query":   map[string]any{"type": "string"},
				"limit":   map[string]any{"type": "integer"},
				"task_id": map[string]any{"type": "string"},
			}),
			Fn: toolSearchTraces,
		},
		FuncTool{
			ToolName:        "audit_cli",
			ToolDescription: "Run the repository's node src/cli.js helper with arguments and capture JSON output.",
			Schema: objectSchema(map[string]any{
				"args":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "CLI arguments, e.g. [\"recon\", \"run\", \"--target\", \"example.com\"]."},
				"cli":             map[string]any{"type": "string", "description": "Path to cli.js relative to repo root (default src/cli.js)."},
				"raw":             map[string]any{"type": "boolean", "description": "Do not append --json."},
				"timeout_seconds": map[string]any{"type": "number"},
			}),
			Fn: toolAuditCLI,
		},
		FuncTool{
			ToolName:        "http_request",
			ToolDescription: "Perform an HTTP request and return status, headers and body.",
			Schema: objectSchema(map[string]any{
				"method":          map[string]any{"type": "string"},
				"url":             map[string]any{"type": "string"},
				"headers":         map[string]any{"type": "object"},
				"body":            map[string]any{},
				"timeout_seconds": map[string]any{"type": "number"},
				"max_bytes":       map[string]any{"type": "integer"},
			}, "url"),
			Fn: toolHTTPRequest,
		},
		FuncTool{
			ToolName:        "read_file",
			ToolDescription: "Read a text file within the repository/root directory.",
			Schema: objectSchema(map[string]any{
				"path":      map[string]any{"type": "string"},
				"offset":    map[string]any{"type": "integer"},
				"max_bytes": map[string]any{"type": "integer"},
			}, "path"),
			Fn: toolReadFile,
		},
	}
}

func objectSchema(properties map[string]any, required ...string) map[string]any {
	schema := map[string]any{
		"type":       "object",
		"properties": properties,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func resolveRepoRoot(env *Env) string {
	if env != nil && strings.TrimSpace(env.RepoRoot) != "" {
		return env.RepoRoot
	}
	if value := strings.TrimSpace(os.Getenv("AUDIT_REPO_ROOT")); value != "" {
		return value
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "."
	}
	dir := cwd
	for {
		if _, err := os.Stat(filepath.Join(dir, "package.json")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return cwd
		}
		dir = parent
	}
}
