package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	appctx "github.com/mergevet/audit/engine/internal/context"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/proxy"
	"github.com/mergevet/audit/engine/internal/sandbox"
	"github.com/mergevet/audit/engine/internal/scope"
	"github.com/mergevet/audit/engine/internal/store"
	"github.com/mergevet/audit/engine/internal/surfaces"
	"github.com/mergevet/audit/engine/internal/tools"
)

// programScope loads the saved program scope and returns the scope and its raw
// in-scope entries (used for sandbox egress and surface planning).
func programScope(root, slug string) (scope.Scope, []string, error) {
	file := filepath.Join(root, "programs", slug+".json")
	data, err := os.ReadFile(file)
	if err != nil {
		return scope.Scope{}, nil, err
	}
	sc, err := scope.ParseProgram(data)
	if err != nil {
		return scope.Scope{}, nil, err
	}
	var raw struct {
		Scope struct {
			In  []string `json:"in"`
			Out []string `json:"out"`
		} `json:"scope"`
	}
	_ = json.Unmarshal(data, &raw)
	var patterns []string
	for _, entry := range raw.Scope.In {
		parsed, _ := scope.ParseTolerantEntry(entry)
		patterns = append(patterns, parsed...)
	}
	if len(patterns) == 0 {
		patterns = append(patterns, raw.Scope.In...)
	}
	return sc, patterns, nil
}

func programRepoDir(root, slug string) string {
	file := filepath.Join(root, "programs", slug+".json")
	data, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	var raw struct {
		Repo     string `json:"repo"`
		RepoDir  string `json:"repo_dir"`
		RepoPath string `json:"repo_path"`
		Deploy   struct {
			Repo string `json:"repo"`
		} `json:"deploy"`
	}
	if json.Unmarshal(data, &raw) != nil {
		return ""
	}
	for _, candidate := range []string{raw.RepoDir, raw.Repo, raw.RepoPath, raw.Deploy.Repo} {
		if strings.TrimSpace(candidate) != "" {
			if !filepath.IsAbs(candidate) {
				candidate = filepath.Join(root, candidate)
			}
			return candidate
		}
	}
	return ""
}

// prepareContext collects repository/IaC/cloud/runtime context into the asset
// graph when a repo dir is available. It returns the collected context (or
// nil when skipped).
func prepareContext(ctx context.Context, s *store.Store, root, program, contextDir string, assets *model.AssetGraph) (*appctx.Context, error) {
	_ = s
	dir := strings.TrimSpace(contextDir)
	if dir == "" {
		dir = programRepoDir(root, program)
	}
	if dir == "" {
		return nil, nil
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(root, dir)
	}
	collected, err := appctx.Collect(ctx, appctx.Options{
		Program: program, RepoDir: dir, AssetGraph: assets,
	})
	if err != nil {
		return nil, err
	}
	return collected, nil
}

// registerEngineTools adds integration tools (surfaces, context, sandbox,
// proxy info) to the worker registry.
func registerEngineTools(registry *tools.Registry, root, program string, collected *appctx.Context) {
	if registry == nil {
		return
	}
	_, scopeEntries, _ := programScope(root, program)

	_ = registry.RegisterFunc("surface_plan", "Build a deterministic surface test plan (web-api, network, mobile, agent-mcp).", map[string]any{
		"type": "object",
		"properties": map[string]any{
			"surface":  map[string]any{"type": "string", "description": "web-api|network|mobile|agent-mcp"},
			"target":   map[string]any{"type": "string"},
			"urls":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"hosts":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"repo_dir": map[string]any{"type": "string"},
		},
	}, func(ctx context.Context, env *tools.Env, input map[string]any) (any, error) {
		name, _ := input["surface"].(string)
		if name == "" {
			name, _ = input["type"].(string)
		}
		if name == "" {
			name = "web-api"
		}
		surface, ok := surfaces.Get(name)
		if !ok {
			return nil, fmt.Errorf("unknown surface %q (available: %s)", name, strings.Join(surfaces.Names(), ", "))
		}
		in := surfaces.Input{Program: program, Params: map[string]any{}}
		if v, ok := input["target"].(string); ok {
			in.Target = v
		}
		if v, ok := input["repo_dir"].(string); ok {
			in.RepoDir = v
		}
		for _, key := range []string{"urls", "hosts", "paths"} {
			if arr, ok := input[key].([]any); ok {
				for _, item := range arr {
					if text, ok := item.(string); ok && text != "" {
						switch key {
						case "urls":
							in.URLs = append(in.URLs, text)
						case "hosts":
							in.Hosts = append(in.Hosts, text)
						case "paths":
							in.Paths = append(in.Paths, text)
						}
					}
				}
			}
		}
		items, err := surface.Plan(ctx, in)
		if err != nil {
			return nil, err
		}
		return map[string]any{"surface": name, "items": items}, nil
	})

	if collected != nil {
		_ = registry.RegisterFunc("context_lookup", "Search collected code, IaC, cloud and runtime context facts.", map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{"type": "string"},
				"kind":  map[string]any{"type": "string"},
				"limit": map[string]any{"type": "integer"},
			},
			"required": []string{"query"},
		}, func(ctx context.Context, env *tools.Env, input map[string]any) (any, error) {
			query, _ := input["query"].(string)
			kind, _ := input["kind"].(string)
			facts := collected.LookupKind(kind, query)
			limit := 20
			if v, ok := input["limit"].(float64); ok && v > 0 {
				limit = int(v)
			}
			if len(facts) > limit {
				facts = facts[:limit]
			}
			return map[string]any{"facts": facts, "count": len(facts)}, nil
		})
	}

	_ = registry.RegisterFunc("sandbox_run", "Run a code PoC or command in an isolated sandbox with scope-derived egress allowlist.", map[string]any{
		"type": "object",
		"properties": map[string]any{
			"code":       map[string]any{"type": "string"},
			"command":    map[string]any{"type": "string"},
			"language":   map[string]any{"type": "string"},
			"timeout_ms": map[string]any{"type": "integer"},
			"domains":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"env":        map[string]any{"type": "object"},
		},
	}, func(ctx context.Context, env *tools.Env, input map[string]any) (any, error) {
		if !sandbox.IsConfigured(nil) {
			return nil, errors.New("sandbox is not configured (set AUDIT_SANDBOX_API_KEY, AUDIT_SANDBOX_API_URL, AUDIT_SANDBOX_RUNTIME_URL)")
		}
		client := sandbox.NewFromEnv(nil)
		domains := append([]string(nil), scopeEntries...)
		if list, ok := input["domains"].([]any); ok {
			for _, item := range list {
				if text, ok := item.(string); ok && strings.TrimSpace(text) != "" {
					domains = append(domains, text)
				}
			}
		}
		opts := sandbox.PoCOptions{Language: "python", AllowedDomains: domains}
		if v, ok := input["language"].(string); ok && v != "" {
			opts.Language = v
		}
		if v, ok := input["code"].(string); ok {
			opts.Code = v
		}
		if v, ok := input["command"].(string); ok {
			opts.Code = v
			opts.Language = "bash"
		}
		if v, ok := input["timeout_ms"].(float64); ok && v > 0 {
			opts.TimeoutMs = int(v)
		}
		if envMap, ok := input["env"].(map[string]any); ok && len(envMap) > 0 {
			opts.EnvVars = map[string]string{}
			for k, v := range envMap {
				opts.EnvVars[k] = fmt.Sprint(v)
			}
		}
		result, err := client.RunPoC(ctx, opts)
		if err != nil {
			return nil, err
		}
		return result, nil
	})

	_ = registry.RegisterFunc("proxy_start", "Start the local recording proxy (with residential egress when configured).", map[string]any{
		"type": "object", "properties": map[string]any{"program": map[string]any{"type": "string"}},
	}, func(ctx context.Context, env *tools.Env, input map[string]any) (any, error) {
		stateDir := store.DefaultRoot()
		opts := proxy.Options{Addr: "127.0.0.1:0", StateDir: stateDir}
		if sc, _, err := programScope(root, program); err == nil {
			opts.ScopeCheck = func(host, port string) bool {
				target := host
				if port != "" {
					target = host + ":" + port
				}
				return scope.MatchScope(sc, target).InScope
			}
		}
		server, err := proxy.NewServer(opts)
		if err != nil {
			return nil, err
		}
		if err := server.Start(ctx); err != nil {
			return nil, err
		}
		return map[string]any{"proxy_url": server.URL(), "ca_path": server.CAPath(), "evidence": server.EvidencePath()}, nil
	})
}

// hostURL helps normalize surface targets.
func hostURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		return raw
	}
	return "https://" + strings.TrimPrefix(raw, "//")
}

var _ = url.Parse
