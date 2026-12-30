package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	appctx "github.com/mergevet/audit/engine/internal/context"
	"github.com/mergevet/audit/engine/internal/retest"
	"github.com/mergevet/audit/engine/internal/sandbox"
	"github.com/mergevet/audit/engine/internal/scope"
	"github.com/mergevet/audit/engine/internal/store"
	"github.com/mergevet/audit/engine/internal/surfaces"
	"github.com/mergevet/audit/engine/internal/verify"
)

func runInSandbox(ctx context.Context, program, root, code, language, command string, timeoutMs int, extraDomains []string, envVars map[string]string) (*sandbox.PoCResult, error) {
	if !sandbox.IsConfigured(nil) {
		return nil, errors.New("sandbox is not configured (set AUDIT_SANDBOX_API_KEY, AUDIT_SANDBOX_API_URL, AUDIT_SANDBOX_RUNTIME_URL)")
	}
	_, scopeEntries, _ := programScope(root, program)
	domains := append(append([]string(nil), scopeEntries...), extraDomains...)
	opts := sandbox.PoCOptions{
		Code: code, Language: language, TimeoutMs: timeoutMs,
		AllowedDomains: domains, EnvVars: envVars,
	}
	if strings.TrimSpace(command) != "" {
		opts.Code = command
		opts.Language = "bash"
	}
	if opts.Language == "" {
		opts.Language = "python"
	}
	client := sandbox.NewFromEnv(nil)
	return client.RunPoC(ctx, opts)
}

func verifySandboxFor(program, root string) verify.SandboxFunc {
	return func(ctx context.Context, req verify.RunRequest) (verify.RunResult, error) {
		timeoutMs := int(req.Timeout.Milliseconds())
		res, err := runInSandbox(ctx, program, root, req.Code, req.Language, req.Command, timeoutMs, nil, req.Env)
		if res == nil {
			return verify.RunResult{}, err
		}
		out := verify.RunResult{
			Kind: req.Kind, Name: req.Name, Stdout: res.Stdout, Stderr: res.Stderr,
		}
		if res.ExitCode != nil {
			out.ExitCode = *res.ExitCode
		}
		return out, err
	}
}

func retestSandboxFor(program, root string) retest.SandboxFunc {
	return func(ctx context.Context, req retest.RunRequest) (retest.RunResult, error) {
		timeoutMs := int(req.Timeout.Milliseconds())
		res, err := runInSandbox(ctx, program, root, req.Code, req.Language, req.Command, timeoutMs, nil, req.Env)
		if res == nil {
			return retest.RunResult{}, err
		}
		out := retest.RunResult{
			Kind: req.Kind, Name: req.Name, Stdout: res.Stdout, Stderr: res.Stderr,
		}
		if res.ExitCode != nil {
			out.ExitCode = *res.ExitCode
		}
		return out, err
	}
}

func cmdSurface(args []string) error {
	if len(args) == 0 || args[0] != "plan" {
		return errors.New("usage: audit-engine surface plan --surface web-api|network|mobile|agent-mcp --target <value> [--json]")
	}
	flags, _, err := parseFlags(args[1:], map[string]bool{"json": true})
	if err != nil {
		return err
	}
	name := flags.str("surface", "")
	if name == "" {
		name = flags.str("type", "")
	}
	if name == "" {
		return errors.New("--surface is required (web-api, network, mobile, agent-mcp)")
	}
	surface, ok := surfaces.Get(name)
	if !ok {
		return fmt.Errorf("unknown surface %q (available: %s)", name, strings.Join(surfaces.Names(), ", "))
	}
	in := surfaces.Input{Program: flags.str("program", ""), Target: flags.str("target", ""), RepoDir: flags.str("repo-dir", "")}
	for _, key := range []string{"urls", "hosts", "paths"} {
		if raw := flags.str(key, ""); raw != "" {
			parts := strings.Split(raw, ",")
			for i := range parts {
				parts[i] = strings.TrimSpace(parts[i])
			}
			switch key {
			case "urls":
				in.URLs = append(in.URLs, parts...)
			case "hosts":
				in.Hosts = append(in.Hosts, parts...)
			case "paths":
				in.Paths = append(in.Paths, parts...)
			}
		}
	}
	items, err := surface.Plan(context.Background(), in)
	if err != nil {
		return err
	}
	out := map[string]any{"surface": surface.Name(), "count": len(items), "items": items}
	if flags.bool("json") {
		return printJSON(out)
	}
	for _, item := range items {
		fmt.Printf("- [%s] %s\n", item.WorkerType, item.Title)
	}
	return nil
}

func cmdContext(args []string) error {
	if len(args) == 0 || args[0] != "collect" {
		return errors.New("usage: audit-engine context collect --program <slug> --dir <repo> [--json]")
	}
	flags, _, err := parseFlags(args[1:], map[string]bool{"json": true})
	if err != nil {
		return err
	}
	program := flags.str("program", "")
	dir := cliPath(flags.str("dir", ""))
	if program == "" || dir == "" {
		return errors.New("--program and --dir are required")
	}
	s := store.Default()
	assets, err := s.LoadAssetGraph(program)
	if err != nil {
		return err
	}
	if len(assets.Assets) == 0 {
		_ = SeedProgramAssets(s, repoRoot(), program, assets)
	}
	collected, err := appctx.Collect(context.Background(), appctx.Options{Program: program, RepoDir: dir, AssetGraph: assets})
	if err != nil {
		return err
	}
	if err := s.SaveAssetGraph(assets); err != nil {
		return err
	}
	if flags.bool("json") {
		return printJSON(collected)
	}
	fmt.Printf("context %s: files=%d iac=%d cloud=%d runtime=%d endpoints=%d hosts=%d secrets=%d assets=%d\n",
		program, len(collected.Files), len(collected.IaC), len(collected.Cloud), len(collected.Runtime),
		len(collected.Endpoints), len(collected.Hosts), len(collected.Secrets), len(assets.Assets))
	return nil
}

func cmdSandbox(args []string) error {
	if len(args) == 0 || args[0] != "run" {
		return errors.New("usage: audit-engine sandbox run --program <slug> [--code text|--file path] [--command cmd] [--language python] [--json]")
	}
	flags, _, err := parseFlags(args[1:], map[string]bool{"json": true})
	if err != nil {
		return err
	}
	program := flags.str("program", "")
	if program == "" {
		return errors.New("--program is required")
	}
	code := flags.str("code", "")
	if file := flags.str("file", ""); file != "" {
		data, err := os.ReadFile(cliPath(file))
		if err != nil {
			return err
		}
		code = string(data)
	}
	language := flags.str("language", "python")
	if file := flags.str("file", ""); file != "" && flags["language"] == "" {
		switch strings.ToLower(filepath.Ext(file)) {
		case ".sh", ".bash":
			language = "bash"
		case ".js", ".mjs", ".cjs":
			language = "javascript"
		}
	}
	command := flags.str("command", "")
	if code == "" && command == "" {
		return errors.New("--code, --file or --command is required")
	}
	var domains []string
	if raw := flags.str("domains", ""); raw != "" {
		for _, d := range strings.Split(raw, ",") {
			if d = strings.TrimSpace(d); d != "" {
				domains = append(domains, d)
			}
		}
	}
	envVars := map[string]string{}
	if raw := flags.str("env", ""); raw != "" {
		for _, pair := range strings.Split(raw, ",") {
			if k, v, ok := strings.Cut(pair, "="); ok {
				envVars[strings.TrimSpace(k)] = v
			}
		}
	}
	res, err := runInSandbox(context.Background(), program, repoRoot(), code, language, command, flags.int("timeout", 30000), domains, envVars)
	if err != nil {
		return err
	}
	if flags.bool("json") {
		return printJSON(res)
	}
	fmt.Printf("sandbox %s exit=%v\n%s", res.SandboxID, res.ExitCode, res.Stdout)
	if res.Stderr != "" {
		fmt.Fprintf(os.Stderr, "%s", res.Stderr)
	}
	return nil
}

// programScopeForMatrix reads a program file's roles/targets for matrix CLI
// helpers when a standalone config is not provided.
func programScopeForMatrix(root, program string) (scope.Scope, error) {
	data, err := os.ReadFile(filepath.Join(root, "programs", program+".json"))
	if err != nil {
		return scope.Scope{}, err
	}
	return scope.ParseProgram(data)
}

var _ = json.Marshal
var _ = time.Second
