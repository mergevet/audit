package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mergevet/audit/engine/internal/approval"
	"github.com/mergevet/audit/engine/internal/autofix"
	"github.com/mergevet/audit/engine/internal/budget"
	"github.com/mergevet/audit/engine/internal/control"
	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/matrix"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/preflight"
	"github.com/mergevet/audit/engine/internal/proxy"
	"github.com/mergevet/audit/engine/internal/retest"
	"github.com/mergevet/audit/engine/internal/scope"
	"github.com/mergevet/audit/engine/internal/store"
	"github.com/mergevet/audit/engine/internal/urnetwork"
	"github.com/mergevet/audit/engine/internal/verify"
)

const version = "0.2.0"

// RunCLI is the entry point for the audit-engine command line.
func RunCLI(args []string) error {
	loadDotEnv(repoRoot())
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printHelp()
		return nil
	}
	switch args[0] {
	case "version", "--version":
		fmt.Println("audit-engine", version)
		return nil
	case "state-root":
		fmt.Println(store.DefaultRoot())
		return nil
	case "graph":
		return cmdGraph(args[1:])
	case "task":
		return cmdTask(args[1:])
	case "panic":
		return cmdPanic(args[1:])
	case "proxy":
		return cmdProxy(args[1:])
	case "verify":
		return cmdVerify(args[1:])
	case "fix":
		return cmdFix(args[1:])
	case "retest":
		return cmdRetest(args[1:])
	case "matrix":
		return cmdMatrix(args[1:])
	case "surface":
		return cmdSurface(args[1:])
	case "context":
		return cmdContext(args[1:])
	case "sandbox":
		return cmdSandbox(args[1:])
	case "preflight":
		return cmdPreflight(args[1:])
	case "watch":
		return cmdWatch(args[1:], false)
	case "ci":
		return cmdWatch(args[1:], true)
	default:
		return fmt.Errorf("unknown command %q (run audit-engine --help)", args[0])
	}
}

func printHelp() {
	fmt.Print(`audit-engine ` + version + `

Usage:
  audit-engine version | state-root | --help
  audit-engine graph overview --task <id> [--program <slug>] [--json]
  audit-engine task run --program <slug> [--goal ".."] [--task <id>] [--deterministic]
                          [--verify] [--max-rounds N] [--workers N] [--json]
  audit-engine task list [--json]
  audit-engine task status <id> [--json]
  audit-engine task approvals <id> [--status pending|approved|rejected|all] [--json]
  audit-engine task approve <task> <approval-id> [--by name] [--reason text]
  audit-engine task reject <task> <approval-id> [--by name] [--reason text]
  audit-engine task hint <task> <text> | audit-engine task message <task> <text>
  audit-engine task pause|resume|drain|panic <task> [--reason text] [--kill-sandboxes]
  audit-engine panic [--task <id>] [--all] [--reason text] [--kill-sandboxes]
  audit-engine proxy serve [--addr 127.0.0.1:8788] [--program <slug>] [--state-dir dir]
                              [--residential] [--upstream url] [--country us] [--query city]
  audit-engine verify --task <id> --finding <id> [--plan file] [--steps file] [--json]
  audit-engine fix --task <id> --finding <id> --repo <dir> [--dry-run] [--branch name]
                      [--pr] [--test-command ".."] [--instructions text] [--json]
  audit-engine retest --task <id> --finding <id> [--url URL --method GET
                         --vulnerable-status 200] [--checks file.json] [--bypass file.json] [--json]
  audit-engine matrix --config <file.json> [--json]
  audit-engine surface plan --surface web-api|network|mobile|agent-mcp --target <value> [--json]
  audit-engine context collect --program <slug> --dir <repo> [--json]
  audit-engine sandbox run --program <slug> [--code text|--file path] [--command cmd] [--json]
  audit-engine preflight --program <slug> [--task <id>] [--json]
  audit-engine watch --program <slug> [--once] [--interval 60] [--json]
  audit-engine ci --program <slug> [--repo <dir>] [--goal ".."] [--fail-on-findings] [--json]
`)
}

type flagMap map[string]string

func parseFlags(args []string, bools map[string]bool) (flagMap, []string, error) {
	flags := flagMap{}
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "--") {
			pos = append(pos, a)
			continue
		}
		nameVal := strings.TrimPrefix(a, "--")
		name, val := nameVal, ""
		if idx := strings.Index(nameVal, "="); idx >= 0 {
			name, val = nameVal[:idx], nameVal[idx+1:]
		}
		if bools[name] {
			if val == "" {
				val = "true"
			}
			flags[name] = val
			continue
		}
		if val == "" {
			if i+1 >= len(args) {
				return nil, nil, fmt.Errorf("flag --%s needs a value", name)
			}
			i++
			val = args[i]
		}
		flags[name] = val
	}
	return flags, pos, nil
}

func (f flagMap) bool(name string) bool {
	v := strings.ToLower(strings.TrimSpace(f[name]))
	return v == "true" || v == "1" || v == "yes"
}

func (f flagMap) str(name, fallback string) string {
	if v, ok := f[name]; ok && v != "" {
		return v
	}
	return fallback
}

func (f flagMap) int(name string, fallback int) int {
	raw := strings.TrimSpace(f[name])
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return v
}

func repoRoot() string {
	if value := strings.TrimSpace(os.Getenv("AUDIT_REPO_ROOT")); value != "" {
		return value
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "."
	}
	for dir := cwd; ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, "package.json")); err == nil {
			return dir
		}
		if filepath.Dir(dir) == dir {
			return cwd
		}
	}
}

func cliPath(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	base := strings.TrimSpace(os.Getenv("AUDIT_CWD"))
	if base == "" {
		base = repoRoot()
	}
	return filepath.Join(base, p)
}

func printJSON(v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(data))
	return nil
}

func cmdGraph(args []string) error {
	if len(args) == 0 || args[0] != "overview" {
		return errors.New("usage: audit-engine graph overview --task <id> [--program <slug>] [--json]")
	}
	flags, _, err := parseFlags(args[1:], map[string]bool{"json": true})
	if err != nil {
		return err
	}
	taskID := flags.str("task", "")
	if taskID == "" {
		return errors.New("--task is required")
	}
	s := store.Default()
	state, err := s.LoadTaskState(taskID)
	if err != nil {
		return err
	}
	program := flags.str("program", state.Program)
	exploration, err := s.LoadExplorationGraph(taskID)
	if err != nil {
		return err
	}
	var assets *model.AssetGraph
	if program != "" {
		assets, err = s.LoadAssetGraph(program)
		if err != nil {
			return err
		}
	}
	overview := graph.Overview(assets, exploration)
	if flags.bool("json") {
		return printJSON(overview)
	}
	fmt.Print(graph.Describe(overview))
	return nil
}

func cmdTask(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: audit-engine task <run|list|status|graph|approvals|approve|reject|hint|message|pause|resume|drain|panic> ...")
	}
	sub := args[0]
	rest := args[1:]
	s := store.Default()
	switch sub {
	case "run":
		flags, _, err := parseFlags(rest, map[string]bool{"deterministic": true, "verify": true, "json": true})
		if err != nil {
			return err
		}
		program := flags.str("program", "")
		if program == "" {
			return errors.New("--program is required")
		}
		opts := RunOptions{
			TaskID:            flags.str("task", ""),
			Program:           program,
			Goal:              flags.str("goal", ""),
			RepoRoot:          repoRoot(),
			Deterministic:     flags.bool("deterministic"),
			VerifyFindings:    flags.bool("verify"),
			MaxRounds:         flags.int("max-rounds", 20),
			MaxIntentsPerTick: flags.int("max-intents", 0),
			ContextDir:        flags.str("context-dir", ""),
		}
		if flags.bool("verify") {
			opts.Verify = func(ctx context.Context, taskID string) (map[string]*model.Verification, error) {
				v := verify.New(s)
				v.LLM = VerifyLLM(LoadLLMClient())
				return v.VerifyAll(ctx, taskID, verify.Options{})
			}
		}
		summary, err := NewRunner(s).RunTask(context.Background(), opts)
		if err != nil {
			return err
		}
		if flags.bool("json") {
			return printJSON(summary)
		}
		fmt.Printf("task %s status=%s rounds=%d intents=%d findings=%d verified=%d tokens=%d\n",
			summary.TaskID, summary.Status, summary.Rounds, summary.Intents, summary.Findings, summary.Verified, summary.Tokens)
		return nil
	case "list":
		flags, _, err := parseFlags(rest, map[string]bool{"json": true})
		if err != nil {
			return err
		}
		ids, err := s.ListTasks()
		if err != nil {
			return err
		}
		var rows []map[string]any
		for _, id := range ids {
			state, err := s.LoadTaskState(id)
			if err != nil {
				continue
			}
			rows = append(rows, map[string]any{
				"id": id, "program": state.Program, "goal": state.Goal, "status": state.Status,
				"updated_at": state.UpdatedAt, "findings": len(state.Findings), "intents": len(state.Intents),
			})
		}
		if flags.bool("json") {
			if rows == nil {
				rows = []map[string]any{}
			}
			return printJSON(rows)
		}
		for _, row := range rows {
			fmt.Printf("%s\t%s\t%s\t%d findings\n", row["id"], row["status"], row["program"], row["findings"])
		}
		return nil
	case "status":
		flags, pos, err := parseFlags(rest, map[string]bool{"json": true})
		if err != nil {
			return err
		}
		if len(pos) == 0 {
			return errors.New("usage: audit-engine task status <id>")
		}
		taskID := pos[0]
		state, err := s.LoadTaskState(taskID)
		if err != nil {
			return err
		}
		exploration, err := s.LoadExplorationGraph(taskID)
		if err != nil {
			return err
		}
		assets, _ := s.LoadAssetGraph(state.Program)
		ctrl, _ := control.Read(s, taskID)
		approvals, _ := approval.List(s, taskID, "pending")
		out := map[string]any{
			"state": state, "overview": graph.Overview(assets, exploration),
			"control": ctrl, "pending_approvals": approvals,
		}
		if flags.bool("json") {
			return printJSON(out)
		}
		fmt.Printf("task=%s program=%s status=%s findings=%d intents=%d\n", state.ID, state.Program, state.Status, len(state.Findings), len(state.Intents))
		if ctrl.Paused || ctrl.Panicked || ctrl.Drained {
			fmt.Printf("control paused=%v panicked=%v drained=%v reason=%s\n", ctrl.Paused, ctrl.Panicked, ctrl.Drained, ctrl.Reason)
		}
		fmt.Print(graph.Describe(graph.Overview(assets, exploration)))
		return nil
	case "graph":
		if len(rest) == 0 {
			return errors.New("usage: audit-engine task graph <id>")
		}
		return cmdGraph(append([]string{"overview", "--task", rest[0]}, rest[1:]...))
	case "approvals":
		flags, pos, err := parseFlags(rest, map[string]bool{"json": true})
		if err != nil {
			return err
		}
		if len(pos) == 0 {
			return errors.New("usage: audit-engine task approvals <task>")
		}
		list, err := approval.List(s, pos[0], flags.str("status", "pending"))
		if err != nil {
			return err
		}
		if flags.bool("json") {
			return printJSON(list)
		}
		for _, a := range list {
			fmt.Printf("%s\t%s\t%s\t%s\n", a.ID, a.Status, a.Kind, a.Title)
		}
		return nil
	case "approve", "reject":
		flags, pos, err := parseFlags(rest, map[string]bool{})
		if err != nil {
			return err
		}
		if len(pos) < 2 {
			return fmt.Errorf("usage: audit-engine task %s <task> <approval-id>", sub)
		}
		a, err := approval.Decide(s, pos[0], pos[1], sub == "approve", flags.str("by", "cli"), flags.str("reason", ""))
		if err != nil {
			return err
		}
		return printJSON(a)
	case "hint", "message":
		flags, pos, err := parseFlags(rest, map[string]bool{"json": true})
		if err != nil {
			return err
		}
		if len(pos) < 2 {
			return fmt.Errorf("usage: audit-engine task %s <task> <text>", sub)
		}
		taskID := pos[0]
		text := strings.Join(pos[1:], " ")
		g, err := s.LoadExplorationGraph(taskID)
		if err != nil {
			return err
		}
		node := graph.AddNode(g, model.NodeHint, text, map[string]any{"kind": sub, "text": text})
		if err := s.SaveExplorationGraph(g); err != nil {
			return err
		}
		_ = s.AppendEvent(taskID, map[string]any{"type": sub, "node_id": node.ID, "text": text})
		if flags.bool("json") {
			return printJSON(node)
		}
		fmt.Println(node.ID)
		return nil
	case "pause", "resume", "drain", "panic":
		flags, pos, err := parseFlags(rest, map[string]bool{"kill-sandboxes": true})
		if err != nil {
			return err
		}
		if len(pos) == 0 {
			return fmt.Errorf("usage: audit-engine task %s <task>", sub)
		}
		taskID := pos[0]
		switch sub {
		case "pause":
			err = control.Pause(s, taskID, flags.str("reason", ""))
		case "resume":
			err = control.Resume(s, taskID)
		case "drain":
			err = control.Drain(s, taskID, flags.str("reason", ""))
		case "panic":
			err = control.Panic(s, taskID, flags.str("reason", "panic from cli"), flags.bool("kill-sandboxes"))
		}
		if err != nil {
			return err
		}
		c, _ := control.Read(s, taskID)
		return printJSON(c)
	default:
		return fmt.Errorf("unknown task subcommand %q", sub)
	}
}

func cmdPanic(args []string) error {
	flags, _, err := parseFlags(args, map[string]bool{"all": true, "kill-sandboxes": true, "json": true})
	if err != nil {
		return err
	}
	s := store.Default()
	reason := flags.str("reason", "panic from cli")
	if taskID := flags.str("task", ""); taskID != "" {
		if err := control.Panic(s, taskID, reason, flags.bool("kill-sandboxes")); err != nil {
			return err
		}
		c, _ := control.Read(s, taskID)
		return printJSON(c)
	}
	if err := control.PanicAll(s, reason); err != nil {
		return err
	}
	if flags.bool("kill-sandboxes") {
		if ids, err := s.ListTasks(); err == nil {
			for _, id := range ids {
				_ = control.Panic(s, id, reason, true)
			}
		}
	}
	c, _ := control.ReadGlobalPanic(s)
	return printJSON(c)
}

func cmdProxy(args []string) error {
	if len(args) == 0 || args[0] != "serve" {
		return errors.New("usage: audit-engine proxy serve [--addr 127.0.0.1:8788] [--program slug] [--residential]")
	}
	flags, _, err := parseFlags(args[1:], map[string]bool{
		"residential": true, "reject-out-of-scope": true, "json": true,
	})
	if err != nil {
		return err
	}
	stateDir := flags.str("state-dir", store.DefaultRoot())
	opts := proxy.Options{
		Addr:             flags.str("addr", "127.0.0.1:8788"),
		StateDir:         stateDir,
		EvidenceDir:      flags.str("evidence-dir", filepath.Join(stateDir, "proxy", "evidence")),
		TaskID:           flags.str("task", ""),
		RejectOutOfScope: flags.bool("reject-out-of-scope"),
		UpstreamProxyURL: flags.str("upstream", strings.TrimSpace(os.Getenv("AUDIT_PROXY_UPSTREAM_URL"))),
	}
	if program := flags.str("program", ""); program != "" {
		data, err := os.ReadFile(filepath.Join(repoRoot(), "programs", program+".json"))
		if err != nil {
			return fmt.Errorf("load program %s: %w", program, err)
		}
		sc, err := scope.ParseProgram(data)
		if err != nil {
			return err
		}
		opts.ScopeCheck = func(host, port string) bool {
			target := host
			if port != "" {
				target = host + ":" + port
			}
			return scope.MatchScope(sc, target).InScope
		}
	}
	var manager *urnetwork.Manager
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if flags.bool("residential") || urnetwork.IsConfigured(nil) {
		manager = urnetwork.NewManager(urnetwork.ManagerOptions{
			Query:          flags.str("query", os.Getenv("AUDIT_PROXY_LOCATION_QUERY")),
			Country:        flags.str("country", os.Getenv("AUDIT_PROXY_COUNTRY")),
			LocationID:     flags.str("location", os.Getenv("AUDIT_PROXY_LOCATION_ID")),
			StaticProxyURL: opts.UpstreamProxyURL,
		})
		exit, err := manager.Acquire(ctx, "proxy")
		if err != nil {
			return fmt.Errorf("residential proxy: %w", err)
		}
		if exit != nil && !exit.Direct {
			opts.UpstreamProxyURL = exit.ProxyURL
		}
	}
	defer func() {
		if manager != nil {
			_ = manager.Close(context.Background())
		}
	}()
	server, err := proxy.NewServer(opts)
	if err != nil {
		return err
	}
	if err := server.Start(ctx); err != nil {
		return err
	}
	info := map[string]any{
		"proxy_url": server.URL(), "ca_path": server.CAPath(), "evidence": server.EvidencePath(),
		"residential": manager != nil,
	}
	if flags.bool("json") {
		_ = printJSON(info)
	} else {
		fmt.Printf("proxy %s (CA %s, evidence %s)\n", server.URL(), server.CAPath(), server.EvidencePath())
	}
	<-ctx.Done()
	_ = server.Close()
	return nil
}

func findFinding(s *store.Store, taskID, findingID string) (*model.TaskState, *model.ExplorationGraph, *model.Finding, error) {
	state, err := s.LoadTaskState(taskID)
	if err != nil {
		return nil, nil, nil, err
	}
	g, err := s.LoadExplorationGraph(taskID)
	if err != nil {
		return nil, nil, nil, err
	}
	if f := state.Findings[findingID]; f != nil {
		return state, g, f, nil
	}
	if node := g.Nodes[findingID]; node != nil && node.Type == model.NodeFinding {
		f := graph.FindingFromNode(node)
		f.TaskID = taskID
		f.Program = state.Program
		return state, g, f, nil
	}
	return state, g, nil, fmt.Errorf("finding %q not found in task %q", findingID, taskID)
}

func cmdVerify(args []string) error {
	flags, _, err := parseFlags(args, map[string]bool{"json": true, "sandbox": true})
	if err != nil {
		return err
	}
	taskID, findingID := flags.str("task", ""), flags.str("finding", "")
	if taskID == "" || findingID == "" {
		return errors.New("--task and --finding are required")
	}
	s := store.Default()
	v := verify.New(s)
	v.LLM = VerifyLLM(LoadLLMClient())
	v.Timeout = time.Duration(flags.int("timeout", 60)) * time.Second
	if flags.bool("sandbox") {
		if state, err := s.LoadTaskState(taskID); err == nil {
			v.Sandbox = verifySandboxFor(state.Program, repoRoot())
		}
	}
	opts := verify.Options{Worker: "cli-verifier"}
	if planFile := flags.str("plan", ""); planFile != "" {
		data, err := os.ReadFile(cliPath(planFile))
		if err != nil {
			return err
		}
		plan, err := verify.ParsePlan(string(data))
		if err != nil {
			return err
		}
		opts.Plan = plan
	}
	if stepsFile := flags.str("steps", ""); stepsFile != "" {
		data, err := os.ReadFile(cliPath(stepsFile))
		if err != nil {
			return err
		}
		var steps []verify.Step
		if err := json.Unmarshal(data, &steps); err != nil {
			var plan verify.Plan
			if err2 := json.Unmarshal(data, &plan); err2 != nil {
				return err
			}
			steps = plan.Steps
		}
		opts.Steps = steps
	}
	verification, err := v.VerifyFinding(context.Background(), taskID, findingID, opts)
	if err != nil {
		return err
	}
	if flags.bool("json") {
		return printJSON(verification)
	}
	fmt.Printf("verify %s: %s (proof=%s) %s\n", findingID, verification.Verdict, verification.ProofLevel, verification.Notes)
	return nil
}

func cmdFix(args []string) error {
	flags, _, err := parseFlags(args, map[string]bool{"json": true, "dry-run": true, "pr": true})
	if err != nil {
		return err
	}
	taskID, findingID, repo := flags.str("task", ""), flags.str("finding", ""), cliPath(flags.str("repo", ""))
	if taskID == "" || findingID == "" || repo == "" {
		return errors.New("--task, --finding and --repo are required")
	}
	s := store.Default()
	state, g, finding, err := findFinding(s, taskID, findingID)
	if err != nil {
		return err
	}
	req := autofix.Request{
		RepoDir: repo, TaskID: taskID, FindingID: findingID, Finding: finding,
		Title: finding.Title, Description: finding.Description, Severity: finding.Severity,
		Category: finding.Category, Remediation: finding.Remediation, Endpoint: finding.Endpoint,
		Instructions: flags.str("instructions", ""), Branch: flags.str("branch", ""),
		TestCommand: flags.str("test-command", ""), DryRun: flags.bool("dry-run"), NoPR: !flags.bool("pr"),
		Owner: flags.str("owner", ""), Repository: flags.str("repository", ""),
		LLM: AutofixLLM(LoadLLMClient()), Store: s, StateDir: s.Root,
	}
	if patchFile := flags.str("patch", ""); patchFile != "" {
		data, err := os.ReadFile(cliPath(patchFile))
		if err != nil {
			return err
		}
		req.Patch = string(data)
	}
	result, err := autofix.GeneratePatch(context.Background(), req)
	if result != nil {
		if finding.Patch == nil {
			finding.Patch = &model.PatchResult{}
		}
		*finding.Patch = *result
		finding.UpdatedAt = time.Now().UTC()
		state.Findings[finding.ID] = finding
		graph.RecordFindingNode(g, finding)
		_ = s.SaveTaskState(state)
		_ = s.SaveExplorationGraph(g)
	}
	if err != nil {
		if result != nil && flags.bool("json") {
			_ = printJSON(result)
		}
		return err
	}
	if flags.bool("json") {
		return printJSON(result)
	}
	fmt.Printf("fix %s: status=%s branch=%s files=%d tests=%v\n", findingID, result.Status, result.Branch, len(result.Files), result.TestsPassed)
	return nil
}

func cmdRetest(args []string) error {
	flags, _, err := parseFlags(args, map[string]bool{"json": true, "sandbox": true})
	if err != nil {
		return err
	}
	taskID, findingID := flags.str("task", ""), flags.str("finding", "")
	if taskID == "" || findingID == "" {
		return errors.New("--task and --finding are required")
	}
	s := store.Default()
	req := retest.Request{TaskID: taskID, FindingID: findingID, Worker: flags.str("worker", "cli-retest")}
	if checksFile := flags.str("checks", ""); checksFile != "" {
		data, err := os.ReadFile(cliPath(checksFile))
		if err != nil {
			return err
		}
		trimmed := strings.TrimSpace(string(data))
		if strings.HasPrefix(trimmed, "[") {
			if err := json.Unmarshal(data, &req.Checks); err != nil {
				return err
			}
		} else {
			var wrapper struct {
				Checks         []retest.Check      `json:"checks"`
				BypassVariants []retest.Variant    `json:"bypass_variants"`
				Expected       *retest.Expectation `json:"expected"`
				Vulnerable     *retest.Expectation `json:"vulnerable"`
			}
			if err := json.Unmarshal(data, &wrapper); err != nil {
				return err
			}
			req.Checks = wrapper.Checks
			req.BypassVariants = wrapper.BypassVariants
			req.Expected = wrapper.Expected
			req.Vulnerable = wrapper.Vulnerable
		}
	}
	if bypassFile := flags.str("bypass", ""); bypassFile != "" {
		data, err := os.ReadFile(cliPath(bypassFile))
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &req.BypassVariants); err != nil {
			return err
		}
	}
	if url := flags.str("url", ""); url != "" {
		status := flags.int("vulnerable-status", 200)
		check := retest.Check{
			Name: flags.str("name", "baseline"), Kind: "http", URL: url,
			Method: flags.str("method", "GET"),
			Expect: &retest.Expectation{Status: status},
		}
		if body := flags.str("body", ""); body != "" {
			check.Body = body
		}
		req.Checks = append(req.Checks, check)
		if fixed := flags.int("fixed-status", 0); fixed > 0 {
			req.Expected = &retest.Expectation{Status: fixed}
		}
	}
	retester := retest.New(s)
	retester.HTTP = &http.Client{Timeout: 30 * time.Second}
	if flags.bool("sandbox") {
		if state, err := s.LoadTaskState(taskID); err == nil {
			retester.Sandbox = retestSandboxFor(state.Program, repoRoot())
		}
	}
	result, err := retester.Retest(context.Background(), req)
	if err != nil {
		return err
	}
	if flags.bool("json") {
		return printJSON(result)
	}
	fmt.Printf("retest %s: %s %s\n", findingID, result.Status, result.Notes)
	return nil
}

func cmdMatrix(args []string) error {
	flags, pos, err := parseFlags(args, map[string]bool{"json": true})
	if err != nil {
		return err
	}
	configPath := flags.str("config", "")
	if configPath == "" && len(pos) > 0 {
		configPath = pos[0]
	}
	if configPath == "" {
		return errors.New("--config is required")
	}
	data, err := os.ReadFile(cliPath(configPath))
	if err != nil {
		return err
	}
	var cfg matrix.Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return err
	}
	cfg.Client = &http.Client{Timeout: 30 * time.Second}
	result, err := matrix.Run(context.Background(), cfg)
	if err != nil {
		return err
	}
	if flags.bool("json") {
		return printJSON(result)
	}
	fmt.Printf("matrix roles=%d targets=%d cells=%d findings=%d\n", result.Summary.Roles, result.Summary.Targets, result.Summary.Cells, len(result.Findings()))
	for _, f := range result.Findings() {
		fmt.Printf("  finding [%s] %s\n", f.Severity, f.Title)
	}
	return nil
}

func cmdPreflight(args []string) error {
	flags, _, err := parseFlags(args, map[string]bool{"json": true})
	if err != nil {
		return err
	}
	program := flags.str("program", "")
	if program == "" {
		return errors.New("--program is required")
	}
	s := store.Default()
	data, err := os.ReadFile(filepath.Join(repoRoot(), "programs", program+".json"))
	if err != nil {
		return err
	}
	sc, err := scope.ParseProgram(data)
	if err != nil {
		return err
	}
	cfg := budget.ConfigFromEnv(nil)
	report := preflight.Run(context.Background(), preflight.Options{
		Store: s, TaskID: flags.str("task", ""), Scope: sc, Budget: &cfg,
	})
	if flags.bool("json") {
		return printJSON(report)
	}
	fmt.Print(report.Text())
	if report.ExitCode() != 0 {
		return errors.New("preflight failed")
	}
	return nil
}

func cmdWatch(args []string, ci bool) error {
	flags, _, err := parseFlags(args, map[string]bool{
		"once": true, "json": true, "fail-on-findings": true, "deterministic": true,
	})
	if err != nil {
		return err
	}
	program := flags.str("program", "")
	if program == "" {
		return errors.New("--program is required")
	}
	interval := time.Duration(flags.int("interval", 60)) * time.Second
	if interval <= 0 {
		interval = time.Minute
	}
	root := repoRoot()
	runOnce := func() (*RunSummary, error) {
		taskID := flags.str("task", "")
		if taskID == "" {
			taskID = fmt.Sprintf("watch-%s-%d", program, time.Now().UnixNano())
		}
		opts := RunOptions{
			TaskID: taskID, Program: program, Goal: flags.str("goal", ""),
			RepoRoot: flags.str("repo", root), Deterministic: flags.bool("deterministic"),
		}
		return NewRunner(store.Default()).RunTask(context.Background(), opts)
	}
	if ci || flags.bool("once") {
		summary, err := runOnce()
		if err != nil {
			return err
		}
		if flags.bool("json") {
			if err := printJSON(summary); err != nil {
				return err
			}
		} else {
			fmt.Printf("ci %s: status=%s findings=%d verified=%d\n", program, summary.Status, summary.Findings, summary.Verified)
		}
		if flags.bool("fail-on-findings") && summary.Findings > 0 {
			return fmt.Errorf("%d finding(s) reported", summary.Findings)
		}
		return nil
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	for {
		summary, err := runOnce()
		if err != nil {
			return err
		}
		if flags.bool("json") {
			_ = printJSON(summary)
		} else {
			fmt.Printf("watch %s: %s findings=%d\n", program, summary.Status, summary.Findings)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}
