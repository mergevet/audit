// Package worker executes claimed intents. It runs an LLM tool-calling loop
// when an LLM client is configured and a deterministic scripted loop when the
// LLM is nil.
package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mergevet/audit/engine/internal/budget"
	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/llm"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
	"github.com/mergevet/audit/engine/internal/tools"
	"github.com/mergevet/audit/engine/internal/traces"
)

// Worker runs intents one at a time and records traces and budget usage.
type Worker struct {
	ID            string
	Store         *store.Store
	LLM           *llm.Client
	Registry      *tools.Registry
	Budget        *budget.Tracker
	Env           *tools.Env
	MaxTurns      int
	LeaseDuration time.Duration
	SystemPrompt  string
}

// New builds a Worker. A nil registry selects the built-in tool registry.
func New(id string, s *store.Store, client *llm.Client, registry *tools.Registry, tracker *budget.Tracker) *Worker {
	if registry == nil {
		registry = tools.NewRegistry()
	}
	if strings.TrimSpace(id) == "" {
		id = "worker"
	}
	return &Worker{
		ID:       id,
		Store:    s,
		LLM:      client,
		Registry: registry,
		Budget:   tracker,
	}
}

// NewWorker is an alias for New.
func NewWorker(id string, s *store.Store, client *llm.Client, registry *tools.Registry, tracker *budget.Tracker) *Worker {
	return New(id, s, client, registry, tracker)
}

// ClaimNext claims the first pending intent whose dependencies are done.
// It updates state and persists it when a store is configured.
func (w *Worker) ClaimNext(state *model.TaskState) *model.Intent {
	if state == nil {
		return nil
	}
	if state.Control.Panicked || state.Control.Paused || state.Control.Drained {
		return nil
	}
	if state.Intents == nil {
		return nil
	}
	ids := make([]string, 0, len(state.Intents))
	for id := range state.Intents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	// Prefer older intents when creation timestamps differ.
	sort.SliceStable(ids, func(i, j int) bool {
		return intentCreatedBefore(state.Intents[ids[i]], state.Intents[ids[j]])
	})
	if w.ID == "" {
		w.ID = "worker"
	}
	now := time.Now().UTC()
	for _, id := range ids {
		intent := state.Intents[id]
		if intent == nil {
			continue
		}
		if intent.Status == "" {
			intent.Status = model.StatusPending
		}
		if intent.Status != model.StatusPending {
			continue
		}
		if !depsSatisfied(state, intent) {
			continue
		}
		lease := now.Add(w.leaseDuration(state, intent))
		intent.Status = model.StatusClaimed
		intent.ClaimedBy = w.ID
		intent.LeaseUntil = &lease
		intent.Attempts++
		intent.UpdatedAt = now
		setTodoStatus(state, intent.ID, model.StatusClaimed)
		if w.Store != nil {
			_ = w.Store.SaveTaskState(state)
		}
		return intent
	}
	return nil
}

func intentCreatedBefore(a, b *model.Intent) bool {
	if a == nil {
		return false
	}
	if b == nil {
		return true
	}
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.Before(b.CreatedAt)
	}
	return a.ID < b.ID
}

type outcome struct {
	status  string
	reason  string
	content string
	steps   []any
	tokens  int
	turns   int
	fatal   error
}

type toolStep struct {
	Tool  string
	Input map[string]any
}

// RunIntent claims and executes one intent. It always releases the claim and
// sets the intent status to done or failed with a result payload.
func (w *Worker) RunIntent(ctx context.Context, state *model.TaskState, assets *model.AssetGraph, exploration *model.ExplorationGraph, intent *model.Intent) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if state == nil {
		return errors.New("worker: nil state")
	}
	if intent == nil {
		return errors.New("worker: nil intent")
	}
	if strings.TrimSpace(intent.ID) == "" {
		intent.ID = store.NewID("intent")
	}
	if exploration == nil {
		exploration = graph.NewExplorationGraph(state.ID, state.Program)
	}
	if w.ID == "" {
		w.ID = "worker"
	}
	if w.Registry == nil {
		w.Registry = tools.NewRegistry()
	}
	if state.Intents == nil {
		state.Intents = map[string]*model.Intent{}
	}
	state.Intents[intent.ID] = intent
	if intent.Status == model.StatusDone && intent.Result != nil {
		return nil
	}
	now := time.Now().UTC()
	if intent.CreatedAt.IsZero() {
		intent.CreatedAt = now
	}
	if intent.Status == "" {
		intent.Status = model.StatusPending
	}
	// Claim if not already claimed by this worker.
	if intent.ClaimedBy != w.ID || (intent.Status != model.StatusClaimed && intent.Status != model.StatusRunning) {
		intent.Attempts++
		intent.ClaimedBy = w.ID
	}
	intent.Status = model.StatusRunning
	lease := now.Add(w.leaseDuration(state, intent))
	intent.LeaseUntil = &lease
	intent.UpdatedAt = now

	tracker := w.trackerFor(state)
	start := time.Now()
	deadline := tracker.Deadline(start)
	maxTurns := w.maxTurns(tracker, intent)
	runCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	env := w.envFor(state, assets)
	rec := traces.NewRecorder(w.Store, state.ID, w.ID)
	rec.IntentID = intent.ID

	if err := w.persist(state, exploration); err != nil {
		return err
	}

	var out outcome
	mode := "llm"
	if w.LLM == nil {
		mode = "scripted"
		out = w.runScripted(runCtx, state, exploration, intent, tracker, &env, rec, maxTurns, deadline)
	} else {
		out = w.runLLM(runCtx, state, assets, exploration, intent, tracker, &env, rec, maxTurns, deadline)
	}
	if out.status == "" {
		if out.reason == "done" || out.reason == "" {
			out.status = model.StatusDone
			if out.reason == "" {
				out.reason = "done"
			}
		} else {
			out.status = model.StatusFailed
		}
	}
	return w.finalize(start, state, exploration, intent, tracker, rec, mode, out)
}

func (w *Worker) runScripted(runCtx context.Context, state *model.TaskState, exploration *model.ExplorationGraph, intent *model.Intent, tracker *budget.Tracker, env *tools.Env, rec *traces.Recorder, maxTurns int, deadline time.Time) outcome {
	out := outcome{}
	steps := extractSteps(intent)
	if len(steps) == 0 {
		steps = []toolStep{{Tool: "graph_overview", Input: map[string]any{"task_id": state.ID, "program": state.Program}}}
	}
	for _, step := range steps {
		if out.turns >= maxTurns {
			out.reason = "max_turns"
			return out
		}
		if reason := stopReason(runCtx, state, deadline); reason != "" {
			out.reason = reason
			return out
		}
		if tracker.IntentExhausted(intent.ID) {
			out.reason = "intent_budget"
			return out
		}
		if tracker.RemainingTurns() <= 0 || tracker.RemainingTokens() <= 0 {
			out.reason = "task_budget"
			return out
		}
		tracker.AddIntentUsage(intent.ID, 0, 1)
		out.turns++
		w.syncUsage(state, tracker)
		if w.Store != nil {
			if err := w.Store.SaveTaskState(state); err != nil {
				out.reason = "persist_error"
				out.fatal = err
				return out
			}
		}
		output, err := w.Registry.Run(runCtx, env, step.Tool, cloneInput(step.Input))
		stepResult := map[string]any{"tool": step.Tool, "ok": err == nil}
		entry := model.TraceEntry{Kind: "tool", Tool: step.Tool, Input: cloneInput(step.Input), Output: traceOutput(output), Turns: 1}
		if err != nil {
			entry.Error = err.Error()
			stepResult["error"] = err.Error()
		} else {
			stepResult["output"] = traceOutput(output)
		}
		_ = rec.Append(entry)
		out.steps = append(out.steps, stepResult)
		if w.Store != nil {
			w.reload(state, exploration, intent)
		}
		if err != nil {
			out.reason = "tool_error"
			out.fatal = err
			return out
		}
	}
	out.reason = "done"
	out.status = model.StatusDone
	return out
}

func (w *Worker) runLLM(runCtx context.Context, state *model.TaskState, assets *model.AssetGraph, exploration *model.ExplorationGraph, intent *model.Intent, tracker *budget.Tracker, env *tools.Env, rec *traces.Recorder, maxTurns int, deadline time.Time) outcome {
	out := outcome{}
	messages := []llm.Message{
		{Role: "system", Content: w.systemPrompt()},
		{Role: "user", Content: buildUserMessage(state, assets, exploration, intent)},
	}
	toolDefs := w.Registry.Definitions()
	for {
		if out.turns >= maxTurns {
			out.reason = "max_turns"
			return out
		}
		if reason := stopReason(runCtx, state, deadline); reason != "" {
			out.reason = reason
			return out
		}
		if tracker.IntentExhausted(intent.ID) {
			out.reason = "intent_budget"
			return out
		}
		if tracker.RemainingTurns() <= 0 || tracker.RemainingTokens() <= 0 {
			out.reason = "task_budget"
			return out
		}
		resp, err := w.LLM.Chat(runCtx, messages, llm.ChatOptions{Tools: toolDefs})
		if err != nil {
			reason := stopReason(runCtx, state, deadline)
			if reason == "" {
				reason = "llm_error"
			}
			out.reason = reason
			if reason == "llm_error" {
				out.fatal = err
			}
			_ = rec.Append(model.TraceEntry{Kind: "llm_error", Error: err.Error(), Turns: 1})
			return out
		}
		tokens := responseTokens(resp)
		out.turns++
		out.tokens += tokens
		tracker.AddIntentUsage(intent.ID, tokens, 1)

		briefCalls := make([]map[string]any, 0, len(resp.ToolCalls))
		for _, call := range resp.ToolCalls {
			briefCalls = append(briefCalls, map[string]any{
				"id":        call.ID,
				"name":      call.Function.Name,
				"arguments": truncateString(call.Function.Arguments, 1000),
			})
		}
		_ = rec.Append(model.TraceEntry{
			Kind:  "llm_response",
			Input: map[string]any{"turn": out.turns, "model": resp.Model},
			Output: map[string]any{
				"content":       truncateString(resp.Content, 4000),
				"tool_calls":    briefCalls,
				"finish_reason": resp.FinishReason,
			},
			Tokens: tokens,
			Turns:  1,
		})
		if len(resp.ToolCalls) == 0 {
			out.content = resp.Content
			out.reason = "done"
			out.status = model.StatusDone
			messages = append(messages, llm.Message{Role: "assistant", Content: resp.Content})
			return out
		}
		calls := make([]llm.ToolCall, len(resp.ToolCalls))
		for i, call := range resp.ToolCalls {
			if call.Type == "" {
				call.Type = "function"
			}
			if call.ID == "" {
				call.ID = fmt.Sprintf("call_%d", out.turns*100+i+1)
			}
			calls[i] = call
		}
		messages = append(messages, llm.Message{Role: "assistant", Content: resp.Content, ToolCalls: calls})

		w.syncUsage(state, tracker)
		if w.Store != nil {
			if err := w.Store.SaveTaskState(state); err != nil {
				out.reason = "persist_error"
				out.fatal = err
				return out
			}
		}

		for _, call := range calls {
			if reason := stopReason(runCtx, state, deadline); reason != "" {
				out.reason = reason
				return out
			}
			input, parseErr := parseArguments(call.Function.Arguments)
			if parseErr != nil {
				input = map[string]any{"raw": call.Function.Arguments}
			}
			output, toolErr := w.Registry.Run(runCtx, env, call.Function.Name, input)
			entry := model.TraceEntry{
				Kind:   "tool",
				Tool:   call.Function.Name,
				Input:  cloneInput(input),
				Output: traceOutput(output),
			}
			stepResult := map[string]any{"tool": call.Function.Name, "ok": toolErr == nil}
			if toolErr != nil {
				entry.Error = toolErr.Error()
				stepResult["error"] = toolErr.Error()
			} else {
				stepResult["output"] = traceOutput(output)
			}
			_ = rec.Append(entry)
			out.steps = append(out.steps, stepResult)

			var toolContent []byte
			if toolErr != nil {
				toolContent, _ = json.Marshal(map[string]any{"error": toolErr.Error()})
			} else {
				toolContent, _ = json.Marshal(output)
				if len(toolContent) == 0 {
					toolContent = []byte("null")
				}
			}
			messages = append(messages, llm.Message{
				Role:       "tool",
				ToolCallID: call.ID,
				Name:       call.Function.Name,
				Content:    truncateString(string(toolContent), 16000),
			})
			if w.Store != nil {
				w.reload(state, exploration, intent)
			}
			if reason := stopReason(runCtx, state, deadline); reason != "" {
				out.reason = reason
				return out
			}
		}
	}
}

func (w *Worker) finalize(started time.Time, state *model.TaskState, exploration *model.ExplorationGraph, intent *model.Intent, tracker *budget.Tracker, rec *traces.Recorder, mode string, out outcome) error {
	status := out.status
	if status == "" {
		if out.reason == "done" || out.reason == "" {
			status = model.StatusDone
			if out.reason == "" {
				out.reason = "done"
			}
		} else {
			status = model.StatusFailed
		}
	}
	now := time.Now().UTC()
	result := map[string]any{
		"intent_id":   intent.ID,
		"worker":      w.ID,
		"mode":        mode,
		"status":      status,
		"reason":      out.reason,
		"turns":       out.turns,
		"tokens":      out.tokens,
		"duration_ms": time.Since(started).Milliseconds(),
	}
	if out.content != "" {
		result["response"] = truncateString(out.content, 16000)
	}
	if len(out.steps) > 0 {
		result["steps"] = out.steps
	}
	if out.fatal != nil {
		result["error"] = out.fatal.Error()
	}

	w.syncUsage(state, tracker)
	intent.Status = status
	intent.Result = result
	intent.ClaimedBy = ""
	intent.LeaseUntil = nil
	intent.UpdatedAt = now

	if exploration.Nodes == nil {
		exploration.Nodes = map[string]*model.Node{}
	}
	if node := exploration.Nodes[intent.ID]; node != nil {
		if node.Data == nil {
			node.Data = map[string]any{}
		}
		node.Data["status"] = status
		node.Data["result"] = map[string]any{
			"reason": out.reason,
			"turns":  out.turns,
			"tokens": out.tokens,
		}
		node.UpdatedAt = now
		exploration.UpdatedAt = now
	}
	factTitle := fmt.Sprintf("Outcome: %s", truncateString(intent.Title, 100))
	factData := map[string]any{
		"intent_id": intent.ID,
		"status":    status,
		"reason":    out.reason,
		"turns":     out.turns,
		"tokens":    out.tokens,
		"worker":    w.ID,
	}
	if out.content != "" {
		factData["response"] = truncateString(out.content, 4000)
	}
	if out.fatal != nil {
		factData["error"] = out.fatal.Error()
	}
	fact := graph.AddNode(exploration, model.NodeFact, factTitle, factData)
	if exploration.Nodes[intent.ID] != nil {
		graph.AddEdge(exploration, intent.ID, fact.ID, model.EdgeYields)
	}

	// Mirror any findings recorded in the exploration graph into task state.
	if state.Findings == nil {
		state.Findings = map[string]*model.Finding{}
	}
	for _, node := range exploration.Nodes {
		if node == nil || node.Type != model.NodeFinding {
			continue
		}
		finding := graph.FindingFromNode(node)
		if finding.ID == "" {
			finding.ID = node.ID
		}
		if finding.TaskID == "" {
			finding.TaskID = state.ID
		}
		if finding.Program == "" {
			finding.Program = state.Program
		}
		state.Findings[finding.ID] = finding
	}
	setTodoStatus(state, intent.ID, status)

	if w.Store != nil {
		if err := w.persist(state, exploration); err != nil && out.fatal == nil {
			out.fatal = err
		}
	}
	kind := "intent_done"
	if status != model.StatusDone {
		kind = "intent_failed"
	}
	entry := model.TraceEntry{
		Kind:     kind,
		IntentID: intent.ID,
		Output: map[string]any{
			"status": status,
			"reason": out.reason,
			"turns":  out.turns,
			"tokens": out.tokens,
		},
		Tokens: out.tokens,
		Turns:  out.turns,
	}
	if out.fatal != nil {
		entry.Error = out.fatal.Error()
	}
	_ = rec.Append(entry)
	return out.fatal
}

func (w *Worker) systemPrompt() string {
	if strings.TrimSpace(w.SystemPrompt) != "" {
		return w.SystemPrompt
	}
	return "You are an autonomous security audit worker executing exactly one intent. " +
		"Use the provided tools to inspect assets and state, verify hypotheses with evidence, " +
		"and record facts, hints, findings and goal proofs through tools. " +
		"Ground every finding in tool output; never invent secrets or evidence. " +
		"When the intent is complete, reply with a concise summary and no tool calls."
}

func buildUserMessage(state *model.TaskState, assets *model.AssetGraph, exploration *model.ExplorationGraph, intent *model.Intent) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Task: %s\nProgram: %s\nGoal: %s\n", state.ID, state.Program, state.Goal)
	if state.Description != "" {
		fmt.Fprintf(&b, "Description: %s\n", state.Description)
	}
	fmt.Fprintf(&b, "\nIntent %s: %s\nWorker type: %s\n", intent.ID, intent.Title, intent.WorkerType)
	if intent.Objective != "" {
		fmt.Fprintf(&b, "Objective: %s\n", intent.Objective)
	}
	if intent.ProofCriteria != "" {
		fmt.Fprintf(&b, "Proof criteria: %s\n", intent.ProofCriteria)
	}
	if len(intent.AssetIDs) > 0 {
		b.WriteString("\nIntent assets:\n")
		for _, id := range intent.AssetIDs {
			if assets != nil && assets.Assets[id] != nil {
				asset := assets.Assets[id]
				fmt.Fprintf(&b, "- [%s] type=%s key=%s value=%s data=%s\n", asset.ID, asset.Type, asset.Key, asset.Value, compactJSON(asset.Data, 400))
				continue
			}
			fmt.Fprintf(&b, "- %s (not found in asset graph)\n", id)
		}
	}
	if exploration != nil {
		var facts, hints, findings []*model.Node
		for _, node := range exploration.Nodes {
			if node == nil {
				continue
			}
			switch node.Type {
			case model.NodeFact:
				facts = append(facts, node)
			case model.NodeHint:
				hints = append(hints, node)
			case model.NodeFinding:
				findings = append(findings, node)
			}
		}
		sortNodesByTime(facts)
		sortNodesByTime(hints)
		sortNodesByTime(findings)
		if len(facts) > 0 {
			b.WriteString("\nRelevant facts:\n")
			for i := len(facts) - 1; i >= 0 && i >= len(facts)-15; i-- {
				fmt.Fprintf(&b, "- %s: %s\n", facts[i].ID, truncateString(nodeText(facts[i]), 500))
			}
		}
		if len(hints) > 0 {
			b.WriteString("\nHints:\n")
			for i := len(hints) - 1; i >= 0 && i >= len(hints)-15; i-- {
				fmt.Fprintf(&b, "- %s: %s\n", hints[i].ID, truncateString(nodeText(hints[i]), 500))
			}
		}
		if len(findings) > 0 {
			b.WriteString("\nRecorded findings:\n")
			for i := len(findings) - 1; i >= 0 && i >= len(findings)-15; i-- {
				fmt.Fprintf(&b, "- %s: %s\n", findings[i].ID, truncateString(nodeText(findings[i]), 500))
			}
		}
	}
	b.WriteString("\nUse tools to make progress. Call prove_goal when the goal proof criteria are satisfied. " +
		"Finish with a short summary when done.\n")
	return b.String()
}

func nodeText(node *model.Node) string {
	if node == nil {
		return ""
	}
	if node.Data != nil {
		for _, key := range []string{"text", "content", "description", "title"} {
			if value, ok := node.Data[key].(string); ok && strings.TrimSpace(value) != "" {
				return value
			}
		}
	}
	return node.Title
}

func sortNodesByTime(nodes []*model.Node) {
	sort.SliceStable(nodes, func(i, j int) bool {
		if !nodes[i].CreatedAt.Equal(nodes[j].CreatedAt) {
			return nodes[i].CreatedAt.Before(nodes[j].CreatedAt)
		}
		return nodes[i].ID < nodes[j].ID
	})
}

func compactJSON(value any, max int) string {
	if value == nil {
		return "{}"
	}
	data, err := json.Marshal(value)
	if err != nil {
		return "{}"
	}
	return truncateString(string(data), max)
}

func extractSteps(intent *model.Intent) []toolStep {
	if intent == nil || intent.Inputs == nil {
		return nil
	}
	if raw, ok := intent.Inputs["steps"]; ok {
		if steps := parseSteps(raw); len(steps) > 0 {
			return steps
		}
	}
	if tool := firstString(intent.Inputs["tool"]); tool != "" {
		input := map[string]any{}
		if raw, ok := intent.Inputs["input"].(map[string]any); ok {
			input = cloneInput(raw)
		}
		return []toolStep{{Tool: tool, Input: input}}
	}
	return nil
}

func parseSteps(raw any) []toolStep {
	switch v := raw.(type) {
	case []toolStep:
		return append([]toolStep(nil), v...)
	case []map[string]any:
		out := make([]toolStep, 0, len(v))
		for _, item := range v {
			if step, ok := stepFromMap(item); ok {
				out = append(out, step)
			}
		}
		return out
	case []any:
		out := make([]toolStep, 0, len(v))
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				if step, ok := stepFromMap(m); ok {
					out = append(out, step)
				}
			}
		}
		return out
	case string:
		var decoded any
		if err := json.Unmarshal([]byte(v), &decoded); err == nil {
			return parseSteps(decoded)
		}
	}
	return nil
}

func stepFromMap(m map[string]any) (toolStep, bool) {
	if m == nil {
		return toolStep{}, false
	}
	tool := firstString(m["tool"], m["name"])
	if tool == "" {
		return toolStep{}, false
	}
	input := map[string]any{}
	for _, key := range []string{"input", "arguments", "args", "params"} {
		if value, ok := m[key]; ok && value != nil {
			switch typed := value.(type) {
			case map[string]any:
				input = cloneInput(typed)
			case string:
				if parsed, err := parseArguments(typed); err == nil {
					input = parsed
				}
			}
			break
		}
	}
	return toolStep{Tool: tool, Input: input}, true
}

func parseArguments(raw string) (map[string]any, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return map[string]any{}, nil
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		return nil, err
	}
	if args == nil {
		args = map[string]any{}
	}
	return args, nil
}

func (w *Worker) trackerFor(state *model.TaskState) *budget.Tracker {
	if w.Budget != nil {
		return w.Budget
	}
	return budget.NewTracker(state.Budget, &state.Usage)
}

func (w *Worker) syncUsage(state *model.TaskState, tracker *budget.Tracker) {
	if state == nil || tracker == nil || tracker.Usage == nil {
		return
	}
	state.Usage = *tracker.Usage
}

func (w *Worker) maxTurns(tracker *budget.Tracker, intent *model.Intent) int {
	maxTurns := budget.DefaultIntentTurns
	if tracker != nil {
		maxTurns = tracker.Config.IntentTurns
	}
	if w.MaxTurns > 0 {
		maxTurns = w.MaxTurns
	}
	if intent != nil && intent.MaxTurns > 0 {
		maxTurns = intent.MaxTurns
	}
	if maxTurns <= 0 {
		maxTurns = budget.DefaultIntentTurns
	}
	return maxTurns
}

func (w *Worker) leaseDuration(state *model.TaskState, intent *model.Intent) time.Duration {
	if w.LeaseDuration > 0 {
		return w.LeaseDuration
	}
	seconds := budget.DefaultIntentWallClockSeconds
	if state != nil && state.Budget.IntentWallClockSeconds > 0 {
		seconds = state.Budget.IntentWallClockSeconds
	}
	lease := time.Duration(seconds)*time.Second + time.Minute
	if lease < 2*time.Minute {
		lease = 2 * time.Minute
	}
	return lease
}

func (w *Worker) envFor(state *model.TaskState, assets *model.AssetGraph) tools.Env {
	var env tools.Env
	if w.Env != nil {
		env = *w.Env
	}
	if env.Store == nil {
		env.Store = w.Store
	}
	if env.TaskID == "" {
		env.TaskID = state.ID
	}
	if env.WorkerID == "" {
		env.WorkerID = w.ID
	}
	if env.Program == "" {
		env.Program = state.Program
		if env.Program == "" && assets != nil {
			env.Program = assets.Program
		}
	}
	return env
}

func (w *Worker) persist(state *model.TaskState, exploration *model.ExplorationGraph) error {
	if w.Store == nil {
		return nil
	}
	if exploration != nil {
		if err := w.Store.SaveExplorationGraph(exploration); err != nil {
			return err
		}
	}
	if state != nil {
		return w.Store.SaveTaskState(state)
	}
	return nil
}

// reload refreshes state and exploration from the store, preserving the
// caller's intent pointer and any in-memory graph passed in.
func (w *Worker) reload(state *model.TaskState, exploration *model.ExplorationGraph, intent *model.Intent) {
	if w.Store == nil || state == nil {
		return
	}
	latestState, err := w.Store.LoadTaskState(state.ID)
	if err != nil {
		return
	}
	if latestState.Intents == nil {
		latestState.Intents = map[string]*model.Intent{}
	}
	if intent != nil {
		if latest := latestState.Intents[intent.ID]; latest != nil {
			*intent = *latest
			latestState.Intents[intent.ID] = intent
		}
	}
	*state = *latestState
	if intent != nil {
		if state.Intents == nil {
			state.Intents = map[string]*model.Intent{}
		}
		state.Intents[intent.ID] = intent
	}
	if exploration != nil {
		if latestExp, err := w.Store.LoadExplorationGraph(state.ID); err == nil {
			*exploration = *latestExp
		}
	}
}

func stopReason(ctx context.Context, state *model.TaskState, deadline time.Time) string {
	if ctx != nil && ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "wall_clock"
		}
		return "context_canceled"
	}
	if state != nil {
		control := state.Control
		switch {
		case control.Panicked:
			return "control_panicked"
		case control.Drained:
			return "control_drained"
		case control.Paused:
			return "control_paused"
		}
	}
	if !deadline.IsZero() && time.Now().After(deadline) {
		return "wall_clock"
	}
	return ""
}

func depsSatisfied(state *model.TaskState, intent *model.Intent) bool {
	if state == nil || intent == nil {
		return true
	}
	deps := append([]string(nil), intent.DependsOn...)
	for _, todo := range state.Todo {
		if todo.IntentID == intent.ID && len(todo.DependsOn) > 0 {
			deps = append(deps, todo.DependsOn...)
		}
	}
	for _, dep := range deps {
		dep = strings.TrimSpace(dep)
		if dep == "" {
			continue
		}
		depIntent := state.Intents[dep]
		if depIntent == nil {
			for _, todo := range state.Todo {
				if todo.ID == dep && todo.IntentID != "" {
					depIntent = state.Intents[todo.IntentID]
					break
				}
			}
		}
		if depIntent == nil || depIntent.Status != model.StatusDone {
			return false
		}
	}
	return true
}

func setTodoStatus(state *model.TaskState, intentID, status string) {
	if state == nil {
		return
	}
	for i := range state.Todo {
		if state.Todo[i].IntentID == intentID {
			state.Todo[i].Status = status
		}
	}
}

func responseTokens(resp *llm.Response) int {
	if resp == nil {
		return 0
	}
	if resp.Usage.TotalTokens > 0 {
		return resp.Usage.TotalTokens
	}
	if total := resp.Usage.PromptTokens + resp.Usage.CompletionTokens; total > 0 {
		return total
	}
	tokens := len(resp.Content)/4 + 1
	for _, call := range resp.ToolCalls {
		tokens += (len(call.Function.Name)+len(call.Function.Arguments))/4 + 2
	}
	if tokens < 1 {
		tokens = 1
	}
	return tokens
}

func traceOutput(value any) any {
	if value == nil {
		return nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	if len(data) > 12000 {
		return string(data[:12000]) + "...(truncated)"
	}
	var normalized any
	if err := json.Unmarshal(data, &normalized); err == nil {
		return normalized
	}
	return string(data)
}

func cloneInput(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func truncateString(text string, max int) string {
	if max <= 0 || len(text) <= max {
		return text
	}
	return text[:max] + "...(truncated)"
}

func firstString(values ...any) string {
	for _, value := range values {
		if s, ok := value.(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}
