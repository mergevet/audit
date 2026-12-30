package verify

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
)

func setupTask(t *testing.T) (*store.Store, string) {
	t.Helper()
	st := store.New(t.TempDir())
	taskID := "task-1"
	state := &model.TaskState{
		ID:      taskID,
		Program: "acme",
		Goal:    "find bugs",
		Status:  model.StatusRunning,
		Metadata: map[string]any{
			"scope": []string{"https://app.example.com/*"},
		},
		Findings: map[string]*model.Finding{},
	}
	if err := st.SaveTaskState(state); err != nil {
		t.Fatalf("save task: %v", err)
	}
	if err := st.SaveEvidence(taskID, "ev-1", map[string]any{
		"summary": "evidence content here: response contained secret-token",
	}); err != nil {
		t.Fatalf("save evidence: %v", err)
	}
	g := graph.NewExplorationGraph(taskID, "acme")
	// Prior worker reasoning that must not leak into the verifier prompt.
	graph.AddNode(g, model.NodeFact, "worker reasoning", map[string]any{
		"thought": "secret prior worker reasoning about /admin",
	})
	if err := st.SaveExplorationGraph(g); err != nil {
		t.Fatalf("save graph: %v", err)
	}
	return st, taskID
}

func addFinding(t *testing.T, st *store.Store, taskID string, f *model.Finding) {
	t.Helper()
	state, err := st.LoadTaskState(taskID)
	if err != nil {
		t.Fatalf("load task: %v", err)
	}
	state.Findings[f.ID] = f
	if err := st.SaveTaskState(state); err != nil {
		t.Fatalf("save task: %v", err)
	}
	g, err := st.LoadExplorationGraph(taskID)
	if err != nil {
		t.Fatalf("load graph: %v", err)
	}
	graph.RecordFindingNode(g, f)
	if err := st.SaveExplorationGraph(g); err != nil {
		t.Fatalf("save graph: %v", err)
	}
}

func newFinding(id string) *model.Finding {
	return &model.Finding{
		ID:          id,
		TaskID:      "task-1",
		Title:       "Admin panel leaks token",
		Description: "GET /admin returns a secret token without authentication",
		Endpoint:    "https://app.example.com/admin",
		Severity:    "high",
		Category:    "broken-access-control",
		EvidenceIDs: []string{"ev-1"},
	}
}

func TestVerifyFindingConfirmedIndependentPrompt(t *testing.T) {
	st, taskID := setupTask(t)
	addFinding(t, st, taskID, newFinding("f-1"))

	var promptSeen string
	llm := LLMFunc(func(_ context.Context, messages []Message) (string, error) {
		for _, m := range messages {
			if m.Role == "user" {
				promptSeen = m.Content
			}
		}
		return "```json\n" + `{"summary":"re-hit admin","proof_level":"reproduced","steps":[{"kind":"http","name":"admin","method":"GET","url":"https://app.example.com/admin","expect":{"status":200,"contains":["secret-token"]}}]}` + "\n```", nil
	})
	var gotReq RunRequest
	runner := RunnerFunc(func(_ context.Context, req RunRequest) (RunResult, error) {
		gotReq = req
		return RunResult{Kind: KindHTTP, StatusCode: 200, Body: "token=secret-token"}, nil
	})
	v := New(st)
	v.LLM = llm
	v.Runner = runner

	ver, err := v.VerifyFinding(context.Background(), taskID, "f-1", Options{})
	if err != nil {
		t.Fatalf("VerifyFinding: %v", err)
	}
	if ver.Verdict != VerdictConfirmed {
		t.Fatalf("verdict = %q, notes=%s", ver.Verdict, ver.Notes)
	}
	if ver.ProofLevel != ProofReproduced {
		t.Fatalf("proof level = %q", ver.ProofLevel)
	}
	if len(ver.Requests) != 1 {
		t.Fatalf("requests = %d", len(ver.Requests))
	}
	if len(ver.EvidenceIDs) != 1 || ver.EvidenceIDs[0] != "ev-1" {
		t.Fatalf("evidence ids = %v", ver.EvidenceIDs)
	}
	if gotReq.URL != "https://app.example.com/admin" || gotReq.Method != "GET" {
		t.Fatalf("runner request = %+v", gotReq)
	}

	// Prompt must be built only from finding statement, evidence and scope.
	for _, want := range []string{"Admin panel leaks token", "GET /admin returns a secret token", "app.example.com", "evidence content here", "ev-1"} {
		if !strings.Contains(promptSeen, want) {
			t.Errorf("prompt missing %q:\n%s", want, promptSeen)
		}
	}
	if strings.Contains(promptSeen, "secret prior worker reasoning") {
		t.Errorf("prompt leaked prior worker reasoning:\n%s", promptSeen)
	}

	// Task state updated.
	state, _ := st.LoadTaskState(taskID)
	f := state.Findings["f-1"]
	if f == nil || f.Status != model.StatusVerified || !f.Verified || f.ProofLevel != ProofReproduced {
		t.Fatalf("finding state = %+v", f)
	}
	if f.Verification == nil || f.Verification.Verdict != VerdictConfirmed {
		t.Fatalf("finding verification = %+v", f.Verification)
	}

	// Graph node updated.
	g, _ := st.LoadExplorationGraph(taskID)
	node := g.Nodes["f-1"]
	if node == nil || node.Type != model.NodeFinding {
		t.Fatalf("finding node missing: %+v", node)
	}
	if node.Data["status"] != model.StatusVerified || node.Data["verified"] != true {
		t.Fatalf("node data = %+v", node.Data)
	}
	vmap, ok := node.Data["verification"].(map[string]any)
	if !ok || vmap["verdict"] != VerdictConfirmed {
		t.Fatalf("node verification = %+v", node.Data["verification"])
	}
}

func TestVerifyFindingDeterministicStepsRefuted(t *testing.T) {
	st, taskID := setupTask(t)
	addFinding(t, st, taskID, newFinding("f-2"))

	llmCalled := false
	v := New(st)
	v.LLM = LLMFunc(func(context.Context, []Message) (string, error) {
		llmCalled = true
		return "", errors.New("should not be called")
	})
	v.Runner = RunnerFunc(func(_ context.Context, req RunRequest) (RunResult, error) {
		// Patch fixed the issue: 403 instead of 200.
		return RunResult{StatusCode: 403, Body: "forbidden"}, nil
	})

	steps := []Step{{
		Kind:   KindHTTP,
		Name:   "admin",
		Method: "GET",
		URL:    "https://app.example.com/admin",
		Expect: &Expectation{Status: 200, Contains: []string{"secret-token"}},
	}}
	ver, err := v.VerifyFinding(context.Background(), taskID, "f-2", Options{Steps: steps, Worker: "verifier-test"})
	if err != nil {
		t.Fatalf("VerifyFinding: %v", err)
	}
	if llmCalled {
		t.Fatal("LLM should not be called with deterministic steps")
	}
	if ver.Verdict != VerdictRefuted {
		t.Fatalf("verdict = %q notes=%s", ver.Verdict, ver.Notes)
	}
	if ver.ProofLevel != ProofObserved {
		t.Fatalf("proof level = %q", ver.ProofLevel)
	}
	if ver.Worker != "verifier-test" {
		t.Fatalf("worker = %q", ver.Worker)
	}
	state, _ := st.LoadTaskState(taskID)
	f := state.Findings["f-2"]
	if f.Status != model.StatusRefuted || f.Verified {
		t.Fatalf("finding = %+v", f)
	}
	if f.Verification == nil || f.Verification.Verdict != VerdictRefuted {
		t.Fatalf("verification = %+v", f.Verification)
	}
}

func TestVerifyFindingInconclusiveOnRunnerError(t *testing.T) {
	st, taskID := setupTask(t)
	addFinding(t, st, taskID, newFinding("f-3"))

	v := New(st)
	v.Runner = RunnerFunc(func(context.Context, RunRequest) (RunResult, error) {
		return RunResult{}, errors.New("connection refused")
	})
	steps := []Step{{
		Kind:   KindHTTP,
		Method: "GET",
		URL:    "https://app.example.com/admin",
		Expect: &Expectation{Status: 200},
	}}
	ver, err := v.VerifyFinding(context.Background(), taskID, "f-3", Options{Steps: steps})
	if err != nil {
		t.Fatalf("VerifyFinding: %v", err)
	}
	if ver.Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %q", ver.Verdict)
	}
	if !strings.Contains(ver.Notes, "connection refused") {
		t.Fatalf("notes = %q", ver.Notes)
	}
	state, _ := st.LoadTaskState(taskID)
	f := state.Findings["f-3"]
	if f.Status != model.StatusInconclusive || f.Verified {
		t.Fatalf("finding = %+v", f)
	}
}

func TestVerifyFindingUnprovenNoPlan(t *testing.T) {
	st, taskID := setupTask(t)
	addFinding(t, st, taskID, newFinding("f-4"))

	v := New(st) // no LLM, no steps
	ver, err := v.VerifyFinding(context.Background(), taskID, "f-4", Options{})
	if err != nil {
		t.Fatalf("VerifyFinding: %v", err)
	}
	if ver.Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %q notes=%s", ver.Verdict, ver.Notes)
	}
	if ver.ProofLevel != "" {
		t.Fatalf("proof level = %q", ver.ProofLevel)
	}
	state, _ := st.LoadTaskState(taskID)
	if state.Findings["f-4"].Status != model.StatusInconclusive {
		t.Fatalf("status = %q", state.Findings["f-4"].Status)
	}
}

func TestVerifyFindingLLMInvalidJSONIsInconclusive(t *testing.T) {
	st, taskID := setupTask(t)
	addFinding(t, st, taskID, newFinding("f-5"))

	v := New(st)
	v.LLM = LLMFunc(func(context.Context, []Message) (string, error) {
		return "I think it is exploitable!", nil
	})
	ver, err := v.VerifyFinding(context.Background(), taskID, "f-5", Options{})
	if err != nil {
		t.Fatalf("VerifyFinding: %v", err)
	}
	if ver.Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %q", ver.Verdict)
	}
}

func TestVerifyFindingCommandAndScriptProof(t *testing.T) {
	st, taskID := setupTask(t)
	addFinding(t, st, taskID, newFinding("f-6"))

	v := New(st)
	v.Runner = RunnerFunc(func(_ context.Context, req RunRequest) (RunResult, error) {
		if req.Kind == KindScript {
			return RunResult{ExitCode: 0, Stdout: "pwned"}, nil
		}
		return RunResult{ExitCode: 0, Stdout: "ok"}, nil
	})
	steps := []Step{{
		Kind:     KindScript,
		Language: "python",
		Code:     "print('pwned')",
		Expect:   &Expectation{ExitCode: IntPtr(0), Contains: []string{"pwned"}},
	}}
	ver, err := v.VerifyFinding(context.Background(), taskID, "f-6", Options{Steps: steps})
	if err != nil {
		t.Fatalf("VerifyFinding: %v", err)
	}
	if ver.Verdict != VerdictConfirmed || ver.ProofLevel != ProofReexploited {
		t.Fatalf("verdict=%q proof=%q", ver.Verdict, ver.ProofLevel)
	}
}

func TestVerifyAll(t *testing.T) {
	st, taskID := setupTask(t)
	addFinding(t, st, taskID, newFinding("f-a"))
	addFinding(t, st, taskID, newFinding("f-b"))

	v := New(st)
	v.Runner = RunnerFunc(func(_ context.Context, req RunRequest) (RunResult, error) {
		if strings.Contains(req.URL, "f-a") {
			return RunResult{StatusCode: 200, Body: "ok"}, nil
		}
		return RunResult{StatusCode: 500}, nil
	})
	steps := []Step{{
		Kind:   KindHTTP,
		URL:    "https://app.example.com/f-a",
		Expect: &Expectation{Status: 200},
	}}
	results, err := v.VerifyAll(context.Background(), taskID, Options{Steps: steps})
	if err != nil {
		t.Fatalf("VerifyAll: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %d", len(results))
	}
	// Both findings use the same deterministic URL so both confirm; check map keys.
	if results["f-a"] == nil || results["f-b"] == nil {
		t.Fatalf("missing verification results: %v", results)
	}
	// SkipVerified skips already-verified findings.
	st2, taskID2 := setupTask(t)
	addFinding(t, st2, taskID2, &model.Finding{ID: "f-v", Title: "verified", Verified: true, Status: model.StatusVerified})
	addFinding(t, st2, taskID2, &model.Finding{ID: "f-n", Title: "new"})
	v2 := New(st2)
	v2.Runner = RunnerFunc(func(context.Context, RunRequest) (RunResult, error) {
		return RunResult{StatusCode: 200}, nil
	})
	res2, err := v2.VerifyAll(context.Background(), taskID2, Options{Steps: steps, SkipVerified: true})
	if err != nil {
		t.Fatalf("VerifyAll skip: %v", err)
	}
	if _, ok := res2["f-v"]; ok {
		t.Fatalf("verified finding was not skipped")
	}
	if res2["f-n"] == nil {
		t.Fatalf("new finding missing")
	}
}

func TestParsePlanVariants(t *testing.T) {
	plan, err := ParsePlan(`{"steps":[{"kind":"command","command":"echo hi","expect":{"exit_code":0}}]}`)
	if err != nil || len(plan.Steps) != 1 || plan.Steps[0].Command != "echo hi" {
		t.Fatalf("plan=%+v err=%v", plan, err)
	}
	if plan.Steps[0].Expect == nil || plan.Steps[0].Expect.ExitCode == nil || *plan.Steps[0].Expect.ExitCode != 0 {
		t.Fatalf("exit code expectation lost: %+v", plan.Steps[0].Expect)
	}
	plan, err = ParsePlan("Here you go:\n```\n[\"echo one\", {\"kind\":\"http\",\"method\":\"GET\",\"url\":\"http://x\"}]\n```")
	if err != nil || len(plan.Steps) != 2 || plan.Steps[0].Kind != KindCommand || plan.Steps[1].URL != "http://x" {
		t.Fatalf("plan=%+v err=%v", plan, err)
	}
	if _, err := ParsePlan("not json"); err == nil {
		t.Fatal("expected error")
	}
	plan, err = ParsePlan("Here is the plan: {\"steps\":[{\"kind\":\"command\",\"command\":\"echo hi\"}]} done [ok]")
	if err != nil || len(plan.Steps) != 1 || plan.Steps[0].Command != "echo hi" {
		t.Fatalf("prose-wrapped plan = %+v err=%v", plan, err)
	}
}

func TestEvaluateExpectation(t *testing.T) {
	res := RunResult{StatusCode: 200, Body: "hello world", Headers: map[string]string{"x-test": "abc"}, ExitCode: 0}
	if ok, reasons := EvaluateExpectation(&Expectation{Status: 200, Contains: []string{"hello"}, NotContains: []string{"bye"}, Regex: []string{"h.llo"}, HeaderContains: map[string]string{"X-Test": "b"}, ExitCode: IntPtr(0)}, res); !ok {
		t.Fatalf("expected match, reasons=%v", reasons)
	}
	if ok, _ := EvaluateExpectation(&Expectation{Status: 403, Contains: []string{"missing"}, NotContains: []string{"hello"}}, res); ok {
		t.Fatal("expected mismatch")
	}
}
