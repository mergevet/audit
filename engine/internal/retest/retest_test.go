package retest

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
)

func setupRetest(t *testing.T) (*store.Store, string) {
	t.Helper()
	st := store.New(t.TempDir())
	taskID := "task-r"
	state := &model.TaskState{ID: taskID, Program: "acme", Status: model.StatusRunning, Findings: map[string]*model.Finding{}}
	f := &model.Finding{
		ID:       "f-1",
		TaskID:   taskID,
		Title:    "Login bypass",
		Status:   model.StatusVerified,
		Verified: true,
	}
	state.Findings[f.ID] = f
	if err := st.SaveTaskState(state); err != nil {
		t.Fatal(err)
	}
	g := graph.NewExplorationGraph(taskID, "acme")
	graph.RecordFindingNode(g, f)
	if err := st.SaveExplorationGraph(g); err != nil {
		t.Fatal(err)
	}
	return st, taskID
}

func setFinding(t *testing.T, st *store.Store, taskID string, fn func(*model.Finding)) {
	t.Helper()
	state, err := st.LoadTaskState(taskID)
	if err != nil {
		t.Fatal(err)
	}
	f := state.Findings["f-1"]
	fn(f)
	if err := st.SaveTaskState(state); err != nil {
		t.Fatal(err)
	}
}

func assertGraphRetest(t *testing.T, st *store.Store, taskID, wantStatus string) {
	t.Helper()
	g, err := st.LoadExplorationGraph(taskID)
	if err != nil {
		t.Fatal(err)
	}
	var retestNode *model.Node
	for _, n := range g.Nodes {
		if n.Type == model.NodeRetest {
			retestNode = n
		}
	}
	if retestNode == nil {
		t.Fatalf("no retest node in graph: %+v", g.Nodes)
	}
	if retestNode.Data["status"] != wantStatus {
		t.Fatalf("retest node status = %v, want %q", retestNode.Data["status"], wantStatus)
	}
	if retestNode.Data["finding_id"] != "f-1" {
		t.Fatalf("retest node finding_id = %v", retestNode.Data["finding_id"])
	}
	foundEdge := false
	for _, e := range g.Edges {
		if e.Type == model.EdgeRetests && e.From == retestNode.ID && e.To == "f-1" {
			foundEdge = true
		}
	}
	if !foundEdge {
		t.Fatalf("missing edgeRetests from retest node to finding: %+v", g.Edges)
	}
	node := g.Nodes["f-1"]
	if node == nil || node.Data["status"] != wantStatus {
		t.Fatalf("finding node not updated: %+v", node)
	}
}

func TestRetestFixed(t *testing.T) {
	st, taskID := setupRetest(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("forbidden"))
	}))
	defer srv.Close()

	r := New(st)
	result, err := r.Retest(context.Background(), Request{
		TaskID:    taskID,
		FindingID: "f-1",
		Checks: []Check{{
			Name: "login", Kind: KindHTTP, Method: "GET", URL: srv.URL + "/login",
		}},
		BypassVariants: []Variant{
			{Name: "post-bypass", Method: "POST", Body: `{"user":"admin"}`, Headers: map[string]string{"X-Bypass": "1"}},
			{Name: "get-bypass", Headers: map[string]string{"X-Forwarded-For": "127.0.0.1"}},
		},
		Expected: &Expectation{Status: http.StatusForbidden},
	})
	if err != nil {
		t.Fatalf("Retest: %v", err)
	}
	if result.Status != StatusFixed {
		t.Fatalf("status = %q notes=%s", result.Status, result.Notes)
	}
	if len(result.BypassHits) != 0 {
		t.Fatalf("bypass hits = %v", result.BypassHits)
	}
	if len(result.Checks) != 3 {
		t.Fatalf("checks recorded = %d", len(result.Checks))
	}
	for i, c := range result.Checks {
		if c["status_code"] != http.StatusForbidden || c["vulnerable"] != false || c["conclusive"] != true {
			t.Fatalf("check %d = %v", i, c)
		}
	}
	if result.CreatedAt.IsZero() {
		t.Fatal("created_at not set")
	}

	state, _ := st.LoadTaskState(taskID)
	f := state.Findings["f-1"]
	if f.Status != StatusFixed || f.Retest == nil || f.Retest.Status != StatusFixed {
		t.Fatalf("finding = %+v", f)
	}
	assertGraphRetest(t, st, taskID, StatusFixed)
}

func TestRetestBypassHitStillReproducible(t *testing.T) {
	st, taskID := setupRetest(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Bypass") == "1" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("secret"))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	r := New(st)
	result, err := r.Retest(context.Background(), Request{
		TaskID:    taskID,
		FindingID: "f-1",
		Checks:    []Check{{Name: "login", Kind: KindHTTP, URL: srv.URL + "/login"}},
		BypassVariants: []Variant{
			{Name: "bypass", Headers: map[string]string{"X-Bypass": "1"}},
		},
		Expected: &Expectation{Status: http.StatusForbidden},
	})
	if err != nil {
		t.Fatalf("Retest: %v", err)
	}
	if result.Status != StatusStillReproducible {
		t.Fatalf("status = %q notes=%s", result.Status, result.Notes)
	}
	if len(result.BypassHits) != 1 || result.BypassHits[0] != "bypass" {
		t.Fatalf("bypass hits = %v", result.BypassHits)
	}
	var variantRec map[string]any
	for _, c := range result.Checks {
		if c["avatar"] != nil {
			t.Fatal("unexpected")
		}
		if c["baseline"] == false {
			variantRec = c
		}
	}
	if variantRec == nil || variantRec["vulnerable"] != true || variantRec["status_code"] != http.StatusOK {
		t.Fatalf("variant record = %v", variantRec)
	}
	state, _ := st.LoadTaskState(taskID)
	if state.Findings["f-1"].Status != StatusStillReproducible {
		t.Fatalf("finding status = %q", state.Findings["f-1"].Status)
	}
	assertGraphRetest(t, st, taskID, StatusStillReproducible)
}

func TestRetestBaselineStillVulnerable(t *testing.T) {
	st, taskID := setupRetest(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("vulnerable: secret"))
	}))
	defer srv.Close()

	r := New(st)
	// Fixed-criteria style.
	result, err := r.Retest(context.Background(), Request{
		TaskID:    taskID,
		FindingID: "f-1",
		Checks:    []Check{{Kind: KindHTTP, URL: srv.URL + "/vuln"}},
		Expected:  &Expectation{Status: http.StatusForbidden, NotContains: []string{"secret"}},
	})
	if err != nil {
		t.Fatalf("Retest: %v", err)
	}
	if result.Status != StatusStillReproducible {
		t.Fatalf("status = %q", result.Status)
	}
	if len(result.BypassHits) != 0 {
		t.Fatalf("unexpected hits %v", result.BypassHits)
	}

	// Vulnerable-signal style: Check.Expect describes the vulnerable response.
	st2, taskID2 := setupRetest(t)
	r2 := New(st2)
	result2, err := r2.Retest(context.Background(), Request{
		TaskID:    taskID2,
		FindingID: "f-1",
		Checks: []Check{{
			Kind:   KindHTTP,
			URL:    srv.URL + "/vuln",
			Expect: &Expectation{Status: 200, Contains: []string{"secret"}},
		}},
	})
	if err != nil {
		t.Fatalf("Retest: %v", err)
	}
	if result2.Status != StatusStillReproducible {
		t.Fatalf("status = %q notes=%s", result2.Status, result2.Notes)
	}
}

func TestRetestRegressed(t *testing.T) {
	st, taskID := setupRetest(t)
	setFinding(t, st, taskID, func(f *model.Finding) {
		f.Status = StatusFixed
		f.Retest = &model.RetestResult{Status: StatusFixed}
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("secret"))
	}))
	defer srv.Close()

	r := New(st)
	result, err := r.Retest(context.Background(), Request{
		TaskID:    taskID,
		FindingID: "f-1",
		Checks:    []Check{{Kind: KindHTTP, URL: srv.URL + "/login"}},
		Expected:  &Expectation{Status: http.StatusForbidden},
	})
	if err != nil {
		t.Fatalf("Retest: %v", err)
	}
	if result.Status != StatusRegressed {
		t.Fatalf("status = %q notes=%s", result.Status, result.Notes)
	}
	state, _ := st.LoadTaskState(taskID)
	if state.Findings["f-1"].Status != StatusRegressed {
		t.Fatalf("finding status = %q", state.Findings["f-1"].Status)
	}
	assertGraphRetest(t, st, taskID, StatusRegressed)
}

func TestRetestInconclusiveOnErrorsAndEmptyChecks(t *testing.T) {
	st, taskID := setupRetest(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := srv.URL + "/dead"
	srv.Close()

	r := New(st)
	result, err := r.Retest(context.Background(), Request{
		TaskID:    taskID,
		FindingID: "f-1",
		Checks:    []Check{{Kind: KindHTTP, URL: deadURL}},
		Expected:  &Expectation{Status: 403},
	})
	if err != nil {
		t.Fatalf("Retest: %v", err)
	}
	if result.Status != StatusInconclusive {
		t.Fatalf("status = %q notes=%s", result.Status, result.Notes)
	}
	if len(result.Checks) != 1 || result.Checks[0]["error"] == nil || result.Checks[0]["conclusive"] != false {
		t.Fatalf("check record = %v", result.Checks)
	}
	assertGraphRetest(t, st, taskID, StatusInconclusive)

	// Empty checks -> inconclusive, still recorded.
	st2, taskID2 := setupRetest(t)
	r2 := New(st2)
	result2, err := r2.Retest(context.Background(), Request{TaskID: taskID2, FindingID: "f-1"})
	if err != nil {
		t.Fatalf("Retest empty: %v", err)
	}
	if result2.Status != StatusInconclusive {
		t.Fatalf("status = %q", result2.Status)
	}
	assertGraphRetest(t, st2, taskID2, StatusInconclusive)

	// Missing criteria -> inconclusive.
	st3, taskID3 := setupRetest(t)
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }))
	defer srv3.Close()
	result3, err := New(st3).Retest(context.Background(), Request{
		TaskID: taskID3, FindingID: "f-1",
		Checks: []Check{{Kind: KindHTTP, URL: srv3.URL}},
	})
	if err != nil {
		t.Fatalf("Retest no criteria: %v", err)
	}
	if result3.Status != StatusInconclusive {
		t.Fatalf("status = %q notes=%s", result3.Status, result3.Notes)
	}
}

func TestRetestCommandRunnerAndSandbox(t *testing.T) {
	st, taskID := setupRetest(t)
	var gotReq RunRequest
	runner := RunnerFunc(func(_ context.Context, req RunRequest) (RunResult, error) {
		gotReq = req
		return RunResult{ExitCode: 0, Stdout: "still vulnerable"}, nil
	})
	r := New(st)
	r.Runner = runner
	result, err := r.Retest(context.Background(), Request{
		TaskID:    taskID,
		FindingID: "f-1",
		Checks: []Check{{
			Name: "cli", Kind: KindCommand, Command: "check --user admin",
			Expect: &Expectation{ExitCode: IntPtr(0), Contains: []string{"vulnerable"}},
		}},
	})
	if err != nil {
		t.Fatalf("Retest: %v", err)
	}
	if result.Status != StatusStillReproducible {
		t.Fatalf("status = %q notes=%s", result.Status, result.Notes)
	}
	if gotReq.Command != "check --user admin" || gotReq.Kind != KindCommand {
		t.Fatalf("runner request = %+v", gotReq)
	}

	// Sandbox callback used for script check.
	st2, taskID2 := setupRetest(t)
	sandboxCalled := false
	r2 := New(st2)
	r2.Sandbox = func(_ context.Context, req RunRequest) (RunResult, error) {
		sandboxCalled = true
		if req.Language != "python" || !strings.Contains(req.Code, "print") {
			t.Errorf("sandbox request = %+v", req)
		}
		return RunResult{ExitCode: 1, Stderr: "no longer vulnerable"}, nil
	}
	result2, err := r2.Retest(context.Background(), Request{
		TaskID:    taskID2,
		FindingID: "f-1",
		Checks: []Check{{
			Name: "poc", Kind: KindScript, Sandbox: true, Language: "python", Code: "print(1)",
			Expect: &Expectation{ExitCode: IntPtr(0)},
		}},
	})
	if err != nil {
		t.Fatalf("Retest sandbox: %v", err)
	}
	if !sandboxCalled {
		t.Fatal("sandbox callback not called")
	}
	if result2.Status != StatusFixed {
		t.Fatalf("status = %q notes=%s", result2.Status, result2.Notes)
	}
}

func TestRetestRunnerErrorInconclusive(t *testing.T) {
	st, taskID := setupRetest(t)
	r := New(st)
	r.Runner = RunnerFunc(func(context.Context, RunRequest) (RunResult, error) {
		return RunResult{}, errors.New("sandbox unavailable")
	})
	result, err := r.Retest(context.Background(), Request{
		TaskID: taskID, FindingID: "f-1",
		Checks: []Check{{Kind: KindCommand, Command: "true", Expect: &Expectation{ExitCode: IntPtr(0)}}},
	})
	if err != nil {
		t.Fatalf("Retest: %v", err)
	}
	if result.Status != StatusInconclusive {
		t.Fatalf("status = %q", result.Status)
	}
	if !strings.Contains(result.Notes, "errors") && result.Checks[0]["error"] == nil {
		t.Fatalf("error not recorded: %+v", result.Checks)
	}
}

func TestEvaluateExpectation(t *testing.T) {
	res := RunResult{StatusCode: 200, Body: "hello secret", Headers: map[string]string{"X-Test": "abc"}, ExitCode: 0}
	ok, reasons := EvaluateExpectation(&Expectation{
		Status: 200, StatusIn: []int{200, 201}, Contains: []string{"hello"},
		NotContains: []string{"bye"}, Regex: []string{"sec.et"},
		HeaderContains: map[string]string{"x-test": "b"}, ExitCode: IntPtr(0),
	}, res)
	if !ok {
		t.Fatalf("expected match, reasons=%v", reasons)
	}
	ok, reasons = EvaluateExpectation(&Expectation{Status: 403, Contains: []string{"missing"}, NotContains: []string{"secret"}, ExitCode: IntPtr(1)}, res)
	if ok || len(reasons) < 4 {
		t.Fatalf("ok=%v reasons=%v", ok, reasons)
	}
	for i := 1; i < len(reasons); i++ {
		if reasons[i-1] > reasons[i] {
			t.Fatalf("reasons not sorted: %v", reasons)
		}
	}
}

func TestApplyVariantDeterministic(t *testing.T) {
	base := Check{
		Name: "base", Kind: KindHTTP, Method: "GET", URL: "https://x.test/api/v1?x=1",
		Headers: map[string]string{"Authorization": "Bearer old", "X-Keep": "1"}, Body: "old",
	}
	variant := Variant{
		Method: "post", Path: "/api/v2", Headers: map[string]string{"authorization": "Bearer new", "X-New": "2"},
		RemoveHeaders: []string{"x-keep"}, Body: "new",
	}
	got := ApplyVariant(base, variant)
	if got.Method != "post" || got.URL != "https://x.test/api/v2?x=1" || got.Body != "new" {
		t.Fatalf("variant check = %+v", got)
	}
	if len(got.Headers) != 2 || got.Headers["authorization"] != "Bearer new" || got.Headers["X-New"] != "2" {
		t.Fatalf("headers = %v", got.Headers)
	}
	// Original must not be mutated.
	if base.Headers["Authorization"] != "Bearer old" || base.Headers["X-Keep"] != "1" || base.Method != "GET" {
		t.Fatalf("base mutated: %+v", base)
	}
	removeBody := ApplyVariant(base, Variant{RemoveBody: true})
	if removeBody.Body != "" {
		t.Fatalf("RemoveBody failed: %q", removeBody.Body)
	}
}

func TestRetestMissingFinding(t *testing.T) {
	st, taskID := setupRetest(t)
	_, err := New(st).Retest(context.Background(), Request{TaskID: taskID, FindingID: "nope", Checks: []Check{{Kind: KindHTTP, URL: "http://example.invalid"}}})
	if err == nil {
		t.Fatal("expected error for missing finding")
	}
}
