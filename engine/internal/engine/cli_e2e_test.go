package engine_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mergevet/audit/engine/internal/engine"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
)

func TestCLIVerifyRetestAndFixDryRun(t *testing.T) {
	root := t.TempDir()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bug":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("vulnerable"))
		case "/fixed":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("fixed"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	addr := strings.TrimPrefix(server.URL, "http://")

	writeProgram(t, root, "demo", map[string]any{
		"slug": "demo", "name": "Demo", "scope": map[string]any{"in": []string{addr}},
	})
	stateDir := filepath.Join(root, "state")
	t.Setenv("AUDIT_STATE_DIR", stateDir)
	t.Setenv("AUDIT_REPO_ROOT", root)
	t.Setenv("AUDIT_LLM_API_KEY", "")
	t.Setenv("AUDIT_LLM_BASE_URL", "")
	t.Setenv("AUDIT_LLM_MODEL", "")

	s := store.New(stateDir)
	state := &model.TaskState{
		ID: "e2e", Program: "demo", Goal: "prove", Status: model.StatusRunning,
		Findings: map[string]*model.Finding{
			"f1": {
				ID: "f1", TaskID: "e2e", Program: "demo", Title: "Reflected input", Severity: "medium",
				Category: "xss", Endpoint: server.URL + "/bug", Status: model.StatusDraft,
				CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
			},
		},
		Intents: map[string]*model.Intent{}, Approvals: map[string]*model.Approval{},
	}
	if err := s.SaveTaskState(state); err != nil {
		t.Fatal(err)
	}
	steps := []map[string]any{{
		"name": "repro", "kind": "http", "method": "GET", "url": server.URL + "/bug",
		"expect": map[string]any{"status": 500},
	}}
	stepsPath := filepath.Join(root, "steps.json")
	writeJSONFile(t, stepsPath, steps)
	if err := engine.RunCLI([]string{"verify", "--task", "e2e", "--finding", "f1", "--steps", stepsPath, "--json"}); err != nil {
		t.Fatalf("verify CLI: %v", err)
	}
	after, err := s.LoadTaskState("e2e")
	if err != nil {
		t.Fatal(err)
	}
	if after.Findings["f1"] == nil || !after.Findings["f1"].Verified {
		t.Fatalf("expected verified finding, got %+v", after.Findings["f1"])
	}
	if after.Findings["f1"].Verification == nil || after.Findings["f1"].Verification.Verdict != "confirmed" {
		t.Fatalf("expected confirmed verdict, got %+v", after.Findings["f1"].Verification)
	}

	// Retest against the fixed endpoint: vulnerable signal was 500, fixed is 200.
	if err := engine.RunCLI([]string{"retest", "--task", "e2e", "--finding", "f1", "--url", server.URL + "/fixed", "--vulnerable-status", "500", "--fixed-status", "200", "--json"}); err != nil {
		t.Fatalf("retest CLI: %v", err)
	}
	afterRetest, err := s.LoadTaskState("e2e")
	if err != nil {
		t.Fatal(err)
	}
	if afterRetest.Findings["f1"].Retest == nil || afterRetest.Findings["f1"].Retest.Status != "fixed" {
		t.Fatalf("expected fixed retest, got %+v", afterRetest.Findings["f1"].Retest)
	}

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, repo, "init", "-q")
	gitCmd(t, repo, "config", "user.email", "test@example.test")
	gitCmd(t, repo, "config", "user.name", "test")
	gitCmd(t, repo, "add", ".")
	gitCmd(t, repo, "commit", "-q", "-m", "init")
	patch := "diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-hello\n+hello fixed\n"
	patchPath := filepath.Join(root, "fix.patch")
	writeJSONFile(t, patchPath, patch) // JSON string is valid shell-ish? no: write raw below
	if err := os.WriteFile(patchPath, []byte(patch), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := engine.RunCLI([]string{"fix", "--task", "e2e", "--finding", "f1", "--repo", repo, "--dry-run", "--patch", patchPath, "--json"}); err != nil {
		t.Fatalf("fix CLI: %v", err)
	}
	afterFix, err := s.LoadTaskState("e2e")
	if err != nil {
		t.Fatal(err)
	}
	patchResult := afterFix.Findings["f1"].Patch
	if patchResult == nil || patchResult.Status == "" || patchResult.Diff == "" {
		t.Fatalf("expected patch result, got %+v", patchResult)
	}
}

func TestCLISurfacePlanAndPreflight(t *testing.T) {
	root := t.TempDir()
	writeProgram(t, root, "demo", map[string]any{
		"slug": "demo", "name": "Demo", "scope": map[string]any{"in": []string{"demo.test"}},
	})
	t.Setenv("AUDIT_STATE_DIR", filepath.Join(root, "state"))
	t.Setenv("AUDIT_REPO_ROOT", root)
	if err := engine.RunCLI([]string{"surface", "plan", "--surface", "network", "--target", "demo.test", "--json"}); err != nil {
		t.Fatalf("surface plan: %v", err)
	}
	if err := engine.RunCLI([]string{"preflight", "--program", "demo", "--json"}); err != nil {
		t.Fatalf("preflight: %v", err)
	}
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func gitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, string(out))
	}
}

var _ = fmt.Sprint
