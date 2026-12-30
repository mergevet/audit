package autofix

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mergevet/audit/engine/internal/model"
)

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
}

func gitT(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@local", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@local")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s: %v\n%s", args, dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

func initTestRepo(t *testing.T) string {
	t.Helper()
	requireGit(t)
	dir := t.TempDir()
	gitT(t, dir, "init", "-q")
	gitT(t, dir, "checkout", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "bug.txt"), []byte("bug\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitT(t, dir, "add", ".")
	gitT(t, dir, "-c", "user.name=test", "-c", "user.email=test@local", "commit", "-q", "-m", "initial")
	return dir
}

const fixDiff = `diff --git a/bug.txt b/bug.txt
--- a/bug.txt
+++ b/bug.txt
@@ -1 +1 @@
-bug
+fixed
`

func TestExtractUnifiedDiff(t *testing.T) {
	fenced := "Here is the fix:\n```diff\n" + fixDiff + "```\nThanks!"
	got := ExtractUnifiedDiff(fenced)
	if got != fixDiff {
		t.Fatalf("fenced diff mismatch:\n%s", got)
	}
	raw := "prose\n" + fixDiff + "\nSome trailing prose\n"
	got = ExtractUnifiedDiff(raw)
	if got != fixDiff {
		t.Fatalf("raw diff mismatch:\n%s", got)
	}
	if got := ExtractUnifiedDiff("no diff here"); got != "" {
		t.Fatalf("expected empty diff, got %q", got)
	}
	// Raw new-file diff with diff --git header.
	newFile := "diff --git a/new.txt b/new.txt\nnew file mode 100644\n--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1 @@\n+hello\n"
	if got := ExtractUnifiedDiff("```\n" + newFile + "```"); got != newFile {
		t.Fatalf("new file diff mismatch:\n%s", got)
	}
}

func TestDetectTestCommand(t *testing.T) {
	cases := []struct {
		name  string
		setup func(dir string)
		want  string
	}{
		{"go", func(dir string) { os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n"), 0o644) }, "go test ./..."},
		{"npm", func(dir string) {
			os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"scripts":{"test":"node test.js"}}`), 0o644)
		}, "npm test"},
		{"yarn", func(dir string) {
			os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"scripts":{"test":"jest"}}`), 0o644)
			os.WriteFile(filepath.Join(dir, "yarn.lock"), []byte(""), 0o644)
		}, "yarn test"},
		{"placeholder", func(dir string) {
			os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"scripts":{"test":"echo \"Error: no test specified\" && exit 1"}}`), 0o644)
			os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte("[package]\nname=\"x\"\n"), 0o644)
		}, "cargo test"},
		{"make", func(dir string) {
			os.WriteFile(filepath.Join(dir, "Makefile"), []byte("test:\n\t@true\n"), 0o644)
		}, "make test"},
		{"none", func(dir string) {}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.setup(dir)
			if got := DetectTestCommand(dir); got != tc.want {
				t.Fatalf("DetectTestCommand = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGeneratePatchDryRun(t *testing.T) {
	repo := initTestRepo(t)
	stateDir := t.TempDir()
	llm := LLMFunc(func(_ context.Context, messages []Message) (string, error) {
		joined := ""
		for _, m := range messages {
			joined += m.Content
		}
		if !strings.Contains(joined, "bug.txt") || !strings.Contains(joined, "runs arbitrary code") {
			t.Errorf("prompt missing repo/finding details:\n%s", joined)
		}
		return "Sure, apply this:\n```diff\n" + fixDiff + "```\n", nil
	})
	req := Request{
		RepoDir:     repo,
		FindingID:   "f-1",
		Title:       "RCE in parser",
		Description: "runs arbitrary code from input",
		Branch:      "autofix/test-dry-run",
		TestCommand: "grep -q fixed bug.txt",
		DryRun:      true,
		LLM:         llm,
		StateDir:    stateDir,
	}
	res, err := GeneratePatch(context.Background(), req)
	if err != nil {
		t.Fatalf("GeneratePatch: %v", err)
	}
	if res.Status != StatusDryRun {
		t.Fatalf("status = %q", res.Status)
	}
	if res.TestsPassed == nil || !*res.TestsPassed {
		t.Fatalf("tests passed = %v output=%s", res.TestsPassed, res.TestOutput)
	}
	if res.Branch != "autofix/test-dry-run" {
		t.Fatalf("branch = %q", res.Branch)
	}
	if !strings.Contains(res.Diff, "-bug") || !strings.Contains(res.Diff, "+fixed") || !strings.Contains(res.Diff, "diff --git a/bug.txt b/bug.txt") {
		t.Fatalf("diff mismatch:\n%s", res.Diff)
	}
	if len(res.Files) != 1 || res.Files[0] != "bug.txt" {
		t.Fatalf("files = %v", res.Files)
	}
	if !strings.HasPrefix(res.PatchFile, filepath.Join(stateDir, "patches")) {
		t.Fatalf("patch file = %q", res.PatchFile)
	}
	if data, err := os.ReadFile(res.PatchFile); err != nil || !strings.Contains(string(data), "+fixed") || !strings.Contains(string(data), "-bug") {
		t.Fatalf("saved patch = %q err=%v", data, err)
	}
	// Main worktree untouched.
	if data, _ := os.ReadFile(filepath.Join(repo, "bug.txt")); string(data) != "bug\n" {
		t.Fatalf("main worktree file modified: %q", data)
	}
	if st := gitT(t, repo, "status", "--porcelain"); st != "" {
		t.Fatalf("main worktree dirty: %q", st)
	}
	// Branch has the fix committed.
	if got := gitT(t, repo, "show", "autofix/test-dry-run:bug.txt"); got != "fixed" {
		t.Fatalf("branch file = %q", got)
	}
}

func TestGeneratePatchPRWithEditsAndTokenRedaction(t *testing.T) {
	repo := initTestRepo(t)
	bare := t.TempDir()
	gitT(t, bare, "init", "-q", "--bare")
	gitT(t, repo, "remote", "add", "origin", bare)

	const token = "super-secret-token-123"
	t.Setenv("AUDIT_GITHUB_TOKEN", token)

	var gotAuth, gotPath, gotMethod string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotMethod = r.Method
		data, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(data, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"html_url":"https://github.com/acme/app/pull/7","number":7}`))
	}))
	defer srv.Close()

	llm := LLMFunc(func(context.Context, []Message) (string, error) {
		return `{"edits":[{"path":"bug.txt","old":"bug","new":"fixed"}]}`, nil
	})
	res, err := GeneratePatch(context.Background(), Request{
		RepoDir:     repo,
		FindingID:   "f-2",
		Title:       "Fix bug",
		Description: "bug in bug.txt",
		Branch:      "autofix/edit-pr",
		TestCommand: "grep -q fixed bug.txt && echo $AUDIT_GITHUB_TOKEN",
		LLM:         llm,
		StateDir:    t.TempDir(),
		Owner:       "acme",
		Repo:        "app",
		APIBase:     srv.URL,
		HTTP:        srv.Client(),
	})
	if err != nil {
		t.Fatalf("GeneratePatch: %v", err)
	}
	if res.Status != StatusPRCreated || res.PRURL != "https://github.com/acme/app/pull/7" {
		t.Fatalf("result = %+v", res)
	}
	if strings.Contains(res.TestOutput, token) {
		t.Fatalf("token leaked in test output: %q", res.TestOutput)
	}
	if gotMethod != http.MethodPost || gotPath != "/repos/acme/app/pulls" {
		t.Fatalf("PR request = %s %s", gotMethod, gotPath)
	}
	if gotAuth != "Bearer "+token {
		t.Fatalf("auth header = %q", gotAuth)
	}
	if gotBody["head"] != "autofix/edit-pr" || gotBody["base"] != "main" {
		t.Fatalf("PR body = %v", gotBody)
	}
	// Branch was pushed to the bare remote.
	if got := gitT(t, bare, "show", "autofix/edit-pr:bug.txt"); got != "fixed" {
		t.Fatalf("pushed branch file = %q", got)
	}
	// Main worktree remains clean and unchanged.
	if data, _ := os.ReadFile(filepath.Join(repo, "bug.txt")); string(data) != "bug\n" {
		t.Fatalf("main worktree modified: %q", data)
	}
}

func TestGeneratePatchTestFailureStatus(t *testing.T) {
	repo := initTestRepo(t)
	res, err := GeneratePatch(context.Background(), Request{
		RepoDir:     repo,
		FindingID:   "f-3",
		Patch:       fixDiff,
		Branch:      "autofix/failing-tests",
		TestCommand: "exit 3",
		StateDir:    t.TempDir(),
		NoPR:        true,
		DryRun:      true,
	})
	if err != nil {
		t.Fatalf("GeneratePatch: %v", err)
	}
	if res.TestsPassed == nil || *res.TestsPassed {
		t.Fatalf("tests passed = %v", res.TestsPassed)
	}
	// DryRun wins over tests_failed by design.
	if res.Status != StatusDryRun {
		t.Fatalf("status = %q", res.Status)
	}
	// Without DryRun the status is tests_failed.
	res, err = GeneratePatch(context.Background(), Request{
		RepoDir:     repo,
		FindingID:   "f-3b",
		Patch:       fixDiff,
		Branch:      "autofix/failing-tests-2",
		TestCommand: "exit 3",
		StateDir:    t.TempDir(),
		NoPR:        true,
	})
	if err != nil {
		t.Fatalf("GeneratePatch: %v", err)
	}
	if res.Status != StatusTestsFailed {
		t.Fatalf("status = %q", res.Status)
	}
}

func TestApplyAndTest(t *testing.T) {
	repo := initTestRepo(t)
	res, err := ApplyAndTest(context.Background(), repo, "```diff\n"+fixDiff+"```", "grep -q fixed bug.txt")
	if err != nil {
		t.Fatalf("ApplyAndTest: %v", err)
	}
	if !res.Applied || res.TestsPassed == nil || !*res.TestsPassed {
		t.Fatalf("result = %+v", res)
	}
	if len(res.Files) != 1 || res.Files[0] != "bug.txt" {
		t.Fatalf("files = %v", res.Files)
	}
	if data, _ := os.ReadFile(filepath.Join(repo, "bug.txt")); string(data) != "fixed\n" {
		t.Fatalf("file not patched: %q", data)
	}
	if res.TestCommand != "grep -q fixed bug.txt" {
		t.Fatalf("test command = %q", res.TestCommand)
	}
}

func TestGeneratePatchErrors(t *testing.T) {
	repo := initTestRepo(t)
	_, err := GeneratePatch(context.Background(), Request{RepoDir: filepath.Join(repo, "missing")})
	if err == nil {
		t.Fatal("expected error for missing repo")
	}
	_, err = GeneratePatch(context.Background(), Request{RepoDir: t.TempDir()})
	if err == nil {
		t.Fatal("expected error for non-git dir")
	}
	// Unsafe path in diff.
	bad := "diff --git a/../escape b/../escape\n--- a/../escape\n+++ b/../escape\n@@ -0,0 +1 @@\n+x\n"
	_, err = GeneratePatch(context.Background(), Request{RepoDir: repo, Patch: bad, Branch: "autofix/bad-path", StateDir: t.TempDir(), DryRun: true})
	if err == nil || !strings.Contains(err.Error(), "unsafe") {
		t.Fatalf("expected unsafe path error, got %v", err)
	}
	// LLM error.
	_, err = GeneratePatch(context.Background(), Request{
		RepoDir: repo, Branch: "autofix/llm-err", StateDir: t.TempDir(), DryRun: true,
		LLM: LLMFunc(func(context.Context, []Message) (string, error) { return "", errors.New("boom") }),
	})
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected LLM error, got %v", err)
	}
}

func TestCreatePullRequestErrorHidesToken(t *testing.T) {
	const token = "tok-secret-999"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad credentials "+token, http.StatusUnauthorized)
	}))
	defer srv.Close()
	_, err := CreatePullRequest(context.Background(), srv.Client(), PRRequest{
		Owner: "o", Repo: "r", Title: "t", Head: "h", Base: "main", Token: token, APIBase: srv.URL,
	})
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("token leaked in error: %v", err)
	}
}

func TestParseGitHubRemote(t *testing.T) {
	cases := map[string][2]string{
		"https://github.com/acme/app.git":           {"acme", "app"},
		"git@github.com:acme/app.git":               {"acme", "app"},
		"https://x-access-token:tok@github.com/a/b": {"a", "b"},
		"https://gitlab.com/a/b.git":                {"", ""},
	}
	for remote, want := range cases {
		owner, repo := parseGitHubRemote(remote)
		if owner != want[0] || repo != want[1] {
			t.Errorf("parseGitHubRemote(%q) = %q/%q, want %q/%q", remote, owner, repo, want[0], want[1])
		}
	}
}

var _ = model.PatchResult{}
var _ = truncate
