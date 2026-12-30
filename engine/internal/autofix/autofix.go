// Package autofix generates a security fix patch for a finding, applies and
// tests it on an isolated git worktree (or temp clone), saves the patch under
// state/patches and optionally pushes the branch and opens a GitHub pull
// request through the REST API.
//
// The package is stdlib-only. Git is invoked directly (never through a shell)
// for repository operations; only the detected/provided test command runs
// through sh -c. Tokens are passed to git via environment configuration and
// redacted from errors and outputs.
package autofix

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
)

// Patch statuses.
const (
	StatusPatched     = "patched"
	StatusDryRun      = "dry_run"
	StatusPRCreated   = "pr_created"
	StatusTestsFailed = "tests_failed"
	StatusNoChanges   = "no_changes"
	StatusPushFailed  = "push_failed"
	StatusPRFailed    = "pr_failed"
	StatusError       = "error"
)

const (
	defaultTimeout     = 30 * time.Second
	defaultTestTimeout = 5 * time.Minute
	maxPatchDiffChars  = 200000
	maxTestOutputChars = 60000
	maxHTTPResponse    = 1 << 20
)

// Message is one chat message passed to an LLM.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// LLMClient is the minimal chat-completions interface used to generate a fix.
type LLMClient interface {
	Complete(ctx context.Context, messages []Message) (string, error)
}

// LLMFunc adapts a function to LLMClient.
type LLMFunc func(ctx context.Context, messages []Message) (string, error)

// Complete implements LLMClient.
func (f LLMFunc) Complete(ctx context.Context, messages []Message) (string, error) {
	return f(ctx, messages)
}

// HTTPDoer is the minimal HTTP client interface (satisfied by *http.Client).
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// Request configures one AutoFix run.
type Request struct {
	// RepoDir is the path to the local git repository.
	RepoDir string
	TaskID  string
	// FindingID/Finding describe the vulnerability. If Finding is nil the
	// scalar description fields below are used.
	FindingID   string
	Finding     *model.Finding
	Title       string
	Description string
	Severity    string
	Category    string
	Remediation string
	Endpoint    string
	Evidence    string
	// Instructions are optional extra repair instructions. If they already
	// contain a unified diff it is used directly; otherwise they are included
	// in the LLM prompt.
	Instructions string
	// Patch is an explicit unified diff (skips the LLM).
	Patch string
	// TestCommand overrides test command detection.
	TestCommand string
	TestTimeout time.Duration
	// Branch is the branch created for the fix (default autofix/<finding>-<id>).
	Branch     string
	BaseBranch string
	// Remote is a git remote name or URL (default "origin").
	Remote string
	// Token/TokenEnv configure GitHub auth. When empty, AUDIT_GITHUB_TOKEN
	// and then GITHUB_TOKEN are consulted.
	Token    string
	TokenEnv string
	// DryRun applies and tests the patch locally but never pushes or opens a PR.
	DryRun bool
	// NoPR disables the push/PR step even when a token is available.
	NoPR bool
	// GitHub repository coordinates ("owner" + "repo", or "owner/repo").
	Owner      string
	Repo       string
	Repository string
	// APIBase overrides https://api.github.com (useful for tests/GHE).
	APIBase string
	HTTP    HTTPDoer
	LLM     LLMClient
	// StateDir is where patches/ is created (default store root).
	StateDir string
	Store    *store.Store
	// PR overrides.
	PRTitle       string
	PRBody        string
	CommitMessage string
	Timeout       time.Duration
}

// ApplyTestResult is returned by ApplyAndTest.
type ApplyTestResult struct {
	Applied     bool     `json:"applied"`
	Files       []string `json:"files,omitempty"`
	Diff        string   `json:"diff,omitempty"`
	TestCommand string   `json:"test_command,omitempty"`
	TestsPassed *bool    `json:"tests_passed,omitempty"`
	TestOutput  string   `json:"test_output,omitempty"`
}

// PRRequest is the input for CreatePullRequest.
type PRRequest struct {
	Owner   string `json:"-"`
	Repo    string `json:"-"`
	Title   string `json:"title"`
	Head    string `json:"head"`
	Base    string `json:"base"`
	Body    string `json:"body"`
	Token   string `json:"-"`
	APIBase string `json:"-"`
}

// GeneratePatch produces a fix for the finding described by req, applies it on
// an isolated worktree/branch, runs the project test command, saves the patch
// and (when a token is available and DryRun/NoPR are false) pushes the branch
// and creates a GitHub pull request.
//
// A failing test suite is not returned as an error: result.TestsPassed is
// false and result.Status is "tests_failed". Infrastructure failures return a
// result with Status "error" (when available) plus the error.
func GeneratePatch(ctx context.Context, req Request) (*model.PatchResult, error) {
	now := time.Now().UTC()
	result := &model.PatchResult{Status: StatusError, CreatedAt: now}
	if strings.TrimSpace(req.RepoDir) == "" {
		return result, errors.New("autofix: RepoDir is required")
	}
	repoDir, err := filepath.Abs(req.RepoDir)
	if err != nil {
		return result, fmt.Errorf("autofix: resolve repo dir: %w", err)
	}
	result.Repo = repoDir
	if st, err := os.Stat(repoDir); err != nil || !st.IsDir() {
		return result, fmt.Errorf("autofix: repo dir %q is not a directory", repoDir)
	}
	if _, err := gitRun(ctx, repoDir, nil, "rev-parse", "--is-inside-work-tree"); err != nil {
		return result, fmt.Errorf("autofix: %q is not a git repository: %w", repoDir, err)
	}
	baseRef, baseBranch, err := resolveBase(ctx, repoDir, req.BaseBranch)
	if err != nil {
		return result, err
	}
	branch := sanitizeBranch(req.Branch)
	if branch == "" {
		branch = defaultBranchName(&req)
	}
	result.Branch = branch
	if baseBranch == "" {
		baseBranch = "main"
	}

	token := resolveToken(&req)
	secrets := secretList(req.Token, token)

	wt, err := createWorktree(ctx, repoDir, branch, baseRef)
	if err != nil {
		return result, err
	}
	defer wt.cleanup(context.Background(), repoDir)

	diff, err := obtainDiff(ctx, &req, wt.Dir)
	if err != nil {
		return result, redactErr(err, secrets...)
	}

	if err := applyPatch(ctx, wt.Dir, diff); err != nil {
		return result, redactErr(err, secrets...)
	}
	if _, err := gitRun(ctx, wt.Dir, nil, "add", "-A"); err != nil {
		return result, redactErr(err, secrets...)
	}
	finalDiff, err := gitRun(ctx, wt.Dir, nil, "diff", "--cached")
	if err != nil {
		return result, redactErr(err, secrets...)
	}
	finalDiff = strings.TrimRight(finalDiff, "\n") + "\n"
	if strings.TrimSpace(finalDiff) == "" || finalDiff == "\n" {
		result.Status = StatusNoChanges
		result.Diff = ""
		return result, nil
	}
	result.Diff = finalDiff

	files, err := gitRun(ctx, wt.Dir, nil, "diff", "--cached", "--name-only")
	if err != nil {
		return result, redactErr(err, secrets...)
	}
	result.Files = splitLines(files)

	testCmd := strings.TrimSpace(req.TestCommand)
	if testCmd == "" {
		testCmd = DetectTestCommand(wt.Dir)
	}
	if testCmd != "" {
		passed, output, testErr := runTest(ctx, wt.Dir, testCmd, req.TestTimeout, secrets...)
		result.TestsPassed = boolPtr(passed)
		result.TestOutput = truncate(redact(output, secrets...), maxTestOutputChars)
		if testErr != nil {
			result.TestsPassed = boolPtr(false)
			if result.TestOutput == "" {
				result.TestOutput = redact(testErr.Error(), secrets...)
			}
		}
	}

	commitMsg := strings.TrimSpace(req.CommitMessage)
	if commitMsg == "" {
		commitMsg = "fix: " + findingTitle(&req)
	}
	if _, err := gitRun(ctx, wt.Dir, []string{"GIT_AUTHOR_NAME=audit-autofix", "GIT_AUTHOR_EMAIL=autofix@local", "GIT_COMMITTER_NAME=audit-autofix", "GIT_COMMITTER_EMAIL=autofix@local"}, "-c", "user.name=audit-autofix", "-c", "user.email=autofix@local", "commit", "--no-verify", "-m", redact(commitMsg, secrets...)); err != nil {
		return result, redactErr(err, secrets...)
	}

	patchFile, err := savePatchFile(&req, findingID(&req), finalDiff)
	if err != nil {
		return result, redactErr(err, secrets...)
	}
	result.PatchFile = patchFile

	if req.DryRun {
		result.Status = StatusDryRun
		return result, nil
	}
	if result.TestsPassed != nil && !*result.TestsPassed {
		result.Status = StatusTestsFailed
		return result, nil
	}

	if req.NoPR || token == "" {
		result.Status = StatusPatched
		return result, nil
	}
	owner, repoName := resolveGitHubRepo(ctx, &req, repoDir)
	if owner == "" || repoName == "" {
		result.Status = StatusPatched
		return result, nil
	}
	remote := strings.TrimSpace(req.Remote)
	if remote == "" {
		remote = "origin"
	}
	if err := pushBranch(ctx, wt.Dir, remote, branch, token); err != nil {
		result.Status = StatusPushFailed
		return result, redactErr(err, secrets...)
	}
	title := strings.TrimSpace(req.PRTitle)
	if title == "" {
		title = "fix: " + findingTitle(&req)
	}
	body := strings.TrimSpace(req.PRBody)
	if body == "" {
		body = buildPRBody(&req, result)
	}
	prURL, err := CreatePullRequest(ctx, req.HTTP, PRRequest{
		Owner:   owner,
		Repo:    repoName,
		Title:   title,
		Head:    branch,
		Base:    baseBranch,
		Body:    body,
		Token:   token,
		APIBase: req.APIBase,
	})
	if err != nil {
		result.Status = StatusPRFailed
		return result, redactErr(err, secrets...)
	}
	result.PRURL = prURL
	result.Status = StatusPRCreated
	return result, nil
}

// ExtractUnifiedDiff extracts the first unified diff from text, ignoring
// surrounding prose and markdown code fences. It returns "" when no diff is
// found.
func ExtractUnifiedDiff(text string) string {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	for _, block := range fenceBlocks(normalized) {
		if diff := extractRawDiff(block); diff != "" {
			return diff
		}
	}
	return extractRawDiff(normalized)
}

func fenceBlocks(text string) []string {
	var blocks []string
	var cur []string
	inFence := false
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			if inFence {
				blocks = append(blocks, strings.Join(cur, "\n"))
				cur = nil
				inFence = false
			} else {
				inFence = true
			}
			continue
		}
		if inFence {
			cur = append(cur, line)
		}
	}
	return blocks
}

func extractRawDiff(text string) string {
	lines := strings.Split(text, "\n")
	start := -1
	for i, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			start = i
			break
		}
		if strings.HasPrefix(line, "--- ") && i+1 < len(lines) && strings.HasPrefix(lines[i+1], "+++ ") {
			start = i
			break
		}
	}
	if start == -1 {
		return ""
	}
	out := append([]string(nil), lines[start:]...)
	for len(out) > 0 && strings.HasPrefix(strings.TrimSpace(out[len(out)-1]), "```") {
		out = out[:len(out)-1]
	}
	for len(out) > 0 {
		last := out[len(out)-1]
		if last == "" || !isDiffLine(last) {
			out = out[:len(out)-1]
			continue
		}
		break
	}
	if len(out) == 0 {
		return ""
	}
	joined := strings.Join(out, "\n")
	hasHunk := strings.Contains(joined, "\n@@") || strings.HasPrefix(joined, "@@")
	hasGitHeader := strings.HasPrefix(strings.TrimSpace(joined), "diff --git ")
	if !hasGitHeader {
		if !strings.Contains(joined, "\n--- ") && !strings.HasPrefix(joined, "--- ") {
			return ""
		}
		if !strings.Contains(joined, "\n+++ ") && !strings.HasPrefix(joined, "+++ ") {
			return ""
		}
		if !hasHunk {
			return ""
		}
	} else if !hasHunk && !strings.Contains(joined, "GIT binary patch") && !strings.Contains(joined, "Binary files") && !strings.Contains(joined, "rename from") && !strings.Contains(joined, "new file mode") {
		return ""
	}
	return strings.TrimRight(joined, "\n") + "\n"
}

func isDiffLine(line string) bool {
	if line == "" {
		return true
	}
	switch line[0] {
	case ' ', '+', '-', '@', '\\':
		return true
	}
	for _, prefix := range []string{"diff --git ", "index ", "new file", "deleted file", "similarity ", "dissimilarity ", "rename ", "copy ", "old mode", "new mode", "Binary files", "GIT binary patch", "literal ", "delta "} {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

// DetectTestCommand inspects dir and returns. a test command for common
// project layouts, or "" when none is recognized.
func DetectTestCommand(dir string) string {
	exists := func(name string) bool {
		_, err := os.Stat(filepath.Join(dir, name))
		return err == nil
	}
	if exists("go.mod") {
		return "go test ./..."
	}
	if exists("package.json") {
		if data, err := os.ReadFile(filepath.Join(dir, "package.json")); err == nil {
			var pkg struct {
				Scripts map[string]string `json:"scripts"`
			}
			if json.Unmarshal(data, &pkg) == nil {
				script := strings.TrimSpace(pkg.Scripts["test"])
				if script != "" && !strings.Contains(script, "no test specified") {
					switch {
					case exists("pnpm-lock.yaml"):
						return "pnpm test"
					case exists("yarn.lock"):
						return "yarn test"
					default:
						return "npm test"
					}
				}
			}
		}
	}
	if exists("Cargo.toml") {
		return "cargo test"
	}
	if exists("pyproject.toml") || exists("pytest.ini") || exists("tox.ini") || exists("setup.cfg") {
		return "python3 -m pytest -q"
	}
	if exists("Makefile") {
		if data, err := os.ReadFile(filepath.Join(dir, "Makefile")); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "test:") {
					return "make test"
				}
			}
		}
	}
	if exists("gradlew") {
		return "./gradlew test"
	}
	if exists("mvnw") {
		return "./mvnw -q test"
	}
	return ""
}

// ApplyAndTest applies a unified diff to the git working tree at repoDir,
// resolves the changed files/diff, and runs testCmd (detected when empty).
// It does not commit.
func ApplyAndTest(ctx context.Context, repoDir, patch, testCmd string) (*ApplyTestResult, error) {
	res := &ApplyTestResult{}
	if strings.TrimSpace(repoDir) == "" {
		return res, errors.New("autofix: repoDir is required")
	}
	dir, err := filepath.Abs(repoDir)
	if err != nil {
		return res, err
	}
	if _, err := gitRun(ctx, dir, nil, "rev-parse", "--is-inside-work-tree"); err != nil {
		return res, fmt.Errorf("autofix: %q is not a git repository: %w", dir, err)
	}
	diff := ExtractUnifiedDiff(patch)
	if diff == "" {
		diff = patch
	}
	if strings.TrimSpace(diff) != "" {
		if err := applyPatch(ctx, dir, diff); err != nil {
			return res, err
		}
		res.Applied = true
	}
	if _, err := gitRun(ctx, dir, nil, "add", "-A", "-N", "."); err != nil {
		return res, err
	}
	filesOut, err := gitRun(ctx, dir, nil, "diff", "--name-only")
	if err != nil {
		return res, err
	}
	res.Files = splitLines(filesOut)
	diffOut, err := gitRun(ctx, dir, nil, "diff")
	if err != nil {
		return res, err
	}
	res.Diff = diffOut
	if strings.TrimSpace(testCmd) == "" {
		testCmd = DetectTestCommand(dir)
	}
	if strings.TrimSpace(testCmd) != "" {
		res.TestCommand = testCmd
		passed, output, testErr := runTest(ctx, dir, testCmd, 0)
		res.TestsPassed = boolPtr(passed)
		res.TestOutput = truncate(output, maxTestOutputChars)
		if testErr != nil {
			res.TestsPassed = boolPtr(false)
			if res.TestOutput == "" {
				res.TestOutput = testErr.Error()
			}
		}
	}
	return res, nil
}

// CreatePullRequest creates a GitHub pull request via the REST API and returns
// its html_url. It uses doer when provided, otherwise a client with a 30s
// timeout.
func CreatePullRequest(ctx context.Context, doer HTTPDoer, pr PRRequest) (string, error) {
	if strings.TrimSpace(pr.Owner) == "" || strings.TrimSpace(pr.Repo) == "" {
		return "", errors.New("autofix: pull request requires owner and repo")
	}
	if strings.TrimSpace(pr.Head) == "" {
		return "", errors.New("autofix: pull request requires head branch")
	}
	if strings.TrimSpace(pr.Base) == "" {
		return "", errors.New("autofix: pull request requires base branch")
	}
	api := strings.TrimRight(strings.TrimSpace(pr.APIBase), "/")
	if api == "" {
		api = "https://api.github.com"
	}
	payload := map[string]any{
		"title": pr.Title,
		"head":  pr.Head,
		"base":  pr.Base,
		"body":  pr.Body,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls", api, url.PathEscape(pr.Owner), url.PathEscape(pr.Repo))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "audit-autofix")
	if pr.Token != "" {
		req.Header.Set("Authorization", "Bearer "+pr.Token)
	}
	if doer == nil {
		doer = &http.Client{Timeout: defaultTimeout}
	}
	resp, err := doer.Do(req)
	if err != nil {
		return "", errors.New(redact(err.Error(), pr.Token))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponse))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 500 {
			msg = msg[:500]
		}
		return "", fmt.Errorf("autofix: GitHub pull request failed: %d %s", resp.StatusCode, redact(msg, pr.Token))
	}
	var created struct {
		HTMLURL string `json:"html_url"`
		URL     string `json:"url"`
		Number  int    `json:"number"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		return "", fmt.Errorf("autofix: decode pull request response: %w", err)
	}
	if created.HTMLURL != "" {
		return created.HTMLURL, nil
	}
	if created.URL != "" {
		return created.URL, nil
	}
	return "", errors.New("autofix: pull request response missing html_url")
}

// --- internals ---

func resolveBase(ctx context.Context, repoDir, requested string) (baseRef, baseBranch string, err error) {
	current, _ := gitRun(ctx, repoDir, nil, "rev-parse", "--abbrev-ref", "HEAD")
	current = strings.TrimSpace(current)
	if requested != "" {
		ref, err := gitRun(ctx, repoDir, nil, "rev-parse", "--verify", requested+"^{commit}")
		if err != nil {
			return "", "", fmt.Errorf("autofix: base branch %q not found: %w", requested, err)
		}
		return strings.TrimSpace(ref), requested, nil
	}
	ref, err := gitRun(ctx, repoDir, nil, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		return "", "", fmt.Errorf("autofix: repository has no HEAD commit: %w", err)
	}
	if current == "" || current == "HEAD" {
		return strings.TrimSpace(ref), "main", nil
	}
	return strings.TrimSpace(ref), current, nil
}

type worktree struct {
	Dir           string
	tmpRoot       string
	branch        string
	isWorktree    bool
	createdBranch bool
}

func (w *worktree) cleanup(ctx context.Context, repoDir string) {
	if w == nil {
		return
	}
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = ctx
	if w.isWorktree {
		_, _ = gitRun(cleanupCtx, repoDir, nil, "worktree", "remove", "--force", w.Dir)
		_, _ = gitRun(cleanupCtx, repoDir, nil, "worktree", "prune")
	}
	if w.tmpRoot != "" {
		_ = os.RemoveAll(w.tmpRoot)
	}
}

func createWorktree(ctx context.Context, repoDir, branch, baseRef string) (*worktree, error) {
	tmpRoot, err := os.MkdirTemp("", "audit-autofix-*")
	if err != nil {
		return nil, fmt.Errorf("autofix: create temp dir: %w", err)
	}
	wtDir := filepath.Join(tmpRoot, "worktree")
	branchExists := false
	if _, err := gitRun(ctx, repoDir, nil, "show-ref", "--verify", "--quiet", "refs/heads/"+branch); err == nil {
		branchExists = true
	}
	var args []string
	if branchExists {
		args = []string{"worktree", "add", wtDir, branch}
	} else {
		args = []string{"worktree", "add", "-b", branch, wtDir, baseRef}
	}
	if _, err := gitRun(ctx, repoDir, nil, args...); err != nil {
		_ = os.RemoveAll(wtDir)
		if _, cerr := gitRun(ctx, repoDir, nil, "clone", "--quiet", repoDir, wtDir); cerr != nil {
			_ = os.RemoveAll(tmpRoot)
			return nil, fmt.Errorf("autofix: worktree add failed (%v); clone failed: %w", err, cerr)
		}
		if branchExists {
			if _, cerr := gitRun(ctx, wtDir, nil, "checkout", "--quiet", branch); cerr != nil {
				_ = os.RemoveAll(tmpRoot)
				return nil, fmt.Errorf("autofix: checkout %q: %w", branch, cerr)
			}
		} else {
			if _, cerr := gitRun(ctx, wtDir, nil, "checkout", "--quiet", "-b", branch, baseRef); cerr != nil {
				_ = os.RemoveAll(tmpRoot)
				return nil, fmt.Errorf("autofix: create branch %q: %w", branch, cerr)
			}
		}
		return &worktree{Dir: wtDir, tmpRoot: tmpRoot, branch: branch, isWorktree: false, createdBranch: !branchExists}, nil
	}
	return &worktree{Dir: wtDir, tmpRoot: tmpRoot, branch: branch, isWorktree: true, createdBranch: !branchExists}, nil
}

func obtainDiff(ctx context.Context, req *Request, wtDir string) (string, error) {
	if strings.TrimSpace(req.Patch) != "" {
		if diff := ExtractUnifiedDiff(req.Patch); diff != "" {
			return diff, nil
		}
		return "", errors.New("autofix: request Patch is not a unified diff")
	}
	if diff := ExtractUnifiedDiff(req.Instructions); diff != "" {
		return diff, nil
	}
	text := ""
	if req.LLM != nil {
		out, err := req.LLM.Complete(ctx, buildFixPrompt(ctx, req, wtDir))
		if err != nil {
			return "", fmt.Errorf("autofix: LLM: %w", err)
		}
		text = out
	} else {
		text = req.Instructions
	}
	if strings.TrimSpace(text) == "" {
		return "", errors.New("autofix: no patch, instructions or LLM configured")
	}
	if diff := ExtractUnifiedDiff(text); diff != "" {
		return diff, nil
	}
	edits, ok := extractEdits(text)
	if !ok || len(edits) == 0 {
		return "", errors.New("autofix: LLM response contained neither a unified diff nor patch instructions")
	}
	if err := applyEdits(wtDir, edits); err != nil {
		return "", err
	}
	if _, err := gitRun(ctx, wtDir, nil, "add", "-A"); err != nil {
		return "", err
	}
	diff, err := gitRun(ctx, wtDir, nil, "diff", "--cached")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(diff) == "" {
		return "", errors.New("autofix: patch instructions produced no changes")
	}
	// Restore the worktree so the caller can apply the generated unified diff
	// through the normal path.
	if _, err := gitRun(ctx, wtDir, nil, "reset", "--hard", "HEAD"); err != nil {
		return "", err
	}
	_, _ = gitRun(ctx, wtDir, nil, "clean", "-fd")
	return strings.TrimRight(diff, "\n") + "\n", nil
}

func buildFixPrompt(ctx context.Context, req *Request, wtDir string) []Message {
	var b strings.Builder
	b.WriteString("Fix the following security vulnerability with the smallest safe code change.\n")
	b.WriteString("Respond with ONLY a unified diff (you may wrap it in a ```diff code fence).\n")
	b.WriteString("Alternatively respond with JSON patch instructions: {\"edits\":[{\"path\":\"...\",\"old\":\"...\",\"new\":\"...\"}]}.\n\n")
	if files, err := gitRun(ctx, wtDir, nil, "ls-files"); err == nil {
		lines := splitLines(files)
		if len(lines) > 100 {
			lines = lines[:100]
		}
		if len(lines) > 0 {
			b.WriteString("Repository files:\n")
			for _, f := range lines {
				b.WriteString("  " + f + "\n")
			}
			b.WriteString("\n")
		}
	}
	b.WriteString("Vulnerability:\n")
	fmt.Fprintf(&b, "id: %s\n", findingID(req))
	fmt.Fprintf(&b, "title: %s\n", findingTitle(req))
	if desc := findingDescription(req); desc != "" {
		fmt.Fprintf(&b, "description: %s\n", desc)
	}
	if sev := findingField(req, "severity"); sev != "" {
		fmt.Fprintf(&b, "severity: %s\n", sev)
	}
	if cat := findingField(req, "category"); cat != "" {
		fmt.Fprintf(&b, "category: %s\n", cat)
	}
	if ep := findingField(req, "endpoint"); ep != "" {
		fmt.Fprintf(&b, "endpoint: %s\n", ep)
	}
	if rem := findingField(req, "remediation"); rem != "" {
		fmt.Fprintf(&b, "remediation: %s\n", rem)
	}
	if req.Instructions != "" {
		fmt.Fprintf(&b, "\nAdditional instructions:\n%s\n", req.Instructions)
	}
	return []Message{
		{Role: "system", Content: "You are an automated security fixer. Produce a minimal, correct unified diff. Do not include prose outside the diff."},
		{Role: "user", Content: b.String()},
	}
}

type edit struct {
	Path       string `json:"path"`
	File       string `json:"file"`
	Old        string `json:"old"`
	New        string `json:"new"`
	Content    string `json:"content"`
	ReplaceAll bool   `json:"replace_all"`
}

func extractEdits(text string) ([]edit, bool) {
	candidates := append(fenceBlocks(text), strings.TrimSpace(text))
	if i, j, ok := firstJSONSpan(text); ok {
		candidates = append(candidates, strings.TrimSpace(text[i:j+1]))
	}
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || (candidate[0] != '{' && candidate[0] != '[') {
			continue
		}
		if edits, ok := parseEdits([]byte(candidate)); ok {
			return edits, true
		}
	}
	return nil, false
}

func firstJSONSpan(text string) (int, int, bool) {
	start := strings.IndexAny(text, "{[")
	if start < 0 {
		return 0, 0, false
	}
	depth := 0
	inString := false
	escaped := false
	for i := start; i < len(text); i++ {
		c := text[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return start, i, true
			}
		}
	}
	return start, len(text) - 1, true
}

func parseEdits(data []byte) ([]edit, bool) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, false
	}
	if trimmed[0] == '[' {
		var edits []edit
		if err := json.Unmarshal(trimmed, &edits); err == nil && len(edits) > 0 {
			return edits, true
		}
		return nil, false
	}
	var wrapper struct {
		Edits             []edit `json:"edits"`
		Files             []edit `json:"files"`
		PatchInstructions []edit `json:"patch_instructions"`
	}
	if err := json.Unmarshal(trimmed, &wrapper); err != nil {
		return nil, false
	}
	edits := wrapper.Edits
	if len(edits) == 0 {
		edits = wrapper.Files
	}
	if len(edits) == 0 {
		edits = wrapper.PatchInstructions
	}
	return edits, len(edits) > 0
}

func applyEdits(base string, edits []edit) error {
	for _, ed := range edits {
		rel := ed.Path
		if rel == "" {
			rel = ed.File
		}
		full, err := safeJoin(base, rel)
		if err != nil {
			return fmt.Errorf("autofix: unsafe patch path: %w", err)
		}
		if ed.Old == "" {
			content := ed.New
			if ed.Content != "" {
				content = ed.Content
			}
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
				return err
			}
			continue
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return err
		}
		content := string(data)
		if !strings.Contains(content, ed.Old) {
			return fmt.Errorf("autofix: edit target %q not found in %s", ed.Old, rel)
		}
		replacement := ed.New
		var updated string
		if ed.ReplaceAll {
			updated = strings.ReplaceAll(content, ed.Old, replacement)
		} else {
			updated = strings.Replace(content, ed.Old, replacement, 1)
		}
		info, err := os.Stat(full)
		mode := os.FileMode(0o644)
		if err == nil {
			mode = info.Mode().Perm()
		}
		if err := os.WriteFile(full, []byte(updated), mode); err != nil {
			return err
		}
	}
	return nil
}

func applyPatch(ctx context.Context, dir, diff string) error {
	if strings.TrimSpace(diff) == "" {
		return errors.New("autofix: empty patch")
	}
	if err := validateDiffPaths(diff); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "git", "apply", "--whitespace=nowarn", "-")
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(diff)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("autofix: git apply failed: %w: %s", err, strings.TrimSpace(out.String()))
	}
	return nil
}

func validateDiffPaths(diff string) error {
	for _, line := range strings.Split(diff, "\n") {
		var raw string
		switch {
		case strings.HasPrefix(line, "+++ "):
			raw = strings.TrimSpace(line[4:])
		case strings.HasPrefix(line, "--- "):
			raw = strings.TrimSpace(line[4:])
		default:
			continue
		}
		raw = strings.Trim(raw, "\"")
		if raw == "" || raw == "/dev/null" {
			continue
		}
		raw = strings.TrimPrefix(raw, "a/")
		raw = strings.TrimPrefix(raw, "b/")
		if _, err := safeJoin(".", filepath.FromSlash(raw)); err != nil {
			return fmt.Errorf("autofix: unsafe path in diff %q: %w", raw, err)
		}
	}
	return nil
}

func safeJoin(base, rel string) (string, error) {
	if strings.TrimSpace(rel) == "" {
		return "", errors.New("empty path")
	}
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("absolute path %q", rel)
	}
	cleaned := filepath.Clean(rel)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes base: %q", rel)
	}
	if cleaned == ".git" || strings.HasPrefix(cleaned, ".git"+string(filepath.Separator)) {
		return "", fmt.Errorf("path targets .git: %q", rel)
	}
	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	full := filepath.Join(baseAbs, cleaned)
	check, err := filepath.Rel(baseAbs, full)
	if err != nil || check == ".." || strings.HasPrefix(check, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes base: %q", rel)
	}
	return full, nil
}

func runTest(parent context.Context, dir, command string, timeout time.Duration, secrets ...string) (bool, string, error) {
	if timeout <= 0 {
		timeout = defaultTestTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	cmd.Dir = dir
	cmd.Env = os.Environ()
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	output := redact(out.String(), secrets...)
	if ctx.Err() != nil {
		if output == "" {
			output = ctx.Err().Error()
		}
		return false, output, nil
	}
	if err == nil {
		return true, output, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return false, output, nil
	}
	return false, output, err
}

func pushBranch(ctx context.Context, dir, remote, branch, token string) error {
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	if token != "" {
		basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
		env = append(env,
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.extraHeader",
			"GIT_CONFIG_VALUE_0=Authorization: Basic "+basic,
		)
	}
	if _, err := gitRun(ctx, dir, env, "push", remote, branch); err != nil {
		return fmt.Errorf("autofix: push branch: %w", err)
	}
	return nil
}

func resolveGitHubRepo(ctx context.Context, req *Request, repoDir string) (string, string) {
	if req.Owner != "" && req.Repo != "" {
		return req.Owner, req.Repo
	}
	if slug := strings.TrimSpace(req.Repository); slug != "" {
		if owner, repo, ok := strings.Cut(slug, "/"); ok && owner != "" && repo != "" {
			return owner, repo
		}
	}
	remote := strings.TrimSpace(req.Remote)
	if remote == "" {
		remote = "origin"
	}
	remoteURL, err := gitRun(ctx, repoDir, nil, "remote", "get-url", remote)
	if err != nil {
		return "", ""
	}
	return parseGitHubRemote(remoteURL)
}

var githubRemoteRe = regexp.MustCompile(`(?:github\.com[:/])([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$`)

func parseGitHubRemote(remoteURL string) (string, string) {
	raw := strings.TrimSpace(remoteURL)
	raw = strings.TrimSuffix(raw, "/")
	m := githubRemoteRe.FindStringSubmatch(raw)
	if len(m) != 3 {
		return "", ""
	}
	return m[1], strings.TrimSuffix(m[2], ".git")
}

func resolveToken(req *Request) string {
	if strings.TrimSpace(req.Token) != "" {
		return strings.TrimSpace(req.Token)
	}
	var names []string
	if strings.TrimSpace(req.TokenEnv) != "" {
		for _, name := range strings.FieldsFunc(req.TokenEnv, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
			if n := strings.TrimSpace(name); n != "" {
				names = append(names, n)
			}
		}
	}
	names = append(names, "AUDIT_GITHUB_TOKEN", "GITHUB_TOKEN")
	for _, name := range names {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return v
		}
	}
	return ""
}

func stateRoot(req *Request) string {
	if strings.TrimSpace(req.StateDir) != "" {
		return req.StateDir
	}
	if req.Store != nil && strings.TrimSpace(req.Store.Root) != "" {
		return req.Store.Root
	}
	return store.DefaultRoot()
}

func savePatchFile(req *Request, id, diff string) (string, error) {
	root := stateRoot(req)
	dir := filepath.Join(root, "patches")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	base := sanitizeComponent(id)
	if base == "" {
		base = "autofix"
	}
	name := fmt.Sprintf("%s-%s.patch", base, store.NewID(""))
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(diff), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

func buildPRBody(req *Request, result *model.PatchResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Automated fix for %s", findingTitle(req))
	if result != nil {
		if result.Branch != "" {
			fmt.Fprintf(&b, "\n\n- Branch: `%s`", result.Branch)
		}
		if result.TestsPassed != nil {
			fmt.Fprintf(&b, "\n- Tests passed: %v", *result.TestsPassed)
		}
		if len(result.Files) > 0 {
			fmt.Fprintf(&b, "\n- Files: %s", strings.Join(result.Files, ", "))
		}
	}
	if desc := findingDescription(req); desc != "" {
		fmt.Fprintf(&b, "\n\n### Finding\n\n%s\n", desc)
	}
	return b.String()
}

func findingID(req *Request) string {
	if req.FindingID != "" {
		return req.FindingID
	}
	if req.Finding != nil {
		return req.Finding.ID
	}
	return ""
}

func findingTitle(req *Request) string {
	if req.Title != "" {
		return req.Title
	}
	if req.Finding != nil && req.Finding.Title != "" {
		return req.Finding.Title
	}
	if id := findingID(req); id != "" {
		return id
	}
	return "security finding"
}

func findingDescription(req *Request) string {
	if req.Description != "" {
		return req.Description
	}
	if req.Finding != nil {
		return req.Finding.Description
	}
	return ""
}

func findingField(req *Request, field string) string {
	if req.Finding == nil {
		switch field {
		case "severity":
			return req.Severity
		case "category":
			return req.Category
		case "remediation":
			return req.Remediation
		case "endpoint":
			return req.Endpoint
		}
		return ""
	}
	switch field {
	case "severity":
		if req.Severity != "" {
			return req.Severity
		}
		return req.Finding.Severity
	case "category":
		if req.Category != "" {
			return req.Category
		}
		return req.Finding.Category
	case "remediation":
		if req.Remediation != "" {
			return req.Remediation
		}
		return req.Finding.Remediation
	case "endpoint":
		if req.Endpoint != "" {
			return req.Endpoint
		}
		return req.Finding.Endpoint
	}
	return ""
}

func sanitizeBranch(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-', r == '/':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		default:
			b.WriteByte('-')
		}
	}
	out := b.String()
	for strings.Contains(out, "..") {
		out = strings.ReplaceAll(out, "..", ".")
	}
	out = strings.Trim(out, "-/.")
	return out
}

func sanitizeComponent(value string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(value) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-.")
}

func defaultBranchName(req *Request) string {
	id := sanitizeComponent(findingID(req))
	if id == "" {
		id = "patch"
	}
	return "autofix/" + strings.ToLower(id) + "-" + store.NewID("")
}

func gitRun(ctx context.Context, dir string, extraEnv []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = mergeEnv(os.Environ(), extraEnv)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return strings.TrimSpace(stdout.String()), fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		return strings.TrimSpace(stdout.String()), fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return strings.TrimSpace(stdout.String()), nil
}

func mergeEnv(base, extra []string) []string {
	if len(extra) == 0 {
		return append([]string(nil), base...)
	}
	keyOf := func(entry string) string {
		if i := strings.IndexByte(entry, '='); i >= 0 {
			return entry[:i]
		}
		return entry
	}
	override := map[string]bool{}
	for _, e := range extra {
		override[keyOf(e)] = true
	}
	out := make([]string, 0, len(base)+len(extra))
	for _, e := range base {
		if override[keyOf(e)] {
			continue
		}
		out = append(out, e)
	}
	out = append(out, extra...)
	return out
}

func redact(s string, secrets ...string) string {
	for _, secret := range secrets {
		if strings.TrimSpace(secret) == "" {
			continue
		}
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
	}
	return s
}

func redactErr(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	msg := redact(err.Error(), secrets...)
	if msg == err.Error() {
		return err
	}
	return errors.New(msg)
}

func secretList(values ...string) []string {
	var out []string
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func boolPtr(v bool) *bool { return &v }

func truncate(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max] + "...(truncated)"
}
