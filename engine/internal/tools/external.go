package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultCLITimeoutSeconds  = 60
	defaultHTTPTimeoutSeconds = 30
	defaultHTTPMaxBytes       = 1 << 20
	defaultReadMaxBytes       = 256 << 10
	maxCLIOutputBytes         = 128 << 10
	maxHTTPMaxBytes           = 8 << 20
	maxReadMaxBytes           = 4 << 20
)

func toolAuditCLI(ctx context.Context, env *Env, input map[string]any) (any, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	nodeBin := ""
	repoRoot := resolveRepoRoot(env)
	if env != nil {
		nodeBin = strings.TrimSpace(env.NodeBin)
	}
	if nodeBin == "" {
		nodeBin = strings.TrimSpace(os.Getenv("AUDIT_NODE_BIN"))
	}
	if nodeBin == "" {
		nodeBin = "node"
	}
	cli := stringInput(input, "cli", "src/cli.js")
	args := splitArgsInput(input["args"])
	if len(args) == 0 {
		if command := stringInput(input, "command", ""); command != "" {
			args = splitShellArgs(command)
		}
	}
	appendJSON := !boolInput(input, "raw") && !boolInput(input, "no_json")
	if appendJSON && !containsArg(args, "--json") {
		args = append(args, "--json")
	}
	argv := append([]string{cli}, args...)
	timeoutSeconds := intInput(input, "timeout_seconds", defaultCLITimeoutSeconds)
	if timeoutSeconds <= 0 {
		timeoutSeconds = defaultCLITimeoutSeconds
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSeconds)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, nodeBin, argv...)
	if repoRoot != "" {
		cmd.Dir = repoRoot
	}
	cmd.Env = os.Environ()
	stdout := &limitedBuffer{limit: maxCLIOutputBytes}
	stderr := &limitedBuffer{limit: maxCLIOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	start := time.Now()
	runErr := cmd.Run()
	duration := time.Since(start)
	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			if runCtx.Err() == context.DeadlineExceeded {
				return map[string]any{
					"command":          append([]string{nodeBin}, argv...),
					"stdout":           stdout.String(),
					"stderr":           stderr.String(),
					"exit_code":        -1,
					"ok":               false,
					"timed_out":        true,
					"duration_ms":      duration.Milliseconds(),
					"stdout_truncated": stdout.truncated,
					"stderr_truncated": stderr.truncated,
				}, nil
			}
			return nil, fmt.Errorf("audit_cli: failed to run %s: %w", nodeBin, runErr)
		}
	}
	timedOut := runCtx.Err() == context.DeadlineExceeded
	return map[string]any{
		"command":          append([]string{nodeBin}, argv...),
		"stdout":           stdout.String(),
		"stderr":           stderr.String(),
		"exit_code":        exitCode,
		"ok":               exitCode == 0 && !timedOut,
		"timed_out":        timedOut,
		"duration_ms":      duration.Milliseconds(),
		"stdout_truncated": stdout.truncated,
		"stderr_truncated": stderr.truncated,
	}, nil
}

func toolHTTPRequest(ctx context.Context, env *Env, input map[string]any) (any, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rawURL := strings.TrimSpace(stringInput(input, "url", ""))
	if rawURL == "" {
		return nil, errors.New("http_request: url is required")
	}
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		return nil, errors.New("http_request: url must use http or https")
	}
	method := strings.ToUpper(strings.TrimSpace(stringInput(input, "method", http.MethodGet)))
	if method == "" {
		method = http.MethodGet
	}
	var bodyReader io.Reader
	contentType := ""
	if rawBody, exists := input["body"]; exists && rawBody != nil {
		switch v := rawBody.(type) {
		case string:
			if v != "" {
				bodyReader = strings.NewReader(v)
			}
		default:
			encoded, err := json.Marshal(v)
			if err != nil {
				return nil, fmt.Errorf("http_request: encode body: %w", err)
			}
			bodyReader = bytes.NewReader(encoded)
			contentType = "application/json"
		}
	}
	timeoutSeconds := intInput(input, "timeout_seconds", defaultHTTPTimeoutSeconds)
	if timeoutSeconds <= 0 {
		timeoutSeconds = defaultHTTPTimeoutSeconds
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSeconds)*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(runCtx, method, rawURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("http_request: build request: %w", err)
	}
	hasContentType := false
	if rawHeaders, ok := input["headers"]; ok {
		switch headers := rawHeaders.(type) {
		case map[string]any:
			for k, v := range headers {
				if k == "" || v == nil {
					continue
				}
				if strings.EqualFold(k, "Content-Type") {
					hasContentType = true
				}
				req.Header.Set(k, fmt.Sprint(v))
			}
		case map[string]string:
			for k, v := range headers {
				if strings.EqualFold(k, "Content-Type") {
					hasContentType = true
				}
				req.Header.Set(k, v)
			}
		}
	}
	if contentType != "" && !hasContentType {
		req.Header.Set("Content-Type", contentType)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "audit-engine/0.1")
	}
	client := http.DefaultClient
	if env != nil && env.HTTPClient != nil {
		client = env.HTTPClient
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http_request: %w", err)
	}
	defer resp.Body.Close()
	maxBytes := intInput(input, "max_bytes", defaultHTTPMaxBytes)
	if maxBytes <= 0 {
		maxBytes = defaultHTTPMaxBytes
	}
	if maxBytes > maxHTTPMaxBytes {
		maxBytes = maxHTTPMaxBytes
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("http_request: read body: %w", err)
	}
	truncated := len(data) > maxBytes
	if truncated {
		data = data[:maxBytes]
	}
	headers := map[string]string{}
	for k, values := range resp.Header {
		headers[k] = strings.Join(values, ", ")
	}
	finalURL := rawURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	return map[string]any{
		"status":      resp.StatusCode,
		"status_text": http.StatusText(resp.StatusCode),
		"headers":     headers,
		"body":        string(data),
		"bytes":       len(data),
		"truncated":   truncated,
		"url":         finalURL,
		"duration_ms": time.Since(start).Milliseconds(),
	}, nil
}

func toolReadFile(ctx context.Context, env *Env, input map[string]any) (any, error) {
	rawPath := strings.TrimSpace(stringInput(input, "path", ""))
	if rawPath == "" {
		return nil, errors.New("read_file: path is required")
	}
	root := ""
	if env != nil {
		root = strings.TrimSpace(env.ReadRoot)
		if root == "" {
			root = strings.TrimSpace(env.RepoRoot)
		}
	}
	if root == "" {
		root = strings.TrimSpace(os.Getenv("AUDIT_REPO_ROOT"))
	}
	if root == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		root = cwd
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("read_file: resolve root: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolved
	}
	target := rawPath
	if !filepath.IsAbs(target) {
		target = filepath.Join(absRoot, target)
	}
	target = filepath.Clean(target)
	if resolved, err := filepath.EvalSymlinks(target); err == nil {
		target = resolved
	}
	rel, err := filepath.Rel(absRoot, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return nil, fmt.Errorf("read_file: path %q escapes root %q", rawPath, absRoot)
	}
	info, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("read_file: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("read_file: %q is a directory", rawPath)
	}
	offset := intInput(input, "offset", 0)
	if offset < 0 {
		offset = 0
	}
	if int64(offset) > info.Size() {
		offset = int(info.Size())
	}
	maxBytes := intInput(input, "max_bytes", defaultReadMaxBytes)
	if maxBytes <= 0 {
		maxBytes = defaultReadMaxBytes
	}
	if maxBytes > maxReadMaxBytes {
		maxBytes = maxReadMaxBytes
	}
	f, err := os.Open(target)
	if err != nil {
		return nil, fmt.Errorf("read_file: %w", err)
	}
	defer f.Close()
	if offset > 0 {
		if _, err := f.Seek(int64(offset), io.SeekStart); err != nil {
			return nil, fmt.Errorf("read_file: seek: %w", err)
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("read_file: read: %w", err)
	}
	truncated := len(data) > maxBytes
	if truncated {
		data = data[:maxBytes]
	}
	return map[string]any{
		"path":      filepath.ToSlash(rel),
		"abs_path":  target,
		"size":      info.Size(),
		"offset":    offset,
		"content":   string(data),
		"bytes":     len(data),
		"truncated": truncated,
	}, nil
}

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		b.buf.Write(p)
		return len(p), nil
	}
	remaining := b.limit - b.buf.Len()
	if remaining <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		b.buf.Write(p[:remaining])
		b.truncated = true
		return len(p), nil
	}
	b.buf.Write(p)
	return len(p), nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }

func containsArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func splitArgsInput(value any) []string {
	switch v := value.(type) {
	case []string:
		return append([]string(nil), v...)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if item == nil {
				continue
			}
			if s, ok := item.(string); ok {
				out = append(out, s)
			} else {
				out = append(out, fmt.Sprint(item))
			}
		}
		return out
	case string:
		return splitShellArgs(v)
	}
	return nil
}

// splitShellArgs is a small quote-aware argument splitter for tool inputs.
func splitShellArgs(input string) []string {
	var args []string
	var current strings.Builder
	var quote rune
	escaped := false
	hasToken := false
	flush := func() {
		if hasToken {
			args = append(args, current.String())
			current.Reset()
			hasToken = false
		}
	}
	for _, r := range input {
		if escaped {
			current.WriteRune(r)
			hasToken = true
			escaped = false
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			hasToken = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				current.WriteRune(r)
			}
			hasToken = true
			continue
		}
		switch r {
		case '\'', '"':
			quote = r
			hasToken = true
		case ' ', '\t', '\n', '\r':
			flush()
		default:
			current.WriteRune(r)
			hasToken = true
		}
	}
	flush()
	return args
}
