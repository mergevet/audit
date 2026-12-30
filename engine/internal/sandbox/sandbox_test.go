package sandbox_test

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/mergevet/audit/engine/internal/sandbox"
)

func envFunc(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestConfigFromEnvAndIsConfigured(t *testing.T) {
	env := envFunc(map[string]string{
		"AUDIT_SANDBOX_API_KEY":     "dummy-key",
		"AUDIT_SANDBOX_API_URL":     "http://api.test",
		"AUDIT_SANDBOX_RUNTIME_URL": "http://runtime.test",
		"AUDIT_SANDBOX_TEMPLATE_ID": "tpl",
	})
	if !sandbox.IsConfigured(env) {
		t.Fatal("expected configured")
	}
	cfg := sandbox.ConfigFromEnv(env)
	if cfg.APIKey != "dummy-key" || cfg.BaseURL != "http://api.test" || cfg.RuntimeURL != "http://runtime.test" || cfg.TemplateID != "tpl" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if sandbox.IsConfigured(envFunc(map[string]string{"AUDIT_SANDBOX_API_KEY": "dummy"})) {
		t.Fatal("expected unconfigured without URLs")
	}
	legacy := sandbox.ConfigFromEnv(envFunc(map[string]string{
		"E2B_API_KEY": "legacy-key",
		"E2B_API_URL": "http://legacy.test",
	}))
	if legacy.APIKey != "legacy-key" || legacy.BaseURL != "http://legacy.test" || legacy.RuntimeURL != "http://legacy.test" || legacy.TemplateID != "base" {
		t.Fatalf("unexpected legacy config: %+v", legacy)
	}
	if !sandbox.IsConfigured(envFunc(map[string]string{"E2B_API_KEY": "k", "E2B_API_URL": "http://legacy.test"})) {
		t.Fatal("expected legacy config to count as configured")
	}
	if sandbox.IsConfigured(envFunc(map[string]string{})) {
		t.Fatal("expected empty env unconfigured")
	}
	client := sandbox.NewFromEnv(env)
	if client.TemplateID() != "tpl" {
		t.Fatalf("template = %q", client.TemplateID())
	}
}

func TestCreateSandboxRequestAndErrors(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	var paths []string
	var apiKeys []string
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		apiKeys = append(apiKeys, r.Header.Get("X-API-Key"))
		mu.Unlock()
		if r.Method != http.MethodPost || r.URL.Path != "/v2/sandboxes" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-API-Key") != "dummy-key" {
			http.Error(w, "bad key", http.StatusUnauthorized)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode create body: %v", err)
		}
		mu.Lock()
		bodies = append(bodies, body)
		count := len(bodies)
		mu.Unlock()
		if count == 3 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"message":"create failed"}`)
			return
		}
		if count == 4 {
			_, _ = io.WriteString(w, `{"unexpected":true}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"sandboxID":"sbx-1","envdAccessToken":"rt-1"}`)
	}))
	defer platform.Close()

	client := sandbox.NewClient(sandbox.Config{
		APIKey:     "dummy-key",
		BaseURL:    platform.URL + "/",
		RuntimeURL: "http://runtime.test",
		TemplateID: "tpl",
		HTTPClient: platform.Client(),
	})
	ctx := context.Background()

	created, err := client.CreateSandbox(ctx, sandbox.CreateOptions{
		TimeoutMs:      4500,
		AllowedDomains: []string{" api.example.com ", "", "*.foo.test"},
		EnvVars:        map[string]string{"A": "1"},
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	if created.SandboxID != "sbx-1" || created.RuntimeAccessToken != "rt-1" {
		t.Fatalf("unexpected sandbox: %+v", created)
	}
	mu.Lock()
	body := bodies[0]
	mu.Unlock()
	if body["templateID"] != "tpl" || body["timeout"].(float64) != 5 || body["allow_internet_access"] != true {
		t.Fatalf("create body = %v", body)
	}
	network, ok := body["network"].(map[string]any)
	if !ok {
		t.Fatalf("missing network: %v", body)
	}
	allowOut, _ := network["allowOut"].([]any)
	if len(allowOut) != 2 || allowOut[0] != "api.example.com" || allowOut[1] != "*.foo.test" {
		t.Fatalf("allowOut = %v", network["allowOut"])
	}
	denyOut, _ := network["denyOut"].([]any)
	if len(denyOut) != 1 || denyOut[0] != "0.0.0.0/0" {
		t.Fatalf("denyOut = %v", network["denyOut"])
	}
	if envVars, _ := body["envVars"].(map[string]any); envVars["A"] != "1" {
		t.Fatalf("envVars = %v", body["envVars"])
	}

	// Default options + extra fields/network merge.
	if _, err := client.CreateSandbox(ctx, sandbox.CreateOptions{
		Extra: map[string]any{
			"network": map[string]any{"denyOut": []string{"10.0.0.0/8"}},
			"custom":  "yes",
		},
	}); err != nil {
		t.Fatalf("CreateSandbox extra: %v", err)
	}
	mu.Lock()
	body2 := bodies[1]
	mu.Unlock()
	if body2["timeout"].(float64) != 60 || body2["allow_internet_access"] != false || body2["custom"] != "yes" {
		t.Fatalf("default/extra create body = %v", body2)
	}
	if _, hasNetwork := body2["network"]; !hasNetwork {
		t.Fatalf("expected extra network: %v", body2)
	}
	network2 := body2["network"].(map[string]any)
	denyOut2, _ := network2["denyOut"].([]any)
	if len(denyOut2) != 1 || denyOut2[0] != "10.0.0.0/8" {
		t.Fatalf("merged network = %v", network2)
	}

	// HTTP error.
	_, err = client.CreateSandbox(ctx, sandbox.CreateOptions{})
	var sandboxErr *sandbox.SandboxError
	if !errors.As(err, &sandboxErr) || sandboxErr.Status != 500 || !strings.Contains(err.Error(), "create failed") {
		t.Fatalf("expected SandboxError 500, got %v", err)
	}
	// Missing sandboxID.
	_, err = client.CreateSandbox(ctx, sandbox.CreateOptions{})
	if !errors.As(err, &sandboxErr) || !strings.Contains(err.Error(), "missing sandboxID") {
		t.Fatalf("expected missing sandboxID error, got %v", err)
	}

	mu.Lock()
	if len(apiKeys) < 4 || apiKeys[0] != "dummy-key" {
		t.Fatalf("api keys = %v", apiKeys)
	}
	mu.Unlock()

	noKey := sandbox.NewClient(sandbox.Config{BaseURL: "http://api.test", RuntimeURL: "http://runtime.test"})
	if noKey == nil {
		t.Fatal("nil client")
	}
	// Ensure missing key is reported even if the process env happens to be set.
	t.Setenv("AUDIT_SANDBOX_API_KEY", "")
	t.Setenv("E2B_API_KEY", "")
	noKey = sandbox.NewClient(sandbox.Config{BaseURL: "http://api.test", RuntimeURL: "http://runtime.test"})
	if _, err := noKey.CreateSandbox(ctx, sandbox.CreateOptions{}); err == nil || !strings.Contains(err.Error(), "AUDIT_SANDBOX_API_KEY") {
		t.Fatalf("expected missing key error, got %v", err)
	}
	noURL := sandbox.NewClient(sandbox.Config{APIKey: "k", BaseURL: "", RuntimeURL: ""})
	// clear legacy base env too
	t.Setenv("AUDIT_SANDBOX_API_URL", "")
	t.Setenv("E2B_API_URL", "")
	noURL = sandbox.NewClient(sandbox.Config{APIKey: "k", BaseURL: "", RuntimeURL: ""})
	if _, err := noURL.CreateSandbox(ctx, sandbox.CreateOptions{}); err == nil || !strings.Contains(err.Error(), "base URL is not configured") {
		t.Fatalf("expected missing URL error, got %v", err)
	}
}

func connectFrameForTest(t *testing.T, flags byte, payload any) []byte {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 5+len(body))
	frame[0] = flags
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(body)))
	copy(frame[5:], body)
	return frame
}

type fakeRuntime struct {
	mu           sync.Mutex
	requests     []runtimeRequest
	responseBody []byte
	contentType  string
	status       int
}

type runtimeRequest struct {
	path    string
	headers http.Header
	payload map[string]any
}

func newFakeRuntime(t *testing.T) (*fakeRuntime, *httptest.Server) {
	t.Helper()
	f := &fakeRuntime{
		contentType: "application/connect+json",
		status:      200,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var payload map[string]any
		if len(raw) >= 5 {
			length := int(binary.BigEndian.Uint32(raw[1:5]))
			if 5+length <= len(raw) {
				_ = json.Unmarshal(raw[5:5+length], &payload)
			}
		}
		f.mu.Lock()
		f.requests = append(f.requests, runtimeRequest{path: r.URL.Path, headers: r.Header.Clone(), payload: payload})
		status := f.status
		body := f.responseBody
		contentType := f.contentType
		f.mu.Unlock()
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	return f, server
}

func TestRunCodeAndRunCommandConnectProtocol(t *testing.T) {
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/sandboxes":
			_, _ = io.WriteString(w, `{"sandboxID":"sbx-1","envdAccessToken":"rt-1"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/sandboxes/sbx-2":
			_, _ = io.WriteString(w, `{"data":{"envdAccessToken":"rt-2"}}`)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/sandboxes/"):
			_, _ = io.WriteString(w, `{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer platform.Close()
	runtime, runtimeServer := newFakeRuntime(t)
	stdout := base64.StdEncoding.EncodeToString([]byte("hello "))
	stdout2 := base64.StdEncoding.EncodeToString([]byte("world"))
	stderr := base64.StdEncoding.EncodeToString([]byte("oops"))
	var framed []byte
	framed = append(framed, connectFrameForTest(t, 0, map[string]any{
		"event": map[string]any{"data": map[string]any{"stdout": stdout}},
	})...)
	framed = append(framed, connectFrameForTest(t, 0, map[string]any{
		"events": []any{
			map[string]any{"event": map[string]any{"data": map[string]any{"stdout": stdout2}}},
			map[string]any{"event": map[string]any{"data": map[string]any{"stderr": stderr}}},
			map[string]any{"event": map[string]any{"end": map[string]any{"exitCode": 0}}},
		},
	})...)
	runtime.mu.Lock()
	runtime.responseBody = framed
	runtime.mu.Unlock()

	client := sandbox.NewClient(sandbox.Config{
		APIKey:     "dummy-key",
		BaseURL:    platform.URL,
		RuntimeURL: runtimeServer.URL,
		HTTPClient: platform.Client(),
	})
	ctx := context.Background()
	created, err := client.CreateSandbox(ctx, sandbox.CreateOptions{})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	result, err := client.RunCode(ctx, created.SandboxID, sandbox.RunOptions{Code: "print('hi')"})
	if err != nil {
		t.Fatalf("RunCode: %v", err)
	}
	if result.Stdout != "hello world" || result.Stderr != "oops" {
		t.Fatalf("unexpected output: %+v", result)
	}
	if result.ExitCode == nil || *result.ExitCode != 0 {
		t.Fatalf("exit code = %v", result.ExitCode)
	}
	runtime.mu.Lock()
	req := runtime.requests[0]
	runtime.mu.Unlock()
	if req.path != "/process.Process/Start" {
		t.Fatalf("runtime path = %q", req.path)
	}
	headerChecks := map[string]string{
		"Content-Type":             "application/connect+json",
		"Accept":                   "application/connect+json",
		"Connect-Protocol-Version": "1",
		"Connect-Timeout-Ms":       "30000",
		"E2b-Sandbox-Id":           "sbx-1",
		"E2b-Sandbox-Port":         "49983",
		"X-Access-Token":           "rt-1",
		"X-API-Key":                "dummy-key",
	}
	for name, want := range headerChecks {
		if got := req.headers.Get(name); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
	process := req.payload["process"].(map[string]any)
	if process["cmd"] != "python3" || req.payload["stdin"] != false {
		t.Fatalf("process payload = %v", req.payload)
	}
	args := process["args"].([]any)
	if len(args) != 2 || args[0] != "-c" || args[1] != "print('hi')" {
		t.Fatalf("python args = %v", args)
	}

	// RunCommand uses bash -lc and forwards cwd/envs.
	result2, err := client.RunCommand(ctx, "sbx-1", "echo hi", sandbox.RunOptions{
		Cwd:            "/tmp",
		Envs:           map[string]string{"X": "1"},
		TimeoutMs:      4500,
		Token:          "rt-override",
		RuntimeBaseURL: runtimeServer.URL,
		Port:           5555,
	})
	if err != nil {
		t.Fatalf("RunCommand: %v", err)
	}
	if result2 == nil {
		t.Fatal("nil RunCommand result")
	}
	runtime.mu.Lock()
	req2 := runtime.requests[1]
	runtime.mu.Unlock()
	process2 := req2.payload["process"].(map[string]any)
	args2 := process2["args"].([]any)
	if process2["cmd"] != "bash" || len(args2) != 2 || args2[0] != "-lc" || args2[1] != "echo hi" {
		t.Fatalf("command process = %v", process2)
	}
	if process2["cwd"] != "/tmp" {
		t.Fatalf("cwd = %v", process2["cwd"])
	}
	envs2 := process2["envs"].(map[string]any)
	if envs2["X"] != "1" {
		t.Fatalf("envs = %v", envs2)
	}
	if req2.headers.Get("Connect-Timeout-Ms") != "4500" || req2.headers.Get("E2b-Sandbox-Port") != "5555" || req2.headers.Get("X-Access-Token") != "rt-override" {
		t.Fatalf("command headers = %v", req2.headers)
	}

	// Uncached sandbox resolves its token via GET /sandboxes/{id}.
	if _, err := client.RunCode(ctx, "sbx-2", sandbox.RunOptions{Code: "1", Language: "javascript"}); err != nil {
		t.Fatalf("RunCode sbx-2: %v", err)
	}
	runtime.mu.Lock()
	req3 := runtime.requests[2]
	runtime.mu.Unlock()
	if req3.headers.Get("X-Access-Token") != "rt-2" {
		t.Fatalf("resolved token = %q", req3.headers.Get("X-Access-Token"))
	}
	process3 := req3.payload["process"].(map[string]any)
	if process3["cmd"] != "node" {
		t.Fatalf("node process = %v", process3)
	}

	// application/json response frames.
	runtime.mu.Lock()
	runtime.contentType = "application/json; charset=utf-8"
	runtime.responseBody = []byte(`{"events":[{"event":{"data":{"stdout":"` + stdout + `"}}},{"event":{"end":{"exit_code":3}}}]}`)
	runtime.mu.Unlock()
	res3, err := client.RunCode(ctx, "sbx-1", sandbox.RunOptions{Code: "1"})
	if err != nil {
		t.Fatalf("RunCode json response: %v", err)
	}
	if res3.Stdout != "hello " || res3.ExitCode == nil || *res3.ExitCode != 3 {
		t.Fatalf("json result = %+v", res3)
	}

	// Stream error frame (flags == 2).
	runtime.mu.Lock()
	runtime.contentType = "application/connect+json"
	runtime.responseBody = connectFrameForTest(t, 2, map[string]any{"error": map[string]any{"message": "boom"}})
	runtime.mu.Unlock()
	_, err = client.RunCode(ctx, "sbx-1", sandbox.RunOptions{Code: "1"})
	var sandboxErr *sandbox.SandboxError
	if !errors.As(err, &sandboxErr) || !strings.Contains(err.Error(), "sandbox process stream failed: boom") {
		t.Fatalf("expected stream error, got %v", err)
	}

	// Runtime HTTP error.
	runtime.mu.Lock()
	runtime.status = 500
	runtime.responseBody = []byte(`{"message":"runtime failed"}`)
	runtime.contentType = "application/json"
	runtime.mu.Unlock()
	_, err = client.RunCode(ctx, "sbx-1", sandbox.RunOptions{Code: "1"})
	if !errors.As(err, &sandboxErr) || sandboxErr.Status != 500 || !strings.Contains(err.Error(), "runtime failed") {
		t.Fatalf("expected runtime 500 error, got %v", err)
	}
}

func TestRunPoCEgressAndKillInFinally(t *testing.T) {
	var mu sync.Mutex
	var createBodies []map[string]any
	var deleted []string
	var runtimeRequests int
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/sandboxes":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			createBodies = append(createBodies, body)
			mu.Unlock()
			_, _ = io.WriteString(w, `{"sandboxID":"sbx-poc","envdAccessToken":"rt-poc"}`)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/sandboxes/"):
			mu.Lock()
			deleted = append(deleted, strings.TrimPrefix(r.URL.Path, "/sandboxes/"))
			mu.Unlock()
			_, _ = io.WriteString(w, `{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer platform.Close()
	stdout := base64.StdEncoding.EncodeToString([]byte("poc-ok"))
	runtime := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		runtimeRequests++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/connect+json")
		_, _ = w.Write(connectFrameForTest(t, 0, map[string]any{
			"event": map[string]any{"data": map[string]any{"stdout": stdout}},
		}))
		_, _ = w.Write(connectFrameForTest(t, 0, map[string]any{
			"event": map[string]any{"end": map[string]any{"exitCode": 0}},
		}))
	}))
	defer runtime.Close()
	client := sandbox.NewClient(sandbox.Config{
		APIKey:     "dummy-key",
		BaseURL:    platform.URL,
		RuntimeURL: runtime.URL,
		TemplateID: "tpl",
		HTTPClient: platform.Client(),
	})
	ctx := context.Background()

	result, err := client.RunPoC(ctx, sandbox.PoCOptions{
		Code:           "print('poc')",
		TimeoutMs:      5000,
		AllowedDomains: []string{"api.example.com"},
		EnvVars:        map[string]string{"TOKEN": "x"},
	})
	if err != nil {
		t.Fatalf("RunPoC: %v", err)
	}
	if result.SandboxID != "sbx-poc" || result.Stdout != "poc-ok" || result.ExitCode == nil || *result.ExitCode != 0 {
		t.Fatalf("unexpected PoC result: %+v", result)
	}
	if !result.AllowInternet || len(result.AllowedDomains) != 1 || result.AllowedDomains[0] != "api.example.com" {
		t.Fatalf("unexpected egress fields: %+v", result)
	}
	if len(result.Egress.AllowOut) != 1 || result.Egress.AllowOut[0] != "api.example.com" || len(result.Egress.DenyOut) != 1 || result.Egress.DenyOut[0] != "0.0.0.0/0" {
		t.Fatalf("unexpected egress: %+v", result.Egress)
	}
	if result.DurationMs < 0 {
		t.Fatalf("duration = %d", result.DurationMs)
	}
	mu.Lock()
	if len(createBodies) != 1 {
		t.Fatalf("create bodies = %v", createBodies)
	}
	body := createBodies[0]
	mu.Unlock()
	if body["templateID"] != "tpl" || body["timeout"].(float64) != 60 || body["allow_internet_access"] != true {
		t.Fatalf("poc create body = %v", body)
	}
	network := body["network"].(map[string]any)
	allowOut := network["allowOut"].([]any)
	denyOut := network["denyOut"].([]any)
	if len(allowOut) != 1 || allowOut[0] != "api.example.com" || len(denyOut) != 1 || denyOut[0] != "0.0.0.0/0" {
		t.Fatalf("poc network = %v", network)
	}
	envVars := body["envVars"].(map[string]any)
	if envVars["TOKEN"] != "x" {
		t.Fatalf("poc envVars = %v", envVars)
	}
	mu.Lock()
	if len(deleted) != 1 || deleted[0] != "sbx-poc" {
		t.Fatalf("deleted sandboxes = %v", deleted)
	}
	if runtimeRequests != 1 {
		t.Fatalf("runtime requests = %d", runtimeRequests)
	}
	mu.Unlock()

	// No domains: no network field, egress disabled.
	result2, err := client.RunPoC(ctx, sandbox.PoCOptions{Code: "print(2)"})
	if err != nil {
		t.Fatalf("RunPoC no domains: %v", err)
	}
	if result2.AllowInternet || len(result2.AllowedDomains) != 0 || len(result2.Egress.AllowOut) != 0 {
		t.Fatalf("expected no egress: %+v", result2)
	}
	mu.Lock()
	body2 := createBodies[1]
	if _, hasNetwork := body2["network"]; hasNetwork {
		t.Fatalf("unexpected network without domains: %v", body2)
	}
	if len(deleted) != 2 {
		t.Fatalf("deleted after second poc = %v", deleted)
	}
	mu.Unlock()
	if body2["allow_internet_access"] != false || body2["timeout"].(float64) != 60 {
		t.Fatalf("second create body = %v", body2)
	}

	// Runtime failure still kills the sandbox.
	failingRuntime := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "runtime down", http.StatusInternalServerError)
	}))
	defer failingRuntime.Close()
	failClient := sandbox.NewClient(sandbox.Config{
		APIKey:     "dummy-key",
		BaseURL:    platform.URL,
		RuntimeURL: failingRuntime.URL,
		HTTPClient: platform.Client(),
	})
	if _, err := failClient.RunPoC(ctx, sandbox.PoCOptions{Code: "print(3)"}); err == nil {
		t.Fatal("expected RunPoC error")
	}
	mu.Lock()
	if len(deleted) != 3 {
		t.Fatalf("sandbox not killed on runtime error: %v", deleted)
	}
	mu.Unlock()

	// Missing code.
	if _, err := client.RunPoC(ctx, sandbox.PoCOptions{}); err == nil || !strings.Contains(err.Error(), "requires code") {
		t.Fatalf("expected missing code error, got %v", err)
	}
}

func TestKillSandboxBestEffort(t *testing.T) {
	var mu sync.Mutex
	var deleted []string
	status := 200
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		deleted = append(deleted, r.Method+" "+r.RequestURI)
		code := status
		mu.Unlock()
		w.WriteHeader(code)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer platform.Close()
	client := sandbox.NewClient(sandbox.Config{
		APIKey:     "dummy-key",
		BaseURL:    platform.URL,
		RuntimeURL: "http://runtime.test",
		HTTPClient: platform.Client(),
	})
	ctx := context.Background()
	if !client.KillSandbox(ctx, "sbx/1") {
		t.Fatal("expected KillSandbox true")
	}
	mu.Lock()
	if len(deleted) != 1 || deleted[0] != "DELETE /sandboxes/sbx%2F1" {
		t.Fatalf("deleted = %v", deleted)
	}
	status = 404
	mu.Unlock()
	if client.KillSandbox(ctx, "missing") {
		t.Fatal("expected KillSandbox false on 404")
	}
	if client.KillSandbox(ctx, "") {
		t.Fatal("expected KillSandbox false on empty id")
	}
	noKey := sandbox.NewClient(sandbox.Config{BaseURL: "http://api.test", RuntimeURL: "http://runtime.test"})
	t.Setenv("AUDIT_SANDBOX_API_KEY", "")
	t.Setenv("E2B_API_KEY", "")
	noKey = sandbox.NewClient(sandbox.Config{BaseURL: "http://api.test", RuntimeURL: "http://runtime.test"})
	if noKey.KillSandbox(ctx, "sbx-1") {
		t.Fatal("expected KillSandbox false without key")
	}
}
