// Package sandbox is a stdlib-only Go client for the sandbox HTTP API used by
// src/providers/sandbox.js. It creates sandboxes on the platform API and runs
// code/commands through the runtime Connect protocol (Process/Start).
//
// Configuration comes from AUDIT_SANDBOX_API_KEY, AUDIT_SANDBOX_API_URL,
// AUDIT_SANDBOX_RUNTIME_URL and AUDIT_SANDBOX_TEMPLATE_ID, with legacy
// E2B_API_KEY / E2B_API_URL fallbacks.
package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultTimeoutMs is the default execution/HTTP timeout.
	DefaultTimeoutMs = 30000
	// RuntimePort is the default sandbox runtime (envd) port.
	RuntimePort = 49983
	// DefaultTemplateID is the default sandbox template.
	DefaultTemplateID = "base"

	// Environment variable names.
	EnvAPIKey     = "AUDIT_SANDBOX_API_KEY"
	EnvAPIURL     = "AUDIT_SANDBOX_API_URL"
	EnvRuntimeURL = "AUDIT_SANDBOX_RUNTIME_URL"
	EnvTemplateID = "AUDIT_SANDBOX_TEMPLATE_ID"
	LegacyAPIKey  = "E2B_API_KEY"
	LegacyAPIURL  = "E2B_API_URL"
)

// Config configures a Client.
type Config struct {
	APIKey     string
	BaseURL    string
	RuntimeURL string
	TemplateID string
	HTTPClient *http.Client
}

// SandboxError is returned for sandbox platform/runtime failures.
type SandboxError struct {
	Message string
	Status  int
	Body    any
}

func (e *SandboxError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Status != 0 {
		return fmt.Sprintf("sandbox error: HTTP %d", e.Status)
	}
	return "sandbox error"
}

// ConfigFromEnv reads sandbox configuration from env (os.Getenv when nil).
// AUDIT_* variables take precedence over legacy E2B_API_KEY / E2B_API_URL.
func ConfigFromEnv(env func(string) string) Config {
	if env == nil {
		env = os.Getenv
	}
	apiKey := firstNonEmpty(env(EnvAPIKey), env(LegacyAPIKey))
	baseURL := firstNonEmpty(env(EnvAPIURL), env(LegacyAPIURL))
	runtimeURL := firstNonEmpty(env(EnvRuntimeURL), env("E2B_ENVD_URL"), env(LegacyAPIURL))
	templateID := strings.TrimSpace(env(EnvTemplateID))
	if templateID == "" {
		templateID = DefaultTemplateID
	}
	return Config{
		APIKey:     strings.TrimSpace(apiKey),
		BaseURL:    strings.TrimSpace(baseURL),
		RuntimeURL: strings.TrimSpace(runtimeURL),
		TemplateID: templateID,
	}
}

// IsConfigured reports whether API key, API URL and runtime URL are present.
func IsConfigured(env func(string) string) bool {
	cfg := ConfigFromEnv(env)
	return cfg.APIKey != "" && cfg.BaseURL != "" && cfg.RuntimeURL != ""
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// Client is a sandbox API client. It is safe for concurrent use.
type Client struct {
	apiKey     string
	baseURL    string
	runtimeURL string
	templateID string
	httpClient *http.Client

	mu     sync.Mutex
	tokens map[string]string
}

// NewClient creates a client from cfg, filling empty fields from the process
// environment (AUDIT_SANDBOX_* / legacy E2B_*).
func NewClient(cfg Config) *Client {
	if strings.TrimSpace(cfg.APIKey) == "" {
		cfg.APIKey = firstNonEmpty(os.Getenv(EnvAPIKey), os.Getenv(LegacyAPIKey))
	}
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = firstNonEmpty(os.Getenv(EnvAPIURL), os.Getenv(LegacyAPIURL))
	}
	if strings.TrimSpace(cfg.RuntimeURL) == "" {
		cfg.RuntimeURL = firstNonEmpty(os.Getenv(EnvRuntimeURL), os.Getenv(LegacyAPIURL))
	}
	if strings.TrimSpace(cfg.TemplateID) == "" {
		cfg.TemplateID = strings.TrimSpace(os.Getenv(EnvTemplateID))
	}
	return newClient(cfg)
}

// NewFromEnv creates a client from env (os.Getenv when nil).
func NewFromEnv(env func(string) string) *Client {
	return newClient(ConfigFromEnv(env))
}

func newClient(cfg Config) *Client {
	templateID := strings.TrimSpace(cfg.TemplateID)
	if templateID == "" {
		templateID = DefaultTemplateID
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	return &Client{
		apiKey:     strings.TrimSpace(cfg.APIKey),
		baseURL:    strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"),
		runtimeURL: strings.TrimRight(strings.TrimSpace(cfg.RuntimeURL), "/"),
		templateID: templateID,
		httpClient: httpClient,
		tokens:     map[string]string{},
	}
}

// TemplateID returns the configured default template.
func (c *Client) TemplateID() string {
	if c == nil {
		return ""
	}
	return c.templateID
}

// HTTPClient returns the underlying HTTP client.
func (c *Client) HTTPClient() *http.Client {
	if c == nil {
		return nil
	}
	return c.httpClient
}

func (c *Client) requireKey() (string, error) {
	if c == nil {
		return "", errors.New("sandbox client is not initialized")
	}
	if strings.TrimSpace(c.apiKey) == "" {
		return "", errors.New("AUDIT_SANDBOX_API_KEY is not set")
	}
	return c.apiKey, nil
}

func normalizeBaseURL(raw string) (string, error) {
	value := strings.TrimRight(strings.TrimSpace(raw), "/")
	if value == "" {
		return "", errors.New("sandbox base URL is not configured: set AUDIT_SANDBOX_API_URL and AUDIT_SANDBOX_RUNTIME_URL")
	}
	return value, nil
}

func normalizeDomains(domains []string) []string {
	out := make([]string, 0, len(domains))
	for _, domain := range domains {
		if trimmed := strings.TrimSpace(domain); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func normalizeEnvVars(envVars map[string]string) map[string]string {
	out := make(map[string]string, len(envVars))
	for key, value := range envVars {
		out[key] = value
	}
	return out
}

// NetworkConfig is the sandbox egress network policy.
type NetworkConfig struct {
	AllowOut []string `json:"allowOut,omitempty"`
	DenyOut  []string `json:"denyOut,omitempty"`
}

// EgressForDomains builds the sandbox egress policy for an allowlist: when
// domains is non-empty it returns allowOut=domains and denyOut=["0.0.0.0/0"]
// (the sandbox requires ALL_TRAFFIC in denyOut whenever allowOut is set).
func EgressForDomains(domains []string) *NetworkConfig {
	normalized := normalizeDomains(domains)
	if len(normalized) == 0 {
		return nil
	}
	return &NetworkConfig{AllowOut: normalized, DenyOut: []string{"0.0.0.0/0"}}
}

// CreateOptions configures CreateSandbox.
type CreateOptions struct {
	TemplateID       string
	TimeoutMs        int // sandbox TTL, converted to seconds (default 60000ms)
	AllowInternet    bool
	AllowedDomains   []string
	EnvVars          map[string]string
	Network          *NetworkConfig
	Extra            map[string]any // extra platform body fields, merged last
	RequestTimeoutMs int
}

// Sandbox is a created sandbox.
type Sandbox struct {
	SandboxID          string `json:"sandbox_id"`
	RuntimeAccessToken string `json:"runtime_access_token,omitempty"`
	Raw                any    `json:"raw,omitempty"`
}

// RunOptions configures RunCode / RunCommand.
type RunOptions struct {
	Code           string
	Language       string // python (default), javascript, bash
	Command        string // when set, runs bash -lc <command>
	TimeoutMs      int
	Cwd            string
	Envs           map[string]string
	Token          string // runtimeAccessToken override
	RuntimeBaseURL string
	Port           int // default RuntimePort
}

// RunResult is the decoded runtime process output.
type RunResult struct {
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	ExitCode  *int   `json:"exit_code"`
	Error     any    `json:"error,omitempty"`
	RawFrames []any  `json:"raw_frames,omitempty"`
}

// Egress describes the effective PoC network policy.
type Egress struct {
	AllowInternet  bool     `json:"allow_internet"`
	AllowedDomains []string `json:"allowed_domains"`
	AllowOut       []string `json:"allow_out,omitempty"`
	DenyOut        []string `json:"deny_out,omitempty"`
}

// PoCOptions configures RunPoC.
type PoCOptions struct {
	Code             string
	Language         string
	TimeoutMs        int
	AllowInternet    bool
	AllowedDomains   []string
	TemplateID       string
	EnvVars          map[string]string
	Cwd              string
	Token            string
	RequestTimeoutMs int
}

// PoCResult is returned by RunPoC.
type PoCResult struct {
	SandboxID      string   `json:"sandbox_id"`
	Stdout         string   `json:"stdout"`
	Stderr         string   `json:"stderr"`
	ExitCode       *int     `json:"exit_code"`
	Error          any      `json:"error,omitempty"`
	DurationMs     int64    `json:"duration_ms"`
	AllowInternet  bool     `json:"allow_internet"`
	AllowedDomains []string `json:"allowed_domains"`
	Egress         Egress   `json:"egress"`
}

func (c *Client) buildCreateBody(opts CreateOptions) map[string]any {
	templateID := strings.TrimSpace(opts.TemplateID)
	if templateID == "" {
		templateID = c.templateID
	}
	if templateID == "" {
		templateID = DefaultTemplateID
	}
	timeoutMs := opts.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 60000
	}
	ttlSeconds := (timeoutMs + 999) / 1000
	if ttlSeconds < 1 {
		ttlSeconds = 1
	}
	domains := normalizeDomains(opts.AllowedDomains)
	body := map[string]any{
		"templateID":            templateID,
		"timeout":               ttlSeconds,
		"allow_internet_access": opts.AllowInternet || len(domains) > 0,
	}
	network := map[string]any{}
	if egress := EgressForDomains(domains); egress != nil {
		network["allowOut"] = egress.AllowOut
		network["denyOut"] = egress.DenyOut
	}
	if opts.Network != nil {
		if opts.Network.AllowOut != nil {
			network["allowOut"] = opts.Network.AllowOut
		}
		if opts.Network.DenyOut != nil {
			network["denyOut"] = opts.Network.DenyOut
		}
	}
	if vars := normalizeEnvVars(opts.EnvVars); len(vars) > 0 {
		body["envVars"] = vars
	}
	for key, value := range opts.Extra {
		if key == "network" {
			if extraNetwork, ok := value.(map[string]any); ok {
				for k, v := range extraNetwork {
					network[k] = v
				}
			}
			continue
		}
		body[key] = value
	}
	if len(network) > 0 {
		body["network"] = network
	}
	return body
}

func parseBody(raw []byte) any {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return nil
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return text
	}
	return parsed
}

func detailOf(parsed any, raw []byte) string {
	var detail string
	switch typed := parsed.(type) {
	case string:
		detail = typed
	case map[string]any:
		if message, ok := typed["message"].(string); ok && message != "" {
			detail = message
		} else if errValue, ok := typed["error"]; ok && errValue != nil {
			switch e := errValue.(type) {
			case string:
				detail = e
			case map[string]any:
				if message, ok := e["message"].(string); ok && message != "" {
					detail = message
				} else {
					data, _ := json.Marshal(e)
					detail = string(data)
				}
			default:
				detail = fmt.Sprint(errValue)
			}
		}
		if detail == "" {
			data, _ := json.Marshal(typed)
			detail = string(data)
		}
	case nil:
		detail = string(raw)
	default:
		data, _ := json.Marshal(parsed)
		detail = string(data)
	}
	detail = strings.Join(strings.Fields(detail), " ")
	if len(detail) > 300 {
		detail = detail[:300]
	}
	return detail
}

func mapString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := m[key]; ok {
			if text, ok := value.(string); ok && text != "" {
				return text
			}
		}
	}
	return ""
}

func sandboxField(m map[string]any, keys ...string) string {
	if value := mapString(m, keys...); value != "" {
		return value
	}
	if data, ok := m["data"].(map[string]any); ok {
		return mapString(data, keys...)
	}
	return ""
}

func (c *Client) doPlatform(ctx context.Context, key, base, method, path string, body any, timeoutMs int) (int, any, error) {
	if timeoutMs <= 0 {
		timeoutMs = DefaultTimeoutMs
	}
	rctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(rctx, method, base+path, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-API-Key", key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	raw, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return resp.StatusCode, nil, readErr
	}
	parsed := parseBody(raw)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := detailOf(parsed, raw)
		message := fmt.Sprintf("sandbox %s %s failed: %d", method, path, resp.StatusCode)
		if detail != "" {
			message += " " + detail
		}
		return resp.StatusCode, parsed, &SandboxError{Message: message, Status: resp.StatusCode, Body: parsed}
	}
	return resp.StatusCode, parsed, nil
}

// CreateSandbox creates a sandbox (POST /v2/sandboxes).
func (c *Client) CreateSandbox(ctx context.Context, opts CreateOptions) (*Sandbox, error) {
	key, err := c.requireKey()
	if err != nil {
		return nil, err
	}
	base, err := normalizeBaseURL(c.baseURL)
	if err != nil {
		return nil, err
	}
	timeoutMs := opts.RequestTimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = DefaultTimeoutMs
	}
	status, parsed, err := c.doPlatform(ctx, key, base, http.MethodPost, "/v2/sandboxes", c.buildCreateBody(opts), timeoutMs)
	if err != nil {
		return nil, err
	}
	m, _ := parsed.(map[string]any)
	if m == nil {
		m = map[string]any{}
	}
	sandboxID := sandboxField(m, "sandboxID", "sandboxId", "sandbox_id")
	if sandboxID == "" {
		return nil, &SandboxError{Message: "sandbox createSandbox response missing sandboxID", Status: status, Body: parsed}
	}
	token := sandboxField(m, "envdAccessToken", "runtimeAccessToken", "access_token", "envd_access_token")
	if token != "" {
		c.setToken(sandboxID, token)
	}
	return &Sandbox{SandboxID: sandboxID, RuntimeAccessToken: token, Raw: parsed}, nil
}

func (c *Client) setToken(sandboxID, token string) {
	if sandboxID == "" || token == "" {
		return
	}
	c.mu.Lock()
	if c.tokens == nil {
		c.tokens = map[string]string{}
	}
	c.tokens[sandboxID] = token
	c.mu.Unlock()
}

func (c *Client) getToken(sandboxID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tokens[sandboxID]
}

func (c *Client) forgetToken(sandboxID string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.tokens, sandboxID)
	c.mu.Unlock()
}

func (c *Client) resolveAccessToken(ctx context.Context, sandboxID, token string) (string, error) {
	if token != "" {
		return token, nil
	}
	if cached := c.getToken(sandboxID); cached != "" {
		return cached, nil
	}
	key, err := c.requireKey()
	if err != nil {
		return "", err
	}
	base, err := normalizeBaseURL(c.baseURL)
	if err != nil {
		return "", err
	}
	path := "/sandboxes/" + url.PathEscape(sandboxID)
	status, parsed, err := c.doPlatform(ctx, key, base, http.MethodGet, path, nil, DefaultTimeoutMs)
	if err != nil {
		return "", err
	}
	m, _ := parsed.(map[string]any)
	if m == nil {
		m = map[string]any{}
	}
	found := sandboxField(m, "envdAccessToken", "runtimeAccessToken", "access_token", "envd_access_token")
	if found == "" {
		return "", &SandboxError{
			Message: fmt.Sprintf("sandbox %s has no runtimeAccessToken; pass { token } to runCode", sandboxID),
			Status:  status,
			Body:    parsed,
		}
	}
	c.setToken(sandboxID, found)
	return found, nil
}

// RunCode runs code in the sandbox through the runtime Process/Start RPC.
func (c *Client) RunCode(ctx context.Context, sandboxID string, opts RunOptions) (*RunResult, error) {
	if opts.Command == "" && opts.Code == "" {
		return nil, errors.New("sandbox runCode requires code")
	}
	return c.executeProcess(ctx, sandboxID, opts, false)
}

// RunCommand runs a bash -lc command in the sandbox.
func (c *Client) RunCommand(ctx context.Context, sandboxID, command string, opts RunOptions) (*RunResult, error) {
	opts.Command = command
	return c.executeProcess(ctx, sandboxID, opts, true)
}

func (c *Client) executeProcess(ctx context.Context, sandboxID string, opts RunOptions, forceCommand bool) (*RunResult, error) {
	key, err := c.requireKey()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(sandboxID) == "" {
		return nil, errors.New("sandbox runCode requires a sandboxId")
	}
	accessToken, err := c.resolveAccessToken(ctx, sandboxID, opts.Token)
	if err != nil {
		return nil, err
	}
	var cmd string
	var args []string
	if forceCommand || opts.Command != "" {
		cmd = "bash"
		args = []string{"-lc", opts.Command}
	} else {
		cmd, args, err = interpreterFor(opts.Language, opts.Code)
		if err != nil {
			return nil, err
		}
	}
	processConfig := map[string]any{"cmd": cmd, "args": args}
	if opts.Cwd != "" {
		processConfig["cwd"] = opts.Cwd
	}
	if envs := normalizeEnvVars(opts.Envs); len(envs) > 0 {
		processConfig["envs"] = envs
	}
	payload := map[string]any{"process": processConfig, "stdin": false}
	frame, err := encodeConnectFrame(payload)
	if err != nil {
		return nil, err
	}
	timeoutMs := opts.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = DefaultTimeoutMs
	}
	runtimeBaseRaw := opts.RuntimeBaseURL
	if strings.TrimSpace(runtimeBaseRaw) == "" {
		runtimeBaseRaw = c.runtimeURL
	}
	runtimeBase, err := normalizeBaseURL(runtimeBaseRaw)
	if err != nil {
		return nil, err
	}
	port := opts.Port
	if port <= 0 {
		port = RuntimePort
	}
	rctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs+5000)*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, runtimeBase+"/process.Process/Start", bytes.NewReader(frame))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/connect+json")
	req.Header.Set("Accept", "application/connect+json")
	req.Header.Set("Connect-Protocol-Version", "1")
	req.Header.Set("Connect-Timeout-Ms", strconv.Itoa(timeoutMs))
	req.Header.Set("E2b-Sandbox-Id", sandboxID)
	req.Header.Set("E2b-Sandbox-Port", strconv.Itoa(port))
	req.Header.Set("X-Access-Token", accessToken)
	if key != "" {
		req.Header.Set("X-API-Key", key)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		parsed := parseBody(raw)
		detail := detailOf(parsed, raw)
		message := fmt.Sprintf("sandbox runCode in sandbox %s failed: %d", sandboxID, resp.StatusCode)
		if detail != "" {
			message += " " + detail
		}
		return nil, &SandboxError{Message: message, Status: resp.StatusCode, Body: parsed}
	}
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	var frames []connectFrame
	if strings.HasPrefix(contentType, "application/json") {
		parsed := parseBody(raw)
		switch typed := parsed.(type) {
		case []any:
			for _, payload := range typed {
				frames = append(frames, connectFrame{Flags: 0, Payload: payload})
			}
		case map[string]any:
			if events, ok := typed["events"].([]any); ok {
				for _, payload := range events {
					frames = append(frames, connectFrame{Flags: 0, Payload: payload})
				}
			} else {
				frames = append(frames, connectFrame{Flags: 0, Payload: parsed})
			}
		default:
			frames = append(frames, connectFrame{Flags: 0, Payload: parsed})
		}
	} else {
		frames = decodeConnectFrames(raw)
		if len(frames) == 0 && len(raw) > 0 {
			parsed := parseBody(raw)
			if _, ok := parsed.(map[string]any); ok {
				frames = append(frames, connectFrame{Flags: 0, Payload: parsed})
			}
		}
	}
	out, err := decodeProcessOutput(frames)
	if err != nil {
		return nil, err
	}
	return &RunResult{
		Stdout:    out.Stdout,
		Stderr:    out.Stderr,
		ExitCode:  out.ExitCode,
		Error:     out.Error,
		RawFrames: out.RawFrames,
	}, nil
}

// KillSandbox deletes a sandbox (DELETE /sandboxes/{id}), always clearing the
// cached runtime token. It is best-effort and returns whether the API
// reported success.
func (c *Client) KillSandbox(ctx context.Context, sandboxID string) bool {
	if c == nil {
		return false
	}
	defer c.forgetToken(sandboxID)
	if strings.TrimSpace(sandboxID) == "" {
		return false
	}
	key, err := c.requireKey()
	if err != nil {
		return false
	}
	base, err := normalizeBaseURL(c.baseURL)
	if err != nil {
		return false
	}
	path := "/sandboxes/" + url.PathEscape(sandboxID)
	status, _, err := c.doPlatform(ctx, key, base, http.MethodDelete, path, nil, DefaultTimeoutMs)
	if err != nil {
		return false
	}
	return status >= 200 && status < 300
}

// RunPoC creates a sandbox with a scope-derived egress allowlist, runs code,
// and always kills the sandbox before returning.
func (c *Client) RunPoC(ctx context.Context, opts PoCOptions) (*PoCResult, error) {
	if strings.TrimSpace(opts.Code) == "" {
		return nil, errors.New("sandbox runPoC requires code")
	}
	timeoutMs := opts.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = DefaultTimeoutMs
	}
	domains := normalizeDomains(opts.AllowedDomains)
	internet := opts.AllowInternet || len(domains) > 0
	startedAt := time.Now()
	sandboxTTLMs := timeoutMs + 30000
	if sandboxTTLMs < 60000 {
		sandboxTTLMs = 60000
	}
	runTimeoutMs := timeoutMs
	if runTimeoutMs > sandboxTTLMs-5000 {
		runTimeoutMs = sandboxTTLMs - 5000
	}
	if runTimeoutMs < 1 {
		runTimeoutMs = 1
	}
	templateID := strings.TrimSpace(opts.TemplateID)
	if templateID == "" {
		templateID = c.templateID
	}
	created, err := c.CreateSandbox(ctx, CreateOptions{
		TemplateID:       templateID,
		TimeoutMs:        sandboxTTLMs,
		AllowInternet:    internet,
		AllowedDomains:   domains,
		EnvVars:          opts.EnvVars,
		RequestTimeoutMs: opts.RequestTimeoutMs,
	})
	if err != nil {
		return nil, err
	}
	defer func() {
		killCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c.KillSandbox(killCtx, created.SandboxID)
	}()
	run, err := c.RunCode(ctx, created.SandboxID, RunOptions{
		Code:      opts.Code,
		Language:  opts.Language,
		TimeoutMs: runTimeoutMs,
		Cwd:       opts.Cwd,
		Token:     opts.Token,
	})
	if err != nil {
		return nil, err
	}
	egress := Egress{
		AllowInternet:  internet,
		AllowedDomains: domains,
	}
	if len(domains) > 0 {
		egress.AllowOut = domains
		egress.DenyOut = []string{"0.0.0.0/0"}
	}
	result := &PoCResult{
		SandboxID:      created.SandboxID,
		Stdout:         run.Stdout,
		Stderr:         run.Stderr,
		ExitCode:       run.ExitCode,
		DurationMs:     time.Since(startedAt).Milliseconds(),
		AllowInternet:  internet,
		AllowedDomains: domains,
		Egress:         egress,
	}
	if run.Error != nil {
		result.Error = run.Error
	}
	return result, nil
}
