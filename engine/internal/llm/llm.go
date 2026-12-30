// Package llm implements an OpenAI-compatible chat client with profile
// rotation, tool-call parsing (native and JSON content fallback), usage
// accounting and injectable HTTP transport for tests.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultTimeout is used when no timeout is configured.
	DefaultTimeout = 120 * time.Second
	// DefaultTemperature is the sampling temperature for chat requests.
	DefaultTemperature = 0.2
	// DefaultMaxTokens is the response token cap for chat requests.
	DefaultMaxTokens = 2048
)

// Message is one chat message in OpenAI wire format.
type Message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content,omitempty"`
	Name       string     `json:"name,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
}

// ToolDef describes a callable tool using the OpenAI tools schema.
type ToolDef struct {
	Type     string       `json:"type"`
	Function ToolFunction `json:"function"`
}

// ToolFunction is the function definition inside a ToolDef.
type ToolFunction struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters,omitempty"`
}

// NewToolDef builds a ToolDef of type "function".
func NewToolDef(name, description string, parameters map[string]any) ToolDef {
	if parameters == nil {
		parameters = map[string]any{"type": "object", "properties": map[string]any{}}
	}
	return ToolDef{
		Type: "function",
		Function: ToolFunction{
			Name:        name,
			Description: description,
			Parameters:  parameters,
		},
	}
}

// ToolCall is one function call requested by the model. Arguments is a JSON
// encoded string, matching the OpenAI wire format.
type ToolCall struct {
	ID       string           `json:"id,omitempty"`
	Type     string           `json:"type,omitempty"`
	Function ToolCallFunction `json:"function"`
}

// ToolCallFunction carries the tool name and its JSON arguments string.
type ToolCallFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// Usage reports token counts for one response.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens,omitempty"`
	CompletionTokens int `json:"completion_tokens,omitempty"`
	TotalTokens      int `json:"total_tokens,omitempty"`
}

// Add accumulates another usage record.
func (u *Usage) Add(other Usage) {
	u.PromptTokens += other.PromptTokens
	u.CompletionTokens += other.CompletionTokens
	u.TotalTokens += other.TotalTokens
}

// Response is the parsed result of a chat completion.
type Response struct {
	Content string `json:"content"`
	// Text is an alias for Content kept for adapter compatibility.
	Text         string     `json:"text,omitempty"`
	ToolCalls    []ToolCall `json:"tool_calls,omitempty"`
	Model        string     `json:"model,omitempty"`
	Usage        Usage      `json:"usage"`
	FinishReason string     `json:"finish_reason,omitempty"`
	Profile      string     `json:"profile,omitempty"`
	Raw          any        `json:"raw,omitempty"`
}

// Profile is one OpenAI-compatible endpoint configuration.
type Profile struct {
	Name    string            `json:"name,omitempty"`
	BaseURL string            `json:"base_url"`
	Model   string            `json:"model"`
	APIKey  string            `json:"api_key,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

// Config holds client configuration, including a rotation chain of profiles.
type Config struct {
	Profiles    []Profile
	Timeout     time.Duration
	MaxRetries  int
	Temperature float64
	MaxTokens   int
}

// ConfigFromEnv reads LLM configuration from the environment. It accepts the
// AUDIT_LLM_* variables and falls back to the legacy LLM_* names. Multiple
// profiles may be supplied through AUDIT_LLM_PROFILES (JSON array or
// semicolon/newline separated base|model|key|name entries), numbered
// AUDIT_LLM_BASE_URL_1..N variables, or comma-separated base URLs/models/keys.
func ConfigFromEnv(envFns ...func(string) string) Config {
	env := os.Getenv
	if len(envFns) > 0 && envFns[0] != nil {
		env = envFns[0]
	}
	cfg := Config{
		Timeout:     DefaultTimeout,
		Temperature: DefaultTemperature,
		MaxTokens:   DefaultMaxTokens,
	}
	if secs := intEnv(env, 0, "AUDIT_LLM_TIMEOUT_SECONDS", "LLM_TIMEOUT_SECONDS"); secs > 0 {
		cfg.Timeout = time.Duration(secs) * time.Second
	} else if ms := intEnv(env, 0, "AUDIT_LLM_TIMEOUT_MS", "LLM_TIMEOUT_MS"); ms > 0 {
		cfg.Timeout = time.Duration(ms) * time.Millisecond
	}
	if retries := intEnv(env, 0, "AUDIT_LLM_MAX_RETRIES", "LLM_MAX_RETRIES"); retries > 0 {
		cfg.MaxRetries = retries
	}
	if raw := strings.TrimSpace(firstEnv(env, "AUDIT_LLM_TEMPERATURE", "LLM_TEMPERATURE")); raw != "" {
		if value, err := strconv.ParseFloat(raw, 64); err == nil && value >= 0 {
			cfg.Temperature = value
		}
	}
	if maxTokens := intEnv(env, 0, "AUDIT_LLM_MAX_TOKENS", "LLM_MAX_TOKENS"); maxTokens > 0 {
		cfg.MaxTokens = maxTokens
	}

	cfg.Profiles = profilesFromEnv(env)
	return cfg
}

func profilesFromEnv(env func(string) string) []Profile {
	var profiles []Profile

	// 1. Explicit JSON/compact profile list.
	if raw := strings.TrimSpace(firstEnv(env, "AUDIT_LLM_PROFILES", "LLM_PROFILES")); raw != "" {
		profiles = append(profiles, parseProfileList(raw, env)...)
	}

	// 2. Numbered profiles: AUDIT_LLM_BASE_URL_1, _2, ...
	for i := 1; i <= 32; i++ {
		suffix := "_" + strconv.Itoa(i)
		base := strings.TrimSpace(firstEnv(env, "AUDIT_LLM_BASE_URL"+suffix, "LLM_BASE_URL"+suffix))
		if base == "" {
			if i == 1 {
				continue
			}
			break
		}
		profiles = append(profiles, Profile{
			Name:    strings.TrimSpace(firstEnv(env, "AUDIT_LLM_PROFILE_NAME"+suffix, "LLM_PROFILE_NAME"+suffix)),
			BaseURL: base,
			Model:   strings.TrimSpace(firstEnv(env, "AUDIT_LLM_MODEL"+suffix, "LLM_MODEL"+suffix)),
			APIKey:  strings.TrimSpace(firstEnv(env, "AUDIT_LLM_API_KEY"+suffix, "LLM_API_KEY"+suffix)),
		})
	}

	if len(profiles) > 0 {
		return normalizeProfiles(profiles)
	}

	// 3. Primary/legacy variables, optionally comma-separated for rotation.
	bases := splitList(firstEnv(env, "AUDIT_LLM_BASE_URL", "LLM_BASE_URL"))
	models := splitList(firstEnv(env, "AUDIT_LLM_MODEL", "LLM_MODEL"))
	keys := splitList(firstEnv(env, "AUDIT_LLM_API_KEY", "LLM_API_KEY"))
	for i, base := range bases {
		model := pickIndex(models, i)
		key := pickIndex(keys, i)
		profiles = append(profiles, Profile{
			Name:    fmt.Sprintf("profile-%d", i+1),
			BaseURL: base,
			Model:   model,
			APIKey:  key,
		})
	}
	if len(bases) == 0 {
		// No base URL means unconfigured; return empty so NewClient can report it.
		return nil
	}
	return normalizeProfiles(profiles)
}

func parseProfileList(raw string, env func(string) string) []Profile {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "[") {
		var items []map[string]any
		if err := json.Unmarshal([]byte(trimmed), &items); err == nil {
			out := make([]Profile, 0, len(items))
			for i, item := range items {
				p := Profile{
					Name:    mapString(item, "name", "id"),
					BaseURL: mapString(item, "base_url", "baseUrl", "url", "base"),
					Model:   mapString(item, "model"),
					APIKey:  mapString(item, "api_key", "apiKey", "key"),
				}
				if p.Name == "" {
					p.Name = fmt.Sprintf("profile-%d", i+1)
				}
				if len(item) > 0 {
					if headers, ok := item["headers"].(map[string]any); ok {
						p.Headers = map[string]string{}
						for k, v := range headers {
							p.Headers[k] = fmt.Sprint(v)
						}
					}
				}
				if p.BaseURL != "" {
					out = append(out, p)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	// Compact form: entries separated by ';' or newline, fields by '|'.
	var out []Profile
	for i, entry := range strings.FieldsFunc(trimmed, func(r rune) bool { return r == ';' || r == '\n' }) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.Split(entry, "|")
		p := Profile{Name: fmt.Sprintf("profile-%d", i+1)}
		if len(parts) > 0 {
			p.BaseURL = strings.TrimSpace(parts[0])
		}
		if len(parts) > 1 {
			p.Model = strings.TrimSpace(parts[1])
		}
		if len(parts) > 2 {
			p.APIKey = strings.TrimSpace(parts[2])
		}
		if len(parts) > 3 && strings.TrimSpace(parts[3]) != "" {
			p.Name = strings.TrimSpace(parts[3])
		}
		if p.BaseURL != "" {
			out = append(out, p)
		}
	}
	_ = env
	return out
}

func mapString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := m[key]; ok {
			switch v := value.(type) {
			case string:
				if strings.TrimSpace(v) != "" {
					return strings.TrimSpace(v)
				}
			default:
				if v != nil {
					return fmt.Sprint(v)
				}
			}
		}
	}
	return ""
}

func normalizeProfiles(profiles []Profile) []Profile {
	out := make([]Profile, 0, len(profiles))
	for i, p := range profiles {
		p.BaseURL = normalizeBaseURL(p.BaseURL)
		p.Model = strings.TrimSpace(p.Model)
		p.APIKey = strings.TrimSpace(p.APIKey)
		if p.Name == "" {
			p.Name = fmt.Sprintf("profile-%d", i+1)
		}
		if p.Headers == nil {
			p.Headers = map[string]string{}
		}
		if p.BaseURL == "" {
			continue
		}
		out = append(out, p)
	}
	return out
}

func normalizeBaseURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	raw = strings.TrimRight(raw, "/")
	if strings.HasSuffix(raw, "/chat/completions") {
		raw = strings.TrimSuffix(raw, "/chat/completions")
	}
	return raw
}

func splitList(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == ';'
	})
	var out []string
	for _, field := range fields {
		if value := strings.TrimSpace(field); value != "" {
			out = append(out, value)
		}
	}
	return out
}

func pickIndex(values []string, i int) string {
	if len(values) == 0 {
		return ""
	}
	if i < len(values) {
		return values[i]
	}
	if len(values) == 1 {
		return values[0]
	}
	return ""
}

func firstEnv(env func(string) string, keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(env(key)); value != "" {
			return value
		}
	}
	return ""
}

func intEnv(env func(string) string, fallback int, keys ...string) int {
	for _, key := range keys {
		if raw := strings.TrimSpace(env(key)); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil {
				return parsed
			}
		}
	}
	return fallback
}

// APIError is a non-2xx response from an LLM endpoint.
type APIError struct {
	Status  int
	Body    string
	Profile string
	URL     string
}

func (e *APIError) Error() string {
	body := strings.TrimSpace(e.Body)
	if len(body) > 500 {
		body = body[:500]
	}
	name := e.Profile
	if name == "" {
		name = "llm"
	}
	return fmt.Sprintf("%s: HTTP %d from %s: %s", name, e.Status, e.URL, body)
}

// Client is a concurrency-safe OpenAI-compatible chat client with profile
// rotation.
type Client struct {
	Profiles    []Profile
	HTTPClient  *http.Client
	Timeout     time.Duration
	MaxRetries  int
	Temperature float64
	MaxTokens   int

	mu     sync.Mutex
	next   int
	totals Usage
}

// NewClient validates cfg and builds a Client. An optional *http.Client may be
// supplied for tests; otherwise a default client with the configured timeout is
// used.
func NewClient(cfg Config, httpClients ...*http.Client) (*Client, error) {
	profiles := normalizeProfiles(cfg.Profiles)
	if len(profiles) == 0 {
		return nil, errors.New("llm is not configured: set AUDIT_LLM_BASE_URL, AUDIT_LLM_MODEL and AUDIT_LLM_API_KEY")
	}
	for i := range profiles {
		p := &profiles[i]
		if strings.TrimSpace(p.Model) == "" {
			return nil, fmt.Errorf("llm profile %q has no model", p.Name)
		}
		if err := validateProfileURL(*p); err != nil {
			return nil, err
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	temp := cfg.Temperature
	if temp < 0 {
		temp = DefaultTemperature
	}
	maxTokens := cfg.MaxTokens
	if maxTokens <= 0 {
		maxTokens = DefaultMaxTokens
	}
	var hc *http.Client
	if len(httpClients) > 0 && httpClients[0] != nil {
		hc = httpClients[0]
	} else {
		hc = &http.Client{Timeout: timeout}
	}
	return &Client{
		Profiles:    profiles,
		HTTPClient:  hc,
		Timeout:     timeout,
		MaxRetries:  cfg.MaxRetries,
		Temperature: temp,
		MaxTokens:   maxTokens,
	}, nil
}

// NewClientFromEnv builds a Client from the process environment.
func NewClientFromEnv() (*Client, error) {
	return NewClient(ConfigFromEnv())
}

func validateProfileURL(p Profile) error {
	raw := p.BaseURL
	if raw == "" {
		return fmt.Errorf("llm profile %q has no base url", p.Name)
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("llm profile %q has invalid base url: %w", p.Name, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("llm profile %q base url must be http or https", p.Name)
	}
	if p.APIKey != "" && scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return fmt.Errorf("llm profile %q uses cleartext http for non-loopback host %s; use https to avoid sending the API key in cleartext", p.Name, parsed.Hostname())
	}
	return nil
}

func isLoopbackHost(host string) bool {
	host = strings.Trim(host, "[]")
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "localhost" || host == "::1" || strings.HasPrefix(host, "127.") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// ChatOptions overrides request parameters for one Chat call.
type ChatOptions struct {
	Tools       []ToolDef
	ToolChoice  any
	Temperature *float64
	MaxTokens   int
	Timeout     time.Duration
	Extra       map[string]any
}

// Totals returns cumulative token usage for this client.
func (c *Client) Totals() Usage {
	if c == nil {
		return Usage{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.totals
}

// Chat sends messages and returns the parsed response. Profiles are tried in a
// round-robin rotation when a request fails.
func (c *Client) Chat(ctx context.Context, messages []Message, opts ...ChatOptions) (*Response, error) {
	if c == nil {
		return nil, errors.New("llm: nil client")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if len(c.Profiles) == 0 {
		return nil, errors.New("llm is not configured")
	}
	var opt ChatOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	attempts := len(c.Profiles)
	if c.MaxRetries > 0 && c.MaxRetries+1 > attempts {
		attempts = c.MaxRetries + 1
	}
	c.mu.Lock()
	start := c.next % len(c.Profiles)
	c.next++
	c.mu.Unlock()

	var lastErr error
	for i := 0; i < attempts; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		profile := c.Profiles[(start+i)%len(c.Profiles)]
		resp, err := c.chatOnce(ctx, profile, messages, opt)
		if err == nil {
			c.mu.Lock()
			c.totals.Add(resp.Usage)
			c.mu.Unlock()
			resp.Profile = profile.Name
			return resp, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = errors.New("llm: no profiles available")
	}
	return nil, lastErr
}

// Chat is a convenience wrapper around Client.Chat.
func Chat(ctx context.Context, client *Client, messages []Message, opts ...ChatOptions) (*Response, error) {
	return client.Chat(ctx, messages, opts...)
}

// ChatSimple is a convenience wrapper without tool definitions.
func (c *Client) ChatSimple(ctx context.Context, messages []Message) (*Response, error) {
	return c.Chat(ctx, messages)
}

func (c *Client) chatOnce(ctx context.Context, profile Profile, messages []Message, opt ChatOptions) (*Response, error) {
	normalized := make([]Message, 0, len(messages))
	for _, msg := range messages {
		if msg.Role == "" {
			msg.Role = "user"
		}
		if len(msg.ToolCalls) > 0 {
			calls := make([]ToolCall, len(msg.ToolCalls))
			for i, call := range msg.ToolCalls {
				if call.Type == "" {
					call.Type = "function"
				}
				if call.ID == "" {
					call.ID = fmt.Sprintf("call_%d", i+1)
				}
				calls[i] = call
			}
			msg.ToolCalls = calls
		}
		normalized = append(normalized, msg)
	}

	temperature := c.Temperature
	if opt.Temperature != nil {
		temperature = *opt.Temperature
	}
	maxTokens := c.MaxTokens
	if opt.MaxTokens > 0 {
		maxTokens = opt.MaxTokens
	}
	body := map[string]any{
		"model":       profile.Model,
		"messages":    normalized,
		"temperature": temperature,
		"max_tokens":  maxTokens,
	}
	for k, v := range opt.Extra {
		if _, exists := body[k]; !exists {
			body[k] = v
		}
	}
	if len(opt.Tools) > 0 {
		tools := make([]ToolDef, len(opt.Tools))
		for i, tool := range opt.Tools {
			if tool.Type == "" {
				tool.Type = "function"
			}
			tools[i] = tool
		}
		body["tools"] = tools
		if opt.ToolChoice != nil {
			body["tool_choice"] = opt.ToolChoice
		}
	}

	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("llm: encode request: %w", err)
	}
	endpoint := strings.TrimRight(profile.BaseURL, "/") + "/chat/completions"
	timeout := c.Timeout
	if opt.Timeout > 0 {
		timeout = opt.Timeout
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("llm: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if profile.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+profile.APIKey)
	}
	for k, v := range profile.Headers {
		req.Header.Set(k, v)
	}
	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: timeout}
	}
	httpResp, err := httpClient.Do(req)
	if err != nil {
		if reqCtx.Err() != nil && ctx.Err() == nil {
			return nil, fmt.Errorf("llm: request timed out after %s: %w", timeout, reqCtx.Err())
		}
		return nil, fmt.Errorf("llm: request failed: %w", err)
	}
	defer httpResp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(httpResp.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("llm: read response: %w", err)
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return nil, &APIError{
			Status:  httpResp.StatusCode,
			Body:    string(respBody),
			Profile: profile.Name,
			URL:     endpoint,
		}
	}
	var raw any
	if err := json.Unmarshal(respBody, &raw); err != nil {
		return nil, fmt.Errorf("llm: decode response: %w", err)
	}
	response, err := parseResponse(respBody)
	if err != nil {
		return nil, err
	}
	response.Raw = raw
	if response.Model == "" {
		response.Model = profile.Model
	}
	if response.Usage.TotalTokens == 0 {
		response.Usage.TotalTokens = response.Usage.PromptTokens + response.Usage.CompletionTokens
	}
	return response, nil
}

type wireResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Role         string          `json:"role"`
			Content      json.RawMessage `json:"content"`
			ToolCalls    []wireToolCall  `json:"tool_calls"`
			FunctionCall *wireFunction   `json:"function_call"`
		} `json:"message"`
		Text         string `json:"text"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage Usage `json:"usage"`
}

type wireToolCall struct {
	ID       string        `json:"id"`
	Type     string        `json:"type"`
	Function *wireFunction `json:"function"`
}

type wireFunction struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func parseResponse(data []byte) (*Response, error) {
	var wire wireResponse
	if err := json.Unmarshal(data, &wire); err != nil {
		return nil, fmt.Errorf("llm: decode response: %w", err)
	}
	if len(wire.Choices) == 0 {
		return nil, errors.New("llm: response has no choices")
	}
	choice := wire.Choices[0]
	content := contentText(choice.Message.Content)
	if content == "" && choice.Text != "" {
		content = choice.Text
	}
	resp := &Response{
		Content:      content,
		Text:         content,
		Model:        wire.Model,
		Usage:        wire.Usage,
		FinishReason: choice.FinishReason,
	}
	for i, tc := range choice.Message.ToolCalls {
		call := ToolCall{ID: tc.ID, Type: tc.Type}
		if call.Type == "" {
			call.Type = "function"
		}
		if call.ID == "" {
			call.ID = fmt.Sprintf("call_%d", i+1)
		}
		if tc.Function != nil {
			call.Function.Name = tc.Function.Name
			call.Function.Arguments = rawArguments(tc.Function.Arguments)
		}
		if call.Function.Arguments == "" {
			call.Function.Arguments = "{}"
		}
		resp.ToolCalls = append(resp.ToolCalls, call)
	}
	if len(resp.ToolCalls) == 0 && choice.Message.FunctionCall != nil && choice.Message.FunctionCall.Name != "" {
		resp.ToolCalls = append(resp.ToolCalls, ToolCall{
			ID:   "call_1",
			Type: "function",
			Function: ToolCallFunction{
				Name:      choice.Message.FunctionCall.Name,
				Arguments: rawArguments(choice.Message.FunctionCall.Arguments),
			},
		})
	}
	if len(resp.ToolCalls) == 0 {
		if parsed := ParseToolCalls(content); len(parsed) > 0 {
			resp.ToolCalls = parsed
		}
	}
	return resp, nil
}

func contentText(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return text
	}
	var parts []map[string]any
	if err := json.Unmarshal(raw, &parts); err == nil {
		var b strings.Builder
		for _, part := range parts {
			if value, ok := part["text"].(string); ok {
				b.WriteString(value)
				continue
			}
			if value, ok := part["content"].(string); ok {
				b.WriteString(value)
				continue
			}
			if value, ok := part["type"].(string); ok && value == "text" {
				if value, ok := part["value"].(string); ok {
					b.WriteString(value)
				}
			}
		}
		return b.String()
	}
	return strings.Trim(string(raw), `"`)
}

func rawArguments(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return "{}"
	}
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		if strings.TrimSpace(asString) == "" {
			return "{}"
		}
		return asString
	}
	return strings.TrimSpace(string(raw))
}
