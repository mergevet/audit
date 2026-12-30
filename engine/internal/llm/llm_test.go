package llm_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mergevet/audit/engine/internal/llm"
)

func TestConfigFromEnvAndLegacyFallback(t *testing.T) {
	env := map[string]string{
		"LLM_BASE_URL":          "https://legacy.example/v1",
		"LLM_MODEL":             "legacy-model",
		"LLM_API_KEY":           "legacy-key",
		"AUDIT_LLM_TIMEOUT_MS":  "1500",
		"AUDIT_LLM_MAX_TOKENS":  "321",
		"AUDIT_LLM_TEMPERATURE": "0.7",
	}
	cfg := llm.ConfigFromEnv(func(k string) string { return env[k] })
	if len(cfg.Profiles) != 1 {
		t.Fatalf("expected 1 profile, got %+v", cfg.Profiles)
	}
	p := cfg.Profiles[0]
	if p.BaseURL != "https://legacy.example/v1" || p.Model != "legacy-model" || p.APIKey != "legacy-key" {
		t.Fatalf("unexpected profile: %+v", p)
	}
	if cfg.Timeout != 1500*time.Millisecond || cfg.MaxTokens != 321 || cfg.Temperature != 0.7 {
		t.Fatalf("unexpected config values: %+v", cfg)
	}
}

func TestConfigFromEnvProfilesAndNumbered(t *testing.T) {
	env := map[string]string{
		"AUDIT_LLM_PROFILES":   `[{"name":"a","base_url":"https://a.example/v1","model":"m1","api_key":"k1"},{"baseUrl":"https://b.example/v1","model":"m2","apiKey":"k2"}]`,
		"AUDIT_LLM_BASE_URL_1": "https://c.example/v1",
		"AUDIT_LLM_MODEL_1":    "m3",
	}
	cfg := llm.ConfigFromEnv(func(k string) string { return env[k] })
	if len(cfg.Profiles) != 3 {
		t.Fatalf("expected 3 profiles, got %d: %+v", len(cfg.Profiles), cfg.Profiles)
	}
	if cfg.Profiles[0].Name != "a" || cfg.Profiles[1].Model != "m2" || cfg.Profiles[2].APIKey != "" {
		t.Fatalf("unexpected profiles: %+v", cfg.Profiles)
	}
}

func TestHTTPSRequiredForAPIKeyExceptLoopback(t *testing.T) {
	_, err := llm.NewClient(llm.Config{Profiles: []llm.Profile{{
		Name: "p", BaseURL: "http://example.com/v1", Model: "m", APIKey: "secret",
	}}})
	if err == nil || !strings.Contains(err.Error(), "cleartext") {
		t.Fatalf("expected cleartext error, got %v", err)
	}
	if _, err := llm.NewClient(llm.Config{Profiles: []llm.Profile{{
		Name: "p", BaseURL: "http://127.0.0.1:1234/v1", Model: "m", APIKey: "secret",
	}}}); err != nil {
		t.Fatalf("loopback http with key should be allowed: %v", err)
	}
	if _, err := llm.NewClient(llm.Config{Profiles: []llm.Profile{{
		Name: "p", BaseURL: "http://example.com/v1", Model: "m",
	}}}); err != nil {
		t.Fatalf("http without key should be allowed: %v", err)
	}
}

func TestChatNativeToolCallAndUsage(t *testing.T) {
	var gotAuth, gotPath string
	var gotBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model":"test-model",
			"choices":[{"message":{"role":"assistant","content":"","tool_calls":[
				{"id":"call_abc","type":"function","function":{"name":"record_fact","arguments":"{\"title\":\"T\"}"}}
			]},"finish_reason":"tool_calls"}],
			"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}
		}`))
	}))
	defer server.Close()

	client, err := llm.NewClient(llm.Config{Profiles: []llm.Profile{{
		Name: "test", BaseURL: server.URL + "/v1", Model: "test-model", APIKey: "k",
	}}}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Chat(context.Background(), []llm.Message{{Role: "user", Content: "hi"}},
		llm.ChatOptions{Tools: []llm.ToolDef{llm.NewToolDef("record_fact", "Record a fact", nil)}})
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer k" || gotPath != "/v1/chat/completions" {
		t.Fatalf("unexpected request auth=%q path=%q", gotAuth, gotPath)
	}
	if tools, ok := gotBody["tools"].([]any); !ok || len(tools) != 1 {
		t.Fatalf("expected tools in request body, got %+v", gotBody)
	}
	if len(resp.ToolCalls) != 1 || resp.ToolCalls[0].Function.Name != "record_fact" {
		t.Fatalf("unexpected tool calls: %+v", resp.ToolCalls)
	}
	if resp.ToolCalls[0].Function.Arguments != `{"title":"T"}` {
		t.Fatalf("unexpected arguments: %q", resp.ToolCalls[0].Function.Arguments)
	}
	if resp.Usage.TotalTokens != 15 || resp.Usage.PromptTokens != 10 {
		t.Fatalf("unexpected usage: %+v", resp.Usage)
	}
	if client.Totals().TotalTokens != 15 {
		t.Fatalf("expected cumulative totals, got %+v", client.Totals())
	}
}

func TestChatJSONContentFallback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		content := "Sure, calling a tool:\n```json\n{\"tool\":\"report_finding\",\"input\":{\"title\":\"IDOR\",\"severity\":\"high\"}}\n```"
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"message": map[string]any{"role": "assistant", "content": content},
			}},
		})
	}))
	defer server.Close()
	client, err := llm.NewClient(llm.Config{Profiles: []llm.Profile{{
		Name: "p", BaseURL: server.URL, Model: "m",
	}}}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Chat(context.Background(), []llm.Message{{Role: "user", Content: "go"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.ToolCalls) != 1 || resp.ToolCalls[0].Function.Name != "report_finding" {
		t.Fatalf("expected fallback tool call, got %+v", resp.ToolCalls)
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(resp.ToolCalls[0].Function.Arguments), &args); err != nil {
		t.Fatalf("bad arguments: %v", err)
	}
	if args["title"] != "IDOR" || args["severity"] != "high" {
		t.Fatalf("unexpected args: %+v", args)
	}
}

func TestChatRotatesProfilesOnError(t *testing.T) {
	var firstCalls int32
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&firstCalls, 1)
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"second ok"}}]}`))
	}))
	defer second.Close()
	client, err := llm.NewClient(llm.Config{Profiles: []llm.Profile{
		{Name: "first", BaseURL: first.URL, Model: "m1"},
		{Name: "second", BaseURL: second.URL, Model: "m2"},
	}}, second.Client())
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Chat(context.Background(), []llm.Message{{Role: "user", Content: "hi"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Content != "second ok" || resp.Profile != "second" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if atomic.LoadInt32(&firstCalls) != 1 {
		t.Fatalf("expected first profile to be tried once, got %d", firstCalls)
	}
}

func TestChatTimeoutAndContextCancel(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(200 * time.Millisecond):
		case <-r.Context().Done():
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"late"}}]}`))
	}))
	defer server.Close()
	client, err := llm.NewClient(llm.Config{Profiles: []llm.Profile{{
		Name: "p", BaseURL: server.URL, Model: "m",
	}}}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Chat(context.Background(), []llm.Message{{Role: "user", Content: "hi"}}, llm.ChatOptions{Timeout: 20 * time.Millisecond}); err == nil {
		t.Fatal("expected timeout error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.Chat(ctx, []llm.Message{{Role: "user", Content: "hi"}}); err == nil {
		t.Fatal("expected context cancellation error")
	}
}

func TestExtractJSONAndParseToolCalls(t *testing.T) {
	raw, ok := llm.ExtractJSON("prefix ```json\n{\"a\":{\"b\":[1,2,{\"c\":\"}\"}]}}\n``` suffix")
	if !ok {
		t.Fatal("expected JSON extraction")
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatalf("extracted JSON invalid: %v (%s)", err, raw)
	}
	if _, ok := llm.ExtractJSON("no json here"); ok {
		t.Fatal("expected no JSON")
	}
	cases := []string{
		`{"tool":"a","arguments":{"x":1}}`,
		`{"name":"a","arguments":"{\"x\":1}"}`,
		`{"tool_calls":[{"name":"a","arguments":{"x":1}}]}`,
		`{"action":"a","action_input":{"x":1}}`,
		`[{"function":{"name":"a","arguments":"{\"x\":1}"}}]`,
	}
	for _, content := range cases {
		calls := llm.ParseToolCalls(content)
		if len(calls) != 1 || calls[0].Function.Name != "a" {
			t.Fatalf("bad parse for %s: %+v", content, calls)
		}
		var args map[string]any
		if err := json.Unmarshal([]byte(calls[0].Function.Arguments), &args); err != nil || args["x"] != float64(1) {
			t.Fatalf("bad args for %s: %q", content, calls[0].Function.Arguments)
		}
	}
	if calls := llm.ParseToolCalls(`{"findings":[{"title":"x"}]}`); len(calls) != 0 {
		t.Fatalf("ordinary JSON should not become tool calls: %+v", calls)
	}
}
