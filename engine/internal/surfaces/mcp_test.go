package surfaces

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSSEParsing(t *testing.T) {
	body := "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n" +
		"event: message\ndata: {\"jsonrpc\":\"2.0\",\n" +
		"data:  \"id\":7,\"result\":{\"ok\":true}}\n\n" +
		": comment\n\n"
	messages, err := ParseSSEMessages([]byte(body))
	if err != nil {
		t.Fatalf("ParseSSEMessages: %v", err)
	}
	if len(messages) != 2 {
		t.Fatalf("messages: %d %s", len(messages), messages)
	}
	selected, err := selectMCPMessage(messages, json.RawMessage(`7`))
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	if !strings.Contains(string(selected), `"ok":true`) {
		t.Fatalf("selected: %s", selected)
	}
}

func TestMCPHTTPClient(t *testing.T) {
	var mu sync.Mutex
	seenSession := map[string]bool{}
	notified := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/mcp" {
			http.Error(w, "bad route", http.StatusNotFound)
			return
		}
		if !strings.Contains(r.Header.Get("Accept"), "text/event-stream") || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "bad headers", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params map[string]any  `json:"params"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		mu.Lock()
		if req.Method != "initialize" && r.Header.Get("Mcp-Session-Id") == "sess-1" {
			seenSession[req.Method] = true
		}
		mu.Unlock()
		reply := func(result any) {
			w.Header().Set("Content-Type", "application/json")
			payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(req.ID), "result": result})
			_, _ = w.Write(payload)
		}
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sess-1")
			reply(map[string]any{
				"protocolVersion": MCPProtocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "fake-mcp", "version": "0.1"},
			})
		case "notifications/initialized":
			mu.Lock()
			notified = true
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			reply(map[string]any{"tools": []map[string]any{{"name": "echo", "description": "Echo tool", "inputSchema": map[string]any{"type": "object"}}}})
		case "resources/list":
			// Respond with SSE framing including a notification first.
			w.Header().Set("Content-Type", "text/event-stream")
			notif := `{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info"}}`
			resp := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"resources":[{"uri":"file:///a.txt","name":"a.txt","mimeType":"text/plain"}]}}`, string(req.ID))
			fmt.Fprintf(w, "event: message\ndata: %s\n\nevent: message\ndata: %s\n\n", notif, resp)
		case "prompts/list":
			reply(map[string]any{"prompts": []map[string]any{{"name": "greet", "description": "Greeting prompt", "arguments": []map[string]any{{"name": "who", "required": true}}}}})
		case "tools/call":
			name, _ := req.Params["name"].(string)
			args, _ := req.Params["arguments"].(map[string]any)
			text := fmt.Sprintf("%s:%v", name, args["text"])
			reply(map[string]any{"content": []map[string]any{{"type": "text", "text": text}}})
		default:
			http.Error(w, "unknown method "+req.Method, http.StatusBadRequest)
		}
	}))
	defer server.Close()

	client := NewHTTPClient(server.URL + "/mcp")
	defer client.Close()
	ctx := context.Background()
	init, err := client.Initialize(ctx)
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if init.ServerInfo.Name != "fake-mcp" || init.ProtocolVersion != MCPProtocolVersion {
		t.Fatalf("init: %+v", init)
	}
	tools, err := client.ListTools(ctx)
	if err != nil || len(tools) != 1 || tools[0].Name != "echo" {
		t.Fatalf("ListTools: %+v err=%v", tools, err)
	}
	resources, err := client.ListResources(ctx)
	if err != nil || len(resources) != 1 || resources[0].URI != "file:///a.txt" {
		t.Fatalf("ListResources SSE: %+v err=%v", resources, err)
	}
	prompts, err := client.ListPrompts(ctx)
	if err != nil || len(prompts) != 1 || prompts[0].Name != "greet" || len(prompts[0].Arguments) != 1 {
		t.Fatalf("ListPrompts: %+v err=%v", prompts, err)
	}
	result, err := client.CallTool(ctx, "echo", map[string]any{"text": "hello"})
	if err != nil || len(result.Content) != 1 || result.Content[0].Text != "echo:hello" {
		t.Fatalf("CallTool: %+v err=%v", result, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !notified {
		t.Fatal("initialized notification was not sent")
	}
	for _, method := range []string{"tools/list", "resources/list", "prompts/list", "tools/call"} {
		if !seenSession[method] {
			t.Fatalf("session id not propagated for %s: %+v", method, seenSession)
		}
	}
}

func TestMCPHTTPTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	transport := NewHTTPTransport(server.URL)
	transport.Timeout = 20 * time.Millisecond
	if err := transport.Notify(context.Background(), []byte(`{"jsonrpc":"2.0","method":"x"}`)); err == nil {
		t.Fatal("expected timeout error")
	}
}

func TestMCPStdioTransport(t *testing.T) {
	transport := NewStdioTransport(os.Args[0], "-test.run=TestHelperMCPProcess")
	transport.Env = []string{"GO_WANT_MCP_HELPER=1"}
	transport.Timeout = 5 * time.Second
	client := NewClient(transport)
	defer client.Close()
	ctx := context.Background()
	init, err := client.Initialize(ctx)
	if err != nil {
		t.Fatalf("Initialize stdio: %v", err)
	}
	if init.ServerInfo.Name != "stdio-mcp" {
		t.Fatalf("init: %+v", init)
	}
	tools, err := client.ListTools(ctx)
	if err != nil || len(tools) != 2 {
		t.Fatalf("ListTools stdio: %+v err=%v", tools, err)
	}
	result, err := client.CallTool(ctx, "echo", map[string]any{"text": "hi"})
	if err != nil || len(result.Content) != 1 || result.Content[0].Text != "echo:hi" {
		t.Fatalf("CallTool stdio: %+v err=%v", result, err)
	}
}

func TestHelperMCPProcess(t *testing.T) {
	if os.Getenv("GO_WANT_MCP_HELPER") != "1" {
		return
	}
	reader := bufio.NewReader(os.Stdin)
	writer := bufio.NewWriter(os.Stdout)
	write := func(payload any) {
		data, _ := json.Marshal(payload)
		_, _ = writer.Write(data)
		_ = writer.WriteByte('\n')
		_ = writer.Flush()
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			os.Exit(0)
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params map[string]any  `json:"params"`
		}
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		switch req.Method {
		case "notifications/initialized":
			// notification: no response
		case "initialize":
			write(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{
				"protocolVersion": MCPProtocolVersion,
				"capabilities":    map[string]any{},
				"serverInfo":      map[string]any{"name": "stdio-mcp", "version": "1.0"},
			}})
		case "tools/list":
			write(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"tools": []map[string]any{
				{"name": "echo", "description": "Echo"}, {"name": "second", "description": "Second"},
			}}})
		case "tools/call":
			args, _ := req.Params["arguments"].(map[string]any)
			write(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{
				"content": []map[string]any{{"type": "text", "text": fmt.Sprintf("echo:%v", args["text"])}},
			}})
		default:
			write(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{}})
		}
	}
}

func TestReadMCPFrameContentLength(t *testing.T) {
	frame := `{"jsonrpc":"2.0","id":1,"result":{}}`
	input := fmt.Sprintf("Content-Length: %d\r\nContent-Type: application/json\r\n\r\n%s", len(frame), frame)
	reader := bufio.NewReader(bytes.NewBufferString(input))
	got, err := readMCPFrame(reader)
	if err != nil {
		t.Fatalf("readMCPFrame: %v", err)
	}
	if string(got) != frame {
		t.Fatalf("frame: %q", got)
	}
}

func TestAgentMCPPlan(t *testing.T) {
	items, err := NewAgentMCP().Plan(context.Background(), Input{
		Target: "https://mcp.example.test/mcp",
		Params: map[string]any{"command": "mcp-server"},
	})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	seen := map[string]bool{}
	var inventory bool
	for _, item := range items {
		if item.Title == "" || item.WorkerType != "mcp" || item.Objective == "" || item.ProofCriteria == "" || item.Inputs == nil {
			t.Fatalf("incomplete plan item: %+v", item)
		}
		if strings.Contains(item.Title, "Initialize MCP") {
			inventory = true
		}
		if probe, ok := item.Inputs["probe"].(string); ok {
			seen[probe] = true
		}
	}
	if !inventory {
		t.Fatal("missing inventory plan item")
	}
	for _, probe := range []string{"prompt-injection", "tool-abuse", "rag", "memory", "cross-tenant"} {
		if !seen[probe] {
			t.Fatalf("missing MCP probe %q: %+v", probe, seen)
		}
	}
}
