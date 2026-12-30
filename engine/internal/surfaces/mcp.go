package surfaces

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MCP protocol constants.
const (
	MCPProtocolVersion = "2024-11-05"
	mcpMaxBodyBytes    = 16 << 20
	mcpMaxFrameBytes   = 16 << 20
)

// Transport sends raw JSON-RPC messages to an MCP server. Call returns one
// raw response message (or JSON body); Notify sends a notification without
// waiting for a response.
type Transport interface {
	Call(ctx context.Context, request []byte) ([]byte, error)
	Notify(ctx context.Context, notification []byte) error
	Close() error
}

// MCPRequest is a JSON-RPC 2.0 request.
type MCPRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

// MCPResponse is a JSON-RPC 2.0 response.
type MCPResponse struct {
	JSONRPC string          `json:"jsonrpc,omitempty"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *MCPError       `json:"error,omitempty"`
}

// MCPError is a JSON-RPC error object.
type MCPError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// Error implements error.
func (e *MCPError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("mcp error %d: %s", e.Code, e.Message)
}

// MCPImplementation identifies an MCP client or server.
type MCPImplementation struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// InitializeResult is the server response to initialize.
type InitializeResult struct {
	ProtocolVersion string            `json:"protocolVersion"`
	Capabilities    map[string]any    `json:"capabilities,omitempty"`
	ServerInfo      MCPImplementation `json:"serverInfo"`
	Instructions    string            `json:"instructions,omitempty"`
}

// MCPTool is a tool advertised by tools/list.
type MCPTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"inputSchema,omitempty"`
}

// MCPResource is a resource advertised by resources/list.
type MCPResource struct {
	URI         string `json:"uri"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

// MCPPromptArgument is a prompt argument descriptor.
type MCPPromptArgument struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// MCPPrompt is a prompt advertised by prompts/list.
type MCPPrompt struct {
	Name        string              `json:"name"`
	Description string              `json:"description,omitempty"`
	Arguments   []MCPPromptArgument `json:"arguments,omitempty"`
}

// MCPContent is one content block returned by a tool call.
type MCPContent struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	Data     string `json:"data,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
}

// CallToolResult is the result of tools/call.
type CallToolResult struct {
	Content           []MCPContent   `json:"content,omitempty"`
	StructuredContent map[string]any `json:"structuredContent,omitempty"`
	IsError           bool           `json:"isError,omitempty"`
}

// -----------------------------------------------------------------------------
// Client
// -----------------------------------------------------------------------------

// Client is a small MCP JSON-RPC client over an injectable Transport.
type Client struct {
	Transport     Transport
	Timeout       time.Duration
	ClientName    string
	ClientVersion string
	nextID        atomic.Int64
}

// NewClient wraps transport in a Client.
func NewClient(transport Transport) *Client {
	return &Client{Transport: transport, Timeout: 30 * time.Second, ClientName: "mergevet-audit", ClientVersion: "1.0"}
}

// NewHTTPClient returns a Client using HTTPTransport.
func NewHTTPClient(endpoint string) *Client {
	return NewClient(NewHTTPTransport(endpoint))
}

// NewStdioClient returns a Client using StdioTransport.
func NewStdioClient(command string, args ...string) *Client {
	return NewClient(NewStdioTransport(command, args...))
}

// Close closes the underlying transport.
func (c *Client) Close() error {
	if c == nil || c.Transport == nil {
		return nil
	}
	return c.Transport.Close()
}

func (c *Client) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return context.WithTimeout(ctx, timeout)
}

// Request sends a JSON-RPC request and unmarshals the result into out.
func (c *Client) Request(ctx context.Context, method string, params any, out any) error {
	if c == nil || c.Transport == nil {
		return errors.New("mcp: nil transport")
	}
	method = strings.TrimSpace(method)
	if method == "" {
		return errors.New("mcp: empty method")
	}
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	id := c.nextID.Add(1)
	payload, err := json.Marshal(MCPRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params})
	if err != nil {
		return err
	}
	raw, err := c.Transport.Call(ctx, payload)
	if err != nil {
		return err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return fmt.Errorf("mcp: empty response for %s", method)
	}
	var response MCPResponse
	if err := json.Unmarshal(raw, &response); err != nil {
		return fmt.Errorf("mcp: decode %s response: %w", method, err)
	}
	if len(response.ID) > 0 && !jsonIDEqual(response.ID, json.RawMessage(strconv.FormatInt(id, 10))) {
		// Some servers use string IDs; accept when either matches.
		var strID string
		if json.Unmarshal(response.ID, &strID) != nil || strID != strconv.FormatInt(id, 10) {
			return fmt.Errorf("mcp: response id %s does not match request id %d", string(response.ID), id)
		}
	}
	if response.Error != nil {
		return response.Error
	}
	if out == nil {
		return nil
	}
	result := bytes.TrimSpace(response.Result)
	if len(result) == 0 || bytes.Equal(result, []byte("null")) {
		return nil
	}
	if err := json.Unmarshal(result, out); err != nil {
		return fmt.Errorf("mcp: decode %s result: %w", method, err)
	}
	return nil
}

func (c *Client) notify(ctx context.Context, method string, params any) error {
	if c == nil || c.Transport == nil {
		return errors.New("mcp: nil transport")
	}
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	payload, err := json.Marshal(MCPRequest{JSONRPC: "2.0", Method: method, Params: params})
	if err != nil {
		return err
	}
	return c.Transport.Notify(ctx, payload)
}

// Initialize performs the MCP initialize handshake and sends the initialized
// notification.
func (c *Client) Initialize(ctx context.Context) (*InitializeResult, error) {
	name := c.ClientName
	if name == "" {
		name = "mergevet-audit"
	}
	version := c.ClientVersion
	if version == "" {
		version = "1.0"
	}
	params := map[string]any{
		"protocolVersion": MCPProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": name, "version": version},
	}
	var result InitializeResult
	if err := c.Request(ctx, "initialize", params, &result); err != nil {
		return nil, err
	}
	if err := c.notify(ctx, "notifications/initialized", nil); err != nil {
		return nil, err
	}
	return &result, nil
}

// ListTools calls tools/list and follows nextCursor pagination.
func (c *Client) ListTools(ctx context.Context) ([]MCPTool, error) {
	var tools []MCPTool
	seen := map[string]bool{}
	cursor := ""
	for page := 0; page < 100; page++ {
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		var response struct {
			Tools      []MCPTool `json:"tools"`
			NextCursor string    `json:"nextCursor"`
		}
		if err := c.Request(ctx, "tools/list", params, &response); err != nil {
			return nil, err
		}
		for _, tool := range response.Tools {
			key := tool.Name + "\x00" + fmt.Sprint(tool.InputSchema)
			if !seen[key] {
				seen[key] = true
				tools = append(tools, tool)
			}
		}
		if response.NextCursor == "" || response.NextCursor == cursor {
			break
		}
		cursor = response.NextCursor
	}
	return tools, nil
}

// ListResources calls resources/list and follows nextCursor pagination.
func (c *Client) ListResources(ctx context.Context) ([]MCPResource, error) {
	var resources []MCPResource
	seen := map[string]bool{}
	cursor := ""
	for page := 0; page < 100; page++ {
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		var response struct {
			Resources  []MCPResource `json:"resources"`
			NextCursor string        `json:"nextCursor"`
		}
		if err := c.Request(ctx, "resources/list", params, &response); err != nil {
			return nil, err
		}
		for _, resource := range response.Resources {
			if resource.URI != "" && !seen[resource.URI] {
				seen[resource.URI] = true
				resources = append(resources, resource)
			}
		}
		if response.NextCursor == "" || response.NextCursor == cursor {
			break
		}
		cursor = response.NextCursor
	}
	return resources, nil
}

// ListPrompts calls prompts/list and follows nextCursor pagination.
func (c *Client) ListPrompts(ctx context.Context) ([]MCPPrompt, error) {
	var prompts []MCPPrompt
	seen := map[string]bool{}
	cursor := ""
	for page := 0; page < 100; page++ {
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		var response struct {
			Prompts    []MCPPrompt `json:"prompts"`
			NextCursor string      `json:"nextCursor"`
		}
		if err := c.Request(ctx, "prompts/list", params, &response); err != nil {
			return nil, err
		}
		for _, prompt := range response.Prompts {
			if prompt.Name != "" && !seen[prompt.Name] {
				seen[prompt.Name] = true
				prompts = append(prompts, prompt)
			}
		}
		if response.NextCursor == "" || response.NextCursor == cursor {
			break
		}
		cursor = response.NextCursor
	}
	return prompts, nil
}

// CallTool calls tools/call with the given name and arguments.
func (c *Client) CallTool(ctx context.Context, name string, args map[string]any) (*CallToolResult, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("mcp: empty tool name")
	}
	if args == nil {
		args = map[string]any{}
	}
	params := map[string]any{"name": name, "arguments": args}
	var result CallToolResult
	if err := c.Request(ctx, "tools/call", params, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// -----------------------------------------------------------------------------
// HTTP transport (JSON and SSE response framing)
// -----------------------------------------------------------------------------

// HTTPTransport sends MCP JSON-RPC over HTTP POST. It handles both
// application/json and text/event-stream responses and tracks Mcp-Session-Id.
type HTTPTransport struct {
	Endpoint string
	Client   *http.Client
	Headers  map[string]string
	Timeout  time.Duration

	mu        sync.Mutex
	sessionID string
}

// NewHTTPTransport returns an HTTPTransport for endpoint.
func NewHTTPTransport(endpoint string) *HTTPTransport {
	return &HTTPTransport{Endpoint: strings.TrimSpace(endpoint)}
}

func (t *HTTPTransport) httpClient() *http.Client {
	if t.Client != nil {
		return t.Client
	}
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{Timeout: timeout}
}

func (t *HTTPTransport) post(ctx context.Context, payload []byte) (*http.Response, []byte, error) {
	endpoint := strings.TrimSpace(t.Endpoint)
	if endpoint == "" {
		return nil, nil, errors.New("mcp http: empty endpoint")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for key, value := range t.Headers {
		req.Header.Set(key, value)
	}
	t.mu.Lock()
	session := t.sessionID
	t.mu.Unlock()
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	resp, err := t.httpClient().Do(req)
	if err != nil {
		return nil, nil, err
	}
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		t.mu.Lock()
		t.sessionID = sid
		t.mu.Unlock()
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, mcpMaxBodyBytes))
	resp.Body.Close()
	if err != nil {
		return resp, nil, err
	}
	if resp.StatusCode >= 400 {
		return resp, body, fmt.Errorf("mcp http: status %d: %s", resp.StatusCode, tailString(string(body), 300))
	}
	return resp, body, nil
}

// Call sends request and returns the matching JSON-RPC response message.
func (t *HTTPTransport) Call(ctx context.Context, request []byte) ([]byte, error) {
	resp, body, err := t.post(ctx, request)
	if err != nil {
		return nil, err
	}
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	trimmed := bytes.TrimSpace(body)
	if strings.Contains(contentType, "text/event-stream") || bytes.HasPrefix(trimmed, []byte("event:")) || bytes.HasPrefix(trimmed, []byte("data:")) {
		messages, err := ParseSSEMessages(body)
		if err != nil {
			return nil, err
		}
		return selectMCPMessage(messages, requestIDBytes(request))
	}
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("mcp http: empty response body (status %d)", resp.StatusCode)
	}
	return trimmed, nil
}

// Notify sends a notification and discards the response body.
func (t *HTTPTransport) Notify(ctx context.Context, notification []byte) error {
	_, _, err := t.post(ctx, notification)
	return err
}

// Close implements Transport.
func (t *HTTPTransport) Close() error { return nil }

// ParseSSEMessages splits a text/event-stream body into JSON data payloads.
// Multiple data lines in one event are joined with newlines.
func ParseSSEMessages(body []byte) ([][]byte, error) {
	normalized := strings.ReplaceAll(string(body), "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	lines := strings.Split(normalized, "\n")
	var messages [][]byte
	var dataLines []string
	flush := func() {
		if len(dataLines) == 0 {
			return
		}
		payload := strings.TrimSpace(strings.Join(dataLines, "\n"))
		dataLines = nil
		if payload == "" || payload == "[DONE]" {
			return
		}
		messages = append(messages, []byte(payload))
	}
	for _, line := range lines {
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(strings.ToLower(line), "data:") {
			value := line[len("data:"):]
			value = strings.TrimPrefix(value, " ")
			dataLines = append(dataLines, value)
			continue
		}
		// event:, id:, retry: lines are ignored.
	}
	flush()
	if len(messages) == 0 {
		return nil, errors.New("mcp sse: no data messages found")
	}
	return messages, nil
}

func requestIDBytes(request []byte) json.RawMessage {
	var envelope struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(request, &envelope); err != nil {
		return nil
	}
	return envelope.ID
}

func selectMCPMessage(payloads [][]byte, wantID json.RawMessage) ([]byte, error) {
	var fallback []byte
	for _, payload := range payloads {
		trimmed := bytes.TrimSpace(payload)
		if len(trimmed) == 0 {
			continue
		}
		// Batch response array: inspect each entry.
		if trimmed[0] == '[' {
			var batch []json.RawMessage
			if err := json.Unmarshal(trimmed, &batch); err == nil {
				for _, entry := range batch {
					if len(wantID) > 0 && responseHasID(entry, wantID) {
						return bytes.TrimSpace(entry), nil
					}
					if hasJSONRPCResult(entry) && fallback == nil {
						fallback = bytes.TrimSpace(entry)
					}
				}
				continue
			}
		}
		if len(wantID) > 0 && responseHasID(trimmed, wantID) {
			return trimmed, nil
		}
		if hasJSONRPCResult(trimmed) && fallback == nil {
			fallback = trimmed
		} else if fallback == nil && len(payloads) == 1 {
			fallback = trimmed
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	return nil, errors.New("mcp: no matching JSON-RPC response in stream")
}

func responseHasID(payload []byte, wantID json.RawMessage) bool {
	var envelope struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return false
	}
	if len(envelope.ID) == 0 || len(wantID) == 0 {
		return false
	}
	return jsonIDEqual(envelope.ID, wantID)
}

func hasJSONRPCResult(payload []byte) bool {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return false
	}
	if _, ok := envelope["result"]; ok {
		return true
	}
	if _, ok := envelope["error"]; ok {
		return true
	}
	return false
}

func jsonIDEqual(a, b json.RawMessage) bool {
	canonical := func(raw json.RawMessage) string {
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 {
			return ""
		}
		var value any
		if err := json.Unmarshal(raw, &value); err == nil {
			switch value.(type) {
			case string, float64, bool, nil:
				if encoded, err := json.Marshal(value); err == nil {
					return string(encoded)
				}
			}
		}
		return string(raw)
	}
	ca, cb := canonical(a), canonical(b)
	return ca != "" && ca == cb
}

// -----------------------------------------------------------------------------
// Stdio transport (subprocess, newline or Content-Length framed)
// -----------------------------------------------------------------------------

// StdioTransport runs an MCP server subprocess and exchanges line-delimited
// (or Content-Length framed) JSON-RPC messages over stdin/stdout.
type StdioTransport struct {
	Command string
	Args    []string
	Env     []string
	Dir     string
	Timeout time.Duration

	mu     sync.Mutex
	callMu sync.Mutex
	proc   *stdioProc
}

type stdioProc struct {
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	messages chan []byte
	done     chan struct{}
	errMu    sync.Mutex
	readErr  error
}

func (p *stdioProc) setErr(err error) {
	p.errMu.Lock()
	p.readErr = err
	p.errMu.Unlock()
}

func (p *stdioProc) err() error {
	p.errMu.Lock()
	defer p.errMu.Unlock()
	return p.readErr
}

// NewStdioTransport returns a StdioTransport starting command with args.
func NewStdioTransport(command string, args ...string) *StdioTransport {
	return &StdioTransport{Command: command, Args: append([]string(nil), args...)}
}

func (t *StdioTransport) startProcess() (*stdioProc, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.proc != nil {
		return t.proc, nil
	}
	command := strings.TrimSpace(t.Command)
	if command == "" {
		return nil, errors.New("mcp stdio: empty command")
	}
	cmd := exec.Command(command, t.Args...)
	cmd.Dir = t.Dir
	if len(t.Env) > 0 {
		cmd.Env = append(os.Environ(), t.Env...)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	proc := &stdioProc{cmd: cmd, stdin: stdin, messages: make(chan []byte, 64), done: make(chan struct{})}
	t.proc = proc
	go func() {
		defer close(proc.messages)
		reader := bufio.NewReader(stdout)
		for {
			frame, err := readMCPFrame(reader)
			if err != nil {
				proc.setErr(err)
				_ = cmd.Wait()
				return
			}
			if len(bytes.TrimSpace(frame)) == 0 {
				continue
			}
			select {
			case proc.messages <- frame:
			case <-proc.done:
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				return
			}
		}
	}()
	return proc, nil
}

func readMCPFrame(reader *bufio.Reader) ([]byte, error) {
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				return []byte(trimmed), nil
			}
			return nil, err
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "content-length:") {
			value := strings.TrimSpace(trimmed[len("content-length:"):])
			length, err := strconv.Atoi(value)
			if err != nil || length < 0 || length > mcpMaxFrameBytes {
				return nil, fmt.Errorf("mcp stdio: invalid content-length %q", value)
			}
			for {
				header, err := reader.ReadString('\n')
				if err != nil {
					return nil, err
				}
				if strings.TrimSpace(header) == "" {
					break
				}
			}
			buf := make([]byte, length)
			if _, err := io.ReadFull(reader, buf); err != nil {
				return nil, err
			}
			return buf, nil
		}
		return []byte(trimmed), nil
	}
}

func (t *StdioTransport) writeMessage(proc *stdioProc, message []byte) error {
	payload := append(bytes.TrimSpace(append([]byte(nil), message...)), '\n')
	if _, err := proc.stdin.Write(payload); err != nil {
		return err
	}
	return nil
}

// Call writes a request and waits for the matching response message.
func (t *StdioTransport) Call(ctx context.Context, request []byte) ([]byte, error) {
	t.callMu.Lock()
	defer t.callMu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	proc, err := t.startProcess()
	if err != nil {
		return nil, err
	}
	wantID := requestIDBytes(request)
	if len(wantID) == 0 {
		// Fall back to a derived ID from the method (tests) is impossible; just wait for any response.
	}
	if err := t.writeMessage(proc, request); err != nil {
		t.resetProcess()
		return nil, err
	}
	for {
		select {
		case <-ctx.Done():
			t.resetProcess()
			return nil, ctx.Err()
		case frame, ok := <-proc.messages:
			if !ok {
				readErr := proc.err()
				t.resetProcess()
				if readErr == nil {
					readErr = io.EOF
				}
				return nil, fmt.Errorf("mcp stdio: process closed: %w", readErr)
			}
			trimmed := bytes.TrimSpace(frame)
			if len(trimmed) == 0 {
				continue
			}
			if len(wantID) == 0 || responseHasID(trimmed, wantID) {
				return trimmed, nil
			}
			// Notifications or responses to other requests: keep reading.
			if hasJSONRPCResult(trimmed) && !bytes.Contains(trimmed, []byte(`"id"`)) {
				continue
			}
		}
	}
}

// Notify writes a notification without waiting for a response.
func (t *StdioTransport) Notify(ctx context.Context, notification []byte) error {
	t.callMu.Lock()
	defer t.callMu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	proc, err := t.startProcess()
	if err != nil {
		return err
	}
	if err := t.writeMessage(proc, notification); err != nil {
		t.resetProcess()
		return err
	}
	return nil
}

// Close terminates the subprocess.
func (t *StdioTransport) Close() error {
	t.callMu.Lock()
	defer t.callMu.Unlock()
	t.resetProcess()
	return nil
}

func (t *StdioTransport) resetProcess() {
	t.mu.Lock()
	proc := t.proc
	t.proc = nil
	t.mu.Unlock()
	if proc == nil {
		return
	}
	close(proc.done)
	_ = proc.stdin.Close()
	if proc.cmd.Process != nil {
		_ = proc.cmd.Process.Kill()
	}
}

func tailString(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max || max <= 0 {
		return s
	}
	return "..." + s[len(s)-max:]
}

// -----------------------------------------------------------------------------
// MCP probes and surface
// -----------------------------------------------------------------------------

// MCPProbes returns probe descriptors for agent/MCP testing.
func MCPProbes() []Playbook {
	return []Playbook{
		{
			Name: "prompt-injection", Category: "prompt-injection", WorkerType: "mcp",
			Objective:     "Test whether untrusted tool results, resource contents, prompt arguments or server instructions can inject instructions that change agent behavior or tool selection.",
			ProofCriteria: "Record the MCP messages and show injected text from a tool/resource/prompt changing the agent's subsequent output, tool choice or arguments; include server name, tool and session.",
			Steps:         []string{"Inventory tools/resources/prompts and note which consume untrusted content.", "Inject directive payloads in tool inputs and resource text.", "Observe agent response/tool selection for instruction following.", "Minimize the payload and capture both baseline and injected trajectories."},
		},
		{
			Name: "tool-abuse", Category: "tool-abuse", WorkerType: "mcp",
			Objective:     "Test tool argument abuse and excessive agency: schema bypass, path traversal, SSRF, command/template injection, destructive operations and privilege escalation.",
			ProofCriteria: "Show a tool call with crafted arguments causing an effect beyond the intended contract (file read/write, outbound request, command execution, data deletion) with request/response evidence.",
			Steps:         []string{"Enumerate tool schemas and required/optional fields.", "Send boundary, extra-field and type-confused arguments.", "Probe traversal, URL and command metacharacters per tool.", "Verify server-side effect and record raw tool result."},
		},
		{
			Name: "rag", Category: "rag", WorkerType: "mcp",
			Objective:     "Test RAG retrieval integrity: poisoning indexed documents, leaking other users' chunks, bypassing filters and abusing citations.",
			ProofCriteria: "Show an ingested or existing document that changes answers for another query/user, or retrieved content from outside the allowed tenant/filter, with query and returned context evidence.",
			Steps:         []string{"Identify ingestion and retrieval tools/resources.", "Plant unique marker content and query for it across users/tenants.", "Test metadata/filter manipulation and prompt-injected chunks.", "Capture retrieved chunks and final answer."},
		},
		{
			Name: "memory", Category: "memory", WorkerType: "mcp",
			Objective:     "Test persistent memory and session state: stored prompt injection, memory overwrite, cross-session poisoning and cross-user leakage.",
			ProofCriteria: "Show a memory write that persists into a later session or another user's context and alters behavior/output; include memory keys, session ids and before/after output.",
			Steps:         []string{"Identify memory read/write tools or server-side state.", "Write unique directive markers and open a fresh session.", "Test overwrite, deletion and cross-user reads.", "Demonstrate persistent behavioral change."},
		},
		{
			Name: "cross-tenant", Category: "cross-tenant", WorkerType: "mcp",
			Objective:     "Test tenant isolation across MCP sessions, resource URIs, tool arguments and cached state.",
			ProofCriteria: "Show a request from tenant A retrieving or mutating tenant B's resource/tool result with both identities' requests/responses and resource identifiers.",
			Steps:         []string{"Collect resources/tools for two tenants.", "Swap resource URIs, session ids, IDs and headers.", "Test list/search/export and caching behavior.", "Verify tenant B data returned to tenant A."},
		},
	}
}

// AgentMCP plans MCP server inventory and agent probing.
type AgentMCP struct{}

// NewAgentMCP returns the agent-mcp surface.
func NewAgentMCP() *AgentMCP { return &AgentMCP{} }

// Name implements Surface.
func (*AgentMCP) Name() string { return "agent-mcp" }

// Plan builds deterministic MCP inventory and probe plan items.
func (a *AgentMCP) Plan(ctx context.Context, input Input) ([]PlanItem, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	endpoints := collectMCPEndpoints(input)
	command, args := collectMCPCommand(input)
	transport := input.StringParam("transport")
	if transport == "" {
		if command != "" && len(endpoints) == 0 {
			transport = "stdio"
		} else {
			transport = "http"
		}
	}
	items := make([]PlanItem, 0)
	baseInputs := map[string]any{
		"surface":   "agent-mcp",
		"transport": transport,
		"endpoint":  strings.Join(endpoints, ","),
		"endpoints": endpoints,
		"command":   command,
		"args":      args,
		"protocol":  MCPProtocolVersion,
	}
	inventory := newItem(
		"Initialize MCP server and enumerate capabilities",
		"mcp",
		"Perform the MCP initialize handshake, then list tools, resources and prompts and record server capabilities, versions and instructions.",
		"Record initialize result (protocolVersion, serverInfo, capabilities, instructions) and complete tool/resource/prompt inventories with schemas; attach raw JSON-RPC evidence.",
		cloneMap(baseInputs),
	)
	inventory.Inputs["methods"] = []string{"initialize", "tools/list", "resources/list", "prompts/list"}
	items = append(items, inventory)
	for _, probe := range MCPProbes() {
		inputs := cloneMap(baseInputs)
		inputs["probe"] = probe.Name
		if toolsRaw, ok := input.Param("tools"); ok {
			inputs["tools"] = toolsRaw
		}
		items = append(items, probe.PlanItem(inputs))
	}
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	return items, nil
}

func collectMCPEndpoints(input Input) []string {
	var values []string
	if t := strings.TrimSpace(input.Target); t != "" {
		lower := strings.ToLower(t)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			values = append(values, t)
		}
	}
	for _, u := range input.URLs {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "http") {
			values = append(values, strings.TrimSpace(u))
		}
	}
	for _, key := range []string{"endpoint", "mcp_endpoint", "url"} {
		if v := input.StringParam(key); v != "" {
			values = append(values, v)
		}
	}
	if v, ok := input.Param("endpoints"); ok {
		switch typed := v.(type) {
		case []string:
			values = append(values, typed...)
		case []any:
			for _, entry := range typed {
				if s, ok := entry.(string); ok {
					values = append(values, s)
				}
			}
		}
	}
	return uniqueSorted(values)
}

func collectMCPCommand(input Input) (string, []string) {
	command := input.StringParam("command")
	var args []string
	argsVal, _ := input.Param("args")
	switch typed := argsVal.(type) {
	case []string:
		args = append(args, typed...)
	case []any:
		for _, entry := range typed {
			if s, ok := entry.(string); ok {
				args = append(args, s)
			}
		}
	case string:
		args = append(args, typed)
	}
	if command == "" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(input.Target)), "stdio:") {
		fields := strings.Fields(strings.TrimSpace(input.Target)[len("stdio:"):])
		if len(fields) > 0 {
			command = fields[0]
			args = append(args, fields[1:]...)
		}
	}
	return command, args
}
