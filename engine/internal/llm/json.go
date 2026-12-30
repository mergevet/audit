package llm

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ExtractJSON returns the first balanced JSON object or array found in text,
// tolerating markdown code fences and surrounding prose. The boolean reports
// whether a valid JSON value was found.
func ExtractJSON(text string) (string, bool) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return "", false
	}
	if json.Valid([]byte(trimmed)) {
		return trimmed, true
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] != '{' && trimmed[i] != '[' {
			continue
		}
		end := matchJSON(trimmed, i)
		if end < 0 {
			continue
		}
		candidate := trimmed[i:end]
		if json.Valid([]byte(candidate)) {
			return candidate, true
		}
	}
	return "", false
}

func matchJSON(s string, start int) int {
	stack := make([]byte, 0, 8)
	inString := false
	escaped := false
	for i := start; i < len(s); i++ {
		c := s[i]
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
		case '{':
			stack = append(stack, '}')
		case '[':
			stack = append(stack, ']')
		case '}', ']':
			if len(stack) == 0 || stack[len(stack)-1] != c {
				return -1
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// ParseToolCalls extracts tool calls from a model's text content. It supports
// several common JSON conventions:
//
//	{"tool":"name","input":{...}}
//	{"name":"name","arguments":{...}}
//	{"tool_calls":[{"name":"name","arguments":{...}}]}
//	{"action":"name","action_input":{...}}
//	{"function":{"name":"name","arguments":"{...}"}}
//
// and top-level arrays of any of those. It returns nil when the content does
// not look like a tool call.
func ParseToolCalls(content string) []ToolCall {
	raw, ok := ExtractJSON(content)
	if !ok {
		return nil
	}
	var value any
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		return nil
	}
	calls := callsFromValue(value)
	for i := range calls {
		if calls[i].Type == "" {
			calls[i].Type = "function"
		}
		if calls[i].ID == "" {
			calls[i].ID = fmt.Sprintf("call_%d", i+1)
		}
		if calls[i].Function.Arguments == "" {
			calls[i].Function.Arguments = "{}"
		}
	}
	return calls
}

func callsFromValue(value any) []ToolCall {
	switch v := value.(type) {
	case []any:
		var out []ToolCall
		for _, item := range v {
			out = append(out, callsFromValue(item)...)
		}
		return out
	case map[string]any:
		if list, ok := v["tool_calls"].([]any); ok {
			var out []ToolCall
			for _, item := range list {
				if call, ok := callFromMap(asMap(item)); ok {
					out = append(out, call)
				}
			}
			return out
		}
		if call, ok := callFromMap(v); ok {
			return []ToolCall{call}
		}
	}
	return nil
}

func asMap(value any) map[string]any {
	if m, ok := value.(map[string]any); ok {
		return m
	}
	return nil
}

func callFromMap(m map[string]any) (ToolCall, bool) {
	if m == nil {
		return ToolCall{}, false
	}
	var name string
	var args any
	var hasArgs bool

	if fn, ok := m["function"].(map[string]any); ok {
		name = stringValue(fn["name"])
		if args, hasArgs = fn["arguments"]; !hasArgs {
			if args, hasArgs = fn["input"]; !hasArgs {
				args, hasArgs = fn["parameters"]
			}
		}
	}
	for _, key := range []string{"tool", "tool_name", "action", "name"} {
		if name != "" {
			break
		}
		if value, ok := m[key]; ok {
			name = stringValue(value)
		}
	}
	if name == "" {
		return ToolCall{}, false
	}
	if !hasArgs {
		for _, key := range []string{"input", "arguments", "args", "parameters", "action_input", "params"} {
			if value, ok := m[key]; ok {
				args = value
				hasArgs = true
				break
			}
		}
	}
	if !hasArgs {
		// Only treat a bare "name" field as a call when a call-ish key is
		// present; this avoids turning ordinary JSON answers into tool calls.
		_, hasToolKey := m["tool"]
		_, hasActionKey := m["action"]
		_, hasToolNameKey := m["tool_name"]
		if !hasToolKey && !hasActionKey && !hasToolNameKey {
			return ToolCall{}, false
		}
	}
	call := ToolCall{Type: stringValue(m["type"])}
	if call.Type == "" {
		call.Type = "function"
	}
	call.ID = stringValue(m["id"])
	call.Function.Name = name
	call.Function.Arguments = argumentsString(args)
	return call, true
}

func argumentsString(args any) string {
	if args == nil {
		return "{}"
	}
	if s, ok := args.(string); ok {
		if strings.TrimSpace(s) == "" {
			return "{}"
		}
		return s
	}
	data, err := json.Marshal(args)
	if err != nil {
		return "{}"
	}
	return string(data)
}

func stringValue(value any) string {
	if value == nil {
		return ""
	}
	switch v := value.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	default:
		return fmt.Sprint(v)
	}
}
