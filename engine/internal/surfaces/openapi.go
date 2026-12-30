package surfaces

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// APIParameter is a normalized OpenAPI operation parameter.
type APIParameter struct {
	Name string `json:"name"`
	In   string `json:"in,omitempty"`
}

// APIEndpoint is one method/path pair from an OpenAPI or Swagger document.
type APIEndpoint struct {
	Method      string         `json:"method"`
	Path        string         `json:"path"`
	OperationID string         `json:"operation_id,omitempty"`
	Summary     string         `json:"summary,omitempty"`
	Tags        []string       `json:"tags,omitempty"`
	Security    bool           `json:"security"`
	Parameters  []APIParameter `json:"parameters,omitempty"`
}

// OpenAPIDoc is the normalized result of ParseOpenAPI.
type OpenAPIDoc struct {
	Title       string        `json:"title,omitempty"`
	Version     string        `json:"version,omitempty"`
	SpecVersion string        `json:"spec_version,omitempty"`
	Servers     []string      `json:"servers,omitempty"`
	Paths       []string      `json:"paths,omitempty"`
	Endpoints   []APIEndpoint `json:"endpoints,omitempty"`
}

var httpMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}

// ParseOpenAPI parses an OpenAPI 3.x or Swagger 2.0 JSON document, with a
// basic YAML fallback for common OpenAPI YAML syntax.
func ParseOpenAPI(data []byte) (*OpenAPIDoc, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("openapi: empty document")
	}
	trimmed := bytes.TrimSpace(data)
	var doc map[string]any
	if trimmed[0] == '{' {
		var raw any
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return nil, fmt.Errorf("openapi: invalid JSON: %w", err)
		}
		m, ok := raw.(map[string]any)
		if !ok {
			return nil, errors.New("openapi: document root is not an object")
		}
		doc = m
	} else {
		raw, err := parseBasicYAML(string(trimmed))
		if err != nil {
			return nil, fmt.Errorf("openapi: invalid YAML: %w", err)
		}
		m, ok := raw.(map[string]any)
		if !ok {
			return nil, errors.New("openapi: document root is not a mapping")
		}
		doc = m
	}

	specVersion := ""
	if v, ok := doc["openapi"]; ok && v != nil {
		specVersion = stringifyYAMLScalar(v)
	} else if v, ok := doc["swagger"]; ok && v != nil {
		specVersion = stringifyYAMLScalar(v)
		if f, err := strconv.ParseFloat(specVersion, 64); err == nil {
			specVersion = strconv.FormatFloat(f, 'f', 1, 64)
		}
	}
	if specVersion == "" {
		return nil, errors.New("openapi: missing openapi or swagger version")
	}

	info, _ := doc["info"].(map[string]any)
	title := asString(info["title"])
	version := asString(info["version"])
	servers := extractOpenAPIServers(doc)

	pathsObj, _ := doc["paths"].(map[string]any)
	pathKeys := make([]string, 0, len(pathsObj))
	for key := range pathsObj {
		if strings.HasPrefix(key, "/") {
			pathKeys = append(pathKeys, key)
		}
	}
	if len(pathKeys) == 0 {
		return nil, errors.New("openapi: no paths found")
	}
	sort.Strings(pathKeys)

	globalSecurity := false
	if sec, ok := doc["security"].([]any); ok && len(sec) > 0 {
		globalSecurity = true
	}

	endpoints := make([]APIEndpoint, 0)
	for _, path := range pathKeys {
		pathItem, ok := pathsObj[path].(map[string]any)
		if !ok {
			continue
		}
		pathParams := normalizeOpenAPIParams(pathItem["parameters"], doc)
		for _, method := range httpMethods {
			operation, ok := pathItem[strings.ToLower(method)].(map[string]any)
			if !ok {
				// YAML keys are usually lowercase, but tolerate upper case.
				operation, ok = pathItem[method].(map[string]any)
			}
			if !ok {
				continue
			}
			params := mergeOpenAPIParams(pathParams, normalizeOpenAPIParams(operation["parameters"], doc))
			security := globalSecurity
			if sec, present := operation["security"]; present {
				if list, ok := sec.([]any); ok {
					security = len(list) > 0
				} else {
					security = false
				}
			}
			endpoints = append(endpoints, APIEndpoint{
				Method:      method,
				Path:        path,
				OperationID: asString(operation["operationId"]),
				Summary:     asString(operation["summary"]),
				Tags:        stringSlice(operation["tags"]),
				Security:    security,
				Parameters:  params,
			})
		}
	}
	sort.SliceStable(endpoints, func(i, j int) bool {
		if endpoints[i].Path != endpoints[j].Path {
			return endpoints[i].Path < endpoints[j].Path
		}
		return endpoints[i].Method < endpoints[j].Method
	})
	return &OpenAPIDoc{
		Title:       title,
		Version:     version,
		SpecVersion: specVersion,
		Servers:     servers,
		Paths:       pathKeys,
		Endpoints:   endpoints,
	}, nil
}

func extractOpenAPIServers(doc map[string]any) []string {
	var servers []string
	if list, ok := doc["servers"].([]any); ok {
		for _, entry := range list {
			switch v := entry.(type) {
			case string:
				if v != "" {
					servers = append(servers, v)
				}
			case map[string]any:
				if url := asString(v["url"]); url != "" {
					servers = append(servers, url)
				}
			}
		}
	}
	if len(servers) > 0 {
		return uniqueSorted(servers)
	}
	// Swagger 2.0.
	if _, hasSwagger := doc["swagger"]; hasSwagger {
		if _, hasOpenAPI := doc["openapi"]; !hasOpenAPI {
			host := asString(doc["host"])
			basePath := asString(doc["basePath"])
			if basePath != "" && !strings.HasPrefix(basePath, "/") {
				basePath = "/" + basePath
			}
			if host != "" {
				schemes := stringSlice(doc["schemes"])
				if len(schemes) == 0 {
					schemes = []string{"https"}
				}
				for _, scheme := range schemes {
					servers = append(servers, strings.ToLower(scheme)+"://"+host+basePath)
				}
				return uniqueSorted(servers)
			}
			if basePath != "" {
				return []string{basePath}
			}
		}
	}
	return nil
}

func normalizeOpenAPIParams(raw any, doc map[string]any) []APIParameter {
	list, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]APIParameter, 0, len(list))
	for _, entry := range list {
		param, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if ref := asString(param["$ref"]); strings.HasPrefix(ref, "#/") {
			if resolved, ok := resolveLocalRef(doc, ref); ok {
				if m, ok := resolved.(map[string]any); ok {
					param = m
				}
			}
		}
		name := asString(param["name"])
		if name == "" {
			continue
		}
		out = append(out, APIParameter{Name: name, In: asString(param["in"])})
	}
	return out
}

func mergeOpenAPIParams(lists ...[]APIParameter) []APIParameter {
	seen := map[string]bool{}
	var out []APIParameter
	for _, list := range lists {
		for _, param := range list {
			key := param.In + "\x00" + param.Name
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, param)
		}
	}
	return out
}

func resolveLocalRef(doc any, ref string) (any, bool) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, false
	}
	current := doc
	for _, part := range strings.Split(ref[2:], "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		m, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		next, ok := m[part]
		if !ok {
			return nil, false
		}
		current = next
	}
	return current, true
}

func asString(v any) string {
	switch typed := v.(type) {
	case string:
		return typed
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(typed)
	case int:
		return strconv.Itoa(typed)
	}
	return ""
}

func stringSlice(v any) []string {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, entry := range list {
		if s := asString(entry); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func stringifyYAMLScalar(v any) string {
	switch typed := v.(type) {
	case string:
		return typed
	case bool:
		return strconv.FormatBool(typed)
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case int:
		return strconv.Itoa(typed)
	}
	return fmt.Sprintf("%v", v)
}

// -----------------------------------------------------------------------------
// Basic YAML parser (mappings, sequences, flow collections, block scalars).
// -----------------------------------------------------------------------------

type yamlLine struct {
	indent int
	text   string
	num    int
}

// parseBasicYAML parses the subset of YAML used by typical OpenAPI documents
// (nested mappings/sequences, comments, quoted scalars, flow arrays/maps).
func parseBasicYAML(input string) (any, error) {
	lines, err := tokenizeYAML(input)
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return map[string]any{}, nil
	}
	idx := 0
	value, err := parseYAMLBlock(lines, &idx, lines[0].indent)
	if err != nil {
		return nil, err
	}
	if idx < len(lines) {
		return nil, fmt.Errorf("line %d: unexpected content %q", lines[idx].num, lines[idx].text)
	}
	return value, nil
}

func tokenizeYAML(input string) ([]yamlLine, error) {
	input = strings.TrimPrefix(input, "\ufeff")
	rawLines := strings.Split(strings.ReplaceAll(input, "\r\n", "\n"), "\n")
	lines := make([]yamlLine, 0, len(rawLines))
	for i, raw := range rawLines {
		raw = strings.ReplaceAll(raw, "\t", "  ")
		raw = strings.TrimRight(raw, " \t\r")
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		content := stripYAMLComment(strings.TrimSpace(raw))
		if content == "" {
			continue
		}
		if content == "-" || strings.HasPrefix(content, "- ") {
			rest := strings.TrimSpace(content[1:])
			if rest == "" {
				lines = append(lines, yamlLine{indent: indent, text: "-", num: i + 1})
				continue
			}
			if colon := findYAMLKeyColon(rest); colon >= 0 {
				offset := len(content) - len(rest)
				lines = append(lines, yamlLine{indent: indent, text: "-", num: i + 1})
				lines = append(lines, yamlLine{indent: indent + offset, text: rest, num: i + 1})
				continue
			}
			lines = append(lines, yamlLine{indent: indent, text: "- " + rest, num: i + 1})
			continue
		}
		lines = append(lines, yamlLine{indent: indent, text: content, num: i + 1})
	}
	return lines, nil
}

func stripYAMLComment(s string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		if inDouble {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '#':
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return strings.TrimSpace(s)
}

func findYAMLKeyColon(s string) int {
	inSingle, inDouble := false, false
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		if inDouble {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '[', '{':
			depth++
		case ']', '}':
			if depth > 0 {
				depth--
			}
		case ':':
			if depth == 0 && (i == len(s)-1 || s[i+1] == ' ' || s[i+1] == '\t') {
				return i
			}
		}
	}
	return -1
}

func parseYAMLBlock(lines []yamlLine, idx *int, indent int) (any, error) {
	if *idx >= len(lines) {
		return nil, nil
	}
	if isYAMLSeqLine(lines[*idx].text) && lines[*idx].indent == indent {
		return parseYAMLSeq(lines, idx, indent)
	}
	return parseYAMLMap(lines, idx, indent)
}

func isYAMLSeqLine(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

func parseYAMLMap(lines []yamlLine, idx *int, indent int) (map[string]any, error) {
	out := map[string]any{}
	for *idx < len(lines) {
		line := lines[*idx]
		if line.indent < indent {
			break
		}
		if line.indent > indent {
			return nil, fmt.Errorf("line %d: unexpected indentation", line.num)
		}
		if isYAMLSeqLine(line.text) {
			break
		}
		colon := findYAMLKeyColon(line.text)
		if colon < 0 {
			return nil, fmt.Errorf("line %d: expected key: value", line.num)
		}
		key := unquoteYAMLScalar(strings.TrimSpace(line.text[:colon]))
		rest := strings.TrimSpace(line.text[colon+1:])
		*idx++
		if rest == "" {
			if *idx < len(lines) && (lines[*idx].indent > indent || (lines[*idx].indent == indent && isYAMLSeqLine(lines[*idx].text))) {
				value, err := parseYAMLBlock(lines, idx, lines[*idx].indent)
				if err != nil {
					return nil, err
				}
				out[key] = value
			} else {
				out[key] = nil
			}
			continue
		}
		if strings.HasPrefix(rest, "|") || strings.HasPrefix(rest, ">") {
			folded := strings.HasPrefix(rest, ">")
			var parts []string
			for *idx < len(lines) && lines[*idx].indent > indent {
				parts = append(parts, strings.TrimSpace(lines[*idx].text))
				*idx++
			}
			if folded {
				out[key] = strings.Join(parts, " ")
			} else {
				out[key] = strings.Join(parts, "\n")
			}
			continue
		}
		value, err := parseYAMLScalarValue(rest)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line.num, err)
		}
		out[key] = value
	}
	return out, nil
}

func parseYAMLSeq(lines []yamlLine, idx *int, indent int) ([]any, error) {
	out := []any{}
	for *idx < len(lines) {
		line := lines[*idx]
		if line.indent != indent || !isYAMLSeqLine(line.text) {
			break
		}
		if line.text == "-" {
			*idx++
			if *idx < len(lines) && lines[*idx].indent > indent {
				value, err := parseYAMLBlock(lines, idx, lines[*idx].indent)
				if err != nil {
					return nil, err
				}
				out = append(out, value)
			} else {
				out = append(out, nil)
			}
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line.text, "-"))
		*idx++
		value, err := parseYAMLScalarValue(rest)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line.num, err)
		}
		out = append(out, value)
	}
	return out, nil
}

func parseYAMLScalarValue(s string) (any, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		items := splitYAMLFlow(s[1 : len(s)-1])
		out := make([]any, 0, len(items))
		for _, item := range items {
			v, err := parseYAMLScalarValue(item)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
		items := splitYAMLFlow(s[1 : len(s)-1])
		out := map[string]any{}
		for _, item := range items {
			colon := findFlowColon(item)
			if colon < 0 {
				continue
			}
			key := unquoteYAMLScalar(strings.TrimSpace(item[:colon]))
			value, err := parseYAMLScalarValue(strings.TrimSpace(item[colon+1:]))
			if err != nil {
				return nil, err
			}
			out[key] = value
		}
		return out, nil
	}
	return parseYAMLScalar(s), nil
}

func parseYAMLScalar(s string) any {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if unquoted, err := strconv.Unquote(s); err == nil {
			return unquoted
		}
		return s[1 : len(s)-1]
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	switch strings.ToLower(s) {
	case "true":
		return true
	case "false":
		return false
	case "null", "~":
		return nil
	}
	return s
}

func unquoteYAMLScalar(s string) string {
	v := parseYAMLScalar(strings.TrimSpace(s))
	if s, ok := v.(string); ok {
		return s
	}
	if v == nil {
		return ""
	}
	return fmt.Sprintf("%v", v)
}

func splitYAMLFlow(s string) []string {
	var out []string
	start := 0
	depth := 0
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '[', '{':
			depth++
		case ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				if item := strings.TrimSpace(s[start:i]); item != "" {
					out = append(out, item)
				}
				start = i + 1
			}
		}
	}
	if item := strings.TrimSpace(s[start:]); item != "" {
		out = append(out, item)
	}
	return out
}

func findFlowColon(s string) int {
	inSingle, inDouble := false, false
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '[', '{':
			depth++
		case ']', '}':
			if depth > 0 {
				depth--
			}
		case ':':
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}
