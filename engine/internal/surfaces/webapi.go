package surfaces

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// -----------------------------------------------------------------------------
// GraphQL
// -----------------------------------------------------------------------------

// GraphQLIntrospectionQuery is a compact schema introspection query.
const GraphQLIntrospectionQuery = `query IntrospectionQuery { __schema { queryType { name } mutationType { name } subscriptionType { name } types { kind name fields { name args { name type { kind name ofType { kind name } } } type { kind name ofType { kind name } } } } } }`

// GraphQLRequest is a ready-to-send introspection request.
type GraphQLRequest struct {
	Endpoint string            `json:"endpoint"`
	Method   string            `json:"method"`
	Headers  map[string]string `json:"headers,omitempty"`
	Body     []byte            `json:"-"`
}

// GraphQLSchema is the parsed subset of an introspection result.
type GraphQLSchema struct {
	QueryType        string        `json:"query_type,omitempty"`
	MutationType     string        `json:"mutation_type,omitempty"`
	SubscriptionType string        `json:"subscription_type,omitempty"`
	Types            []GraphQLType `json:"types,omitempty"`
	Errors           []string      `json:"errors,omitempty"`
}

// GraphQLType is one introspection type.
type GraphQLType struct {
	Kind   string         `json:"kind"`
	Name   string         `json:"name"`
	Fields []GraphQLField `json:"fields,omitempty"`
}

// GraphQLField is one field of a GraphQL type.
type GraphQLField struct {
	Name string   `json:"name"`
	Type string   `json:"type,omitempty"`
	Args []string `json:"args,omitempty"`
}

// BuildGraphQLIntrospectionRequest builds a GraphQL introspection POST
// request for endpoint.
func BuildGraphQLIntrospectionRequest(endpoint string) (*GraphQLRequest, error) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return nil, errors.New("graphql: endpoint is required")
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("graphql: invalid endpoint %q", endpoint)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("graphql: unsupported scheme %q", parsed.Scheme)
	}
	payload := map[string]any{"query": GraphQLIntrospectionQuery, "operationName": "IntrospectionQuery"}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return &GraphQLRequest{
		Endpoint: endpoint,
		Method:   "POST",
		Headers: map[string]string{
			"Content-Type": "application/json",
			"Accept":       "application/json",
		},
		Body: body,
	}, nil
}

// ParseGraphQLIntrospection parses a GraphQL introspection JSON response.
// It accepts either {"data":{"__schema":...}} or {"__schema":...}.
func ParseGraphQLIntrospection(data []byte) (*GraphQLSchema, error) {
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("graphql: invalid JSON: %w", err)
	}
	schema := &GraphQLSchema{}
	if errs, ok := root["errors"].([]any); ok {
		for _, entry := range errs {
			if m, ok := entry.(map[string]any); ok {
				if msg := asString(m["message"]); msg != "" {
					schema.Errors = append(schema.Errors, msg)
				}
			}
		}
	}
	var schemaObj map[string]any
	if dataField, ok := root["data"].(map[string]any); ok {
		schemaObj, _ = dataField["__schema"].(map[string]any)
	}
	if schemaObj == nil {
		schemaObj, _ = root["__schema"].(map[string]any)
	}
	if schemaObj == nil {
		if len(schema.Errors) > 0 {
			return schema, nil
		}
		return nil, errors.New("graphql: missing __schema in response")
	}
	if t, ok := schemaObj["queryType"].(map[string]any); ok {
		schema.QueryType = asString(t["name"])
	}
	if t, ok := schemaObj["mutationType"].(map[string]any); ok {
		schema.MutationType = asString(t["name"])
	}
	if t, ok := schemaObj["subscriptionType"].(map[string]any); ok {
		schema.SubscriptionType = asString(t["name"])
	}
	if types, ok := schemaObj["types"].([]any); ok {
		for _, entry := range types {
			m, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			gt := GraphQLType{Kind: asString(m["kind"]), Name: asString(m["name"])}
			if fields, ok := m["fields"].([]any); ok {
				for _, fentry := range fields {
					fm, ok := fentry.(map[string]any)
					if !ok {
						continue
					}
					field := GraphQLField{Name: asString(fm["name"]), Type: graphQLTypeString(fm["type"])}
					if args, ok := fm["args"].([]any); ok {
						for _, aentry := range args {
							am, ok := aentry.(map[string]any)
							if !ok {
								continue
							}
							name := asString(am["name"])
							if name == "" {
								continue
							}
							argType := graphQLTypeString(am["type"])
							if argType != "" {
								name += ": " + argType
							}
							field.Args = append(field.Args, name)
						}
					}
					gt.Fields = append(gt.Fields, field)
				}
			}
			schema.Types = append(schema.Types, gt)
		}
	}
	sort.SliceStable(schema.Types, func(i, j int) bool {
		if schema.Types[i].Name != schema.Types[j].Name {
			return schema.Types[i].Name < schema.Types[j].Name
		}
		return schema.Types[i].Kind < schema.Types[j].Kind
	})
	return schema, nil
}

func graphQLTypeString(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return asString(v)
	}
	kind := strings.ToUpper(asString(m["kind"]))
	name := asString(m["name"])
	switch kind {
	case "NON_NULL":
		inner := graphQLTypeString(m["ofType"])
		if inner == "" {
			return ""
		}
		return inner + "!"
	case "LIST":
		inner := graphQLTypeString(m["ofType"])
		if inner == "" {
			return "[]"
		}
		return "[" + inner + "]"
	}
	if name != "" {
		return name
	}
	return graphQLTypeString(m["ofType"])
}

// -----------------------------------------------------------------------------
// SOAP / WSDL
// -----------------------------------------------------------------------------

// WSDLRef describes a parsed SOAP/WSDL URL.
type WSDLRef struct {
	URL     string `json:"url"`
	BaseURL string `json:"base_url,omitempty"`
	Service string `json:"service,omitempty"`
	IsWSDL  bool   `json:"is_wsdl"`
}

// WSDLService is the parsed summary of a WSDL XML document.
type WSDLService struct {
	TargetNamespace string   `json:"target_namespace,omitempty"`
	Services        []string `json:"services,omitempty"`
	Ports           []string `json:"ports,omitempty"`
	Bindings        []string `json:"bindings,omitempty"`
	Operations      []string `json:"operations,omitempty"`
	Endpoints       []string `json:"endpoints,omitempty"`
}

// ParseWSDLURL parses a SOAP endpoint or WSDL URL, extracting the service
// name and whether the URL already points at WSDL.
func ParseWSDLURL(raw string) (*WSDLRef, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("wsdl: empty url")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("wsdl: invalid url %q", raw)
	}
	ref := &WSDLRef{URL: raw}
	query := u.Query()
	_, hasWSDL := query["wsdl"]
	lowerPath := strings.ToLower(u.Path)
	if hasWSDL || strings.HasSuffix(lowerPath, ".wsdl") || query.Get("single") != "" {
		ref.IsWSDL = true
	}
	ref.Service = query.Get("service")
	if ref.Service == "" && strings.HasSuffix(lowerPath, ".wsdl") {
		base := filepath.Base(u.Path)
		ref.Service = strings.TrimSuffix(base, filepath.Ext(base))
	}
	base := *u
	base.RawQuery = ""
	base.Fragment = ""
	if strings.HasSuffix(strings.ToLower(base.Path), ".wsdl") {
		base.Path = strings.TrimSuffix(base.Path, filepath.Ext(base.Path))
	}
	ref.BaseURL = base.String()
	return ref, nil
}

// EnsureWSDLURL returns raw with a ?wsdl query parameter added when missing.
func EnsureWSDLURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	if _, ok := q["wsdl"]; ok {
		return raw
	}
	q.Set("wsdl", "")
	u.RawQuery = q.Encode()
	return u.String()
}

// ParseWSDL parses a WSDL document and extracts services, ports, bindings,
// operations and SOAP address locations.
func ParseWSDL(data []byte) (*WSDLService, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("wsdl: empty document")
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	service := &WSDLService{}
	serviceSeen := map[string]bool{}
	portSeen := map[string]bool{}
	bindingSeen := map[string]bool{}
	opSeen := map[string]bool{}
	addrSeen := map[string]bool{}
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("wsdl: invalid XML: %w", err)
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		attr := func(name string) string {
			for _, a := range start.Attr {
				if strings.EqualFold(a.Name.Local, name) {
					return a.Value
				}
			}
			return ""
		}
		switch strings.ToLower(start.Name.Local) {
		case "definitions":
			service.TargetNamespace = attr("targetNamespace")
		case "service":
			if name := attr("name"); name != "" && !serviceSeen[name] {
				serviceSeen[name] = true
				service.Services = append(service.Services, name)
			}
		case "port":
			if name := attr("name"); name != "" && !portSeen[name] {
				portSeen[name] = true
				service.Ports = append(service.Ports, name)
			}
		case "binding":
			if name := attr("name"); name != "" && !bindingSeen[name] {
				bindingSeen[name] = true
				service.Bindings = append(service.Bindings, name)
			}
		case "operation":
			if name := attr("name"); name != "" && !opSeen[name] {
				opSeen[name] = true
				service.Operations = append(service.Operations, name)
			}
		case "address", "endpoint":
			if location := attr("location"); location != "" && !addrSeen[location] {
				addrSeen[location] = true
				service.Endpoints = append(service.Endpoints, location)
			}
		}
	}
	if len(service.Services) == 0 && len(service.Operations) == 0 && len(service.Endpoints) == 0 && len(service.Ports) == 0 {
		return nil, errors.New("wsdl: no services, ports, operations or endpoints found")
	}
	service.Services = uniqueSorted(service.Services)
	service.Ports = uniqueSorted(service.Ports)
	service.Bindings = uniqueSorted(service.Bindings)
	service.Operations = uniqueSorted(service.Operations)
	service.Endpoints = uniqueSorted(service.Endpoints)
	return service, nil
}

// -----------------------------------------------------------------------------
// REST crawling hints and JS/HTML extraction
// -----------------------------------------------------------------------------

// CrawlHint is a deterministic REST endpoint discovery hint.
type CrawlHint struct {
	Path   string `json:"path"`
	URL    string `json:"url,omitempty"`
	Source string `json:"source"`
	Reason string `json:"reason,omitempty"`
}

var commonCrawlPaths = []struct {
	path   string
	source string
	reason string
}{
	{"/robots.txt", "robots", "discover disallowed and sitemap paths"},
	{"/sitemap.xml", "sitemap", "enumerate site URLs"},
	{"/openapi.json", "spec", "OpenAPI specification"},
	{"/swagger.json", "spec", "Swagger specification"},
	{"/api-docs", "spec", "API documentation"},
	{"/swagger-ui/", "spec", "Swagger UI"},
	{"/graphql", "graphql", "GraphQL endpoint"},
	{"/api", "rest", "common API root"},
	{"/health", "rest", "health endpoint"},
	{"/.well-known/security.txt", "well-known", "security contact metadata"},
}

// RESTCrawlHints returns common discovery paths plus seed paths, resolved
// against baseURL when it is a valid http(s) URL.
func RESTCrawlHints(baseURL string, seeds ...string) []CrawlHint {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	var parsed *url.URL
	if base != "" {
		if u, err := url.Parse(base); err == nil && u.Scheme != "" && u.Host != "" {
			parsed = u
		}
	}
	seen := map[string]bool{}
	hints := make([]CrawlHint, 0, len(commonCrawlPaths)+len(seeds))
	add := func(path, source, reason string) {
		path = strings.TrimSpace(path)
		if path == "" {
			return
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		if seen[path] {
			return
		}
		seen[path] = true
		hint := CrawlHint{Path: path, Source: source, Reason: reason}
		if parsed != nil {
			ref := *parsed
			ref.Path = path
			ref.RawQuery = ""
			ref.Fragment = ""
			hint.URL = ref.String()
		}
		hints = append(hints, hint)
	}
	for _, entry := range commonCrawlPaths {
		add(entry.path, entry.source, entry.reason)
	}
	sortedSeeds := uniqueSorted(seeds)
	for _, seed := range sortedSeeds {
		add(seed, "seed", "caller supplied path")
	}
	return hints
}

// JSEndpoints holds paths and absolute URLs extracted from JavaScript source.
type JSEndpoints struct {
	Paths []string `json:"paths,omitempty"`
	URLs  []string `json:"urls,omitempty"`
}

var (
	jsQuotedPathRe = regexp.MustCompile(`["'\x60](/[A-Za-z0-9._~%{}:?@+=&/-]+)["'\x60]`)
	jsURLRe        = regexp.MustCompile(`https?://[^\s"'\x60<>()\\]+`)
	staticAssetRe  = regexp.MustCompile(`(?i)\.(js|mjs|cjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|webp|avif|mp4|pdf)$`)
)

// ExtractEndpointsFromJS extracts quoted root paths and absolute URLs from
// JavaScript source, filtering static asset paths.
func ExtractEndpointsFromJS(js string) JSEndpoints {
	paths := map[string]bool{}
	urls := map[string]bool{}
	for _, match := range jsQuotedPathRe.FindAllStringSubmatch(js, -1) {
		value := strings.TrimSpace(match[1])
		if len(value) < 2 || strings.HasPrefix(value, "//") || staticAssetRe.MatchString(value) {
			continue
		}
		paths[value] = true
	}
	for _, raw := range jsURLRe.FindAllString(js, -1) {
		raw = strings.TrimRight(raw, ".,;:")
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue
		}
		if staticAssetRe.MatchString(u.Path) {
			continue
		}
		urls[u.String()] = true
	}
	out := JSEndpoints{}
	for path := range paths {
		out.Paths = append(out.Paths, path)
	}
	for u := range urls {
		out.URLs = append(out.URLs, u)
	}
	sort.Strings(out.Paths)
	sort.Strings(out.URLs)
	return out
}

var htmlLinkRe = regexp.MustCompile(`(?i)(?:href|action|src)\s*=\s*["']([^"'#]+)["']`)

// ExtractLinksFromHTML extracts resolved http(s) links, form actions and
// script sources from HTML.
func ExtractLinksFromHTML(html, baseURL string) []string {
	base, _ := url.Parse(strings.TrimSpace(baseURL))
	seen := map[string]bool{}
	var out []string
	for _, match := range htmlLinkRe.FindAllStringSubmatch(html, -1) {
		raw := strings.TrimSpace(match[1])
		if raw == "" || strings.HasPrefix(strings.ToLower(raw), "javascript:") || strings.HasPrefix(strings.ToLower(raw), "mailto:") {
			continue
		}
		ref, err := url.Parse(raw)
		if err != nil {
			continue
		}
		var resolved *url.URL
		if base != nil {
			resolved = base.ResolveReference(ref)
		} else {
			resolved = ref
		}
		if resolved.Scheme != "http" && resolved.Scheme != "https" || resolved.Host == "" {
			continue
		}
		resolved.Fragment = ""
		value := resolved.String()
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

// -----------------------------------------------------------------------------
// Playbooks
// -----------------------------------------------------------------------------

// WebPlaybooks returns deterministic testing descriptors for web APIs.
func WebPlaybooks() []Playbook {
	return []Playbook{
		{
			Name: "auth", Category: "authentication", WorkerType: "web",
			Objective:     "Test authentication mechanisms (login, JWT/session tokens, API keys, password reset, MFA and OAuth flows) for bypass, weakness or replay.",
			ProofCriteria: "Show a concrete request/response pair that authenticates without valid credentials, escalates via a forged/replayed token, or bypasses an auth gate; include the protected resource response.",
			Steps: []string{
				"Map login/token/refresh/logout endpoints and credential fields.",
				"Compare responses for valid, invalid, missing and malformed credentials.",
				"Test token signature, expiry, algorithm and claim handling where tokens are exposed.",
				"Verify whichever finding with a clean replay from a fresh session.",
			},
		},
		{
			Name: "session", Category: "session", WorkerType: "web",
			Objective:     "Test session and cookie handling: cookie flags, fixation, rotation, logout invalidation, concurrent sessions and CSRF protections.",
			ProofCriteria: "Demonstrate a session that remains valid after logout, a fixated cookie that becomes authenticated, or a state-changing request accepted cross-site without a valid CSRF token.",
			Steps: []string{
				"Inspect Set-Cookie attributes (Secure, HttpOnly, SameSite, Domain, Path).",
				"Replay cookies before/after login and logout.",
				"Test CSRF on state-changing endpoints with and without Origin/Referer.",
				"Check token rotation and session invalidation on privilege change.",
			},
		},
		{
			Name: "idor", Category: "authorization", WorkerType: "web",
			Objective:     "Test broken object-level and function-level authorization by accessing identifiers and operations across roles and tenants.",
			ProofCriteria: "Show a low-privilege or cross-tenant identity reading or mutating another identity's object, with the request, response and comparison to the owner's view.",
			Steps: []string{
				"Enumerate object identifiers from list/detail endpoints and path parameters.",
				"Replay requests as anonymous, second user and admin roles.",
				"Try method/verb swapping, nested routes and bulk/export endpoints.",
				"Compare object contents to prove cross-owner data access.",
			},
		},
		{
			Name: "race", Category: "concurrency", WorkerType: "web",
			Objective:     "Test race conditions on single-use or bounded resources (coupons, balances, invites, votes, quotas, account creation).",
			ProofCriteria: "Show N concurrent requests producing more than one success or an inconsistent state (double spend, duplicate redemption, limit bypass) with raw response evidence.",
			Steps: []string{
				"Identify state-changing endpoints with limits or one-time semantics.",
				"Send synchronized concurrent requests with the same identity and token.",
				"Repeat with different identities/keys to detect cross-account races.",
				"Confirm the server state reflects the anomalous outcome.",
			},
		},
		{
			Name: "injection", Category: "injection", WorkerType: "web",
			Objective:     "Test injection bugs across query, body, headers, cookies and path segments (SQL/NoSQL/ORM, command, template/SSTI, LDAP, XXE, deserialization).",
			ProofCriteria: "Show a payload that changes server-side evaluation or returns data beyond intent, with a baseline and an injected response/time/callback correlation.",
			Steps: []string{
				"Establish baseline responses and error/time signatures.",
				"Probe each parameter class with detection payloads for the stack in use.",
				"Escalate to extraction or execution with a minimal proof payload.",
				"Record exact payload, location and observed effect.",
			},
		},
		{
			Name: "ssrf", Category: "ssrf", WorkerType: "web",
			Objective:     "Test server-side request forgery through URL, webhook, import, image and preview parameters, including redirects and DNS/rebinding.",
			ProofCriteria: "Show a server-initiated request to a controlled or internal address (metadata service, internal API, unique callback) with response/echo or timing evidence.",
			Steps: []string{
				"Find parameters accepting URLs, hosts, files or webhook targets.",
				"Use a unique listener/callback to confirm server-side fetch.",
				"Probe loopback, link-local metadata and internal-only hostnames via redirects.",
				"Demonstrate data readback or access to an internal-only endpoint.",
			},
		},
		{
			Name: "browser-flow", Category: "browser", WorkerType: "web",
			Objective:     "Exercise multi-step browser flows (signup, checkout, OAuth, account linking, uploads) and client-side controls: CSRF, CORS, postMessage, DOM/stored XSS and open redirects.",
			ProofCriteria: "Show a reproducible browser flow where a security control (origin check, token scope, escaping, redirect allowlist) fails, with screen/request evidence.",
			Steps: []string{
				"Record the happy-path flow with all requests and redirects.",
				"Replay with modified origins, redirect_uri, postMessage targets and HTML payloads.",
				"Verify script execution or cross-origin data access in a real browser context.",
				"Capture final URL, DOM state and network trace.",
			},
		},
	}
}

// -----------------------------------------------------------------------------
// Web API surface
// -----------------------------------------------------------------------------

// WebAPI plans web/REST/GraphQL/SOAP/gRPC API testing.
type WebAPI struct{}

// NewWebAPI returns the web-api surface.
func NewWebAPI() *WebAPI { return &WebAPI{} }

// Name implements Surface.
func (*WebAPI) Name() string { return "web-api" }

// Plan builds deterministic web API plan items from targets and local specs.
func (w *WebAPI) Plan(ctx context.Context, input Input) ([]PlanItem, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	targets := collectTargets(input)
	specs, err := loadOpenAPISpecs(input)
	if err != nil {
		return nil, err
	}
	items := make([]PlanItem, 0)
	headers := cloneHeaders(input.Headers)

	for _, target := range targets {
		items = append(items, newItem(
			"Map REST API surface for "+target,
			"web",
			fmt.Sprintf("Discover reachable routes, methods, parameters, authentication requirements and content types for %s using crawl hints, JS analysis and unauth probes.", target),
			"Record the observed route inventory (method, path, status, content-type, auth behavior) and identify concrete state-changing and object-reference endpoints.",
			map[string]any{
				"target":      target,
				"crawl_hints": RESTCrawlHints(target),
				"headers":     headers,
				"surface":     "web-api",
			},
		))
	}

	for _, spec := range specs {
		baseServers := spec.Servers
		if len(baseServers) == 0 && len(targets) > 0 {
			baseServers = targets
		}
		specName := spec.Title
		if specName == "" {
			specName = "openapi"
		}
		for _, ep := range spec.Endpoints {
			epURL := ""
			if len(baseServers) > 0 && baseServers[0] != "" && strings.HasPrefix(baseServers[0], "http") {
				epURL = joinURL(baseServers[0], ep.Path)
			}
			pathParams := make([]string, 0)
			for _, p := range ep.Parameters {
				if p.In == "path" {
					pathParams = append(pathParams, p.Name)
				}
			}
			inputs := map[string]any{
				"surface":         "web-api",
				"spec":            specName,
				"method":          ep.Method,
				"path":            ep.Path,
				"url":             epURL,
				"servers":         spec.Servers,
				"parameters":      ep.Parameters,
				"operation_id":    ep.OperationID,
				"tags":            ep.Tags,
				"security":        ep.Security,
				"auth_required":   ep.Security,
				"path_parameters": pathParams,
				"idor_candidate":  len(pathParams) > 0,
				"headers":         headers,
			}
			title := fmt.Sprintf("%s %s", ep.Method, ep.Path)
			if ep.Summary != "" {
				title += " - " + ep.Summary
			}
			objective := fmt.Sprintf("Exercise %s %s from %s: validate auth/authorization, input handling, object references and state changes.", ep.Method, ep.Path, specName)
			proof := "Record request/response with status, headers and body; prove any deviation from expected authorization or input validation with a replayable request."
			if len(pathParams) > 0 {
				proof = "Include a cross-identity replay for path identifiers (" + strings.Join(pathParams, ", ") + ") and record the owner baseline versus unauthorized response."
			}
			items = append(items, newItem(title, "web", objective, proof, inputs))
		}
	}

	// GraphQL detection.
	graphqlTargets := graphQLTargets(input, targets)
	for _, endpoint := range graphqlTargets {
		req, err := BuildGraphQLIntrospectionRequest(endpoint)
		if err != nil {
			return nil, err
		}
		items = append(items, newItem(
			"Introspect GraphQL schema at "+endpoint,
			"web",
			fmt.Sprintf("Send an introspection query to %s and map queries, mutations, subscriptions, arguments and field authorization.", endpoint),
			"Capture the introspection response (or document why introspection is disabled) and produce a schema/operation inventory with candidate authz and injection probes.",
			map[string]any{
				"surface":         "web-api",
				"endpoint":        endpoint,
				"method":          req.Method,
				"headers":         req.Headers,
				"query":           GraphQLIntrospectionQuery,
				"body":            string(req.Body),
				"request_headers": headers,
			},
		))
	}

	// WSDL/SOAP detection.
	wsdlRefs := wsdlTargets(input, targets)
	for _, ref := range wsdlRefs {
		inputs := map[string]any{
			"surface":  "web-api",
			"url":      ref.URL,
			"base_url": ref.BaseURL,
			"service":  ref.Service,
			"is_wsdl":  ref.IsWSDL,
			"headers":  headers,
		}
		if raw, ok := input.Param("wsdl_document"); ok {
			if text, ok := raw.(string); ok && strings.TrimSpace(text) != "" {
				if service, err := ParseWSDL([]byte(text)); err == nil {
					inputs["wsdl"] = service
				}
			}
		}
		if docRef, ok := input.Param("wsdl_ref"); ok {
			inputs["wsdl_ref"] = docRef
		}
		items = append(items, newItem(
			"Analyze SOAP/WSDL service at "+ref.URL,
			"web",
			"Retrieve or parse the WSDL, enumerate services/ports/operations and test SOAP actions for auth bypass, XML injection/XXE, WS-Security and IDOR.",
			"Document the service/operation inventory and a replayable SOAP envelope proving any unexpected data access or parser behavior.",
			inputs,
		))
	}

	// gRPC capability detection and optional plan item.
	grpcRequested := input.BoolParam("grpc") || strings.HasPrefix(strings.ToLower(input.Target), "grpc://") || strings.HasPrefix(strings.ToLower(input.Target), "grpcs://")
	if !grpcRequested {
		for _, t := range targets {
			if strings.Contains(t, ":50051") || strings.Contains(t, "grpc") {
				grpcRequested = true
				break
			}
		}
	}
	if grpcRequested {
		capability := DetectCapability("grpcurl")
		items = append(items, newItem(
			"Enumerate and probe gRPC services",
			"web",
			fmt.Sprintf("Use grpcurl-style reflection/list and call probes against %s, then test method authz, metadata handling and message edge cases.", input.Target),
			"Record service/method descriptors and a replayable gRPC call showing any authz or input handling weakness; include tool availability.",
			map[string]any{
				"surface":      "web-api",
				"target":       input.Target,
				"grpcurl":      capability,
				"capabilities": map[string]Capability{"grpcurl": capability},
				"headers":      headers,
			},
		))
	}

	if len(targets) == 0 && len(specs) == 0 && len(graphqlTargets) == 0 && len(wsdlRefs) == 0 && !grpcRequested {
		// Still expose playbook descriptors with empty target context.
		if err := ctxErr(ctx); err != nil {
			return nil, err
		}
	}

	base := map[string]any{
		"surface": "web-api",
		"target":  input.Target,
		"targets": targets,
		"headers": headers,
	}
	for _, playbook := range WebPlaybooks() {
		items = append(items, playbook.PlanItem(base))
	}
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	return items, nil
}

func collectTargets(input Input) []string {
	values := make([]string, 0, 1+len(input.URLs))
	if strings.TrimSpace(input.Target) != "" {
		values = append(values, strings.TrimSpace(input.Target))
	}
	for _, u := range input.URLs {
		if s := strings.TrimSpace(u); s != "" {
			values = append(values, s)
		}
	}
	return uniqueSorted(values)
}

func loadOpenAPISpecs(input Input) ([]*OpenAPIDoc, error) {
	type rawSpec struct {
		source string
		data   []byte
	}
	var rawSpecs []rawSpec
	paths := append([]string(nil), input.Paths...)
	for _, path := range paths {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		lower := strings.ToLower(path)
		if !(strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml")) {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("openapi: read %s: %w", path, err)
		}
		rawSpecs = append(rawSpecs, rawSpec{source: path, data: data})
	}
	for _, key := range []string{"openapi", "openapi_spec", "swagger"} {
		if v, ok := input.Param(key); ok {
			switch typed := v.(type) {
			case string:
				if strings.TrimSpace(typed) != "" {
					rawSpecs = append(rawSpecs, rawSpec{source: key, data: []byte(typed)})
				}
			case []byte:
				rawSpecs = append(rawSpecs, rawSpec{source: key, data: typed})
			}
		}
	}
	if len(rawSpecs) == 0 {
		return nil, nil
	}
	specs := make([]*OpenAPIDoc, 0, len(rawSpecs))
	for _, raw := range rawSpecs {
		doc, err := ParseOpenAPI(raw.data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", raw.source, err)
		}
		docCopy := *doc
		docCopy.Title = strings.TrimSpace(docCopy.Title)
		// Track source without changing public struct shape.
		if docCopy.Title == "" {
			docCopy.Title = filepath.Base(raw.source)
		}
		specs = append(specs, &docCopy)
	}
	return specs, nil
}

func graphQLTargets(input Input, targets []string) []string {
	var out []string
	if input.BoolParam("graphql") {
		if t := input.StringParam("graphql_endpoint"); t != "" {
			out = append(out, t)
		} else {
			out = append(out, targets...)
		}
	}
	if t := input.StringParam("graphql_endpoint"); t != "" {
		out = append(out, t)
	}
	for _, target := range targets {
		lower := strings.ToLower(target)
		if strings.Contains(lower, "graphql") || strings.HasSuffix(strings.TrimRight(lower, "/"), "/gql") {
			out = append(out, target)
		}
	}
	for _, key := range []string{"graphql_urls", "graphql_targets"} {
		if v, ok := input.Param(key); ok {
			switch typed := v.(type) {
			case []string:
				out = append(out, typed...)
			case []any:
				for _, entry := range typed {
					if s, ok := entry.(string); ok {
						out = append(out, s)
					}
				}
			}
		}
	}
	return uniqueSorted(out)
}

func wsdlTargets(input Input, targets []string) []*WSDLRef {
	var raw []string
	if input.BoolParam("wsdl") {
		raw = append(raw, targets...)
	}
	if t := input.StringParam("wsdl_url"); t != "" {
		raw = append(raw, t)
	}
	for _, target := range targets {
		lower := strings.ToLower(target)
		if strings.Contains(lower, "?wsdl") || strings.HasSuffix(lower, ".wsdl") || strings.HasSuffix(lower, ".asmx") {
			raw = append(raw, target)
		}
	}
	raw = uniqueSorted(raw)
	var out []*WSDLRef
	for _, value := range raw {
		ref, err := ParseWSDLURL(value)
		if err != nil {
			continue
		}
		if !ref.IsWSDL && !input.BoolParam("wsdl") {
			continue
		}
		out = append(out, ref)
	}
	return out
}

func joinURL(base, path string) string {
	base = strings.TrimRight(base, "/")
	if path == "" {
		return base
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return base + path
}
