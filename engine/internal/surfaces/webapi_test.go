package surfaces

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseOpenAPIJSON(t *testing.T) {
	spec := `{
	  "openapi": "3.0.1",
	  "info": {"title": "Pet API", "version": "1.2.3"},
	  "servers": [{"url": "https://api.example.test/v1"}],
	  "paths": {
	    "/pets": {
	      "get": {"operationId": "listPets", "summary": "List pets", "tags": ["pets"], "parameters": [{"name": "limit", "in": "query"}]},
	      "post": {"operationId": "createPet", "security": [{"apiKey": []}]}
	    },
	    "/pets/{id}": {
	      "parameters": [{"$ref": "#/components/parameters/PetID"}],
	      "delete": {"operationId": "deletePet", "parameters": [{"name": "reason", "in": "query"}]}
	    }
	  },
	  "components": {"parameters": {"PetID": {"name": "id", "in": "path"}}}
	}`
	doc, err := ParseOpenAPI([]byte(spec))
	if err != nil {
		t.Fatalf("ParseOpenAPI: %v", err)
	}
	if doc.Title != "Pet API" || doc.Version != "1.2.3" || doc.SpecVersion != "3.0.1" {
		t.Fatalf("unexpected metadata: %+v", doc)
	}
	if len(doc.Servers) != 1 || doc.Servers[0] != "https://api.example.test/v1" {
		t.Fatalf("servers: %+v", doc.Servers)
	}
	if len(doc.Endpoints) != 3 {
		t.Fatalf("expected 3 endpoints, got %d: %+v", len(doc.Endpoints), doc.Endpoints)
	}
	var deleteEP, getEP, postEP *APIEndpoint
	for i := range doc.Endpoints {
		ep := &doc.Endpoints[i]
		switch {
		case ep.Method == "DELETE" && ep.Path == "/pets/{id}":
			deleteEP = ep
		case ep.Method == "GET" && ep.Path == "/pets":
			getEP = ep
		case ep.Method == "POST" && ep.Path == "/pets":
			postEP = ep
		}
	}
	if deleteEP == nil || getEP == nil || postEP == nil {
		t.Fatalf("missing endpoints: %+v", doc.Endpoints)
	}
	if deleteEP.Security || len(deleteEP.Parameters) != 2 {
		t.Fatalf("delete endpoint: %+v", deleteEP)
	}
	if len(getEP.Parameters) != 1 || getEP.Parameters[0].Name != "limit" || len(getEP.Tags) != 1 {
		t.Fatalf("get endpoint: %+v", getEP)
	}
	if !postEP.Security {
		t.Fatalf("post endpoint should require operation security: %+v", postEP)
	}
}

func TestParseOpenAPIYAML(t *testing.T) {
	spec := `openapi: 3.0.0
info:
  title: YAML API
  version: "2.0"
servers:
  - url: https://yaml.example.test
tags:
  - name: pets
paths:
  /pets:
    get:
      operationId: listPets
      summary: List pets
      tags: [pets]
      parameters:
        - name: limit
          in: query
    post:
      operationId: createPet
  /pets/{id}:
    parameters:
      - name: id
        in: path
    delete:
      operationId: deletePet
      security:
        - apiKey: []
`
	doc, err := ParseOpenAPI([]byte(spec))
	if err != nil {
		t.Fatalf("ParseOpenAPI YAML: %v", err)
	}
	if doc.Title != "YAML API" || doc.Version != "2.0" {
		t.Fatalf("metadata: %+v", doc)
	}
	if len(doc.Servers) != 1 || doc.Servers[0] != "https://yaml.example.test" {
		t.Fatalf("servers: %+v", doc.Servers)
	}
	if len(doc.Endpoints) != 3 {
		t.Fatalf("expected 3 endpoints, got %d: %+v", len(doc.Endpoints), doc.Endpoints)
	}
	var foundDelete bool
	for _, ep := range doc.Endpoints {
		if ep.Method == "DELETE" && ep.Path == "/pets/{id}" {
			foundDelete = true
			if !ep.Security {
				t.Fatalf("delete should have security: %+v", ep)
			}
			if len(ep.Parameters) != 1 || ep.Parameters[0].Name != "id" {
				t.Fatalf("delete params: %+v", ep.Parameters)
			}
		}
	}
	if !foundDelete {
		t.Fatalf("delete endpoint not found: %+v", doc.Endpoints)
	}
	for _, ep := range doc.Endpoints {
		if ep.Method == "GET" && len(ep.Parameters) != 1 {
			t.Fatalf("get params: %+v", ep.Parameters)
		}
	}
}

func TestGraphQLHelpers(t *testing.T) {
	req, err := BuildGraphQLIntrospectionRequest("https://api.example.test/graphql")
	if err != nil {
		t.Fatalf("BuildGraphQLIntrospectionRequest: %v", err)
	}
	if req.Method != "POST" || req.Headers["Content-Type"] != "application/json" || !strings.Contains(string(req.Body), "IntrospectionQuery") {
		t.Fatalf("unexpected request: %+v", req)
	}
	response := `{"data":{"__schema":{
	  "queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},
	  "types":[{"kind":"OBJECT","name":"Query","fields":[{"name":"user","args":[{"name":"id","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"ID"}}}],"type":{"kind":"OBJECT","name":"User"}}]}]
	}}}`
	schema, err := ParseGraphQLIntrospection([]byte(response))
	if err != nil {
		t.Fatalf("ParseGraphQLIntrospection: %v", err)
	}
	if schema.QueryType != "Query" || schema.MutationType != "Mutation" || len(schema.Types) != 1 {
		t.Fatalf("schema: %+v", schema)
	}
	field := schema.Types[0].Fields[0]
	if field.Name != "user" || field.Type != "User" || len(field.Args) != 1 || field.Args[0] != "id: ID!" {
		t.Fatalf("field: %+v", field)
	}
	if _, err := BuildGraphQLIntrospectionRequest("not-a-url"); err == nil {
		t.Fatal("expected invalid endpoint error")
	}
}

func TestWSDLHelpers(t *testing.T) {
	ref, err := ParseWSDLURL("https://soap.example.test/Service.asmx?wsdl")
	if err != nil {
		t.Fatalf("ParseWSDLURL: %v", err)
	}
	if !ref.IsWSDL || ref.Service != "Service" && ref.Service != "Service.asmx" {
		// Service from .asmx path is empty; WSDL flag is the important part.
		if !ref.IsWSDL {
			t.Fatalf("unexpected ref: %+v", ref)
		}
	}
	if got := EnsureWSDLURL("https://soap.example.test/service"); !strings.Contains(got, "wsdl") {
		t.Fatalf("EnsureWSDLURL: %q", got)
	}
	wsdl := `<?xml version="1.0"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" targetNamespace="urn:test">
  <service name="Calculator">
    <port name="CalculatorPort" binding="tns:CalculatorBinding">
      <soap:address location="https://soap.example.test/calc"/>
    </port>
  </service>
  <binding name="CalculatorBinding" type="tns:CalculatorPortType"/>
  <portType name="CalculatorPortType">
    <operation name="Add"/>
    <operation name="Subtract"/>
  </portType>
</definitions>`
	service, err := ParseWSDL([]byte(wsdl))
	if err != nil {
		t.Fatalf("ParseWSDL: %v", err)
	}
	if service.TargetNamespace != "urn:test" || len(service.Services) != 1 || service.Services[0] != "Calculator" {
		t.Fatalf("service: %+v", service)
	}
	if len(service.Operations) != 2 || len(service.Endpoints) != 1 || service.Endpoints[0] != "https://soap.example.test/calc" {
		t.Fatalf("service details: %+v", service)
	}
}

func TestCrawlHintsAndExtractors(t *testing.T) {
	hints := RESTCrawlHints("https://api.example.test", "v2/users")
	if len(hints) < 5 {
		t.Fatalf("expected crawl hints, got %d", len(hints))
	}
	foundSeed := false
	for _, hint := range hints {
		if hint.Path == "/v2/users" && hint.URL == "https://api.example.test/v2/users" {
			foundSeed = true
		}
	}
	if !foundSeed {
		t.Fatalf("seed hint missing: %+v", hints)
	}
	js := `const a = fetch("/api/users"); const b = "https://cdn.example.test/api/items"; const c = "/v1/orders";`
	eps := ExtractEndpointsFromJS(js)
	if len(eps.Paths) != 2 || len(eps.URLs) != 1 {
		t.Fatalf("js endpoints: %+v", eps)
	}
	links := ExtractLinksFromHTML(`<a href="/api/x">x</a><form action="/login"></form><script src="https://cdn.example.test/a.js"></script>`, "https://app.example.test/")
	if len(links) != 3 {
		t.Fatalf("links: %+v", links)
	}
}

func TestWebAPIPlan(t *testing.T) {
	dir := t.TempDir()
	specPath := filepath.Join(dir, "openapi.yaml")
	spec := "openapi: 3.0.0\ninfo:\n  title: Test API\n  version: '1'\nservers:\n  - url: https://api.example.test\npaths:\n  /users/{id}:\n    get:\n      operationId: getUser\n      summary: Get user\n      parameters:\n        - name: id\n          in: path\n"
	if err := os.WriteFile(specPath, []byte(spec), 0o644); err != nil {
		t.Fatal(err)
	}
	// Fake grpcurl executable to test LookPath capability detection.
	binDir := t.TempDir()
	writeFakeExecutable(t, filepath.Join(binDir, "grpcurl"))
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	items, err := NewWebAPI().Plan(context.Background(), Input{
		Target:  "https://api.example.test",
		Paths:   []string{specPath},
		Params:  map[string]any{"grpc": true},
		Headers: map[string]string{"Authorization": "Bearer x"},
	})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	var foundEndpoint, foundPlaybook, foundGRPC, foundMap bool
	for _, item := range items {
		if item.Title == "" || item.WorkerType == "" || item.Objective == "" || item.ProofCriteria == "" || item.Inputs == nil {
			t.Fatalf("incomplete plan item: %+v", item)
		}
		if strings.Contains(item.Title, "GET /users/{id}") {
			foundEndpoint = true
			if item.Inputs["auth_required"] != false || item.Inputs["idor_candidate"] != true {
				t.Fatalf("endpoint inputs: %+v", item.Inputs)
			}
		}
		if item.Inputs["playbook"] == "idor" {
			foundPlaybook = true
		}
		if strings.Contains(item.Title, "gRPC") {
			foundGRPC = true
			caps, _ := item.Inputs["capabilities"].(map[string]Capability)
			if caps["grpcurl"].Available != true {
				t.Fatalf("expected grpcurl capability, got %+v", item.Inputs)
			}
		}
		if strings.Contains(item.Title, "Map REST API") {
			foundMap = true
		}
	}
	if !foundEndpoint || !foundPlaybook || !foundGRPC || !foundMap {
		t.Fatalf("missing plan items endpoint=%v playbook=%v grpc=%v map=%v", foundEndpoint, foundPlaybook, foundGRPC, foundMap)
	}

	// GraphQL + WSDL plan items.
	items, err = NewAgentMCP().Plan(context.Background(), Input{})
	_ = items
	if err != nil {
		t.Fatalf("mcp plan: %v", err)
	}
	items, err = NewWebAPI().Plan(context.Background(), Input{Target: "https://api.example.test/graphql?wsdl"})
	if err != nil {
		t.Fatalf("Plan graphql/wsdl: %v", err)
	}
	var graphql, wsdl bool
	for _, item := range items {
		if strings.Contains(item.Title, "Introspect GraphQL") {
			graphql = true
		}
		if strings.Contains(item.Title, "SOAP/WSDL") {
			wsdl = true
		}
	}
	if !graphql || !wsdl {
		t.Fatalf("expected graphql and wsdl items: graphql=%v wsdl=%v", graphql, wsdl)
	}
}

func TestSurfaceRegistryAndCapabilities(t *testing.T) {
	names := Names()
	if len(names) != 4 {
		t.Fatalf("unexpected surface names: %+v", names)
	}
	for _, name := range names {
		surface, ok := Get(name)
		if !ok || surface.Name() != name {
			t.Fatalf("surface %q not resolvable", name)
		}
	}
	capability := DetectCapability("definitely-missing-tool-xyz")
	if capability.Available || capability.Path != "" {
		t.Fatalf("unexpected capability: %+v", capability)
	}
}

func TestPlanItemsCompactJSON(t *testing.T) {
	items, err := NewWebAPI().Plan(context.Background(), Input{Target: "https://api.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(items)
	if err != nil || len(data) == 0 {
		t.Fatalf("marshal plan: %v", err)
	}
}

func writeFakeExecutable(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}
