package context_test

import (
	stdctx "context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	internalcontext "github.com/mergevet/audit/engine/internal/context"
	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/model"
)

func writeFixture(t *testing.T, dir, rel, content string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCollectEndToEnd(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "src/app.js", `
const API = "https://api.example.test:8443/v1/users";
fetch("/api/orders");
const token = process.env.API_TOKEN;
const awsKey = "AKIAABCDEFGHIJKLMNOP";
const db = "postgres://user:dbpass@db.internal:5432/app";
`)
	writeFixture(t, dir, "Dockerfile", "FROM node:20-alpine\nEXPOSE 3000\nENV DB_PASSWORD=docker-secret\n")
	writeFixture(t, dir, "docker-compose.yml", `services:
  web:
    image: myorg/web:1.2.3
    ports:
      - "8080:80"
    environment:
      API_KEY: compose-secret
      DATABASE_URL: postgres://user:compose-dbpass@db:5432/app
`)
	writeFixture(t, dir, "k8s.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-deploy
spec:
  template:
    spec:
      containers:
        - name: web
          image: myorg/web:1.2.3
          ports:
            - containerPort: 8081
---
apiVersion: v1
kind: Service
metadata:
  name: web-svc
spec:
  ports:
    - port: 80
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web-ingress
spec:
  rules:
    - host: ingress.example.test
`)
	writeFixture(t, dir, "main.tf", `provider "aws" {}
resource "aws_s3_bucket" "assets" {
  bucket = "example-assets"
}
variable "db_password" {
  default = "tf-secret-value"
}
`)
	writeFixture(t, dir, ".env", "AWS_REGION=us-east-1\nSTRIPE_SECRET_KEY=env-secret-value\nGOOGLE_CLOUD_PROJECT=proj-1\nAZURE_SUBSCRIPTION_ID=sub-1\nAPI_URL=https://env.example.test/api\n")
	writeFixture(t, dir, ".aws/config", "[default]\nregion = us-west-2\n[profile prod]\nregion = eu-west-1\nrole_arn = arn:aws:iam::123456789012:role/prod\n")
	writeFixture(t, dir, "node_modules/pkg/index.js", `const hidden = "https://ignored.example.test/api";`)
	writeFixture(t, dir, "big.txt", strings.Repeat("x", 2048)+" https://big.example.test/api\n")
	writeFixture(t, dir, "src/logo.bin", string([]byte{0, 1, 2, 3, 4, 5}))
	writeFixture(t, dir, "src/config.json", `{"api_key":"json-secret-123","endpoint":"https://json.example.test/v1"}`)

	ag := graph.NewAssetGraph("acme")
	collected := false
	ctx := stdctx.Background()
	result, err := internalcontext.Collect(ctx, internalcontext.Options{
		Program:      "acme",
		RepoDir:      dir,
		AssetGraph:   ag,
		MaxFileBytes: 1024,
		Runtime: []internalcontext.RuntimeObservation{{
			Service:  "web",
			Endpoint: "https://api.example.test:8443/v1/users",
			Headers: map[string]string{
				"Server":          "nginx/1.25",
				"Authorization":   "Bearer runtime-secret",
				"X-Frame-Options": "SAMEORIGIN",
			},
			Source: "observer",
		}},
		RuntimeCollector: func(ctx stdctx.Context, opts internalcontext.Options) ([]internalcontext.RuntimeObservation, error) {
			collected = true
			return []internalcontext.RuntimeObservation{{
				Service:  "worker",
				Endpoint: "http://worker.internal:9000/health",
				Headers:  map[string]string{"X-Powered-By": "Go"},
			}}, nil
		},
	})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if !collected {
		t.Fatal("RuntimeCollector callback was not invoked")
	}
	if result.Program != "acme" || result.RepoDir == "" {
		t.Fatalf("program/repo: %+v", result)
	}

	// Files and excludes.
	var files []string
	for _, f := range result.Files {
		files = append(files, f.Path)
	}
	if !contains(files, "src/app.js") || !contains(files, "Dockerfile") || !contains(files, "main.tf") {
		t.Fatalf("expected files missing: %+v", files)
	}
	if contains(files, "node_modules/pkg/index.js") {
		t.Fatalf("node_modules should be excluded: %+v", files)
	}
	if contains(files, "big.txt") {
		t.Fatalf("file over MaxFileBytes should be skipped: %+v", files)
	}

	// IaC.
	kinds := map[string]int{}
	for _, iac := range result.IaC {
		kinds[iac.Kind]++
	}
	for _, kind := range []string{"dockerfile", "docker-compose", "kubernetes", "terraform"} {
		if kinds[kind] == 0 {
			t.Fatalf("missing IaC kind %q: %+v", kind, kinds)
		}
	}

	// Cloud providers.
	providers := map[string]bool{}
	for _, cloud := range result.Cloud {
		providers[cloud.Provider] = true
	}
	for _, provider := range []string{"aws", "gcp", "azure"} {
		if !providers[provider] {
			t.Fatalf("missing cloud provider %q: %+v", provider, result.Cloud)
		}
	}

	// Endpoints, hosts, ports.
	var urls []string
	for _, ep := range result.Endpoints {
		if ep.URL != "" {
			urls = append(urls, ep.URL)
		}
	}
	for _, want := range []string{
		"https://api.example.test:8443/v1/users",
		"postgres://db.internal:5432/app",
		"http://worker.internal:9000/health",
		"https://env.example.test/api",
		"https://json.example.test/v1",
	} {
		if !contains(urls, want) {
			t.Fatalf("missing endpoint %q in %+v", want, urls)
		}
	}
	if containsSubstring(urls, "ignored.example.test") || containsSubstring(urls, "big.example.test") {
		t.Fatalf("excluded/oversized file endpoints leaked: %+v", urls)
	}
	if !contains(result.Hosts, "api.example.test") || !contains(result.Hosts, "ingress.example.test") || !contains(result.Hosts, "worker.internal") {
		t.Fatalf("hosts: %+v", result.Hosts)
	}
	for _, port := range []int{80, 443, 3000, 5432, 8080, 8081, 8443, 9000} {
		if !containsInt(result.Ports, port) {
			t.Fatalf("missing port %d in %+v", port, result.Ports)
		}
	}

	// Secrets must be referenced but never exposed raw.
	if len(result.Secrets) == 0 {
		t.Fatal("expected secret references")
	}
	secretNames := map[string]bool{}
	for _, secret := range result.Secrets {
		secretNames[secret.Name] = true
	}
	for _, name := range []string{"DB_PASSWORD", "API_KEY", "API_TOKEN", "STRIPE_SECRET_KEY", "db_password"} {
		if !secretNames[name] {
			t.Fatalf("missing secret ref %q: %+v", name, secretNames)
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"docker-secret", "compose-secret", "env-secret-value", "tf-secret-value", "dbpass", "runtime-secret", "json-secret-123", "Bearer runtime-secret"} {
		if strings.Contains(string(encoded), raw) {
			t.Fatalf("raw secret %q leaked in context JSON", raw)
		}
	}

	// Runtime observations and redacted headers.
	if len(result.Runtime) != 2 {
		t.Fatalf("runtime observations: %d %+v", len(result.Runtime), result.Runtime)
	}
	if got := result.Runtime[0].Headers["authorization"]; got != "***" {
		t.Fatalf("authorization header not redacted: %+v", result.Runtime[0].Headers)
	}

	// Lookup across facts.
	if facts := result.Lookup("api.example.test"); len(facts) == 0 {
		t.Fatalf("Lookup endpoint failed: %+v", result.Facts)
	}
	if facts := result.LookupKind("runtime_header", "samesite"); len(facts) != 0 {
		_ = facts
	}
	if facts := result.LookupKind("runtime_header", "sameorigin"); len(facts) == 0 || facts[0].Key != "x-frame-options" {
		t.Fatalf("LookupKind header failed: %+v", facts)
	}
	if facts := result.Lookup("aws_s3_bucket"); len(facts) == 0 {
		t.Fatalf("Lookup cloud resource failed: %+v", result.Facts)
	}
	if facts := result.Lookup("nonexistent-query-xyz"); len(facts) != 0 {
		t.Fatalf("unexpected lookup results: %+v", facts)
	}

	// Asset graph links: repo -> runtime_service -> endpoint/cloud_resource.
	repoID := ""
	for _, asset := range ag.Assets {
		if asset.Type == model.AssetRepo {
			repoID = asset.ID
		}
	}
	if repoID == "" {
		t.Fatal("repo asset missing")
	}
	hasEdge := func(fromType, toType, edgeType string) bool {
		for _, edge := range ag.Edges {
			if edge.Type != edgeType {
				continue
			}
			from := ag.Assets[edge.From]
			to := ag.Assets[edge.To]
			if from != nil && to != nil && from.Type == fromType && to.Type == toType {
				return true
			}
		}
		return false
	}
	if !hasEdge(model.AssetRepo, model.AssetRuntimeService, "exposes") {
		t.Fatalf("missing repo -> runtime_service edge: %+v", ag.Edges)
	}
	if !hasEdge(model.AssetRuntimeService, model.AssetEndpoint, "exposes") {
		t.Fatalf("missing runtime_service -> endpoint edge: %+v", ag.Edges)
	}
	if !hasEdge(model.AssetRuntimeService, model.AssetCloudResource, "uses") {
		t.Fatalf("missing runtime_service -> cloud_resource edge: %+v", ag.Edges)
	}
	if !hasEdge(model.AssetRepo, model.AssetCloudResource, "configures") {
		t.Fatalf("missing repo -> cloud_resource edge: %+v", ag.Edges)
	}
	if !hasEdge(model.AssetRepo, model.AssetEndpoint, "defines") {
		t.Fatalf("missing repo -> endpoint edge: %+v", ag.Edges)
	}
	var endpointAssetFound bool
	for _, asset := range ag.Assets {
		if asset.Type == model.AssetEndpoint && strings.Contains(asset.Value, "api.example.test") {
			endpointAssetFound = true
		}
	}
	if !endpointAssetFound {
		t.Fatal("endpoint asset not linked")
	}
}

func TestCollectDefaultsAndErrors(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "main.go", "package main\nconst url = \"https://go.example.test/x\"\n")
	result, err := internalcontext.Collect(stdctx.Background(), internalcontext.Options{RepoDir: dir})
	if err != nil {
		t.Fatalf("Collect defaults: %v", err)
	}
	if result.Program != "default" {
		t.Fatalf("default program: %q", result.Program)
	}
	if len(result.Endpoints) == 0 || result.Endpoints[0].Host != "go.example.test" {
		t.Fatalf("endpoint from Go source: %+v", result.Endpoints)
	}
	if _, err := internalcontext.Collect(stdctx.Background(), internalcontext.Options{}); err == nil {
		t.Fatal("expected error for empty RepoDir")
	}
	if _, err := internalcontext.Collect(stdctx.Background(), internalcontext.Options{RepoDir: filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("expected error for missing directory")
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func containsSubstring(values []string, needle string) bool {
	for _, value := range values {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}

func containsInt(values []int, want int) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
