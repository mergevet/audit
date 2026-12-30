// Package context collects repository, infrastructure-as-code, cloud
// configuration and runtime observations into a normalized Context and links
// them into the shared asset graph (repo -> runtime_service -> endpoint /
// cloud_resource).
package context

import (
	stdctx "context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/model"
)

// Defaults for repository walking.
const (
	DefaultMaxFileBytes  int64 = 1 << 20
	DefaultMaxFiles            = 2000
	DefaultMaxTotalBytes int64 = 32 << 20
)

// Options configures Collect.
type Options struct {
	Program string
	RepoDir string
	// AssetGraph is optional. When nil Collect creates a graph for Program.
	AssetGraph *model.AssetGraph
	// Runtime observations may be supplied directly and/or collected by the
	// injectable RuntimeCollector callback.
	Runtime          []RuntimeObservation
	RuntimeCollector func(ctx stdctx.Context, opts Options) ([]RuntimeObservation, error)
	ExcludeDirs      []string
	MaxFileBytes     int64
	MaxFiles         int
	MaxTotalBytes    int64
}

// RuntimeObservation is a runtime endpoint/header observation passed to
// Collect (or returned by RuntimeCollector).
type RuntimeObservation struct {
	Service    string            `json:"service,omitempty"`
	Endpoint   string            `json:"endpoint,omitempty"`
	URL        string            `json:"url,omitempty"`
	Host       string            `json:"host,omitempty"`
	Port       int               `json:"port,omitempty"`
	Method     string            `json:"method,omitempty"`
	Path       string            `json:"path,omitempty"`
	StatusCode int               `json:"status_code,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Source     string            `json:"source,omitempty"`
	Metadata   map[string]any    `json:"metadata,omitempty"`
}

// SourceFile is a normalized repository file record.
type SourceFile struct {
	Path     string `json:"path"`
	Language string `json:"language,omitempty"`
	Kind     string `json:"kind"`
	Size     int64  `json:"size"`
}

// IaCAnalysis is the parsed summary of one IaC file.
type IaCAnalysis struct {
	Path      string      `json:"path"`
	Kind      string      `json:"kind"`
	Images    []string    `json:"images,omitempty"`
	Services  []string    `json:"services,omitempty"`
	Ports     []int       `json:"ports,omitempty"`
	Hosts     []string    `json:"hosts,omitempty"`
	Resources []string    `json:"resources,omitempty"`
	Providers []string    `json:"providers,omitempty"`
	EnvRefs   []string    `json:"env_refs,omitempty"`
	Secrets   []SecretRef `json:"secrets,omitempty"`
}

// CloudResource is a cloud configuration or IaC resource reference.
type CloudResource struct {
	Provider string         `json:"provider"`
	Kind     string         `json:"kind"`
	Name     string         `json:"name"`
	Path     string         `json:"path,omitempty"`
	Value    string         `json:"value,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
}

// SecretRef references a secret without exposing its raw value.
type SecretRef struct {
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Source   string `json:"source"`
	Path     string `json:"path,omitempty"`
	Line     int    `json:"line,omitempty"`
	Value    string `json:"value,omitempty"`
	Redacted bool   `json:"redacted,omitempty"`
}

// Endpoint is a normalized endpoint observation.
type Endpoint struct {
	URL     string `json:"url,omitempty"`
	Path    string `json:"path,omitempty"`
	Method  string `json:"method,omitempty"`
	Host    string `json:"host,omitempty"`
	Port    int    `json:"port,omitempty"`
	Source  string `json:"source"`
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	AssetID string `json:"asset_id,omitempty"`
	Runtime bool   `json:"runtime,omitempty"`
}

// Fact is one searchable normalized fact.
type Fact struct {
	Kind    string         `json:"kind"`
	Key     string         `json:"key"`
	Value   string         `json:"value,omitempty"`
	File    string         `json:"file,omitempty"`
	Line    int            `json:"line,omitempty"`
	AssetID string         `json:"asset_id,omitempty"`
	Data    map[string]any `json:"data,omitempty"`
}

// AssetRef is a compact linked asset summary.
type AssetRef struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Key   string `json:"key"`
	Value string `json:"value,omitempty"`
}

// Context is the normalized result of Collect.
type Context struct {
	Program   string               `json:"program"`
	RepoDir   string               `json:"repo_dir"`
	Files     []SourceFile         `json:"files,omitempty"`
	IaC       []IaCAnalysis        `json:"iac,omitempty"`
	Cloud     []CloudResource      `json:"cloud,omitempty"`
	Runtime   []RuntimeObservation `json:"runtime,omitempty"`
	Endpoints []Endpoint           `json:"endpoints,omitempty"`
	Hosts     []string             `json:"hosts,omitempty"`
	Ports     []int                `json:"ports,omitempty"`
	Secrets   []SecretRef          `json:"secrets,omitempty"`
	Facts     []Fact               `json:"facts,omitempty"`
	Assets    []AssetRef           `json:"assets,omitempty"`
}

// Lookup searches collected facts for all whitespace-separated terms
// (case-insensitive substring match across kind, key, value, file and data).
func (c *Context) Lookup(query string) []Fact {
	return c.LookupKind("", query)
}

// LookupKind is Lookup restricted to one fact kind (empty matches all kinds).
func (c *Context) LookupKind(kind, query string) []Fact {
	if c == nil {
		return nil
	}
	terms := strings.Fields(strings.ToLower(strings.TrimSpace(query)))
	if len(terms) == 0 {
		return nil
	}
	var out []Fact
	for _, fact := range c.Facts {
		if kind != "" && fact.Kind != kind {
			continue
		}
		haystack := strings.ToLower(factSearchText(fact))
		matched := true
		for _, term := range terms {
			if !strings.Contains(haystack, term) {
				matched = false
				break
			}
		}
		if matched {
			out = append(out, fact)
		}
	}
	return out
}

func factSearchText(fact Fact) string {
	var b strings.Builder
	b.WriteString(fact.Kind)
	b.WriteByte(' ')
	b.WriteString(fact.Key)
	b.WriteByte(' ')
	b.WriteString(fact.Value)
	b.WriteByte(' ')
	b.WriteString(fact.File)
	for key, value := range fact.Data {
		b.WriteByte(' ')
		b.WriteString(key)
		b.WriteByte('=')
		b.WriteString(fmt.Sprint(value))
	}
	return b.String()
}

// Collect walks Options.RepoDir, parses source/IaC/cloud files, merges runtime
// observations, links assets into the asset graph and returns a normalized
// Context. It performs no network or cloud API calls.
func Collect(ctx stdctx.Context, opts Options) (*Context, error) {
	if ctx == nil {
		ctx = stdctx.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	repoDir := strings.TrimSpace(opts.RepoDir)
	if repoDir == "" {
		return nil, errors.New("context: RepoDir is required")
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(absRepo)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("context: %s is not a directory", absRepo)
	}
	program := strings.TrimSpace(opts.Program)
	ag := opts.AssetGraph
	if ag == nil {
		if program == "" {
			program = "default"
		}
		ag = graph.NewAssetGraph(program)
	} else if program == "" {
		program = ag.Program
	}
	if program == "" {
		program = "default"
	}

	c := &collector{
		ctx:         ctx,
		opts:        opts,
		program:     program,
		repoDir:     absRepo,
		graph:       ag,
		assets:      map[string]AssetRef{},
		endpointIdx: map[string]int{},
		portSet:     map[int]bool{},
		hostSet:     map[string]bool{},
		secretSet:   map[string]bool{},
		serviceIDs:  map[string]string{},
		services:    map[string]*model.Asset{},
		factSeen:    map[string]bool{},
	}
	c.out = &Context{Program: program, RepoDir: absRepo}

	c.repoAsset = c.upsertAsset(model.AssetRepo, absRepo, map[string]any{"path": absRepo, "program": program})
	c.repoID = c.repoAsset.ID
	c.addFact("repo", "repo", absRepo, "", 0, c.repoID, map[string]any{"program": program})

	if err := c.walk(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var runtime []RuntimeObservation
	runtime = append(runtime, opts.Runtime...)
	if opts.RuntimeCollector != nil {
		collected, err := opts.RuntimeCollector(ctx, opts)
		if err != nil {
			return nil, fmt.Errorf("context: runtime collector: %w", err)
		}
		runtime = append(runtime, collected...)
	}
	c.collectRuntime(runtime)

	c.finalize()
	return c.out, nil
}

type collector struct {
	ctx         stdctx.Context
	opts        Options
	program     string
	repoDir     string
	graph       *model.AssetGraph
	out         *Context
	repoAsset   *model.Asset
	repoID      string
	assets      map[string]AssetRef
	endpointIdx map[string]int
	portSet     map[int]bool
	hostSet     map[string]bool
	secretSet   map[string]bool
	serviceIDs  map[string]string
	services    map[string]*model.Asset
	factSeen    map[string]bool
	cloudAssets []*model.Asset
	serviceList []*model.Asset
}

func (c *collector) upsertAsset(assetType, value string, data map[string]any) *model.Asset {
	asset := graph.UpsertAsset(c.graph, assetType, "", value, data)
	c.assets[asset.ID] = AssetRef{ID: asset.ID, Type: asset.Type, Key: asset.Key, Value: asset.Value}
	return asset
}

func (c *collector) addFact(kind, key, value, file string, line int, assetID string, data map[string]any) {
	key = strings.TrimSpace(key)
	if key == "" && value == "" {
		return
	}
	dedupe := kind + "\x00" + key + "\x00" + value + "\x00" + file + "\x00" + strconv.Itoa(line)
	if c.factSeen[dedupe] {
		return
	}
	c.factSeen[dedupe] = true
	c.out.Facts = append(c.out.Facts, Fact{
		Kind: kind, Key: key, Value: value, File: file, Line: line, AssetID: assetID, Data: data,
	})
}

func (c *collector) addHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || strings.ContainsAny(host, " /\"'`<>{}[]()$") {
		return ""
	}
	if _, ok := c.hostSet[host]; !ok {
		c.hostSet[host] = true
		assetType := model.AssetSubdomain
		if isIPAddress(host) {
			assetType = model.AssetIP
		}
		asset := c.upsertAsset(assetType, host, map[string]any{"source": "context"})
		c.addFact("host", host, host, "", 0, asset.ID, nil)
	}
	if ref, ok := c.findHostAsset(host); ok {
		return ref.ID
	}
	return ""
}

func (c *collector) findHostAsset(host string) (AssetRef, bool) {
	want := graph.AssetKey(model.AssetSubdomain, host)
	for _, ref := range c.assets {
		if ref.Key == want {
			return ref, true
		}
	}
	want = graph.AssetKey(model.AssetIP, host)
	for _, ref := range c.assets {
		if ref.Key == want {
			return ref, true
		}
	}
	return AssetRef{}, false
}

func (c *collector) addPort(port int) {
	if port <= 0 || port > 65535 {
		return
	}
	if c.portSet[port] {
		return
	}
	c.portSet[port] = true
	c.addFact("port", strconv.Itoa(port), strconv.Itoa(port), "", 0, "", nil)
}

func (c *collector) addEndpoint(ep Endpoint, serviceID string) *model.Asset {
	canonical := canonicalEndpointKey(ep)
	if canonical == "" {
		return nil
	}
	if idx, ok := c.endpointIdx[canonical]; ok {
		existing := &c.out.Endpoints[idx]
		if existing.AssetID != "" && ep.Runtime {
			if serviceID != "" {
				graph.AddAssetEdge(c.graph, serviceID, existing.AssetID, "exposes")
			}
			c.addFact("endpoint", ep.Source, firstNonEmpty(ep.URL, ep.Path), ep.File, ep.Line, existing.AssetID, map[string]any{"source": ep.Source})
		}
		return nil
	}
	data := map[string]any{"source": ep.Source}
	if ep.File != "" {
		data["file"] = ep.File
	}
	if ep.Method != "" {
		data["method"] = ep.Method
	}
	value := firstNonEmpty(ep.URL, ep.Path)
	asset := c.upsertAsset(model.AssetEndpoint, value, data)
	ep.AssetID = asset.ID
	c.endpointIdx[canonical] = len(c.out.Endpoints)
	c.out.Endpoints = append(c.out.Endpoints, ep)
	if ep.Host != "" {
		if hostID := c.addHost(ep.Host); hostID != "" {
			graph.AddAssetEdge(c.graph, asset.ID, hostID, "targets")
		}
	}
	if ep.Port > 0 {
		c.addPort(ep.Port)
	}
	if ep.Runtime && serviceID != "" {
		graph.AddAssetEdge(c.graph, serviceID, asset.ID, "exposes")
	} else if !ep.Runtime {
		graph.AddAssetEdge(c.graph, c.repoID, asset.ID, "defines")
	}
	c.addFact("endpoint", ep.Source, value, ep.File, ep.Line, asset.ID, map[string]any{
		"host": ep.Host, "port": ep.Port, "path": ep.Path, "method": ep.Method, "source": ep.Source,
	})
	return asset
}

func canonicalEndpointKey(ep Endpoint) string {
	if ep.URL != "" {
		return "url:" + strings.ToLower(strings.TrimRight(ep.URL, "/"))
	}
	if ep.Path != "" {
		return "path:" + ep.Path
	}
	return ""
}

func (c *collector) addSecret(ref SecretRef) {
	ref.Name = strings.TrimSpace(ref.Name)
	if ref.Name == "" {
		return
	}
	key := ref.Kind + "\x00" + ref.Name + "\x00" + ref.Path + "\x00" + strconv.Itoa(ref.Line)
	if c.secretSet[key] {
		return
	}
	// Also dedupe same name/path/line across different kinds.
	key2 := "*\x00" + strings.ToLower(ref.Name) + "\x00" + ref.Path + "\x00" + strconv.Itoa(ref.Line)
	if c.secretSet[key2] {
		return
	}
	c.secretSet[key] = true
	c.secretSet[key2] = true
	c.out.Secrets = append(c.out.Secrets, ref)
	c.addFact("secret", ref.Name, ref.Value, ref.Path, ref.Line, "", map[string]any{"kind": ref.Kind, "source": ref.Source})
}

func (c *collector) addCloud(res CloudResource) *model.Asset {
	res.Provider = strings.ToLower(strings.TrimSpace(res.Provider))
	res.Kind = strings.TrimSpace(res.Kind)
	res.Name = strings.TrimSpace(res.Name)
	if res.Provider == "" || res.Name == "" {
		return nil
	}
	c.out.Cloud = append(c.out.Cloud, res)
	value := res.Provider + ":" + res.Name
	data := map[string]any{"provider": res.Provider, "kind": res.Kind, "name": res.Name}
	if res.Path != "" {
		data["path"] = res.Path
	}
	for k, v := range res.Data {
		data[k] = v
	}
	asset := c.upsertAsset(model.AssetCloudResource, value, data)
	graph.AddAssetEdge(c.graph, c.repoID, asset.ID, "configures")
	c.cloudAssets = append(c.cloudAssets, asset)
	c.addFact("cloud", res.Provider+"."+res.Name, res.Value, res.Path, 0, asset.ID, res.Data)
	return asset
}

func (c *collector) serviceAsset(obs RuntimeObservation, serviceKey string) *model.Asset {
	if asset, ok := c.services[serviceKey]; ok {
		return asset
	}
	data := map[string]any{"name": serviceKey, "source": "runtime"}
	if obs.Source != "" {
		data["observed_source"] = obs.Source
	}
	asset := c.upsertAsset(model.AssetRuntimeService, serviceKey, data)
	c.services[serviceKey] = asset
	c.serviceIDs[serviceKey] = asset.ID
	c.serviceList = append(c.serviceList, asset)
	graph.AddAssetEdge(c.graph, c.repoID, asset.ID, "exposes")
	return asset
}

func (c *collector) collectRuntime(observations []RuntimeObservation) {
	for i, obs := range observations {
		if err := c.ctx.Err(); err != nil {
			return
		}
		normalized := obs
		normalized.Headers = redactHeaders(obs.Headers)
		endpointRaw := firstNonEmpty(obs.Endpoint, obs.URL)
		host := NormalizeHost(firstNonEmpty(hostFromURL(endpointRaw), obs.Host))
		port := obs.Port
		if port == 0 {
			port = portFromURL(endpointRaw)
		}
		if port == 0 && obs.Port > 0 {
			port = obs.Port
		}
		serviceKey := strings.TrimSpace(obs.Service)
		if serviceKey == "" {
			if host != "" && port > 0 {
				serviceKey = host + ":" + strconv.Itoa(port)
			} else if host != "" {
				serviceKey = host
			} else if endpointRaw != "" {
				serviceKey = endpointRaw
			} else {
				serviceKey = "runtime-service-" + strconv.Itoa(i+1)
			}
		}
		serviceAsset := c.serviceAsset(normalized, serviceKey)
		if len(normalized.Headers) > 0 {
			if serviceAsset.Data == nil {
				serviceAsset.Data = map[string]any{}
			}
			serviceAsset.Data["headers"] = normalized.Headers
		}
		serviceData := map[string]any{"service": serviceKey}
		if endpointRaw != "" {
			serviceData["endpoint"] = endpointRaw
		}
		c.addFact("runtime", serviceKey, firstNonEmpty(endpointRaw, host), "", 0, serviceAsset.ID, serviceData)
		if host != "" {
			c.addHost(host)
		}
		if port > 0 {
			c.addPort(port)
		}

		var epAsset *model.Asset
		if endpointRaw != "" {
			parsed := parseEndpoint(endpointRaw, "runtime", "", 0)
			if parsed != nil {
				parsed.Runtime = true
				parsed.Method = obs.Method
				if parsed.Host == "" {
					parsed.Host = host
				}
				if parsed.Port == 0 {
					parsed.Port = port
				}
				if obs.Path != "" && parsed.Path == "" {
					parsed.Path = obs.Path
				}
				epAsset = c.addEndpoint(*parsed, serviceAsset.ID)
				if epAsset == nil {
					if idx, ok := c.endpointIdx[canonicalEndpointKey(*parsed)]; ok {
						epAsset = &model.Asset{ID: c.out.Endpoints[idx].AssetID}
						if epAsset.ID != "" {
							graph.AddAssetEdge(c.graph, serviceAsset.ID, epAsset.ID, "exposes")
						}
					}
				}
			}
		}

		// Header observations become searchable facts (sensitive values redacted).
		headerKeys := make([]string, 0, len(normalized.Headers))
		for k := range normalized.Headers {
			headerKeys = append(headerKeys, k)
		}
		sort.Strings(headerKeys)
		for _, key := range headerKeys {
			lower := strings.ToLower(key)
			c.addFact("runtime_header", lower, normalized.Headers[key], "", 0, serviceAsset.ID, map[string]any{
				"service": serviceKey, "header": lower, "status_code": obs.StatusCode,
			})
		}

		// Link runtime service to cloud resources referenced in metadata.
		if raw, ok := obs.Metadata["cloud_resource"].(string); ok && strings.TrimSpace(raw) != "" {
			for _, cloudAsset := range c.cloudAssets {
				if cloudAsset.Value == raw || strings.HasSuffix(cloudAsset.Value, ":"+raw) || strings.Contains(cloudAsset.Value, raw) {
					graph.AddAssetEdge(c.graph, serviceAsset.ID, cloudAsset.ID, "uses")
				}
			}
		}
		c.out.Runtime = append(c.out.Runtime, normalized)
	}

	// Ensure repo -> runtime_service -> cloud_resource chain exists when both
	// runtime services and cloud resources were observed/configured.
	for _, serviceAsset := range c.serviceList {
		for _, cloudAsset := range c.cloudAssets {
			graph.AddAssetEdge(c.graph, serviceAsset.ID, cloudAsset.ID, "uses")
		}
	}
}

func (c *collector) finalize() {
	hosts := make([]string, 0, len(c.hostSet))
	for host := range c.hostSet {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	c.out.Hosts = hosts
	ports := make([]int, 0, len(c.portSet))
	for port := range c.portSet {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	c.out.Ports = ports
	assets := make([]AssetRef, 0, len(c.assets))
	for _, ref := range c.assets {
		assets = append(assets, ref)
	}
	sort.Slice(assets, func(i, j int) bool {
		if assets[i].Type != assets[j].Type {
			return assets[i].Type < assets[j].Type
		}
		if assets[i].Key != assets[j].Key {
			return assets[i].Key < assets[j].Key
		}
		return assets[i].ID < assets[j].ID
	})
	c.out.Assets = assets
}

// walk traverses the repository deterministically.
func (c *collector) walk() error {
	excludes := append([]string(nil), defaultExcludeDirs...)
	excludes = append(excludes, c.opts.ExcludeDirs...)
	maxFileBytes := c.opts.MaxFileBytes
	if maxFileBytes <= 0 {
		maxFileBytes = DefaultMaxFileBytes
	}
	maxFiles := c.opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = DefaultMaxFiles
	}
	maxTotalBytes := c.opts.MaxTotalBytes
	if maxTotalBytes <= 0 {
		maxTotalBytes = DefaultMaxTotalBytes
	}
	var processed int
	var totalBytes int64
	err := filepath.WalkDir(c.repoDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := c.ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(c.repoDir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			if isExcludedDir(rel, d.Name(), excludes) {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if isExcludedDir(rel, d.Name(), excludes) {
			return nil
		}
		if processed >= maxFiles || totalBytes >= maxTotalBytes {
			return fs.SkipAll
		}
		processed++
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.Size() > maxFileBytes {
			return nil
		}
		if totalBytes+info.Size() > maxTotalBytes {
			return fs.SkipAll
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		totalBytes += int64(len(data))
		c.processFile(rel, d.Name(), data)
		return nil
	})
	if err != nil && !errors.Is(err, fs.SkipAll) {
		return err
	}
	return nil
}

var defaultExcludeDirs = []string{
	".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build",
	".next", ".nuxt", ".cache", "__pycache__", ".venv", "venv", "target",
	"coverage", ".idea", ".vscode",
}

func isExcludedDir(rel, name string, excludes []string) bool {
	rel = strings.Trim(rel, "/")
	segments := strings.Split(rel, "/")
	for _, exclude := range excludes {
		exclude = strings.Trim(strings.TrimSpace(filepath.ToSlash(exclude)), "/")
		if exclude == "" {
			continue
		}
		if strings.Contains(exclude, "/") {
			if rel == exclude || strings.HasPrefix(rel, exclude+"/") {
				return true
			}
			continue
		}
		for _, segment := range segments {
			if segment == exclude {
				return true
			}
		}
		if name == exclude {
			return true
		}
	}
	return false
}

func (c *collector) processFile(rel, base string, data []byte) {
	if len(data) == 0 {
		return
	}
	binary := !looksTextBytes(data)
	lowerBase := strings.ToLower(base)
	lowerRel := strings.ToLower(rel)
	sourceLang := languageForFile(base)
	isEnv := isEnvFile(lowerBase)
	cloudProvider, cloudKind, isCloud := detectCloudConfigPath(lowerRel, lowerBase)
	iacKind := detectIaCKind(rel, lowerBase, data)

	kind := "config"
	switch {
	case sourceLang != "":
		kind = "source"
	case iacKind != "":
		kind = "iac"
	case isEnv:
		kind = "env"
	case isCloud:
		kind = "cloud_config"
	case binary:
		kind = "binary"
	}
	if !binary || kind == "source" {
		c.out.Files = append(c.out.Files, SourceFile{Path: rel, Language: sourceLang, Kind: kind, Size: int64(len(data))})
	}
	if binary {
		return
	}
	text := string(data)

	// Structured parsing first, then generic endpoint/secret scanning.
	if isEnv {
		c.parseEnvFile(rel, text)
	}
	if isCloud {
		c.parseCloudConfig(rel, cloudProvider, cloudKind, text)
	}
	switch iacKind {
	case "dockerfile":
		c.parseDockerfile(rel, text)
	case "docker-compose":
		c.parseCompose(rel, text)
	case "kubernetes":
		c.parseKubernetes(rel, text)
	case "terraform":
		c.parseTerraform(rel, text)
	}
	c.scanText(rel, kind, text)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func languageForFile(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".go":
		return "Go"
	case ".js", ".mjs", ".cjs":
		return "JavaScript"
	case ".jsx":
		return "JSX"
	case ".ts", ".mts", ".cts":
		return "TypeScript"
	case ".tsx":
		return "TSX"
	case ".py":
		return "Python"
	case ".java":
		return "Java"
	case ".kt", ".kts":
		return "Kotlin"
	case ".rb":
		return "Ruby"
	case ".php":
		return "PHP"
	case ".cs":
		return "C#"
	case ".rs":
		return "Rust"
	case ".swift":
		return "Swift"
	case ".m":
		return "Objective-C"
	case ".scala":
		return "Scala"
	case ".sh", ".bash":
		return "Shell"
	case ".sql":
		return "SQL"
	case ".vue":
		return "Vue"
	case ".svelte":
		return "Svelte"
	case ".dart":
		return "Dart"
	case ".ex", ".exs":
		return "Elixir"
	case ".lua":
		return "Lua"
	case ".pl":
		return "Perl"
	case ".graphql", ".gql":
		return "GraphQL"
	case ".proto":
		return "Protobuf"
	}
	return ""
}

func isEnvFile(lowerBase string) bool {
	return lowerBase == ".env" || strings.HasPrefix(lowerBase, ".env.") || strings.HasSuffix(lowerBase, ".env") || lowerBase == "env" || strings.HasPrefix(lowerBase, "env.")
}

func looksTextBytes(data []byte) bool {
	limit := len(data)
	if limit > 1024 {
		limit = 1024
	}
	for _, b := range data[:limit] {
		if b == 0 {
			return false
		}
	}
	return true
}

func isIPAddress(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		if strings.Contains(host, ":") {
			return true
		}
		return false
	}
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

var _ = time.Now
