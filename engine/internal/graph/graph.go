// Package graph implements the engine's dual-graph model: a shared per-program
// asset graph and a per-task exploration graph linked by anchors.
package graph

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
)

// NewAssetGraph returns an initialized asset graph.
func NewAssetGraph(program string) *model.AssetGraph {
	return &model.AssetGraph{
		Program: program,
		Version: 1,
		Assets:  map[string]*model.Asset{},
	}
}

// NewExplorationGraph returns an initialized exploration graph.
func NewExplorationGraph(taskID, program string) *model.ExplorationGraph {
	return &model.ExplorationGraph{
		TaskID:  taskID,
		Program: program,
		Version: 1,
		Nodes:   map[string]*model.Node{},
	}
}

// AssetKey returns the dedupe key for an asset type/value pair.
func AssetKey(assetType, value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimRight(value, "/")
	return assetType + ":" + value
}

// UpsertAsset finds an existing asset by type/value or creates a new one.
func UpsertAsset(g *model.AssetGraph, assetType, key, value string, data map[string]any) *model.Asset {
	if g.Assets == nil {
		g.Assets = map[string]*model.Asset{}
	}
	if key == "" {
		key = AssetKey(assetType, value)
	}
	now := time.Now().UTC()
	for _, asset := range g.Assets {
		if asset.Type == assetType && asset.Key == key {
			if value != "" {
				asset.Value = value
			}
			if asset.Data == nil {
				asset.Data = map[string]any{}
			}
			for k, v := range data {
				asset.Data[k] = v
			}
			asset.UpdatedAt = now
			g.UpdatedAt = now
			return asset
		}
	}
	asset := &model.Asset{
		ID:        store.NewID("ast"),
		Program:   g.Program,
		Type:      assetType,
		Key:       key,
		Value:     value,
		Data:      cloneMap(data),
		CreatedAt: now,
		UpdatedAt: now,
	}
	g.Assets[asset.ID] = asset
	g.UpdatedAt = now
	return asset
}

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// FindAssetByKey finds an asset by its dedupe key.
func FindAssetByKey(g *model.AssetGraph, key string) *model.Asset {
	if g == nil {
		return nil
	}
	for _, asset := range g.Assets {
		if asset.Key == key {
			return asset
		}
	}
	return nil
}

// AddAssetEdge adds a deduplicated relationship between two assets.
func AddAssetEdge(g *model.AssetGraph, from, to, edgeType string) {
	if g == nil || from == "" || to == "" || from == to {
		return
	}
	for _, edge := range g.Edges {
		if edge.From == from && edge.To == to && edge.Type == edgeType {
			return
		}
	}
	g.Edges = append(g.Edges, model.AssetEdge{From: from, To: to, Type: edgeType, CreatedAt: time.Now().UTC()})
	g.UpdatedAt = time.Now().UTC()
}

// AddNode adds a node with a generated ID.
func AddNode(g *model.ExplorationGraph, nodeType, title string, data map[string]any) *model.Node {
	return AddNodeWithID(g, "", nodeType, title, data)
}

// AddNodeWithID adds a node, using id when provided and not already taken.
func AddNodeWithID(g *model.ExplorationGraph, id, nodeType, title string, data map[string]any) *model.Node {
	if g.Nodes == nil {
		g.Nodes = map[string]*model.Node{}
	}
	if id == "" || g.Nodes[id] != nil {
		id = store.NewID(nodeType)
	}
	now := time.Now().UTC()
	node := &model.Node{ID: id, Type: nodeType, Title: title, Data: cloneMap(data), CreatedAt: now, UpdatedAt: now}
	g.Nodes[id] = node
	g.UpdatedAt = now
	return node
}

// AddEdge adds a deduplicated exploration edge.
func AddEdge(g *model.ExplorationGraph, from, to, edgeType string) {
	if g == nil || from == "" || to == "" || from == to {
		return
	}
	for _, edge := range g.Edges {
		if edge.From == from && edge.To == to && edge.Type == edgeType {
			return
		}
	}
	g.Edges = append(g.Edges, model.Edge{ID: store.NewID("edg"), From: from, To: to, Type: edgeType, CreatedAt: time.Now().UTC()})
	g.UpdatedAt = time.Now().UTC()
}

// AddAnchor links an exploration node to an asset (optionally with a role).
func AddAnchor(g *model.ExplorationGraph, nodeID, assetID, role string) {
	if g == nil || nodeID == "" || assetID == "" {
		return
	}
	for _, anchor := range g.Anchors {
		if anchor.NodeID == nodeID && anchor.AssetID == assetID && anchor.Role == role {
			return
		}
	}
	g.Anchors = append(g.Anchors, model.Anchor{NodeID: nodeID, AssetID: assetID, Role: role, CreatedAt: time.Now().UTC()})
	g.UpdatedAt = time.Now().UTC()
}

// AnchorsForNode returns anchors attached to nodeID.
func AnchorsForNode(g *model.ExplorationGraph, nodeID string) []model.Anchor {
	var out []model.Anchor
	if g == nil {
		return out
	}
	for _, anchor := range g.Anchors {
		if anchor.NodeID == nodeID {
			out = append(out, anchor)
		}
	}
	return out
}

// AssetCoverageCounts returns how many exploration nodes anchor each asset.
func AssetCoverageCounts(exploration *model.ExplorationGraph) map[string]int {
	counts := map[string]int{}
	if exploration == nil {
		return counts
	}
	for _, anchor := range exploration.Anchors {
		counts[anchor.AssetID]++
	}
	return counts
}

// UntestedAssets returns assets in the asset graph that have no anchor in the
// exploration graph.
func UntestedAssets(assets *model.AssetGraph, exploration *model.ExplorationGraph) []*model.Asset {
	counts := AssetCoverageCounts(exploration)
	var out []*model.Asset
	for id, asset := range assets.Assets {
		if counts[id] == 0 {
			out = append(out, asset)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CoverageSummary is a compact coverage view for planners and CLIs.
type CoverageSummary struct {
	AssetCountsByType map[string]int `json:"asset_counts_by_type"`
	NodeCountsByType  map[string]int `json:"node_counts_by_type"`
	UntestedAssets    int            `json:"untested_assets"`
	AnchoredAssets    int            `json:"anchored_assets"`
	FindingCount      int            `json:"finding_count"`
	VerifiedFindings  int            `json:"verified_findings"`
}

// Coverage builds the coverage summary across both graphs.
func Coverage(assets *model.AssetGraph, exploration *model.ExplorationGraph) CoverageSummary {
	summary := CoverageSummary{
		AssetCountsByType: map[string]int{},
		NodeCountsByType:  map[string]int{},
	}
	if assets != nil {
		for _, asset := range assets.Assets {
			summary.AssetCountsByType[asset.Type]++
		}
	}
	if exploration != nil {
		counts := AssetCoverageCounts(exploration)
		if assets != nil {
			for _, asset := range assets.Assets {
				if counts[asset.ID] > 0 {
					summary.AnchoredAssets++
				}
			}
			summary.UntestedAssets = len(UntestedAssets(assets, exploration))
		}
		for _, node := range exploration.Nodes {
			summary.NodeCountsByType[node.Type]++
			if node.Type == model.NodeFinding {
				summary.FindingCount++
				if verified, _ := node.Data["verified"].(bool); verified {
					summary.VerifiedFindings++
				}
			}
		}
	}
	return summary
}

// GraphOverview is a richer planner/CLI overview.
type GraphOverview struct {
	Program        string         `json:"program,omitempty"`
	TaskID         string         `json:"task_id,omitempty"`
	NodeCounts     map[string]int `json:"node_counts"`
	EdgeCounts     map[string]int `json:"edge_counts"`
	AssetCounts    map[string]int `json:"asset_counts"`
	AnchorCount    int            `json:"anchor_count"`
	Findings       []FindingBrief `json:"findings,omitempty"`
	Goals          []NodeBrief    `json:"goals,omitempty"`
	PendingIntents int            `json:"pending_intents"`
}

// FindingBrief is a compact finding summary.
type FindingBrief struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	Severity   string `json:"severity,omitempty"`
	Status     string `json:"status,omitempty"`
	Verified   bool   `json:"verified,omitempty"`
	ProofLevel string `json:"proof_level,omitempty"`
}

// NodeBrief is a compact node summary.
type NodeBrief struct {
	ID     string `json:"id"`
	Title  string `json:"title,omitempty"`
	Status string `json:"status,omitempty"`
}

// Overview builds a compact overview of the exploration graph plus optional
// asset graph.
func Overview(assets *model.AssetGraph, exploration *model.ExplorationGraph) GraphOverview {
	overview := GraphOverview{
		NodeCounts:  map[string]int{},
		EdgeCounts:  map[string]int{},
		AssetCounts: map[string]int{},
	}
	if assets != nil {
		overview.Program = assets.Program
		for _, asset := range assets.Assets {
			overview.AssetCounts[asset.Type]++
		}
	}
	if exploration == nil {
		return overview
	}
	overview.TaskID = exploration.TaskID
	overview.AnchorCount = len(exploration.Anchors)
	for _, edge := range exploration.Edges {
		overview.EdgeCounts[edge.Type]++
	}
	for _, node := range exploration.Nodes {
		overview.NodeCounts[node.Type]++
		switch node.Type {
		case model.NodeFinding:
			f := FindingFromNode(node)
			overview.Findings = append(overview.Findings, FindingBrief{
				ID: f.ID, Title: f.Title, Severity: f.Severity, Status: f.Status,
				Verified: f.Verified, ProofLevel: f.ProofLevel,
			})
		case model.NodeGoal:
			status, _ := node.Data["status"].(string)
			overview.Goals = append(overview.Goals, NodeBrief{ID: node.ID, Title: node.Title, Status: status})
		case model.NodeIntent:
			status, _ := node.Data["status"].(string)
			if status == "" || status == model.StatusPending {
				overview.PendingIntents++
			}
		}
	}
	sort.Slice(overview.Findings, func(i, j int) bool { return overview.Findings[i].ID < overview.Findings[j].ID })
	sort.Slice(overview.Goals, func(i, j int) bool { return overview.Goals[i].ID < overview.Goals[j].ID })
	return overview
}

// NodeDetail returns a node and its adjacent edges and anchors.
func NodeDetail(g *model.ExplorationGraph, id string) (node *model.Node, edges []model.Edge, anchors []model.Anchor, ok bool) {
	if g == nil {
		return nil, nil, nil, false
	}
	node = g.Nodes[id]
	if node == nil {
		return nil, nil, nil, false
	}
	for _, edge := range g.Edges {
		if edge.From == id || edge.To == id {
			edges = append(edges, edge)
		}
	}
	anchors = AnchorsForNode(g, id)
	return node, edges, anchors, true
}

// FindingFromNode converts a finding exploration node back into a Finding.
func FindingFromNode(node *model.Node) *model.Finding {
	finding := &model.Finding{ID: node.ID, Title: node.Title, CreatedAt: node.CreatedAt, UpdatedAt: node.UpdatedAt}
	if node.Data == nil {
		return finding
	}
	finding.Title = stringField(node.Data, "title", node.Title)
	finding.Description = stringField(node.Data, "description", "")
	finding.Severity = stringField(node.Data, "severity", "")
	finding.Category = stringField(node.Data, "category", "")
	finding.CWE = stringField(node.Data, "cwe", "")
	finding.CVSS = stringField(node.Data, "cvss", "")
	finding.AssetID = stringField(node.Data, "asset_id", "")
	finding.Endpoint = stringField(node.Data, "endpoint", "")
	finding.Role = stringField(node.Data, "role", "")
	finding.ReproSteps = stringField(node.Data, "repro_steps", "")
	finding.Impact = stringField(node.Data, "impact", "")
	finding.Remediation = stringField(node.Data, "remediation", "")
	finding.Status = stringField(node.Data, "status", "")
	finding.ProofLevel = stringField(node.Data, "proof_level", "")
	finding.Verified, _ = node.Data["verified"].(bool)
	return finding
}

func stringField(data map[string]any, key, fallback string) string {
	if value, ok := data[key].(string); ok && value != "" {
		return value
	}
	return fallback
}

// RecordFindingNode upserts a finding into the exploration graph.
func RecordFindingNode(g *model.ExplorationGraph, finding *model.Finding) *model.Node {
	if g == nil || finding == nil {
		return nil
	}
	if finding.ID == "" {
		finding.ID = store.NewID("finding")
	}
	now := time.Now().UTC()
	if finding.CreatedAt.IsZero() {
		finding.CreatedAt = now
	}
	finding.UpdatedAt = now
	data := findingToMap(finding)
	if existing := g.Nodes[finding.ID]; existing != nil {
		existing.Type = model.NodeFinding
		existing.Title = finding.Title
		existing.Data = data
		existing.UpdatedAt = now
		g.UpdatedAt = now
		return existing
	}
	return AddNodeWithID(g, finding.ID, model.NodeFinding, finding.Title, data)
}

func findingToMap(finding *model.Finding) map[string]any {
	data := map[string]any{
		"id": finding.ID, "title": finding.Title, "description": finding.Description,
		"severity": finding.Severity, "category": finding.Category, "cwe": finding.CWE,
		"cvss": finding.CVSS, "asset_id": finding.AssetID, "endpoint": finding.Endpoint,
		"role": finding.Role, "repro_steps": finding.ReproSteps, "impact": finding.Impact,
		"remediation": finding.Remediation, "status": finding.Status,
		"proof_level": finding.ProofLevel, "verified": finding.Verified,
	}
	if len(finding.EvidenceIDs) > 0 {
		data["evidence_ids"] = finding.EvidenceIDs
	}
	if finding.Verification != nil {
		data["verification"] = map[string]any{
			"verdict": finding.Verification.Verdict, "proof_level": finding.Verification.ProofLevel,
			"notes": finding.Verification.Notes, "evidence_ids": finding.Verification.EvidenceIDs,
		}
	}
	if finding.Retest != nil {
		data["retest"] = map[string]any{"status": finding.Retest.Status, "notes": finding.Retest.Notes}
	}
	return data
}

// Describe returns a human-readable summary of the overview.
func Describe(o GraphOverview) string {
	var b strings.Builder
	fmt.Fprintf(&b, "assets=%d nodes=%d anchors=%d pending_intents=%d findings=%d\n",
		sumMap(o.AssetCounts), sumMap(o.NodeCounts), o.AnchorCount, o.PendingIntents, len(o.Findings))
	for _, finding := range o.Findings {
		fmt.Fprintf(&b, "  finding %s [%s] verified=%v %s\n", finding.ID, finding.Severity, finding.Verified, finding.Title)
	}
	return b.String()
}

func sumMap(m map[string]int) int {
	total := 0
	for _, v := range m {
		total += v
	}
	return total
}
