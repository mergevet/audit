package graph_test

import (
	"testing"

	"github.com/mergevet/audit/engine/internal/graph"
	"github.com/mergevet/audit/engine/internal/model"
)

func TestAssetGraphUpsertDedupeAndEdges(t *testing.T) {
	g := graph.NewAssetGraph("acme")
	a := graph.UpsertAsset(g, model.AssetRootDomain, "", "acme.test", map[string]any{"source": "scope"})
	if a.ID == "" || a.Program != "acme" {
		t.Fatalf("unexpected asset: %+v", a)
	}
	b := graph.UpsertAsset(g, model.AssetRootDomain, "", "ACME.test/", map[string]any{"note": "again"})
	if b.ID != a.ID {
		t.Fatalf("expected dedupe by type/key, got %s vs %s", a.ID, b.ID)
	}
	if b.Data["note"] != "again" || b.Data["source"] != "scope" {
		t.Fatalf("expected merged data, got %+v", b.Data)
	}
	sub := graph.UpsertAsset(g, model.AssetSubdomain, "", "api.acme.test", nil)
	graph.AddAssetEdge(g, a.ID, sub.ID, "parent_of")
	graph.AddAssetEdge(g, a.ID, sub.ID, "parent_of")
	if len(g.Edges) != 1 {
		t.Fatalf("expected deduped edge, got %d", len(g.Edges))
	}
	if graph.FindAssetByKey(g, graph.AssetKey(model.AssetSubdomain, "api.acme.test")) == nil {
		t.Fatal("expected FindAssetByKey to find subdomain")
	}
}

func TestExplorationGraphAnchorsAndCoverage(t *testing.T) {
	assets := graph.NewAssetGraph("acme")
	root := graph.UpsertAsset(assets, model.AssetRootDomain, "", "acme.test", nil)
	endpoint := graph.UpsertAsset(assets, model.AssetEndpoint, "", "https://acme.test/login", nil)

	exp := graph.NewExplorationGraph("task-1", "acme")
	goal := graph.AddNode(exp, model.NodeGoal, "Find auth bugs", map[string]any{"status": "open"})
	intent := graph.AddNode(exp, model.NodeIntent, "Test login", map[string]any{
		"status": model.StatusPending, "worker_type": "web",
	})
	graph.AddEdge(exp, goal.ID, intent.ID, model.EdgeSpawns)
	graph.AddAnchor(exp, intent.ID, endpoint.ID, "anonymous")
	graph.AddAnchor(exp, intent.ID, endpoint.ID, "anonymous")

	finding := &model.Finding{ID: "finding-1", Title: "Auth bypass", Severity: "high", Status: model.StatusDraft}
	graph.RecordFindingNode(exp, finding)
	graph.AddAnchor(exp, finding.ID, endpoint.ID, "anonymous")
	graph.AddEdge(exp, intent.ID, finding.ID, model.EdgeYields)

	summary := graph.Coverage(assets, exp)
	if summary.AssetCountsByType[model.AssetRootDomain] != 1 {
		t.Fatalf("bad asset counts: %+v", summary.AssetCountsByType)
	}
	if summary.UntestedAssets != 1 {
		t.Fatalf("expected 1 untested asset (root), got %d", summary.UntestedAssets)
	}
	if summary.FindingCount != 1 || summary.VerifiedFindings != 0 {
		t.Fatalf("bad finding counts: %+v", summary)
	}
	if len(exp.Anchors) != 2 {
		t.Fatalf("expected deduped anchors (2), got %d", len(exp.Anchors))
	}

	overview := graph.Overview(assets, exp)
	if overview.NodeCounts[model.NodeGoal] != 1 || overview.PendingIntents != 1 {
		t.Fatalf("unexpected overview: %+v", overview)
	}
	if len(overview.Findings) != 1 || overview.Findings[0].Title != "Auth bypass" {
		t.Fatalf("expected finding in overview, got %+v", overview.Findings)
	}

	node, edges, anchors, ok := graph.NodeDetail(exp, intent.ID)
	if !ok || node == nil || len(edges) != 2 || len(anchors) != 1 {
		t.Fatalf("unexpected node detail: ok=%v edges=%d anchors=%d", ok, len(edges), len(anchors))
	}
	_ = root
}

func TestCoverageWithNilAssets(t *testing.T) {
	exp := graph.NewExplorationGraph("task-2", "acme")
	graph.AddNode(exp, model.NodeGoal, "g", nil)
	summary := graph.Coverage(nil, exp)
	if summary.NodeCountsByType[model.NodeGoal] != 1 {
		t.Fatalf("unexpected coverage: %+v", summary)
	}
}
