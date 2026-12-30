package scope_test

import (
	"errors"
	"testing"

	"github.com/mergevet/audit/engine/internal/scope"
)

func TestCanonicalizeValidPatterns(t *testing.T) {
	cases := map[string]string{
		"api.acme.test":             "api.acme.test",
		"  API.Acme.Test  ":         "api.acme.test",
		"api.acme.test.":            "api.acme.test",
		"https://api.acme.test":     "api.acme.test",
		"https://api.acme.test/":    "api.acme.test",
		"http://API.ACME.TEST/":     "api.acme.test",
		"admin.acme.test/":          "admin.acme.test",
		"*.acme.test":               "*.acme.test",
		"*.ACME.test":               "*.acme.test",
		"*":                         "*",
		"192.168.1.10":              "192.168.1.10",
		"10.0.0.0/8":                "10.0.0.0/8",
		"10.0.0.0/08":               "10.0.0.0/8",
		"192.168.1.10/32":           "192.168.1.10/32",
		"0.0.0.0/0":                 "0.0.0.0/0",
		"api.acme.test:8443":        "api.acme.test:8443",
		"api.acme.test:08443":       "api.acme.test:8443",
		"https://api.acme.test:443": "api.acme.test:443",
		"*.acme.test:8443":          "*.acme.test:8443",
		"api.acme.test:0":           "api.acme.test:0",
		"api.acme.test:65535":       "api.acme.test:65535",
		"":                          "",
	}
	for in, want := range cases {
		got, err := scope.Canonicalize(in)
		if err != nil {
			t.Errorf("Canonicalize(%q) error: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("Canonicalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonicalizePunycode(t *testing.T) {
	got, err := scope.Canonicalize("bücher.test")
	if err != nil {
		t.Fatalf("punycode canonicalize: %v", err)
	}
	if got != "xn--bcher-kva.test" {
		t.Fatalf("punycode = %q, want xn--bcher-kva.test", got)
	}
	got, err = scope.Canonicalize("*.BÜCHER.test")
	if err != nil {
		t.Fatalf("wildcard punycode canonicalize: %v", err)
	}
	if got != "*.xn--bcher-kva.test" {
		t.Fatalf("wildcard punycode = %q", got)
	}
	if !scope.HostMatches("*.bücher.test", "www.bücher.test") {
		t.Fatal("expected unicode wildcard to match unicode subdomain")
	}
	if !scope.HostMatches("bücher.test", "xn--bcher-kva.test") {
		t.Fatal("expected unicode pattern to match punycode target")
	}
}

func TestCanonicalizeInvalidPatterns(t *testing.T) {
	invalid := []string{
		"api.*.acme.test",
		"*.acme.*",
		"acme.*.test",
		"https://user:pass@api.acme.test",
		"https://api.acme.test/path",
		"https://api.acme.test?x=1",
		"https://api.acme.test#frag",
		"ftp://api.acme.test",
		"10.0.0.0/33",
		"10.0.0.0/abc",
		"api.acme.test:",
		"api.acme.test:abc",
		"api.acme.test:65536",
		"999.999.999.999",
		"acme.test/path",
		"https://",
	}
	for _, in := range invalid {
		if got, err := scope.Canonicalize(in); err == nil {
			t.Errorf("Canonicalize(%q) = %q, want error", in, got)
		} else {
			var se *scope.ScopeError
			if !errors.As(err, &se) {
				t.Errorf("Canonicalize(%q) error type = %T, want *ScopeError", in, err)
			}
		}
	}
}

func TestHostMatchesSemantics(t *testing.T) {
	cases := []struct {
		pattern string
		host    string
		want    bool
	}{
		// wildcard
		{"*.acme.test", "acme.test", true},
		{"*.acme.test", "api.acme.test", true},
		{"*.acme.test", "a.b.acme.test", true},
		{"*.acme.test", "API.ACME.TEST", true},
		{"*.acme.test", "acme.test.", true},
		{"*.acme.test", "evilacme.test", false},
		{"*.acme.test", "acme.test.evil.com", false},
		{"*", "anything.example", true},
		{"*", "https://anything.example:8443/path", true},
		// exact
		{"api.acme.test", "api.acme.test", true},
		{"api.acme.test", "https://api.acme.test/v1", true},
		{"api.acme.test", "acme.test", false},
		// IPv4 and CIDR
		{"192.168.1.10", "192.168.1.10", true},
		{"192.168.1.10", "192.168.1.11", false},
		{"10.0.0.0/8", "10.1.2.3", true},
		{"10.0.0.0/8", "http://10.255.255.255:8080/x", true},
		{"10.0.0.0/8", "11.0.0.1", false},
		{"10.0.0.0/8", "acme.test", false},
		{"192.168.1.0/24", "192.168.1.200", true},
		{"192.168.1.0/24", "192.168.2.1", false},
		{"0.0.0.0/0", "1.2.3.4", true},
		// ports
		{"api.acme.test:8443", "https://api.acme.test:8443/x", true},
		{"api.acme.test:8443", "api.acme.test:8443", true},
		{"api.acme.test:8443", "https://api.acme.test/x", false},
		{"api.acme.test:8443", "https://api.acme.test:9443/x", false},
		{"api.acme.test", "https://api.acme.test:8443/x", true},
		{"api.acme.test:443", "api.acme.test", true},
		{"api.acme.test:443", "https://api.acme.test/x", true},
		{"api.acme.test:80", "http://api.acme.test/x", true},
		{"api.acme.test:80", "api.acme.test", false},
		{"*.acme.test:8443", "a.acme.test:8443", true},
		{"*.acme.test:8443", "a.acme.test:443", false},
		// invalid
		{"", "acme.test", false},
		{"api.*.acme.test", "api.x.acme.test", false},
		{"api.acme.test", "", false},
		{"api.acme.test", "not a url", false},
	}
	for _, tc := range cases {
		if got := scope.HostMatches(tc.pattern, tc.host); got != tc.want {
			t.Errorf("HostMatches(%q, %q) = %v, want %v", tc.pattern, tc.host, got, tc.want)
		}
	}
}

func TestMatchScope(t *testing.T) {
	s := scope.Scope{
		In:  []string{"*.acme.test", "api.other.test:8443", "10.0.0.0/8"},
		Out: []string{"admin.acme.test", "*.internal.acme.test"},
	}

	// exact in-scope via wildcard
	res := scope.MatchScope(s, "https://api.acme.test/v1/users")
	if !res.InScope || res.Reason != scope.ReasonInScope || res.MatchedIn != "*.acme.test" {
		t.Fatalf("unexpected in-scope result: %+v", res)
	}
	if res.Host != "api.acme.test" || res.Port != "443" || res.MatchedOut != "" {
		t.Fatalf("unexpected host/port: %+v", res)
	}

	// out of scope wins over in-scope
	res = scope.MatchScope(s, "https://admin.acme.test/")
	if res.InScope || res.Reason != scope.ReasonOutOfScope || res.MatchedOut != "admin.acme.test" || res.MatchedIn != "*.acme.test" {
		t.Fatalf("out-of-scope should win: %+v", res)
	}
	res = scope.MatchScope(s, "https://deep.internal.acme.test/")
	if res.InScope || res.Reason != scope.ReasonOutOfScope || res.MatchedOut != "*.internal.acme.test" {
		t.Fatalf("wildcard out should win: %+v", res)
	}

	// no in-scope entries at all
	res = scope.MatchScope(scope.Scope{Out: []string{"acme.test"}}, "api.acme.test")
	if res.InScope || res.Reason != scope.ReasonNoInScope {
		t.Fatalf("expected no_in_scope: %+v", res)
	}

	// not in scope
	res = scope.MatchScope(s, "https://evil.example/")
	if res.InScope || res.Reason != scope.ReasonNotInScope || res.MatchedIn != "" {
		t.Fatalf("expected not_in_scope: %+v", res)
	}

	// port-specific in-scope
	res = scope.MatchScope(s, "https://api.other.test:8443/")
	if !res.InScope || res.MatchedIn != "api.other.test:8443" || res.Port != "8443" {
		t.Fatalf("expected port match: %+v", res)
	}
	res = scope.MatchScope(s, "https://api.other.test/")
	if res.InScope || res.Reason != scope.ReasonNotInScope {
		t.Fatalf("expected port mismatch: %+v", res)
	}

	// CIDR in-scope
	res = scope.MatchScope(s, "10.1.2.3")
	if !res.InScope || res.MatchedIn != "10.0.0.0/8" || res.Port != "443" {
		t.Fatalf("expected CIDR match: %+v", res)
	}

	// invalid target
	res = scope.MatchScope(s, "")
	if res.InScope || res.Reason != scope.ReasonInvalidTarget {
		t.Fatalf("expected invalid_target: %+v", res)
	}
}

func TestAssertInScope(t *testing.T) {
	s := scope.Scope{In: []string{"*.acme.test"}}
	res, err := scope.AssertInScope(s, "https://api.acme.test")
	if err != nil || !res.InScope {
		t.Fatalf("expected in scope, got %+v err=%v", res, err)
	}
	_, err = scope.AssertInScope(s, "https://evil.example")
	var se *scope.ScopeError
	if !errors.As(err, &se) {
		t.Fatalf("expected *ScopeError, got %T (%v)", err, err)
	}
	if se.Host != "evil.example" || se.Reason != scope.ReasonNotInScope {
		t.Fatalf("unexpected error fields: %+v", se)
	}
	if se.Error() != "host out of scope: evil.example (not_in_scope)" {
		t.Fatalf("unexpected message: %q", se.Error())
	}
}

func TestNormalizeShapes(t *testing.T) {
	// nested program map
	program := map[string]any{
		"slug": "acme",
		"scope": map[string]any{
			"in":  []any{"*.ACME.test", "https://api.acme.test/", "*.acme.test"},
			"out": []any{"admin.acme.test\nbeta.acme.test"},
		},
	}
	s, err := scope.Normalize(program)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.In) != 2 || s.In[0] != "*.acme.test" || s.In[1] != "api.acme.test" {
		t.Fatalf("unexpected normalized in: %+v", s.In)
	}
	if len(s.Out) != 2 || s.Out[0] != "admin.acme.test" || s.Out[1] != "beta.acme.test" {
		t.Fatalf("unexpected normalized out: %+v", s.Out)
	}

	// array is in-scope only
	s, err = scope.Normalize([]string{"api.acme.test", "api.acme.test"})
	if err != nil || len(s.In) != 1 || len(s.Out) != 0 {
		t.Fatalf("unexpected array normalize: %+v err=%v", s, err)
	}

	// in_scope/out_scope aliases
	s, err = scope.Normalize(map[string]any{"in_scope": "a.acme.test,b.acme.test", "scope_out": "c.acme.test"})
	if err != nil || len(s.In) != 2 || len(s.Out) != 1 || s.Out[0] != "c.acme.test" {
		t.Fatalf("alias normalize failed: %+v err=%v", s, err)
	}

	// invalid pattern is an error for strict normalization
	if _, err := scope.Normalize([]string{"api.*.acme.test"}); err == nil {
		t.Fatal("expected strict normalize error for invalid wildcard")
	}

	// canonical is lenient
	c := scope.Scope{In: []string{"API.ACME.TEST", "bad pattern", "bad.*.test"}, Out: nil}.Canonical()
	if len(c.In) != 1 || c.In[0] != "api.acme.test" {
		t.Fatalf("canonical should drop invalid entries: %+v", c.In)
	}
}

func TestParseProgramTolerant(t *testing.T) {
	doc := []byte(`{
		"slug": "demo",
		"scope": {
			"in": [
				"*.arc.io (WILDCARD, scope_id 1040267, bounty/submit)",
				"rpc.testnet.arc.network (URL, scope_id 1040262)",
				"https://github.com/circlefin/malachite (structured_scope_id 997011, SOURCE_CODE)",
				"community.arc.io, explorer.arc.io, help.arc.io (bounty=false, submit=false)",
				"Hypixel Public APIs",
				"10.0.0.0/8",
				"192.168.1.10 # lab box"
			],
			"out": [
				"DoS, social engineering, brute force (policy OOS list)",
				"community.arc.io (bounty=false)"
			]
		}
	}`)
	s, err := scope.ParseProgram(doc)
	if err != nil {
		t.Fatal(err)
	}
	wantIn := []string{
		"*.arc.io", "rpc.testnet.arc.network", "github.com",
		"community.arc.io", "explorer.arc.io", "help.arc.io",
		"10.0.0.0/8", "192.168.1.10",
	}
	if len(s.In) != len(wantIn) {
		t.Fatalf("in = %v, want %v", s.In, wantIn)
	}
	for i := range wantIn {
		if s.In[i] != wantIn[i] {
			t.Fatalf("in[%d] = %q, want %q (all=%v)", i, s.In[i], wantIn[i], s.In)
		}
	}
	if len(s.Out) != 1 || s.Out[0] != "community.arc.io" {
		t.Fatalf("out = %v", s.Out)
	}
}

func TestParsePatternsReportsAnnotationsAndSkipped(t *testing.T) {
	parsed := scope.ParsePatterns(
		[]string{"*.acme.test (primary)", "unit tests", "api.acme.test"},
		[]string{"admin.acme.test"},
	)
	if len(parsed.Scope.In) != 2 || parsed.Scope.In[0] != "*.acme.test" || parsed.Scope.In[1] != "api.acme.test" {
		t.Fatalf("unexpected parsed in: %+v", parsed.Scope.In)
	}
	if parsed.Annotations["*.acme.test"] != "primary" {
		t.Fatalf("annotation missing: %+v", parsed.Annotations)
	}
	if len(parsed.Skipped) != 1 || parsed.Skipped[0] != "unit tests" {
		t.Fatalf("skipped = %+v", parsed.Skipped)
	}
	if len(parsed.Scope.Out) != 1 || parsed.Scope.Out[0] != "admin.acme.test" {
		t.Fatalf("out = %+v", parsed.Scope.Out)
	}
}

func TestFromProgramMapAndGuard(t *testing.T) {
	s := scope.FromProgramMap(map[string]any{
		"scope": map[string]any{"in": []any{"api.acme.test (note)"}, "out": []any{"admin.acme.test"}},
	})
	if len(s.In) != 1 || s.In[0] != "api.acme.test" || len(s.Out) != 1 || s.Out[0] != "admin.acme.test" {
		t.Fatalf("unexpected scope: %+v", s)
	}

	g, err := scope.NewGuard(map[string]any{"in": []string{"*.acme.test"}, "out": []string{"admin.acme.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if !g.Check("https://api.acme.test").InScope {
		t.Fatal("expected subdomain in scope")
	}
	if g.Check("https://admin.acme.test").InScope {
		t.Fatal("expected admin out of scope")
	}
	if _, err := g.Assert("https://admin.acme.test"); err == nil {
		t.Fatal("expected assert error")
	}
}
