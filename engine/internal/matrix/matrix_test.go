package matrix_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/mergevet/audit/engine/internal/matrix"
	"github.com/mergevet/audit/engine/internal/roles"
)

type testEnv struct {
	server *httptest.Server
	mu     sync.Mutex
	hits   map[string]int32
}

func (e *testEnv) hit(path string) {
	e.mu.Lock()
	e.hits[path]++
	e.mu.Unlock()
}

func (e *testEnv) hitCount(path string) int32 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.hits[path]
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	env := &testEnv{hits: map[string]int32{}}
	env.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		env.hit(r.URL.Path)
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		roleOf := map[string]string{"tok-a": "user_a", "tok-b": "user_b", "tok-admin": "admin"}[token]
		write := func(status int, body string) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
		switch r.URL.Path {
		case "/public":
			write(200, "welcome public")
		case "/orders/1":
			if roleOf == "" {
				write(401, "login required")
				return
			}
			if roleOf == "user_b" || roleOf == "user_a" || roleOf == "admin" {
				// Intentionally leaks user_a's resource to user_b (BOLA).
				write(200, "order-1 alice private")
				return
			}
			write(403, "forbidden")
		case "/orders/2":
			switch roleOf {
			case "user_b", "admin":
				write(200, "order-2 bob private")
			case "user_a":
				write(403, "forbidden")
			default:
				write(401, "login required")
			}
		case "/admin":
			switch roleOf {
			case "admin", "user_a": // user_a is intentionally over-privileged (BFLA).
				write(200, "admin panel")
			case "user_b":
				write(403, "forbidden")
			default:
				write(401, "login required")
			}
		case "/protected":
			// Missing auth check for anonymous callers (BFLA).
			write(200, "protected secret")
		case "/mfa/ok":
			switch {
			case strings.Contains(r.Header.Get("Cookie"), "stage=pre"):
				write(403, "mfa required")
			case strings.Contains(r.Header.Get("Cookie"), "stage=post"), roleOf != "":
				write(200, "mfa action ok")
			default:
				write(401, "login required")
			}
		case "/mfa/broken":
			switch {
			case strings.Contains(r.Header.Get("Cookie"), "stage=pre"),
				strings.Contains(r.Header.Get("Cookie"), "stage=post"),
				roleOf != "":
				// Pre-challenge session is accepted (step-up bypass).
				write(200, "mfa action ok")
			default:
				write(401, "login required")
			}
		case "/echo":
			if r.Method != http.MethodPost || r.Header.Get("X-Custom") != "yes" {
				write(400, "bad request")
				return
			}
			raw, _ := io.ReadAll(r.Body)
			var payload map[string]string
			if err := json.Unmarshal(raw, &payload); err != nil || payload["name"] != "ada" {
				write(400, "bad body")
				return
			}
			write(200, "echo ok")
		case "/login":
			if r.Method != http.MethodPost {
				write(405, "method not allowed")
				return
			}
			_ = r.ParseForm()
			if r.PostForm.Get("username") != "alice" || r.PostForm.Get("password") != "pw" {
				write(401, "invalid credentials")
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc"})
			write(200, "welcome")
		case "/secret":
			if strings.Contains(r.Header.Get("Cookie"), "sid=abc") {
				write(200, "secret ok")
				return
			}
			write(401, "login required")
		default:
			write(404, "not found")
		}
	}))
	t.Cleanup(env.server.Close)
	return env
}

func baseRoles() []roles.Role {
	return []roles.Role{
		roles.AnonymousRole(),
		roles.Role{ID: "user_a", Type: roles.TypeUserA},
		roles.Role{ID: "user_b", Type: roles.TypeUserB},
		roles.Role{ID: "admin", Type: roles.TypeAdmin},
	}
}

func baseSessions() map[string]*roles.Session {
	a := roles.NewSession("user_a")
	a.SetHeader("Authorization", "Bearer tok-a")
	b := roles.NewSession("user_b")
	b.SetHeader("Authorization", "Bearer tok-b")
	admin := roles.NewSession("admin")
	admin.SetHeader("Authorization", "Bearer tok-admin")
	return map[string]*roles.Session{"user_a": a, "user_b": b, "admin": admin}
}

func baseTargets(base string) []matrix.Target {
	return []matrix.Target{
		{ID: "public", URL: base + "/public", Marker: "welcome public"},
		{ID: "order-a", URL: base + "/orders/1", Owner: "user_a", Marker: "alice private"},
		{ID: "order-b", URL: base + "/orders/2", Owner: "user_b", Marker: "bob private"},
		{ID: "admin-panel", URL: base + "/admin", RequiredRole: "admin", Marker: "admin panel"},
		{ID: "protected", URL: base + "/protected", Protected: true, Marker: "protected secret"},
		{ID: "mfa-ok", URL: base + "/mfa/ok", RequiresMFA: true, Marker: "mfa action ok"},
		{ID: "mfa-broken", URL: base + "/mfa/broken", MFA: true, Marker: "mfa action ok"},
		{
			ID: "echo", URL: base + "/echo", Method: http.MethodPost,
			Headers: map[string]string{"X-Custom": "yes"},
			Body:    map[string]string{"name": "ada"},
			Marker:  "echo ok",
		},
	}
}

func baseMFASessions() map[string]matrix.MFASessions {
	before := roles.NewSession("user_a")
	before.SetCookie("stage", "pre")
	after := roles.NewSession("user_a")
	after.SetCookie("stage", "post")
	return map[string]matrix.MFASessions{"user_a": {Before: before, After: after}}
}

func cellFor(t *testing.T, result matrix.Result, role, target, phase string) matrix.Cell {
	t.Helper()
	for _, cell := range result.Cells {
		if cell.Role == role && cell.Target == target && cell.Phase == phase {
			return cell
		}
	}
	t.Fatalf("missing cell role=%s target=%s phase=%s", role, target, phase)
	return matrix.Cell{}
}

func TestRunDetectsBOLA_BFLAAndMFABypass(t *testing.T) {
	env := newTestEnv(t)
	cfg := matrix.Config{
		BaseURL:     env.server.URL,
		Roles:       baseRoles(),
		Targets:     baseTargets(env.server.URL),
		Sessions:    baseSessions(),
		MFASessions: baseMFASessions(),
		Client:      env.server.Client(),
	}
	result, err := matrix.Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	findings := result.Findings()
	if len(findings) != 4 {
		t.Fatalf("findings = %d, want 4: %+v", len(findings), findings)
	}
	byKey := map[string]matrix.Finding{}
	for _, finding := range findings {
		byKey[finding.Kind+":"+finding.Role+":"+finding.Target] = finding
		evidenceID := finding.EvidenceID
		if evidenceID == "" || len(finding.EvidenceIDs) == 0 {
			t.Fatalf("finding %+v missing evidence", finding)
		}
		found := false
		for _, ev := range result.Evidence {
			if ev.ID == evidenceID {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("finding evidence %s not in result evidence", evidenceID)
		}
	}
	for _, key := range []string{
		"bola:user_b:order-a",
		"bfla:user_a:admin-panel",
		"bfla:anonymous:protected",
		"mfa_step_up_bypass:user_a:mfa-broken",
	} {
		if _, ok := byKey[key]; !ok {
			t.Fatalf("missing finding %s; got %v", key, keysOf(byKey))
		}
	}
	bola := byKey["bola:user_b:order-a"]
	if bola.Severity != "high" || bola.CWE != "CWE-639" || bola.Owner != "user_a" {
		t.Fatalf("unexpected BOLA finding: %+v", bola)
	}
	mfa := byKey["mfa_step_up_bypass:user_a:mfa-broken"]
	if len(mfa.EvidenceIDs) != 2 || mfa.Phase != "before_mfa" || mfa.CWE != "CWE-287" {
		t.Fatalf("unexpected MFA finding: %+v", mfa)
	}

	// Properly protected cells stay clean.
	checks := []struct {
		role, target, phase, verdict string
		status                       int
		match                        bool
	}{
		{"user_a", "order-a", "", "ok", 200, true},
		{"admin", "order-a", "", "ok", 200, true},
		{"user_a", "order-b", "", "ok", 403, true},
		{"admin", "admin-panel", "", "ok", 200, true},
		{"anonymous", "order-a", "", "ok", 401, true},
		{"user_a", "mfa-ok", "before_mfa", "ok", 403, true},
		{"user_a", "mfa-ok", "after_mfa", "ok", 200, true},
		{"user_a", "mfa-broken", "before_mfa", matrix.KindMFABypass, 200, false},
		{"user_a", "mfa-broken", "after_mfa", "ok", 200, true},
		{"anonymous", "public", "", "ok", 200, true},
	}
	for _, check := range checks {
		cell := cellFor(t, result, check.role, check.target, check.phase)
		if cell.Status != check.status || cell.Verdict != check.verdict {
			t.Fatalf("cell %s/%s/%s = status %d verdict %s; want %d %s (cell %+v)",
				check.role, check.target, check.phase, cell.Status, cell.Verdict, check.status, check.verdict, cell)
		}
		if cell.Match == nil || *cell.Match != check.match {
			t.Fatalf("cell %s/%s/%s match = %v, want %v", check.role, check.target, check.phase, cell.Match, check.match)
		}
	}

	// Summary and evidence redaction.
	if result.Summary.Findings != 4 || result.Summary.Requests != 34 || result.Summary.Roles != 4 || result.Summary.Targets != 8 {
		t.Fatalf("unexpected summary: %+v", result.Summary)
	}
	if result.Summary.ByKind[matrix.KindBOLA] != 1 || result.Summary.ByKind[matrix.KindBFLA] != 2 ||
		result.Summary.ByKind[matrix.KindMFABypass] != 1 {
		t.Fatalf("unexpected summary by kind: %+v", result.Summary.ByKind)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "tok-a") || strings.Contains(text, "tok-b") || strings.Contains(text, "tok-admin") {
		t.Fatalf("result JSON leaked bearer tokens: %s", text)
	}
	var roundTrip matrix.Result
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if len(roundTrip.Findings()) != 4 || len(roundTrip.Cells) != len(result.Cells) {
		t.Fatalf("round trip lost data: findings=%d cells=%d", len(roundTrip.Findings()), len(roundTrip.Cells))
	}

	// Echo target verifies method, JSON body and custom header were sent.
	echo := cellFor(t, result, "user_a", "echo", "")
	if echo.Status != 200 || echo.Verdict != "ok" {
		t.Fatalf("echo cell = %+v", echo)
	}
	var echoEvidence *matrix.Evidence
	for i := range result.Evidence {
		if result.Evidence[i].ID == echo.EvidenceID {
			echoEvidence = &result.Evidence[i]
			break
		}
	}
	if echoEvidence == nil {
		t.Fatal("echo evidence missing")
	}
	if echoEvidence.Request.Method != http.MethodPost || !strings.Contains(echoEvidence.Request.Body, `"name":"ada"`) {
		t.Fatalf("echo request = %+v", echoEvidence.Request)
	}
	if echoEvidence.Request.Headers["X-Custom"] != "yes" || echoEvidence.Request.Headers["Content-Type"] != "application/json" {
		t.Fatalf("echo headers = %+v", echoEvidence.Request.Headers)
	}
	// Request Authorization header must be redacted while the scheme remains.
	foundRedactedAuth := false
	for _, ev := range result.Evidence {
		if ev.Role == "user_a" && ev.Target == "order-a" {
			if ev.Request.Headers["Authorization"] != "Bearer [REDACTED]" {
				t.Fatalf("auth header not redacted: %+v", ev.Request.Headers)
			}
			foundRedactedAuth = true
		}
	}
	if !foundRedactedAuth {
		t.Fatal("expected redacted auth evidence for user_a/order-a")
	}
}

func keysOf(m map[string]matrix.Finding) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestExpectationOverridesAndStatusMarkers(t *testing.T) {
	env := newTestEnv(t)
	cfg := matrix.Config{
		BaseURL:  env.server.URL,
		Roles:    []roles.Role{roles.AnonymousRole(), {ID: "user_a", Type: roles.TypeUserA}, {ID: "user_b", Type: roles.TypeUserB}},
		Targets:  baseTargets(env.server.URL)[:1], // public only
		Sessions: baseSessions(),
		Client:   env.server.Client(),
	}
	cfg.Targets = []matrix.Target{
		{ID: "order-a", URL: env.server.URL + "/orders/1", Owner: "user_a", Marker: "alice private"},
		{ID: "public", URL: env.server.URL + "/public", Marker: "welcome public"},
	}
	cfg.Expectations = []matrix.Expectation{
		{Role: "user_b", Target: "order-a", Access: "allow"},
		{Role: "user_a", Target: "order-a", Access: "allow", Marker: "missing-marker"},
		{Role: "user_b", Target: "public", Status: 403},
		{Role: "anonymous", Target: "order-a", Access: "deny"},
	}
	result, err := matrix.Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	findings := result.Findings()
	byKey := map[string]matrix.Finding{}
	for _, f := range findings {
		byKey[f.Kind+":"+f.Role+":"+f.Target] = f
	}
	if _, ok := byKey["bola:user_b:order-a"]; ok {
		t.Fatalf("explicit allow should suppress BOLA: %v", keysOf(byKey))
	}
	if _, ok := byKey["missing_marker:user_a:order-a"]; !ok {
		t.Fatalf("expected missing_marker finding, got %v", keysOf(byKey))
	}
	if _, ok := byKey["unexpected_status:user_b:public"]; !ok {
		t.Fatalf("expected unexpected_status finding, got %v", keysOf(byKey))
	}
	// anonymous on order-a is denied (401) so the wildcard deny expectation is satisfied.
	if _, ok := byKey["unexpected_allow:anonymous:order-a"]; ok {
		t.Fatalf("unexpected allow for denied anonymous: %v", keysOf(byKey))
	}
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2: %v", len(findings), keysOf(byKey))
	}
	statusCell := cellFor(t, result, "user_b", "public", "")
	if statusCell.Status != 200 || statusCell.Verdict != matrix.KindUnexpectedCode || statusCell.Match == nil || *statusCell.Match {
		t.Fatalf("unexpected status cell: %+v", statusCell)
	}
	if statusCell.ExpectSource != "explicit" || statusCell.Expected != "deny" {
		t.Fatalf("status expectation cell metadata: %+v", statusCell)
	}
}

func TestScopeAndCallback(t *testing.T) {
	env := newTestEnv(t)
	var events []matrix.Event
	cfg := matrix.Config{
		BaseURL:  env.server.URL,
		Roles:    []roles.Role{roles.AnonymousRole(), {ID: "user_a", Type: roles.TypeUserA}, {ID: "user_b", Type: roles.TypeUserB}},
		Targets:  []matrix.Target{{ID: "order-a", URL: env.server.URL + "/orders/1", Owner: "user_a", Marker: "alice private"}},
		Sessions: baseSessions(),
		Client:   env.server.Client(),
		Scope: func(target matrix.Target, role roles.Role) bool {
			return !(target.ID == "order-a" && role.IsAnonymous())
		},
		Callback: func(event matrix.Event) {
			events = append(events, event)
		},
	}
	result, err := matrix.Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Summary.Skipped != 1 || result.Summary.Requests != 2 {
		t.Fatalf("unexpected summary: %+v", result.Summary)
	}
	skipped := cellFor(t, result, "anonymous", "order-a", "")
	if !skipped.Skipped || skipped.Verdict != "out_of_scope" {
		t.Fatalf("skipped cell = %+v", skipped)
	}
	if env.hitCount("/orders/1") != 2 {
		t.Fatalf("skipped probe should not hit server; hits=%d", env.hitCount("/orders/1"))
	}
	types := map[string]int{}
	for _, event := range events {
		types[event.Type]++
	}
	if types["skip"] != 1 || types["request"] != 2 || types["finding"] != 1 {
		t.Fatalf("unexpected callback events: %+v", types)
	}
	if len(result.Findings()) != 1 || result.Findings()[0].Kind != matrix.KindBOLA {
		t.Fatalf("expected one BOLA finding, got %+v", result.Findings())
	}
}

func TestLoginIntegrationAndRequestError(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv("TEST_MATRIX_USER", "alice")
	t.Setenv("TEST_MATRIX_PASS", "pw")
	role := roles.Role{
		ID:   "user_a",
		Type: roles.TypeUserA,
		Credentials: &roles.Credentials{
			Username: roles.CredentialRef{Env: "TEST_MATRIX_USER"},
			Password: roles.CredentialRef{Env: "TEST_MATRIX_PASS"},
		},
		Login: &roles.LoginFlow{
			Kind:          roles.LoginForm,
			URL:           env.server.URL + "/login",
			SuccessMarker: "welcome",
		},
	}
	target := matrix.Target{ID: "secret", URL: env.server.URL + "/secret", Protected: true, Marker: "secret ok"}
	result, err := matrix.Run(context.Background(), matrix.Config{
		Roles:   []roles.Role{role},
		Targets: []matrix.Target{target},
		Client:  env.server.Client(),
	})
	if err != nil {
		t.Fatalf("Run with login: %v", err)
	}
	cell := cellFor(t, result, "user_a", "secret", "")
	if cell.Status != 200 || cell.Verdict != "ok" {
		t.Fatalf("login-integrated cell = %+v", cell)
	}
	if len(result.Findings()) != 0 {
		t.Fatalf("unexpected findings: %+v", result.Findings())
	}
	// Session cookie must be redacted in evidence.
	found := false
	for _, ev := range result.Evidence {
		if ev.Target == "secret" {
			if ev.Request.Headers["Cookie"] != "[REDACTED]" {
				t.Fatalf("cookie evidence not redacted: %+v", ev.Request.Headers)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("secret evidence missing")
	}

	// Bad credentials surface as a Run error without leaking the password.
	t.Setenv("TEST_MATRIX_PASS", "wrong-password")
	_, err = matrix.Run(context.Background(), matrix.Config{
		Roles:   []roles.Role{role},
		Targets: []matrix.Target{target},
		Client:  env.server.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "user_a") {
		t.Fatalf("expected login error, got %v", err)
	}
	if strings.Contains(err.Error(), "wrong-password") {
		t.Fatalf("login error leaked password: %v", err)
	}

	// Transport failures become request_error findings with evidence.
	failing := matrix.Config{
		Roles:   []roles.Role{roles.AnonymousRole()},
		Targets: []matrix.Target{{ID: "down", URL: "http://example.test/down"}},
		Client:  errDoer{err: errors.New("dial failed")},
	}
	down, err := matrix.Run(context.Background(), failing)
	if err != nil {
		t.Fatalf("Run with transport error: %v", err)
	}
	if len(down.Cells) != 1 || down.Cells[0].Error == "" || down.Cells[0].EvidenceID == "" {
		t.Fatalf("transport error cell = %+v", down.Cells)
	}
	downFindings := down.Findings()
	if len(downFindings) != 1 || downFindings[0].Kind != matrix.KindRequestError {
		t.Fatalf("transport findings = %+v", downFindings)
	}
	if len(down.Evidence) != 1 || down.Evidence[0].Request.URL != "http://example.test/down" {
		t.Fatalf("transport evidence = %+v", down.Evidence)
	}
}

func TestRunContextCancellationAndValidation(t *testing.T) {
	env := newTestEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := matrix.Run(ctx, matrix.Config{
		Roles:   []roles.Role{roles.AnonymousRole()},
		Targets: []matrix.Target{{ID: "public", URL: env.server.URL + "/public"}},
		Client:  env.server.Client(),
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if len(result.Cells) != 0 || result.Summary.Roles != 1 || result.Summary.Targets != 1 {
		t.Fatalf("canceled result = %+v", result)
	}

	if _, err := matrix.Run(context.Background(), matrix.Config{Targets: []matrix.Target{{ID: "empty"}}}); err == nil ||
		!strings.Contains(err.Error(), "url is required") {
		t.Fatalf("expected url validation error, got %v", err)
	}
	if _, err := matrix.Run(context.Background(), matrix.Config{
		Targets:      []matrix.Target{{ID: "t", URL: "https://example.test"}},
		Expectations: []matrix.Expectation{{Role: "user_a", Access: "maybe"}},
	}); err == nil || !strings.Contains(err.Error(), "invalid access") {
		t.Fatalf("expected access validation error, got %v", err)
	}

	// Empty roles/targets produce an empty, valid result.
	empty, err := matrix.Run(context.Background(), matrix.Config{})
	if err != nil || len(empty.Cells) != 0 || empty.Summary.Findings != 0 {
		t.Fatalf("empty run = %+v, %v", empty, err)
	}

	// Targets without ids get deterministic synthetic ids; relative URLs need BaseURL.
	bad := matrix.Config{
		Roles:   []roles.Role{roles.AnonymousRole()},
		Targets: []matrix.Target{{URL: "/relative"}},
	}
	noBase, err := matrix.Run(context.Background(), bad)
	if err != nil {
		t.Fatalf("relative target without base should record cell error: %v", err)
	}
	if len(noBase.Cells) != 1 || noBase.Cells[0].Target != "target-1" || noBase.Cells[0].Verdict != matrix.KindRequestError {
		t.Fatalf("relative target cell = %+v", noBase.Cells)
	}
}

type errDoer struct{ err error }

func (d errDoer) Do(*http.Request) (*http.Response, error) { return nil, d.err }
