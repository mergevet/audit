package roles_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mergevet/audit/engine/internal/roles"
)

type countingDoer struct {
	calls int32
	err   error
}

func (c *countingDoer) Do(req *http.Request) (*http.Response, error) {
	atomic.AddInt32(&c.calls, 1)
	if c.err != nil {
		return nil, c.err
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok")), Header: http.Header{}}, nil
}

func TestLoginStaticFlows(t *testing.T) {
	ctx := context.Background()
	doer := &countingDoer{}

	t.Setenv("TEST_BEARER", "tok-abc")
	bearer := roles.Role{
		ID:          "alice",
		Type:        roles.TypeUserA,
		Credentials: &roles.Credentials{Token: roles.CredentialRef{Env: "TEST_BEARER"}},
		Login:       &roles.LoginFlow{Kind: roles.LoginBearer},
		Headers:     map[string]string{"X-Client": "audit"},
	}
	sess, err := roles.Login(ctx, bearer, doer)
	if err != nil {
		t.Fatalf("bearer login: %v", err)
	}
	if atomic.LoadInt32(&doer.calls) != 0 {
		t.Fatal("bearer login must not call HTTP")
	}
	if sess.Headers["Authorization"] != "Bearer tok-abc" || sess.Headers["X-Client"] != "audit" {
		t.Fatalf("unexpected bearer session: %+v", sess)
	}

	t.Setenv("TEST_COOKIE", "sid=cookie-secret; theme=dark; Path=/; HttpOnly")
	cookieRole := roles.Role{
		ID:          "bob",
		Type:        roles.TypeUserB,
		Credentials: &roles.Credentials{Cookie: roles.CredentialRef{Env: "TEST_COOKIE"}},
		Login:       &roles.LoginFlow{Kind: roles.LoginCookie},
	}
	sess, err = roles.Login(ctx, cookieRole, doer)
	if err != nil {
		t.Fatalf("cookie login: %v", err)
	}
	if sess.Cookies["sid"] != "cookie-secret" || sess.Cookies["theme"] != "dark" || len(sess.Cookies) != 2 {
		t.Fatalf("unexpected cookie session: %+v", sess.Cookies)
	}
	if strings.Contains(sess.CookieHeader(), "Path") {
		t.Fatalf("cookie attributes leaked into header: %s", sess.CookieHeader())
	}

	anonymous, err := roles.Login(ctx, roles.AnonymousRole(), doer)
	if err != nil {
		t.Fatalf("anonymous login: %v", err)
	}
	if !anonymous.IsEmpty() {
		t.Fatalf("anonymous session should be empty: %+v", anonymous)
	}

	if _, err := roles.Login(ctx, roles.Role{ID: "bad", Type: roles.TypeUserA, Login: &roles.LoginFlow{Kind: "pigeon"}}, doer); err == nil {
		t.Fatal("unknown login kind should fail")
	}
	if _, err := roles.Login(ctx, roles.Role{ID: "no-token", Login: &roles.LoginFlow{Kind: roles.LoginBearer}}, doer); err == nil {
		t.Fatal("bearer login without token should fail")
	}
}

func TestLoginFormWithTOTPAndCapture(t *testing.T) {
	const fixedUnix = 59
	fixed := time.Unix(fixedUnix, 0).UTC()
	var gotFields map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/login" {
			http.Error(w, "bad route", http.StatusNotFound)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		gotFields = map[string]string{
			"email":   r.PostForm.Get("email"),
			"pass":    r.PostForm.Get("pass"),
			"otp":     r.PostForm.Get("otp"),
			"tenant":  r.PostForm.Get("tenant"),
			"x-login": r.Header.Get("X-Login"),
		}
		if gotFields["email"] != "alice@example.test" || gotFields["pass"] != "pw-secret" ||
			gotFields["otp"] != "287082" || gotFields["tenant"] != "acme" || gotFields["x-login"] != "1" {
			http.SetCookie(w, &http.Cookie{Name: "bad", Value: "1"})
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "invalid credentials")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "cookie-secret"})
		http.SetCookie(w, &http.Cookie{Name: "other", Value: "skip-me"})
		w.Header().Set("X-CSRF-Token", "csrf-123")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "welcome alice")
	}))
	defer server.Close()

	t.Setenv("TEST_USER", "alice@example.test")
	t.Setenv("TEST_PASS", "pw-secret")
	t.Setenv("TEST_TOTP", rfcSecret)
	role := roles.Role{
		ID:   "alice",
		Type: roles.TypeUserA,
		Credentials: &roles.Credentials{
			Username: roles.CredentialRef{Env: "TEST_USER"},
			Password: roles.CredentialRef{Env: "TEST_PASS"},
		},
		Login: &roles.LoginFlow{
			Kind:           roles.LoginForm,
			URL:            server.URL + "/login",
			UsernameField:  "email",
			PasswordField:  "pass",
			TOTPField:      "otp",
			ExtraFields:    map[string]string{"tenant": "acme"},
			Headers:        map[string]string{"X-Login": "1"},
			SuccessMarker:  "welcome",
			CookieNames:    []string{"sid"},
			CaptureHeaders: []string{"X-CSRF-Token"},
		},
		TOTP: &roles.TOTPConfig{
			Secret: roles.CredentialRef{Env: "TEST_TOTP"},
			Digits: 6,
			Now:    func() time.Time { return fixed },
		},
	}
	sess, err := roles.Login(context.Background(), role, server.Client())
	if err != nil {
		t.Fatalf("form login: %v", err)
	}
	if gotFields["otp"] != "287082" {
		t.Fatalf("server saw fields %+v", gotFields)
	}
	if sess.Cookies["sid"] != "cookie-secret" || len(sess.Cookies) != 1 {
		t.Fatalf("cookie capture = %+v", sess.Cookies)
	}
	if sess.Headers["X-Csrf-Token"] != "csrf-123" {
		t.Fatalf("header capture = %+v", sess.Headers)
	}
	if strings.Contains(sess.String(), "cookie-secret") {
		t.Fatalf("String leaked cookie: %s", sess.String())
	}
	if redacted := sess.Redacted(); redacted.Cookies["sid"] != roles.RedactedPlaceholder {
		t.Fatalf("redacted cookies = %+v", redacted.Cookies)
	}
}

func TestLoginJSONWithTokenField(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Flow") != "json" {
			http.Error(w, "bad headers", http.StatusBadRequest)
			return
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if body["username"] != "bob" || body["password"] != "bob-secret" || body["mfa"] != "287082" {
			http.Error(w, "bad creds", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "auth", Value: "cookie-bob"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"token":"tok-bob"}`)
	}))
	defer server.Close()

	t.Setenv("TEST_JSON_USER", "bob")
	t.Setenv("TEST_JSON_PASS", "bob-secret")
	t.Setenv("TEST_JSON_TOTP", rfcSecret)
	role := roles.Role{
		ID:   "bob",
		Type: roles.TypeUserB,
		Credentials: &roles.Credentials{
			Username: roles.CredentialRef{Env: "TEST_JSON_USER"},
			Password: roles.CredentialRef{Env: "TEST_JSON_PASS"},
		},
		Login: &roles.LoginFlow{
			Kind:        roles.LoginJSON,
			URL:         server.URL + "/api/login",
			TOTPField:   "mfa",
			Headers:     map[string]string{"X-Flow": "json"},
			TokenField:  "token",
			CookieNames: []string{"auth"},
		},
		TOTP: &roles.TOTPConfig{
			Secret: roles.CredentialRef{Env: "TEST_JSON_TOTP"},
			Now:    func() time.Time { return time.Unix(59, 0).UTC() },
		},
	}
	sess, err := roles.Login(context.Background(), role, server.Client())
	if err != nil {
		t.Fatalf("json login: %v", err)
	}
	if sess.Headers["Authorization"] != "Bearer tok-bob" {
		t.Fatalf("token capture = %+v", sess.Headers)
	}
	if sess.Cookies["auth"] != "cookie-bob" {
		t.Fatalf("cookie capture = %+v", sess.Cookies)
	}
}

func TestLoginFailuresDoNotLeakSecrets(t *testing.T) {
	t.Setenv("TEST_FAIL_PASS", "super-secret-password")
	t.Setenv("TEST_FAIL_USER", "carol")
	roleFor := func(url string, flow *roles.LoginFlow) roles.Role {
		return roles.Role{
			ID:   "carol",
			Type: roles.TypeUserA,
			Credentials: &roles.Credentials{
				Username: roles.CredentialRef{Env: "TEST_FAIL_USER"},
				Password: roles.CredentialRef{Env: "TEST_FAIL_PASS"},
			},
			Login: flow,
		}
	}

	statusServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "denied")
	}))
	defer statusServer.Close()
	flow := &roles.LoginFlow{Kind: roles.LoginForm, URL: statusServer.URL}
	_, err := roles.Login(context.Background(), roleFor(statusServer.URL, flow), statusServer.Client())
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("expected 401 error, got %v", err)
	}
	if strings.Contains(err.Error(), "super-secret-password") {
		t.Fatalf("error leaked password: %v", err)
	}

	markerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "invalid password for carol")
	}))
	defer markerServer.Close()
	flow = &roles.LoginFlow{Kind: roles.LoginForm, URL: markerServer.URL, FailureMarker: "invalid password"}
	if _, err := roles.Login(context.Background(), roleFor(markerServer.URL, flow), markerServer.Client()); err == nil ||
		!strings.Contains(err.Error(), "failure marker") {
		t.Fatalf("expected failure marker error, got %v", err)
	}

	successServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "try again")
	}))
	defer successServer.Close()
	flow = &roles.LoginFlow{Kind: roles.LoginJSON, URL: successServer.URL, SuccessMarker: "dashboard"}
	if _, err := roles.Login(context.Background(), roleFor(successServer.URL, flow), successServer.Client()); err == nil ||
		!strings.Contains(err.Error(), "success marker") {
		t.Fatalf("expected success marker error, got %v", err)
	}

	if _, err := roles.Login(context.Background(), roleFor("http://example.test", &roles.LoginFlow{Kind: roles.LoginForm}), nil); err == nil {
		t.Fatal("missing login url should fail")
	}
}
