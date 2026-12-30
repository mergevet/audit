package roles_test

import (
	"encoding/base32"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mergevet/audit/engine/internal/roles"
)

const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // base32("12345678901234567890")

func TestTOTPMatchesRFC6238Vectors(t *testing.T) {
	vectors := []struct {
		unix int64
		want string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	}
	for _, v := range vectors {
		at := time.Unix(v.unix, 0).UTC()
		got, err := roles.GenerateTOTP(rfcSecret, at, 8)
		if err != nil {
			t.Fatalf("GenerateTOTP(%d): %v", v.unix, err)
		}
		if got != v.want {
			t.Fatalf("TOTP at %d = %s, want %s", v.unix, got, v.want)
		}
		if !roles.ValidateTOTP(rfcSecret, got, at, 8) {
			t.Fatalf("ValidateTOTP rejected generated code at %d", v.unix)
		}
	}

	at := time.Unix(59, 0).UTC()
	got6, err := roles.GenerateTOTP(rfcSecret, at, 6)
	if err != nil {
		t.Fatalf("GenerateTOTP(6): %v", err)
	}
	if got6 != "287082" {
		t.Fatalf("6-digit TOTP at 59 = %s, want 287082", got6)
	}
	if !roles.ValidateTOTP(rfcSecret, got6, at, 6) {
		t.Fatal("6-digit code should validate")
	}
}

func TestTOTPBase32DecodeAndDefaults(t *testing.T) {
	raw, err := roles.DecodeBase32Secret("  gezd gnbv gy3t qojq gezd gnbv gy3t qojq  ")
	if err != nil {
		t.Fatalf("DecodeBase32Secret: %v", err)
	}
	if string(raw) != "12345678901234567890" {
		t.Fatalf("decoded secret = %q", raw)
	}
	lazy, err := roles.DecodeBase32Secret("MZXW6")
	if err != nil {
		t.Fatalf("unpadded secret: %v", err)
	}
	if string(lazy) != "foo" {
		t.Fatalf("MZXW6 = %q, want foo", lazy)
	}
	if _, err := roles.DecodeBase32Secret(""); err == nil {
		t.Fatal("empty secret should fail")
	}
	if _, err := roles.DecodeBase32Secret("not base32 !!"); err == nil {
		t.Fatal("invalid base32 should fail")
	}

	at := time.Unix(59, 0).UTC()
	defaultCode, err := roles.GenerateTOTP(rfcSecret, at, 0)
	if err != nil {
		t.Fatalf("default digits: %v", err)
	}
	if len(defaultCode) != 6 {
		t.Fatalf("default digits length = %d, want 6", len(defaultCode))
	}
	if _, err := roles.GenerateTOTP(rfcSecret, at, 7); err == nil {
		t.Fatal("unsupported digit count should fail")
	}
}

func TestTOTPSkewAndValidation(t *testing.T) {
	at := time.Unix(1234567890, 0).UTC()
	code, err := roles.GenerateTOTP(rfcSecret, at.Add(-30*time.Second), 8)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if roles.ValidateTOTP(rfcSecret, code, at, 8) {
		t.Fatal("code from previous step should not validate without skew")
	}
	opts := roles.TOTPOptions{Digits: 8, Period: 30, Skew: 1, At: at}
	if !roles.VerifyTOTP(rfcSecret, code, opts) {
		t.Fatal("code from previous step should validate with skew=1")
	}
	if roles.VerifyTOTP(rfcSecret, "not-digits", opts) {
		t.Fatal("non-numeric code should fail")
	}
	if roles.VerifyTOTP("invalid!", code, opts) {
		t.Fatal("invalid secret should fail")
	}
	if roles.VerifyTOTP(rfcSecret, code, roles.TOTPOptions{Digits: 7, At: at}) {
		t.Fatal("invalid digits should fail")
	}

	secretBytes, _ := base32.StdEncoding.DecodeString(rfcSecret)
	counter := uint64(at.Unix() / 30)
	direct, err := roles.HOTP(secretBytes, counter, 8)
	if err != nil {
		t.Fatalf("HOTP: %v", err)
	}
	if direct != "89005924" {
		t.Fatalf("HOTP direct = %s", direct)
	}
	if _, err := roles.HOTP(nil, 1, 6); err == nil {
		t.Fatal("empty key should fail")
	}
	atTOTP, err := roles.TOTPAt(secretBytes, at, 8, 0)
	if err != nil || atTOTP != "89005924" {
		t.Fatalf("TOTPAt = %q, %v", atTOTP, err)
	}
}

func TestTOTPConfigCodeUsesInjectedClock(t *testing.T) {
	at := time.Unix(59, 0).UTC()
	cfg := &roles.TOTPConfig{
		Secret: roles.CredentialRef{Env: "TEST_TOTP_SECRET"},
		Digits: 8,
		Now:    func() time.Time { return at },
	}
	t.Setenv("TEST_TOTP_SECRET", rfcSecret)
	code, err := cfg.Code()
	if err != nil {
		t.Fatalf("Code: %v", err)
	}
	if code != "94287082" {
		t.Fatalf("Code = %s, want 94287082", code)
	}
	if _, err := (&roles.TOTPConfig{}).Code(); err == nil {
		t.Fatal("missing secret ref should fail")
	}
}

func TestCredentialRefResolveEnvFileAndJSON(t *testing.T) {
	ref := roles.CredentialRef{Env: "TEST_ROLE_SECRET"}
	value, err := ref.ResolveWith(func(name string) string {
		if name == "TEST_ROLE_SECRET" {
			return "  s3cret\n"
		}
		return ""
	}, nil)
	if err != nil {
		t.Fatalf("ResolveWith env: %v", err)
	}
	if value != "s3cret" {
		t.Fatalf("env value = %q", value)
	}
	if _, err := (roles.CredentialRef{Env: "MISSING_ROLE_SECRET"}).ResolveWith(func(string) string { return "" }, nil); err == nil {
		t.Fatal("empty env should fail")
	}

	fileRef := roles.CredentialRef{File: "/secrets/password"}
	value, err = fileRef.ResolveWith(nil, func(path string) ([]byte, error) {
		if path != "/secrets/password" {
			t.Fatalf("unexpected path %s", path)
		}
		return []byte("file-secret\r\n"), nil
	})
	if err != nil {
		t.Fatalf("ResolveWith file: %v", err)
	}
	if value != "file-secret" {
		t.Fatalf("file value = %q", value)
	}
	if _, err := (roles.CredentialRef{}).Resolve(); err == nil {
		t.Fatal("empty ref should fail")
	}
	if _, err := (roles.CredentialRef{Env: "A", File: "B"}).Resolve(); err == nil {
		t.Fatal("env+file ref should fail")
	}

	if got := roles.ParseCredentialRef("env:API_TOKEN"); got.Env != "API_TOKEN" || got.File != "" {
		t.Fatalf("ParseCredentialRef env: %+v", got)
	}
	if got := roles.ParseCredentialRef("file:/run/secrets/key"); got.File != "/run/secrets/key" {
		t.Fatalf("ParseCredentialRef file: %+v", got)
	}
	if got := roles.ParseCredentialRef("/run/secrets/key"); got.File != "/run/secrets/key" {
		t.Fatalf("bare path should be file: %+v", got)
	}
	if got := roles.ParseCredentialRef("PLAIN_ENV_NAME"); got.Env != "PLAIN_ENV_NAME" {
		t.Fatalf("bare env should be env: %+v", got)
	}

	var refs []roles.CredentialRef
	if err := json.Unmarshal([]byte(`["env:ONE","file:/tmp/two",{"env":"THREE"}]`), &refs); err != nil {
		t.Fatalf("unmarshal refs: %v", err)
	}
	if refs[0].Env != "ONE" || refs[1].File != "/tmp/two" || refs[2].Env != "THREE" {
		t.Fatalf("unexpected refs: %+v", refs)
	}
	encoded, err := json.Marshal(roles.CredentialRef{Env: "FOUR"})
	if err != nil || string(encoded) != `"env:FOUR"` {
		t.Fatalf("marshal ref = %s, %v", encoded, err)
	}
}

func TestRoleTypesAndMatching(t *testing.T) {
	cases := map[string]roles.Type{
		"anonymous": roles.TypeAnonymous,
		"anon":      roles.TypeAnonymous,
		"userA":     roles.TypeUserA,
		"user-a":    roles.TypeUserA,
		"user_b":    roles.TypeUserB,
		"admin":     roles.TypeAdmin,
		"custom":    roles.TypeCustom,
	}
	for raw, want := range cases {
		got, ok := roles.ParseType(raw)
		if !ok || got != want {
			t.Fatalf("ParseType(%q) = %q, %v; want %q", raw, got, ok, want)
		}
	}
	if _, ok := roles.ParseType("unknown-kind"); ok {
		t.Fatal("unknown type should not parse")
	}

	anon := roles.AnonymousRole()
	if !anon.IsAnonymous() || anon.IsAdmin() || anon.Label() != "anonymous" {
		t.Fatalf("unexpected anonymous role: %+v", anon)
	}
	admin := roles.NewRole("admin-1", roles.TypeAdmin)
	if !admin.IsAdmin() || admin.IsAnonymous() {
		t.Fatalf("unexpected admin role: %+v", admin)
	}
	if !admin.Matches("admin") || !admin.Matches("admin-1") || admin.Matches("user_a") {
		t.Fatal("admin role matching is wrong")
	}
	userA := roles.Role{ID: "alice", Type: "userA"}
	if userA.EffectiveType() != roles.TypeUserA || !userA.Matches("user_a") || !userA.Matches("alice") {
		t.Fatalf("userA role normalization/matching failed: %+v", userA)
	}
	empty := roles.Role{}
	if empty.EffectiveType() != roles.TypeAnonymous {
		t.Fatalf("empty role should infer anonymous, got %q", empty.EffectiveType())
	}
	if got, ok := roles.ParseLoginKind("form_post"); !ok || got != roles.LoginForm {
		t.Fatalf("ParseLoginKind form_post = %q, %v", got, ok)
	}
	if got, ok := roles.ParseLoginKind(""); !ok || got != roles.LoginNone {
		t.Fatalf("ParseLoginKind empty = %q, %v", got, ok)
	}
	if _, ok := roles.ParseLoginKind("carrier-pigeon"); ok {
		t.Fatal("unknown login kind should not parse")
	}
}

func TestSessionApplyRedactionAndHeaders(t *testing.T) {
	sess := roles.NewSession("alice")
	sess.SetHeader("Authorization", "Bearer top-secret-token")
	sess.SetHeader("X-Trace", "visible")
	sess.SetHeader("X-API-Key", "key-123")
	sess.SetCookie("session", "cookie-secret")
	sess.SetCookie("theme", "dark")

	req, err := http.NewRequest(http.MethodGet, "https://example.test/me", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", "existing=1")
	sess.Apply(req)
	if req.Header.Get("Authorization") != "Bearer top-secret-token" {
		t.Fatalf("authorization = %q", req.Header.Get("Authorization"))
	}
	if req.Header.Get("X-Trace") != "visible" {
		t.Fatalf("x-trace = %q", req.Header.Get("X-Trace"))
	}
	cookie := req.Header.Get("Cookie")
	if !strings.Contains(cookie, "existing=1") || !strings.Contains(cookie, "session=cookie-secret") || !strings.Contains(cookie, "theme=dark") {
		t.Fatalf("cookie header = %q", cookie)
	}

	redacted := sess.Redacted()
	if redacted.Headers["Authorization"] != "Bearer [REDACTED]" {
		t.Fatalf("redacted auth = %q", redacted.Headers["Authorization"])
	}
	if redacted.Headers["X-Trace"] != "visible" {
		t.Fatalf("redacted non-sensitive = %q", redacted.Headers["X-Trace"])
	}
	if redacted.Cookies["session"] != roles.RedactedPlaceholder {
		t.Fatalf("redacted cookie = %q", redacted.Cookies["session"])
	}
	if strings.Contains(redacted.String(), "top-secret-token") || strings.Contains(redacted.String(), "cookie-secret") {
		t.Fatalf("session String leaked secret: %s", redacted.String())
	}
	if sess.Cookies["session"] != "cookie-secret" {
		t.Fatal("Redacted mutated original session")
	}

	headers := roles.RedactHeaders(map[string]string{
		"authorization": "Bearer abc",
		"cookie":        "sid=1",
		"x-trace":       "keep",
	})
	if headers["authorization"] != "Bearer [REDACTED]" || headers["cookie"] != "[REDACTED]" || headers["x-trace"] != "keep" {
		t.Fatalf("RedactHeaders = %+v", headers)
	}
	if got := roles.RedactHeader("Proxy-Authorization", "Basic Zm9v"); got != roles.RedactedPlaceholder {
		t.Fatalf("proxy auth = %q", got)
	}
	if got := roles.RedactHeader("Authorization", "opaque"); got != roles.RedactedPlaceholder {
		t.Fatalf("opaque auth = %q", got)
	}
}
