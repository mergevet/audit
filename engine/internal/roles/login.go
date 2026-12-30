package roles

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// HTTPDoer is the minimal HTTP client interface used for login flows. Both
// *http.Client and test doubles satisfy it.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

var defaultLoginClient = &http.Client{Timeout: 15 * time.Second}

const defaultLoginBodyLimit = 1 << 20

// Login builds a session for role. Static flows (none, bearer, cookie) make
// no HTTP request; form and json flows submit one request through httpClient
// and capture the response cookies and requested headers. A nil httpClient
// uses a shared client with a sane timeout.
func Login(ctx context.Context, role Role, httpClient HTTPDoer) (*Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	flow := LoginFlow{Kind: LoginNone}
	if role.Login != nil {
		flow = *role.Login
	}
	kind, ok := ParseLoginKind(string(flow.Kind))
	if !ok {
		return nil, fmt.Errorf("role %q: unknown login kind %q", role.Label(), flow.Kind)
	}
	var sess *Session
	if role.Session != nil {
		sess = role.Session.Clone()
	} else {
		sess = NewSession(role.Label())
	}
	if sess.RoleID == "" {
		sess.RoleID = role.Label()
	}
	for name, value := range role.Headers {
		sess.SetHeader(name, value)
	}

	switch kind {
	case LoginNone:
		return sess, nil
	case LoginBearer:
		token, err := resolveBearerToken(role)
		if err != nil {
			return nil, err
		}
		if err := validateHeaderValue(token); err != nil {
			return nil, fmt.Errorf("role %q: bearer token %w", role.Label(), err)
		}
		sess.SetHeader("Authorization", "Bearer "+token)
		return sess, nil
	case LoginCookie:
		cookies, err := resolveCookieSession(role)
		if err != nil {
			return nil, err
		}
		for name, value := range cookies {
			sess.SetCookie(name, value)
		}
		return sess, nil
	case LoginForm, LoginJSON:
		return loginWithRequest(ctx, role, flow, kind, sess, httpClient)
	default:
		return nil, fmt.Errorf("role %q: unsupported login kind %q", role.Label(), kind)
	}
}

func resolveBearerToken(role Role) (string, error) {
	if role.Credentials == nil || role.Credentials.Token.IsZero() {
		return "", fmt.Errorf("role %q: bearer login requires credentials.token", role.Label())
	}
	token, err := role.Credentials.Token.Resolve()
	if err != nil {
		return "", fmt.Errorf("role %q: %w", role.Label(), err)
	}
	return strings.TrimSpace(token), nil
}

func resolveCookieSession(role Role) (map[string]string, error) {
	if role.Credentials == nil || role.Credentials.Cookie.IsZero() {
		return nil, fmt.Errorf("role %q: cookie login requires credentials.cookie", role.Label())
	}
	raw, err := role.Credentials.Cookie.Resolve()
	if err != nil {
		return nil, fmt.Errorf("role %q: %w", role.Label(), err)
	}
	cookies, err := parseCookieHeader(raw)
	if err != nil {
		return nil, fmt.Errorf("role %q: %w", role.Label(), err)
	}
	return cookies, nil
}

var cookieAttributes = map[string]bool{
	"path": true, "domain": true, "expires": true, "max-age": true,
	"secure": true, "httponly": true, "samesite": true, "partitioned": true,
	"priority": true,
}

func parseCookieHeader(raw string) (map[string]string, error) {
	cookies := map[string]string{}
	for _, segment := range strings.Split(raw, ";") {
		segment = strings.TrimSpace(segment)
		if segment == "" {
			continue
		}
		name, value, found := strings.Cut(segment, "=")
		name = strings.TrimSpace(name)
		if !found {
			if cookieAttributes[strings.ToLower(segment)] {
				continue
			}
			return nil, fmt.Errorf("invalid cookie credential segment %q", segment)
		}
		if name == "" {
			return nil, errors.New("invalid cookie credential: empty cookie name")
		}
		if cookieAttributes[strings.ToLower(name)] {
			continue
		}
		cookies[name] = strings.TrimSpace(value)
	}
	if len(cookies) == 0 {
		return nil, errors.New("cookie credential contains no cookies")
	}
	return cookies, nil
}

func validateHeaderValue(value string) error {
	if strings.ContainsAny(value, "\r\n") {
		return errors.New("contains a newline")
	}
	return nil
}

func resolveField(cred CredentialRef, label, roleLabel string) (string, error) {
	if cred.IsZero() {
		return "", fmt.Errorf("role %q: %s credential reference is missing", roleLabel, label)
	}
	value, err := cred.Resolve()
	if err != nil {
		return "", fmt.Errorf("role %q: %w", roleLabel, err)
	}
	return value, nil
}

func loginWithRequest(ctx context.Context, role Role, flow LoginFlow, kind LoginKind, sess *Session, httpClient HTTPDoer) (*Session, error) {
	if strings.TrimSpace(flow.URL) == "" {
		return nil, fmt.Errorf("role %q: %s login requires a url", role.Label(), kind)
	}
	parsed, err := url.Parse(strings.TrimSpace(flow.URL))
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("role %q: invalid login url %q", role.Label(), flow.URL)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("role %q: login url must use http or https", role.Label())
	}
	method := strings.ToUpper(strings.TrimSpace(flow.Method))
	if method == "" {
		method = http.MethodPost
	}

	creds := role.Credentials
	if creds == nil {
		creds = &Credentials{}
	}
	fields := map[string]string{}
	for name, value := range flow.ExtraFields {
		fields[name] = value
	}
	for name, ref := range creds.Fields {
		value, err := resolveField(ref, "field "+name, role.Label())
		if err != nil {
			return nil, err
		}
		fields[name] = value
	}
	usernameField := strings.TrimSpace(flow.UsernameField)
	if usernameField == "" {
		usernameField = "username"
	}
	passwordField := strings.TrimSpace(flow.PasswordField)
	if passwordField == "" {
		passwordField = "password"
	}
	username, err := resolveField(creds.Username, "username", role.Label())
	if err != nil {
		return nil, err
	}
	password, err := resolveField(creds.Password, "password", role.Label())
	if err != nil {
		return nil, err
	}
	fields[usernameField] = username
	fields[passwordField] = password
	if role.TOTP != nil {
		code, err := role.TOTP.Code()
		if err != nil {
			return nil, fmt.Errorf("role %q: %w", role.Label(), err)
		}
		totpField := strings.TrimSpace(flow.TOTPField)
		if totpField == "" {
			totpField = "totp"
		}
		fields[totpField] = code
	}

	var body []byte
	contentType := "application/x-www-form-urlencoded"
	if kind == LoginJSON {
		payload := make(map[string]string, len(fields))
		for name, value := range fields {
			payload[name] = value
		}
		body, err = json.Marshal(payload)
		contentType = "application/json"
	} else {
		values := url.Values{}
		for name, value := range fields {
			values.Set(name, value)
		}
		body = []byte(values.Encode())
	}
	if err != nil {
		return nil, fmt.Errorf("role %q: encode login body: %w", role.Label(), err)
	}

	req, err := http.NewRequestWithContext(ctx, method, parsed.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("role %q: build login request: %w", role.Label(), err)
	}
	for name, value := range flow.Headers {
		req.Header.Set(name, value)
	}
	if req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", contentType)
	}
	if kind == LoginJSON && req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}

	client := httpClient
	if client == nil {
		client = defaultLoginClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("role %q: login request failed: %w", role.Label(), err)
	}
	defer resp.Body.Close()

	limit := flow.MaxBodyBytes
	if limit <= 0 {
		limit = defaultLoginBodyLimit
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("role %q: read login response: %w", role.Label(), err)
	}
	if int64(len(data)) > limit {
		data = data[:limit]
	}

	if err := checkLoginSuccess(role.Label(), flow, resp.StatusCode, data); err != nil {
		return nil, err
	}

	if flow.TokenField != "" {
		var payload map[string]any
		if err := json.Unmarshal(data, &payload); err != nil {
			return nil, fmt.Errorf("role %q: login response is not a JSON object for token_field", role.Label())
		}
		token, ok := payload[flow.TokenField].(string)
		if !ok || strings.TrimSpace(token) == "" {
			return nil, fmt.Errorf("role %q: token_field %q missing or not a string", role.Label(), flow.TokenField)
		}
		token = strings.TrimSpace(token)
		if err := validateHeaderValue(token); err != nil {
			return nil, fmt.Errorf("role %q: login token %w", role.Label(), err)
		}
		sess.SetHeader("Authorization", "Bearer "+token)
	}

	cookieFilter := map[string]bool{}
	for _, name := range flow.CookieNames {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			cookieFilter[trimmed] = true
		}
	}
	for _, cookie := range resp.Cookies() {
		if len(cookieFilter) > 0 && !cookieFilter[cookie.Name] {
			continue
		}
		sess.SetCookie(cookie.Name, cookie.Value)
	}
	for _, name := range flow.CaptureHeaders {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		values := resp.Header.Values(name)
		if len(values) == 0 {
			continue
		}
		value := strings.Join(values, ", ")
		if err := validateHeaderValue(value); err != nil {
			value = strings.ReplaceAll(strings.ReplaceAll(value, "\r", " "), "\n", " ")
		}
		sess.SetHeader(name, value)
	}
	return sess, nil
}

func checkLoginSuccess(roleLabel string, flow LoginFlow, status int, body []byte) error {
	okStatus := false
	if len(flow.SuccessStatus) > 0 {
		for _, allowed := range flow.SuccessStatus {
			if status == allowed {
				okStatus = true
				break
			}
		}
	} else {
		okStatus = status >= 200 && status < 400
	}
	if !okStatus {
		return fmt.Errorf("role %q: login failed with HTTP %d", roleLabel, status)
	}
	if flow.FailureMarker != "" && bytes.Contains(body, []byte(flow.FailureMarker)) {
		return fmt.Errorf("role %q: login failed (failure marker present, HTTP %d)", roleLabel, status)
	}
	if flow.SuccessMarker != "" && !bytes.Contains(body, []byte(flow.SuccessMarker)) {
		return fmt.Errorf("role %q: login failed (success marker missing, HTTP %d)", roleLabel, status)
	}
	return nil
}
