// Package roles models test accounts and login flows for access-control
// testing. Roles reference credentials by environment variable name or file
// path so role definitions never need to embed secrets.
package roles

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Type identifies the kind of account a role represents.
type Type string

const (
	TypeAnonymous Type = "anonymous"
	TypeUserA     Type = "user_a"
	TypeUserB     Type = "user_b"
	TypeAdmin     Type = "admin"
	TypeCustom    Type = "custom"
)

// ParseType normalizes common role type spellings to a canonical Type.
func ParseType(raw string) (Type, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "anonymous", "anon", "guest", "unauthenticated", "none":
		return TypeAnonymous, true
	case "user_a", "user-a", "usera", "user a", "a":
		return TypeUserA, true
	case "user_b", "user-b", "userb", "user b", "b":
		return TypeUserB, true
	case "admin", "administrator", "superuser", "root":
		return TypeAdmin, true
	case "custom", "other":
		return TypeCustom, true
	}
	return "", false
}

// UnmarshalJSON accepts canonical names as well as common aliases.
func (t *Type) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if parsed, ok := ParseType(raw); ok {
		*t = parsed
		return nil
	}
	*t = Type(strings.TrimSpace(raw))
	return nil
}

// CredentialRef points at a secret stored in an environment variable or a
// file. It never contains the secret itself.
type CredentialRef struct {
	Env  string `json:"env,omitempty"`
	File string `json:"file,omitempty"`
}

// IsZero reports whether the reference points nowhere.
func (c CredentialRef) IsZero() bool {
	return strings.TrimSpace(c.Env) == "" && strings.TrimSpace(c.File) == ""
}

// Validate checks that exactly one backing source is selected.
func (c CredentialRef) Validate() error {
	env := strings.TrimSpace(c.Env)
	file := strings.TrimSpace(c.File)
	if env == "" && file == "" {
		return errors.New("credential reference is empty")
	}
	if env != "" && file != "" {
		return errors.New("credential reference sets both env and file")
	}
	return nil
}

// String renders the reference in its canonical "env:NAME" / "file:PATH" form.
func (c CredentialRef) String() string {
	env := strings.TrimSpace(c.Env)
	file := strings.TrimSpace(c.File)
	switch {
	case env != "" && file == "":
		return "env:" + env
	case file != "" && env == "":
		return "file:" + file
	case env != "" && file != "":
		return "env:" + env + "|file:" + file
	default:
		return ""
	}
}

// ParseCredentialRef parses "env:NAME", "file:PATH", or a bare value. Bare
// values that look like paths are treated as file paths, otherwise as an
// environment variable name.
func ParseCredentialRef(raw string) CredentialRef {
	value := strings.TrimSpace(raw)
	if value == "" {
		return CredentialRef{}
	}
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "env:") {
		return CredentialRef{Env: strings.TrimSpace(value[len("env:"):])}
	}
	if strings.HasPrefix(lower, "file:") {
		return CredentialRef{File: strings.TrimSpace(value[len("file:"):])}
	}
	if looksLikePath(value) {
		return CredentialRef{File: value}
	}
	return CredentialRef{Env: value}
}

func looksLikePath(value string) bool {
	return strings.ContainsAny(value, `/\`) || strings.HasPrefix(value, ".") || strings.HasPrefix(value, "~")
}

// MarshalJSON encodes a reference as a compact string, or null when empty.
func (c CredentialRef) MarshalJSON() ([]byte, error) {
	if c.IsZero() {
		return []byte("null"), nil
	}
	if strings.TrimSpace(c.Env) != "" && strings.TrimSpace(c.File) != "" {
		type plain CredentialRef
		return json.Marshal(plain(c))
	}
	return json.Marshal(c.String())
}

// UnmarshalJSON accepts either a string shorthand or an {env, file} object.
func (c *CredentialRef) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "null" || trimmed == "" {
		*c = CredentialRef{}
		return nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var raw string
		if err := json.Unmarshal(data, &raw); err != nil {
			return err
		}
		*c = ParseCredentialRef(raw)
		return nil
	}
	type plain CredentialRef
	var out plain
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	*c = CredentialRef(out)
	return nil
}

// Resolve reads the referenced secret from the process environment or disk.
func (c CredentialRef) Resolve() (string, error) {
	return c.ResolveWith(os.Getenv, os.ReadFile)
}

// ResolveWith is Resolve with injectable environment lookup and file reader.
// Error messages contain only the reference, never the resolved value.
func (c CredentialRef) ResolveWith(env func(string) string, readFile func(string) ([]byte, error)) (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	if name := strings.TrimSpace(c.Env); name != "" {
		if env == nil {
			env = os.Getenv
		}
		value := strings.TrimSpace(env(name))
		if value == "" {
			return "", fmt.Errorf("credential env %q is unset or empty", name)
		}
		return value, nil
	}
	path := strings.TrimSpace(c.File)
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			path = filepath.Join(home, path[2:])
		}
	}
	if readFile == nil {
		readFile = os.ReadFile
	}
	data, err := readFile(path)
	if err != nil {
		return "", fmt.Errorf("read credential file %q: %w", path, err)
	}
	value := strings.TrimRight(string(data), "\r\n")
	if strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("credential file %q is empty", path)
	}
	return value, nil
}

// Credentials is a set of references used by login flows.
type Credentials struct {
	Username CredentialRef            `json:"username,omitzero"`
	Password CredentialRef            `json:"password,omitzero"`
	Token    CredentialRef            `json:"token,omitzero"`
	Cookie   CredentialRef            `json:"cookie,omitzero"`
	Fields   map[string]CredentialRef `json:"fields,omitempty"`
}

// LoginKind selects how a session is obtained for a role.
type LoginKind string

const (
	LoginNone   LoginKind = "none"
	LoginForm   LoginKind = "form"
	LoginJSON   LoginKind = "json"
	LoginBearer LoginKind = "bearer"
	LoginCookie LoginKind = "cookie"
)

// ParseLoginKind normalizes login flow names and common aliases.
func ParseLoginKind(raw string) (LoginKind, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "none", "nosession", "no_session", "static":
		return LoginNone, true
	case "form", "form_post", "form-post", "formpost", "urlencoded":
		return LoginForm, true
	case "json", "json_post", "json-post", "jsonpost":
		return LoginJSON, true
	case "bearer", "bearer_token", "bearer-token", "token", "static_token":
		return LoginBearer, true
	case "cookie", "cookie_session", "cookie-session", "session":
		return LoginCookie, true
	}
	return "", false
}

// LoginFlow describes how to turn a role's credential references into a
// session. Bearer and cookie flows are static; form and json flows send one
// HTTP request and capture response cookies and headers.
type LoginFlow struct {
	Kind           LoginKind         `json:"kind"`
	URL            string            `json:"url,omitempty"`
	Method         string            `json:"method,omitempty"`
	UsernameField  string            `json:"username_field,omitempty"`
	PasswordField  string            `json:"password_field,omitempty"`
	TOTPField      string            `json:"totp_field,omitempty"`
	ExtraFields    map[string]string `json:"extra_fields,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	SuccessStatus  []int             `json:"success_status,omitempty"`
	SuccessMarker  string            `json:"success_marker,omitempty"`
	FailureMarker  string            `json:"failure_marker,omitempty"`
	CookieNames    []string          `json:"cookie_names,omitempty"`
	CaptureHeaders []string          `json:"capture_headers,omitempty"`
	TokenField     string            `json:"token_field,omitempty"`
	MaxBodyBytes   int64             `json:"max_body_bytes,omitempty"`
}

// TOTPConfig configures a time-based one-time password generator used during
// login. Only the standard HMAC-SHA1 construction is supported.
type TOTPConfig struct {
	Secret CredentialRef    `json:"secret"`
	Digits int              `json:"digits,omitempty"`
	Period int              `json:"period,omitempty"`
	Skew   int              `json:"skew,omitempty"`
	Now    func() time.Time `json:"-"`
}

// CodeAt returns the current TOTP code at the supplied time.
func (c *TOTPConfig) CodeAt(at time.Time) (string, error) {
	if c == nil {
		return "", errors.New("totp is not configured")
	}
	secret, err := c.Secret.Resolve()
	if err != nil {
		return "", err
	}
	return GenerateTOTPWithPeriod(secret, at, c.Digits, c.Period)
}

// Code returns the TOTP code using the configured clock (or time.Now).
func (c *TOTPConfig) Code() (string, error) {
	if c == nil {
		return "", errors.New("totp is not configured")
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	return c.CodeAt(now())
}

// Role is a test account definition.
type Role struct {
	ID          string            `json:"id"`
	Name        string            `json:"name,omitempty"`
	Type        Type              `json:"type"`
	Description string            `json:"description,omitempty"`
	Credentials *Credentials      `json:"credentials,omitempty"`
	Login       *LoginFlow        `json:"login,omitempty"`
	TOTP        *TOTPConfig       `json:"totp,omitempty"`
	Session     *Session          `json:"session,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
}

// NewRole builds a role with an explicit id and type.
func NewRole(id string, roleType Type) Role {
	return Role{ID: id, Type: roleType}
}

// AnonymousRole returns the conventional unauthenticated role.
func AnonymousRole() Role {
	return Role{ID: "anonymous", Name: "Anonymous", Type: TypeAnonymous}
}

// EffectiveType returns the canonical role type, inferring anonymous when no
// authentication material is configured.
func (r Role) EffectiveType() Type {
	if r.Type != "" {
		if parsed, ok := ParseType(string(r.Type)); ok {
			return parsed
		}
		return r.Type
	}
	if r.Login == nil && r.Credentials == nil && r.Session == nil {
		return TypeAnonymous
	}
	return TypeCustom
}

// IsAnonymous reports whether the role represents an unauthenticated caller.
func (r Role) IsAnonymous() bool { return r.EffectiveType() == TypeAnonymous }

// IsAdmin reports whether the role is the administrative role.
func (r Role) IsAdmin() bool { return r.EffectiveType() == TypeAdmin }

// Label returns a non-empty identifier suitable for logs and error messages.
func (r Role) Label() string {
	if id := strings.TrimSpace(r.ID); id != "" {
		return id
	}
	if name := strings.TrimSpace(r.Name); name != "" {
		return name
	}
	if t := string(r.EffectiveType()); t != "" {
		return t
	}
	return "role"
}

// Matches reports whether ref names this role by id, type (including aliases),
// or display name.
func (r Role) Matches(ref string) bool {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return false
	}
	if strings.EqualFold(ref, strings.TrimSpace(r.ID)) || (r.Name != "" && strings.EqualFold(ref, strings.TrimSpace(r.Name))) {
		return true
	}
	if parsed, ok := ParseType(ref); ok {
		return parsed == r.EffectiveType()
	}
	return strings.EqualFold(ref, string(r.EffectiveType()))
}

// Redacted returns a copy with session secrets masked.
func (r Role) Redacted() Role {
	out := r
	if r.Session != nil {
		out.Session = r.Session.Redacted()
	}
	if r.Headers != nil {
		out.Headers = RedactHeaders(r.Headers)
	}
	return out
}
