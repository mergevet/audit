package roles

import (
	"net/http"
	"sort"
	"strings"
)

// RedactedPlaceholder replaces secret values in redacted session views.
const RedactedPlaceholder = "[REDACTED]"

var sensitiveHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
	"x-auth-token":        true,
	"x-access-token":      true,
	"x-session-token":     true,
	"x-csrf-token":        false,
}

// Session holds the headers and cookies obtained for a role.
type Session struct {
	RoleID  string            `json:"role_id,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Cookies map[string]string `json:"cookies,omitempty"`
}

// NewSession returns an empty session for roleID.
func NewSession(roleID string) *Session {
	return &Session{RoleID: roleID}
}

// Clone returns a deep copy of the session.
func (s *Session) Clone() *Session {
	if s == nil {
		return nil
	}
	out := &Session{RoleID: s.RoleID}
	if s.Headers != nil {
		out.Headers = make(map[string]string, len(s.Headers))
		for k, v := range s.Headers {
			out.Headers[k] = v
		}
	}
	if s.Cookies != nil {
		out.Cookies = make(map[string]string, len(s.Cookies))
		for k, v := range s.Cookies {
			out.Cookies[k] = v
		}
	}
	return out
}

// IsEmpty reports whether the session carries no headers or cookies.
func (s *Session) IsEmpty() bool {
	return s == nil || (len(s.Headers) == 0 && len(s.Cookies) == 0)
}

// SetHeader sets a header value on the session, creating the map if needed.
func (s *Session) SetHeader(name, value string) {
	if s == nil {
		return
	}
	if s.Headers == nil {
		s.Headers = map[string]string{}
	}
	s.Headers[http.CanonicalHeaderKey(name)] = value
}

// SetCookie stores a cookie value on the session.
func (s *Session) SetCookie(name, value string) {
	if s == nil {
		return
	}
	if s.Cookies == nil {
		s.Cookies = map[string]string{}
	}
	s.Cookies[name] = value
}

// CookieHeader renders session cookies in deterministic name order.
func (s *Session) CookieHeader() string {
	if s == nil || len(s.Cookies) == 0 {
		return ""
	}
	names := make([]string, 0, len(s.Cookies))
	for name := range s.Cookies {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, name+"="+s.Cookies[name])
	}
	return strings.Join(parts, "; ")
}

// Apply attaches the session's headers and cookies to an HTTP request. If the
// request already has a Cookie header, session cookies are appended to it.
func (s *Session) Apply(req *http.Request) {
	if s == nil || req == nil {
		return
	}
	for name, value := range s.Headers {
		if strings.EqualFold(name, "Cookie") {
			continue
		}
		req.Header.Set(name, value)
	}
	cookie := s.CookieHeader()
	if cookie == "" && s.Headers != nil {
		for name, value := range s.Headers {
			if strings.EqualFold(name, "Cookie") && value != "" {
				cookie = value
				break
			}
		}
	}
	if cookie != "" {
		if existing := req.Header.Get("Cookie"); existing != "" {
			req.Header.Set("Cookie", existing+"; "+cookie)
		} else {
			req.Header.Set("Cookie", cookie)
		}
	}
}

// Header returns the session as an http.Header.
func (s *Session) Header() http.Header {
	header := http.Header{}
	if s == nil {
		return header
	}
	for name, value := range s.Headers {
		if strings.EqualFold(name, "Cookie") {
			continue
		}
		header.Set(name, value)
	}
	if cookie := s.CookieHeader(); cookie != "" {
		if existing := header.Get("Cookie"); existing != "" {
			header.Set("Cookie", existing+"; "+cookie)
		} else {
			header.Set("Cookie", cookie)
		}
	} else {
		for name, value := range s.Headers {
			if strings.EqualFold(name, "Cookie") && value != "" {
				header.Set("Cookie", value)
			}
		}
	}
	return header
}

// Redacted returns a copy with sensitive header and cookie values masked.
func (s *Session) Redacted() *Session {
	if s == nil {
		return nil
	}
	out := &Session{RoleID: s.RoleID}
	if s.Headers != nil {
		out.Headers = RedactHeaders(s.Headers)
	}
	if s.Cookies != nil {
		out.Cookies = make(map[string]string, len(s.Cookies))
		for name := range s.Cookies {
			out.Cookies[name] = RedactedPlaceholder
		}
	}
	return out
}

// String returns a redacted, human safe description of the session.
func (s *Session) String() string {
	if s == nil {
		return "session(<nil>)"
	}
	r := s.Redacted()
	keys := make([]string, 0, len(r.Headers))
	for k := range r.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("session(")
	if r.RoleID != "" {
		b.WriteString("role=" + r.RoleID)
	}
	for _, k := range keys {
		b.WriteString(" " + k + "=" + r.Headers[k])
	}
	for _, name := range sortedKeys(r.Cookies) {
		b.WriteString(" cookie:" + name + "=" + r.Cookies[name])
	}
	b.WriteString(")")
	return b.String()
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// RedactHeader masks a single header value when the header is sensitive.
// Authorization keeps its scheme prefix (for example "Bearer [REDACTED]").
func RedactHeader(name, value string) string {
	if !sensitiveHeaders[strings.ToLower(strings.TrimSpace(name))] {
		return value
	}
	if strings.EqualFold(strings.TrimSpace(name), "authorization") {
		fields := strings.Fields(value)
		if len(fields) >= 2 {
			return fields[0] + " " + RedactedPlaceholder
		}
	}
	return RedactedPlaceholder
}

// RedactHeaders returns a copy of headers with sensitive values masked.
func RedactHeaders(headers map[string]string) map[string]string {
	if headers == nil {
		return nil
	}
	out := make(map[string]string, len(headers))
	for name, value := range headers {
		out[name] = RedactHeader(name, value)
	}
	return out
}
