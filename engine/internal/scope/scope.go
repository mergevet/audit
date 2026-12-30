// Package scope implements program scope matching and egress allowlist
// helpers, ported from src/scope.js.
//
// Supported scope patterns:
//
//	api.acme.test        exact host
//	*.acme.test          wildcard: matches subdomains at any depth
//	                     (a.b.acme.test) AND the apex (acme.test)
//	*                    bare wildcard: matches any host
//	192.168.1.10         IPv4 literal (exact)
//	10.0.0.0/8           IPv4 CIDR
//	api.acme.test:8443   optional port; a pattern without a port matches any port
//
// Entries may also be written as URLs (https://api.acme.test) or with a single
// trailing slash (admin.acme.test/). Path-scoped entries are not supported and
// return a ScopeError. Hostnames are canonicalized to lowercase ASCII/punycode.
// A wildcard "*" is only valid as a bare "*" or as the leading label "*.domain";
// wildcards in any other position (api.*.acme.test, *.acme.*) return a
// ScopeError.
//
// Matching is case-insensitive and ignores a trailing dot on hostnames.
package scope

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Match reasons returned in Result.Reason.
const (
	ReasonInScope       = "in_scope"
	ReasonOutOfScope    = "out_of_scope"
	ReasonNoInScope     = "no_in_scope"
	ReasonNotInScope    = "not_in_scope"
	ReasonInvalidTarget = "invalid_target"
)

// Scope is a normalized program scope: allowed ("in") and excluded ("out")
// entries. Out-of-scope entries always win over in-scope entries.
type Scope struct {
	In  []string `json:"in"`
	Out []string `json:"out"`
}

// Result is the outcome of matching a URL or host against a scope.
type Result struct {
	InScope    bool   `json:"in_scope"`
	Host       string `json:"host"`
	Port       string `json:"port"`
	MatchedIn  string `json:"matched_in,omitempty"`
	MatchedOut string `json:"matched_out,omitempty"`
	Reason     string `json:"reason"`
}

// ScopeError describes an invalid scope entry or an out-of-scope host.
type ScopeError struct {
	Message    string
	Host       string
	Port       string
	Reason     string
	MatchedIn  string
	MatchedOut string
	Entry      string
}

func (e *ScopeError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("scope error: %s", e.Reason)
}

func scopeErr(entry, msg string) error {
	return &ScopeError{Message: msg, Entry: entry}
}

// ---------------------------------------------------------------------------
// Host canonicalization (lowercase + basic IDNA/punycode).
// ---------------------------------------------------------------------------

// toASCIIHost lowercases host and converts non-ASCII labels to punycode
// (xn--...) using a minimal RFC 3492 encoder.
func toASCIIHost(host string) string {
	host = strings.ToLower(host)
	if host == "" {
		return ""
	}
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if label == "" || isASCII(label) {
			labels[i] = label
			continue
		}
		labels[i] = "xn--" + punycodeEncode([]rune(label))
	}
	return strings.Join(labels, ".")
}

func isASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] >= 0x80 {
			return false
		}
	}
	return true
}

const (
	punyBase        = 36
	punyTMin        = 1
	punyTMax        = 26
	punySkew        = 38
	punyDamp        = 700
	punyInitialBias = 72
	punyInitialN    = 128
)

func punycodeEncode(input []rune) string {
	var output []byte
	basic := 0
	for _, r := range input {
		if r < 0x80 {
			output = append(output, byte(r))
			basic++
		}
	}
	h := basic
	if basic > 0 {
		output = append(output, '-')
	}
	n := rune(punyInitialN)
	delta := 0
	bias := punyInitialBias
	for h < len(input) {
		m := rune(0x7fffffff)
		for _, r := range input {
			if r >= n && r < m {
				m = r
			}
		}
		delta += int(m-n) * (h + 1)
		n = m
		for _, r := range input {
			if r < n {
				delta++
			}
			if r == n {
				q := delta
				for k := punyBase; ; k += punyBase {
					t := k - bias
					if t < punyTMin {
						t = punyTMin
					} else if t > punyTMax {
						t = punyTMax
					}
					if q < t {
						break
					}
					output = append(output, punyDigit(t+(q-t)%(punyBase-t)))
					q = (q - t) / (punyBase - t)
				}
				output = append(output, punyDigit(q))
				bias = punyAdapt(delta, h+1, h == basic)
				delta = 0
				h++
			}
		}
		delta++
		n++
	}
	return string(output)
}

func punyDigit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + d - 26)
}

func punyAdapt(delta, numPoints int, firstTime bool) int {
	if firstTime {
		delta /= punyDamp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	for delta > ((punyBase-punyTMin)*punyTMax)/2 {
		delta /= punyBase - punyTMin
		k += punyBase
	}
	return k + (punyBase-punyTMin+1)*delta/(delta+punySkew)
}

// ---------------------------------------------------------------------------
// IPv4 helpers.
// ---------------------------------------------------------------------------

func ipv4ToInt(ip string) (uint32, bool) {
	parts := strings.Split(strings.TrimSpace(ip), ".")
	if len(parts) != 4 {
		return 0, false
	}
	var out uint32
	for _, part := range parts {
		if part == "" || len(part) > 3 {
			return 0, false
		}
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return 0, false
			}
		}
		n, err := strconv.Atoi(part)
		if err != nil || n > 255 {
			return 0, false
		}
		out = (out << 8) | uint32(n)
	}
	return out, true
}

func ipv4FromInt(value uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", (value>>24)&255, (value>>16)&255, (value>>8)&255, value&255)
}

func ipv4Like(host string) bool {
	if host == "" {
		return false
	}
	dots := 0
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c == '.' {
			dots++
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return dots == 3
}

// splitHostPort splits an optional numeric port from a host. Bracketed IPv6
// literals are supported.
func splitHostPort(raw string) (host, port string) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", ""
	}
	if strings.HasPrefix(value, "[") {
		end := strings.Index(value, "]")
		if end != -1 {
			host := value[1:end]
			rest := value[end+1:]
			if strings.HasPrefix(rest, ":") {
				return host, rest[1:]
			}
			return host, ""
		}
	}
	first := strings.Index(value, ":")
	last := strings.LastIndex(value, ":")
	if first != -1 && first == last {
		p := value[last+1:]
		if isDigits(p) {
			return value[:last], p
		}
	}
	return value, ""
}

func isDigits(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func stripTrailingDot(host string) string {
	value := strings.TrimSpace(host)
	for strings.HasSuffix(value, ".") {
		value = value[:len(value)-1]
	}
	return value
}

func hasSchemePrefix(value string) bool {
	i := strings.Index(value, "://")
	if i <= 0 {
		return false
	}
	for idx := 0; idx < i; idx++ {
		c := value[idx]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if idx == 0 {
			if !isAlpha {
				return false
			}
			continue
		}
		if !isAlpha && !isDigit && c != '+' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func extractAuthority(raw string, hasScheme bool) string {
	rest := raw
	if hasScheme {
		if i := strings.Index(rest, "://"); i >= 0 {
			rest = rest[i+3:]
		}
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		return rest[:i]
	}
	return rest
}

// explicitPortFromAuthority mirrors the JS helper: it returns (port, ok) where
// ok is false for malformed authorities.
func explicitPortFromAuthority(authority string) (string, bool) {
	value := authority
	if strings.HasPrefix(value, "[") {
		end := strings.Index(value, "]")
		if end == -1 {
			return "", false
		}
		rest := value[end+1:]
		if rest == "" {
			return "", true
		}
		if !strings.HasPrefix(rest, ":") {
			return "", false
		}
		return rest[1:], true
	}
	colon := strings.Index(value, ":")
	if colon == -1 {
		return "", true
	}
	if colon != strings.LastIndex(value, ":") {
		return "", false
	}
	return value[colon+1:], true
}

// ---------------------------------------------------------------------------
// Pattern canonicalization.
// ---------------------------------------------------------------------------

// Canonicalize normalizes a single scope pattern. Empty input yields "".
func Canonicalize(pattern string) (string, error) {
	value := strings.TrimSpace(pattern)
	if value == "" {
		return "", nil
	}
	hasScheme := hasSchemePrefix(value)

	if !hasScheme && strings.Contains(value, "/") {
		withoutTrailingSlash := strings.TrimSuffix(value, "/")
		if strings.Contains(withoutTrailingSlash, "/") {
			slash := strings.Index(withoutTrailingSlash, "/")
			base := withoutTrailingSlash[:slash]
			prefixPart := withoutTrailingSlash[slash+1:]
			if baseInt, ok := ipv4ToInt(base); ok {
				if len(prefixPart) < 1 || len(prefixPart) > 2 || !isDigits(prefixPart) {
					return "", scopeErr(value, fmt.Sprintf("invalid CIDR in scope entry: %s", value))
				}
				prefix, err := strconv.Atoi(prefixPart)
				if err != nil || prefix > 32 {
					return "", scopeErr(value, fmt.Sprintf("invalid CIDR in scope entry: %s", value))
				}
				return fmt.Sprintf("%s/%d", ipv4FromInt(baseInt), prefix), nil
			}
			return "", scopeErr(value, fmt.Sprintf("scope entry has an unsupported path (path-scoped entries are not supported): %s", value))
		}
	}

	parseInput := value
	if !hasScheme {
		parseInput = "https://" + value
	}
	u, err := url.Parse(parseInput)
	if err != nil {
		return "", scopeErr(value, fmt.Sprintf("invalid scope entry: %s", value))
	}
	if hasScheme {
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", scopeErr(value, fmt.Sprintf("invalid scope entry scheme: %s", value))
		}
	}
	if u.User != nil {
		return "", scopeErr(value, fmt.Sprintf("invalid scope entry (userinfo is not supported): %s", value))
	}
	if u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", scopeErr(value, fmt.Sprintf("scope entry has an unsupported path (path-scoped entries are not supported): %s", value))
	}

	host := toASCIIHost(stripTrailingDot(u.Hostname()))
	if host == "" {
		return "", scopeErr(value, fmt.Sprintf("invalid scope entry: %s", value))
	}
	if strings.Contains(host, "*") {
		validWildcard := host == "*" || (strings.HasPrefix(host, "*.") && len(host) > 2 && !strings.Contains(host[2:], "*"))
		if !validWildcard {
			return "", scopeErr(value, fmt.Sprintf("invalid wildcard in scope entry (only leading '*.' or bare '*' is supported): %s", value))
		}
	}
	if ipv4Like(host) {
		if _, ok := ipv4ToInt(host); !ok {
			return "", scopeErr(value, fmt.Sprintf("invalid scope entry: %s", value))
		}
	}

	authority := extractAuthority(value, hasScheme)
	if strings.HasSuffix(authority, ":") {
		return "", scopeErr(value, fmt.Sprintf("invalid port in scope entry: %s", value))
	}
	rawPort, ok := explicitPortFromAuthority(authority)
	if !ok {
		return "", scopeErr(value, fmt.Sprintf("invalid port in scope entry: %s", value))
	}
	port := ""
	if rawPort != "" {
		if !isDigits(rawPort) {
			return "", scopeErr(value, fmt.Sprintf("invalid port in scope entry: %s", value))
		}
		n, err := strconv.Atoi(rawPort)
		if err != nil || n > 65535 {
			return "", scopeErr(value, fmt.Sprintf("invalid port in scope entry: %s", value))
		}
		port = strconv.Itoa(n)
	} else if p := u.Port(); p != "" {
		port = p
	}
	if port != "" {
		return host + ":" + port, nil
	}
	return host, nil
}

// normalizeTargetHost parses a URL or bare host into a canonical host and
// effective port (defaulting to 443 for https and 80 for http).
func normalizeTargetHost(raw string) (host, port string, ok bool) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", "", false
	}
	hasScheme := hasSchemePrefix(value)
	parseInput := value
	if !hasScheme {
		parseInput = "https://" + value
	}
	u, err := url.Parse(parseInput)
	if err != nil {
		return "", "", false
	}
	host = toASCIIHost(stripTrailingDot(u.Hostname()))
	if host == "" {
		return "", "", false
	}
	authority := extractAuthority(value, hasScheme)
	rawPort, valid := explicitPortFromAuthority(authority)
	if !valid {
		return "", "", false
	}
	if rawPort != "" {
		if !isDigits(rawPort) {
			return "", "", false
		}
		n, err := strconv.Atoi(rawPort)
		if err != nil || n > 65535 {
			return "", "", false
		}
		port = strconv.Itoa(n)
	} else if p := u.Port(); p != "" {
		port = p
	}
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return host, port, true
}

// ParseTarget parses a URL or bare host into its host and port.
func ParseTarget(raw string) (host, port string, err error) {
	if strings.TrimSpace(raw) == "" {
		return "", "", &ScopeError{Message: "invalid URL: empty value", Entry: raw, Reason: ReasonInvalidTarget}
	}
	host, port, ok := normalizeTargetHost(raw)
	if !ok {
		return "", "", &ScopeError{Message: fmt.Sprintf("invalid URL: %s", raw), Entry: raw, Reason: ReasonInvalidTarget}
	}
	return host, port, nil
}

func matchHostOnly(patternHost, host string) bool {
	if patternHost == "*" {
		return true
	}
	if strings.HasPrefix(patternHost, "*.") {
		base := patternHost[2:]
		if base == "" {
			return false
		}
		// Wildcards match subdomains at any depth as well as the apex domain.
		return host == base || strings.HasSuffix(host, "."+base)
	}
	return host == patternHost
}

func parseCIDR(pattern string) (base, mask uint32, ok bool) {
	slash := strings.Index(pattern, "/")
	if slash <= 0 {
		return 0, 0, false
	}
	prefixPart := pattern[slash+1:]
	if len(prefixPart) < 1 || len(prefixPart) > 2 || !isDigits(prefixPart) {
		return 0, 0, false
	}
	b, valid := ipv4ToInt(pattern[:slash])
	if !valid {
		return 0, 0, false
	}
	prefix, err := strconv.Atoi(prefixPart)
	if err != nil || prefix < 0 || prefix > 32 {
		return 0, 0, false
	}
	if prefix == 0 {
		return b, 0, true
	}
	return b, (^uint32(0) << (32 - prefix)) & 0xffffffff, true
}

// HostMatches reports whether a host (optionally host:port or URL) matches a
// scope pattern. Invalid patterns return false.
func HostMatches(pattern, host string) bool {
	rawPattern := strings.TrimSpace(pattern)
	if rawPattern == "" {
		return false
	}
	canonicalPattern, err := Canonicalize(rawPattern)
	if err != nil || canonicalPattern == "" {
		return false
	}
	targetHost, targetPort, ok := normalizeTargetHost(host)
	if !ok {
		return false
	}
	if base, mask, isCIDR := parseCIDR(canonicalPattern); isCIDR {
		ip, valid := ipv4ToInt(targetHost)
		if !valid {
			return false
		}
		return (ip & mask) == (base & mask)
	}
	patternHost, patternPort := splitHostPort(canonicalPattern)
	patternHost = strings.ToLower(patternHost)
	if patternHost == "" {
		return false
	}
	if patternPort != "" && patternPort != targetPort {
		return false
	}
	return matchHostOnly(patternHost, targetHost)
}

// ---------------------------------------------------------------------------
// Scope normalization.
// ---------------------------------------------------------------------------

func splitList(value any) []string {
	var raw []string
	switch v := value.(type) {
	case nil:
		return nil
	case string:
		raw = []string{v}
	case []string:
		raw = v
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				raw = append(raw, s)
			}
		}
	default:
		if s, ok := value.(fmt.Stringer); ok {
			raw = []string{s.String()}
		}
	}
	var out []string
	for _, item := range raw {
		for _, part := range strings.FieldsFunc(item, func(r rune) bool { return r == '\n' || r == ',' }) {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func dedupeCaseInsensitive(items []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, item := range items {
		key := strings.ToLower(item)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, item)
	}
	return out
}

func canonicalizeList(entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		canonical, err := Canonicalize(entry)
		if err != nil {
			return nil, err
		}
		if canonical == "" {
			continue
		}
		out = append(out, canonical)
	}
	return dedupeCaseInsensitive(out), nil
}

func normalizeScopeValue(in, out []string) (Scope, error) {
	normIn, err := canonicalizeList(in)
	if err != nil {
		return Scope{}, err
	}
	normOut, err := canonicalizeList(out)
	if err != nil {
		return Scope{}, err
	}
	return Scope{In: normIn, Out: normOut}, nil
}

func mapEntries(m map[string]any, keys ...string) any {
	for _, key := range keys {
		if value, ok := m[key]; ok && value != nil {
			return value
		}
	}
	return nil
}

// Normalize accepts a range of scope shapes (Scope, *Scope, []string, a
// program/scope map, or JSON-encodable values) and returns a canonical scope.
func Normalize(raw any) (Scope, error) {
	switch v := raw.(type) {
	case nil:
		return Scope{}, nil
	case Scope:
		return normalizeScopeValue(v.In, v.Out)
	case *Scope:
		if v == nil {
			return Scope{}, nil
		}
		return normalizeScopeValue(v.In, v.Out)
	case []string:
		return normalizeScopeValue(v, nil)
	case []any:
		return normalizeScopeValue(splitList(v), nil)
	case string:
		return normalizeScopeValue(splitList(v), nil)
	case map[string]any:
		if inner, ok := v["scope"]; ok && inner != nil {
			return Normalize(inner)
		}
		in := splitList(mapEntries(v, "in", "in_scope", "scope_in"))
		out := splitList(mapEntries(v, "out", "out_scope", "scope_out"))
		return normalizeScopeValue(in, out)
	default:
		data, err := json.Marshal(v)
		if err != nil {
			return Scope{}, err
		}
		var generic any
		if err := json.Unmarshal(data, &generic); err != nil {
			return Scope{}, err
		}
		return Normalize(generic)
	}
}

// Canonical returns a best-effort canonical copy of the scope, dropping
// invalid entries (useful when matching against hand-written scopes).
func (s Scope) Canonical() Scope {
	in, _ := canonicalizeListLenient(s.In)
	out, _ := canonicalizeListLenient(s.Out)
	return Scope{In: in, Out: out}
}

func canonicalizeListLenient(entries []string) ([]string, int) {
	out := make([]string, 0, len(entries))
	dropped := 0
	for _, entry := range entries {
		canonical, err := Canonicalize(entry)
		if err != nil || canonical == "" {
			dropped++
			continue
		}
		out = append(out, canonical)
	}
	return dedupeCaseInsensitive(out), dropped
}

// ---------------------------------------------------------------------------
// Matching.
// ---------------------------------------------------------------------------

// MatchScope matches a URL or bare host against a scope. Out-of-scope entries
// always win over in-scope entries. When there are no in-scope entries at all,
// the host is not in scope (reason "no_in_scope").
func MatchScope(s Scope, target string) Result {
	norm := s.Canonical()
	host, port, ok := normalizeTargetHost(target)
	if !ok {
		return Result{InScope: false, Reason: ReasonInvalidTarget}
	}
	full := host
	if port != "" {
		full = host + ":" + port
	}
	matchedIn := ""
	for _, pattern := range norm.In {
		if HostMatches(pattern, full) {
			matchedIn = pattern
			break
		}
	}
	matchedOut := ""
	for _, pattern := range norm.Out {
		if HostMatches(pattern, full) {
			matchedOut = pattern
			break
		}
	}
	result := Result{
		Host:       host,
		Port:       port,
		MatchedIn:  matchedIn,
		MatchedOut: matchedOut,
	}
	switch {
	case matchedOut != "":
		result.Reason = ReasonOutOfScope
	case len(norm.In) == 0:
		result.Reason = ReasonNoInScope
	case matchedIn != "":
		result.InScope = true
		result.Reason = ReasonInScope
	default:
		result.Reason = ReasonNotInScope
	}
	return result
}

// MatchScopeRaw normalizes raw then matches target. Invalid raw input yields
// an out-of-scope result with reason "no_in_scope".
func MatchScopeRaw(raw any, target string) Result {
	s, err := Normalize(raw)
	if err != nil {
		return Result{Reason: ReasonNotInScope}
	}
	return MatchScope(s, target)
}

// AssertInScope returns the match result or a *ScopeError when out of scope.
func AssertInScope(s Scope, target string) (Result, error) {
	match := MatchScope(s, target)
	if !match.InScope {
		return match, &ScopeError{
			Message:    fmt.Sprintf("host out of scope: %s (%s)", match.Host, match.Reason),
			Host:       match.Host,
			Port:       match.Port,
			Reason:     match.Reason,
			MatchedIn:  match.MatchedIn,
			MatchedOut: match.MatchedOut,
		}
	}
	return match, nil
}

// ---------------------------------------------------------------------------
// Tolerant program-style parsing.
// ---------------------------------------------------------------------------

// ParsedScope is the result of tolerant program-style parsing.
type ParsedScope struct {
	Scope       Scope             `json:"scope"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Skipped     []string          `json:"skipped,omitempty"`
}

// ParseTolerantEntry extracts scope patterns from a program-style entry,
// stripping parenthetical/bracketed annotations and reducing URLs to their
// authority. Prose entries that are not host-like are skipped (patterns empty)
// and returned as the annotation.
func ParseTolerantEntry(raw string) (patterns []string, annotation string) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil, ""
	}
	if open := strings.Index(value, "("); open >= 0 {
		if closeIdx := strings.LastIndex(value, ")"); closeIdx > open {
			annotation = strings.TrimSpace(value[open+1 : closeIdx])
			value = strings.TrimSpace(value[:open] + " " + value[closeIdx+1:])
		}
	}
	if hash := strings.Index(value, " #"); hash >= 0 {
		if annotation != "" {
			annotation += "; "
		}
		annotation += strings.TrimSpace(value[hash+2:])
		value = strings.TrimSpace(value[:hash])
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, annotation
	}
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' }) {
		part = strings.TrimSpace(part)
		if part == "" || strings.ContainsAny(part, " \t") {
			continue
		}
		// Prose tokens (single words) are not host-like.
		if !strings.ContainsAny(part, ".*") && !strings.EqualFold(part, "localhost") {
			continue
		}
		candidate := entryPattern(part)
		if candidate == "" {
			continue
		}
		canonical, err := Canonicalize(candidate)
		if err != nil || canonical == "" {
			continue
		}
		patterns = append(patterns, canonical)
	}
	return patterns, annotation
}

// entryPattern reduces a single raw token to something Canonicalize accepts.
func entryPattern(part string) string {
	part = strings.TrimSpace(part)
	if part == "" {
		return ""
	}
	if hasSchemePrefix(part) {
		u, err := url.Parse(part)
		if err != nil || u.Host == "" {
			return ""
		}
		host := u.Hostname()
		if host == "" {
			return ""
		}
		if port := u.Port(); port != "" {
			return host + ":" + port
		}
		return host
	}
	if strings.Contains(part, "/") {
		trimmed := strings.TrimSuffix(part, "/")
		if !strings.Contains(trimmed, "/") {
			return trimmed
		}
		base, _, _ := strings.Cut(trimmed, "/")
		if _, ok := ipv4ToInt(base); ok {
			return trimmed
		}
		// Path-scoped program entries: reduce to the host part.
		return base
	}
	return part
}

// ParsePatterns tolerantly parses in/out entry lists, collecting annotations
// and skipped entries.
func ParsePatterns(in, out []string) ParsedScope {
	parsed := ParsedScope{Annotations: map[string]string{}}
	collect := func(entries []string, dst *[]string) {
		for _, raw := range entries {
			patterns, annotation := ParseTolerantEntry(raw)
			if len(patterns) == 0 {
				if trimmed := strings.TrimSpace(raw); trimmed != "" {
					parsed.Skipped = append(parsed.Skipped, trimmed)
				}
				continue
			}
			for _, pattern := range patterns {
				*dst = append(*dst, pattern)
				if annotation != "" {
					parsed.Annotations[pattern] = annotation
				}
			}
		}
	}
	collect(in, &parsed.Scope.In)
	collect(out, &parsed.Scope.Out)
	parsed.Scope.In = dedupeCaseInsensitive(parsed.Scope.In)
	parsed.Scope.Out = dedupeCaseInsensitive(parsed.Scope.Out)
	if len(parsed.Annotations) == 0 {
		parsed.Annotations = nil
	}
	return parsed
}

// FromProgramMap extracts a scope from a program-style map. It is tolerant:
// annotated entries are stripped and prose entries are skipped.
func FromProgramMap(m map[string]any) Scope {
	if m == nil {
		return Scope{}
	}
	source := any(m)
	if inner, ok := m["scope"]; ok && inner != nil {
		source = inner
	}
	sm, ok := source.(map[string]any)
	if !ok {
		if s, err := Normalize(source); err == nil {
			return s
		}
		return Scope{}
	}
	in := rawList(mapEntries(sm, "in", "in_scope", "scope_in"))
	out := rawList(mapEntries(sm, "out", "out_scope", "scope_out"))
	return ParsePatterns(in, out).Scope
}

// rawList collects entry strings without splitting on commas, so annotations
// such as "host (a, b)" survive until ParseTolerantEntry strips them.
func rawList(value any) []string {
	switch v := value.(type) {
	case nil:
		return nil
	case string:
		return []string{v}
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		if s, ok := value.(fmt.Stringer); ok {
			return []string{s.String()}
		}
	}
	return nil
}

// ParseProgram tolerantly parses a program JSON document into a scope.
func ParseProgram(data []byte) (Scope, error) {
	var generic any
	if err := json.Unmarshal(data, &generic); err != nil {
		return Scope{}, err
	}
	switch v := generic.(type) {
	case map[string]any:
		return FromProgramMap(v), nil
	case []any:
		entries := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				entries = append(entries, s)
			}
		}
		return ParsePatterns(entries, nil).Scope, nil
	default:
		return Scope{}, fmt.Errorf("scope: unsupported program document")
	}
}

// Guard is an egress guard bound to a scope (port of createEgressGuard).
type Guard struct {
	Scope Scope
}

// NewGuard normalizes raw into an egress guard.
func NewGuard(raw any) (*Guard, error) {
	s, err := Normalize(raw)
	if err != nil {
		return nil, err
	}
	return &Guard{Scope: s}, nil
}

// Check matches target against the guard's scope.
func (g *Guard) Check(target string) Result {
	if g == nil {
		return Result{Reason: ReasonNoInScope}
	}
	return MatchScope(g.Scope, target)
}

// Assert returns the match result or a *ScopeError when out of scope.
func (g *Guard) Assert(target string) (Result, error) {
	if g == nil {
		return AssertInScope(Scope{}, target)
	}
	return AssertInScope(g.Scope, target)
}
