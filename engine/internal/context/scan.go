package context

import (
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var (
	contextURLRe = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>()\[\]{}\x60\\]+`)
	apiPathRe    = regexp.MustCompile(`["'\x60](/[A-Za-z0-9._~%{}:?@+=&/-]{2,})["'\x60]`)
	staticExtRe  = regexp.MustCompile(`(?i)\.(js|mjs|cjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|webp|avif|mp4|pdf|html?)$`)

	envRefPatterns = []*regexp.Regexp{
		regexp.MustCompile(`process\.env\.([A-Za-z_][A-Za-z0-9_]*)`),
		regexp.MustCompile(`process\.env\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]`),
		regexp.MustCompile(`os\.environ(?:\.get)?\s*[\[(]\s*["']([A-Za-z_][A-Za-z0-9_]*)["']`),
		regexp.MustCompile(`os\.Getenv\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']`),
		regexp.MustCompile(`System\.getenv\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']`),
		regexp.MustCompile(`ENV\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]`),
		regexp.MustCompile(`getenv\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']`),
	}
	awsAccessKeyRe = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	googleAPIKeyRe = regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`)
	githubTokenRe  = regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`)
	slackTokenRe   = regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`)
	privateKeyRe   = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	assignSecretRe = regexp.MustCompile(`(?i)\b(api[_-]?key|secret|token|password|passwd|pwd|access[_-]?key|private[_-]?key|client[_-]?secret)["']?\s*[:=]\s*["']([^"']{4,})["']`)
)

// scanText extracts URLs, API path hints, env references and secret patterns
// with line numbers from arbitrary text.
func (c *collector) scanText(rel, sourceKind, text string) {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lineNo := i + 1
		for _, raw := range contextURLRe.FindAllString(line, -1) {
			raw = strings.TrimRight(raw, ".,;:")
			ep := parseEndpoint(raw, sourceKind, rel, lineNo)
			if ep == nil {
				continue
			}
			if ep.URL != "" && strings.Contains(ep.URL, "${") {
				continue
			}
			c.addEndpoint(*ep, "")
		}
		for _, match := range apiPathRe.FindAllStringSubmatch(line, -1) {
			if len(match) < 2 {
				continue
			}
			path := strings.TrimSpace(match[1])
			if len(path) < 3 || strings.HasPrefix(path, "//") || staticExtRe.MatchString(path) || strings.ContainsAny(path, "<>\\ ") {
				continue
			}
			if _, ok := c.endpointIdx["path:"+path]; ok {
				continue
			}
			c.addEndpoint(Endpoint{Path: path, Source: sourceKind, File: rel, Line: lineNo}, "")
		}
		// Environment references in code.
		for _, re := range envRefPatterns {
			for _, match := range re.FindAllStringSubmatch(line, -1) {
				if len(match) < 2 {
					continue
				}
				c.recordEnvName(match[1], rel, lineNo, "env_ref", "source_ref")
			}
		}
		// Hardcoded secret patterns (values are redacted).
		for _, match := range awsAccessKeyRe.FindAllString(line, -1) {
			c.addSecret(SecretRef{Kind: "aws_access_key", Name: "AWS_ACCESS_KEY_ID", Source: "hardcoded", Path: rel, Line: lineNo, Value: redactValue(match), Redacted: true})
		}
		for _, match := range googleAPIKeyRe.FindAllString(line, -1) {
			c.addSecret(SecretRef{Kind: "google_api_key", Name: "GOOGLE_API_KEY", Source: "hardcoded", Path: rel, Line: lineNo, Value: redactValue(match), Redacted: true})
		}
		for _, match := range githubTokenRe.FindAllString(line, -1) {
			c.addSecret(SecretRef{Kind: "github_token", Name: "GITHUB_TOKEN", Source: "hardcoded", Path: rel, Line: lineNo, Value: redactValue(match), Redacted: true})
		}
		for _, match := range slackTokenRe.FindAllString(line, -1) {
			c.addSecret(SecretRef{Kind: "slack_token", Name: "SLACK_TOKEN", Source: "hardcoded", Path: rel, Line: lineNo, Value: redactValue(match), Redacted: true})
		}
		for range privateKeyRe.FindAllString(line, -1) {
			c.addSecret(SecretRef{Kind: "private_key", Name: "PRIVATE_KEY", Source: "hardcoded", Path: rel, Line: lineNo, Value: "***", Redacted: true})
		}
		for _, match := range assignSecretRe.FindAllStringSubmatch(line, -1) {
			if len(match) < 3 {
				continue
			}
			name := strings.ToUpper(strings.ReplaceAll(match[1], "-", "_"))
			c.addSecret(SecretRef{Kind: "hardcoded", Name: name, Source: "hardcoded", Path: rel, Line: lineNo, Value: redactValue(match[2]), Redacted: true})
		}
	}
}

func (c *collector) recordEnvName(name, rel string, line int, source, kind string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	if isSecretName(name) {
		c.addSecret(SecretRef{Kind: "env_ref", Name: name, Source: source, Path: rel, Line: line})
	}
	if provider, ok := cloudEnvProvider(name); ok {
		c.addCloud(CloudResource{Provider: provider, Kind: "env_ref", Name: name, Path: rel, Data: map[string]any{"kind": kind}})
	}
}

func parseEndpoint(raw, source, file string, line int) *Endpoint {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	// Strip surrounding punctuation/backticks.
	raw = strings.Trim(raw, "\"'`<>,;")
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil
	}
	scheme := strings.ToLower(u.Scheme)
	port := 0
	if u.Port() != "" {
		if p, err := net.LookupPort("tcp", u.Port()); err == nil {
			port = p
		}
	}
	if port == 0 {
		switch scheme {
		case "http", "ws":
			port = 80
		case "https", "wss":
			port = 443
		}
	}
	normalized := normalizeURL(u)
	ep := &Endpoint{
		URL:    normalized,
		Path:   u.EscapedPath(),
		Method: "",
		Host:   host,
		Source: source,
		File:   file,
		Line:   line,
	}
	// Record explicit and scheme-default ports for network context.
	ep.Port = port
	return ep
}

func normalizeURL(u *url.URL) string {
	copyURL := *u
	copyURL.Scheme = strings.ToLower(copyURL.Scheme)
	copyURL.Host = strings.ToLower(copyURL.Host)
	copyURL.Fragment = ""
	copyURL.User = nil // redact userinfo (may contain credentials)
	if copyURL.Host != "" && u.Port() == "" {
		// keep host as-is; url.URL drops default port already
	}
	if copyURL.RawQuery != "" {
		q := copyURL.Query()
		for key := range q {
			lower := strings.ToLower(key)
			if strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "password") ||
				strings.Contains(lower, "key") || lower == "sig" || lower == "signature" || lower == "auth" {
				for i := range q[key] {
					q[key][i] = "***"
				}
			}
		}
		copyURL.RawQuery = q.Encode()
	}
	return strings.TrimRight(copyURL.String(), "/")
}

func hostFromURL(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Hostname()
	}
	return ""
}

func portFromURL(raw string) int {
	if strings.TrimSpace(raw) == "" {
		return 0
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Port() == "" {
		return 0
	}
	p, err := net.LookupPort("tcp", u.Port())
	if err != nil {
		return 0
	}
	return p
}

// NormalizeHost strips scheme/path/port from a host or URL.
func NormalizeHost(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") {
		if u, err := url.Parse(value); err == nil && u.Host != "" {
			return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		}
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		return strings.ToLower(strings.TrimSuffix(host, "."))
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(value, "[]"), "."))
}

// redactHeaders lowercases header names and redacts sensitive values.
func redactHeaders(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	out := make(map[string]string, len(headers))
	for key, value := range headers {
		lower := strings.ToLower(strings.TrimSpace(key))
		if lower == "" {
			continue
		}
		if isSensitiveHeader(lower) {
			value = redactValue(value)
		}
		out[lower] = value
	}
	return out
}

func isSensitiveHeader(name string) bool {
	switch strings.ToLower(name) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "x-access-token":
		return true
	}
	return strings.Contains(strings.ToLower(name), "token") || strings.Contains(strings.ToLower(name), "secret") || strings.Contains(strings.ToLower(name), "key")
}

func redactValue(value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	return "***"
}

// isSecretName reports whether a variable/key name looks secret-bearing.
func isSecretName(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "" {
		return false
	}
	upper = strings.NewReplacer("-", "_", ".", "_", "/", "_").Replace(upper)
	markers := []string{
		"SECRET", "TOKEN", "PASSWORD", "PASSWD", "PWD", "API_KEY", "APIKEY",
		"ACCESS_KEY", "PRIVATE_KEY", "SIGNING_KEY", "ENCRYPTION_KEY", "MASTER_KEY",
		"CLIENT_SECRET", "CREDENTIAL", "AUTH", "BEARER", "SESSION_ID", "DSN",
		"DATABASE_URL", "DB_URL", "CONNECTION_STRING", "COOKIE", "CERT_KEY",
	}
	for _, marker := range markers {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return strings.HasSuffix(upper, "_KEY")
}

// cloudEnvProvider maps cloud configuration environment variable names to a
// provider.
func cloudEnvProvider(name string) (string, bool) {
	upper := strings.ToUpper(strings.TrimSpace(name))
	switch {
	case strings.HasPrefix(upper, "AWS_"):
		switch upper {
		case "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE", "AWS_ACCOUNT_ID",
			"AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_ROLE_ARN",
			"AWS_ENDPOINT_URL", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
			"AWS_SESSION_TOKEN", "AWS_EC2_METADATA_DISABLED":
			return "aws", true
		}
	case upper == "GOOGLE_CLOUD_PROJECT" || upper == "GCLOUD_PROJECT" || upper == "GCP_PROJECT" ||
		upper == "GOOGLE_APPLICATION_CREDENTIALS" || upper == "CLOUDSDK_CORE_PROJECT" ||
		upper == "GOOGLE_CLOUD_REGION" || upper == "GOOGLE_CLOUD_ZONE" || upper == "GCP_REGION" ||
		upper == "CLOUDSDK_COMPUTE_REGION" || upper == "CLOUDSDK_COMPUTE_ZONE":
		return "gcp", true
	case strings.HasPrefix(upper, "AZURE_"):
		switch upper {
		case "AZURE_SUBSCRIPTION_ID", "AZURE_TENANT_ID", "AZURE_CLIENT_ID",
			"AZURE_CLIENT_SECRET", "AZURE_CONFIG_DIR", "AZURE_LOCATION",
			"AZURE_DEFAULTS_GROUP", "AZURE_RESOURCE_GROUP":
			return "azure", true
		}
	}
	return "", false
}

func sortedUniqueStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
