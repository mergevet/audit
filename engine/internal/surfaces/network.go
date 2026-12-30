package surfaces

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// commonPorts is a deterministic default port set for network planning.
var commonPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993, 995,
	1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 5000, 5432, 5601, 5984, 6379,
	6443, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9200, 9300,
	10000, 11211, 15672, 27017, 50051,
}

// CommonPorts returns a copy of the default port list.
func CommonPorts() []int {
	return append([]int(nil), commonPorts...)
}

// DNSLookup resolves host with net.LookupHost and returns sorted unique
// addresses.
func DNSLookup(host string) ([]string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errors.New("network: empty host")
	}
	lookup := lookupHostFunc
	addrs, err := lookup(host)
	if err != nil {
		return nil, err
	}
	return uniqueSorted(addrs), nil
}

// lookupHostFunc is injectable in tests so DNS tests never touch the network.
var lookupHostFunc = net.LookupHost

// LookupHost is an alias for DNSLookup.
func LookupHost(host string) ([]string, error) { return DNSLookup(host) }

// ParsePorts parses a port specification such as "80,443,8000-8010".
func ParsePorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, errors.New("network: empty port specification")
	}
	var ports []int
	fields := strings.FieldsFunc(spec, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == ';'
	})
	for _, field := range fields {
		field = strings.TrimSpace(strings.Split(field, "/")[0])
		if field == "" {
			continue
		}
		if strings.Contains(field, "-") {
			parts := strings.SplitN(field, "-", 2)
			start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
				return nil, fmt.Errorf("network: invalid port range %q", field)
			}
			if end-start > 65535 {
				return nil, fmt.Errorf("network: port range too large %q", field)
			}
			for p := start; p <= end; p++ {
				ports = append(ports, p)
			}
			continue
		}
		port, err := strconv.Atoi(field)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("network: invalid port %q", field)
		}
		ports = append(ports, port)
	}
	if len(ports) == 0 {
		return nil, errors.New("network: no ports parsed")
	}
	return uniqueIntsSorted(ports), nil
}

// PortResult is one TCP connect result.
type PortResult struct {
	Host  string `json:"host"`
	Port  int    `json:"port"`
	Open  bool   `json:"open"`
	Error string `json:"error,omitempty"`
}

// PortScanOptions configures ScanPorts.
type PortScanOptions struct {
	Timeout     time.Duration
	Concurrency int
	AllowHost   func(host string) bool
}

// ScanPorts performs a concurrent TCP connect scan of ports on host. It never
// runs shell commands, honors AllowHost for scope checks and returns results
// sorted by port.
func ScanPorts(ctx context.Context, host string, ports []int, opts PortScanOptions) ([]PortResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errors.New("network: empty host")
	}
	if opts.AllowHost != nil && !opts.AllowHost(strings.Trim(host, "[]")) {
		return nil, fmt.Errorf("network: host %q is out of scope", host)
	}
	ports = uniqueIntsSorted(ports)
	if len(ports) == 0 {
		return nil, errors.New("network: no ports to scan")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 750 * time.Millisecond
	}
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 32
	}
	if concurrency > 256 {
		concurrency = 256
	}
	results := make([]PortResult, len(ports))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, port := range ports {
		if err := ctx.Err(); err != nil {
			wg.Wait()
			return results, err
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return results, ctx.Err()
		}
		wg.Add(1)
		go func(index, port int) {
			defer wg.Done()
			defer func() { <-sem }()
			result := PortResult{Host: host, Port: port}
			dialer := net.Dialer{Timeout: timeout}
			conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
			if err == nil {
				result.Open = true
				_ = conn.Close()
			} else {
				result.Error = err.Error()
			}
			results[index] = result
		}(i, port)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return results, err
	}
	return results, nil
}

// NormalizeHost strips scheme, path, userinfo and port from a host or URL.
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
	value = strings.Trim(value, "[]")
	return strings.ToLower(strings.TrimSuffix(value, "."))
}

// HostMatcher builds a scope-aware host allow callback from exact names,
// wildcard suffixes (*.example.com), CIDR ranges and the "*" wildcard.
func HostMatcher(patterns []string) func(string) bool {
	normalized := make([]string, 0, len(patterns))
	for _, pattern := range patterns {
		p := strings.ToLower(strings.TrimSpace(pattern))
		if p == "" {
			continue
		}
		if strings.Contains(p, "://") {
			if u, err := url.Parse(p); err == nil && u.Host != "" {
				p = u.Host
			}
		}
		if _, _, err := net.ParseCIDR(p); err != nil {
			p = strings.SplitN(p, "/", 2)[0]
		}
		if p == "" {
			continue
		}
		normalized = append(normalized, p)
	}
	if len(normalized) == 0 {
		return func(string) bool { return true }
	}
	var exact []string
	var wildcards []string
	var networks []*net.IPNet
	for _, p := range normalized {
		switch {
		case p == "*":
			return func(string) bool { return true }
		case strings.HasPrefix(p, "*."):
			wildcards = append(wildcards, strings.TrimPrefix(p, "*."))
		case strings.HasPrefix(p, "."):
			wildcards = append(wildcards, strings.TrimPrefix(p, "."))
		default:
			if _, ipNet, err := net.ParseCIDR(p); err == nil {
				networks = append(networks, ipNet)
				continue
			}
			if host, _, err := net.SplitHostPort(p); err == nil {
				p = host
			}
			exact = append(exact, strings.Trim(p, "[]"))
		}
	}
	return func(host string) bool {
		h := NormalizeHost(host)
		if h == "" {
			return false
		}
		for _, e := range exact {
			if h == e || strings.HasSuffix(h, "."+e) {
				// Exact patterns also allow subdomains for scope checks.
				return true
			}
		}
		for _, suffix := range wildcards {
			if h == suffix || strings.HasSuffix(h, "."+suffix) {
				return true
			}
		}
		if ip := net.ParseIP(h); ip != nil {
			for _, network := range networks {
				if network.Contains(ip) {
					return true
				}
			}
		}
		return false
	}
}

// FilterHosts filters hosts with allow and returns sorted unique hosts.
func FilterHosts(hosts []string, allow func(string) bool) []string {
	out := make([]string, 0, len(hosts))
	for _, host := range hosts {
		h := NormalizeHost(host)
		if h == "" {
			continue
		}
		if allow != nil && !allow(h) {
			continue
		}
		out = append(out, h)
	}
	return uniqueSorted(out)
}

// TLSCheckResult is the result of CheckTLS.
type TLSCheckResult struct {
	Addr          string    `json:"addr"`
	ServerName    string    `json:"server_name,omitempty"`
	Subject       string    `json:"subject,omitempty"`
	Issuer        string    `json:"issuer,omitempty"`
	NotBefore     time.Time `json:"not_before,omitempty"`
	ExpiresAt     time.Time `json:"expires_at,omitempty"`
	DaysRemaining int       `json:"days_remaining"`
	Expired       bool      `json:"expired"`
	Verified      bool      `json:"verified"`
	TLSVersion    string    `json:"tls_version,omitempty"`
	DNSNames      []string  `json:"dns_names,omitempty"`
}

// CheckTLS connects to addr and inspects the peer certificate and expiry. A
// self-signed or untrusted certificate yields Verified=false without an error;
// connection/handshake failures return an error.
func CheckTLS(ctx context.Context, addr, serverName string, timeout time.Duration) (*TLSCheckResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, errors.New("network: empty address")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "443")
	}
	host, _, _ := net.SplitHostPort(addr)
	if serverName == "" {
		serverName = strings.Trim(host, "[]")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	config := &tls.Config{ServerName: serverName, InsecureSkipVerify: true} //nolint:gosec // inspection only
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, config)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("network: peer presented no certificates")
	}
	cert := state.PeerCertificates[0]
	now := time.Now()
	result := &TLSCheckResult{
		Addr:          addr,
		ServerName:    serverName,
		Subject:       cert.Subject.String(),
		Issuer:        cert.Issuer.String(),
		NotBefore:     cert.NotBefore,
		ExpiresAt:     cert.NotAfter,
		DaysRemaining: int(cert.NotAfter.Sub(now).Hours() / 24),
		Expired:       now.After(cert.NotAfter) || now.Before(cert.NotBefore),
		TLSVersion:    tlsVersionName(state.Version),
		DNSNames:      uniqueSorted(cert.DNSNames),
	}
	// Verify against system roots for informational purposes.
	intermediates := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}
	verifyOpts := x509.VerifyOptions{DNSName: serverName, Intermediates: intermediates}
	if ip := net.ParseIP(serverName); ip != nil {
		verifyOpts.DNSName = ""
	}
	if _, err := cert.Verify(verifyOpts); err == nil {
		result.Verified = true
	} else if ip := net.ParseIP(serverName); ip != nil {
		// For IP addresses verify the chain without a DNS name as a fallback.
		if _, err := cert.Verify(x509.VerifyOptions{Intermediates: intermediates}); err == nil && certHasIP(cert, ip) {
			result.Verified = true
		}
	}
	return result, nil
}

func certHasIP(cert *x509.Certificate, ip net.IP) bool {
	for _, candidate := range cert.IPAddresses {
		if candidate.Equal(ip) {
			return true
		}
	}
	return false
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "1.0"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS13:
		return "1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// requiredSecurityHeaders is the deterministic header checklist.
var requiredSecurityHeaders = []string{
	"content-security-policy",
	"strict-transport-security",
	"x-content-type-options",
	"x-frame-options",
	"referrer-policy",
	"permissions-policy",
}

// SecurityHeadersResult is the result of CheckSecurityHeaders.
type SecurityHeadersResult struct {
	URL        string            `json:"url"`
	StatusCode int               `json:"status_code"`
	Present    []string          `json:"present,omitempty"`
	Missing    []string          `json:"missing,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	InfoLeaks  []string          `json:"info_leaks,omitempty"`
}

// CheckSecurityHeaders performs an HTTP GET (using client, or a default client
// with timeout) and reports missing security headers and server info leaks.
func CheckSecurityHeaders(ctx context.Context, rawURL string, client *http.Client) (*SecurityHeadersResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, errors.New("network: empty url")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("network: invalid http url %q", rawURL)
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "audit-engine/1.0")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	result := &SecurityHeadersResult{
		URL:        rawURL,
		StatusCode: resp.StatusCode,
		Headers:    map[string]string{},
	}
	for _, name := range requiredSecurityHeaders {
		if value := resp.Header.Get(name); value != "" {
			result.Present = append(result.Present, name)
			result.Headers[name] = value
		} else {
			result.Missing = append(result.Missing, name)
		}
	}
	for _, leak := range []string{"server", "x-powered-by", "x-aspnet-version", "x-generator"} {
		if value := resp.Header.Get(leak); value != "" {
			result.InfoLeaks = append(result.InfoLeaks, leak+": "+value)
		}
	}
	sort.Strings(result.Missing)
	sort.Strings(result.Present)
	sort.Strings(result.InfoLeaks)
	return result, nil
}

// DefaultSubdomainWords returns common subdomain labels.
func DefaultSubdomainWords() []string {
	return []string{
		"api", "app", "admin", "auth", "blog", "cdn", "ci", "dashboard", "dev",
		"docs", "git", "internal", "mail", "m", "portal", "preview", "qa",
		"staging", "static", "status", "test", "uat", "vpn", "www",
	}
}

// SubdomainCandidates returns candidate FQDNs built from default words plus
// extra labels, sorted and deduplicated.
func SubdomainCandidates(domain string, extra ...string) []string {
	domain = strings.ToLower(strings.Trim(strings.TrimSpace(domain), ". "))
	if domain == "" {
		return nil
	}
	words := append(DefaultSubdomainWords(), extra...)
	out := make([]string, 0, len(words))
	for _, word := range words {
		label := strings.ToLower(strings.Trim(strings.TrimSpace(word), ". "))
		if label == "" || strings.ContainsAny(label, " \t/") {
			continue
		}
		out = append(out, label+"."+domain)
	}
	return uniqueSorted(out)
}

// NetworkCapabilities detects nmap and nuclei availability.
func NetworkCapabilities() []Capability {
	return DetectCapabilities("nmap", "nuclei")
}

// Network plans host discovery, port scanning, TLS and HTTP header checks.
type Network struct{}

// NewNetwork returns the network surface.
func NewNetwork() *Network { return &Network{} }

// Name implements Surface.
func (*Network) Name() string { return "network" }

// Plan builds deterministic network surface plan items.
func (n *Network) Plan(ctx context.Context, input Input) ([]PlanItem, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	hosts := collectHosts(input)
	allow := input.AllowHost
	if allow == nil && len(input.Scope) > 0 {
		allow = HostMatcher(input.Scope)
	}
	if allow != nil {
		hosts = FilterHosts(hosts, allow)
	}
	urls := collectTargets(input)
	ports := CommonPorts()
	if p, ok := input.Param("ports"); ok {
		switch typed := p.(type) {
		case string:
			if parsed, err := ParsePorts(typed); err == nil {
				ports = parsed
			}
		case []int:
			ports = uniqueIntsSorted(typed)
		case []any:
			var vals []int
			for _, entry := range typed {
				switch v := entry.(type) {
				case int:
					vals = append(vals, v)
				case float64:
					vals = append(vals, int(v))
				case string:
					if parsed, err := ParsePorts(v); err == nil {
						vals = append(vals, parsed...)
					}
				}
			}
			if len(vals) > 0 {
				ports = uniqueIntsSorted(vals)
			}
		}
	}
	items := make([]PlanItem, 0)
	caps := CapabilityMap("nmap", "nuclei")
	capList := []Capability{caps["nmap"], caps["nuclei"]}
	for _, host := range hosts {
		items = append(items, newItem(
			"Resolve DNS records for "+host,
			"network",
			fmt.Sprintf("Resolve A/AAAA/CNAME-style records for %s and record all addresses and hosting hints.", host),
			"Record resolver answers (addresses, CNAME chain if any), timestamps and TTL/ownership hints; flag dangling records.",
			map[string]any{"surface": "network", "host": host, "record_types": []string{"A", "AAAA", "CNAME"}},
		))
		items = append(items, newItem(
			"TCP connect scan "+host,
			"network",
			fmt.Sprintf("Scan %s for open TCP ports using the configured port set and identify reachable services.", host),
			"Record each open port with connect evidence and banner/service fingerprint where available; verify closed vs filtered results.",
			map[string]any{"surface": "network", "host": host, "ports": ports, "timeout_ms": 750},
		))
		if hasTLSPort(ports) || hostHasHTTPS(urls) {
			items = append(items, newItem(
				"TLS certificate and expiry check for "+host,
				"network",
				fmt.Sprintf("Inspect the TLS certificate, chain, hostname coverage and expiry for %s.", host),
				"Record subject, issuer, SANs, notBefore/notAfter, days remaining, verification result and protocol version.",
				map[string]any{"surface": "network", "host": host, "addr": net.JoinHostPort(host, "443"), "ports": tlsPorts(ports)},
			))
		}
		if caps["nuclei"].Available {
			items = append(items, newItem(
				"Run nuclei templates against "+host,
				"network",
				fmt.Sprintf("Run nuclei against %s to detect known CVEs, exposures and misconfigurations.", host),
				"Record template id, matched URL, request/response evidence and severity for each finding.",
				map[string]any{"surface": "network", "host": host, "capabilities": capList, "nuclei": caps["nuclei"]},
			))
		}
		if caps["nmap"].Available {
			items = append(items, newItem(
				"nmap service fingerprint on "+host,
				"network",
				fmt.Sprintf("Use nmap service/version detection against %s to identify software and versions.", host),
				"Record service, version, port and command evidence; flag outdated or exposed management services.",
				map[string]any{"surface": "network", "host": host, "capabilities": capList, "nmap": caps["nmap"]},
			))
		}
	}
	for _, rawURL := range urls {
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		items = append(items, newItem(
			"Security headers check for "+rawURL,
			"network",
			fmt.Sprintf("Fetch %s and evaluate HTTP security headers and server information leaks.", rawURL),
			"Record status code, present/missing security headers and server leakage; provide raw response header evidence.",
			map[string]any{"surface": "network", "url": rawURL, "required_headers": append([]string(nil), requiredSecurityHeaders...)},
		))
	}
	domain := input.StringParam("domain")
	if domain == "" && len(hosts) > 0 && !isIPOrLocal(hosts[0]) {
		domain = hosts[0]
	}
	if domain != "" && !input.BoolParam("no_subdomains") {
		extra := []string{}
		if v, ok := input.Param("subdomain_words"); ok {
			switch typed := v.(type) {
			case []string:
				extra = append(extra, typed...)
			case []any:
				for _, entry := range typed {
					if s, ok := entry.(string); ok {
						extra = append(extra, s)
					}
				}
			}
		}
		candidates := SubdomainCandidates(domain, extra...)
		if allow != nil {
			candidates = FilterHosts(candidates, allow)
		}
		items = append(items, newItem(
			"Enumerate subdomains for "+domain,
			"network",
			fmt.Sprintf("Resolve and fingerprint subdomain candidates for %s, then probe newly discovered hosts.", domain),
			"Record resolved candidates, CNAME targets and takeover indicators; preserve scope filtering evidence.",
			map[string]any{"surface": "network", "domain": domain, "candidates": candidates, "capabilities": capList},
		))
	}
	if len(items) == 0 {
		return nil, nil
	}
	return items, nil
}

func collectHosts(input Input) []string {
	var values []string
	if t := strings.TrimSpace(input.Target); t != "" {
		values = append(values, t)
	}
	values = append(values, input.Hosts...)
	values = append(values, input.URLs...)
	out := make([]string, 0, len(values))
	for _, value := range values {
		if h := NormalizeHost(value); h != "" {
			out = append(out, h)
		}
	}
	return uniqueSorted(out)
}

func hasTLSPort(ports []int) bool {
	for _, p := range ports {
		if p == 443 || p == 8443 {
			return true
		}
	}
	return false
}

func hostHasHTTPS(urls []string) bool {
	for _, raw := range urls {
		if u, err := url.Parse(raw); err == nil && u.Scheme == "https" {
			return true
		}
	}
	return false
}

func tlsPorts(ports []int) []int {
	var out []int
	for _, p := range ports {
		if p == 443 || p == 8443 || p == 465 || p == 993 || p == 995 || p == 636 || p == 5061 {
			out = append(out, p)
		}
	}
	return out
}

func isIPOrLocal(host string) bool {
	if host == "localhost" {
		return true
	}
	return net.ParseIP(host) != nil
}
