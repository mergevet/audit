package surfaces

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	ports, err := ParsePorts("443,80,8000-8002,443")
	if err != nil {
		t.Fatalf("ParsePorts: %v", err)
	}
	want := []int{80, 443, 8000, 8001, 8002}
	if len(ports) != len(want) {
		t.Fatalf("ports: %v want %v", ports, want)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("ports: %v want %v", ports, want)
		}
	}
	if _, err := ParsePorts("abc"); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestHostMatcher(t *testing.T) {
	allow := HostMatcher([]string{"example.test", "*.internal.test", "10.0.0.0/8", "api.other.test:8443"})
	cases := map[string]bool{
		"example.test":        true,
		"api.example.test":    true,
		"x.internal.test":     true,
		"internal.test":       true,
		"10.1.2.3":            true,
		"api.other.test":      true,
		"api.other.test:8443": true,
		"evil.test":           false,
		"notexample.test":     false,
		"192.168.1.1":         false,
	}
	for host, want := range cases {
		if got := allow(host); got != want {
			t.Errorf("allow(%q) = %v, want %v", host, got, want)
		}
	}
	all := HostMatcher(nil)
	if !all("anything.test") {
		t.Fatal("empty matcher should allow all")
	}
}

func TestDNSLookupInjected(t *testing.T) {
	original := lookupHostFunc
	lookupHostFunc = func(host string) ([]string, error) {
		if host != "api.example.test" {
			return nil, &net.DNSError{Err: "not found", Name: host, IsNotFound: true}
		}
		return []string{"192.0.2.2", "192.0.2.1", "192.0.2.1"}, nil
	}
	defer func() { lookupHostFunc = original }()
	addrs, err := DNSLookup("api.example.test")
	if err != nil {
		t.Fatalf("DNSLookup: %v", err)
	}
	if len(addrs) != 2 || addrs[0] != "192.0.2.1" || addrs[1] != "192.0.2.2" {
		t.Fatalf("addresses: %v", addrs)
	}
	if _, err := DNSLookup("missing.example.test"); err == nil {
		t.Fatal("expected lookup error")
	}
}

func TestScanPortsLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port
	// Find a likely closed port by binding and closing.
	tmp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := tmp.Addr().(*net.TCPAddr).Port
	tmp.Close()

	results, err := ScanPorts(context.Background(), "127.0.0.1", []int{closedPort, openPort}, PortScanOptions{
		Timeout:     300 * time.Millisecond,
		Concurrency: 4,
		AllowHost:   HostMatcher([]string{"127.0.0.0/8"}),
	})
	if err != nil {
		t.Fatalf("ScanPorts: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("results: %+v", results)
	}
	byPort := map[int]PortResult{}
	for _, result := range results {
		byPort[result.Port] = result
	}
	if !byPort[openPort].Open || byPort[openPort].Host != "127.0.0.1" || byPort[closedPort].Open {
		t.Fatalf("unexpected results: %+v", results)
	}
	if _, err := ScanPorts(context.Background(), "127.0.0.1", []int{openPort}, PortScanOptions{AllowHost: HostMatcher([]string{"10.0.0.0/8"})}); err == nil {
		t.Fatal("expected out-of-scope error")
	}
}

func TestCheckTLSAndHeaders(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Server", "test-server")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	addr := server.Listener.Addr().String()
	result, err := CheckTLS(context.Background(), addr, "example.com", 2*time.Second)
	if err != nil {
		t.Fatalf("CheckTLS: %v", err)
	}
	if result.ExpiresAt.IsZero() || result.DaysRemaining <= 0 || result.Expired {
		t.Fatalf("unexpected TLS result: %+v", result)
	}
	if result.Verified {
		t.Fatalf("self-signed test cert should not verify against system roots: %+v", result)
	}
	if result.Subject == "" || result.TLSVersion == "" {
		t.Fatalf("missing cert metadata: %+v", result)
	}

	headers, err := CheckSecurityHeaders(context.Background(), server.URL, server.Client())
	if err != nil {
		t.Fatalf("CheckSecurityHeaders: %v", err)
	}
	if headers.StatusCode != 200 {
		t.Fatalf("status: %+v", headers)
	}
	if len(headers.Missing) == 0 {
		t.Fatalf("expected missing headers, got present=%v", headers.Present)
	}
	if headers.Headers["content-security-policy"] == "" || headers.Headers["x-content-type-options"] != "nosniff" {
		t.Fatalf("present headers: %+v", headers.Headers)
	}
	if len(headers.InfoLeaks) != 1 || headers.InfoLeaks[0] != "server: test-server" {
		t.Fatalf("info leaks: %+v", headers.InfoLeaks)
	}
}

func TestNetworkPlanCapabilitiesAndScope(t *testing.T) {
	binDir := t.TempDir()
	writeFakeExecutable(t, filepath.Join(binDir, "nmap"))
	writeFakeExecutable(t, filepath.Join(binDir, "nuclei"))
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	items, err := NewNetwork().Plan(context.Background(), Input{
		Hosts: []string{"api.example.test", "out.of.scope.test"},
		URLs:  []string{"https://api.example.test/login"},
		Scope: []string{"example.test"},
	})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	var dns, port, tls, header, subdomain, nuclei, nmap bool
	for _, item := range items {
		if item.Title == "" || item.WorkerType != "network" || item.Objective == "" || item.ProofCriteria == "" || item.Inputs == nil {
			t.Fatalf("incomplete plan item: %+v", item)
		}
		switch {
		case contains(item.Title, "Resolve DNS"):
			dns = true
		case contains(item.Title, "TCP connect scan"):
			port = true
		case contains(item.Title, "TLS certificate"):
			tls = true
		case contains(item.Title, "Security headers"):
			header = true
		case contains(item.Title, "subdomains"):
			subdomain = true
		case contains(item.Title, "nuclei"):
			nuclei = true
		case contains(item.Title, "nmap"):
			nmap = true
		}
	}
	if !dns || !port || !tls || !header || !subdomain || !nuclei || !nmap {
		t.Fatalf("missing items dns=%v port=%v tls=%v header=%v subdomain=%v nuclei=%v nmap=%v", dns, port, tls, header, subdomain, nuclei, nmap)
	}
	for _, item := range items {
		if hosts, ok := item.Inputs["host"].(string); ok && hosts == "out.of.scope.test" {
			t.Fatalf("out of scope host planned: %+v", item)
		}
	}
	if got := SubdomainCandidates("example.test", "custom"); len(got) == 0 || !containsAll(got, "api.example.test", "custom.example.test") {
		t.Fatalf("subdomain candidates: %v", got)
	}
}

func contains(haystack, needle string) bool {
	if len(needle) == 0 {
		return true
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

func containsAll(values []string, needles ...string) bool {
	set := map[string]bool{}
	for _, v := range values {
		set[v] = true
	}
	for _, n := range needles {
		if !set[n] {
			return false
		}
	}
	return true
}
