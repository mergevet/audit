package proxy_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mergevet/audit/engine/internal/proxy"
)

func startProxy(t *testing.T, opts proxy.Options) *proxy.Server {
	t.Helper()
	if opts.Addr == "" {
		opts.Addr = "127.0.0.1:0"
	}
	if opts.StateDir == "" {
		opts.StateDir = t.TempDir()
	}
	if opts.EvidenceDir == "" {
		opts.EvidenceDir = t.TempDir()
	}
	server, err := proxy.NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := server.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return server
}

func proxyTransport(t *testing.T, server *proxy.Server, tlsConfig *tls.Config) *http.Transport {
	t.Helper()
	parsed, err := url.Parse(server.URL())
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	return &http.Transport{
		Proxy:           http.ProxyURL(parsed),
		TLSClientConfig: tlsConfig,
	}
}

func TestPlainHTTPRecordingAndRedaction(t *testing.T) {
	var seenPath, seenBody, seenAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seenPath = r.URL.RequestURI()
		seenBody = string(body)
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Set-Cookie", "session=server-secret")
		w.Header().Set("X-Upstream", "yes")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("response-body-that-is-long"))
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)

	stateDir := t.TempDir()
	evidenceDir := t.TempDir()
	server := startProxy(t, proxy.Options{
		StateDir:     stateDir,
		EvidenceDir:  evidenceDir,
		TaskID:       "task-1",
		MaxBodyBytes: 8,
		ScopeCheck: func(host, port string) bool {
			return host == "127.0.0.1" && port == upstreamURL.Port()
		},
	})
	client := &http.Client{Transport: proxyTransport(t, server, nil), Timeout: 10 * time.Second}
	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/echo?x=1", strings.NewReader("request-body-that-is-long"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer supersecret")
	req.Header.Set("Cookie", "sid=client-secret")
	req.Header.Set("X-Api-Key", "api-key-123")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request through proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201", resp.StatusCode)
	}
	if string(body) != "response-body-that-is-long" {
		t.Fatalf("full body should be forwarded, got %q", body)
	}
	if seenPath != "/echo?x=1" || seenBody != "request-body-that-is-long" || seenAuth != "Bearer supersecret" {
		t.Fatalf("upstream saw path=%q body=%q auth=%q", seenPath, seenBody, seenAuth)
	}

	records, err := server.ReadEvidence("task-1")
	if err != nil {
		t.Fatalf("ReadEvidence: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	rec := records[0]
	if !strings.HasPrefix(rec.ID, "px-") {
		t.Fatalf("id = %q, want px- prefix", rec.ID)
	}
	if rec.Method != http.MethodPost || rec.Status != http.StatusCreated {
		t.Fatalf("unexpected method/status: %s %d", rec.Method, rec.Status)
	}
	if rec.Host != "127.0.0.1" || rec.Port != upstreamURL.Port() {
		t.Fatalf("unexpected host/port: %s:%s", rec.Host, rec.Port)
	}
	if rec.URL != upstream.URL+"/echo?x=1" {
		t.Fatalf("url = %q", rec.URL)
	}
	if rec.Timestamp.IsZero() || rec.DurationMS < 0 {
		t.Fatalf("missing timestamp/duration: %+v", rec)
	}
	if got := rec.Request.Headers.Get("Authorization"); got != "Bearer [REDACTED]" {
		t.Fatalf("authorization = %q", got)
	}
	if got := rec.Request.Headers.Get("Cookie"); got != "[REDACTED]" {
		t.Fatalf("cookie = %q", got)
	}
	if got := rec.Request.Headers.Get("X-Api-Key"); got != "[REDACTED]" {
		t.Fatalf("x-api-key = %q", got)
	}
	if got := rec.Response.Headers.Get("Set-Cookie"); got != "[REDACTED]" {
		t.Fatalf("set-cookie = %q", got)
	}
	if rec.Request.Body != "request-" || !rec.Request.BodyTruncated || rec.Request.BodyBytes != len("request-body-that-is-long") {
		t.Fatalf("request body record = %+v", rec.Request)
	}
	if rec.Response.Body != "response" || !rec.Response.BodyTruncated || rec.Response.BodyBytes != len("response-body-that-is-long") {
		t.Fatalf("response body record = %+v", rec.Response)
	}
	// Individual evidence file named by ID exists.
	if _, err := os.Stat(filepath.Join(evidenceDir, rec.ID+".json")); err != nil {
		t.Fatalf("evidence file missing: %v", err)
	}
	if records, err := server.ReadEvidence("other-task"); err != nil || len(records) != 0 {
		t.Fatalf("other task records = %v, %v", records, err)
	}
	if _, err := os.Stat(server.EvidencePath()); err != nil {
		t.Fatalf("EvidencePath stat: %v", err)
	}
}

func TestHTTPSMITMWithGeneratedCertificates(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"path":"` + r.URL.Path + `"}`))
	}))
	defer upstream.Close()

	targetPool := x509.NewCertPool()
	targetPool.AddCert(upstream.Certificate())
	stateDir := t.TempDir()
	server := startProxy(t, proxy.Options{
		StateDir:    stateDir,
		EvidenceDir: t.TempDir(),
		TaskID:      "task-tls",
		TLSClientConfig: &tls.Config{
			RootCAs: targetPool,
		},
		ScopeCheck: func(host, port string) bool { return true },
	})
	clientTLS := &tls.Config{RootCAs: server.CAPool()}
	client := &http.Client{Transport: proxyTransport(t, server, clientTLS), Timeout: 10 * time.Second}
	resp, err := client.Get(upstream.URL + "/secure?q=1")
	if err != nil {
		t.Fatalf("HTTPS request through MITM proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != `{"ok":true,"path":"/secure"}` {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatal("expected TLS peer certificate")
	}
	leaf := resp.TLS.PeerCertificates[0]
	if leaf.Issuer.CommonName != "MergeVet Audit Proxy CA" {
		t.Fatalf("leaf issuer = %q, want proxy CA", leaf.Issuer.CommonName)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "127.0.0.1" {
		// httptest URL uses 127.0.0.1, so the leaf carries an IP SAN instead.
		if len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != "127.0.0.1" {
			t.Fatalf("unexpected leaf SANs: dns=%v ip=%v", leaf.DNSNames, leaf.IPAddresses)
		}
	}

	records, err := server.ReadEvidence()
	if err != nil {
		t.Fatalf("ReadEvidence: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	rec := records[0]
	if rec.Scheme != "https" || rec.Host != "127.0.0.1" || !strings.HasSuffix(rec.URL, "/secure?q=1") {
		t.Fatalf("unexpected TLS record target: %+v", rec)
	}
	if rec.Status != 200 || rec.Response.Body != `{"ok":true,"path":"/secure"}` {
		t.Fatalf("unexpected TLS record response: %+v", rec.Response)
	}

	// The CA is persisted and reused by a new server on the same state dir.
	caBefore, err := os.ReadFile(server.CAPath())
	if err != nil {
		t.Fatalf("read CA: %v", err)
	}
	if !strings.Contains(string(caBefore), "BEGIN CERTIFICATE") {
		t.Fatal("CA file is not PEM")
	}
	second, err := proxy.NewServer(proxy.Options{StateDir: stateDir, EvidenceDir: t.TempDir()})
	if err != nil {
		t.Fatalf("second NewServer: %v", err)
	}
	if string(second.CACertPEM()) != string(caBefore) {
		t.Fatal("second server did not reuse persisted CA")
	}
	_ = second.Close()
}

func TestOutOfScopeCONNECTPassThroughAndReject(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("direct-tls"))
	}))
	defer upstream.Close()
	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstream.Certificate())

	server := startProxy(t, proxy.Options{
		StateDir:    t.TempDir(),
		EvidenceDir: t.TempDir(),
		ScopeCheck:  func(host, port string) bool { return false },
	})
	client := &http.Client{
		Transport: proxyTransport(t, server, &tls.Config{RootCAs: upstreamPool}),
		Timeout:   10 * time.Second,
	}
	resp, err := client.Get(upstream.URL + "/out")
	if err != nil {
		t.Fatalf("out-of-scope pass-through failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "direct-tls" {
		t.Fatalf("body = %q", body)
	}
	records, err := server.ReadEvidence()
	if err != nil || len(records) != 0 {
		t.Fatalf("out-of-scope should not record: %v %v", records, err)
	}

	rejecting := startProxy(t, proxy.Options{
		StateDir:         t.TempDir(),
		EvidenceDir:      t.TempDir(),
		ScopeCheck:       func(host, port string) bool { return false },
		RejectOutOfScope: true,
	})
	rejectClient := &http.Client{
		Transport: proxyTransport(t, rejecting, &tls.Config{RootCAs: upstreamPool}),
		Timeout:   10 * time.Second,
	}
	if _, err := rejectClient.Get(upstream.URL + "/out"); err == nil {
		t.Fatal("expected rejected out-of-scope CONNECT to fail")
	}
}

type testUpstreamProxy struct {
	mu       sync.Mutex
	requests []string
	authSeen []string
	server   *httptest.Server
}

func newTestUpstreamProxy(t *testing.T, tlsServer bool) *testUpstreamProxy {
	t.Helper()
	p := &testUpstreamProxy{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.requests = append(p.requests, r.Method+" "+r.URL.String())
		p.authSeen = append(p.authSeen, r.Header.Get("Proxy-Authorization"))
		p.mu.Unlock()
		expected := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass"))
		if r.Header.Get("Proxy-Authorization") != expected {
			w.Header().Set("Proxy-Authenticate", `Basic realm="test"`)
			http.Error(w, "proxy auth required", http.StatusProxyAuthRequired)
			return
		}
		if r.Method == http.MethodConnect {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			target, err := net.DialTimeout("tcp", r.Host, 5*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			clientConn, rw, err := hijacker.Hijack()
			if err != nil {
				target.Close()
				return
			}
			_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
			_ = rw.Flush()
			go func() {
				_, _ = io.Copy(target, clientConn)
				_ = target.Close()
			}()
			go func() {
				_, _ = io.Copy(clientConn, target)
				_ = clientConn.Close()
			}()
			return
		}
		w.Header().Set("X-Upstream-Proxy", "yes")
		_, _ = w.Write([]byte("via-upstream:" + r.URL.String()))
	})
	if tlsServer {
		p.server = httptest.NewTLSServer(handler)
	} else {
		p.server = httptest.NewServer(handler)
	}
	t.Cleanup(p.server.Close)
	return p
}

func TestUpstreamHTTPProxyWithAuth(t *testing.T) {
	upstreamProxy := newTestUpstreamProxy(t, false)
	proxyURL, _ := url.Parse(upstreamProxy.server.URL)
	upstreamProxyURL := "http://user:pass@" + proxyURL.Host

	server := startProxy(t, proxy.Options{
		StateDir:         t.TempDir(),
		EvidenceDir:      t.TempDir(),
		UpstreamProxyURL: upstreamProxyURL,
		ScopeCheck:       func(host, port string) bool { return true },
	})
	client := &http.Client{Transport: proxyTransport(t, server, nil), Timeout: 10 * time.Second}
	resp, err := client.Get("http://example.invalid/foo?bar=1")
	if err != nil {
		t.Fatalf("request via upstream proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "via-upstream:http://example.invalid/foo?bar=1" {
		t.Fatalf("body = %q", body)
	}
	if resp.Header.Get("X-Upstream-Proxy") != "yes" {
		t.Fatalf("missing upstream proxy response header: %v", resp.Header)
	}
	upstreamProxy.mu.Lock()
	if len(upstreamProxy.requests) != 1 || !strings.HasPrefix(upstreamProxy.requests[0], "GET http://example.invalid/foo?bar=1") {
		t.Fatalf("upstream requests = %v", upstreamProxy.requests)
	}
	if upstreamProxy.authSeen[0] != "Basic "+base64.StdEncoding.EncodeToString([]byte("user:pass")) {
		t.Fatalf("upstream auth = %q", upstreamProxy.authSeen[0])
	}
	upstreamProxy.mu.Unlock()

	records, _ := server.ReadEvidence()
	if len(records) != 1 || records[0].Host != "example.invalid" {
		t.Fatalf("records = %+v", records)
	}

	// Now run a CONNECT/MITM request through the authenticated upstream proxy.
	tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("through-upstream-connect"))
	}))
	defer tlsUpstream.Close()
	targetPool := x509.NewCertPool()
	targetPool.AddCert(tlsUpstream.Certificate())
	mitmServer := startProxy(t, proxy.Options{
		StateDir:         t.TempDir(),
		EvidenceDir:      t.TempDir(),
		UpstreamProxyURL: upstreamProxyURL,
		TLSClientConfig:  &tls.Config{RootCAs: targetPool},
		ScopeCheck:       func(host, port string) bool { return true },
	})
	mitmClient := &http.Client{
		Transport: proxyTransport(t, mitmServer, &tls.Config{RootCAs: mitmServer.CAPool()}),
		Timeout:   10 * time.Second,
	}
	resp2, err := mitmClient.Get(tlsUpstream.URL + "/connect")
	if err != nil {
		t.Fatalf("CONNECT via upstream proxy: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if string(body2) != "through-upstream-connect" {
		t.Fatalf("body = %q", body2)
	}
}

func TestUpstreamHTTPSProxyWithAuth(t *testing.T) {
	upstreamProxy := newTestUpstreamProxy(t, true)
	proxyURL, _ := url.Parse(upstreamProxy.server.URL)
	rootPool := x509.NewCertPool()
	rootPool.AddCert(upstreamProxy.server.Certificate())
	server := startProxy(t, proxy.Options{
		StateDir:         t.TempDir(),
		EvidenceDir:      t.TempDir(),
		UpstreamProxyURL: "https://user:pass@" + proxyURL.Host,
		TLSClientConfig:  &tls.Config{RootCAs: rootPool},
		ScopeCheck:       func(host, port string) bool { return true },
	})
	client := &http.Client{Transport: proxyTransport(t, server, nil), Timeout: 10 * time.Second}
	resp, err := client.Get("http://example.invalid/https-upstream")
	if err != nil {
		t.Fatalf("request via HTTPS upstream proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "via-upstream:http://example.invalid/https-upstream" {
		t.Fatalf("body = %q", body)
	}

	// CONNECT/MITM through the authenticated HTTPS upstream proxy.
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("via-https-upstream-connect"))
	}))
	defer target.Close()
	targetPool := x509.NewCertPool()
	targetPool.AddCert(target.Certificate())
	rootPool.AddCert(target.Certificate())
	mitmServer := startProxy(t, proxy.Options{
		StateDir:         t.TempDir(),
		EvidenceDir:      t.TempDir(),
		UpstreamProxyURL: "https://user:pass@" + proxyURL.Host,
		TLSClientConfig:  &tls.Config{RootCAs: rootPool},
		ScopeCheck:       func(host, port string) bool { return true },
	})
	mitmClient := &http.Client{
		Transport: proxyTransport(t, mitmServer, &tls.Config{RootCAs: mitmServer.CAPool()}),
		Timeout:   10 * time.Second,
	}
	resp2, err := mitmClient.Get(target.URL + "/connect")
	if err != nil {
		t.Fatalf("MITM CONNECT via HTTPS upstream proxy: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if string(body2) != "via-https-upstream-connect" {
		t.Fatalf("body = %q", body2)
	}

	// Out-of-scope pass-through CONNECT via the HTTPS upstream proxy.
	passthroughProxy := startProxy(t, proxy.Options{
		StateDir:         t.TempDir(),
		EvidenceDir:      t.TempDir(),
		UpstreamProxyURL: "https://user:pass@" + proxyURL.Host,
		TLSClientConfig:  &tls.Config{RootCAs: rootPool},
		ScopeCheck:       func(host, port string) bool { return false },
	})
	passClient := &http.Client{
		Transport: proxyTransport(t, passthroughProxy, &tls.Config{RootCAs: targetPool}),
		Timeout:   10 * time.Second,
	}
	resp3, err := passClient.Get(target.URL + "/pass")
	if err != nil {
		t.Fatalf("pass-through CONNECT via HTTPS upstream proxy: %v", err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if string(body3) != "via-https-upstream-connect" {
		t.Fatalf("body = %q", body3)
	}
	if records, _ := passthroughProxy.ReadEvidence(); len(records) != 0 {
		t.Fatalf("pass-through should not record: %+v", records)
	}
}
