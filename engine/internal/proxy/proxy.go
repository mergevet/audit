// Package proxy implements a recording MITM HTTP/HTTPS proxy. It generates a
// local CA (persisted under <StateDir>/ca), mints per-host leaf certificates,
// records every in-scope request/response as evidence, and can chain through
// an optional upstream HTTP/HTTPS proxy (for example a URnetwork residential
// exit).
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultAddr is the default listen address for the recording proxy.
	DefaultAddr = "127.0.0.1:8788"
	// DefaultMaxBodyBytes is the default per-body recording limit.
	DefaultMaxBodyBytes int64 = 1 << 20

	defaultDialTimeout = 15 * time.Second
)

// ScopeCheck decides whether host:port is in the audit scope. host is
// normalized (lowercase, no brackets/trailing dot) and port is numeric.
type ScopeCheck func(host, port string) bool

// Options configures a Server.
type Options struct {
	// Addr is the listen address. Empty defaults to 127.0.0.1:8788; use
	// 127.0.0.1:0 for an ephemeral test port.
	Addr string
	// StateDir holds persistent state; the CA is stored under <StateDir>/ca.
	// Empty defaults to AUDIT_STATE_DIR or ./state.
	StateDir string
	// EvidenceDir is where proxy.jsonl and per-record evidence JSON files are
	// written. Empty defaults to <StateDir>/proxy/evidence.
	EvidenceDir string
	// TaskID is attached to every recorded evidence entry.
	TaskID string
	// ScopeCheck, when set, is called for each target host/port.
	ScopeCheck ScopeCheck
	// RejectOutOfScope returns HTTP 403 for out-of-scope requests instead of
	// passing them through without recording. Default false (pass through).
	RejectOutOfScope bool
	// UpstreamProxyURL optionally chains through an HTTP or HTTPS upstream
	// proxy. Userinfo is sent as Proxy-Authorization Basic auth.
	UpstreamProxyURL string
	// MaxBodyBytes caps recorded request/response bodies. Default 1 MiB.
	MaxBodyBytes int64
	// TLSClientConfig configures TLS when connecting to upstream target
	// servers. Optional.
	TLSClientConfig *tls.Config
	// UpstreamProxyTLSConfig configures TLS when connecting to an HTTPS
	// upstream proxy. When nil, TLSClientConfig is used if set.
	UpstreamProxyTLSConfig *tls.Config
}

// Server is a recording MITM HTTP/HTTPS proxy.
type Server struct {
	opts      Options
	ca        *certificateAuthority
	evidence  *evidenceRecorder
	upstream  *url.URL
	transport *http.Transport

	httpServer *http.Server
	ln         net.Listener

	mu      sync.Mutex
	started bool
	closed  bool
	done    chan struct{}
}

// NewServer prepares the CA, evidence directory and upstream configuration.
// It does not listen until Start is called.
func NewServer(opts Options) (*Server, error) {
	if strings.TrimSpace(opts.Addr) == "" {
		opts.Addr = DefaultAddr
	}
	if strings.TrimSpace(opts.StateDir) == "" {
		opts.StateDir = defaultStateDir()
	}
	if strings.TrimSpace(opts.EvidenceDir) == "" {
		opts.EvidenceDir = filepath.Join(opts.StateDir, "proxy", "evidence")
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = DefaultMaxBodyBytes
	}
	ca, err := loadOrCreateCA(filepath.Join(opts.StateDir, "ca"))
	if err != nil {
		return nil, err
	}
	rec, err := newEvidenceRecorder(opts.EvidenceDir, opts.TaskID, opts.MaxBodyBytes)
	if err != nil {
		return nil, fmt.Errorf("proxy: prepare evidence: %w", err)
	}
	var upstream *url.URL
	if strings.TrimSpace(opts.UpstreamProxyURL) != "" {
		parsed, err := url.Parse(strings.TrimSpace(opts.UpstreamProxyURL))
		if err != nil {
			return nil, fmt.Errorf("proxy: invalid upstream proxy URL: %w", err)
		}
		if parsed.Host == "" {
			return nil, errors.New("proxy: upstream proxy URL is missing host")
		}
		parsed.Scheme = strings.ToLower(parsed.Scheme)
		if parsed.Scheme == "" {
			parsed.Scheme = "http"
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return nil, fmt.Errorf("proxy: unsupported upstream proxy scheme %q", parsed.Scheme)
		}
		upstream = parsed
	}
	s := &Server{
		opts:     opts,
		ca:       ca,
		evidence: rec,
		upstream: upstream,
		done:     make(chan struct{}),
	}
	transport := &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) {
			return upstream, nil
		},
		DialContext: (&net.Dialer{
			Timeout:   defaultDialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:       cloneTLSConfig(opts.TLSClientConfig),
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       90 * time.Second,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
	}
	s.transport = transport
	s.httpServer = &http.Server{
		Handler:           http.HandlerFunc(s.handleHTTP),
		ReadHeaderTimeout: 15 * time.Second,
	}
	return s, nil
}

func defaultStateDir() string {
	if value := strings.TrimSpace(os.Getenv("AUDIT_STATE_DIR")); value != "" {
		return value
	}
	return filepath.Join(".", "state")
}

func cloneTLSConfig(cfg *tls.Config) *tls.Config {
	if cfg == nil {
		return nil
	}
	return cfg.Clone()
}

// Start binds the listener and serves in the background until Close is called
// or ctx is canceled.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("proxy: server closed")
	}
	if s.started {
		return nil
	}
	ln, err := net.Listen("tcp", s.opts.Addr)
	if err != nil {
		return fmt.Errorf("proxy: listen %s: %w", s.opts.Addr, err)
	}
	s.ln = ln
	s.started = true
	go func() {
		_ = s.httpServer.Serve(ln)
	}()
	if ctx != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = s.Close()
			case <-s.done:
			}
		}()
	}
	return nil
}

// URL returns the proxy URL clients should use (http://127.0.0.1:port).
func (s *Server) URL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return "http://" + urlHostPort(s.ln.Addr())
}

func urlHostPort(addr net.Addr) string {
	if tcp, ok := addr.(*net.TCPAddr); ok && tcp != nil {
		ip := tcp.IP
		if ip == nil || ip.IsUnspecified() {
			ip = net.ParseIP("127.0.0.1")
		}
		return net.JoinHostPort(ip.String(), strconv.Itoa(tcp.Port))
	}
	return addr.String()
}

// Close stops the listener, closes active proxy connections and flushes
// evidence. It is safe to call multiple times.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	s.mu.Unlock()
	close(s.done)
	var err error
	if s.httpServer != nil {
		err = s.httpServer.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if s.transport != nil {
		s.transport.CloseIdleConnections()
	}
	return err
}

// EvidencePath returns the JSONL evidence log path.
func (s *Server) EvidencePath() string {
	if s.evidence == nil {
		return ""
	}
	return s.evidence.filePath()
}

// EvidenceDir returns the directory containing evidence files.
func (s *Server) EvidenceDir() string {
	if s.evidence == nil {
		return ""
	}
	return s.evidence.dirPath()
}

// CAPath returns the path to the persisted root CA certificate PEM.
func (s *Server) CAPath() string {
	if s.ca == nil {
		return ""
	}
	return s.ca.certPath
}

// CACertPEM returns the root CA certificate in PEM form.
func (s *Server) CACertPEM() []byte {
	if s.ca == nil {
		return nil
	}
	return append([]byte(nil), s.ca.certPEM...)
}

// CACert returns the root CA certificate.
func (s *Server) CACert() *x509.Certificate {
	if s.ca == nil {
		return nil
	}
	return s.ca.cert
}

// CAPool returns a cert pool containing the proxy root CA, suitable for
// clients that need to trust the MITM certificates.
func (s *Server) CAPool() *x509.CertPool {
	pool := x509.NewCertPool()
	if s.ca != nil {
		pool.AddCert(s.ca.cert)
	}
	return pool
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handlePlain(w, r)
}

func (s *Server) inScope(host, port string) bool {
	if s.opts.ScopeCheck == nil {
		return true
	}
	return s.opts.ScopeCheck(host, port)
}

func (s *Server) handlePlain(w http.ResponseWriter, r *http.Request) {
	scheme, host, port := requestTarget(r, "http")
	if host == "" {
		http.Error(w, "proxy: missing target host", http.StatusBadRequest)
		return
	}
	inScope := s.inScope(host, port)
	if !inScope && s.opts.RejectOutOfScope {
		http.Error(w, "proxy: target out of scope", http.StatusForbidden)
		return
	}
	reqBody, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "proxy: read request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	_ = r.Body.Close()

	targetURL := &url.URL{
		Scheme:   scheme,
		Host:     authorityHostPort(host, port, scheme),
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}
	if r.URL.IsAbs() {
		targetURL = r.URL
		if targetURL.Scheme == "" {
			targetURL.Scheme = scheme
		}
	}
	hostHeader := r.Host
	if hostHeader == "" {
		hostHeader = targetURL.Host
	}
	cap := s.roundTrip(r.Context(), r.Method, targetURL, hostHeader, r.Header, reqBody)
	if inScope {
		rec := s.buildRecord(r.Method, targetURL, scheme, host, port, r.Header, reqBody, cap)
		s.recordRequest(rec)
	}
	header := cap.header.Clone()
	removeHopHeaders(header)
	copyHeader(w.Header(), header)
	if cap.err != nil {
		http.Error(w, "proxy upstream error: "+cap.err.Error(), http.StatusBadGateway)
		return
	}
	w.WriteHeader(cap.status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(cap.body)
	}
}

type capture struct {
	startedAt time.Time
	duration  time.Duration
	status    int
	header    http.Header
	body      []byte
	err       error
}

func (s *Server) roundTrip(ctx context.Context, method string, targetURL *url.URL, hostHeader string, headers http.Header, body []byte) capture {
	started := time.Now().UTC()
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	outReq, err := http.NewRequestWithContext(ctx, method, targetURL.String(), reader)
	if err != nil {
		return capture{startedAt: started, status: http.StatusBadGateway, header: http.Header{}, err: err, duration: time.Since(started)}
	}
	outReq.Header = headers.Clone()
	removeHopHeaders(outReq.Header)
	outReq.Header.Del("Content-Length")
	outReq.ContentLength = int64(len(body))
	if hostHeader != "" {
		outReq.Host = hostHeader
	}
	resp, err := s.transport.RoundTrip(outReq)
	if err != nil {
		return capture{startedAt: started, status: http.StatusBadGateway, header: http.Header{}, err: err, duration: time.Since(started)}
	}
	respBody, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return capture{startedAt: started, status: resp.StatusCode, header: resp.Header.Clone(), err: readErr, duration: time.Since(started)}
	}
	return capture{
		startedAt: started,
		duration:  time.Since(started),
		status:    resp.StatusCode,
		header:    resp.Header.Clone(),
		body:      respBody,
	}
}

func (s *Server) buildRecord(method string, targetURL *url.URL, scheme, host, port string, reqHeaders http.Header, reqBody []byte, cap capture) Record {
	reqBodyText, reqTruncated := bodyForRecord(reqBody, s.opts.MaxBodyBytes)
	respBodyText, respTruncated := bodyForRecord(cap.body, s.opts.MaxBodyBytes)
	rec := Record{
		Timestamp:  cap.startedAt.UTC(),
		DurationMS: cap.duration.Milliseconds(),
		Method:     method,
		URL:        targetURL.String(),
		Scheme:     scheme,
		Host:       host,
		Port:       port,
		Status:     cap.status,
		Request: RequestRecord{
			Headers:       RedactHeaders(reqHeaders),
			Body:          reqBodyText,
			BodyBytes:     len(reqBody),
			BodyTruncated: reqTruncated,
		},
		Response: ResponseRecord{
			Headers:       RedactHeaders(cap.header),
			Body:          respBodyText,
			BodyBytes:     len(cap.body),
			BodyTruncated: respTruncated,
		},
	}
	if cap.err != nil {
		rec.Error = cap.err.Error()
		if rec.Status == 0 {
			rec.Status = http.StatusBadGateway
		}
	}
	return rec
}

func copyHeader(dst, src http.Header) {
	for key, values := range src {
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port := connectTarget(r)
	if host == "" {
		http.Error(w, "proxy: invalid CONNECT target", http.StatusBadRequest)
		return
	}
	inScope := s.inScope(host, port)
	if !inScope {
		if s.opts.RejectOutOfScope {
			http.Error(w, "proxy: target out of scope", http.StatusForbidden)
			return
		}
		s.passThroughConnect(w, r, host, port)
		return
	}
	s.mitmConnect(w, r, host, port)
}

func (s *Server) hijack(w http.ResponseWriter) (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("proxy: response writer does not support hijacking")
	}
	return hijacker.Hijack()
}

func (s *Server) mitmConnect(w http.ResponseWriter, r *http.Request, host, port string) {
	leaf, err := s.ca.leaf(host)
	if err != nil {
		http.Error(w, "proxy: leaf certificate: "+err.Error(), http.StatusInternalServerError)
		return
	}
	rawConn, rw, err := s.hijack(w)
	if err != nil {
		http.Error(w, "proxy: hijack: "+err.Error(), http.StatusInternalServerError)
		return
	}
	clientConn := &bufferedConn{Conn: rawConn, r: rw.Reader}
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		return
	}
	if err := rw.Flush(); err != nil {
		_ = clientConn.Close()
		return
	}
	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})
	_ = tlsConn.SetDeadline(time.Now().Add(defaultDialTimeout))
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
	s.serveMITM(tlsConn, host, port)
}

func (s *Server) serveMITM(conn net.Conn, host, port string) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		reqBody, readErr := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if readErr != nil {
			return
		}
		scheme := "https"
		authority := authorityHostPort(host, port, scheme)
		targetURL := &url.URL{
			Scheme:   scheme,
			Host:     authority,
			Path:     req.URL.Path,
			RawPath:  req.URL.RawPath,
			RawQuery: req.URL.RawQuery,
		}
		hostHeader := req.Host
		if hostHeader == "" {
			hostHeader = authority
		}
		cap := s.roundTrip(context.Background(), req.Method, targetURL, hostHeader, req.Header, reqBody)
		rec := s.buildRecord(req.Method, targetURL, scheme, host, port, req.Header, reqBody, cap)
		s.recordRequest(rec)
		if err := writeConnResponse(conn, req.Method, cap, req.Close); err != nil {
			return
		}
		if req.Close {
			return
		}
	}
}

func writeConnResponse(conn io.Writer, method string, cap capture, closeConn bool) error {
	header := cap.header.Clone()
	removeHopHeaders(header)
	status := cap.status
	if status == 0 {
		status = http.StatusBadGateway
	}
	contentLength := int64(len(cap.body))
	if method == http.MethodHead {
		if raw := header.Get("Content-Length"); raw != "" {
			if parsed, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil {
				contentLength = parsed
			}
		}
	}
	header.Del("Content-Length")
	resp := &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(cap.body)),
		ContentLength: contentLength,
		Close:         closeConn,
		Request:       &http.Request{Method: method},
	}
	if method == http.MethodHead {
		resp.Body = http.NoBody
	}
	if err := resp.Write(conn); err != nil {
		return err
	}
	if flusher, ok := conn.(interface{ Flush() error }); ok {
		_ = flusher.Flush()
	}
	return nil
}

func (s *Server) passThroughConnect(w http.ResponseWriter, r *http.Request, host, port string) {
	upstreamConn, err := s.dialTarget(r.Context(), host, port)
	if err != nil {
		http.Error(w, "proxy: dial target: "+err.Error(), http.StatusBadGateway)
		return
	}
	rawConn, rw, err := s.hijack(w)
	if err != nil {
		_ = upstreamConn.Close()
		http.Error(w, "proxy: hijack: "+err.Error(), http.StatusInternalServerError)
		return
	}
	clientConn := &bufferedConn{Conn: rawConn, r: rw.Reader}
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
		return
	}
	if err := rw.Flush(); err != nil {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
		return
	}
	tunnel(clientConn, upstreamConn)
}

func (s *Server) dialTarget(ctx context.Context, host, port string) (net.Conn, error) {
	addr := net.JoinHostPort(host, port)
	if s.upstream == nil {
		dialer := &net.Dialer{Timeout: defaultDialTimeout}
		return dialer.DialContext(ctx, "tcp", addr)
	}
	return dialViaUpstream(ctx, s.upstream, addr, s.upstreamTLSConfig())
}

func (s *Server) upstreamTLSConfig() *tls.Config {
	if s.opts.UpstreamProxyTLSConfig != nil {
		return s.opts.UpstreamProxyTLSConfig.Clone()
	}
	return cloneTLSConfig(s.opts.TLSClientConfig)
}

func dialViaUpstream(ctx context.Context, proxyURL *url.URL, targetAddr string, tlsCfg *tls.Config) (net.Conn, error) {
	proxyAddr := proxyURL.Host
	if _, _, err := net.SplitHostPort(proxyAddr); err != nil {
		defaultPort := "80"
		if proxyURL.Scheme == "https" {
			defaultPort = "443"
		}
		proxyAddr = net.JoinHostPort(proxyURL.Hostname(), defaultPort)
	}
	dialer := &net.Dialer{Timeout: defaultDialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if proxyURL.Scheme == "https" {
		if tlsCfg == nil {
			tlsCfg = &tls.Config{}
		}
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = proxyURL.Hostname()
		}
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tlsConn
	}
	var req strings.Builder
	fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
	if proxyURL.User != nil {
		username := proxyURL.User.Username()
		password, _ := proxyURL.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		fmt.Fprintf(&req, "Proxy-Authorization: Basic %s\r\n", token)
	}
	req.WriteString("Proxy-Connection: keep-alive\r\nUser-Agent: mergevet-audit-proxy\r\n\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy: upstream CONNECT %s failed: %s", targetAddr, resp.Status)
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func tunnel(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyDir := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go copyDir(a, b)
	go copyDir(b, a)
	<-done
	<-done
	_ = a.Close()
	_ = b.Close()
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.r != nil {
		return c.r.Read(p)
	}
	return c.Conn.Read(p)
}

func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func requestTarget(r *http.Request, defaultScheme string) (scheme, host, port string) {
	scheme = defaultScheme
	rawHost := ""
	if r.URL != nil && r.URL.IsAbs() {
		if r.URL.Scheme != "" {
			scheme = strings.ToLower(r.URL.Scheme)
		}
		rawHost = r.URL.Host
	}
	if rawHost == "" {
		rawHost = r.Host
	}
	host, port = splitHostPort(rawHost, defaultPortForScheme(scheme))
	return scheme, host, port
}

func connectTarget(r *http.Request) (host, port string) {
	raw := ""
	if r.Host != "" {
		raw = r.Host
	}
	if raw == "" && r.URL != nil && r.URL.Host != "" {
		raw = r.URL.Host
	}
	if raw == "" {
		raw = r.RequestURI
	}
	return splitHostPort(raw, "443")
}

func splitHostPort(raw, defaultPort string) (host, port string) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", defaultPort
	}
	// Strip scheme/path if present (CONNECT RequestURI / absolute URL).
	if idx := strings.Index(value, "://"); idx != -1 {
		value = value[idx+3:]
	}
	if idx := strings.IndexAny(value, "/?#"); idx != -1 {
		value = value[:idx]
	}
	if hostPart, portPart, err := net.SplitHostPort(value); err == nil {
		if portPart == "" {
			portPart = defaultPort
		}
		return normalizeHost(hostPart), portPart
	}
	// No port (or bare IPv6 without brackets).
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		return normalizeHost(value), defaultPort
	}
	if ip := net.ParseIP(value); ip != nil {
		return normalizeHost(value), defaultPort
	}
	return normalizeHost(value), defaultPort
}

func defaultPortForScheme(scheme string) string {
	if strings.EqualFold(scheme, "https") {
		return "443"
	}
	return "80"
}

func authorityHostPort(host, port, scheme string) string {
	if port == "" || port == defaultPortForScheme(scheme) {
		return hostForURL(host)
	}
	return net.JoinHostPort(host, port)
}

func hostForURL(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func removeHopHeaders(h http.Header) {
	if connection := h.Get("Connection"); connection != "" {
		for _, field := range strings.Split(connection, ",") {
			if name := strings.TrimSpace(field); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range []string{
		"Connection",
		"Proxy-Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
	} {
		h.Del(name)
	}
}
