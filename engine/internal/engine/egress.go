package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mergevet/audit/engine/internal/proxy"
	"github.com/mergevet/audit/engine/internal/scope"
	"github.com/mergevet/audit/engine/internal/urnetwork"
)

// setupTaskEgress starts a task-scoped recording proxy, chained through a
// residential exit when configured, and returns an HTTP client that sends
// worker traffic through it. The cleanup func closes the proxy and releases
// the exit.
func (r *Runner) setupTaskEgress(ctx context.Context, taskID, program, root string) (*http.Client, func(), error) {
	cleanup := func() {}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("AUDIT_TASK_PROXY")), "off") ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("AUDIT_TASK_PROXY")), "0") {
		return nil, cleanup, nil
	}
	opts := proxy.Options{
		Addr:             "127.0.0.1:0",
		StateDir:         r.Store.Root,
		EvidenceDir:      filepath.Join(r.Store.Root, "proxy", "evidence"),
		TaskID:           taskID,
		UpstreamProxyURL: strings.TrimSpace(os.Getenv("AUDIT_PROXY_UPSTREAM_URL")),
	}
	if sc, entries, err := programScope(root, program); err == nil && len(entries) > 0 {
		opts.ScopeCheck = func(host, port string) bool {
			target := host
			if port != "" {
				target = host + ":" + port
			}
			return scope.MatchScope(sc, target).InScope
		}
	}
	var manager *urnetwork.Manager
	if urnetwork.IsConfigured(nil) {
		manager = urnetwork.NewManager(urnetwork.ManagerOptions{
			Query: os.Getenv("AUDIT_PROXY_LOCATION_QUERY"), Country: os.Getenv("AUDIT_PROXY_COUNTRY"),
			LocationID: os.Getenv("AUDIT_PROXY_LOCATION_ID"), StaticProxyURL: opts.UpstreamProxyURL,
		})
		if exit, err := manager.Acquire(ctx, "task:"+taskID); err == nil && exit != nil && !exit.Direct {
			opts.UpstreamProxyURL = exit.ProxyURL
		}
	}
	server, err := proxy.NewServer(opts)
	if err != nil {
		if manager != nil {
			_ = manager.Close(context.Background())
		}
		return nil, cleanup, err
	}
	if err := server.Start(ctx); err != nil {
		if manager != nil {
			_ = manager.Close(context.Background())
		}
		return nil, cleanup, err
	}
	proxyURL, err := url.Parse(server.URL())
	if err != nil {
		_ = server.Close()
		if manager != nil {
			_ = manager.Close(context.Background())
		}
		return nil, cleanup, err
	}
	pool, _ := x509.SystemCertPool()
	if pool == nil {
		pool = x509.NewCertPool()
	}
	if ca := server.CACert(); ca != nil {
		pool.AddCert(ca)
	}
	transport := &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}
	client := &http.Client{Transport: transport, Timeout: 90 * time.Second}
	cleanup = func() {
		_ = server.Close()
		if manager != nil {
			_ = manager.Close(context.Background())
		}
	}
	return client, cleanup, nil
}
