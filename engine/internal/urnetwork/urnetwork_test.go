package urnetwork_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/mergevet/audit/engine/internal/urnetwork"
)

type fakeAPI struct {
	mu sync.Mutex

	locationsQueries []string
	findProviders    []map[string]any
	authBodies       []map[string]any
	removedClients   []string
	authCalls        map[string]int
	authSeen         []string

	// behavior
	residentialFailure map[string]bool // provider -> first residential call fails
	residentialSuccess map[string]bool // provider -> residential succeeds first
	upgradeProvider    string
}

func newFakeAPI(t *testing.T) (*fakeAPI, *httptest.Server) {
	t.Helper()
	f := &fakeAPI{
		authCalls:          map[string]int{},
		residentialFailure: map[string]bool{},
		residentialSuccess: map[string]bool{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/network/find-provider-locations", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dummy-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		query, _ := body["query"].(string)
		f.mu.Lock()
		f.locationsQueries = append(f.locationsQueries, query)
		f.mu.Unlock()
		writeJSON(w, map[string]any{
			"locations": []map[string]any{
				{"location_id": "loc-us", "location_type": "country", "name": "United States", "country_code": "us", "provider_count": 100},
				{"location_id": "loc-us-tx", "location_type": "region", "name": "Texas", "country_code": "us", "provider_count": 10},
				{"location_id": "loc-ca", "location_type": "country", "name": "Canada", "country_code": "ca", "provider_count": 20},
			},
			"groups":        []map[string]any{{"location_group_id": "grp-1", "name": "Group"}},
			"devices":       []map[string]any{{"client_id": "dev-1", "device_name": "laptop"}},
			"country_count": 2, "region_count": 1, "city_count": 0, "stable_count": 2, "strong_privacy_count": 1,
		})
	})
	mux.HandleFunc("/network/find-providers2", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dummy-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.findProviders = append(f.findProviders, body)
		f.mu.Unlock()
		excluded := map[string]bool{}
		if ids, ok := body["exclude_client_ids"].([]any); ok {
			for _, id := range ids {
				if s, ok := id.(string); ok {
					excluded[s] = true
				}
			}
		}
		providers := []map[string]any{
			{
				"client_id": "p1", "tier": 1, "estimated_bytes_per_second": 1000,
				"location": map[string]any{"country_code": "us", "city": "Houston", "region": "Texas"},
			},
			{
				"client_id": "p2", "tier": 2, "estimated_bytes_per_second": 2000,
				"location": map[string]any{"country_code": "us", "city": "San Antonio", "region": "Texas"},
			},
			{
				"client_id": "p-ca", "tier": 0, "estimated_bytes_per_second": 5000,
				"location": map[string]any{"country_code": "ca", "city": "Toronto"},
			},
		}
		out := make([]map[string]any, 0, len(providers))
		for _, provider := range providers {
			if excluded[provider["client_id"].(string)] {
				continue
			}
			out = append(out, provider)
		}
		writeJSON(w, map[string]any{"providers": out})
	})
	mux.HandleFunc("/network/auth-client", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dummy-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.authBodies = append(f.authBodies, body)
		f.mu.Unlock()
		proxyConfig, _ := body["proxy_config"].(map[string]any)
		initial, _ := proxyConfig["initial_device_state"].(map[string]any)
		location, _ := initial["location"].(map[string]any)
		connect, _ := location["connect_location_id"].(map[string]any)
		providerID, _ := connect["client_id"].(string)
		exitClass, _ := proxyConfig["exit_class"].(string)
		f.mu.Lock()
		f.authCalls[providerID]++
		f.authSeen = append(f.authSeen, providerID+":"+exitClass)
		f.mu.Unlock()
		if providerID == f.upgradeProvider {
			writeJSON(w, map[string]any{
				"error": map[string]any{
					"message":          "Hosted proxies and the browser extension come with UR Pro",
					"reason":           "proxy_pro_required",
					"upgrade_required": true,
				},
			})
			return
		}
		if exitClass == "residential" && !f.residentialSuccess[providerID] {
			writeJSON(w, map[string]any{
				"error": map[string]any{
					"message":               "No residential supply",
					"no_residential_supply": true,
					"client_limit_exceeded": false,
				},
			})
			return
		}
		token := "tok-" + providerID
		if exitClass == "residential" {
			token += "-res"
		}
		writeJSON(w, map[string]any{
			"client_id":     "client-" + providerID,
			"by_client_jwt": "jwt-" + providerID,
			"proxy_config_result": map[string]any{
				"client_id":         "client-" + providerID,
				"proxy_id":          "proxy-" + providerID,
				"keepalive_seconds": 30,
				"proxy_host":        "proxy.example.test",
				"auth_token":        token,
				"https_proxy_port":  8443,
				"http_proxy_port":   8080,
				"socks_proxy_port":  1080,
				"https_proxy_url":   "https://" + token + ".proxy.example.test:8443",
			},
		})
	})
	mux.HandleFunc("/network/remove-client", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dummy-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		clientID, _ := body["client_id"].(string)
		f.mu.Lock()
		f.removedClients = append(f.removedClients, clientID)
		f.mu.Unlock()
		writeJSON(w, map[string]any{})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return f, server
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func newClient(t *testing.T, server *httptest.Server) *urnetwork.Client {
	t.Helper()
	return urnetwork.NewWithConfig(urnetwork.Config{APIKey: "dummy-key", BaseURL: server.URL, HTTPClient: server.Client()})
}

func TestClientFindLocationsAndProviders(t *testing.T) {
	fake, server := newFakeAPI(t)
	client := newClient(t, server)
	ctx := context.Background()

	locations, err := client.FindProviderLocations(ctx, "houston")
	if err != nil {
		t.Fatalf("FindProviderLocations: %v", err)
	}
	if len(locations.Locations) != 3 || locations.Locations[0].LocationID != "loc-us" {
		t.Fatalf("unexpected locations: %+v", locations)
	}
	if locations.CountryCount != 2 || len(locations.Groups) != 1 || len(locations.Devices) != 1 {
		t.Fatalf("unexpected metadata: %+v", locations)
	}
	fake.mu.Lock()
	if len(fake.locationsQueries) != 1 || fake.locationsQueries[0] != "houston" {
		t.Fatalf("location queries = %v", fake.locationsQueries)
	}
	fake.mu.Unlock()

	providers, err := client.FindProviders(ctx, "loc-us")
	if err != nil {
		t.Fatalf("FindProviders: %v", err)
	}
	if len(providers) != 3 || providers[0].ClientID != "p1" || providers[0].Location.City != "Houston" {
		t.Fatalf("unexpected providers: %+v", providers)
	}
	fake.mu.Lock()
	body := fake.findProviders[0]
	fake.mu.Unlock()
	if body["count"].(float64) != 30 || body["rank_mode"] != "quality" {
		t.Fatalf("find-providers2 body = %v", body)
	}
	specs := body["specs"].([]any)
	spec := specs[0].(map[string]any)
	if spec["location_id"] != "loc-us" {
		t.Fatalf("spec = %v", spec)
	}

	result, err := client.FindProvidersWithOptions(ctx, urnetwork.FindProvidersOptions{
		LocationID:       "loc-us",
		Count:            5,
		RankMode:         "speed",
		ExitClass:        "residential",
		ExcludeClientIDs: []string{"p1"},
	})
	if err != nil {
		t.Fatalf("FindProvidersWithOptions: %v", err)
	}
	if len(result.Providers) != 2 || result.Providers[0].ClientID != "p2" {
		t.Fatalf("excluded providers = %+v", result.Providers)
	}
	fake.mu.Lock()
	last := fake.findProviders[len(fake.findProviders)-1]
	fake.mu.Unlock()
	if last["exit_class"] != "residential" || last["count"].(float64) != 5 || last["rank_mode"] != "speed" {
		t.Fatalf("find-providers2 options body = %v", last)
	}
}

func TestAuthClientResidentialFallbackAndProxyHelpers(t *testing.T) {
	fake, server := newFakeAPI(t)
	client := newClient(t, server)
	ctx := context.Background()

	result, err := client.AuthClient(ctx, urnetwork.AuthClientRequest{ProviderClientID: "p1"})
	if err != nil {
		t.Fatalf("AuthClient: %v", err)
	}
	if result.ClientID != "client-p1" || result.ProxyConfig == nil {
		t.Fatalf("unexpected auth result: %+v", result)
	}
	if result.UsedExitClass != "" || result.Residential {
		t.Fatalf("expected non-residential fallback, got class=%q residential=%v", result.UsedExitClass, result.Residential)
	}
	if result.ProxyConfig.AuthToken != "tok-p1" || result.ProxyConfig.HTTPSProxyPort != 8443 {
		t.Fatalf("unexpected proxy config: %+v", result.ProxyConfig)
	}
	gotURL := result.ProxyConfig.ProxyURL()
	if gotURL != "https://tok-p1.proxy.example.test:8443" {
		t.Fatalf("ProxyURL = %q", gotURL)
	}
	if want := urnetwork.HostedProxyURL("tok-p1", "proxy.example.test", 8443); gotURL != want {
		t.Fatalf("HostedProxyURL = %q, want %q", want, gotURL)
	}
	withAuth := result.ProxyConfig.ProxyURLWithAuth()
	parsed, err := url.Parse(withAuth)
	if err != nil || parsed.User.Username() != "tok-p1" || parsed.Host != "proxy.example.test:8443" {
		t.Fatalf("ProxyURLWithAuth = %q (%v)", withAuth, err)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://example.invalid/", nil)
	if err := result.ProxyConfig.ApplyToHTTPRequest(req); err != nil {
		t.Fatalf("ApplyToHTTPRequest: %v", err)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("tok-p1:"))
	if req.Header.Get("Proxy-Authorization") != wantAuth {
		t.Fatalf("proxy auth header = %q", req.Header.Get("Proxy-Authorization"))
	}
	tr := &http.Transport{}
	if err := result.ProxyConfig.ApplyToTransport(tr); err != nil {
		t.Fatalf("ApplyToTransport: %v", err)
	}
	proxyFuncURL, err := tr.Proxy(req)
	if err != nil || proxyFuncURL.String() != gotURL {
		t.Fatalf("transport proxy = %v, %v", proxyFuncURL, err)
	}
	fake.mu.Lock()
	if len(fake.authSeen) != 2 || fake.authSeen[0] != "p1:residential" || fake.authSeen[1] != "p1:" {
		t.Fatalf("auth attempts = %v", fake.authSeen)
	}
	fake.mu.Unlock()

	if err := client.RemoveClient(ctx, "client-p1"); err != nil {
		t.Fatalf("RemoveClient: %v", err)
	}
	fake.mu.Lock()
	if len(fake.removedClients) != 1 || fake.removedClients[0] != "client-p1" {
		t.Fatalf("removed clients = %v", fake.removedClients)
	}
	fake.mu.Unlock()

	// Residential success on the first attempt.
	fake.residentialSuccess["p2"] = true
	res2, err := client.AuthClient(ctx, urnetwork.AuthClientRequest{ProviderClientID: "p2"})
	if err != nil {
		t.Fatalf("AuthClient p2: %v", err)
	}
	if res2.UsedExitClass != "residential" || !res2.Residential {
		t.Fatalf("expected residential result: %+v", res2)
	}
	if res2.ProxyConfig.AuthToken != "tok-p2-res" {
		t.Fatalf("token = %q", res2.ProxyConfig.AuthToken)
	}
	fake.mu.Lock()
	if fake.authCalls["p2"] != 1 {
		t.Fatalf("p2 auth calls = %d, want 1", fake.authCalls["p2"])
	}
	fake.mu.Unlock()

	// Explicit DisableResidential skips the residential attempt.
	res3, err := client.AuthClient(ctx, urnetwork.AuthClientRequest{ProviderClientID: "p1", DisableResidential: true})
	if err != nil {
		t.Fatalf("AuthClient disable residential: %v", err)
	}
	if res3.UsedExitClass != "" {
		t.Fatalf("UsedExitClass = %q", res3.UsedExitClass)
	}
	fake.mu.Lock()
	if len(fake.authSeen) < 2 {
		t.Fatal("missing auth attempts")
	}
	last := fake.authSeen[len(fake.authSeen)-1]
	if last != "p1:" {
		t.Fatalf("last auth attempt = %q", last)
	}
	fake.mu.Unlock()

	// Upgrade refusal is returned without a fallback attempt.
	fake.upgradeProvider = "p-pro"
	fake.mu.Lock()
	before := len(fake.authSeen)
	fake.mu.Unlock()
	_, err = client.AuthClient(ctx, urnetwork.AuthClientRequest{ProviderClientID: "p-pro"})
	if err == nil || !urnetwork.IsUpgradeRequired(err) {
		t.Fatalf("expected upgrade required, got %v", err)
	}
	var apiErr *urnetwork.APIError
	if !errors.As(err, &apiErr) || apiErr.Reason != "proxy_pro_required" {
		t.Fatalf("expected APIError reason, got %v", err)
	}
	fake.mu.Lock()
	if len(fake.authSeen) != before+1 {
		t.Fatalf("upgrade should not fall back: before=%d after=%d", before, len(fake.authSeen))
	}
	fake.mu.Unlock()
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHealthCheckParsing(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name      string
		status    int
		body      string
		wantOK    bool
		wantErr   bool
		wantIP    string
		wantError string
	}{
		{
			name:   "ip-api residential",
			status: 200,
			body:   `{"status":"success","query":"1.2.3.4","hosting":false,"proxy":false,"countryCode":"US","country":"United States","regionName":"Texas","city":"Houston","isp":"Comcast"}`,
			wantOK: true, wantIP: "1.2.3.4",
		},
		{
			name:   "ip-api hosted",
			status: 200,
			body:   `{"status":"success","query":"1.2.3.4","hosting":true,"proxy":false}`,
			wantOK: false, wantIP: "1.2.3.4", wantError: "hosting=true",
		},
		{
			name:   "ip-api proxy",
			status: 200,
			body:   `{"status":"success","query":"1.2.3.4","hosting":false,"proxy":true}`,
			wantOK: false, wantIP: "1.2.3.4", wantError: "proxy=true",
		},
		{
			name:   "ip-api fail status",
			status: 200,
			body:   `{"status":"fail","message":"private range"}`,
			wantOK: false, wantError: "private range",
		},
		{
			name:   "generic json without flags",
			status: 200,
			body:   `{"ip":"5.6.7.8","country_code":"US","org":"Home ISP"}`,
			wantOK: true, wantIP: "5.6.7.8",
		},
		{
			name:   "generic ok false",
			status: 200,
			body:   `{"ok":false,"ip":"5.6.7.8"}`,
			wantOK: false, wantIP: "5.6.7.8", wantError: "ok=false",
		},
		{
			name:   "http error",
			status: 503,
			body:   `unavailable`,
			wantOK: false, wantErr: true,
		},
		{
			name:   "invalid json",
			status: 200,
			body:   `not json`,
			wantOK: false, wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()
			result, err := urnetwork.HealthCheck(ctx, server.Client(), server.URL)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr=%v", err, tc.wantErr)
			}
			if result == nil {
				t.Fatal("nil result")
			}
			if result.OK != tc.wantOK {
				t.Fatalf("OK = %v, want %v (result=%+v)", result.OK, tc.wantOK, result)
			}
			if tc.wantIP != "" && result.IP != tc.wantIP {
				t.Fatalf("IP = %q, want %q", result.IP, tc.wantIP)
			}
			if tc.wantError != "" && result.Error != tc.wantError {
				t.Fatalf("Error = %q, want %q", result.Error, tc.wantError)
			}
		})
	}
}

func TestManagerAcquireRotateRelease(t *testing.T) {
	fake, apiServer := newFakeAPI(t)
	client := newClient(t, apiServer)
	var mu sync.Mutex
	var healthURLs []string
	p1HealthCalls := 0
	manager := urnetwork.NewManager(urnetwork.ManagerOptions{
		Client:         client,
		Country:        "us",
		MaxTries:       3,
		HealthCheckURL: "http://health.invalid/json",
		HealthClientFunc: func(proxyURL string) *http.Client {
			mu.Lock()
			healthURLs = append(healthURLs, proxyURL)
			p1Calls := 0
			if strings.Contains(proxyURL, "tok-p1") {
				p1HealthCalls++
				p1Calls = p1HealthCalls
			}
			mu.Unlock()
			return &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				body := `{"status":"success","query":"9.9.9.9","hosting":false,"proxy":false,"countryCode":"us"}`
				if p1Calls == 1 {
					body = `{"status":"success","query":"9.9.9.9","hosting":true,"proxy":false,"countryCode":"us"}`
				}
				return &http.Response{
					StatusCode: 200,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(body)),
					Request:    req,
				}, nil
			})}
		},
	})
	ctx := context.Background()

	exit, err := manager.Acquire(ctx, "worker-1")
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if exit.ProviderClientID != "p2" || exit.ClientID != "client-p2" {
		t.Fatalf("expected p2 after p1 health failure, got %+v", exit)
	}
	if exit.ProxyURL != "https://tok-p2.proxy.example.test:8443" {
		t.Fatalf("proxy URL = %q", exit.ProxyURL)
	}
	if exit.Health == nil || !exit.Health.OK || exit.Direct || exit.Static {
		t.Fatalf("unexpected exit: %+v", exit)
	}
	mu.Lock()
	if len(healthURLs) != 2 || !strings.Contains(healthURLs[0], "tok-p1") || !strings.Contains(healthURLs[1], "tok-p2") {
		t.Fatalf("health proxy URLs = %v", healthURLs)
	}
	mu.Unlock()
	fake.mu.Lock()
	if len(fake.removedClients) != 1 || fake.removedClients[0] != "client-p1" {
		t.Fatalf("removed after failed health = %v", fake.removedClients)
	}
	authCalls := fake.authCalls["p2"]
	fake.mu.Unlock()

	// Acquire pins the same exit without API calls.
	again, err := manager.Acquire(ctx, "worker-1")
	if err != nil {
		t.Fatalf("Acquire again: %v", err)
	}
	if again != exit {
		t.Fatalf("expected same pinned exit, got %+v", again)
	}
	fake.mu.Lock()
	if fake.authCalls["p2"] != authCalls {
		t.Fatalf("pinned acquire made new auth calls: %d -> %d", authCalls, fake.authCalls["p2"])
	}
	fake.mu.Unlock()

	// Rotate removes the old client and excludes the previous provider.
	rotated, err := manager.Rotate(ctx, "worker-1")
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if rotated.ProviderClientID == "p2" || rotated.ProviderClientID != "p1" {
		t.Fatalf("expected rotation to p1, got %+v", rotated)
	}
	fake.mu.Lock()
	if len(fake.removedClients) != 2 || fake.removedClients[1] != "client-p2" {
		t.Fatalf("removed clients after rotate = %v", fake.removedClients)
	}
	lastFind := fake.findProviders[len(fake.findProviders)-1]
	excluded, _ := lastFind["exclude_client_ids"].([]any)
	if len(excluded) != 1 || excluded[0] != "p2" {
		t.Fatalf("exclude_client_ids = %v", lastFind["exclude_client_ids"])
	}
	fake.mu.Unlock()

	// ProxyURL helper returns the pinned exit URL.
	proxyURL, err := manager.ProxyURL(ctx, "worker-1")
	if err != nil || proxyURL != rotated.ProxyURL {
		t.Fatalf("ProxyURL = %q, %v", proxyURL, err)
	}
	httpClient, err := manager.HTTPClient(ctx, "worker-1")
	if err != nil || httpClient == nil {
		t.Fatalf("HTTPClient: %v %v", httpClient, err)
	}

	if err := manager.Release(ctx, "worker-1"); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if len(manager.Pinned()) != 0 {
		t.Fatalf("pinned exits after release: %v", manager.Pinned())
	}
	fake.mu.Lock()
	if len(fake.removedClients) != 3 || fake.removedClients[2] != "client-p1" {
		t.Fatalf("removed clients after release = %v", fake.removedClients)
	}
	fake.mu.Unlock()
}

func TestManagerFallbacks(t *testing.T) {
	ctx := context.Background()
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer failing.Close()
	client := urnetwork.NewWithConfig(urnetwork.Config{APIKey: "dummy-key", BaseURL: failing.URL, HTTPClient: failing.Client()})

	static := urnetwork.NewManager(urnetwork.ManagerOptions{Client: client, StaticProxyURL: "http://static.proxy:8080"})
	exit, err := static.Acquire(ctx, "w")
	if err != nil {
		t.Fatalf("static fallback: %v", err)
	}
	if !exit.Static || exit.ProxyURL != "http://static.proxy:8080" {
		t.Fatalf("expected static fallback, got %+v", exit)
	}

	direct := urnetwork.NewManager(urnetwork.ManagerOptions{Client: client})
	exit, err = direct.Acquire(ctx, "w")
	if err != nil {
		t.Fatalf("direct fallback: %v", err)
	}
	if !exit.Direct {
		t.Fatalf("expected direct fallback, got %+v", exit)
	}

	none := urnetwork.NewManager(urnetwork.ManagerOptions{Client: client, NoDirectFallback: true})
	if _, err := none.Acquire(ctx, "w"); err == nil {
		t.Fatal("expected error when all fallbacks are disabled")
	}
}

type failingRoundTripper struct{}

func (failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("network down")
}

func TestClientKeyHandlingAndErrors(t *testing.T) {
	env := map[string]string{urnetwork.APIKeyEnv: "dummy-secret-key"}
	if !urnetwork.IsConfigured(func(k string) string { return env[k] }) {
		t.Fatal("expected configured")
	}
	if urnetwork.IsConfigured(func(string) string { return "" }) {
		t.Fatal("expected not configured")
	}
	client := urnetwork.NewFromEnv(func(k string) string { return env[k] })
	if !client.Configured() {
		t.Fatal("expected client configured")
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dummy-secret-key" {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(500)
		_, _ = io.WriteString(w, `{"error":{"message":"boom"}}`)
	}))
	defer server.Close()
	errClient := urnetwork.NewWithConfig(urnetwork.Config{APIKey: "dummy-secret-key", BaseURL: server.URL, HTTPClient: server.Client()})
	_, err := errClient.FindProviderLocations(context.Background(), "us")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "dummy-secret-key") {
		t.Fatalf("error leaked API key: %v", err)
	}
	var apiErr *urnetwork.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 500 || apiErr.Message != "boom" {
		t.Fatalf("unexpected error: %#v", err)
	}

	healthErrClient := urnetwork.NewWithConfig(urnetwork.Config{APIKey: "dummy-key", BaseURL: "http://invalid", HTTPClient: &http.Client{Transport: failingRoundTripper{}}})
	if _, err := healthErrClient.HealthCheck(context.Background(), "http://health.invalid"); err == nil {
		t.Fatal("expected health check error")
	}
}
