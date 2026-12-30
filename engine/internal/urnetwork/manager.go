package urnetwork

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// ManagerOptions configures a residential exit Manager.
type ManagerOptions struct {
	// Client is the URnetwork API client. When nil, New("") is used (key from
	// AUDIT_URNETWORK_API_KEY).
	Client *Client
	// Query is a location search query (for example "us" or a city name).
	Query string
	// Country is a lowercase ISO country code filter (defaults to "us" when
	// Query, Country and LocationID are all empty).
	Country string
	// LocationID pins a specific URnetwork location and skips lookup.
	LocationID string
	// MaxTries caps provider attempts per rotation (default 6).
	MaxTries int
	// ProviderCount is the number of providers sampled per location (default 30).
	ProviderCount int
	// RankMode is the find-providers2 rank mode (default "quality").
	RankMode string
	// StaticProxyURL is used as a fallback when residential acquisition fails.
	StaticProxyURL string
	// NoDirectFallback disables the final fallback to a direct connection.
	NoDirectFallback bool
	// AllowNonResidential accepts exits whose health check reports hosting or
	// proxy (default false requires hosting=false && proxy=false).
	AllowNonResidential bool
	// HealthCheckURL overrides DefaultHealthCheckURL.
	HealthCheckURL string
	// HealthClientFunc builds the HTTP client used for the exit health check
	// through proxyURL. Injectable for tests; when nil a proxy-backed client
	// is built.
	HealthClientFunc func(proxyURL string) *http.Client
}

// Exit is a pinned proxy exit assigned to a worker/request key. When Direct
// is true the worker should connect directly; when Static is true ProxyURL is
// the configured static fallback proxy.
type Exit struct {
	Key              string            `json:"key"`
	ProviderClientID string            `json:"provider_client_id,omitempty"`
	ClientID         string            `json:"client_id,omitempty"`
	ProxyURL         string            `json:"proxy_url,omitempty"`
	Proxy            *ProxyConfig      `json:"proxy_config,omitempty"`
	Location         *ProviderLocation `json:"location,omitempty"`
	Health           *HealthResult     `json:"health,omitempty"`
	Static           bool              `json:"static,omitempty"`
	Direct           bool              `json:"direct,omitempty"`
	CreatedAt        time.Time         `json:"created_at"`
}

// Manager pins a residential exit per worker/request key, rotates it on
// demand, verifies it with HealthCheck, and falls back to a static proxy or
// direct connection. All methods are safe for concurrent use.
type Manager struct {
	opts   ManagerOptions
	client *Client

	mu    sync.Mutex
	exits map[string]*Exit
	locks map[string]*sync.Mutex
}

// NewManager creates a Manager, filling defaults.
func NewManager(opts ManagerOptions) *Manager {
	if opts.Client == nil {
		opts.Client = New("")
	}
	if opts.MaxTries <= 0 {
		opts.MaxTries = 6
	}
	if opts.ProviderCount <= 0 {
		opts.ProviderCount = 30
	}
	if strings.TrimSpace(opts.RankMode) == "" {
		opts.RankMode = "quality"
	}
	if strings.TrimSpace(opts.HealthCheckURL) == "" {
		opts.HealthCheckURL = DefaultHealthCheckURL
	}
	opts.Query = strings.TrimSpace(opts.Query)
	opts.Country = strings.ToLower(strings.TrimSpace(opts.Country))
	opts.LocationID = strings.TrimSpace(opts.LocationID)
	if opts.Query == "" && opts.Country == "" && opts.LocationID == "" {
		opts.Country = "us"
	}
	return &Manager{
		opts:   opts,
		client: opts.Client,
		exits:  map[string]*Exit{},
		locks:  map[string]*sync.Mutex{},
	}
}

// Client returns the underlying API client.
func (m *Manager) Client() *Client { return m.client }

func (m *Manager) keyLock(key string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	lock, ok := m.locks[key]
	if !ok {
		lock = &sync.Mutex{}
		m.locks[key] = lock
	}
	return lock
}

func normalizeKey(key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return "default"
	}
	return key
}

// Acquire returns the pinned exit for key, acquiring a new residential exit
// (or fallback) if none exists. Pinned exits are reused until Rotate/Release.
func (m *Manager) Acquire(ctx context.Context, key string) (*Exit, error) {
	key = normalizeKey(key)
	lock := m.keyLock(key)
	lock.Lock()
	defer lock.Unlock()

	m.mu.Lock()
	existing := m.exits[key]
	m.mu.Unlock()
	if existing != nil {
		return existing, nil
	}
	exit, err := m.acquireFor(ctx, key, map[string]bool{})
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.exits[key] = exit
	m.mu.Unlock()
	return exit, nil
}

// ExitFor is an alias for Acquire.
func (m *Manager) ExitFor(ctx context.Context, key string) (*Exit, error) {
	return m.Acquire(ctx, key)
}

// Rotate removes the pinned exit for key (including its URnetwork client) and
// acquires a new one, excluding the previous provider when possible.
func (m *Manager) Rotate(ctx context.Context, key string) (*Exit, error) {
	key = normalizeKey(key)
	lock := m.keyLock(key)
	lock.Lock()
	defer lock.Unlock()

	m.mu.Lock()
	existing := m.exits[key]
	delete(m.exits, key)
	m.mu.Unlock()

	exclude := map[string]bool{}
	if existing != nil {
		if existing.ProviderClientID != "" {
			exclude[existing.ProviderClientID] = true
		}
		_ = m.removeExit(ctx, existing)
	}
	exit, err := m.acquireFor(ctx, key, exclude)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.exits[key] = exit
	m.mu.Unlock()
	return exit, nil
}

// Release removes the pinned exit for key and best-effort removes its
// URnetwork client.
func (m *Manager) Release(ctx context.Context, key string) error {
	key = normalizeKey(key)
	lock := m.keyLock(key)
	lock.Lock()
	defer lock.Unlock()

	m.mu.Lock()
	existing := m.exits[key]
	delete(m.exits, key)
	m.mu.Unlock()
	return m.removeExit(ctx, existing)
}

// ReleaseAll removes all pinned exits and their URnetwork clients.
func (m *Manager) ReleaseAll(ctx context.Context) error {
	m.mu.Lock()
	exits := m.exits
	m.exits = map[string]*Exit{}
	m.mu.Unlock()
	var firstErr error
	for _, exit := range exits {
		if err := m.removeExit(ctx, exit); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Close is an alias for ReleaseAll.
func (m *Manager) Close(ctx context.Context) error {
	return m.ReleaseAll(ctx)
}

// Pinned returns a snapshot of the currently pinned exits keyed by worker.
func (m *Manager) Pinned() map[string]*Exit {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]*Exit, len(m.exits))
	for key, exit := range m.exits {
		out[key] = exit
	}
	return out
}

// ProxyURL returns the pinned exit's proxy URL for key (empty for direct).
func (m *Manager) ProxyURL(ctx context.Context, key string) (string, error) {
	exit, err := m.Acquire(ctx, key)
	if err != nil {
		return "", err
	}
	return exit.ProxyURL, nil
}

// HTTPClient returns an HTTP client routed through the pinned exit for key
// (or direct when the fallback exit is direct).
func (m *Manager) HTTPClient(ctx context.Context, key string) (*http.Client, error) {
	exit, err := m.Acquire(ctx, key)
	if err != nil {
		return nil, err
	}
	if exit.Proxy != nil {
		return exit.Proxy.NewHTTPClient(nil)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if strings.TrimSpace(exit.ProxyURL) != "" {
		parsed, err := url.Parse(exit.ProxyURL)
		if err != nil {
			return nil, fmt.Errorf("urnetwork: invalid exit proxy URL: %w", err)
		}
		tr.Proxy = http.ProxyURL(parsed)
	} else {
		tr.Proxy = nil
	}
	return &http.Client{Transport: tr, Timeout: 60 * time.Second}, nil
}

func (m *Manager) acquireFor(ctx context.Context, key string, exclude map[string]bool) (*Exit, error) {
	exit, err := m.acquireResidential(ctx, key, exclude)
	if err == nil && exit != nil {
		return exit, nil
	}
	lastErr := err
	if static := strings.TrimSpace(m.opts.StaticProxyURL); static != "" {
		return &Exit{Key: key, ProxyURL: static, Static: true, CreatedAt: time.Now().UTC()}, nil
	}
	if !m.opts.NoDirectFallback {
		return &Exit{Key: key, Direct: true, CreatedAt: time.Now().UTC()}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no residential exit available")
	}
	return nil, fmt.Errorf("urnetwork: residential exit unavailable: %w", lastErr)
}

func (m *Manager) acquireResidential(ctx context.Context, key string, exclude map[string]bool) (*Exit, error) {
	locationID, err := m.resolveLocation(ctx)
	if err != nil {
		return nil, err
	}
	excludeIDs := make([]string, 0, len(exclude))
	for id := range exclude {
		if id != "" {
			excludeIDs = append(excludeIDs, id)
		}
	}
	sort.Strings(excludeIDs)
	result, err := m.client.FindProvidersWithOptions(ctx, FindProvidersOptions{
		LocationID:       locationID,
		Count:            m.opts.ProviderCount,
		RankMode:         m.opts.RankMode,
		ExcludeClientIDs: excludeIDs,
	})
	if err != nil {
		return nil, err
	}
	providers := make([]Provider, 0, len(result.Providers))
	for _, provider := range result.Providers {
		if provider.ClientID == "" || exclude[provider.ClientID] {
			continue
		}
		if m.opts.Country != "" && provider.Location != nil && provider.Location.CountryCode != "" &&
			!strings.EqualFold(provider.Location.CountryCode, m.opts.Country) {
			continue
		}
		providers = append(providers, provider)
	}
	sort.SliceStable(providers, func(i, j int) bool {
		if providers[i].Tier != providers[j].Tier {
			return providers[i].Tier < providers[j].Tier
		}
		return providers[i].EstimatedBytesPerSecond > providers[j].EstimatedBytesPerSecond
	})
	if len(providers) == 0 {
		return nil, errors.New("no providers available at location")
	}

	maxTries := m.opts.MaxTries
	if maxTries > len(providers) {
		maxTries = len(providers)
	}
	var lastErr error
	for i := 0; i < maxTries; i++ {
		provider := providers[i]
		if exclude[provider.ClientID] {
			continue
		}
		exclude[provider.ClientID] = true
		auth, authErr := m.client.AuthClient(ctx, AuthClientRequest{ProviderClientID: provider.ClientID})
		if authErr != nil {
			lastErr = authErr
			if IsUpgradeRequired(authErr) || errorReason(authErr) == "proxy_pro_required" {
				break
			}
			continue
		}
		cfg := auth.ProxyConfig
		if cfg == nil {
			lastErr = errors.New("auth-client returned no proxy_config_result")
			continue
		}
		proxyURL := cfg.ProxyURL()
		clientID := auth.clientID()
		if clientID == "" {
			clientID = cfg.ClientID
		}
		if proxyURL == "" || clientID == "" {
			lastErr = errors.New("auth-client returned incomplete proxy config")
			if clientID != "" {
				_ = m.removeClient(ctx, clientID)
			}
			continue
		}
		healthClient := m.healthClient(proxyURL)
		health, healthErr := HealthCheck(ctx, healthClient, m.opts.HealthCheckURL)
		acceptable := health != nil && health.OK
		if m.opts.AllowNonResidential {
			acceptable = healthErr == nil && health != nil
		}
		if acceptable && m.opts.Country != "" && health != nil && health.CountryCode != "" &&
			!strings.EqualFold(health.CountryCode, m.opts.Country) {
			acceptable = false
			healthErr = fmt.Errorf("exit country %s does not match %s", health.CountryCode, m.opts.Country)
		}
		if !acceptable {
			if healthErr != nil {
				lastErr = healthErr
			} else {
				lastErr = errors.New("exit failed residential health check")
			}
			_ = m.removeClient(ctx, clientID)
			continue
		}
		return &Exit{
			Key:              key,
			ProviderClientID: provider.ClientID,
			ClientID:         clientID,
			ProxyURL:         proxyURL,
			Proxy:            cfg,
			Location:         provider.Location,
			Health:           health,
			CreatedAt:        time.Now().UTC(),
		}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no residential exit passed health check")
	}
	return nil, lastErr
}

func errorReason(err error) string {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.Reason
	}
	return ""
}

func (m *Manager) resolveLocation(ctx context.Context) (string, error) {
	if m.opts.LocationID != "" {
		return m.opts.LocationID, nil
	}
	query := m.opts.Query
	if query == "" {
		query = m.opts.Country
	}
	if query == "" {
		query = "us"
	}
	result, err := m.client.FindProviderLocations(ctx, query)
	if err != nil {
		return "", err
	}
	if result == nil || len(result.Locations) == 0 {
		return "", fmt.Errorf("no provider locations for query %q", query)
	}
	if m.opts.Country != "" {
		for _, loc := range result.Locations {
			if loc.LocationType == "country" && strings.EqualFold(loc.CountryCode, m.opts.Country) {
				return loc.LocationID, nil
			}
		}
		for _, loc := range result.Locations {
			if strings.EqualFold(loc.CountryCode, m.opts.Country) && loc.LocationID != "" {
				return loc.LocationID, nil
			}
		}
	}
	for _, loc := range result.Locations {
		if loc.LocationID != "" {
			return loc.LocationID, nil
		}
	}
	return "", fmt.Errorf("no usable provider location for query %q", query)
}

func (m *Manager) healthClient(proxyURL string) *http.Client {
	if m.opts.HealthClientFunc != nil {
		return m.opts.HealthClientFunc(proxyURL)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if parsed, err := url.Parse(proxyURL); err == nil && parsed.Host != "" {
		tr.Proxy = http.ProxyURL(parsed)
	}
	return &http.Client{Transport: tr, Timeout: 20 * time.Second}
}

func (m *Manager) removeClient(ctx context.Context, clientID string) error {
	if strings.TrimSpace(clientID) == "" {
		return nil
	}
	removeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return m.client.RemoveClient(removeCtx, clientID)
}

func (m *Manager) removeExit(ctx context.Context, exit *Exit) error {
	if exit == nil || exit.Direct || exit.Static {
		return nil
	}
	return m.removeClient(ctx, exit.ClientID)
}
