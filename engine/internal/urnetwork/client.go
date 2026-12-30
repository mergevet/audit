// Package urnetwork is a stdlib-only client for the URnetwork Pro API
// (https://api.bringyour.com). The Pro API key is read from the
// AUDIT_URNETWORK_API_KEY environment variable (or passed explicitly); no key
// is embedded in this package and key values are never logged.
package urnetwork

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultBaseURL is the URnetwork API base URL.
	DefaultBaseURL = "https://api.bringyour.com"
	// APIKeyEnv is the environment variable holding the URnetwork Pro API key.
	APIKeyEnv = "AUDIT_URNETWORK_API_KEY"
	// ProxyAPIKeyEnv is a vendor-neutral alias for APIKeyEnv.
	ProxyAPIKeyEnv = "AUDIT_PROXY_API_KEY"
)

func envAPIKey(env func(string) string) string {
	if env == nil {
		env = os.Getenv
	}
	if key := strings.TrimSpace(env(APIKeyEnv)); key != "" {
		return key
	}
	return strings.TrimSpace(env(ProxyAPIKeyEnv))
}

// Config configures a Client.
type Config struct {
	// APIKey is the URnetwork Pro API key. Empty reads AUDIT_URNETWORK_API_KEY.
	APIKey string
	// BaseURL overrides https://api.bringyour.com (useful for tests).
	BaseURL string
	// HTTPClient is injectable for tests. Default is an HTTP client with a
	// 30 second timeout.
	HTTPClient *http.Client
}

// Client is a URnetwork API client.
type Client struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
}

// New creates a Client. When apiKey is empty the key is read from
// AUDIT_URNETWORK_API_KEY.
func New(apiKey string) *Client {
	if strings.TrimSpace(apiKey) == "" {
		apiKey = envAPIKey(nil)
	}
	return NewWithConfig(Config{APIKey: apiKey})
}

// NewFromEnv creates a Client reading the API key from env (os.Getenv when
// nil).
func NewFromEnv(env func(string) string) *Client {
	if env == nil {
		env = os.Getenv
	}
	return NewWithConfig(Config{APIKey: envAPIKey(env)})
}

// IsConfigured reports whether a URnetwork API key is set in env.
func IsConfigured(env func(string) string) bool {
	return envAPIKey(env) != ""
}

// NewWithConfig creates a Client from explicit configuration.
func NewWithConfig(cfg Config) *Client {
	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		apiKey = envAPIKey(nil)
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{apiKey: apiKey, baseURL: baseURL, httpClient: httpClient}
}

// Configured reports whether this client has an API key.
func (c *Client) Configured() bool {
	return c != nil && strings.TrimSpace(c.apiKey) != ""
}

// APIError is a URnetwork API refusal or HTTP error. URnetwork returns plan
// and provider refusals as HTTP 200 with an "error" object; those are mapped
// here too (StatusCode 200).
type APIError struct {
	StatusCode          int    `json:"status_code,omitempty"`
	Message             string `json:"message"`
	Reason              string `json:"reason,omitempty"`
	ClientLimitExceeded bool   `json:"client_limit_exceeded,omitempty"`
	UpgradeRequired     bool   `json:"upgrade_required,omitempty"`
	NoResidentialSupply bool   `json:"no_residential_supply,omitempty"`
	NoUniqueSupply      bool   `json:"no_unique_supply,omitempty"`
	RetryAfterSeconds   int    `json:"retry_after_seconds,omitempty"`
	Body                any    `json:"body,omitempty"`
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	msg := strings.TrimSpace(e.Message)
	if msg == "" {
		msg = http.StatusText(e.StatusCode)
	}
	if msg == "" {
		msg = "URnetwork API error"
	}
	if e.Reason != "" && !strings.Contains(msg, e.Reason) {
		msg = fmt.Sprintf("%s (%s)", msg, e.Reason)
	}
	if e.StatusCode > 0 && e.StatusCode != http.StatusOK {
		return fmt.Sprintf("urnetwork: %s (HTTP %d)", msg, e.StatusCode)
	}
	return "urnetwork: " + msg
}

// IsUpgradeRequired reports whether err is a URnetwork plan upgrade refusal.
func IsUpgradeRequired(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.UpgradeRequired
}

// IsNoResidentialSupply reports whether err is a residential supply refusal.
func IsNoResidentialSupply(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && (apiErr.NoResidentialSupply || apiErr.Reason == "no_residential_supply")
}

type apiErrorPayload struct {
	ClientLimitExceeded bool   `json:"client_limit_exceeded"`
	Reason              string `json:"reason"`
	UpgradeRequired     bool   `json:"upgrade_required"`
	NoResidentialSupply bool   `json:"no_residential_supply"`
	NoUniqueSupply      bool   `json:"no_unique_supply"`
	RetryAfterSeconds   int    `json:"retry_after_seconds"`
	Message             string `json:"message"`
}

func (p *apiErrorPayload) empty() bool {
	if p == nil {
		return true
	}
	return p.Message == "" && p.Reason == "" && !p.ClientLimitExceeded && !p.UpgradeRequired &&
		!p.NoResidentialSupply && !p.NoUniqueSupply && p.RetryAfterSeconds == 0
}

func (p *apiErrorPayload) apiError(status int) *APIError {
	if p == nil {
		return &APIError{StatusCode: status}
	}
	return &APIError{
		StatusCode:          status,
		Message:             p.Message,
		Reason:              p.Reason,
		ClientLimitExceeded: p.ClientLimitExceeded,
		UpgradeRequired:     p.UpgradeRequired,
		NoResidentialSupply: p.NoResidentialSupply,
		NoUniqueSupply:      p.NoUniqueSupply,
		RetryAfterSeconds:   p.RetryAfterSeconds,
	}
}

func (c *Client) request(ctx context.Context, method, path string, body any, out any) (int, []byte, error) {
	if c == nil {
		return 0, nil, errors.New("urnetwork: nil client")
	}
	if c.httpClient == nil {
		c.httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	base := strings.TrimRight(c.baseURL, "/")
	if base == "" {
		base = DefaultBaseURL
	}
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, nil, fmt.Errorf("urnetwork: encode request: %w", err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("urnetwork: %s %s: %w", method, path, err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	_ = resp.Body.Close()
	if readErr != nil {
		return resp.StatusCode, nil, fmt.Errorf("urnetwork: read %s %s: %w", method, path, readErr)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{StatusCode: resp.StatusCode}
		var payload struct {
			Error   *apiErrorPayload `json:"error"`
			Message string           `json:"message"`
		}
		if json.Unmarshal(raw, &payload) == nil {
			if payload.Error != nil && !payload.Error.empty() {
				apiErr = payload.Error.apiError(resp.StatusCode)
			} else if payload.Message != "" {
				apiErr.Message = payload.Message
			}
		}
		if apiErr.Message == "" {
			apiErr.Message = strings.TrimSpace(string(raw))
		}
		if apiErr.Message == "" {
			apiErr.Message = resp.Status
		}
		apiErr.Body = jsonOrString(raw)
		return resp.StatusCode, raw, apiErr
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, raw, fmt.Errorf("urnetwork: decode %s %s: %w", method, path, err)
		}
	}
	return resp.StatusCode, raw, nil
}

func jsonOrString(raw []byte) any {
	var parsed any
	if json.Unmarshal(raw, &parsed) == nil {
		return parsed
	}
	text := strings.TrimSpace(string(raw))
	if len(text) > 500 {
		text = text[:500]
	}
	return text
}

// Location is one entry from /network/find-provider-locations.
type Location struct {
	LocationID        string `json:"location_id"`
	LocationType      string `json:"location_type"`
	Name              string `json:"name"`
	City              string `json:"city"`
	CityLocationID    string `json:"city_location_id"`
	Region            string `json:"region"`
	RegionLocationID  string `json:"region_location_id"`
	Country           string `json:"country"`
	CountryLocationID string `json:"country_location_id"`
	CountryCode       string `json:"country_code"`
	ProviderCount     int    `json:"provider_count"`
	MatchDistance     int    `json:"match_distance"`
	Stable            bool   `json:"stable"`
	StrongPrivacy     bool   `json:"strong_privacy"`
}

// LocationGroup is one group entry from /network/find-provider-locations.
type LocationGroup struct {
	LocationGroupID string `json:"location_group_id"`
	Name            string `json:"name"`
	ProviderCount   int    `json:"provider_count"`
	Promoted        bool   `json:"promoted"`
	MatchDistance   int    `json:"match_distance"`
}

// ProviderDevice is a device entry returned alongside locations.
type ProviderDevice struct {
	ClientID   string `json:"client_id"`
	DeviceName string `json:"device_name"`
}

// ProviderLocationsResult is the response of FindProviderLocations.
type ProviderLocationsResult struct {
	Groups             []LocationGroup  `json:"groups"`
	Locations          []Location       `json:"locations"`
	Devices            []ProviderDevice `json:"devices"`
	CountryCount       int              `json:"country_count"`
	RegionCount        int              `json:"region_count"`
	CityCount          int              `json:"city_count"`
	StableCount        int              `json:"stable_count"`
	StrongPrivacyCount int              `json:"strong_privacy_count"`
}

// LocationsResult is an alias for ProviderLocationsResult.
type LocationsResult = ProviderLocationsResult

// FindProviderLocations searches URnetwork locations matching query
// (POST /network/find-provider-locations). An empty query lists all locations.
func (c *Client) FindProviderLocations(ctx context.Context, query string) (*ProviderLocationsResult, error) {
	body := map[string]any{"query": query}
	var out ProviderLocationsResult
	if _, _, err := c.request(ctx, http.MethodPost, "/network/find-provider-locations", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ProviderLocation is the resolved location of a provider client.
type ProviderLocation struct {
	Country           string `json:"country"`
	CountryCode       string `json:"country_code"`
	Region            string `json:"region"`
	City              string `json:"city"`
	CountryLocationID string `json:"country_location_id"`
	RegionLocationID  string `json:"region_location_id"`
	CityLocationID    string `json:"city_location_id"`
}

// ProviderCapabilities are selector-mode capability labels.
type ProviderCapabilities struct {
	IP       string `json:"ip"`
	Protocol string `json:"protocol"`
}

// Provider is one entry from /network/find-providers2.
type Provider struct {
	ClientID                   string                `json:"client_id"`
	EstimatedBytesPerSecond    int64                 `json:"estimated_bytes_per_second"`
	HasEstimatedBytesPerSecond bool                  `json:"has_estimated_bytes_per_second"`
	Tier                       int                   `json:"tier"`
	NetworkOnly                bool                  `json:"network_only"`
	IPFamily                   string                `json:"ip_family"`
	ReputationFailedNames      string                `json:"reputation_failed_names"`
	Location                   *ProviderLocation     `json:"location,omitempty"`
	Match                      string                `json:"match,omitempty"`
	Capabilities               *ProviderCapabilities `json:"capabilities,omitempty"`
}

// ProvidersResult is the response of /network/find-providers2.
type ProvidersResult struct {
	Providers []Provider       `json:"providers"`
	Error     *apiErrorPayload `json:"error,omitempty"`
	Carrier   string           `json:"carrier,omitempty"`
}

// FindProvidersOptions configures FindProvidersWithOptions and
// /network/find-providers2.
type FindProvidersOptions struct {
	LocationID       string
	LocationGroupID  string
	ClientID         string
	BestAvailable    bool
	Count            int    // default 30
	RankMode         string // default "quality"
	ExitClass        string // optional, "residential"
	Strict           bool
	ForceCount       bool
	ExcludeClientIDs []string
}

// FindProviders samples providers at locationID using find-providers2 with the
// default count (30) and quality ranking.
func (c *Client) FindProviders(ctx context.Context, locationID string) ([]Provider, error) {
	result, err := c.FindProvidersWithOptions(ctx, FindProvidersOptions{LocationID: locationID})
	if err != nil {
		return nil, err
	}
	return result.Providers, nil
}

// FindProvidersWithOptions samples providers via POST /network/find-providers2.
func (c *Client) FindProvidersWithOptions(ctx context.Context, opts FindProvidersOptions) (*ProvidersResult, error) {
	spec := map[string]any{}
	if opts.LocationID != "" {
		spec["location_id"] = opts.LocationID
	}
	if opts.LocationGroupID != "" {
		spec["location_group_id"] = opts.LocationGroupID
	}
	if opts.ClientID != "" {
		spec["client_id"] = opts.ClientID
	}
	if len(spec) == 0 {
		if opts.BestAvailable {
			spec["best_available"] = true
		} else {
			return nil, errors.New("urnetwork: FindProviders requires a location, group, client, or best_available")
		}
	}
	count := opts.Count
	if count <= 0 {
		count = 30
	}
	rankMode := strings.TrimSpace(opts.RankMode)
	if rankMode == "" {
		rankMode = "quality"
	}
	body := map[string]any{
		"specs":     []map[string]any{spec},
		"count":     count,
		"rank_mode": rankMode,
	}
	if opts.ExitClass != "" {
		body["exit_class"] = opts.ExitClass
	}
	if opts.Strict {
		body["strict"] = true
	}
	if opts.ForceCount {
		body["force_count"] = true
	}
	if len(opts.ExcludeClientIDs) > 0 {
		body["exclude_client_ids"] = opts.ExcludeClientIDs
	}
	var out ProvidersResult
	if _, _, err := c.request(ctx, http.MethodPost, "/network/find-providers2", body, &out); err != nil {
		return nil, err
	}
	if out.Error != nil && !out.Error.empty() {
		return &out, out.Error.apiError(http.StatusOK)
	}
	if out.Providers == nil {
		out.Providers = []Provider{}
	}
	return &out, nil
}

// ProxyConfig is the proxy_config_result of /network/auth-client.
type ProxyConfig struct {
	ClientID         string `json:"client_id"`
	ProxyID          string `json:"proxy_id"`
	KeepaliveSeconds int    `json:"keepalive_seconds"`
	ProxyHost        string `json:"proxy_host"`
	AuthToken        string `json:"auth_token"`
	HTTPSProxyURL    string `json:"https_proxy_url"`
	HTTPProxyURL     string `json:"http_proxy_url"`
	SocksProxyURL    string `json:"socks_proxy_url"`
	HTTPSProxyPort   int    `json:"https_proxy_port"`
	HTTPProxyPort    int    `json:"http_proxy_port"`
	SocksProxyPort   int    `json:"socks_proxy_port"`
	InstanceID       string `json:"instance_id"`
	APIBaseURL       string `json:"api_base_url"`
	APIPort          int    `json:"api_port"`
	Block            string `json:"block"`
	CreateTime       string `json:"create_time"`
}

// HostedProxyURL builds the hosted TLS proxy URL
// https://<auth_token>.<proxy_host>:<https_proxy_port>.
func HostedProxyURL(authToken, proxyHost string, httpsProxyPort int) string {
	host := strings.TrimSpace(proxyHost)
	if host == "" {
		return ""
	}
	token := strings.TrimSpace(authToken)
	if token != "" && !strings.HasPrefix(strings.ToLower(host), strings.ToLower(token)+".") {
		host = token + "." + host
	}
	if httpsProxyPort <= 0 {
		httpsProxyPort = 443
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return "https://" + host + ":" + strconv.Itoa(httpsProxyPort)
}

// ProxyURL returns the hosted TLS proxy URL for this config (falling back to
// https_proxy_url or proxy_host:port).
func (p *ProxyConfig) ProxyURL() string {
	if p == nil {
		return ""
	}
	if strings.TrimSpace(p.AuthToken) != "" && strings.TrimSpace(p.ProxyHost) != "" && p.HTTPSProxyPort > 0 {
		return HostedProxyURL(p.AuthToken, p.ProxyHost, p.HTTPSProxyPort)
	}
	if raw := strings.TrimSpace(p.HTTPSProxyURL); raw != "" {
		return raw
	}
	if strings.TrimSpace(p.ProxyHost) != "" {
		port := p.HTTPSProxyPort
		if port <= 0 {
			port = 443
		}
		return HostedProxyURL("", p.ProxyHost, port)
	}
	return ""
}

// ProxyURLWithAuth returns the non-hosted HTTPS proxy URL with the auth_token
// as Basic-auth username (empty password).
func (p *ProxyConfig) ProxyURLWithAuth() string {
	if p == nil || strings.TrimSpace(p.AuthToken) == "" || strings.TrimSpace(p.ProxyHost) == "" {
		return ""
	}
	port := p.HTTPSProxyPort
	if port <= 0 {
		port = 443
	}
	u := &url.URL{
		Scheme: "https",
		User:   url.User(p.AuthToken),
		Host:   netJoinHostPort(p.ProxyHost, port),
	}
	return u.String()
}

func netJoinHostPort(host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return host + ":" + strconv.Itoa(port)
}

// ProxyFunc returns a Transport.Proxy-compatible function for the hosted
// proxy URL.
func (p *ProxyConfig) ProxyFunc() func(*http.Request) (*url.URL, error) {
	raw := p.ProxyURL()
	if raw == "" {
		return nil
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return func(*http.Request) (*url.URL, error) { return nil, err }
	}
	return http.ProxyURL(parsed)
}

// ApplyToTransport sets tr.Proxy to the hosted proxy URL.
func (p *ProxyConfig) ApplyToTransport(tr *http.Transport) error {
	if tr == nil {
		return errors.New("urnetwork: nil transport")
	}
	raw := p.ProxyURL()
	if raw == "" {
		return errors.New("urnetwork: proxy config has no proxy URL")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if parsed.Host == "" {
		return errors.New("urnetwork: proxy URL has no host")
	}
	tr.Proxy = http.ProxyURL(parsed)
	return nil
}

// ApplyToHTTPRequest adds Proxy-Authorization Basic auth (auth_token as
// username, empty password) to req when it is not already set. This is only
// needed for clients connecting to the non-hosted proxy_host:https_proxy_port
// URL; the hosted <auth_token>.<proxy_host> URL authenticates by subdomain.
func (p *ProxyConfig) ApplyToHTTPRequest(req *http.Request) error {
	if req == nil {
		return errors.New("urnetwork: nil request")
	}
	if p == nil || strings.TrimSpace(p.AuthToken) == "" {
		return nil
	}
	if req.Header.Get("Proxy-Authorization") == "" {
		token := base64.StdEncoding.EncodeToString([]byte(p.AuthToken + ":"))
		req.Header.Set("Proxy-Authorization", "Basic "+token)
	}
	return nil
}

// NewHTTPClient returns a client whose transport routes through this hosted
// proxy. base fields (Timeout, Jar, CheckRedirect) are copied when provided,
// but its Transport is replaced with a cloned proxy transport.
func (p *ProxyConfig) NewHTTPClient(base *http.Client) (*http.Client, error) {
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		transport = &http.Transport{}
	}
	tr := transport.Clone()
	if err := p.ApplyToTransport(tr); err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 60 * time.Second}
	if base != nil {
		*client = *base
		client.Transport = tr
		return client, nil
	}
	client.Transport = tr
	return client, nil
}

// AuthClientRequest pins a provider in proxy_config.initial_device_state.
// ProviderClientID is placed in connect_location_id.client_id; LocationID and
// LocationGroupID are alternatives. By default AuthClient tries
// exit_class=residential and falls back to a create without exit_class.
type AuthClientRequest struct {
	ProviderClientID   string
	LocationID         string
	LocationGroupID    string
	BestAvailable      bool
	CountryCode        string
	ExitClass          string
	DisableResidential bool
	LockCallerIP       bool
	Description        string
}

// AuthClientResult is the response of /network/auth-client.
type AuthClientResult struct {
	ClientID    string           `json:"client_id"`
	ByClientJWT string           `json:"by_client_jwt"`
	ProxyConfig *ProxyConfig     `json:"proxy_config_result"`
	Error       *apiErrorPayload `json:"error,omitempty"`

	// UsedExitClass is the exit_class of the successful attempt ("" when the
	// fallback without exit_class succeeded).
	UsedExitClass string `json:"-"`
	// Residential reports whether UsedExitClass == "residential".
	Residential bool `json:"-"`
}

func (r *AuthClientResult) clientID() string {
	if r == nil {
		return ""
	}
	if r.ClientID != "" {
		return r.ClientID
	}
	if r.ProxyConfig != nil {
		return r.ProxyConfig.ClientID
	}
	return ""
}

// AuthClient authenticates a hosted proxy client pinned to a provider
// (POST /network/auth-client). Unless DisableResidential is set, it first
// tries proxy_config.exit_class = "residential" and falls back to no
// exit_class when residential supply is unavailable.
func (c *Client) AuthClient(ctx context.Context, req AuthClientRequest) (*AuthClientResult, error) {
	if strings.TrimSpace(req.ProviderClientID) == "" && strings.TrimSpace(req.LocationID) == "" &&
		strings.TrimSpace(req.LocationGroupID) == "" && !req.BestAvailable {
		return nil, errors.New("urnetwork: AuthClient requires ProviderClientID, LocationID, LocationGroupID, or BestAvailable")
	}
	var attempts []string
	switch {
	case req.DisableResidential:
		attempts = []string{""}
	case strings.TrimSpace(req.ExitClass) != "":
		attempts = []string{strings.TrimSpace(req.ExitClass)}
		if attempts[0] == "residential" && !req.DisableResidential {
			attempts = append(attempts, "")
		}
	default:
		attempts = []string{"residential", ""}
	}

	connect := map[string]any{}
	switch {
	case req.ProviderClientID != "":
		connect["client_id"] = req.ProviderClientID
	case req.LocationID != "":
		connect["location_id"] = req.LocationID
	case req.LocationGroupID != "":
		connect["location_group_id"] = req.LocationGroupID
	default:
		connect["best_available"] = true
	}
	initial := map[string]any{
		"location": map[string]any{"connect_location_id": connect},
	}
	if req.CountryCode != "" {
		initial["country_code"] = req.CountryCode
	}
	baseProxyConfig := map[string]any{"initial_device_state": initial}
	if req.LockCallerIP {
		baseProxyConfig["lock_caller_ip"] = true
	}

	var lastErr error
	for i, exitClass := range attempts {
		proxyConfig := map[string]any{}
		for k, v := range baseProxyConfig {
			proxyConfig[k] = v
		}
		if exitClass != "" {
			proxyConfig["exit_class"] = exitClass
		}
		body := map[string]any{"proxy_config": proxyConfig}
		if req.Description != "" {
			body["description"] = req.Description
		}
		var result AuthClientResult
		status, _, err := c.request(ctx, http.MethodPost, "/network/auth-client", body, &result)
		if err != nil {
			// HTTP-level errors only fall back while trying residential.
			if i < len(attempts)-1 && exitClass == "residential" && isResidentialFallbackError(err) {
				lastErr = err
				continue
			}
			return nil, err
		}
		if result.Error != nil && !result.Error.empty() {
			apiErr := result.Error.apiError(status)
			if apiErr.Reason == "proxy_pro_required" || apiErr.UpgradeRequired {
				return nil, apiErr
			}
			if i < len(attempts)-1 && exitClass == "residential" &&
				(apiErr.NoResidentialSupply || strings.Contains(strings.ToLower(apiErr.Message), "residential")) {
				lastErr = apiErr
				continue
			}
			return nil, apiErr
		}
		if result.clientID() == "" || result.ProxyConfig == nil {
			apiErr := &APIError{StatusCode: status, Message: "auth-client response missing client_id/proxy_config_result"}
			if i < len(attempts)-1 && exitClass == "residential" {
				lastErr = apiErr
				continue
			}
			return nil, apiErr
		}
		result.UsedExitClass = exitClass
		result.Residential = exitClass == "residential"
		return &result, nil
	}
	if lastErr == nil {
		lastErr = errors.New("urnetwork: auth-client failed")
	}
	return nil, lastErr
}

func isResidentialFallbackError(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	if apiErr.UpgradeRequired || apiErr.Reason == "proxy_pro_required" {
		return false
	}
	return apiErr.NoResidentialSupply || apiErr.StatusCode == http.StatusOK ||
		strings.Contains(strings.ToLower(apiErr.Message), "residential")
}

// RemoveClient removes a network client (POST /network/remove-client).
func (c *Client) RemoveClient(ctx context.Context, clientID string) error {
	if strings.TrimSpace(clientID) == "" {
		return errors.New("urnetwork: RemoveClient requires a client_id")
	}
	body := map[string]any{"client_id": clientID}
	var out struct {
		Error *apiErrorPayload `json:"error"`
	}
	status, _, err := c.request(ctx, http.MethodPost, "/network/remove-client", body, &out)
	if err != nil {
		return err
	}
	if out.Error != nil && !out.Error.empty() {
		return out.Error.apiError(status)
	}
	return nil
}
