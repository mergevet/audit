package urnetwork

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// DefaultHealthCheckURL is the ip-api.com probe URL used by the UR residential
// helper. It requires hosting=false && proxy=false for a residential exit.
const DefaultHealthCheckURL = "http://ip-api.com/json/?fields=status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query"

// HealthResult is the parsed result of a HealthCheck.
type HealthResult struct {
	OK          bool           `json:"ok"`
	URL         string         `json:"url"`
	Status      int            `json:"status,omitempty"`
	IP          string         `json:"ip,omitempty"`
	Hosting     *bool          `json:"hosting,omitempty"`
	Proxy       *bool          `json:"proxy,omitempty"`
	Mobile      *bool          `json:"mobile,omitempty"`
	Country     string         `json:"country,omitempty"`
	CountryCode string         `json:"country_code,omitempty"`
	RegionName  string         `json:"region_name,omitempty"`
	City        string         `json:"city,omitempty"`
	ISP         string         `json:"isp,omitempty"`
	Org         string         `json:"org,omitempty"`
	AS          string         `json:"as,omitempty"`
	Error       string         `json:"error,omitempty"`
	Raw         map[string]any `json:"-"`
}

// HealthCheck performs a GET against targetURL (defaulting to
// DefaultHealthCheckURL when empty) and parses ip-api or generic JSON. It
// requires hosting=false && proxy=false when those fields exist; a successful
// HTTP 200 response without those fields is considered OK.
func HealthCheck(ctx context.Context, httpClient *http.Client, targetURL string) (*HealthResult, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	url := strings.TrimSpace(targetURL)
	if url == "" {
		url = DefaultHealthCheckURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("urnetwork: health check request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "mergevet-audit-engine/1")
	resp, err := httpClient.Do(req)
	if err != nil {
		return &HealthResult{URL: url, Error: err.Error()}, fmt.Errorf("urnetwork: health check: %w", err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if readErr != nil {
		return &HealthResult{URL: url, Status: resp.StatusCode, Error: readErr.Error()}, fmt.Errorf("urnetwork: health check read: %w", readErr)
	}
	result := &HealthResult{URL: url, Status: resp.StatusCode, OK: true}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		result.OK = false
		result.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return result, fmt.Errorf("urnetwork: health check %s: HTTP %d", url, resp.StatusCode)
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		result.Error = "empty health response"
		return result, nil
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return &HealthResult{URL: url, Status: resp.StatusCode, Error: "invalid JSON"}, fmt.Errorf("urnetwork: health check decode: %w", err)
	}
	result.Raw = parsed
	lower := make(map[string]any, len(parsed))
	for k, v := range parsed {
		lower[strings.ToLower(k)] = v
	}
	result.IP, _ = stringField(lower, "query", "ip", "origin", "ip_address", "ip_addr", "address")
	result.Country, _ = stringField(lower, "country", "country_name")
	result.CountryCode, _ = stringField(lower, "countrycode", "country_code", "country_code2")
	result.RegionName, _ = stringField(lower, "regionname", "region", "region_name")
	result.City, _ = stringField(lower, "city")
	result.ISP, _ = stringField(lower, "isp")
	result.Org, _ = stringField(lower, "org")
	result.AS, _ = stringField(lower, "as")
	if value, ok := boolField(lower, "hosting"); ok {
		result.Hosting = &value
	}
	if value, ok := boolField(lower, "proxy"); ok {
		result.Proxy = &value
	}
	if value, ok := boolField(lower, "mobile"); ok {
		result.Mobile = &value
	}

	if status, ok := stringField(lower, "status"); ok && strings.TrimSpace(status) != "" {
		normalized := strings.ToLower(strings.TrimSpace(status))
		switch normalized {
		case "success", "ok", "true", "up":
		default:
			if n, err := strconv.Atoi(normalized); err != nil || n < 200 || n >= 300 {
				result.OK = false
				if message, has := stringField(lower, "message", "error"); has && message != "" {
					result.Error = message
				} else {
					result.Error = "status: " + status
				}
			}
		}
	}
	if success, ok := boolField(lower, "success"); ok && !success {
		result.OK = false
		if result.Error == "" {
			if message, has := stringField(lower, "message", "error"); has && message != "" {
				result.Error = message
			} else {
				result.Error = "success=false"
			}
		}
	}
	if okValue, ok := boolField(lower, "ok"); ok && !okValue {
		result.OK = false
		if result.Error == "" {
			result.Error = "ok=false"
		}
	}
	if result.Hosting != nil && *result.Hosting {
		result.OK = false
		if result.Error == "" {
			result.Error = "hosting=true"
		}
	}
	if result.Proxy != nil && *result.Proxy {
		result.OK = false
		if result.Error == "" {
			result.Error = "proxy=true"
		}
	}
	return result, nil
}

// HealthCheck performs HealthCheck using the client's HTTP client.
func (c *Client) HealthCheck(ctx context.Context, targetURL string) (*HealthResult, error) {
	var httpClient *http.Client
	if c != nil {
		httpClient = c.httpClient
	}
	return HealthCheck(ctx, httpClient, targetURL)
}

func stringField(m map[string]any, keys ...string) (string, bool) {
	for _, key := range keys {
		value, ok := m[key]
		if !ok || value == nil {
			continue
		}
		switch typed := value.(type) {
		case string:
			return typed, true
		case json.Number:
			return typed.String(), true
		case float64:
			return strconv.FormatFloat(typed, 'f', -1, 64), true
		case bool:
			return strconv.FormatBool(typed), true
		}
	}
	return "", false
}

func boolField(m map[string]any, keys ...string) (bool, bool) {
	for _, key := range keys {
		value, ok := m[key]
		if !ok || value == nil {
			continue
		}
		switch typed := value.(type) {
		case bool:
			return typed, true
		case string:
			if parsed, err := strconv.ParseBool(strings.ToLower(strings.TrimSpace(typed))); err == nil {
				return parsed, true
			}
		case float64:
			return typed != 0, true
		}
	}
	return false, false
}
