// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	mihomoNonCFExitIPRequestTimeout = 2500 * time.Millisecond
	mihomoNonCFExitIPTotalTimeout   = 12 * time.Second
	mihomoNonCFExitIPMaxBody        = 64 << 10
)

type mihomoNonCFIPProbeEndpoint struct {
	name string
	url  string
}

type mihomoNonCFExitProbeResult struct {
	IP          string
	Country     string
	CountryCode string
	ASN         string
	Org         string
}

// These endpoints are intended to observe the requester's public IP without
// using Cloudflare's orange-cloud path. The order is rotated per unique Server
// route, and a failed/429 endpoint falls through to the next provider.
// Tor Project and the legacy AWS echo endpoint are last-resort IP-only sources.
var mihomoNonCFIPProbeEndpoints = []mihomoNonCFIPProbeEndpoint{
	{name: "122911", url: "https://ip.122911.xyz/api/ipinfo"},
	{name: "ident.me", url: "https://ident.me/json"},
	{name: "tnedi.me", url: "https://tnedi.me/json"},
	{name: "SeeIP", url: "https://api.seeip.org/geoip"},
	{name: "CheckIP.info", url: "https://checkip.info/json"},
	{name: "Tor Project", url: "https://check.torproject.org/api/ip"},
	{name: "AWS IP echo", url: "https://checkip.amazonaws.com/"},
}

// mihomoSharedNonCFExitIPMeasurement shares the public IP observed by a
// non-Cloudflare endpoint across rows that use the same concrete Server route.
// Different Server routes receive independent measurements. startProvider is
// assigned round-robin so a single public API does not receive every first hit.
type mihomoSharedNonCFExitIPMeasurement struct {
	once          sync.Once
	ip            string
	source        string
	probeResult   mihomoNonCFExitProbeResult
	err           error
	startProvider int
}

func (m *mihomoSharedNonCFExitIPMeasurement) lookup(ctx context.Context, client *http.Client, limit chan struct{}) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if m == nil {
		return "", errors.New("非 Cloudflare 出口 IP 测量器不可用")
	}
	m.once.Do(func() {
		if limit != nil {
			select {
			case limit <- struct{}{}:
				defer func() { <-limit }()
			case <-ctx.Done():
				m.err = ctx.Err()
				return
			}
		}
		lookupCtx, cancel := context.WithTimeout(ctx, mihomoNonCFExitIPTotalTimeout)
		defer cancel()
		m.probeResult, m.source, m.err = detectMihomoNonCFExitProbeWithFallback(lookupCtx, client, mihomoNonCFIPProbeEndpoints, m.startProvider)
		m.ip = m.probeResult.IP
	})
	return m.ip, m.err
}

func (m *mihomoSharedNonCFExitIPMeasurement) probeSource() string {
	if m == nil {
		return ""
	}
	return m.source
}

func (m *mihomoSharedNonCFExitIPMeasurement) probeMetadata() mihomoNonCFExitProbeResult {
	if m == nil {
		return mihomoNonCFExitProbeResult{}
	}
	return m.probeResult
}

type mihomoNonCFExitIPRegistry struct {
	mu           sync.Mutex
	measurements map[string]*mihomoSharedNonCFExitIPMeasurement
	nextProvider atomic.Uint64
}

func newMihomoNonCFExitIPRegistry() *mihomoNonCFExitIPRegistry {
	return &mihomoNonCFExitIPRegistry{measurements: make(map[string]*mihomoSharedNonCFExitIPMeasurement)}
}

func (r *mihomoNonCFExitIPRegistry) measurement(key string) *mihomoSharedNonCFExitIPMeasurement {
	if r == nil || strings.TrimSpace(key) == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	measurement := r.measurements[key]
	if measurement == nil {
		start := 0
		if count := len(mihomoNonCFIPProbeEndpoints); count > 0 {
			start = int(r.nextProvider.Add(1)-1) % count
		}
		measurement = &mihomoSharedNonCFExitIPMeasurement{startProvider: start}
		r.measurements[key] = measurement
	}
	return measurement
}

// detectMihomoNonCFExitIP is retained as a small helper for callers/tests that
// only need the default rotating provider chain.
func detectMihomoNonCFExitIP(parent context.Context, baseClient *http.Client) (string, error) {
	ip, _, err := detectMihomoNonCFExitIPWithFallback(parent, baseClient, mihomoNonCFIPProbeEndpoints, 0)
	return ip, err
}

func detectMihomoNonCFExitIPWithFallback(parent context.Context, baseClient *http.Client, endpoints []mihomoNonCFIPProbeEndpoint, start int) (string, string, error) {
	result, source, err := detectMihomoNonCFExitProbeWithFallback(parent, baseClient, endpoints, start)
	return result.IP, source, err
}

func detectMihomoNonCFExitProbeWithFallback(parent context.Context, baseClient *http.Client, endpoints []mihomoNonCFIPProbeEndpoint, start int) (mihomoNonCFExitProbeResult, string, error) {
	if baseClient == nil {
		return mihomoNonCFExitProbeResult{}, "", errors.New("HTTP 客户端为空")
	}
	if parent == nil {
		parent = context.Background()
	}
	if len(endpoints) == 0 {
		return mihomoNonCFExitProbeResult{}, "", errors.New("没有可用的非 Cloudflare IP 回显服务")
	}
	start %= len(endpoints)
	if start < 0 {
		start += len(endpoints)
	}

	failures := make([]error, 0, len(endpoints))
	for offset := 0; offset < len(endpoints); offset++ {
		if err := parent.Err(); err != nil {
			failures = append(failures, err)
			break
		}
		endpoint := endpoints[(start+offset)%len(endpoints)]
		result, err := detectMihomoNonCFExitProbeAt(parent, baseClient, endpoint.url)
		if err == nil {
			return result, endpoint.name, nil
		}
		failures = append(failures, fmt.Errorf("%s: %w", endpoint.name, err))
	}
	return mihomoNonCFExitProbeResult{}, "", fmt.Errorf("所有非 Cloudflare IP 回显服务均不可用: %w", errors.Join(failures...))
}

func detectMihomoNonCFExitIPAt(parent context.Context, baseClient *http.Client, endpoint string) (string, error) {
	result, err := detectMihomoNonCFExitProbeAt(parent, baseClient, endpoint)
	return result.IP, err
}

func detectMihomoNonCFExitProbeAt(parent context.Context, baseClient *http.Client, endpoint string) (mihomoNonCFExitProbeResult, error) {
	if baseClient == nil {
		return mihomoNonCFExitProbeResult{}, errors.New("HTTP 客户端为空")
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, mihomoNonCFExitIPRequestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return mihomoNonCFExitProbeResult{}, fmt.Errorf("创建非 Cloudflare 出口 IP 请求失败: %w", err)
	}
	req.Header.Set("Accept", "application/json, text/plain;q=0.9, */*;q=0.8")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("User-Agent", "CloudflareBestIP/1.0 (+non-Cloudflare egress probe)")

	client := *baseClient
	client.Timeout = mihomoNonCFExitIPRequestTimeout
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		// Keep the probe on the known non-Cloudflare endpoint. Do not silently
		// follow a redirect that could change the observed route semantics.
		return http.ErrUseLastResponse
	}
	resp, err := client.Do(req)
	if err != nil {
		return mihomoNonCFExitProbeResult{}, fmt.Errorf("请求失败: %w", err)
	}
	if resp == nil {
		return mihomoNonCFExitProbeResult{}, errors.New("服务无响应")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return mihomoNonCFExitProbeResult{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, mihomoNonCFExitIPMaxBody))
	if err != nil {
		return mihomoNonCFExitProbeResult{}, fmt.Errorf("读取响应失败: %w", err)
	}
	result, err := parseMihomoNonCFExitProbeResponse(body)
	if err != nil {
		return mihomoNonCFExitProbeResult{}, err
	}
	return result, nil
}

// parseMihomoNonCFExitIPResponse accepts either a plain IP body or common JSON
// response shapes (ip, IP, query, address, public_ip, nested data/result objects).
func parseMihomoNonCFExitIPResponse(body []byte) (string, error) {
	result, err := parseMihomoNonCFExitProbeResponse(body)
	return result.IP, err
}

func parseMihomoNonCFExitProbeResponse(body []byte) (mihomoNonCFExitProbeResult, error) {
	value := strings.TrimSpace(string(body))
	if value == "" {
		return mihomoNonCFExitProbeResult{}, errors.New("响应内容为空")
	}
	if ip := normalizeMihomoPublicIP(value); ip != "" {
		return mihomoNonCFExitProbeResult{IP: ip}, nil
	}

	var payload any
	if err := json.Unmarshal(body, &payload); err != nil {
		return mihomoNonCFExitProbeResult{}, fmt.Errorf("响应不是有效 IP 或 JSON: %w", err)
	}
	ip := findMihomoPublicIPInJSON(payload)
	if ip == "" {
		return mihomoNonCFExitProbeResult{}, errors.New("JSON 响应中没有有效公网 IP 字段")
	}
	return mihomoNonCFExitProbeResult{
		IP:          ip,
		Country:     findMihomoJSONText(payload, "country", "country_name", "countryname"),
		CountryCode: strings.ToUpper(findMihomoJSONText(payload, "country_code", "countrycode", "country_code2", "cc")),
		ASN:         normalizeMihomoProbeASN(findMihomoJSONText(payload, "asn", "as_number", "asnumber", "as")),
		Org:         findMihomoJSONText(payload, "organization", "organisation", "org", "isp", "aso", "as_name", "asname", "asn_name"),
	}, nil
}

func findMihomoJSONText(value any, keys ...string) string {
	wanted := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		wanted[strings.ToLower(strings.ReplaceAll(key, "-", "_"))] = struct{}{}
	}
	var walk func(any) string
	walk = func(current any) string {
		switch typed := current.(type) {
		case map[string]any:
			for key, raw := range typed {
				normalized := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
				if _, ok := wanted[normalized]; ok {
					switch field := raw.(type) {
					case string:
						if text := strings.TrimSpace(field); text != "" {
							return text
						}
					case float64:
						if field > 0 {
							return fmt.Sprintf("%.0f", field)
						}
					case map[string]any:
						for _, nestedKey := range []string{"asn", "number", "value", "name", "org", "organization"} {
							switch nested := field[nestedKey].(type) {
							case string:
								if strings.TrimSpace(nested) != "" {
									return strings.TrimSpace(nested)
								}
							case float64:
								if nested > 0 {
									return fmt.Sprintf("%.0f", nested)
								}
							}
						}
					}
				}
			}
			for _, raw := range typed {
				if text := walk(raw); text != "" {
					return text
				}
			}
		case []any:
			for _, raw := range typed {
				if text := walk(raw); text != "" {
					return text
				}
			}
		}
		return ""
	}
	return walk(value)
}

func normalizeMihomoProbeASN(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToUpper(value), "AS") {
		return "AS" + strings.TrimSpace(value[2:])
	}
	if value[0] >= '0' && value[0] <= '9' {
		return "AS" + value
	}
	return value
}

func findMihomoPublicIPInJSON(value any) string {
	switch typed := value.(type) {
	case string:
		return normalizeMihomoPublicIP(strings.TrimSpace(typed))
	case []any:
		for _, child := range typed {
			if ip := findMihomoPublicIPInJSON(child); ip != "" {
				return ip
			}
		}
	case map[string]any:
		// Inspect known address keys first to avoid picking unrelated nested IPs.
		for _, key := range []string{"ip", "public_ip", "publicip", "client_ip", "clientip", "ip_address", "query", "address"} {
			for actualKey, raw := range typed {
				if strings.EqualFold(strings.ReplaceAll(actualKey, "-", "_"), key) {
					if text, ok := raw.(string); ok {
						if ip := normalizeMihomoPublicIP(strings.TrimSpace(text)); ip != "" {
							return ip
						}
					}
				}
			}
		}
		for _, child := range typed {
			if ip := findMihomoPublicIPInJSON(child); ip != "" {
				return ip
			}
		}
	}
	return ""
}
