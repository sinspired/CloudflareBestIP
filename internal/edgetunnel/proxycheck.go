package edgetunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const DefaultProxyCheckEndpoint = "https://check.proxyip.cmliussss.net"

// ProxyCheckResult mirrors the stable public fields returned by
// CF-Workers-CheckProxyIP's GET /check endpoint. responseTime is kept as
// json.RawMessage because deployed Worker versions have returned both number
// and human-readable string representations.
type ProxyCheckResult struct {
	Candidate     string          `json:"candidate"`
	Success       bool            `json:"success"`
	ProxyIP       string          `json:"proxyIP"`
	PortRemote    int             `json:"portRemote"`
	InferredStack string          `json:"inferred_stack"`
	SupportsIPv4  bool            `json:"supports_ipv4"`
	SupportsIPv6  bool            `json:"supports_ipv6"`
	DualStack     bool            `json:"dual_stack"`
	ResponseTime  json.RawMessage `json:"responseTime"`
	Colo          string          `json:"colo"`
	Message       string          `json:"message"`
	TimeStamp     string          `json:"timeStamp"`
	Timestamp     string          `json:"timestamp"` // compatibility with older deployments
	ProbeResults  json.RawMessage `json:"probe_results"`
}

type ProxyIPChecker struct {
	Endpoint string
	Token    string
	Client   *http.Client
}

func (c ProxyIPChecker) Check(ctx context.Context, candidate string) (ProxyCheckResult, error) {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return ProxyCheckResult{}, errors.New("ProxyIP candidate is empty")
	}
	base := strings.TrimSpace(c.Endpoint)
	if base == "" {
		base = DefaultProxyCheckEndpoint
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return ProxyCheckResult{}, fmt.Errorf("invalid ProxyIP checker endpoint %q", base)
	}
	if !strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/check") {
		u.Path = strings.TrimRight(u.Path, "/") + "/check"
	}
	q := u.Query()
	q.Set("proxyip", candidate)
	if c.Token != "" {
		q.Set("token", c.Token)
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ProxyCheckResult{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "CloudflareBestIP/ProxyIP-Checker")
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: 12 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return ProxyCheckResult{}, fmt.Errorf("ProxyIP checker request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ProxyCheckResult{}, fmt.Errorf("ProxyIP checker returned HTTP %d", resp.StatusCode)
	}
	var result ProxyCheckResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return ProxyCheckResult{}, fmt.Errorf("decode ProxyIP checker response: %w", err)
	}
	if result.Candidate == "" {
		result.Candidate = candidate
	}
	return result, nil
}

// CheckMany uses the checker's documented POST /check JSON batch interface.
// Small batches avoid creating an unbounded Promise.all inside a Worker request.
func (c ProxyIPChecker) CheckMany(ctx context.Context, candidates []string) ([]ProxyCheckResult, error) {
	const batchSize = 12
	clean := make([]string, 0, len(candidates))
	seen := make(map[string]struct{}, len(candidates))
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		if _, ok := seen[candidate]; ok {
			continue
		}
		seen[candidate] = struct{}{}
		clean = append(clean, candidate)
	}
	all := make([]ProxyCheckResult, 0, len(clean))
	for start := 0; start < len(clean); start += batchSize {
		end := min(start+batchSize, len(clean))
		results, err := c.checkBatch(ctx, clean[start:end])
		if err != nil {
			return all, err
		}
		all = append(all, results...)
	}
	return all, nil
}

func (c ProxyIPChecker) checkBatch(ctx context.Context, candidates []string) ([]ProxyCheckResult, error) {
	base := strings.TrimSpace(c.Endpoint)
	if base == "" {
		base = DefaultProxyCheckEndpoint
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid ProxyIP checker endpoint %q", base)
	}
	if !strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/check") {
		u.Path = strings.TrimRight(u.Path, "/") + "/check"
	}
	if c.Token != "" {
		q := u.Query()
		q.Set("token", c.Token)
		u.RawQuery = q.Encode()
	}
	payload, err := json.Marshal(map[string]any{"proxyips": candidates})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(string(payload)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "CloudflareBestIP/ProxyIP-Checker")
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ProxyIP checker batch request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ProxyIP checker returned HTTP %d", resp.StatusCode)
	}
	var raw json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode ProxyIP checker batch response: %w", err)
	}
	var results []ProxyCheckResult
	if len(raw) > 0 && raw[0] == '[' {
		if err := json.Unmarshal(raw, &results); err != nil {
			return nil, err
		}
	} else {
		var one ProxyCheckResult
		if err := json.Unmarshal(raw, &one); err != nil {
			return nil, err
		}
		results = append(results, one)
	}
	return results, nil
}
