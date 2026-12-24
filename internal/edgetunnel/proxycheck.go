package edgetunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/mattn/go-ieproxy"
	"github.com/sinspired/CloudflareBestIP/internal/cloudflareip"
	"github.com/sinspired/CloudflareBestIP/internal/routeinfo"
)

// FallbackProxyCheckEndpoint is the default built-in public ProxyIP API. Users
// may enter a custom endpoint; its protocol is detected before checking.
const FallbackProxyCheckEndpoint = "https://proxyip.wasmer.app"

// LegacyFallbackProxyCheckEndpoint is migrated when loading older settings.
const LegacyFallbackProxyCheckEndpoint = "https://check.proxyip.cmliussss.net"

// DefaultProxyCheckEndpoint is used when no custom or preset API endpoint is selected.
const DefaultProxyCheckEndpoint = FallbackProxyCheckEndpoint

// ProxyCheckResult is the normalized result shared by CloudflareBestIP, CMLiu, ToiCF and OTC APIs.
// responseTime is kept as json.RawMessage because deployed
// Worker versions have returned both number and human-readable strings.
type ProxyCheckResult struct {
	Candidate                     string                          `json:"candidate"`
	CandidateASN                  string                          `json:"candidate_asn,omitempty"`
	CandidateOrg                  string                          `json:"candidate_org,omitempty"`
	CandidateNetworkType          string                          `json:"candidate_network_type,omitempty"`
	Success                       bool                            `json:"success"`
	Skipped                       bool                            `json:"skipped,omitempty"`
	SkipReason                    string                          `json:"skip_reason,omitempty"`
	ProxyIP                       string                          `json:"proxyIP"`
	PortRemote                    int                             `json:"portRemote"`
	InferredStack                 string                          `json:"inferred_stack"`
	SupportsIPv4                  bool                            `json:"supports_ipv4"`
	SupportsIPv6                  bool                            `json:"supports_ipv6"`
	DualStack                     bool                            `json:"dual_stack"`
	ResponseTime                  json.RawMessage                 `json:"responseTime"`
	ResponseFormat                string                          `json:"-"`
	Colo                          string                          `json:"colo"`
	Message                       string                          `json:"message"`
	Kind                          string                          `json:"kind,omitempty"`
	ProbeSource                   string                          `json:"probe_source,omitempty"`
	AlsoYouxuan                   *bool                           `json:"alsoYouxuan,omitempty"`
	TimeStamp                     string                          `json:"timeStamp"`
	Timestamp                     string                          `json:"timestamp"` // compatibility with older deployments
	ProbeResults                  json.RawMessage                 `json:"probe_results"`
	RuntimeError                  string                          `json:"runtime_error,omitempty"`
	CandidateIPFamily             string                          `json:"candidate_ip_family,omitempty"`
	CloudflareIPKnown             bool                            `json:"cloudflare_ip_known"`
	CloudflareOfficial            bool                            `json:"cloudflare_official"`
	CloudflareCDNChecked          bool                            `json:"cloudflare_cdn_checked,omitempty"`
	CloudflareCDNOK               bool                            `json:"cloudflare_cdn_ok,omitempty"`
	CloudflareCDNColo             string                          `json:"cloudflare_cdn_colo,omitempty"`
	PremiumRouteStatus            string                          `json:"premium_route_status,omitempty"`
	PremiumRouteReached           bool                            `json:"premium_route_reached,omitempty"`
	PremiumRouteError             string                          `json:"premium_route_error,omitempty"`
	PremiumRouteASNDataReady      bool                            `json:"premium_route_asn_data_ready"`
	PremiumRouteEvidenceLevel     string                          `json:"premium_route_evidence_level,omitempty"`
	PremiumRouteVerification      string                          `json:"premium_route_verification,omitempty"`
	PremiumRoutePosition          string                          `json:"premium_route_position,omitempty"`
	PremiumRouteDestinationTTL    int                             `json:"premium_route_destination_ttl,omitempty"`
	PremiumRouteMatchedTTLCount   int                             `json:"premium_route_matched_ttl_count,omitempty"`
	PremiumRouteMatchedResponders int                             `json:"premium_route_matched_responders,omitempty"`
	PremiumRouteRIPEConfirmedTTLs int                             `json:"premium_route_ripe_confirmed_ttls,omitempty"`
	PremiumRouteSegments          []routeinfo.PremiumRouteSegment `json:"premium_route_segments,omitempty"`
	PremiumRouteHopDetails        []routeinfo.PremiumRouteHop     `json:"premium_route_hop_details,omitempty"`
	PremiumRouteMaxHops           int                             `json:"premium_route_max_hops,omitempty"`
}

// ClassifyProxyIPResult identifies whether the tested candidate belongs to
// the embedded Cloudflare CDN/company ranges. An unparseable hostname remains
// unknown; it is never incorrectly labeled as a non-Cloudflare IP.
func NormalizeProxyCheckResult(result *ProxyCheckResult) {
	if result == nil || result.Success || result.RuntimeError != "" {
		return
	}
	message := strings.ToLower(strings.TrimSpace(result.Message))
	for _, marker := range []string{
		"not implemented", "not available", "is not a function", "unsupported option", "module not found",
		"not supported by this runtime", "proxy request failed", "cannot connect to the specified address",
		"trying to connect to a http-based",
	} {
		if strings.Contains(message, marker) {
			result.RuntimeError = strings.TrimSpace(result.Message)
			return
		}
	}
}

// IsCloudflareOfficialCandidate reports whether a resolved candidate IP belongs
// to Cloudflare's published CDN/company ranges. It is used to exclude official
// Cloudflare addresses from ProxyIP relay candidates before probing.
func IsCloudflareOfficialCandidate(candidate string) bool {
	addr := parseCandidateIP(candidate)
	if !addr.IsValid() {
		return false
	}
	known, official := cloudflareip.CheckAddr(addr)
	return known && official
}

func ClassifyProxyIPResult(result *ProxyCheckResult) {
	if result == nil {
		return
	}
	// Cloudflare ownership must describe the tested relay address, not an
	// upstream field that may refer to the remote probe's exit IP.
	addr := parseCandidateIP(result.Candidate)
	if !addr.IsValid() {
		result.CandidateIPFamily = ""
		result.CloudflareIPKnown = false
		result.CloudflareOfficial = false
		return
	}

	if addr.Is4() {
		result.CandidateIPFamily = "IPv4"
	} else {
		result.CandidateIPFamily = "IPv6"
	}

	result.CloudflareIPKnown, result.CloudflareOfficial = cloudflareip.CheckAddr(addr)
}

// MarkCloudflareWorkerPlatformLimit prevents Cloudflare Workers' outbound
// restriction from being reported as a negative ProxyIP result. This applies
// only to this project's Worker; external OTC providers can test these ranges
// from their own network and must keep their actual verdict.
func MarkCloudflareWorkerPlatformLimit(result *ProxyCheckResult, provider ProxyCheckProvider) {
	if result == nil || provider != ProxyCheckProviderCloudflareBestIP || result.Success || result.RuntimeError != "" {
		return
	}
	if !result.CloudflareIPKnown || !result.CloudflareOfficial {
		return
	}
	result.RuntimeError = "Cloudflare Workers 出站连接限制：无法从当前 Worker 检测 Cloudflare 官方网段，不能判断该候选是否有效"
	if strings.TrimSpace(result.Message) == "" {
		result.Message = result.RuntimeError
	}
}

func parseCandidateIP(value string) netip.Addr {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.Addr{}
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	} else if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = value[1 : len(value)-1]
	}
	if addr, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
		return addr.Unmap()
	}
	return netip.Addr{}
}

type ProxyIPChecker struct {
	Endpoint string
	Token    string
	Provider string // auto, cloudflarebestip, cmliu, toicf, wasmer, otc-api, or otc
	Client   *http.Client
	// OnNetworkRoute reports the route used to reach the remote ProxyIP API.
	OnNetworkRoute func(route string)
}

type proxyWorkerStatusError struct {
	StatusCode int
	Err        error
}

func (e *proxyWorkerStatusError) Error() string {
	if e == nil || e.Err == nil {
		return "Worker HTTP 请求失败"
	}
	return e.Err.Error()
}

func (e *proxyWorkerStatusError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func wrapProxyWorkerStatusError(resp *http.Response) error {
	return &proxyWorkerStatusError{StatusCode: resp.StatusCode, Err: workerHTTPError(resp)}
}

// Configuration, authorization and rate-limit responses should stop the
// whole workflow. Retrying every remaining batch cannot repair those errors.
func shouldStopOnWorkerStatus(err error) bool {
	var statusErr *proxyWorkerStatusError
	if !errors.As(err, &statusErr) {
		return false
	}
	switch statusErr.StatusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden,
		http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusRequestEntityTooLarge,
		http.StatusTooManyRequests:
		return true
	default:
		return false
	}
}

func (c ProxyIPChecker) Check(ctx context.Context, candidate string) (ProxyCheckResult, error) {
	if c.apiProvider() != ProxyCheckProviderCMLiu {
		results, err := c.CheckMany(ctx, []string{candidate})
		if err != nil {
			return ProxyCheckResult{}, err
		}
		if len(results) == 0 {
			return ProxyCheckResult{}, errors.New("检测 API 未返回结果")
		}
		return results[0], nil
	}
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return ProxyCheckResult{}, errors.New("ProxyIP candidate is empty")
	}
	base, err := c.endpointURL("/check")
	if err != nil {
		return ProxyCheckResult{}, err
	}
	u, _ := url.Parse(base)
	q := u.Query()
	q.Set("proxyip", candidate)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ProxyCheckResult{}, err
	}
	applyProxyCheckHeaders(req)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.do(req, 45*time.Second)
	if err != nil {
		return ProxyCheckResult{}, fmt.Errorf("ProxyIP checker request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ProxyCheckResult{}, wrapProxyWorkerStatusError(resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return ProxyCheckResult{}, fmt.Errorf("读取 ProxyIP 响应失败: %w", err)
	}
	if len(body) > 1<<20 {
		return ProxyCheckResult{}, errors.New("ProxyIP 单项响应超过 1 MiB 限制")
	}
	if !hasProxyResultJSONFields(body) {
		return ProxyCheckResult{}, fmt.Errorf("CMLiu Worker 返回了 JSON，但结构不符合 /check 协议：%s", inspectProxyJSONFormat(body))
	}
	var result ProxyCheckResult
	if err := json.Unmarshal(body, &result); err != nil {
		return ProxyCheckResult{}, fmt.Errorf("decode ProxyIP checker response: %w", err)
	}
	result.ResponseFormat = inspectProxyJSONFormat(body)
	if result.Candidate == "" {
		result.Candidate = candidate
	}
	return result, nil
}

// CheckMany uses the checker's documented POST /check JSON batch interface.
// Small batches avoid creating an unbounded Promise.all inside a Worker request.
func (c ProxyIPChecker) CheckMany(ctx context.Context, candidates []string) ([]ProxyCheckResult, error) {
	switch provider := c.apiProvider(); provider {
	case ProxyCheckProviderCMLiu:
		return c.checkCMLiuMany(ctx, candidates)
	case ProxyCheckProviderToiCF:
		return c.checkToiCFMany(ctx, candidates)
	case ProxyCheckProviderOTCAPI:
		return c.checkOTCAPIManyWithProgress(ctx, candidates, nil)
	case ProxyCheckProviderWasmer, ProxyCheckProviderOTC:
		return c.checkOTCMany(ctx, candidates, provider)
	case ProxyCheckProviderCloudflareBestIP:
		return c.checkCloudflareBestIPManyWithProgress(ctx, candidates, nil)
	}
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
		if err := ctx.Err(); err != nil {
			return all, err
		}
		end := min(start+batchSize, len(clean))
		batch := clean[start:end]
		results, err := c.checkBatch(ctx, batch)
		if err != nil {
			if ctx.Err() != nil {
				return all, ctx.Err()
			}
			if shouldStopOnWorkerStatus(err) {
				return all, err
			}
			// A transient Worker/API failure is scoped to this batch. Preserve an
			// explicit runtime-error row for every requested candidate and continue
			// with later batches instead of silently abandoning the rest.
			for _, candidate := range batch {
				all = append(all, ProxyCheckResult{
					Candidate:    candidate,
					RuntimeError: c.APIProvider().Label() + " /check 批量请求失败：" + err.Error(),
					Message:      err.Error(),
				})
			}
			continue
		}
		all = append(all, correlateCheckBatch(batch, results)...)
	}
	return all, nil
}

func (c ProxyIPChecker) checkCMLiuMany(ctx context.Context, candidates []string) ([]ProxyCheckResult, error) {
	return c.checkCMLiuManyWithResultProgress(ctx, candidates, nil)
}

func (c ProxyIPChecker) checkCMLiuManyWithResultProgress(ctx context.Context, candidates []string, onProgress func(done, total, alive, dualStack int)) ([]ProxyCheckResult, error) {
	results := make([]ProxyCheckResult, 0, len(candidates))
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		result, err := c.Check(ctx, candidate)
		if err != nil {
			return results, err
		}
		results = append(results, result)
		if onProgress != nil {
			onProgress(len(results), len(candidates), countProxyCheckSuccesses(results), countProxyCheckDualStack(results))
		}
	}
	return results, nil
}

func countProxyCheckSuccesses(results []ProxyCheckResult) int {
	count := 0
	for _, result := range results {
		if result.Success {
			count++
		}
	}
	return count
}

func countProxyCheckDualStack(results []ProxyCheckResult) int {
	count := 0
	for _, result := range results {
		if result.Success && result.DualStack {
			count++
		}
	}
	return count
}

func normalizeProxyCandidate(candidate string) string {
	return strings.ToLower(strings.TrimSpace(candidate))
}

// correlateCheckBatch aligns Worker responses with the exact request list.
// Never rely on response ordering: Cloudflare Worker versions may reorder or
// omit records, and an absent response must not shift the next candidate's row.
func correlateCheckBatch(requested []string, received []ProxyCheckResult) []ProxyCheckResult {
	byCandidate := make(map[string]ProxyCheckResult, len(received))
	for index, result := range received {
		key := normalizeProxyCandidate(result.Candidate)
		if key == "" && len(received) == len(requested) && index < len(requested) {
			key = normalizeProxyCandidate(requested[index])
			result.Candidate = requested[index]
		}
		if key != "" {
			if _, exists := byCandidate[key]; !exists {
				byCandidate[key] = result
			}
		}
	}
	aligned := make([]ProxyCheckResult, 0, len(requested))
	for _, candidate := range requested {
		if result, ok := byCandidate[normalizeProxyCandidate(candidate)]; ok {
			result.Candidate = candidate
			aligned = append(aligned, result)
			continue
		}
		aligned = append(aligned, ProxyCheckResult{
			Candidate:    candidate,
			RuntimeError: "Worker 批量响应未包含该候选的结果",
			Message:      "Worker 未返回此候选的检测结果",
		})
	}
	return aligned
}

func (c ProxyIPChecker) checkBatch(ctx context.Context, candidates []string) ([]ProxyCheckResult, error) {
	base, err := c.endpointURL("/check")
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(map[string]any{"proxyips": candidates})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	applyProxyCheckHeaders(req)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.do(req, 60*time.Second)
	if err != nil {
		return nil, fmt.Errorf("ProxyIP checker batch request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, wrapProxyWorkerStatusError(resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err != nil {
		return nil, fmt.Errorf("读取 ProxyIP 批量响应失败: %w", err)
	}
	if len(body) > 4<<20 {
		return nil, errors.New("ProxyIP 批量响应超过 4 MiB 限制")
	}
	var raw json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode ProxyIP checker batch response: %w", err)
	}
	format := inspectProxyJSONFormat(body)
	if !hasProxyResultJSONFields(body) {
		return nil, fmt.Errorf("CloudflareBestIP Worker 返回了 JSON，但结构不符合 /check 协议：%s", format)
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
	for index := range results {
		results[index].ResponseFormat = format
	}
	return results, nil
}

// ProxyIPResolveItem mirrors one entry returned by POST /resolve-batch.
type ProxyIPResolveItem struct {
	Input   string   `json:"input"`
	Targets []string `json:"targets"`
	Error   string   `json:"error,omitempty"`
}

// ResolveMany asks the Worker to resolve inputs using its own DNS-over-HTTPS
// environment. This is intentionally not replaced with net.Resolver: DNS
// visibility at the user's device can differ from the Worker network.
func (c ProxyIPChecker) ResolveMany(ctx context.Context, inputs []string) ([]ProxyIPResolveItem, error) {
	provider := c.apiProvider()
	if provider == ProxyCheckProviderToiCF {
		return resolveToiCFInputs(ctx, inputs)
	}
	if provider == ProxyCheckProviderOTCAPI {
		return c.resolveOTCAPIInputs(ctx, inputs)
	}
	if provider == ProxyCheckProviderWasmer || provider == ProxyCheckProviderOTC {
		return resolveOTCInputs(ctx, inputs)
	}
	const batchSize = 15 // upstream /resolve-batch limit
	clean := make([]string, 0, len(inputs))
	seen := make(map[string]struct{}, len(inputs))
	for _, input := range inputs {
		input = strings.TrimSpace(input)
		if input == "" {
			continue
		}
		if _, ok := seen[input]; ok {
			continue
		}
		seen[input] = struct{}{}
		clean = append(clean, input)
	}
	all := make([]ProxyIPResolveItem, 0, len(clean))
	for start := 0; start < len(clean); start += batchSize {
		if err := ctx.Err(); err != nil {
			return all, err
		}
		end := min(start+batchSize, len(clean))
		batch := clean[start:end]
		items, err := c.resolveBatch(ctx, batch)
		if err != nil {
			if ctx.Err() != nil {
				return all, ctx.Err()
			}
			if shouldStopOnWorkerStatus(err) {
				return all, err
			}
			for _, input := range batch {
				all = append(all, ProxyIPResolveItem{Input: input, Error: "Worker /resolve-batch 请求失败：" + err.Error()})
			}
			continue
		}
		all = append(all, correlateResolveBatch(batch, items)...)
	}
	return all, nil
}

func correlateResolveBatch(requested []string, received []ProxyIPResolveItem) []ProxyIPResolveItem {
	byInput := make(map[string]ProxyIPResolveItem, len(received))
	for index, item := range received {
		key := normalizeProxyCandidate(item.Input)
		if key == "" && len(received) == len(requested) && index < len(requested) {
			key = normalizeProxyCandidate(requested[index])
			item.Input = requested[index]
		}
		if key != "" {
			if _, exists := byInput[key]; !exists {
				byInput[key] = item
			}
		}
	}
	aligned := make([]ProxyIPResolveItem, 0, len(requested))
	for _, input := range requested {
		if item, ok := byInput[normalizeProxyCandidate(input)]; ok {
			item.Input = input
			aligned = append(aligned, item)
			continue
		}
		aligned = append(aligned, ProxyIPResolveItem{Input: input, Error: "Worker /resolve-batch 未返回该输入的解析结果"})
	}
	return aligned
}

func (c ProxyIPChecker) resolveBatch(ctx context.Context, inputs []string) ([]ProxyIPResolveItem, error) {
	base, err := c.endpointURL("/resolve-batch")
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(map[string]any{"targets": inputs})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	applyProxyCheckHeaders(req)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.do(req, 35*time.Second)
	if err != nil {
		return nil, fmt.Errorf("Worker /resolve-batch 请求失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, wrapProxyWorkerStatusError(resp)
	}
	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err != nil {
		return nil, fmt.Errorf("读取 Worker DNS 响应失败: %w", err)
	}
	if len(responseBody) > 4<<20 {
		return nil, errors.New("Worker DNS 响应超过 4 MiB 限制")
	}
	var body struct {
		Results []ProxyIPResolveItem `json:"results"`
	}
	if err := json.Unmarshal(responseBody, &body); err != nil {
		return nil, fmt.Errorf("解析 Worker DNS 结果失败: %w", err)
	}
	if body.Results == nil {
		return nil, errors.New("Worker /resolve-batch 未返回 results 数组")
	}
	return body.Results, nil
}

// CheckBatch submits one bounded batch to the Worker's /check endpoint.
func (c ProxyIPChecker) CheckBatch(ctx context.Context, candidates []string) ([]ProxyCheckResult, error) {
	return c.CheckMany(ctx, candidates)
}

// CheckBatchWithProgress is the compatibility progress callback used by
// callers that only need completed/total counts.
func (c ProxyIPChecker) CheckBatchWithProgress(ctx context.Context, candidates []string, onProgress func(done, total int)) ([]ProxyCheckResult, error) {
	var detailed func(done, total, alive, dualStack int)
	if onProgress != nil {
		detailed = func(done, total, _, _ int) { onProgress(done, total) }
	}
	return c.CheckBatchWithResultProgress(ctx, candidates, detailed)
}

// CheckBatchWithResultProgress reports completed candidates together with the
// cumulative successful and dual-stack result counts. Concurrent providers
// serialize callback delivery so all four values remain monotonic.
func (c ProxyIPChecker) CheckBatchWithResultProgress(ctx context.Context, candidates []string, onProgress func(done, total, alive, dualStack int)) ([]ProxyCheckResult, error) {
	provider := c.apiProvider()
	switch provider {
	case ProxyCheckProviderCMLiu:
		return c.checkCMLiuManyWithResultProgress(ctx, candidates, onProgress)
	case ProxyCheckProviderOTCAPI:
		return c.checkOTCAPIManyWithResultProgress(ctx, candidates, onProgress)
	case ProxyCheckProviderWasmer, ProxyCheckProviderOTC:
		return c.checkOTCManyWithResultProgress(ctx, candidates, provider, onProgress)
	case ProxyCheckProviderToiCF:
		return c.checkToiCFManyWithResultProgress(ctx, candidates, onProgress)
	case ProxyCheckProviderCloudflareBestIP:
		return c.checkCloudflareBestIPManyWithResultProgress(ctx, candidates, onProgress)
	}
	results, err := c.CheckBatch(ctx, candidates)
	if onProgress != nil {
		onProgress(len(results), len(candidates), countProxyCheckSuccesses(results), countProxyCheckDualStack(results))
	}
	return results, err
}

func (c ProxyIPChecker) endpointURL(path string) (string, error) {
	base := strings.TrimSpace(c.Endpoint)
	if base == "" {
		return "", errors.New("Worker 探针未配置（disabled）：请显式填写 Cloudflare Worker Endpoint")
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return "", fmt.Errorf("无效的 Worker 探针地址 %q", base)
	}
	// Users may paste a root URL, a route URL, or the full README test URL
	// containing a sample candidate. Strip known API routes before building
	// the selected provider's route, and never replay sample query parameters.
	trimmedPath := strings.TrimRight(u.Path, "/")
	for _, route := range []string{"/api/check", "/api/resolve", "/probe", "/check", "/resolve-batch", "/resolve", "/locations"} {
		if strings.HasSuffix(trimmedPath, route) {
			trimmedPath = strings.TrimSuffix(trimmedPath, route)
			break
		}
	}
	if path == "" || !strings.HasPrefix(path, "/") {
		return "", fmt.Errorf("invalid Worker API route %q", path)
	}
	u.Path = trimmedPath + path
	u.RawPath = ""
	allowed := url.Values{}
	for _, key := range []string{"timeoutMs", "readLimit"} {
		if value := u.Query().Get(key); value != "" {
			allowed.Set(key, value)
		}
	}
	// Prefer the Authorization header over a query token to avoid leaking
	// credentials through URL logs. Preserve an explicitly pasted legacy token.
	if c.Token == "" {
		if value := u.Query().Get("token"); value != "" {
			allowed.Set("token", value)
		}
	}
	u.RawQuery = allowed.Encode()
	u.Fragment = ""
	return u.String(), nil
}

func workerHTTPError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	detail := strings.TrimSpace(string(body))
	if len(detail) > 500 {
		detail = detail[:500]
	}
	switch resp.StatusCode {
	case http.StatusBadRequest:
		lower := strings.ToLower(detail)
		switch {
		case strings.Contains(lower, "missing candidate"):
			return errors.New("ToiCF Worker 返回 missing candidate：请确认 API 协议选择 ToiCF，地址指向 /probe；CloudflareBestIP 会使用 POST JSON {candidates:[...]} 提交实际候选。若仍报错，请检查部署版本是否支持 ToiCF 批量 API。")
		case strings.Contains(lower, "missing proxyip"), strings.Contains(lower, "missing targets"):
			return errors.New("Worker 返回缺少 proxyip / targets：请检查是否选择 CloudflareBestIP Worker 或 CMLiu 兼容协议，以及 Worker 根地址是否指向正确部署。")
		default:
			return fmt.Errorf("Worker 拒绝检测请求（HTTP 400）：%s", detail)
		}
	case http.StatusForbidden:
		if resp.Header.Get("cf-mitigated") == "challenge" || strings.Contains(strings.ToLower(detail), "just a moment") || strings.Contains(strings.ToLower(detail), "challenge-platform") {
			return errors.New("请求被 Cloudflare 安全规则拦截（Managed Challenge / WAF，HTTP 403）；应用内 HTTP 客户端与浏览器页面不共享 Cookie，人工验证产生的 cf_clearance 不会自动传递。可使用已验证的 API 地址，或部署自有 Worker 并绑定 Custom Domain。")
		}
		return fmt.Errorf("Worker 拒绝访问（HTTP 403）：检查 API 路由、Token、Cloudflare Access 和 WAF 规则。workers.dev 可能触发 Browser Integrity Check；自有 Worker 可考虑 Custom Domain，并仅调整对应 API 路径的安全策略。")
	case http.StatusTooManyRequests:
		return errors.New("Worker 请求过于频繁（HTTP 429），请稍后重试。")
	default:
		return fmt.Errorf("Worker 请求失败（HTTP %d）: %s", resp.StatusCode, detail)
	}
}

type proxyCheckHTTPRoute struct {
	name      string
	transport *http.Transport
}

// ProxyIP API calls may use the desktop system proxy and then fall back to
// environment proxy / direct. This is an API-control-plane request, not a local
// candidate probe. Keep it separate from direct-only CDN, DNS and Mihomo probes.
var proxyCheckHTTPRoutes = []proxyCheckHTTPRoute{
	{name: "系统代理", transport: newProxyCheckTransport(ieproxy.GetProxyFunc())},
	{name: "环境变量代理", transport: newProxyCheckTransport(http.ProxyFromEnvironment)},
	{name: "直连", transport: newProxyCheckTransport(nil)},
}

func newProxyCheckTransport(proxy func(*http.Request) (*url.URL, error)) *http.Transport {
	return &http.Transport{
		Proxy:               proxy,
		DialContext:         (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 12 * time.Second,
		MaxIdleConns:        36,
		MaxIdleConnsPerHost: 12,
		IdleConnTimeout:     45 * time.Second,
	}
}

func (c ProxyIPChecker) do(req *http.Request, timeout time.Duration) (*http.Response, error) {
	if c.Client != nil {
		return c.Client.Do(req)
	}
	var failures []error
	seenProxies := make(map[string]struct{}, len(proxyCheckHTTPRoutes))
	bodyUsed := false
	for _, route := range proxyCheckHTTPRoutes {
		if route.name != "直连" {
			if route.transport.Proxy == nil {
				continue
			}
			proxyURL, proxyErr := route.transport.Proxy(req)
			if proxyErr != nil {
				failures = append(failures, fmt.Errorf("%s：%w", route.name, proxyErr))
				continue
			}
			if proxyURL == nil {
				continue
			}
			proxyKey := proxyURL.String()
			if _, duplicate := seenProxies[proxyKey]; duplicate {
				continue
			}
			seenProxies[proxyKey] = struct{}{}
		}
		attempt := req.Clone(req.Context())
		if req.Body != nil {
			if req.GetBody == nil {
				if bodyUsed {
					break
				}
				attempt.Body = req.Body
				bodyUsed = true
			} else {
				body, err := req.GetBody()
				if err != nil {
					return nil, err
				}
				attempt.Body = body
			}
		}
		client := &http.Client{Timeout: timeout, Transport: route.transport}
		response, err := client.Do(attempt)
		if err == nil {
			if c.OnNetworkRoute != nil {
				c.OnNetworkRoute(route.name)
			}
			return response, nil
		}
		if req.Context().Err() != nil {
			return nil, req.Context().Err()
		}
		failures = append(failures, fmt.Errorf("%s：%w", route.name, err))
	}
	if len(failures) == 0 {
		return nil, errors.New("ProxyIP API 请求失败")
	}
	return nil, fmt.Errorf("系统代理、环境变量代理和直连均未成功：%w", errors.Join(failures...))
}
