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
	"strconv"
	"strings"
	"sync"
	"time"
)

type ProxyCheckProvider string

const (
	ProxyCheckProviderAuto             ProxyCheckProvider = "auto"
	ProxyCheckProviderCMLiu            ProxyCheckProvider = "cmliu"
	ProxyCheckProviderCloudflareBestIP ProxyCheckProvider = "cloudflarebestip"
	ProxyCheckProviderToiCF            ProxyCheckProvider = "toicf"
	ProxyCheckProviderOTC              ProxyCheckProvider = "otc"
	ProxyCheckProviderOTCAPI           ProxyCheckProvider = "otc-api"
	ProxyCheckProviderWasmer           ProxyCheckProvider = "wasmer"
)

// apiProvider recognizes built-in service hosts and known Worker routes.
// Unknown custom endpoints are probed by DetectAPI; legacy OTC remains the fallback.
// APIProvider reports the selected wire protocol after auto-detection.
func (c ProxyIPChecker) APIProvider() ProxyCheckProvider { return c.apiProvider() }

func (c ProxyIPChecker) apiProvider() ProxyCheckProvider {
	provider := ProxyCheckProvider(strings.ToLower(strings.TrimSpace(c.Provider)))
	switch provider {
	case ProxyCheckProviderCMLiu, ProxyCheckProviderCloudflareBestIP, ProxyCheckProviderToiCF,
		ProxyCheckProviderWasmer, ProxyCheckProviderOTC, ProxyCheckProviderOTCAPI:
		return provider
	}
	if strings.TrimSpace(c.Endpoint) == "" {
		return ProxyCheckProviderWasmer
	}
	u, err := url.Parse(strings.TrimSpace(c.Endpoint))
	if err == nil {
		host := strings.ToLower(u.Hostname())
		if isOTCSharedAPIHost(host) {
			return ProxyCheckProviderOTCAPI
		}
		if host == "proxyip.wasmer.app" {
			return ProxyCheckProviderWasmer
		}
		if strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/probe") || u.Query().Has("candidate") || u.Query().Has("candidates") {
			return ProxyCheckProviderToiCF
		}
		if strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/check") && u.Query().Has("proxyip") {
			return ProxyCheckProviderCMLiu
		}
	}
	return ProxyCheckProviderOTC
}

// DetectAPI identifies the protocol of a manually configured endpoint. It
// probes the project health document, ToiCF's empty batch endpoint, CMLiu's
// missing-candidate response, and OTC's missing-target response in parallel.
// No candidate is tested during protocol detection. Unknown APIs use the
// legacy OTC `?ip=` contract.
func (c ProxyIPChecker) DetectAPI(ctx context.Context) ProxyIPChecker {
	provider := c.apiProvider()
	if provider != ProxyCheckProviderOTC {
		c.Provider = string(provider)
		return c
	}
	base, err := proxyAPIBaseURL(c.Endpoint)
	if err != nil {
		c.Provider = string(ProxyCheckProviderOTC)
		return c
	}
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	type probeResult struct {
		provider ProxyCheckProvider
	}
	results := make(chan probeResult, 5)
	var wg sync.WaitGroup
	probe := func(method, path string, body []byte, detect func(int, []byte) bool, provider ProxyCheckProvider) {
		defer wg.Done()
		var requestBody io.Reader
		if len(body) > 0 {
			requestBody = bytes.NewReader(body)
		}
		req, requestErr := http.NewRequestWithContext(probeCtx, method, strings.TrimRight(base, "/")+path, requestBody)
		if requestErr != nil {
			return
		}
		applyProxyCheckHeaders(req)
		if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		}
		resp, requestErr := c.do(req, 7*time.Second)
		if requestErr != nil {
			return
		}
		defer resp.Body.Close()
		responseBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if readErr == nil && detect(resp.StatusCode, responseBody) {
			results <- probeResult{provider: provider}
		}
	}

	wg.Add(5)
	go probe(http.MethodGet, "/", nil, func(status int, body []byte) bool {
		return status == http.StatusOK && isCloudflareBestIPHealth(body)
	}, ProxyCheckProviderCloudflareBestIP)
	go probe(http.MethodGet, "/health", nil, func(status int, body []byte) bool {
		return status == http.StatusOK && isCloudflareBestIPHealth(body)
	}, ProxyCheckProviderCloudflareBestIP)
	go probe(http.MethodPost, "/probe", []byte(`{"candidates":[]}`), isToiCFProbeResponse, ProxyCheckProviderToiCF)
	go probe(http.MethodGet, "/check", nil, isCMLiuCheckResponse, ProxyCheckProviderCMLiu)
	go probe(http.MethodGet, "/api/check", nil, isOTCAPIProbeResponse, ProxyCheckProviderOTCAPI)
	wg.Wait()
	close(results)

	// Prefer this project's own health contract, then the documented Worker
	// protocols, then OTC's /api/check contract. Unknown JSON/query APIs retain
	// compatibility with the legacy OTC `?ip=` protocol.
	detected := make(map[ProxyCheckProvider]bool, 5)
	for result := range results {
		detected[result.provider] = true
	}
	switch {
	case detected[ProxyCheckProviderCloudflareBestIP]:
		c.Provider = string(ProxyCheckProviderCloudflareBestIP)
	case detected[ProxyCheckProviderToiCF]:
		c.Provider = string(ProxyCheckProviderToiCF)
	case detected[ProxyCheckProviderCMLiu]:
		c.Provider = string(ProxyCheckProviderCMLiu)
	case detected[ProxyCheckProviderOTCAPI]:
		c.Provider = string(ProxyCheckProviderOTCAPI)
	default:
		c.Provider = string(ProxyCheckProviderOTC)
	}
	return c
}

func isOTCAPIProbeResponse(status int, body []byte) bool {
	if status != http.StatusBadRequest && status != http.StatusUnprocessableEntity {
		return false
	}
	var response struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &response) != nil {
		return false
	}
	message := strings.ToLower(strings.TrimSpace(response.Error))
	return strings.Contains(message, "target") &&
		(strings.Contains(message, "missing") || strings.Contains(message, "required") || strings.Contains(message, "缺少"))
}

func isCMLiuCheckResponse(status int, body []byte) bool {
	if status != http.StatusBadRequest && status != http.StatusUnprocessableEntity {
		return false
	}
	message := strings.ToLower(string(body))
	return strings.Contains(message, "proxyip") &&
		(strings.Contains(message, "missing") || strings.Contains(message, "required") || strings.Contains(message, "not found"))
}

func isToiCFProbeResponse(status int, body []byte) bool {
	var entries []json.RawMessage
	if status == http.StatusOK && json.Unmarshal(body, &entries) == nil && entries != nil && len(entries) == 0 {
		return true
	}
	var response map[string]json.RawMessage
	if json.Unmarshal(body, &response) != nil || response == nil {
		return false
	}
	for _, key := range []string{
		"inferred_stack", "supports_ipv4", "supports_ipv6", "dual_stack",
		"probe_results", "connect_ms", "tls_ms", "http_ms",
	} {
		if _, ok := response[key]; ok {
			return true
		}
	}
	if status != http.StatusBadRequest && status != http.StatusUnprocessableEntity {
		return false
	}
	var message string
	for _, key := range []string{"error", "message", "detail"} {
		if json.Unmarshal(response[key], &message) == nil && message != "" {
			break
		}
	}
	message = strings.ToLower(message)
	return strings.Contains(message, "candidate") &&
		(strings.Contains(message, "missing") || strings.Contains(message, "required") || strings.Contains(message, "empty"))
}

func proxyAPIBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", errors.New("invalid ProxyIP API URL")
	}
	path := strings.TrimRight(u.Path, "/")
	for _, route := range []string{"/api/check", "/api/resolve", "/api/logout", "/health", "/check", "/resolve-batch", "/resolve", "/probe"} {
		if strings.HasSuffix(path, route) {
			path = strings.TrimSuffix(path, route)
			break
		}
	}
	u.Path = path
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/"), nil
}

// hasChatGPTRegionCapability reports whether a Worker health document
// advertises its ChatGPT region probe. Older health responses may omit this
// metadata, so malformed or capability-free documents return false.
func hasChatGPTRegionCapability(body []byte) bool {
	var health struct {
		Capabilities  []string `json:"capabilities"`
		ServiceProbes []string `json:"service_probes"`
	}
	if json.Unmarshal(body, &health) != nil {
		return false
	}
	for _, capability := range health.Capabilities {
		if strings.EqualFold(strings.TrimSpace(capability), "chatgpt-region-check") {
			return true
		}
	}
	for _, probe := range health.ServiceProbes {
		probe = strings.TrimSpace(strings.ToLower(probe))
		if probe == "chatgpt.com" || probe == "https://chatgpt.com" || probe == "https://chatgpt.com/" {
			return true
		}
		if parsed, err := url.Parse(probe); err == nil && strings.EqualFold(parsed.Hostname(), "chatgpt.com") {
			return true
		}
	}
	return false
}

func isCloudflareBestIPHealth(body []byte) bool {
	var health struct {
		Provider  string   `json:"provider"`
		Service   string   `json:"service"`
		Endpoints []string `json:"endpoints"`
	}
	if json.Unmarshal(body, &health) != nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(health.Provider), "cloudflarebestip") ||
		strings.Contains(strings.ToLower(health.Service), "cloudflarebestip proxyip api") {
		return true
	}
	var hasCheck, hasResolve bool
	for _, endpoint := range health.Endpoints {
		hasCheck = hasCheck || endpoint == "/check"
		hasResolve = hasResolve || endpoint == "/resolve-batch"
	}
	return health.Provider == "" && hasCheck && hasResolve
}

// checkCloudflareBestIPManyWithProgress sends the self-hosted Worker's /check
// requests in a bounded concurrent pool. Each request is aligned with the
// Worker's three-candidate fan-out. Ten Worker invocations can progress in
// parallel, keeping each invocation within its six-socket limit.
func (c ProxyIPChecker) checkCloudflareBestIPManyWithProgress(ctx context.Context, candidates []string, onProgress func(done, total int)) ([]ProxyCheckResult, error) {
	var detailed func(done, total, alive, dualStack int)
	if onProgress != nil {
		detailed = func(done, total, _, _ int) { onProgress(done, total) }
	}
	return c.checkCloudflareBestIPManyWithResultProgress(ctx, candidates, detailed)
}

func (c ProxyIPChecker) checkCloudflareBestIPManyWithResultProgress(ctx context.Context, candidates []string, onProgress func(done, total, alive, dualStack int)) ([]ProxyCheckResult, error) {
	const (
		// Keep each request aligned with the Worker's three-candidate fan-out.
		// Ten parallel Worker invocations provide 30 in-flight candidates.
		// Each Worker invocation probes three candidates x two families (six sockets).
		batchSize       = 3
		maxBatchWorkers = 10
	)
	clean := make([]string, 0, len(candidates))
	seen := make(map[string]struct{}, len(candidates))
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		key := normalizeProxyCandidate(candidate)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		clean = append(clean, candidate)
	}
	if len(clean) == 0 {
		return []ProxyCheckResult{}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	batches := make([][]string, 0, (len(clean)+batchSize-1)/batchSize)
	for start := 0; start < len(clean); start += batchSize {
		end := min(start+batchSize, len(clean))
		batches = append(batches, clean[start:end])
	}

	var progressMu sync.Mutex
	completed := 0
	alive := 0
	dualStack := 0
	reportProgress := func(rows []ProxyCheckResult) {
		if onProgress == nil || len(rows) == 0 {
			return
		}
		progressMu.Lock()
		completed += len(rows)
		alive += countProxyCheckSuccesses(rows)
		dualStack += countProxyCheckDualStack(rows)
		onProgress(completed, len(clean), alive, dualStack)
		progressMu.Unlock()
	}

	requestCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	batchResults := make([][]ProxyCheckResult, len(batches))
	var fatalErr error
	var fatalOnce sync.Once
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(maxBatchWorkers, len(batches)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if requestCtx.Err() != nil {
					continue
				}
				batch := batches[index]
				received, requestErr := c.checkBatch(requestCtx, batch)
				if requestErr != nil {
					if ctx.Err() != nil || errors.Is(requestErr, context.Canceled) && requestCtx.Err() != nil {
						continue
					}
					if shouldStopOnWorkerStatus(requestErr) {
						fatalOnce.Do(func() {
							fatalErr = requestErr
							cancel()
						})
						continue
					}
					rows := make([]ProxyCheckResult, 0, len(batch))
					for _, candidate := range batch {
						message := "CloudflareBestIP Worker /check 批次请求失败：" + requestErr.Error()
						rows = append(rows, ProxyCheckResult{Candidate: candidate, RuntimeError: message, Message: requestErr.Error()})
					}
					batchResults[index] = rows
					reportProgress(rows)
					continue
				}
				batchResults[index] = correlateCheckBatch(batch, received)
				reportProgress(batchResults[index])
			}
		}()
	}

feed:
	for index := range batches {
		select {
		case <-requestCtx.Done():
			break feed
		case jobs <- index:
		}
	}
	close(jobs)
	wg.Wait()

	all := make([]ProxyCheckResult, 0, len(clean))
	for _, rows := range batchResults {
		all = append(all, rows...)
	}
	if ctx.Err() != nil {
		return all, ctx.Err()
	}
	if fatalErr != nil {
		return all, fatalErr
	}
	return all, nil
}

// checkToiCFMany follows ToiCF's documented POST /probe batch API.
// Each candidate probes two outbound targets; batches of three keep the
// Worker-side fan-out within Cloudflare's per-request outgoing-connection cap.
// A candidate-level runtime error is data, not a transport error: it must not
// abort the remaining batches or be counted as a failed ProxyIP candidate.
func (c ProxyIPChecker) checkToiCFMany(ctx context.Context, candidates []string) ([]ProxyCheckResult, error) {
	return c.checkToiCFManyWithProgress(ctx, candidates, nil)
}

func (c ProxyIPChecker) checkToiCFManyWithProgress(ctx context.Context, candidates []string, onProgress func(done, total int)) ([]ProxyCheckResult, error) {
	var detailed func(done, total, alive, dualStack int)
	if onProgress != nil {
		detailed = func(done, total, _, _ int) { onProgress(done, total) }
	}
	return c.checkToiCFManyWithResultProgress(ctx, candidates, detailed)
}

func (c ProxyIPChecker) checkToiCFManyWithResultProgress(ctx context.Context, candidates []string, onProgress func(done, total, alive, dualStack int)) ([]ProxyCheckResult, error) {
	const (
		batchSize       = 3 // each candidate performs two Worker-side outbound probes
		maxBatchWorkers = 3 // bound concurrent Worker invocations and preserve CF headroom
	)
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
	if len(clean) == 0 {
		return []ProxyCheckResult{}, nil
	}
	var progressMu sync.Mutex
	completed := 0
	alive := 0
	dualStack := 0
	reportProgress := func(rows []ProxyCheckResult) {
		if onProgress == nil || len(rows) == 0 {
			return
		}
		progressMu.Lock()
		completed += len(rows)
		alive += countProxyCheckSuccesses(rows)
		dualStack += countProxyCheckDualStack(rows)
		onProgress(completed, len(clean), alive, dualStack)
		progressMu.Unlock()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	batches := make([][]string, 0, (len(clean)+batchSize-1)/batchSize)
	for start := 0; start < len(clean); start += batchSize {
		end := min(start+batchSize, len(clean))
		batches = append(batches, clean[start:end])
	}

	// Run a small bounded pool rather than serializing every three-candidate
	// request. Results are stored by batch index, so completion order cannot
	// reorder candidates in the UI. A fatal auth/rate-limit response cancels
	// outstanding requests; transient failures remain scoped to their batch.
	requestCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	batchResults := make([][]ProxyCheckResult, len(batches))
	var fatalErr error
	var fatalOnce sync.Once
	jobs := make(chan int)
	workerCount := min(maxBatchWorkers, len(batches))
	var wg sync.WaitGroup
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for batchIndex := range jobs {
				if err := requestCtx.Err(); err != nil {
					continue
				}
				batch := batches[batchIndex]
				results, err := c.checkToiCFBatch(requestCtx, batch)
				if err != nil {
					if ctx.Err() != nil || errors.Is(err, context.Canceled) && requestCtx.Err() != nil {
						continue
					}
					if shouldStopOnWorkerStatus(err) {
						fatalOnce.Do(func() {
							fatalErr = err
							cancel()
						})
						continue
					}
					// A transient HTTP/network failure is represented per candidate;
					// remaining batches are still checked.
					rows := make([]ProxyCheckResult, 0, len(batch))
					for _, candidate := range batch {
						rows = append(rows, ProxyCheckResult{
							Candidate:    candidate,
							RuntimeError: "ToiCF API 批次请求失败：" + err.Error(),
							Message:      err.Error(),
						})
					}
					batchResults[batchIndex] = rows
					reportProgress(rows)
					continue
				}

				byCandidate := make(map[string]ProxyCheckResult, len(results))
				for _, result := range results {
					key := normalizeToiCFCandidate(result.Candidate)
					if key != "" {
						if _, exists := byCandidate[key]; !exists {
							byCandidate[key] = result
						}
					}
				}
				rows := make([]ProxyCheckResult, 0, len(batch))
				for _, candidate := range batch {
					if result, ok := byCandidate[normalizeToiCFCandidate(candidate)]; ok {
						result.Candidate = candidate
						rows = append(rows, result)
						continue
					}
					rows = append(rows, ProxyCheckResult{
						Candidate:    candidate,
						RuntimeError: "ToiCF API 响应缺少该候选的结果；请检查 Worker 批量响应。",
						Message:      "ToiCF /probe 未返回此候选的检测结果",
					})
				}
				batchResults[batchIndex] = rows
				reportProgress(rows)
			}
		}()
	}

feed:
	for index := range batches {
		select {
		case <-requestCtx.Done():
			break feed
		case jobs <- index:
		}
	}
	close(jobs)
	wg.Wait()

	all := make([]ProxyCheckResult, 0, len(clean))
	for index := range batches {
		all = append(all, batchResults[index]...)
	}
	if ctx.Err() != nil {
		return all, ctx.Err()
	}
	if fatalErr != nil {
		return all, fatalErr
	}
	return all, nil
}

func normalizeToiCFCandidate(candidate string) string {
	return strings.ToLower(strings.TrimSpace(candidate))
}

func (c ProxyIPChecker) checkToiCFBatch(ctx context.Context, candidates []string) ([]ProxyCheckResult, error) {
	endpoint, err := c.endpointURL("/probe")
	if err != nil {
		return nil, err
	}
	// The README's 5s default can be tight on cross-region ProxyIP routes.
	// Keep user-specified values, otherwise use its documented optional knobs.
	if parsed, parseErr := url.Parse(endpoint); parseErr == nil {
		query := parsed.Query()
		if query.Get("timeoutMs") == "" {
			query.Set("timeoutMs", "8000")
		}
		if query.Get("readLimit") == "" {
			// Maximum response bytes read by the Worker's generic probe; this is
			// not a Netflix/media-unlock limit or a service verdict.
			query.Set("readLimit", "131072")
		}
		parsed.RawQuery = query.Encode()
		endpoint = parsed.String()
	}
	payload, err := json.Marshal(map[string]any{"candidates": candidates})
	if err != nil {
		return nil, err
	}
	req, err := newWorkerJSONRequest(ctx, endpoint, payload, c.Token)
	if err != nil {
		return nil, err
	}
	resp, err := c.do(req, 75*time.Second)
	if err != nil {
		return nil, fmt.Errorf("ToiCF /probe 请求失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, wrapProxyWorkerStatusError(resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("读取 ToiCF /probe 响应失败: %w", err)
	}
	var raw json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("解析 ToiCF /probe JSON 失败: %w", err)
	}
	format := inspectProxyJSONFormat(body)
	if !hasToiCFResultJSONFields(body) {
		return nil, fmt.Errorf("ToiCF /probe 已返回 HTTP 200，但 JSON 不包含可识别的检测结果字段：%s", format)
	}
	var inputs []toicfProbeResponse
	if len(raw) > 0 && raw[0] == '[' {
		if err := json.Unmarshal(raw, &inputs); err != nil {
			return nil, fmt.Errorf("解析 ToiCF 批量结果失败: %w", err)
		}
	} else {
		var one toicfProbeResponse
		if err := json.Unmarshal(raw, &one); err != nil {
			return nil, fmt.Errorf("解析 ToiCF 单条结果失败: %w", err)
		}
		inputs = append(inputs, one)
	}
	results := make([]ProxyCheckResult, 0, len(inputs))
	for _, item := range inputs {
		result := item.toCommonResult()
		result.ResponseFormat = format
		results = append(results, result)
	}
	return results, nil
}

func newWorkerJSONRequest(ctx context.Context, endpoint string, payload []byte, token string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	applyProxyCheckHeaders(req)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

type toicfProbeResponse struct {
	Candidate     string             `json:"candidate"`
	OK            bool               `json:"ok"`
	InferredStack string             `json:"inferred_stack"`
	SupportsIPv4  bool               `json:"supports_ipv4"`
	SupportsIPv6  bool               `json:"supports_ipv6"`
	DualStack     bool               `json:"dual_stack"`
	ProbeResults  []toicfProbeDetail `json:"probe_results"`
}

type toicfProbeDetail struct {
	Target      string          `json:"target"`
	ProbeName   string          `json:"probe_name"`
	Candidate   string          `json:"candidate"`
	ConnectMS   *float64        `json:"connect_ms"`
	TLSMS       *float64        `json:"tls_ms"`
	HTTPMS      *float64        `json:"http_ms"`
	StatusCode  *int            `json:"status_code"`
	OK          bool            `json:"ok"`
	Error       string          `json:"error"`
	ExitIP      string          `json:"exit_ip"`
	ExitFamily  string          `json:"exit_family"`
	ExitCountry string          `json:"exit_country"`
	ExitRegion  string          `json:"exit_region"`
	ExitCity    string          `json:"exit_city"`
	ExitColo    string          `json:"exit_colo"`
	ExitASN     json.RawMessage `json:"exit_asn"`
	ExitOrg     string          `json:"exit_org"`
}

func (r toicfProbeResponse) toCommonResult() ProxyCheckResult {
	candidate := strings.TrimSpace(r.Candidate)
	if candidate == "" && len(r.ProbeResults) > 0 {
		candidate = r.ProbeResults[0].Candidate
	}
	common := ProxyCheckResult{
		Candidate: candidate, Success: r.OK, InferredStack: r.InferredStack,
		SupportsIPv4: r.SupportsIPv4, SupportsIPv6: r.SupportsIPv6, DualStack: r.DualStack,
	}
	probeMap := make(map[string]any, len(r.ProbeResults))
	// CMLiu's responseTime is the mean TCP connect_ms across IPv4 / IPv6
	// probes. Keep this shared field comparable; ToiCF's TLS / HTTP timings
	// remain available individually in probe_results.
	var totalConnectMS float64
	var timedConnect int
	var failures []string
	for index, probe := range r.ProbeResults {
		key := strings.TrimSpace(probe.ProbeName)
		if key == "" {
			key = fmt.Sprintf("probe_%d", index+1)
		}
		exit := map[string]any{
			"ip": probe.ExitIP, "ipType": probe.ExitFamily, "country": probe.ExitCountry,
			"region": probe.ExitRegion, "city": probe.ExitCity, "colo": probe.ExitColo,
			"asn": rawJSONValue(probe.ExitASN), "asOrganization": probe.ExitOrg,
		}
		entry := map[string]any{
			"ok": probe.OK, "target": probe.Target, "connect_ms": probe.ConnectMS,
			"tls_ms": probe.TLSMS, "http_ms": probe.HTTPMS, "status_code": probe.StatusCode,
			"exit": exit, "error": probe.Error,
		}
		probeMap[key] = entry
		if probe.ExitColo != "" && common.Colo == "" {
			common.Colo = probe.ExitColo
		}
		if probe.ConnectMS != nil {
			totalConnectMS += *probe.ConnectMS
			timedConnect++
		}
		if probe.Error != "" {
			failures = append(failures, key+": "+probe.Error)
			if strings.Contains(strings.ToLower(probe.Error), "connect() is not available in snippets") {
				common.RuntimeError = "当前部署环境不提供 cloudflare:sockets connect()（返回 connect() is not available in Snippets）。请以 Cloudflare Workers Module Worker 方式部署，不能使用 Snippets。候选本身尚未完成 TCP/TLS 检测。"
			}
		}
	}
	if timedConnect > 0 {
		common.ResponseTime, _ = json.Marshal(totalConnectMS / float64(timedConnect))
	}
	common.ProbeResults, _ = json.Marshal(probeMap)
	if len(failures) > 0 {
		common.Message = strings.Join(failures, " | ")
	}
	return common
}

func rawJSONValue(raw json.RawMessage) any {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var value any
	if json.Unmarshal(raw, &value) == nil {
		return value
	}
	return string(raw)
}

// ToiCF's API only accepts IP:PORT candidates, so resolve hostnames locally.
// CMLiu remains the preferred provider for DNS-over-HTTPS and TXT expansion.
func resolveToiCFInputs(ctx context.Context, inputs []string) ([]ProxyIPResolveItem, error) {
	items := make([]ProxyIPResolveItem, 0, len(inputs))
	resolver := net.DefaultResolver
	for _, raw := range inputs {
		if err := ctx.Err(); err != nil {
			return items, err
		}
		input := strings.TrimSpace(raw)
		if input == "" {
			continue
		}
		host, port, err := parseProxyCandidate(input)
		if err != nil {
			items = append(items, ProxyIPResolveItem{Input: input, Error: err.Error()})
			continue
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			address := formatProxyCandidate(ip.String(), port)
			items = append(items, ProxyIPResolveItem{Input: input, Targets: []string{address}})
			continue
		}
		ips, lookupErr := resolver.LookupIPAddr(ctx, host)
		if lookupErr != nil {
			items = append(items, ProxyIPResolveItem{Input: input, Error: lookupErr.Error()})
			continue
		}
		item := ProxyIPResolveItem{Input: input}
		for _, resolved := range ips {
			candidate := formatProxyCandidate(resolved.IP.String(), port)
			item.Targets = append(item.Targets, candidate)
		}
		if len(item.Targets) == 0 {
			item.Error = "本机 DNS 没有返回 A / AAAA 地址；ToiCF API 不支持 TXT 记录展开，请改用 CloudflareBestIP Worker 或 CMLiu 兼容 API"
		}
		items = append(items, item)
	}
	return items, nil
}

func parseProxyCandidate(input string) (string, int, error) {
	input = strings.TrimSpace(strings.SplitN(input, "#", 2)[0])
	if strings.Contains(input, "://") {
		return "", 0, fmt.Errorf("候选 %q 不能是 URL，请填写 IP:端口或域名:端口", input)
	}
	if strings.HasPrefix(input, "[") {
		host, portText, err := net.SplitHostPort(input)
		if err != nil {
			return "", 0, fmt.Errorf("无效的 IPv6 候选 %q", input)
		}
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("候选端口无效: %q", portText)
		}
		return host, port, nil
	}
	if ip, err := netip.ParseAddr(input); err == nil {
		return ip.String(), 443, nil
	}
	if strings.Count(input, ":") == 1 {
		host, portText, _ := strings.Cut(input, ":")
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("候选端口无效: %q", portText)
		}
		if host == "" {
			return "", 0, errors.New("候选主机为空")
		}
		return host, port, nil
	}
	if strings.Contains(input, ":") {
		return "", 0, fmt.Errorf("IPv6 候选 %q 请使用 [IPv6]:端口 格式", input)
	}
	if input == "" {
		return "", 0, errors.New("候选主机为空")
	}
	return input, 443, nil
}

func formatProxyCandidate(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}
