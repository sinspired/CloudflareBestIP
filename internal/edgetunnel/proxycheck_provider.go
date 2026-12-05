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
	ProxyCheckProviderAuto  ProxyCheckProvider = "auto"
	ProxyCheckProviderCMLiu ProxyCheckProvider = "cmliu"
	ProxyCheckProviderToiCF ProxyCheckProvider = "toicf"
)

// apiProvider keeps CMLiu as the default protocol. A pasted ToiCF /probe URL is
// recognized automatically, including the README's ?candidate= example URL.
// APIProvider reports the selected wire protocol after auto-detection.
func (c ProxyIPChecker) APIProvider() ProxyCheckProvider { return c.apiProvider() }

func (c ProxyIPChecker) apiProvider() ProxyCheckProvider {
	provider := ProxyCheckProvider(strings.ToLower(strings.TrimSpace(c.Provider)))
	if provider == ProxyCheckProviderCMLiu || provider == ProxyCheckProviderToiCF {
		return provider
	}
	u, err := url.Parse(strings.TrimSpace(c.Endpoint))
	if err == nil {
		if strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/probe") || u.Query().Has("candidate") || u.Query().Has("candidates") {
			return ProxyCheckProviderToiCF
		}
	}
	return ProxyCheckProviderCMLiu
}

// checkToiCFMany follows ToiCF's documented POST /probe batch API.
// Each candidate probes two outbound targets; batches of three keep the
// Worker-side fan-out within Cloudflare's per-request outgoing-connection cap.
// A candidate-level runtime error is data, not a transport error: it must not
// abort the remaining batches or be counted as a failed ProxyIP candidate.
func (c ProxyIPChecker) checkToiCFMany(ctx context.Context, candidates []string) ([]ProxyCheckResult, error) {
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
	resp, err := c.httpClient(75 * time.Second).Do(req)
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
		results = append(results, item.toCommonResult())
	}
	return results, nil
}

func newWorkerJSONRequest(ctx context.Context, endpoint string, payload []byte, token string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "CloudflareBestIP/1.1 (+https://github.com/sinspired/CloudflareBestIP)")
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
			item.Error = "本机 DNS 没有返回 A / AAAA 地址；ToiCF API 不支持 TXT 记录展开，请改用 CMLiu API"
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
