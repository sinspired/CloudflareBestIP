package edgetunnel

import (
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

const otcBatchSize = 12

func (p ProxyCheckProvider) defaultEndpoint() string {
	if p == ProxyCheckProviderWasmer {
		return "https://proxyip.wasmer.app/"
	}
	return ""
}

func (p ProxyCheckProvider) Label() string {
	switch p {
	case ProxyCheckProviderCMLiu:
		return "CMLiu 兼容 Worker"
	case ProxyCheckProviderToiCF:
		return "ToiCF Worker"
	case ProxyCheckProviderWasmer:
		return "内置 Wasmer OTC API"
	case ProxyCheckProviderOTCAPI:
		return "OTC 共享 API"
	case ProxyCheckProviderCloudflareBestIP:
		return "自建 CloudflareBestIP Worker"
	case ProxyCheckProviderOTC:
		return "自定义 OTC API"
	default:
		return string(p)
	}
}

func (c ProxyIPChecker) otcEndpoint(provider ProxyCheckProvider) (string, error) {
	base := strings.TrimSpace(c.Endpoint)
	if base == "" {
		base = provider.defaultEndpoint()
	}
	if base == "" {
		return "", errors.New("未配置 OTC 检测 API 地址")
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return "", fmt.Errorf("无效的 OTC API 地址 %q", base)
	}
	// Legacy OTC / Wasmer APIs use the root `?ip=` endpoint. Remove known routes and
	// discard sample candidate parameters from a pasted test URL.
	for _, route := range []string{"/check", "/probe", "/resolve", "/resolve-batch"} {
		if strings.HasSuffix(strings.TrimRight(u.Path, "/"), route) {
			u.Path = strings.TrimSuffix(strings.TrimRight(u.Path, "/"), route)
			break
		}
	}
	u.RawPath = ""
	u.Fragment = ""
	allowed := url.Values{}
	for key, values := range u.Query() {
		if key != "ip" && key != "candidate" && key != "candidates" {
			allowed[key] = values
		}
	}
	u.RawQuery = allowed.Encode()
	return u.String(), nil
}

func (c ProxyIPChecker) checkOTCMany(ctx context.Context, candidates []string, provider ProxyCheckProvider) ([]ProxyCheckResult, error) {
	return c.checkOTCManyWithResultProgress(ctx, candidates, provider, nil)
}

func (c ProxyIPChecker) checkOTCManyWithProgress(ctx context.Context, candidates []string, provider ProxyCheckProvider, onProgress func(done, total int)) ([]ProxyCheckResult, error) {
	var detailed func(done, total, alive, dualStack int)
	if onProgress != nil {
		detailed = func(done, total, _, _ int) { onProgress(done, total) }
	}
	return c.checkOTCManyWithResultProgress(ctx, candidates, provider, detailed)
}

// checkOTCManyWithResultProgress reports completed candidate attempts and
// cumulative verdict counts as each bounded API batch returns. Concurrent
// workers are serialized at the callback so progress values remain monotonic.
func (c ProxyIPChecker) checkOTCManyWithResultProgress(ctx context.Context, candidates []string, provider ProxyCheckProvider, onProgress func(done, total, alive, dualStack int)) ([]ProxyCheckResult, error) {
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

	endpoint, err := c.otcEndpoint(provider)
	if err != nil {
		return nil, err
	}
	results := make([]ProxyCheckResult, 0, len(clean))
	eligible := make([]string, 0, len(clean))
	for _, candidate := range clean {
		host, _, parseErr := parseProxyCandidate(candidate)
		if parseErr != nil {
			results = append(results, ProxyCheckResult{
				Candidate: candidate, RuntimeError: "无效候选地址：" + parseErr.Error(), Message: "候选地址格式错误",
			})
			continue
		}
		if _, addrErr := netip.ParseAddr(strings.Trim(host, "[]")); addrErr != nil {
			results = append(results, ProxyCheckResult{
				Candidate: candidate, RuntimeError: "OTC API 只接受 IP:PORT，域名未解析", Message: "未检测",
			})
			continue
		}
		eligible = append(eligible, candidate)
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
		// Keep callback order monotonic even when several batch workers finish
		// at nearly the same time. Callers only publish a lightweight event.
		onProgress(completed, len(clean), alive, dualStack)
		progressMu.Unlock()
	}
	// Invalid or hostname-only entries are already resolved locally and will
	// not be sent to the OTC API. Count them as completed attempts immediately.
	reportProgress(results)
	if len(eligible) == 0 {
		return appendOTCResultsInInputOrder(clean, results), nil
	}

	const maxBatchWorkers = 3
	batches := make([][]string, 0, (len(eligible)+otcBatchSize-1)/otcBatchSize)
	for start := 0; start < len(eligible); start += otcBatchSize {
		end := min(start+otcBatchSize, len(eligible))
		batches = append(batches, eligible[start:end])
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
				batchResultsForRequest, requestErr := c.checkOTCBatch(requestCtx, endpoint, provider, batch)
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
						rows = append(rows, ProxyCheckResult{
							Candidate: candidate, RuntimeError: provider.Label() + " 请求失败：" + requestErr.Error(), Message: requestErr.Error(),
						})
					}
					batchResults[index] = rows
					reportProgress(rows)
					continue
				}
				batchResults[index] = correlateOTCResults(batch, batchResultsForRequest)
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

	for _, rows := range batchResults {
		results = append(results, rows...)
	}
	ordered := appendOTCResultsInInputOrder(clean, results)
	if ctx.Err() != nil {
		return ordered, ctx.Err()
	}
	if fatalErr != nil {
		return ordered, fatalErr
	}
	return ordered, nil
}

func appendOTCResultsInInputOrder(requested []string, received []ProxyCheckResult) []ProxyCheckResult {
	byCandidate := make(map[string]ProxyCheckResult, len(received))
	for _, result := range received {
		key := normalizeProxyCandidate(result.Candidate)
		if key != "" {
			if _, exists := byCandidate[key]; !exists {
				byCandidate[key] = result
			}
		}
	}
	ordered := make([]ProxyCheckResult, 0, len(requested))
	for _, candidate := range requested {
		if result, ok := byCandidate[normalizeProxyCandidate(candidate)]; ok {
			ordered = append(ordered, result)
		}
	}
	return ordered
}

func (c ProxyIPChecker) checkOTCBatch(ctx context.Context, endpoint string, provider ProxyCheckProvider, candidates []string) ([]ProxyCheckResult, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	query := u.Query()
	query.Set("ip", strings.Join(candidates, ","))
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	applyProxyCheckHeaders(req)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.do(req, 45*time.Second)
	if err != nil {
		return nil, fmt.Errorf("%s 请求失败: %w", provider.Label(), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, wrapProxyWorkerStatusError(resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err != nil {
		return nil, fmt.Errorf("读取 %s 响应失败: %w", provider.Label(), err)
	}
	if len(body) > 4<<20 {
		return nil, errors.New("OTC API 响应超过 4 MiB 限制")
	}
	return decodeOTCResponse(body, candidates)
}

func decodeOTCResponse(body []byte, requested []string) ([]ProxyCheckResult, error) {
	var raw json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("OTC API 返回无效 JSON：%w", err)
	}
	format := inspectProxyJSONFormat(body)
	if !hasOTCResultJSONFields(body) {
		return nil, fmt.Errorf("OTC API 已返回 HTTP 200，但 JSON 不包含可识别的 ProxyIP 结果字段：%s", format)
	}
	var entries []json.RawMessage
	if len(raw) > 0 && raw[0] == '[' {
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, err
		}
	} else {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil {
			return nil, err
		}
		for _, key := range []string{"results", "data", "list", "result"} {
			value := object[key]
			if len(value) == 0 {
				continue
			}
			if value[0] == '[' {
				if err := json.Unmarshal(value, &entries); err != nil {
					return nil, err
				}
				break
			}
			if value[0] == '{' {
				entries = []json.RawMessage{value}
				break
			}
		}
		if entries == nil {
			entries = []json.RawMessage{raw}
		}
	}
	results := make([]ProxyCheckResult, 0, len(entries))
	for index, entry := range entries {
		result, err := decodeOTCEntry(entry)
		if err != nil {
			return nil, fmt.Errorf("解析 OTC 结果第 %d 项失败：%w", index+1, err)
		}
		if result.Candidate == "" && len(entries) == len(requested) && index < len(requested) {
			result.Candidate = requested[index]
		}
		result.ResponseFormat = format
		results = append(results, result)
	}
	return results, nil
}

func decodeOTCEntry(data json.RawMessage) (ProxyCheckResult, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return ProxyCheckResult{}, err
	}
	if fields == nil {
		return ProxyCheckResult{}, errors.New("结果不是 JSON 对象")
	}
	readString := func(keys ...string) string {
		for _, key := range keys {
			if value := fields[key]; len(value) > 0 {
				var text string
				if json.Unmarshal(value, &text) == nil {
					return strings.TrimSpace(text)
				}
				var number json.Number
				if json.Unmarshal(value, &number) == nil {
					return number.String()
				}
			}
		}
		return ""
	}
	readBool := func(keys ...string) (bool, bool) {
		for _, key := range keys {
			value := fields[key]
			if len(value) == 0 || string(value) == "null" {
				continue
			}
			var b bool
			if json.Unmarshal(value, &b) == nil {
				return b, true
			}
			var text string
			if json.Unmarshal(value, &text) == nil {
				switch strings.ToLower(strings.TrimSpace(text)) {
				case "true", "1", "yes", "有效", "可用":
					return true, true
				case "false", "0", "no", "无效", "不可用":
					return false, true
				}
				continue
			}
			var number json.Number
			if json.Unmarshal(value, &number) == nil {
				if number == "1" {
					return true, true
				}
				if number == "0" {
					return false, true
				}
			}
		}
		return false, false
	}
	readRaw := func(keys ...string) json.RawMessage {
		for _, key := range keys {
			if value := fields[key]; len(value) > 0 && string(value) != "null" {
				return append(json.RawMessage(nil), value...)
			}
		}
		return nil
	}

	candidate := readString("目标", "target", "candidate", "candidate_ip", "ipPort", "ip_port", "address", "proxyip")
	candidateASN := readString("中转ASN", "候选ASN", "目标ASN", "candidate_asn", "relay_asn", "ASN", "asn")
	candidateOrg := readString("中转组织", "候选组织", "目标组织", "candidate_org", "relay_org", "组织", "org", "organization")
	candidateNetworkType := readString("中转网络类型", "候选网络类型", "candidate_network_type", "relay_network_type")
	proxyIP := readString("ip", "ipAddress", "proxyIP", "proxy_ip")
	if proxyIP == "" && candidate != "" {
		proxyIP, _, _ = parseProxyCandidate(candidate)
	}
	portText := readString("端口", "port", "portRemote", "remote_port")
	port, _ := strconv.Atoi(portText)
	if port == 0 && candidate != "" {
		_, port, _ = parseProxyCandidate(candidate)
	}

	success, hasSuccess := readBool("有效ProxyIP", "success", "valid", "isValid", "ok", "is_valid", "available", "有效", "可用")
	exitIP := readString("出口ip", "出口IP", "exit_ip", "exitIP")
	exitIPv4 := readString("出口IPv4", "出口IPv4地址", "exit_ipv4", "ipv4_exit")
	exitIPv6 := readString("出口IPv6", "出口IPv6地址", "exit_ipv6", "ipv6_exit")
	exitFamily := strings.ToLower(readString("出口类型", "exit_family", "exit_type"))
	if exitIPv4 == "" && exitFamily == "ipv4" {
		exitIPv4 = exitIP
	}
	if exitIPv6 == "" && exitFamily == "ipv6" {
		exitIPv6 = exitIP
	}
	supportsIPv4, hasIPv4 := readBool("supports_ipv4", "支持IPv4")
	supportsIPv6, hasIPv6 := readBool("supports_ipv6", "支持IPv6")
	if !hasIPv4 {
		supportsIPv4 = validIPFamily(exitIPv4, "ipv4")
	}
	if !hasIPv6 {
		supportsIPv6 = validIPFamily(exitIPv6, "ipv6")
	}
	dualStack, hasDual := readBool("双栈", "dual_stack", "dualStack")
	if !hasDual {
		dualStack = supportsIPv4 && supportsIPv6
	}
	runtimeError := ""
	if !hasSuccess {
		success = supportsIPv4 || supportsIPv6
		if !success {
			runtimeError = "OTC API 未返回明确的有效状态或有效出口信息，不能判定为无效"
		}
	}

	responseTime := readRaw("响应时间", "responseTime", "response_time", "latency")
	if len(responseTime) == 0 {
		if value := readString("响应时间", "responseTime", "response_time", "latency"); value != "" {
			responseTime, _ = json.Marshal(value)
		}
	}
	if len(responseTime) == 0 {
		responseTime = json.RawMessage("null")
	}
	colo := readString("数据中心", "colo", "datacenter", "data_center")
	// Do not use generic country / city fields as exit metadata: some APIs
	// use those fields for the candidate itself. Keep exit attribution explicit.
	country := readString("出口国家", "exit_country")
	region := readString("出口地区", "exit_region")
	city := readString("出口城市", "exit_city")
	// Generic ASN / organization fields describe the candidate in common OTC
	// payloads (for example Wasmer). Only explicitly labeled exit fields may
	// be attached to the remote probe's exit address.
	asn := readRaw("出口ASN", "exit_asn")
	org := readString("出口组织", "出口网络", "exit_org", "exit_organization")

	probeResults := make(map[string]any, 2)
	if supportsIPv4 || exitIPv4 != "" {
		probeResults["ipv4"] = map[string]any{"ok": supportsIPv4, "exit": map[string]any{"ip": exitIPv4, "ipType": "ipv4", "country": country, "region": region, "city": city, "colo": colo, "asn": rawJSONValue(asn), "asOrganization": org}}
	}
	if supportsIPv6 || exitIPv6 != "" {
		probeResults["ipv6"] = map[string]any{"ok": supportsIPv6, "exit": map[string]any{"ip": exitIPv6, "ipType": "ipv6", "country": country, "region": region, "city": city, "colo": colo, "asn": rawJSONValue(asn), "asOrganization": org}}
	}
	probeJSON, _ := json.Marshal(probeResults)
	if len(probeJSON) == 0 {
		probeJSON = json.RawMessage("{}")
	}

	message := readString("message", "msg", "错误", "error")
	if runtimeError != "" && message == "" {
		message = runtimeError
	}
	return ProxyCheckResult{
		Candidate: candidate, CandidateASN: candidateASN, CandidateOrg: candidateOrg, CandidateNetworkType: candidateNetworkType,
		Success: success, RuntimeError: runtimeError, ProxyIP: proxyIP, PortRemote: port,
		InferredStack: inferredStack(supportsIPv4, supportsIPv6), SupportsIPv4: supportsIPv4,
		SupportsIPv6: supportsIPv6, DualStack: dualStack, ResponseTime: responseTime,
		Colo: colo, Message: message, ProbeResults: probeJSON,
	}, nil
}

func validIPFamily(value, family string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return false
	}
	return family == "ipv4" && addr.Is4() || family == "ipv6" && addr.Is6()
}

func inferredStack(ipv4, ipv6 bool) string {
	switch {
	case ipv4 && ipv6:
		return "dual_stack"
	case ipv4:
		return "ipv4_only"
	case ipv6:
		return "ipv6_only"
	default:
		return "unknown"
	}
}

func correlateOTCResults(requested []string, received []ProxyCheckResult) []ProxyCheckResult {
	byCandidate := make(map[string]ProxyCheckResult, len(received))
	for index, result := range received {
		key := normalizeProxyCandidate(result.Candidate)
		if key == "" && len(received) == len(requested) && index < len(requested) {
			key = normalizeProxyCandidate(requested[index])
			result.Candidate = requested[index]
		}
		if key != "" {
			byCandidate[key] = result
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
			Candidate: candidate, RuntimeError: "OTC API 响应未包含该候选的结果", Message: "未检测到匹配结果",
		})
	}
	return aligned
}

// OTC APIs accept concrete IP:PORT values; resolve hostname inputs locally.
func resolveOTCInputs(ctx context.Context, inputs []string) ([]ProxyIPResolveItem, error) {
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
		if addr, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil {
			items = append(items, ProxyIPResolveItem{Input: input, Targets: []string{formatProxyCandidate(addr.String(), port)}})
			continue
		}
		addresses, lookupErr := resolver.LookupNetIP(ctx, "ip", host)
		if lookupErr != nil {
			items = append(items, ProxyIPResolveItem{Input: input, Error: lookupErr.Error()})
			continue
		}
		targets := make([]string, 0, len(addresses))
		for _, addr := range addresses {
			if addr.IsValid() && addr.IsGlobalUnicast() {
				targets = append(targets, formatProxyCandidate(addr.String(), port))
			}
		}
		items = append(items, ProxyIPResolveItem{Input: input, Targets: targets})
	}
	return items, nil
}
