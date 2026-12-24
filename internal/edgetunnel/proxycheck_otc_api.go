package edgetunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	otcAPICheckConcurrency   = 10
	otcAPIResolveConcurrency = 8
	otcAPIBodyLimit          = 1 << 20
)

var otcSharedAPIHosts = map[string]struct{}{
	"llllllll.loc.cc":    {},
	"proxyip.otc.xyz.ci": {},
	"proxyip.otc.kz.ci":  {},
	"proxyip.otc.pvf.cc": {},
	"cfproxy.xyz":        {},
}

func isOTCSharedAPIHost(host string) bool {
	_, ok := otcSharedAPIHosts[strings.ToLower(strings.TrimSpace(host))]
	return ok
}

func otcAPIURL(endpoint, route string) (string, error) {
	base, err := proxyAPIBaseURL(endpoint)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	u.Path = strings.TrimRight(u.Path, "/") + route
	u.RawPath = ""
	return u.String(), nil
}

type otcAPIResponse struct {
	OK          bool            `json:"ok"`
	MS          json.RawMessage `json:"ms"`
	Target      string          `json:"target"`
	Note        string          `json:"note"`
	Kind        string          `json:"kind"`
	AlsoYouxuan *bool           `json:"alsoYouxuan"`
	Walled      bool            `json:"walled"`
	Colo        string          `json:"colo"`
	GeoCountry  string          `json:"geoCountry"`
	GeoRegion   string          `json:"geoRegion"`
	GeoCity     string          `json:"geoCity"`
	ExitIP      string          `json:"exitIp"`
	ExitType    string          `json:"exitType"`
	ASNLabel    string          `json:"asnLabel"`
	OfficialCF  *bool           `json:"officialCF"`
	Error       string          `json:"error"`
}

// checkOTCAPIManyWithProgress adapts OTC's single-target /api/check endpoint.
// Its HTTP 200 response can still represent an invalid candidate; only the
// JSON `ok` field is the verdict. The worker retries a walled result once with
// retry=1, matching the public API's browser client behavior.
func (c ProxyIPChecker) checkOTCAPIManyWithProgress(ctx context.Context, candidates []string, onProgress func(done, total int)) ([]ProxyCheckResult, error) {
	var detailed func(done, total, alive, dualStack int)
	if onProgress != nil {
		detailed = func(done, total, _, _ int) { onProgress(done, total) }
	}
	return c.checkOTCAPIManyWithResultProgress(ctx, candidates, detailed)
}

func (c ProxyIPChecker) checkOTCAPIManyWithResultProgress(ctx context.Context, candidates []string, onProgress func(done, total, alive, dualStack int)) ([]ProxyCheckResult, error) {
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
	if _, err := otcAPIURL(c.Endpoint, "/api/check"); err != nil {
		return nil, err
	}

	results := make([]ProxyCheckResult, len(clean))
	jobs := make(chan int)
	requestCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	var progressMu sync.Mutex
	completed := 0
	alive := 0
	dualStack := 0
	var fatalErr error
	var fatalOnce sync.Once
	reportProgress := func(result ProxyCheckResult) {
		if onProgress == nil {
			return
		}
		progressMu.Lock()
		completed++
		if result.Success {
			alive++
			if result.DualStack {
				dualStack++
			}
		}
		onProgress(completed, len(clean), alive, dualStack)
		progressMu.Unlock()
	}
	for range min(otcAPICheckConcurrency, len(clean)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if requestCtx.Err() != nil {
					continue
				}
				result, err := c.checkOTCAPISingle(requestCtx, clean[index])
				if err != nil {
					result = ProxyCheckResult{
						Candidate: clean[index], RuntimeError: "OTC 共享 API 检测失败：" + err.Error(), Message: err.Error(),
					}
					if shouldStopOnWorkerStatus(err) {
						fatalOnce.Do(func() {
							fatalErr = err
							cancel()
						})
					}
				}
				results[index] = result
				reportProgress(result)
			}
		}()
	}

feed:
	for index := range clean {
		select {
		case <-requestCtx.Done():
			break feed
		case jobs <- index:
		}
	}
	close(jobs)
	wg.Wait()

	for index := range results {
		if results[index].Candidate == "" {
			results[index] = ProxyCheckResult{
				Candidate: clean[index], RuntimeError: "OTC 共享 API 请求未完成", Message: "请求已取消或 API 不可用",
			}
		}
	}
	if ctx.Err() != nil {
		return results, ctx.Err()
	}
	if fatalErr != nil {
		return results, fatalErr
	}
	return results, nil
}

func (c ProxyIPChecker) checkOTCAPISingle(ctx context.Context, candidate string) (ProxyCheckResult, error) {
	request := func(retry bool) (otcAPIResponse, string, error) {
		endpoint, err := otcAPIURL(c.Endpoint, "/api/check")
		if err != nil {
			return otcAPIResponse{}, "", err
		}
		u, _ := url.Parse(endpoint)
		query := u.Query()
		query.Set("target", candidate)
		if retry {
			query.Set("retry", "1")
		}
		u.RawQuery = query.Encode()

		requestCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, u.String(), nil)
		if err != nil {
			return otcAPIResponse{}, "", err
		}
		applyProxyCheckHeaders(req)
		if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		}
		resp, err := c.do(req, 45*time.Second)
		if err != nil {
			return otcAPIResponse{}, "", fmt.Errorf("请求 /api/check 失败：%w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return otcAPIResponse{}, "", wrapProxyWorkerStatusError(resp)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, otcAPIBodyLimit+1))
		if err != nil {
			return otcAPIResponse{}, "", fmt.Errorf("读取 /api/check 响应失败：%w", err)
		}
		if len(body) > otcAPIBodyLimit {
			return otcAPIResponse{}, "", errors.New("OTC /api/check 响应超过 1 MiB 限制")
		}
		var result otcAPIResponse
		if err := json.Unmarshal(body, &result); err != nil {
			return otcAPIResponse{}, "", fmt.Errorf("解析 OTC /api/check JSON 失败：%w", err)
		}
		if !hasAnyJSONFields(body, []string{"ok"}) {
			return otcAPIResponse{}, "", fmt.Errorf("OTC /api/check 缺少 ok 字段：%s", inspectProxyJSONFormat(body))
		}
		return result, inspectProxyJSONFormat(body), nil
	}

	data, format, err := request(false)
	if err != nil {
		return ProxyCheckResult{}, err
	}
	if data.Walled {
		data, format, err = request(true)
		if err != nil {
			return ProxyCheckResult{}, fmt.Errorf("检测结果触发 walled，retry=1 重试失败：%w", err)
		}
	}
	return data.toProxyCheckResult(candidate, format), nil
}

func (r otcAPIResponse) toProxyCheckResult(fallbackCandidate, format string) ProxyCheckResult {
	candidate := strings.TrimSpace(r.Target)
	if candidate == "" {
		candidate = fallbackCandidate
	}
	host, port, _ := parseProxyCandidate(candidate)
	proxyIP := ""
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		proxyIP = addr.String()
	}
	responseTime := append(json.RawMessage(nil), r.MS...)
	if len(responseTime) == 0 {
		responseTime = json.RawMessage("null")
	}

	result := ProxyCheckResult{
		Candidate: candidate, Success: r.OK, ProxyIP: proxyIP, PortRemote: port,
		ResponseTime: responseTime, Colo: strings.TrimSpace(r.Colo), Message: strings.TrimSpace(r.Note),
		Kind: strings.TrimSpace(r.Kind), AlsoYouxuan: r.AlsoYouxuan,
		ResponseFormat: format,
	}
	if r.Error != "" && result.Message == "" {
		result.Message = strings.TrimSpace(r.Error)
	}

	exitIP := strings.TrimSpace(r.ExitIP)
	exitType := strings.ToLower(strings.TrimSpace(r.ExitType))
	if addr, err := netip.ParseAddr(exitIP); err == nil {
		if exitType != "ipv4" && exitType != "ipv6" {
			if addr.Is4() {
				exitType = "ipv4"
			} else {
				exitType = "ipv6"
			}
		}
		result.SupportsIPv4 = exitType == "ipv4"
		result.SupportsIPv6 = exitType == "ipv6"
		result.InferredStack = inferredStack(result.SupportsIPv4, result.SupportsIPv6)
		probe := map[string]any{
			"ok": r.OK,
			"exit": map[string]any{
				"ip": addr.String(), "ipType": exitType,
				"country": strings.TrimSpace(r.GeoCountry), "region": strings.TrimSpace(r.GeoRegion),
				"city": strings.TrimSpace(r.GeoCity), "colo": strings.TrimSpace(r.Colo),
				"asOrganization": strings.TrimSpace(r.ASNLabel),
			},
			"error": strings.TrimSpace(r.Note),
		}
		probeResults, _ := json.Marshal(map[string]any{exitType: probe})
		result.ProbeResults = probeResults
	}
	return result
}

// resolveOTCAPIInputs delegates domain expansion to OTC's /api/resolve route.
// It keeps each input's port, and includes both A/AAAA results (`ips`) and
// explicit TXT target expansions (`txtTargets`) returned by the API.
func (c ProxyIPChecker) resolveOTCAPIInputs(ctx context.Context, inputs []string) ([]ProxyIPResolveItem, error) {
	clean := make([]string, 0, len(inputs))
	seen := make(map[string]struct{}, len(inputs))
	for _, input := range inputs {
		input = strings.TrimSpace(input)
		if input == "" {
			continue
		}
		key := normalizeProxyCandidate(input)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		clean = append(clean, input)
	}
	if len(clean) == 0 {
		return []ProxyIPResolveItem{}, nil
	}
	if _, err := otcAPIURL(c.Endpoint, "/api/resolve"); err != nil {
		return nil, err
	}

	items := make([]ProxyIPResolveItem, len(clean))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(otcAPIResolveConcurrency, len(clean)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				items[index] = c.resolveOTCAPISingle(ctx, clean[index])
			}
		}()
	}
feed:
	for index := range clean {
		select {
		case <-ctx.Done():
			break feed
		case jobs <- index:
		}
	}
	close(jobs)
	wg.Wait()
	for index := range items {
		if items[index].Input == "" {
			items[index] = ProxyIPResolveItem{Input: clean[index], Error: "OTC DNS 解析请求已取消"}
		}
	}
	if ctx.Err() != nil {
		return items, ctx.Err()
	}
	return items, nil
}

func (c ProxyIPChecker) resolveOTCAPISingle(ctx context.Context, input string) ProxyIPResolveItem {
	item := ProxyIPResolveItem{Input: input}
	host, port, err := parseProxyCandidate(input)
	if err != nil {
		item.Error = err.Error()
		return item
	}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		item.Targets = []string{formatProxyCandidate(addr.String(), port)}
		return item
	}

	endpoint, err := otcAPIURL(c.Endpoint, "/api/resolve")
	if err != nil {
		item.Error = err.Error()
		return item
	}
	u, _ := url.Parse(endpoint)
	query := u.Query()
	query.Set("host", host)
	u.RawQuery = query.Encode()
	requestCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		item.Error = err.Error()
		return item
	}
	applyProxyCheckHeaders(req)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.do(req, 25*time.Second)
	if err != nil {
		item.Error = "请求 /api/resolve 失败：" + err.Error()
		return item
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		item.Error = workerHTTPError(resp).Error()
		return item
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, otcAPIBodyLimit+1))
	if err != nil {
		item.Error = "读取 /api/resolve 响应失败：" + err.Error()
		return item
	}
	if len(body) > otcAPIBodyLimit {
		item.Error = "OTC /api/resolve 响应超过 1 MiB 限制"
		return item
	}
	var response struct {
		Host       string   `json:"host"`
		IPs        []string `json:"ips"`
		TXTTargets []string `json:"txtTargets"`
		Error      string   `json:"error"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		item.Error = "解析 OTC /api/resolve JSON 失败：" + err.Error()
		return item
	}
	seen := make(map[string]struct{}, len(response.IPs)+len(response.TXTTargets))
	for _, rawIP := range response.IPs {
		addr, parseErr := netip.ParseAddr(strings.TrimSpace(rawIP))
		if parseErr != nil {
			continue
		}
		target := formatProxyCandidate(addr.String(), port)
		key := normalizeProxyCandidate(target)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		item.Targets = append(item.Targets, target)
	}
	for _, rawTarget := range response.TXTTargets {
		target := strings.TrimSpace(rawTarget)
		if target == "" {
			continue
		}
		key := normalizeProxyCandidate(target)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		item.Targets = append(item.Targets, target)
	}
	if len(item.Targets) == 0 {
		if strings.TrimSpace(response.Error) != "" {
			item.Error = strings.TrimSpace(response.Error)
		} else {
			// Match the public API's browser client: a successful resolve with
			// no expanded targets falls back to checking the original host:port.
			item.Targets = []string{formatProxyCandidate(host, port)}
		}
	}
	return item
}
