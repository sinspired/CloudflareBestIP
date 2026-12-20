package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ripeNetworkInfoEndpoint      = "https://stat.ripe.net/data/network-info/data.json"
	ripeOriginCacheFile          = "cache/line-trace-ripe-origin.json"
	ripeOriginCacheFreshFor      = 8 * time.Hour
	ripeOriginErrorCacheFor      = 15 * time.Minute
	ripeOriginRequestTimeout     = 5 * time.Second
	ripeOriginVerificationBudget = 12 * time.Second
	ripeOriginMaxConcurrent      = 4
)

type ripeOriginInfo struct {
	Prefix    string    `json:"prefix,omitempty"`
	ASNs      []string  `json:"asns,omitempty"`
	Error     string    `json:"error,omitempty"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type ripeOriginCache struct {
	Version int                       `json:"version"`
	Entries map[string]ripeOriginInfo `json:"entries"`
}

type ripeNetworkInfoResponse struct {
	Status string `json:"status"`
	Data   struct {
		Prefix string            `json:"prefix"`
		ASNs   []json.RawMessage `json:"asns"`
	} `json:"data"`
}

var (
	ripeOriginCacheMu     sync.Mutex
	cgnatSharedPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix       = netip.MustParsePrefix("198.18.0.0/15")
	ripeNonPublicPrefixes = []netip.Prefix{
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
)

// verifyRouteHopOriginsWithRIPE cross-checks only unique hop IPs that matched
// a local target-ASN prefix. RIPE RIS provides an independent routing view,
// not a complete global RIB; the result is deliberately kept as a diagnostic
// verdict and never silently upgrades a local candidate to global certainty.
func verifyRouteHopOriginsWithRIPE(ctx context.Context, traces []LineTraceResult, dataDir string) {
	// RIPE is an independent origin cross-check, not traffic through the node
	// being measured. Bypass Windows/environment proxy settings so the result
	// cannot be silently routed through a user's system proxy.
	client := newNoProxyClient(ripeOriginRequestTimeout)
	defer client.CloseIdleConnections()
	verifyRouteHopOriginsAtEndpoint(ctx, traces, dataDir, ripeNetworkInfoEndpoint, client)
}

func verifyRouteHopOriginsAtEndpoint(ctx context.Context, traces []LineTraceResult, dataDir, endpoint string, client *http.Client) {
	if ctx == nil {
		ctx = context.Background()
	}
	if client == nil {
		client = newNoProxyClient(ripeOriginRequestTimeout)
		defer client.CloseIdleConnections()
	}
	ips := make(map[string]struct{})
	notPublic := 0
	for traceIndex := range traces {
		for hopIndex := range traces[traceIndex].Hops {
			hop := &traces[traceIndex].Hops[hopIndex]
			if hop.ReplyKind != "time_exceeded" || hop.ASN == "" {
				continue
			}
			ip, ok := canonicalLiteralRouteIP(hop.IP)
			if !ok {
				continue
			}
			if !isRIPEResourceIP(ip) {
				hop.RIPEValidation = "not_public"
				notPublic++
				continue
			}
			ips[ip] = struct{}{}
		}
	}
	if ctx.Err() != nil {
		return
	}
	if len(ips) == 0 {
		printf("RIPE RIS 独立起源复核：可查询唯一公网跳点 0 · 非公网/特殊用途跳点 %d（不发送到外部查询服务）。\n", notPublic)
		return
	}

	orderedIPs := make([]string, 0, len(ips))
	for ip := range ips {
		orderedIPs = append(orderedIPs, ip)
	}
	sort.Strings(orderedIPs)

	// Serialize cache read/refresh/write so two simultaneous scans do not
	// overwrite each other's newly fetched IP entries.
	ripeOriginCacheMu.Lock()
	defer ripeOriginCacheMu.Unlock()
	cachePath := filepath.Join(dataDir, filepath.FromSlash(ripeOriginCacheFile))
	cache := loadRIPEOriginCache(cachePath)
	if cache.Entries == nil {
		cache.Entries = make(map[string]ripeOriginInfo)
	}

	missing := make([]string, 0, len(orderedIPs))
	cacheHits := 0
	now := time.Now()
	for _, ip := range orderedIPs {
		entry, ok := cache.Entries[ip]
		if ok && ripeOriginEntryFresh(entry, now) {
			cacheHits++
			continue
		}
		missing = append(missing, ip)
	}

	fetched := make(map[string]ripeOriginInfo, len(missing))
	if len(missing) > 0 {
		type result struct {
			ip   string
			info ripeOriginInfo
			err  error
		}
		jobs := make(chan string)
		results := make(chan result, len(missing))
		workerCount := min(ripeOriginMaxConcurrent, len(missing))
		var wg sync.WaitGroup
		for worker := 0; worker < workerCount; worker++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for ip := range jobs {
					if ctx.Err() != nil {
						results <- result{ip: ip, err: ctx.Err()}
						continue
					}
					requestCtx, cancel := context.WithTimeout(ctx, ripeOriginRequestTimeout)
					info, err := fetchRIPENetworkInfo(requestCtx, client, endpoint, ip)
					cancel()
					results <- result{ip: ip, info: info, err: err}
				}
			}()
		}
		go func() {
			defer close(jobs)
			for _, ip := range missing {
				select {
				case jobs <- ip:
				case <-ctx.Done():
					return
				}
			}
		}()
		go func() {
			wg.Wait()
			close(results)
		}()
		for item := range results {
			if item.err != nil {
				if !errors.Is(item.err, context.Canceled) && !errors.Is(item.err, context.DeadlineExceeded) {
					printf("RIPE RIS 起源复核查询失败：%s：%v\n", item.ip, item.err)
				}
				if ctx.Err() == nil {
					fetched[item.ip] = ripeOriginInfo{Error: item.err.Error(), UpdatedAt: time.Now()}
				}
				continue
			}
			item.info.UpdatedAt = time.Now()
			fetched[item.ip] = item.info
		}
	}

	for ip, info := range fetched {
		cache.Entries[ip] = info
	}
	// Bound cache growth and avoid retaining entries that cannot be reused.
	for ip, info := range cache.Entries {
		if now.Sub(info.UpdatedAt) > 30*24*time.Hour {
			delete(cache.Entries, ip)
		}
	}
	if len(fetched) > 0 {
		cache.Version = 1
		if err := saveRIPEOriginCache(cachePath, cache); err != nil {
			printf("RIPE RIS 复核缓存写入失败：%v\n", err)
		}
	}

	confirmed, mismatch, ambiguous, unrouted, unavailable := 0, 0, 0, 0, 0
	for traceIndex := range traces {
		for hopIndex := range traces[traceIndex].Hops {
			hop := &traces[traceIndex].Hops[hopIndex]
			if hop.ReplyKind != "time_exceeded" || hop.ASN == "" {
				continue
			}
			ip, ok := canonicalLiteralRouteIP(hop.IP)
			if !ok {
				continue
			}
			if !isRIPEResourceIP(ip) {
				// Preserve the first-pass not_public classification. These
				// addresses are deliberately never sent to RIPE RIS.
				hop.RIPEValidation = "not_public"
				continue
			}
			info, exists := cache.Entries[ip]
			if !exists || !ripeOriginEntryFresh(info, time.Now()) {
				hop.RIPEValidation = "unavailable"
				unavailable++
				continue
			}
			hop.RIPEPrefix = info.Prefix
			hop.RIPEOriginASNs = append([]string(nil), info.ASNs...)
			hop.RIPEValidationAt = info.UpdatedAt
			hop.RIPEValidation = classifyRIPEOriginCandidate(hop.ASN, info)
			switch hop.RIPEValidation {
			case "confirmed":
				confirmed++
			case "mismatch":
				mismatch++
			case "ambiguous":
				ambiguous++
			case "unrouted":
				unrouted++
			case "unavailable":
				unavailable++
			}
		}
	}
	printf("RIPE RIS 独立起源复核：可查询唯一公网跳点 %d · 缓存命中 %d · 新查询 %d · 跳点记录判定：单一起源吻合 %d · ASN 冲突 %d · 多起源歧义 %d · 无公告 %d · 查询不可用 %d · 非公网/特殊用途跳点 %d（未外发）；数据源为 RIPE RIS network-info（约 8 小时快照，不代表完整全球 RIB）。\n", len(orderedIPs), cacheHits, len(fetched), confirmed, mismatch, ambiguous, unrouted, unavailable, notPublic)
}

func ripeOriginEntryFresh(entry ripeOriginInfo, now time.Time) bool {
	if entry.UpdatedAt.IsZero() || now.Before(entry.UpdatedAt) {
		return false
	}
	maxAge := ripeOriginCacheFreshFor
	if entry.Error != "" {
		maxAge = ripeOriginErrorCacheFor
	}
	return now.Sub(entry.UpdatedAt) < maxAge
}

func loadRIPEOriginCache(fileName string) ripeOriginCache {
	body, err := os.ReadFile(fileName)
	if err != nil {
		return ripeOriginCache{Version: 1, Entries: make(map[string]ripeOriginInfo)}
	}
	var cache ripeOriginCache
	if json.Unmarshal(body, &cache) != nil || cache.Version != 1 || cache.Entries == nil {
		return ripeOriginCache{Version: 1, Entries: make(map[string]ripeOriginInfo)}
	}
	return cache
}

func saveRIPEOriginCache(fileName string, cache ripeOriginCache) error {
	if err := os.MkdirAll(filepath.Dir(fileName), 0o755); err != nil {
		return err
	}
	body, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(fileName, body, 0o600)
}

func isRIPEResourceIP(rawIP string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil || !addr.IsValid() {
		return false
	}
	addr = addr.WithZone("").Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() || cgnatSharedPrefix.Contains(addr) || benchmarkPrefix.Contains(addr) {
		return false
	}
	// Go's IsGlobalUnicast intentionally includes documentation networks.
	// Do not leak TEST-NET / documentation hop addresses to a public lookup.
	for _, prefix := range ripeNonPublicPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

func fetchRIPENetworkInfo(ctx context.Context, client *http.Client, endpoint, rawIP string) (ripeOriginInfo, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil || !isRIPEResourceIP(rawIP) {
		return ripeOriginInfo{}, fmt.Errorf("非公网或无效 RIPE RIS 查询 IP：%q", rawIP)
	}
	addr = addr.WithZone("").Unmap()
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return ripeOriginInfo{}, err
	}
	query := parsed.Query()
	query.Set("resource", addr.Unmap().String())
	parsed.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return ripeOriginInfo{}, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "CloudflareBestIP/line-trace")
	response, err := client.Do(request)
	if err != nil {
		return ripeOriginInfo{}, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return ripeOriginInfo{}, fmt.Errorf("RIPE RIS HTTP %s", response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return ripeOriginInfo{}, err
	}
	var decoded ripeNetworkInfoResponse
	if err := json.Unmarshal(body, &decoded); err != nil {
		return ripeOriginInfo{}, fmt.Errorf("解析 RIPE RIS JSON 失败：%w", err)
	}
	if len(decoded.Data.ASNs) == 0 && strings.TrimSpace(decoded.Data.Prefix) == "" && decoded.Status != "ok" {
		return ripeOriginInfo{}, fmt.Errorf("RIPE RIS 返回状态 %q，未提供路由数据", decoded.Status)
	}
	prefixText := strings.TrimSpace(decoded.Data.Prefix)
	if prefixText != "" {
		prefix, parseErr := netip.ParsePrefix(prefixText)
		if parseErr != nil || !prefix.Contains(addr.Unmap()) {
			return ripeOriginInfo{}, fmt.Errorf("RIPE RIS 返回前缀 %q 不包含查询 IP %s", prefixText, addr.Unmap())
		}
		prefixText = prefix.Masked().String()
	} else if len(decoded.Data.ASNs) > 0 {
		return ripeOriginInfo{}, fmt.Errorf("RIPE RIS 返回 ASN 但未返回匹配前缀")
	}
	asns := make([]string, 0, len(decoded.Data.ASNs))
	seen := make(map[string]struct{}, len(decoded.Data.ASNs))
	for _, rawASN := range decoded.Data.ASNs {
		asn, parseErr := parseRIPEASN(rawASN)
		if parseErr != nil {
			return ripeOriginInfo{}, parseErr
		}
		if _, exists := seen[asn]; exists {
			continue
		}
		seen[asn] = struct{}{}
		asns = append(asns, asn)
	}
	sort.Strings(asns)
	return ripeOriginInfo{Prefix: prefixText, ASNs: asns}, nil
}

func parseRIPEASN(raw json.RawMessage) (string, error) {
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		var number json.Number
		if err := json.Unmarshal(raw, &number); err != nil {
			return "", fmt.Errorf("解析 RIPE RIS ASN %s 失败", string(raw))
		}
		text = number.String()
	}
	text = strings.ToUpper(strings.TrimSpace(text))
	text = strings.TrimPrefix(text, "AS")
	number, err := strconv.ParseUint(text, 10, 32)
	if err != nil || number == 0 {
		return "", fmt.Errorf("RIPE RIS 返回无效 ASN：%q", text)
	}
	return "AS" + strconv.FormatUint(number, 10), nil
}

func classifyRIPEOriginCandidate(candidateASN string, info ripeOriginInfo) string {
	if info.Error != "" {
		return "unavailable"
	}
	if len(info.ASNs) == 0 {
		return "unrouted"
	}
	if !containsASN(info.ASNs, candidateASN) {
		return "mismatch"
	}
	if len(info.ASNs) > 1 {
		return "ambiguous"
	}
	return "confirmed"
}

func containsASN(asns []string, wanted string) bool {
	wanted = strings.ToUpper(strings.TrimSpace(wanted))
	for _, asn := range asns {
		if strings.ToUpper(strings.TrimSpace(asn)) == wanted {
			return true
		}
	}
	return false
}
