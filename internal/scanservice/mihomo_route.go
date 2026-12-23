package scanservice

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/engine"
	"github.com/sinspired/CloudflareBestIP/internal/routeinfo"
)

// mihomoRouteConfigKey identifies an original node configuration for route
// deduplication. Credentials are retained only in this in-memory key and are
// never logged or serialized. The tuple follows the transport identity used by
// EdgeTunnel: Host + UUID/password + Server.
func mihomoRouteConfigKey(mapping map[string]any) string {
	if len(mapping) == 0 {
		return ""
	}
	_, _, _, sni, host, _, _, _, _ := mihomoProxyNodeDetails(mapping)
	host = normalizeMihomoEndpointHost(mihomoFirstNonEmpty(host, sni))
	credential := strings.ToLower(strings.TrimSpace(mihomoFirstNonEmpty(
		mihomoMapString(mapping, "uuid"),
		mihomoMapString(mapping, "password"),
	)))
	server := normalizeMihomoEndpointHost(mihomoMapString(mapping, "server"))
	if server == "" {
		return ""
	}
	return strings.Join([]string{host, credential, server}, "\x00")
}

type mihomoRouteHost struct {
	key  string
	host string
}

// mihomoProxyRouteTarget returns the configured ProxyIP for route sampling.
// In Server-replacement mode, a successful node may not expose a separate
// ProxyIP marker; in that case the observed Cloudflare-side exit IP is the
// second-leg fallback. Route sampling is strictly post-liveness and never
// participates in candidate injection or availability decisions.
func mihomoProxyRouteTarget(mode string, result MihomoResult) (host string, cfExitFallback bool) {
	if !result.Success {
		return "", false
	}
	if host = mihomoEndpointHost(result.ProxyIP); host != "" {
		return host, false
	}
	if mode == "server" {
		if host = mihomoEndpointHost(result.CFExitIP); host != "" {
			return host, true
		}
	}
	return "", false
}

func resolveMihomoRouteHosts(ctx context.Context, targets map[string]string) map[string]string {
	resolved := make(map[string]string, len(targets))
	if len(targets) == 0 {
		return resolved
	}
	keys := make([]string, 0, len(targets))
	for key := range targets {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	workers := min(48, len(keys))
	jobs := make(chan mihomoRouteHost)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				if ctx.Err() != nil {
					continue
				}
				lookupCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
				ip := resolveMihomoHostIP(lookupCtx, target.host)
				cancel()
				if ip == "" {
					continue
				}
				mu.Lock()
				resolved[target.key] = ip
				mu.Unlock()
			}
		}()
	}

sendLoop:
	for _, key := range keys {
		select {
		case <-ctx.Done():
			break sendLoop
		case jobs <- mihomoRouteHost{key: key, host: targets[key]}:
		}
	}
	close(jobs)
	wg.Wait()
	return resolved
}

// traceMihomoRoutes measures both configured network legs from the local
// machine. ProxyIP injection shares a Server trace by original configuration;
// Server replacement traces each injected Server. ProxyIP legs are deduplicated
// by original configuration plus resolved ProxyIP, then all equal public IPs
// are collapsed to one traceroute invocation.
func (s *ScanService) traceMihomoRoutes(ctx context.Context, mode string, tasks []mihomoTask, results []MihomoResult, routeEvidencePrepared bool, routeConcurrency int) (checked, matched int) {
	if s == nil || ctx.Err() != nil || len(results) == 0 {
		return 0, 0
	}

	serverKeys := make([]string, len(results))
	proxyKeys := make([]string, len(results))
	serverHosts := make(map[string]string)
	proxyHosts := make(map[string]string)
	allHosts := make(map[string]string)

	for i := range results {
		if ctx.Err() != nil {
			return
		}
		result := &results[i]
		if result.Name == "" && result.Server == "" {
			continue // not dispatched before a stop request
		}
		// Keep route detection outside the Mihomo liveness / injection path:
		// only completed, available tasks are eligible for traceroute.
		if !result.Success {
			continue
		}
		var original map[string]any
		if i < len(tasks) {
			original = tasks[i].originalMapping
		}
		configKey := mihomoRouteConfigKey(original)
		serverHost := mihomoEndpointHost(result.Server)
		traceServer := !(mode == "server" && i < len(tasks) && tasks[i].baseline)
		if serverHost != "" && traceServer {
			serverIdentity := configKey
			if serverIdentity == "" {
				serverIdentity = normalizeMihomoEndpointHost(serverHost)
			}
			if mode == "server" {
				// Each replacement Server is a route target. Aliases that resolve
				// to the same address are collapsed again after DNS resolution.
				serverIdentity = normalizeMihomoEndpointHost(serverHost)
			}
			key := "server\x00" + serverIdentity
			serverKeys[i] = key
			serverHosts[key] = serverHost
			allHosts[key] = serverHost
		}

		proxyHost, cfExitFallback := mihomoProxyRouteTarget(mode, *result)
		if proxyHost != "" {
			proxyIdentity := configKey
			if proxyIdentity == "" {
				proxyIdentity = normalizeMihomoEndpointHost(serverHost)
			}
			key := "proxyip\x00" + proxyIdentity + "\x00" + normalizeMihomoEndpointHost(proxyHost)
			proxyKeys[i] = key
			proxyHosts[key] = proxyHost
			allHosts[key] = proxyHost
			result.ProxyIPRouteFallback = cfExitFallback
		}
	}

	if len(allHosts) == 0 {
		s.emit("scan:log", ScanLog{Message: "Mihomo 线路检测跳过：没有识别到 Server 或 ProxyIP 地址。"})
		return 0, 0
	}
	resolved := resolveMihomoRouteHosts(ctx, allHosts)
	if ctx.Err() != nil {
		return
	}

	uniqueIPs := make(map[string]struct{})
	for _, ip := range resolved {
		uniqueIPs[ip] = struct{}{}
	}
	ips := make([]string, 0, len(uniqueIPs))
	for ip := range uniqueIPs {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	serverUnique := make(map[string]struct{})
	for key := range serverHosts {
		if ip := resolved[key]; ip != "" {
			serverUnique[ip] = struct{}{}
		}
	}
	proxyUnique := make(map[string]struct{})
	for key := range proxyHosts {
		if ip := resolved[key]; ip != "" {
			proxyUnique[ip] = struct{}{}
		}
	}
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("开始 Mihomo 线路检测：Server %d 条配置、ProxyIP %d 条配置，解析并去重后共 %d 个公网 IP。", len(serverHosts), len(proxyHosts), len(ips))})

	evidenceByIP := make(map[string]routeinfo.PremiumRouteEvidence)
	if len(ips) > 0 {
		dataDir, err := s.applicationDataDir()
		if err != nil {
			s.emit("scan:log", ScanLog{Message: "Mihomo 线路检测跳过：" + err.Error()})
		} else {
			traceRouteIPs := engine.TracePremiumRouteIPsWithConcurrency
			if routeEvidencePrepared {
				traceRouteIPs = engine.TracePremiumRouteIPsWithPreparedDataAndConcurrency
			}
			evidenceByIP = traceRouteIPs(ctx, ips, dataDir, routeConcurrency, func(done, total int) {
				message := "正在执行 Go 原生逐跳检测"
				if done > 0 {
					message = fmt.Sprintf("Mihomo 线路检测 %d/%d", done, total)
				}
				s.emit("scan:progress", ScanProgress{Phase: "premium-route", Done: done, Total: total, Message: message})
			})
			if diagnostic := engine.PremiumRouteEvidenceDiagnostic(evidenceByIP); diagnostic != "" {
				s.emit("scan:log", ScanLog{Message: diagnostic})
			}
		}
	}
	if ctx.Err() != nil {
		return 0, 0
	}
	if len(evidenceByIP) > 0 {
		checked = len(evidenceByIP)
		matched = countPremiumRouteEvidence(evidenceByIP)
	}

	missingEvidence := func(ip string) *routeinfo.PremiumRouteEvidence {
		if ip == "" {
			return &routeinfo.PremiumRouteEvidence{Status: "error", Error: "未能解析到可探测的公网 IP"}
		}
		if evidence, ok := evidenceByIP[ip]; ok {
			copyEvidence := evidence
			copyEvidence.Segments = append([]routeinfo.PremiumRouteSegment(nil), evidence.Segments...)
			copyEvidence.HopDetails = append([]routeinfo.PremiumRouteHop(nil), evidence.HopDetails...)
			return &copyEvidence
		}
		return &routeinfo.PremiumRouteEvidence{Status: "error", Error: "未取得线路检测结果"}
	}

	for i := range results {
		if key := serverKeys[i]; key != "" {
			results[i].ServerRouteEvidence = missingEvidence(resolved[key])
		}
		if key := proxyKeys[i]; key != "" {
			results[i].ProxyIPRouteEvidence = missingEvidence(resolved[key])
		}
	}

	if diagnostic := len(serverUnique) + len(proxyUnique); diagnostic > 0 {
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("Mihomo 线路识别完成：Server %d 个唯一目标、ProxyIP %d 个唯一目标。", len(serverUnique), len(proxyUnique))})
	}
	return checked, matched
}
