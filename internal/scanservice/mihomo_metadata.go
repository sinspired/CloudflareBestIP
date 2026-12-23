// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/cloudflareip"
	"github.com/sinspired/CloudflareBestIP/internal/engine"
	"github.com/sinspired/CloudflareBestIP/task"
)

const (
	mihomoEndpointDNSConcurrency = 8
	mihomoExitIPProbeConcurrency = 6
	mihomoIPInfoTimeout          = 25 * time.Second
	mihomoIPLookupTimeout        = 24 * time.Second
	mihomoEndpointDNSTimeout     = 3 * time.Second
)

type mihomoIPLookup struct {
	ip   string
	info *task.ISPInfo
}

type mihomoEndpointLookup struct {
	host string
	ip   string
}

// enrichMihomoExitMetadata reuses the IP intelligence providers and API keys
// used by the CDN and ProxyIP scans. Exit, connection Server and transport
// ProxyIP are looked up independently so a replacement does not blur the
// network type of the two different hops.
func (s *ScanService) enrichMihomoExitMetadata(parent context.Context, results []MihomoResult, keys task.ISPAPIKeys, concurrency int) {
	s.enrichMihomoExitMetadataWithProgress(parent, results, keys, concurrency, nil)
}

func (s *ScanService) enrichMihomoExitMetadataWithProgress(parent context.Context, results []MihomoResult, keys task.ISPAPIKeys, concurrency int, progress func(done, total int)) {
	if concurrency <= 0 {
		concurrency = engine.DefaultIPInfoConcurrency
	}
	concurrency = min(engine.MaxIPInfoConcurrency, concurrency)
	if parent == nil || parent.Err() != nil {
		return
	}

	needed := make(map[string]struct{})
	hostsNeeded := make(map[string]struct{})
	serverHostByResult := make([]string, len(results))
	proxyHostByResult := make([]string, len(results))
	needExitByResult := make([]bool, len(results))

	for i := range results {
		result := &results[i]
		serverVerified, proxyVerified, exitVerified := mihomoMetadataEligibility(result)
		if !serverVerified && !proxyVerified && !exitVerified {
			continue
		}

		if exitVerified && (result.CFExitCountry == "" || result.CFExitOrg == "" || result.CFExitASN == "" || result.CFExitNetworkType == "") {
			if ip := normalizeMihomoPublicIP(result.CFExitIP); ip != "" {
				needed[ip] = struct{}{}
				needExitByResult[i] = true
			}
		}
		if exitVerified && result.NonCFExitIP != "" && (result.NonCFExitCountryCode == "" || result.NonCFExitNetworkType == "" || result.NonCFExitASN == "") {
			if ip := normalizeMihomoPublicIP(result.NonCFExitIP); ip != "" {
				needed[ip] = struct{}{}
			}
		}

		if serverVerified && result.ServerNetworkType == "" {
			if host := mihomoEndpointHost(result.Server); host != "" {
				serverHostByResult[i] = host
				if ip := normalizeMihomoPublicIP(host); ip != "" {
					needed[ip] = struct{}{}
				} else if mihomoEndpointNeedsDNS(host) {
					hostsNeeded[normalizeMihomoEndpointHost(host)] = struct{}{}
				}
			}
		}
		if proxyVerified && (result.ProxyIPNetworkType == "" || result.ProxyIPCountryCode == "") {
			if host := mihomoEndpointHost(result.ProxyIP); host != "" {
				proxyHostByResult[i] = host
				if ip := normalizeMihomoPublicIP(host); ip != "" {
					needed[ip] = struct{}{}
				} else if mihomoEndpointNeedsDNS(host) {
					hostsNeeded[normalizeMihomoEndpointHost(host)] = struct{}{}
				}
			}
		}
	}

	if len(needed) == 0 && len(hostsNeeded) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(parent, mihomoIPInfoTimeout)
	defer cancel()

	// Resolve hostnames once per unique endpoint, then query IP intelligence
	// once per resulting public IP even when multiple result rows share it.
	hosts := make([]string, 0, len(hostsNeeded))
	for host := range hostsNeeded {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	resolvedHosts := make(map[string]string, len(hosts))
	if len(hosts) > 0 {
		jobs := make(chan string)
		resolved := make(chan mihomoEndpointLookup, len(hosts))
		workers := min(mihomoEndpointDNSConcurrency, len(hosts))
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for host := range jobs {
					if ctx.Err() != nil {
						continue
					}
					lookupCtx, lookupCancel := context.WithTimeout(ctx, mihomoEndpointDNSTimeout)
					ip := resolveMihomoHostIP(lookupCtx, host)
					lookupCancel()
					resolved <- mihomoEndpointLookup{host: host, ip: ip}
				}
			}()
		}
		go func() {
			defer close(jobs)
			for _, host := range hosts {
				select {
				case jobs <- host:
				case <-ctx.Done():
					return
				}
			}
		}()
		go func() {
			wg.Wait()
			close(resolved)
		}()
		for item := range resolved {
			if item.ip != "" {
				resolvedHosts[item.host] = item.ip
				needed[item.ip] = struct{}{}
			}
		}
	}

	serverIPByResult := make([]string, len(results))
	proxyIPByResult := make([]string, len(results))
	for i := range results {
		if serverHostByResult[i] != "" {
			serverIPByResult[i] = normalizeMihomoPublicIP(serverHostByResult[i])
			if serverIPByResult[i] == "" {
				serverIPByResult[i] = resolvedHosts[normalizeMihomoEndpointHost(serverHostByResult[i])]
			}
		}
		if proxyHostByResult[i] != "" {
			proxyIPByResult[i] = normalizeMihomoPublicIP(proxyHostByResult[i])
			if proxyIPByResult[i] == "" {
				proxyIPByResult[i] = resolvedHosts[normalizeMihomoEndpointHost(proxyHostByResult[i])]
			}
		}
	}

	if len(needed) == 0 {
		return
	}
	addresses := make([]string, 0, len(needed))
	for ip := range needed {
		addresses = append(addresses, ip)
	}
	sort.Strings(addresses)
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[IP 情报] 正在查询 %d 个唯一 Server、ProxyIP、普通出口和 Cloudflare 侧 IP；查询并发 %d；复用已配置的 IP 情报数据源。", len(addresses), min(concurrency, len(addresses)))})

	jobs := make(chan string)
	resultsCh := make(chan mihomoIPLookup, len(addresses))
	workers := min(concurrency, len(addresses))
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					continue
				}
				lookupCtx, lookupCancel := context.WithTimeout(ctx, mihomoIPLookupTimeout)
				info, err := task.GetISPInfoContext(lookupCtx, ip, keys)
				lookupCancel()
				if err != nil || info == nil || !sameMihomoIP(ip, info.IP) {
					resultsCh <- mihomoIPLookup{ip: ip}
					continue
				}
				resultsCh <- mihomoIPLookup{ip: ip, info: info}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, ip := range addresses {
			select {
			case jobs <- ip:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(resultsCh)
	}()

	metadata := make(map[string]*task.ISPInfo, len(addresses))
	processed := 0
	for item := range resultsCh {
		processed++
		if progress != nil {
			progress(processed, len(addresses))
		}
		if mihomoISPInfoHasFields(item.info) {
			metadata[item.ip] = item.info
		}
	}

	updated := 0
	for i := range results {
		result := &results[i]
		if needExitByResult[i] {
			ip := normalizeMihomoPublicIP(result.CFExitIP)
			if info := metadata[ip]; info != nil && applyMihomoExitMetadata(result, ip, info) {
				updated++
			}
		}
		if ip := normalizeMihomoPublicIP(result.NonCFExitIP); ip != "" {
			if info := metadata[ip]; info != nil && applyMihomoNonCFExitMetadata(result, ip, info) {
				updated++
			}
		}
		if info := metadata[serverIPByResult[i]]; info != nil && applyMihomoNetworkType(&result.ServerNetworkType, &result.ServerIPInfoSource, info) {
			updated++
		}
		if info := metadata[proxyIPByResult[i]]; info != nil && applyMihomoProxyIPMetadata(result, proxyIPByResult[i], info) {
			updated++
		}
	}
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[IP 情报] 已补充 %d 个地址的 IP 信息；普通出口、ProxyIP、Server 与 Cloudflare 侧出口分别记录。", len(metadata))})
	if ctx.Err() != nil {
		s.emit("scan:log", ScanLog{Message: "[IP 情报] 查询达到时间限制，已取得的字段保留；未完成的地址显示为未获取，不影响节点检测结论。"})
	}
}

// mihomoMetadataEligibility keeps endpoint intelligence independent from the
// final combined verdict. A successful ProxyIP Trace proves that the tunnel
// reached the Cloudflare edge through the configured Server and ProxyIP, even
// if a later Google 204 check fails. In that case both endpoint addresses and
// the observed exit IP remain eligible for independent IP intelligence.
func mihomoMetadataEligibility(result *MihomoResult) (serverVerified, proxyVerified, exitVerified bool) {
	if result == nil {
		return false, false, false
	}
	traceVerified := result.Checks["liveness"].Status == "available"
	verified := result.TransportStatus == "connected" || traceVerified
	return verified, verified, verified
}

// applyMihomoNonCFExitCloudflareClassification records whether the IP returned
// by a non-Cloudflare echo service belongs to Cloudflare's official ranges.
// This is used only for the compact route-location notation; it does not
// confuse the observed public egress IP with the configured Server/ProxyIP.
func applyMihomoNonCFExitCloudflareClassification(result *MihomoResult) {
	if result == nil {
		return
	}
	known, official := cloudflareip.Check(result.NonCFExitIP)
	result.NonCFExitIPCloudflareKnown = known
	result.NonCFExitIPCloudflareOfficial = known && official
}

func mihomoEndpointHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(raw, "[]")
}

func normalizeMihomoEndpointHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

// mihomoEndpointNeedsDNS distinguishes hostnames from IP literals.
// netip.ParseAddr returns an error for hostnames and nil for valid IP literals.
func mihomoEndpointNeedsDNS(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	_, err := netip.ParseAddr(host)
	return err != nil
}

func resolveMihomoHostIP(ctx context.Context, host string) string {
	host = strings.TrimSpace(host)
	if ip := normalizeMihomoPublicIP(host); ip != "" {
		return ip
	}
	if !mihomoEndpointNeedsDNS(host) {
		return ""
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return ""
	}
	ips := make([]string, 0, len(addresses))
	for _, address := range addresses {
		if ip := normalizeMihomoPublicIP(address.IP.String()); ip != "" {
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		return ""
	}
	sort.Strings(ips)
	return ips[0]
}

func normalizeMihomoPublicIP(raw string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(strings.Trim(raw, "[]")))
	if err != nil || !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || addr.IsMulticast() {
		return ""
	}
	return addr.Unmap().String()
}

func sameMihomoIP(expected, actual string) bool {
	expectedIP := normalizeMihomoPublicIP(expected)
	actualIP := normalizeMihomoPublicIP(actual)
	return expectedIP != "" && actualIP != "" && expectedIP == actualIP
}

func mihomoISPInfoHasFields(info *task.ISPInfo) bool {
	return info != nil && (info.Country != "" || info.CountryCode != "" || info.Org != "" || info.ASN != "" || info.Type != "" || info.Details != "")
}

func applyMihomoExitMetadata(result *MihomoResult, expectedIP string, info *task.ISPInfo) bool {
	if result == nil || info == nil || !sameMihomoIP(expectedIP, info.IP) {
		return false
	}
	changed := false
	set := func(dst *string, value string) {
		value = strings.TrimSpace(value)
		if *dst == "" && value != "" {
			*dst = value
			changed = true
		}
	}
	set(&result.CFExitCountry, info.Country)
	set(&result.CFExitCountryCode, info.CountryCode)
	set(&result.CFExitOrg, info.Org)
	set(&result.CFExitASN, info.ASN)
	set(&result.CFExitNetworkType, proxyIPNetworkTypeLabel(info))
	set(&result.CFExitIPInfoSource, info.Source)
	return changed
}

func applyMihomoNonCFExitMetadata(result *MihomoResult, expectedIP string, info *task.ISPInfo) bool {
	if result == nil || info == nil || !sameMihomoIP(expectedIP, info.IP) {
		return false
	}
	changed := false
	set := func(dst *string, value string) {
		value = strings.TrimSpace(value)
		if *dst == "" && value != "" {
			*dst = value
			changed = true
		}
	}
	set(&result.NonCFExitCountry, info.Country)
	set(&result.NonCFExitCountryCode, info.CountryCode)
	set(&result.NonCFExitOrg, info.Org)
	set(&result.NonCFExitASN, info.ASN)
	set(&result.NonCFExitNetworkType, proxyIPNetworkTypeLabel(info))
	set(&result.NonCFExitIPInfoSource, info.Source)
	return changed
}

func applyMihomoProxyIPMetadata(result *MihomoResult, expectedIP string, info *task.ISPInfo) bool {
	if result == nil || info == nil || !sameMihomoIP(expectedIP, info.IP) {
		return false
	}
	changed := false
	set := func(dst *string, value string) {
		value = strings.TrimSpace(value)
		if *dst == "" && value != "" {
			*dst = value
			changed = true
		}
	}
	set(&result.ProxyIPCountry, info.Country)
	set(&result.ProxyIPCountryCode, info.CountryCode)
	set(&result.ProxyIPNetworkType, proxyIPNetworkTypeLabel(info))
	set(&result.ProxyIPInfoSource, info.Source)
	return changed
}

func applyMihomoNetworkType(networkType, source *string, info *task.ISPInfo) bool {
	if networkType == nil || source == nil || info == nil {
		return false
	}
	changed := false
	if *networkType == "" {
		if value := strings.TrimSpace(proxyIPNetworkTypeLabel(info)); value != "" {
			*networkType = value
			changed = true
		}
	}
	if *source == "" && strings.TrimSpace(info.Source) != "" {
		*source = strings.TrimSpace(info.Source)
		changed = true
	}
	return changed
}
