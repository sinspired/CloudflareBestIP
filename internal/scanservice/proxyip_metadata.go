package scanservice

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/edgetunnel"
	"github.com/sinspired/CloudflareBestIP/internal/engine"
	"github.com/sinspired/CloudflareBestIP/task"
)

type proxyIPExitProbe struct {
	Exit map[string]json.RawMessage `json:"exit"`
}

// enrichProxyIPMetadata supplements relay network type and relay/exit ASN/organization data using
// the same keyed + no-key providers used by the CDN scan. Metadata never
// changes the ProxyIP validity verdict.
func (s *ScanService) enrichProxyIPMetadata(
	parent context.Context,
	results []edgetunnel.ProxyCheckResult,
	keys task.ISPAPIKeys,
	concurrency int,
) {
	needed := make(map[string]struct{})
	for i := range results {
		result := &results[i]
		if result.Skipped {
			continue
		}

		// Relay ownership is useful even for a failed or untested candidate.
		// It is display metadata only and never changes the validity verdict.
		if proxyIPNeedsRelayMetadata(result) {
			if ip := proxyIPCandidateAddress(result.Candidate); ip != "" {
				needed[ip] = struct{}{}
			}
		}

		// Exit metadata exists only when at least one probe succeeded.
		if !result.Success || result.RuntimeError != "" {
			continue
		}
		for _, exitIP := range proxyIPExitAddresses(result.ProbeResults) {
			if exitIP != "" && proxyIPExitNeedsMetadata(result.ProbeResults, exitIP) {
				needed[exitIP] = struct{}{}
			}
		}
	}
	if len(needed) == 0 || parent == nil || parent.Err() != nil {
		return
	}

	addresses := make([]string, 0, len(needed))
	for ip := range needed {
		addresses = append(addresses, ip)
	}
	ctx, cancel := context.WithTimeout(parent, 25*time.Second)
	defer cancel()

	type lookupResult struct {
		ip   string
		info *task.ISPInfo
	}
	jobs := make(chan string)
	resultsCh := make(chan lookupResult, len(addresses))
	if concurrency <= 0 {
		concurrency = engine.DefaultIPInfoConcurrency
	}
	workers := min(engine.MaxIPInfoConcurrency, min(concurrency, len(addresses)))
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[ProxyIP IP 信息] 正在补充 %d 个中转 / 出口 IP 的网络类型、ASN、网络组织和位置；查询并发 %d；优先复用 CDN Tab 的配置接口，无 Key 时使用免费接口。", len(addresses), workers)})
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					continue
				}
				lookupCtx, lookupCancel := context.WithTimeout(ctx, 20*time.Second)
				info, err := task.GetISPInfoContext(lookupCtx, ip, keys)
				lookupCancel()
				if err == nil && info != nil && proxyIPSameAddress(ip, info.IP) {
					resultsCh <- lookupResult{ip: ip, info: info}
				} else {
					resultsCh <- lookupResult{ip: ip}
				}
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
	for item := range resultsCh {
		if proxyIPMetadataHasFields(item.info) {
			metadata[item.ip] = item.info
		}
	}

	for i := range results {
		result := &results[i]
		if result.Skipped {
			continue
		}
		candidateIP := proxyIPCandidateAddress(result.Candidate)
		if info := metadata[candidateIP]; info != nil {
			if result.CandidateASN == "" && info.ASN != "" {
				result.CandidateASN = info.ASN
			}
			if result.CandidateOrg == "" && info.Org != "" {
				result.CandidateOrg = info.Org
			}
			if result.CandidateNetworkType == "" {
				result.CandidateNetworkType = proxyIPNetworkTypeLabel(info)
			}
		}
		if !result.Success || result.RuntimeError != "" || len(result.ProbeResults) == 0 {
			continue
		}
		var probes map[string]proxyIPExitProbe
		if err := json.Unmarshal(result.ProbeResults, &probes); err != nil {
			continue
		}
		changed := false
		for _, probe := range probes {
			if len(probe.Exit) == 0 {
				continue
			}
			exitIP := rawJSONString(probe.Exit["ip"])
			info := metadata[proxyIPCandidateAddress(exitIP)]
			if info == nil {
				continue
			}
			changed = fillProxyIPExitField(probe.Exit, "asn", info.ASN) || changed
			changed = fillProxyIPExitField(probe.Exit, "asOrganization", info.Org) || changed
			country := info.Country
			if country == "" {
				country = info.CountryCode
			}
			changed = fillProxyIPExitField(probe.Exit, "country", country) || changed
			changed = fillProxyIPExitField(probe.Exit, "countryCode", info.CountryCode) || changed
			changed = fillProxyIPExitField(probe.Exit, "ipInfoSource", info.Source) || changed
		}
		if changed {
			if encoded, err := json.Marshal(probes); err == nil {
				result.ProbeResults = encoded
			}
		}
	}

	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[ProxyIP IP 信息] 已取得 %d/%d 个 IP 的网络信息；补充了中转网络类型、ASN、组织和国家字段（仅用于展示，不改变检测结论）。", len(metadata), len(addresses))})
}

func proxyIPMetadataHasFields(info *task.ISPInfo) bool {
	return info != nil && (info.Type != "" || info.Details != "" || info.Org != "" || info.ASN != "" || info.Country != "" || info.CountryCode != "")
}

func proxyIPNeedsRelayMetadata(result *edgetunnel.ProxyCheckResult) bool {
	if result == nil {
		return false
	}
	return strings.TrimSpace(result.CandidateASN) == "" ||
		strings.TrimSpace(result.CandidateOrg) == "" ||
		strings.TrimSpace(result.CandidateNetworkType) == ""
}

func proxyIPNetworkTypeLabel(info *task.ISPInfo) string {
	if info == nil {
		return ""
	}
	if details := strings.TrimSpace(info.Details); details != "" {
		return details
	}
	switch strings.ToLower(strings.TrimSpace(info.Type)) {
	case "residential":
		return "住宅"
	case "hosting", "datacenter":
		return "机房"
	case "mobile":
		return "移动"
	case "business":
		return "商宽"
	case "vpn":
		return "VPN 出口"
	case "proxy":
		return "公开代理"
	case "tor":
		return "Tor 出口"
	case "satellite":
		return "卫星网络"
	case "anycast":
		return "任播网络"
	case "unknown":
		return "未知"
	default:
		return ""
	}
}

func proxyIPCandidateAddress(candidate string) string {
	candidate = strings.TrimSpace(candidate)
	if host, _, err := net.SplitHostPort(candidate); err == nil {
		candidate = host
	} else {
		candidate = strings.Trim(candidate, "[]")
	}
	addr, err := netip.ParseAddr(candidate)
	if err != nil || !addr.IsValid() {
		return ""
	}
	return addr.Unmap().String()
}

func proxyIPSameAddress(expected, actual string) bool {
	if strings.TrimSpace(actual) == "" {
		return true
	}
	return proxyIPCandidateAddress(expected) == proxyIPCandidateAddress(actual)
}

func proxyIPExitAddresses(raw json.RawMessage) []string {
	var probes map[string]proxyIPExitProbe
	if len(raw) == 0 || json.Unmarshal(raw, &probes) != nil {
		return nil
	}
	values := make([]string, 0, len(probes))
	for _, probe := range probes {
		if ip := proxyIPCandidateAddress(rawJSONString(probe.Exit["ip"])); ip != "" {
			values = append(values, ip)
		}
	}
	return values
}

func proxyIPExitNeedsMetadata(raw json.RawMessage, ip string) bool {
	var probes map[string]proxyIPExitProbe
	if json.Unmarshal(raw, &probes) != nil {
		return false
	}
	for _, probe := range probes {
		if proxyIPCandidateAddress(rawJSONString(probe.Exit["ip"])) != ip {
			continue
		}
		if rawJSONString(probe.Exit["asn"]) == "" || rawJSONString(probe.Exit["asOrganization"]) == "" || rawJSONString(probe.Exit["country"]) == "" || rawJSONString(probe.Exit["countryCode"]) == "" {
			return true
		}
	}
	return false
}

func rawJSONString(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var value string
	if json.Unmarshal(raw, &value) == nil {
		return strings.TrimSpace(value)
	}
	return strings.TrimSpace(strings.Trim(string(raw), `"`))
}

func fillProxyIPExitField(fields map[string]json.RawMessage, key, value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || rawJSONString(fields[key]) != "" {
		return false
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return false
	}
	fields[key] = encoded
	return true
}
