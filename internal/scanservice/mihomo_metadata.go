// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sinspired/CloudflareBestIP/task"
)

const (
	mihomoIPInfoConcurrency = 6
	mihomoIPInfoTimeout     = 25 * time.Second
	mihomoIPLookupTimeout   = 24 * time.Second
)

type mihomoIPLookup struct {
	ip   string
	info *task.ISPInfo
}

// enrichMihomoExitMetadata reuses the exact IP intelligence providers and API
// keys used by the CDN and ProxyIP scans. The result is display-only: it never
// changes liveness, unlock or ProxyIP validity decisions.
func (s *ScanService) enrichMihomoExitMetadata(parent context.Context, results []MihomoResult, keys task.ISPAPIKeys) {
	s.enrichMihomoExitMetadataWithProgress(parent, results, keys, nil)
}

func (s *ScanService) enrichMihomoExitMetadataWithProgress(parent context.Context, results []MihomoResult, keys task.ISPAPIKeys, progress func(done, total int)) {
	needed := make(map[string]struct{})
	for i := range results {
		result := &results[i]
		if result.TransportStatus != "connected" {
			continue
		}
		ip := normalizeMihomoPublicIP(result.CFExitIP)
		if ip == "" {
			continue
		}
		if result.CFExitCountry != "" && result.CFExitOrg != "" && result.CFExitASN != "" && result.CFExitNetworkType != "" {
			continue
		}
		needed[ip] = struct{}{}
	}
	if len(needed) == 0 || parent == nil || parent.Err() != nil {
		return
	}

	addresses := make([]string, 0, len(needed))
	for ip := range needed {
		addresses = append(addresses, ip)
	}
	sort.Strings(addresses)
	ctx, cancel := context.WithTimeout(parent, mihomoIPInfoTimeout)
	defer cancel()

	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[出口 IP 情报] 正在查询 %d 个唯一出口 IP；复用 CDN / ProxyIP 的免费数据源和已配置 API Key，不影响节点检测结论。", len(addresses))})

	jobs := make(chan string)
	resultsCh := make(chan mihomoIPLookup, len(addresses))
	workers := min(mihomoIPInfoConcurrency, len(addresses))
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
		ip := normalizeMihomoPublicIP(result.CFExitIP)
		if info := metadata[ip]; info != nil && applyMihomoExitMetadata(result, ip, info) {
			updated++
		}
	}
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[出口 IP 情报] 已补充 %d/%d 个出口地址；包括国家、网络类型、ASN 和网络组织。", len(metadata), len(addresses))})
	if ctx.Err() != nil {
		s.emit("scan:log", ScanLog{Message: "[出口 IP 情报] 查询达到时间限制，已取得的字段保留；未完成的地址显示为未获取，不影响节点检测结论。"})
	}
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
