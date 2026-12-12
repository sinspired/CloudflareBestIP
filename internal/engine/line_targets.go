package engine

import (
	"fmt"
	"net"
	"strings"
)

// lineTestTarget is a fixed public route destination used to characterize a
// network path. It is deliberately separate from ipLibrary: a Looking Glass
// or VPS test destination is not automatically a Cloudflare server candidate
// or a working EdgeTunnel ProxyIP.
type lineTestTarget struct {
	ID           string
	Name         string
	IP           string
	Provider     string
	Tags         []string
	Location     string
	Datacenter   string
	LookingGlass string
	SourceID     string
	Source       string
}

// lineTestJob is the immutable target payload selected for a future route
// probe. The route-probe executor is intentionally separate from CDN and
// ProxyIP candidate scanning.
type lineTestJob struct {
	Target lineTestTarget
}

// Targets below are pinned public addresses observed in their respective
// provider/looking-glass references. Their labels describe the advertised
// provider or network context, not a guarantee about the route taken from the
// user's current network.
var lineTestTargets = []lineTestTarget{
	{
		ID: "bwg-hk-cn2-gia", Name: "BandwagonHost HKHK_8", IP: "93.179.124.115",
		Provider: "vpslog/looking-glass-list", Tags: []string{"CN2 GIA", "搬瓦工"},
	},
	{
		ID: "bwg-lax-cn2-gia", Name: "BandwagonHost USCA_9 / DC9", IP: "65.49.131.102",
		Provider: "vpslog/looking-glass-list", Tags: []string{"CN2 GIA", "搬瓦工"},
	},
	{
		ID: "dmit-lax-pro", Name: "DMIT LAX Pro", IP: "154.17.30.96",
		Provider: "vpslog/looking-glass-list", Tags: []string{"DMIT"},
	},
	{
		ID: "dedi-one-cmin2-cuii", Name: "DediOne CMIN2 + CUII", IP: "188.255.157.1",
		Provider: "DediOne", Tags: []string{"CMIN2", "AS9929"},
	},
	{
		ID: "hkix-as10099-peer", Name: "HKIX AS10099 peer", IP: "123.255.90.243",
		Provider: "HKIX / IPIP.NET", Tags: []string{"AS10099"},
	},
}

func buildLineTestJobs(ids []string) ([]lineTestJob, error) {
	return buildLineTestJobsFromTargets(lineTestTargets, ids)
}

// buildLineTestJobsFromTargets is shared by the pinned targets and dynamically
// loaded sources such as vpslog. Metadata-only records remain visible in the
// target catalog but cannot become traceroute jobs until they have an IP.
func buildLineTestJobsFromTargets(targets []lineTestTarget, ids []string) ([]lineTestJob, error) {
	if len(ids) == 0 {
		return nil, fmt.Errorf("至少选择一个线路测试目标")
	}

	byID := make(map[string]lineTestTarget, len(targets))
	for _, target := range targets {
		if strings.TrimSpace(target.ID) != "" {
			byID[target.ID] = target
		}
	}

	jobs := make([]lineTestJob, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, rawID := range ids {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		if _, exists := seen[id]; exists {
			continue
		}
		target, exists := byID[id]
		if !exists {
			return nil, fmt.Errorf("未知的线路测试目标: %s", id)
		}
		if net.ParseIP(target.IP) == nil {
			return nil, fmt.Errorf("线路测试目标 %s 没有有效 IP，不能创建 traceroute 任务", id)
		}
		seen[id] = struct{}{}
		jobs = append(jobs, lineTestJob{Target: target})
	}
	if len(jobs) == 0 {
		return nil, fmt.Errorf("至少选择一个有效的线路测试目标")
	}
	return jobs, nil
}
