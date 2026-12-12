package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/cloudflareip"
	"github.com/sinspired/CloudflareBestIP/task"
)

// communityASNFilterStats reports local-only source and origin-ASN filtering.
type communityASNFilterStats struct {
	Sources            int
	UniqueIPs          int
	CloudflareOfficial int
	TargetMatches      int
	OtherOrUnknown     int
}

type communityASNCandidate struct {
	job probeJob
}

const communityASNPrefilterPerSourceLimit = 100000

// prepareCommunityCandidateCaches makes every registered community CDN list
// available for the following local ASN filter. Fresh caches are reused; only
// missing/expired source files are downloaded. Up to four metadata downloads
// run concurrently and individual source failures do not block other sources.
func prepareCommunityCandidateCaches() {
	libraries := make([]ipLibrary, 0)
	for _, library := range ipLibs {
		if library.Category == "community-cdn" && librarySupportsMode(library, "cdn") {
			libraries = append(libraries, library)
		}
	}
	if len(libraries) == 0 {
		return
	}
	printf("准备社区候选 ASN 预筛池：检查 %d 个社区来源缓存（新鲜缓存直接复用，最多 4 个来源并发更新）。\n", len(libraries))
	semaphore := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, library := range libraries {
		library := library
		wg.Add(1)
		go func() {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()
			if err := checkIPLib(library); err != nil {
				printf("社区候选源 %s 暂不可用，跳过本来源 ASN 预筛：%v\n", library.Label, err)
			}
		}()
	}
	wg.Wait()
}

// loadCommunityCandidatesByOriginASN scans the community CDN lists cached in
// data/ip-lists. It performs no network I/O; a 64-worker pool does in-memory
// longest-prefix lookups against the local BGP index. Returned candidates are
// IPs originated by targetASN, not IPs whose route merely traverses it.
func loadCommunityCandidatesByOriginASN(targetASN, dataDir string) ([]probeJob, communityASNFilterStats) {
	targetASN = strings.ToUpper(strings.TrimSpace(targetASN))
	stats := communityASNFilterStats{}
	if targetASN != "AS4809" && targetASN != "AS58807" {
		return nil, stats
	}
	if !premiumBGPOriginCachesReady(dataDir) {
		printf("社区优选 IP 本地 ASN 快速预筛：AS4809 与 AS58807 两份版本有效的 BGP 前缀缓存必须同时可用，才能排除 MOAS 歧义；本轮跳过起源 ASN 补充筛选。\n")
		return nil, stats
	}
	index, prefixCount := loadLineTraceASNPrefixIndex(dataDir)
	if prefixCount == 0 {
		printf("社区优选 IP 本地 ASN 快速预筛：没有可用的 BGP 前缀缓存；本轮不联网刷新，也不猜测 ASN。请先更新对应的 %s CIDR 地址库。\n", targetASN)
		return nil, stats
	}

	// Scan a much larger local candidate slice than the eventual CDN scan
	// budget. The user asked to classify community IPs first; MaxCandidates
	// limits the final network scan, not this in-memory ASN lookup. Keep a
	// generous per-source ceiling to bound memory for unusually large feeds.
	perSourceLimit := communityASNPrefilterPerSourceLimit
	printf("社区候选本地 ASN 预筛读取上限：每个来源最多 %d 个 IP；最终 TCP/HTTP 扫描仍受全局 %d 个候选上限控制。\n", perSourceLimit, config.MaxCandidates)
	candidates := make([]communityASNCandidate, 0)
	seenEndpoints := make(map[IPPort]struct{})
	seenIPs := make(map[string]struct{})
	for _, library := range ipLibs {
		if library.Category != "community-cdn" || !librarySupportsMode(library, "cdn") {
			continue
		}
		path := dataPathUnder(dataDir, library.Name)
		info, err := os.Stat(path)
		if err != nil || info.IsDir() || info.Size() == 0 {
			continue
		}
		age := time.Since(info.ModTime())
		// This is a local candidate-harvesting pass, not a freshness gate.
		// Keep recently cached lists even after their download TTL has elapsed;
		// the normal TCP/HTTP scanner will decide whether each IP is still live.
		if age < 0 || age > 7*24*time.Hour {
			continue
		}
		var jobs []probeJob
		if strings.EqualFold(filepath.Ext(path), ".zip") {
			name := "ip_community_" + strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)) + "_unpacked.txt"
			infos, unzipErr := task.UnZip2txtFile(path, dataPathUnder(dataDir, name))
			if unzipErr != nil {
				continue
			}
			if len(infos) > 0 {
				jobs, err = parseASNFilesWithLimit(infos, perSourceLimit)
			} else {
				jobs, err = loadProbeJobsWithLimit(dataPathUnder(dataDir, name), effectiveTLS(library.Name, config.EnableTLS), perSourceLimit)
			}
		} else {
			jobs, err = loadProbeJobsWithLimit(path, effectiveTLS(library.Name, config.EnableTLS), perSourceLimit)
		}
		if err != nil {
			continue
		}
		addedSource := 0
		for _, job := range jobs {
			if _, exists := seenEndpoints[job.IPPort]; exists {
				continue
			}
			seenEndpoints[job.IPPort] = struct{}{}
			seenIPs[job.IP] = struct{}{}
			candidates = append(candidates, communityASNCandidate{job: job})
			addedSource++
		}
		if addedSource > 0 {
			stats.Sources++
		}
	}
	stats.UniqueIPs = len(seenIPs)
	if len(candidates) == 0 {
		return nil, stats
	}

	type classified struct {
		matched  bool
		official bool
	}
	uniqueIPs := make([]string, 0, len(seenIPs))
	for ip := range seenIPs {
		uniqueIPs = append(uniqueIPs, ip)
	}
	classifiedItems := make([]classified, len(uniqueIPs))
	jobs := make(chan int)
	workers := 64
	if len(uniqueIPs) < workers {
		workers = len(uniqueIPs)
	}
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				ip := uniqueIPs[i]
				_, official := cloudflareip.Check(ip)
				asnInfo, matched := matchLineTraceASNPrefix(ip, index)
				classifiedItems[i] = classified{
					matched:  matched && asnInfo.ASN == targetASN,
					official: official,
				}
			}
		}()
	}
	for i := range uniqueIPs {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	classByIP := make(map[string]classified, len(uniqueIPs))
	for index, ip := range uniqueIPs {
		item := classifiedItems[index]
		classByIP[ip] = item
		if item.official {
			stats.CloudflareOfficial++
		} else if item.matched {
			stats.TargetMatches++
		} else {
			stats.OtherOrUnknown++
		}
	}

	result := make([]probeJob, 0)
	for _, candidate := range candidates {
		item := classByIP[candidate.job.IP]
		if item.matched && !item.official {
			result = append(result, candidate.job)
		}
	}
	if len(result) > 0 {
		rememberCandidateASN(result, targetASN, "本地 BGP 最长前缀命中", fmt.Sprintf("社区来源 %d 个；本机缓存目标 ASN %s 起源前缀匹配", stats.Sources, targetASN))
	}
	return result, stats
}
