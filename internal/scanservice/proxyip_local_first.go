// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/edgetunnel"
	"github.com/sinspired/CloudflareBestIP/internal/engine"
	"github.com/sinspired/CloudflareBestIP/task"
)

const (
	defaultProxyIPLocalConcurrency = 128 // candidate workers; the second stage launches two family probes per candidate
	maxProxyIPLocalConcurrency     = 512
	proxyIPLocalTimeout            = 10 * time.Second
	proxyIPLocalResolveTimeout     = 3 * time.Second
)

type localProxyIPWorkResult struct {
	candidate string
	result    edgetunnel.LocalProxyIPResult
	err       error
}

type localWorkerExit struct {
	IP             string `json:"ip"`
	IPType         string `json:"ipType,omitempty"`
	Colo           string `json:"colo,omitempty"`
	ASN            string `json:"asn,omitempty"`
	ASOrganization string `json:"asOrganization,omitempty"`
	Country        string `json:"country,omitempty"`
	City           string `json:"city,omitempty"`
}

type localWorkerProbe struct {
	Stage      string           `json:"stage"`
	ConnectMS  *float64         `json:"connect_ms"`
	TLSMS      *float64         `json:"tls_ms"`
	HTTPMS     *float64         `json:"http_ms"`
	StatusCode *int             `json:"status_code"`
	OK         bool             `json:"ok"`
	Error      string           `json:"error,omitempty"`
	Target     string           `json:"target,omitempty"`
	Exit       *localWorkerExit `json:"exit,omitempty"`
}

type localProxyIPTraceWorkResult struct {
	candidate string
	trace     proxyIPCloudflareTrace
	checked   bool
	err       error
}

// runProxyIPLocalFirstFlow first probes each candidate directly from the local
// network with Cloudflare Trace. Candidates not confirmed by Trace then use
// the Worker-compatible IPv4/IPv6 probes. Only locally unconfirmed candidates
// reach the configured online checker.
func countProxyIPDualStackResults(results []edgetunnel.ProxyCheckResult) int {
	count := 0
	for _, result := range results {
		if result.Success && result.DualStack {
			count++
		}
	}
	return count
}

func (s *ScanService) runProxyIPLocalFirstFlow(
	ctx context.Context,
	inputs []string,
	checker edgetunnel.ProxyIPChecker,
	traceConfirmedCandidates map[string]string,
	localConcurrency int,
	ipInfoConcurrency int,
	localProbesAllowed *bool, localProbePreflightDone *bool,
	summary *ProxyIPTaskSummary,
) {
	if summary == nil {
		return
	}
	if localConcurrency <= 0 {
		localConcurrency = defaultProxyIPLocalConcurrency
	}
	localConcurrency = min(maxProxyIPLocalConcurrency, localConcurrency)

	localCandidates, unresolvedInputs, err := s.expandProxyIPLocalInputs(ctx, inputs)
	if err != nil {
		summary.ServiceError = err.Error()
		s.emit("scan:error", ScanError{Message: err.Error()})
		return
	}
	if ctx.Err() != nil {
		return
	}
	if len(localCandidates)+len(unresolvedInputs) == 0 {
		summary.Total = 0
		summary.ServiceError = "没有可检测的候选地址"
		s.emit("scan:error", ScanError{Message: summary.ServiceError})
		return
	}

	allowed := true
	if localProbesAllowed != nil {
		preflightErr := s.waitForMobileNetworkPreflight(ctx, "proxyip", false, false)
		if localProbePreflightDone != nil {
			*localProbePreflightDone = true
		}
		if preflightErr != nil {
			allowed = false
			if errors.Is(preflightErr, engine.ErrPreProbeDeclined) {
				s.emit("scan:log", ScanLog{Message: "已跳过本地 ProxyIP 探测；全部候选改由在线 API 兜底。"})
			} else if ctx.Err() == nil {
				s.emit("scan:log", ScanLog{Message: "本地 ProxyIP 检测未启动，将使用在线 API 兜底：" + preflightErr.Error()})
			}
		}
		*localProbesAllowed = allowed
	}

	// Cloudflare's own CDN IPs are not third-party ProxyIP relays. Exclude
	// these before either the local probes or the online fallback.
	candidates := make([]string, 0, len(localCandidates))
	seen := make(map[string]struct{}, len(localCandidates))
	for _, candidate := range localCandidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		key := proxyIPCandidateKey(candidate)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		if edgetunnel.IsCloudflareOfficialCandidate(candidate) {
			result := edgetunnel.ProxyCheckResult{
				Candidate: candidate, Skipped: true, ProbeSource: "skipped",
				SkipReason: "Cloudflare 官方网段不是第三方 ProxyIP 中转地址，已跳过检测",
			}
			edgetunnel.ClassifyProxyIPResult(&result)
			summary.Results = append(summary.Results, result)
			summary.Skipped++
			continue
		}
		candidates = append(candidates, candidate)
	}

	localResults := make(map[string]edgetunnel.ProxyCheckResult, len(candidates))
	localErrors := make(map[string]string, len(candidates))
	fallback := make([]string, 0, len(candidates)+len(unresolvedInputs))
	if allowed && len(candidates) > 0 {
		started := time.Now()
		var progressMu sync.Mutex
		lastProgress := 0
		traceFallback := make([]string, 0, len(candidates))
		traceErrors := make(map[string]string, len(candidates))
		traceSuccess := 0
		traceReused := 0
		traceChecked := 0
		// Count second-stage successes in the enclosing scope because the final
		// summary also reports this value after the stage-specific branch ends.
		probeSuccess := 0

		// The CDN tab has already tested its successful candidates with this
		// exact Cloudflare Trace target. Reuse that positive evidence instead of
		// opening the same connection again during the optional ProxyIP check.
		confirmed := normalizeTraceConfirmedCandidates(traceConfirmedCandidates)
		traceCandidates := make([]string, 0, len(candidates))
		for _, candidate := range candidates {
			key := proxyIPCandidateKey(candidate)
			if colo, ok := confirmed[key]; ok {
				result := localCDNScanResultToProxyCheckResult(candidate, colo)
				edgetunnel.ClassifyProxyIPResult(&result)
				localResults[key] = result
				summary.Results = append(summary.Results, result)
				summary.Success++
				traceReused++
				traceChecked++
				continue
			}
			traceCandidates = append(traceCandidates, candidate)
		}
		if traceReused > 0 {
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[本地 Cloudflare 连通检测] 复用 CDN 扫描结果 %d 个，跳过重复连接。", traceReused)})
		}
		if len(traceCandidates) > 0 {
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf(
				"[本地 Trace] 检测 %d 个候选；并发 %d；TCP/TLS/HTTP 各阶段超时 %s；直接连接候选地址。",
				len(traceCandidates), min(localConcurrency, len(traceCandidates)), proxyIPCDNTimeout,
			)})
			traceSuccessBase := summary.Success
			traceDualStackBase := countProxyIPDualStackResults(summary.Results)
			s.emit("scan:progress", ScanProgress{
				Phase: "proxyip-local", Done: 0, Total: len(traceCandidates),
				Alive: traceSuccessBase, Qualified: traceDualStackBase,
				Message: fmt.Sprintf("本地 Trace 0/%d", len(traceCandidates)),
			})
			traceRecords := runLocalProxyIPTraceChecks(ctx, traceCandidates, localConcurrency, func(done, total, succeeded int) {
				progressMu.Lock()
				defer progressMu.Unlock()
				if done == total || done-lastProgress >= max(1, total/20) {
					lastProgress = done
					s.emit("scan:progress", ScanProgress{
						Phase: "proxyip-local", Done: done, Total: total,
						Alive: traceSuccessBase + succeeded, Qualified: traceDualStackBase,
						Message: fmt.Sprintf("本地 Trace %d/%d", done, total),
					})
				}
			})
			for _, record := range traceRecords {
				if !record.checked {
					continue
				}
				traceChecked++
				key := proxyIPCandidateKey(record.candidate)
				if record.err != nil {
					traceErrors[key] = record.err.Error()
					traceFallback = append(traceFallback, record.candidate)
					continue
				}
				result := localTraceResultToProxyCheckResult(record.candidate, record.trace)
				edgetunnel.ClassifyProxyIPResult(&result)
				localResults[key] = result
				traceSuccess++
				summary.Success++
				summary.Results = append(summary.Results, result)
			}
		}
		summary.CDNChecked += traceChecked
		summary.CDNReachable += traceSuccess + traceReused
		traceErrorList := make([]string, 0, len(traceErrors))
		for _, message := range traceErrors {
			traceErrorList = append(traceErrorList, message)
		}
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf(
			"[本地 Cloudflare 连通检测] 完成：确认可用 %d；复用 CDN 结果 %d；本机 Trace 新确认 %d；未确认 %d；失败概况：%s；耗时 %s。",
			traceSuccess+traceReused, traceReused, traceSuccess, len(traceFallback), summarizeProxyIPErrorStrings(traceErrorList), time.Since(started).Round(time.Millisecond),
		)})
		if len(traceFallback) > 0 && ctx.Err() == nil {
			lastProgress = 0
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf(
				"[本地 IPv4/IPv6 探针] Trace 未确认的 %d 个候选进入复核；候选并发 %d（最多 %d 路连接）；每阶段超时 %s。",
				len(traceFallback), min(localConcurrency, len(traceFallback)), 2*min(localConcurrency, len(traceFallback)), proxyIPLocalTimeout,
			)})
			probeSuccessBase := summary.Success
			probeDualStackBase := countProxyIPDualStackResults(summary.Results)
			s.emit("scan:progress", ScanProgress{
				Phase: "proxyip-local", Done: 0, Total: len(traceFallback),
				Alive: probeSuccessBase, Qualified: probeDualStackBase,
				Message: fmt.Sprintf("IPv4/IPv6 复核 0/%d", len(traceFallback)),
			})
			probeRecords := runLocalProxyIPChecks(ctx, traceFallback, localConcurrency, func(done, total, succeeded, dualStack int) {
				progressMu.Lock()
				defer progressMu.Unlock()
				if done == total || done-lastProgress >= max(1, total/20) {
					lastProgress = done
					s.emit("scan:progress", ScanProgress{
						Phase: "proxyip-local", Done: done, Total: total,
						Alive: probeSuccessBase + succeeded, Qualified: probeDualStackBase + dualStack,
						Message: fmt.Sprintf("IPv4/IPv6 复核 %d/%d", done, total),
					})
				}
			})
			probeErrors := make([]string, 0, len(probeRecords))
			for _, record := range probeRecords {
				key := proxyIPCandidateKey(record.candidate)
				localResult := localResultToProxyCheckResult(record.candidate, record.result)
				if traceErr := traceErrors[key]; traceErr != "" {
					localResult.CloudflareCDNChecked = true
					localResult.CloudflareCDNOK = false
					localResult.CloudflareCDNColo = ""
					localResult.Message = "Cloudflare Trace 未确认；IPv4/IPv6 探针" + map[bool]string{true: "通过", false: "未通过"}[record.result.Success]
				}
				edgetunnel.ClassifyProxyIPResult(&localResult)
				localResults[key] = localResult
				probeFailureCount := 0
				for _, family := range []string{"ipv4", "ipv6"} {
					if probe, ok := record.result.ProbeResults[family]; ok && !probe.OK && probe.Error != "" {
						probeErrors = append(probeErrors, displayLocalProbeError(probe.Error))
						probeFailureCount++
					}
				}
				if probeFailureCount == 0 && record.err != nil {
					probeErrors = append(probeErrors, displayLocalProbeError(record.err.Error()))
				}
				if record.result.Success {
					probeSuccess++
					summary.Success++
					summary.Results = append(summary.Results, localResult)
				} else {
					fallback = append(fallback, record.candidate)
					message := strings.TrimSpace(traceErrors[key])
					if record.err != nil {
						if message != "" {
							message += "; "
						}
						message += displayLocalProbeError(record.err.Error())
					} else if len(record.result.ProbeResults) > 0 {
						message += "; " + localProbeFailureMessage(record.result)
					}
					localErrors[key] = strings.Trim(message, "; ")
				}
			}
			summary.LocalChecked = traceChecked + len(probeRecords)
			summary.LocalSuccess = traceReused + traceSuccess + probeSuccess
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf(
				"[本地 IPv4/IPv6 探针] 完成：新增可用 %d/%d；剩余在线兜底 %d；失败概况：%s。",
				probeSuccess, len(probeRecords), len(fallback), summarizeProxyIPErrorStrings(probeErrors),
			)})
		} else {
			for _, candidate := range traceFallback {
				fallback = append(fallback, candidate)
				key := proxyIPCandidateKey(candidate)
				localErrors[key] = traceErrors[key]
			}
			summary.LocalChecked = traceChecked
			summary.LocalSuccess = traceReused + traceSuccess
		}
		if summary.LocalChecked < len(candidates) {
			// A cancelled trace batch leaves unstarted candidates unknown; do not
			// convert them into failures or submit them after task cancellation.
			if ctx.Err() == nil {
				summary.LocalChecked = len(candidates)
			}
		}
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf(
			"[ProxyIP 本地检测汇总] 已确认可用 %d/%d；复用 CDN 结果 %d；本机 Trace 新确认 %d；IPv4/IPv6 补充通过 %d；仍需在线兜底 %d。",
			summary.LocalSuccess, summary.LocalChecked, traceReused, traceSuccess, probeSuccess, len(fallback),
		)})
	} else {
		fallback = append(fallback, candidates...)
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[ProxyIP 本地检测] 未执行；%d 个已解析候选等待在线 API。", len(candidates))})
	}

	fallback = append(fallback, unresolvedInputs...)

	// Local successes were appended as each stage completed. Failed local
	// probes are not invalid verdicts: they may still be reachable from a
	// different network and are therefore eligible for online fallback.

	if len(fallback) > 0 && ctx.Err() == nil {
		s.runProxyIPOnlineFallback(ctx, checker, fallback, localResults, localErrors, summary)
	}

	if ctx.Err() == nil {
		settings := s.GetDefaults()
		s.enrichProxyIPMetadata(ctx, summary.Results, task.ISPAPIKeys{
			IPAPI: settings.IPInfoAPIKey, ProxyCheck: settings.IPInfoAPIKeyProxyCheck,
			IPLocate: settings.IPInfoAPIKeyIPLocate, IPData: settings.IPInfoAPIKeyIPData,
		}, ipInfoConcurrency)
	}
	if summary.Provider == "" {
		summary.Provider = "local-go"
	}
	summary.Total = max(summary.Total, len(summary.Results))
}

func looksLikeCustomIPTemplateOrCIDR(input string) bool {
	input = strings.TrimSpace(input)
	if strings.Contains(input, "/") || strings.Contains(input, "*") {
		return true
	}
	address := input
	if index := strings.LastIndex(address, ":"); index >= 0 && !strings.Contains(address[:index], ":") {
		if _, err := strconv.Atoi(address[index+1:]); err == nil {
			address = address[:index]
		}
	}
	parts := strings.Split(address, ".")
	placeholder := false
	numericParts := 0
	validOctets := len(parts) == 4
	for _, part := range parts {
		part = strings.ToLower(strings.TrimSpace(part))
		switch part {
		case "x", "+", "?":
			placeholder = true
		default:
			value, err := strconv.Atoi(part)
			if err == nil {
				numericParts++
				if value < 0 || value > 255 {
					validOctets = false
				}
			} else {
				validOctets = false
			}
		}
	}
	// Accept complete masks such as x.x.x.x and partially specified masks
	// such as 123.x.x.x, while avoiding ordinary hostnames like x.foo.example.
	return placeholder && (numericParts >= 2 || validOctets)
}

func dedupeProxyIPCandidateStrings(input []string) []string {
	seen := make(map[string]struct{}, len(input))
	result := make([]string, 0, len(input))
	for _, candidate := range input {
		key := proxyIPCandidateKey(candidate)
		if key == "" {
			continue
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, candidate)
	}
	return result
}

func (s *ScanService) expandProxyIPLocalInputs(ctx context.Context, inputs []string) (candidates, unresolved []string, err error) {
	if len(inputs) == 1 && strings.TrimSpace(inputs[0]) == "@default" {
		items, readErr := s.getDefaultProxyIPCandidates()
		if readErr != nil {
			return nil, nil, fmt.Errorf("默认候选库读取失败：%w", readErr)
		}
		inputs = make([]string, 0, len(items))
		for _, item := range items {
			inputs = append(inputs, item.Candidate)
		}
	} else if len(inputs) == 1 && strings.HasPrefix(strings.TrimSpace(inputs[0]), "@library|") {
		items, readErr := s.getProxyIPCandidates(strings.TrimSpace(inputs[0]))
		if readErr != nil {
			return nil, nil, fmt.Errorf("所选候选库读取失败：%w", readErr)
		}
		inputs = make([]string, 0, len(items))
		for _, item := range items {
			inputs = append(inputs, item.Candidate)
		}
	}

	if len(inputs) == 0 {
		return nil, nil, fmt.Errorf("没有可检测的候选地址")
	}

	// CIDR and IPv4 wildcard expressions are expanded locally using the same
	// parser as manual IP / file / URL sources. Ordinary hostnames continue to
	// the existing DNS resolution path.
	const maxInlineProxyIPExpansion = 5000
	inlineCandidates := make([]string, 0)
	inlineCandidateSeen := make(map[string]struct{})
	remainingInputs := make([]string, 0, len(inputs))
	for _, input := range inputs {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if !looksLikeCustomIPTemplateOrCIDR(input) {
			remainingInputs = append(remainingInputs, input)
			continue
		}
		remaining := maxInlineProxyIPExpansion - len(inlineCandidates)
		if remaining <= 0 {
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf("自定义 CIDR / 通配符输入已达到 %d 个候选上限，跳过后续 CIDR / 通配符表达式。", maxInlineProxyIPExpansion)})
			continue
		}
		targets, parseErr := engine.ParseCustomIPTargets(input, 443, remaining, engine.DefaultOptions().CIDRSamples)
		if parseErr != nil {
			return nil, nil, fmt.Errorf("解析自定义 CIDR / 通配符失败：%w", parseErr)
		}
		if len(targets) == 0 {
			return nil, nil, fmt.Errorf("自定义 CIDR / 通配符没有展开出有效候选地址：%s", input)
		}
		for _, target := range targets {
			candidate := net.JoinHostPort(target.IP, strconv.Itoa(target.Port))
			key := proxyIPCandidateKey(candidate)
			if _, exists := inlineCandidateSeen[key]; exists {
				continue
			}
			inlineCandidateSeen[key] = struct{}{}
			inlineCandidates = append(inlineCandidates, candidate)
		}
	}
	inputs = remainingInputs
	type resolvedInput struct {
		index int
		rows  []string
		err   error
	}
	if len(inputs) == 0 {
		if len(inlineCandidates) == 0 {
			return nil, nil, fmt.Errorf("自定义 CIDR / 通配符没有展开出有效候选地址")
		}
		return dedupeProxyIPCandidateStrings(inlineCandidates), nil, nil
	}
	workers := min(16, len(inputs))
	jobs := make(chan int)
	results := make(chan resolvedInput, len(inputs))
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if ctx.Err() != nil {
					return
				}
				resolveCtx, cancel := context.WithTimeout(ctx, proxyIPLocalResolveTimeout)
				resolved, resolveErr := edgetunnel.ResolveProxyCandidates(resolveCtx, inputs[index], nil)
				cancel()
				results <- resolvedInput{index: index, rows: resolved, err: resolveErr}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for index := range inputs {
			select {
			case <-ctx.Done():
				return
			case jobs <- index:
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()

	ordered := make([]resolvedInput, len(inputs))
	for item := range results {
		ordered[item.index] = item
	}
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	candidateSeen := make(map[string]struct{}, len(inlineCandidates))
	unresolvedSeen := make(map[string]struct{})
	for _, candidate := range inlineCandidates {
		key := proxyIPCandidateKey(candidate)
		if _, exists := candidateSeen[key]; exists {
			continue
		}
		candidateSeen[key] = struct{}{}
		candidates = append(candidates, candidate)
	}
	for index, item := range ordered {
		if item.err != nil || len(item.rows) == 0 {
			input := strings.TrimSpace(inputs[index])
			key := proxyIPCandidateKey(input)
			if input != "" {
				if _, exists := unresolvedSeen[key]; !exists {
					unresolvedSeen[key] = struct{}{}
					unresolved = append(unresolved, input)
				}
			}
			if item.err != nil {
				s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[ProxyIP 本地解析失败，转在线解析] %s：%s", input, truncateDiagnostic(item.err.Error(), 160))})
			}
			continue
		}
		for _, candidate := range item.rows {
			key := proxyIPCandidateKey(candidate)
			if _, exists := candidateSeen[key]; exists {
				continue
			}
			candidateSeen[key] = struct{}{}
			candidates = append(candidates, candidate)
		}
	}
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[ProxyIP 本地解析] 输入 %d；本地解析出 %d 个候选；%d 个输入需要在线 DNS 兜底。", len(inputs), len(candidates), len(unresolved))})
	return candidates, unresolved, nil
}

func runLocalProxyIPTraceChecks(ctx context.Context, candidates []string, concurrency int, onProgress func(done, total, succeeded int)) []localProxyIPTraceWorkResult {
	if concurrency <= 0 {
		concurrency = defaultProxyIPLocalConcurrency
	}
	workers := min(concurrency, len(candidates))
	results := make([]localProxyIPTraceWorkResult, len(candidates))
	for index, candidate := range candidates {
		results[index].candidate = candidate
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	var completed atomic.Int64
	var succeeded atomic.Int64
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if ctx.Err() != nil {
					continue
				}
				trace, err := probeProxyIPCloudflareTrace(ctx, candidates[index], proxyIPCDNTimeout)
				results[index] = localProxyIPTraceWorkResult{candidate: candidates[index], trace: trace, checked: true, err: err}
				if err == nil {
					succeeded.Add(1)
				}
				current := int(completed.Add(1))
				if onProgress != nil {
					onProgress(current, len(candidates), int(succeeded.Load()))
				}
			}
		}()
	}
feed:
	for index := range candidates {
		select {
		case <-ctx.Done():
			break feed
		case jobs <- index:
		}
	}
	close(jobs)
	wg.Wait()
	if onProgress != nil {
		onProgress(int(completed.Load()), len(candidates), int(succeeded.Load()))
	}
	return results
}

func normalizeTraceConfirmedCandidates(candidates map[string]string) map[string]string {
	confirmed := make(map[string]string, len(candidates))
	for candidate, colo := range candidates {
		if strings.TrimSpace(candidate) != "" {
			confirmed[proxyIPCandidateKey(candidate)] = strings.TrimSpace(colo)
		}
	}
	return confirmed
}

// preservePreferredIPTraceEvidence carries the local Cloudflare Trace verdict
// into a later result from the IPv4/IPv6 or online fallback stage. ProxyIP
// reachability and preferred-IP eligibility are separate verdicts.
func preservePreferredIPTraceEvidence(target *edgetunnel.ProxyCheckResult, local edgetunnel.ProxyCheckResult) {
	if target == nil {
		return
	}
	// The online provider's response cannot establish that this candidate
	// passed the user's local preferred-IP Trace. Clear any provider-supplied
	// values first, then restore only evidence recorded by our local scanner.
	target.CloudflareCDNChecked = false
	target.CloudflareCDNOK = false
	target.CloudflareCDNColo = ""
	if !local.CloudflareCDNChecked {
		return
	}
	target.CloudflareCDNChecked = true
	target.CloudflareCDNOK = local.CloudflareCDNOK
	target.CloudflareCDNColo = local.CloudflareCDNColo
}

func localCDNScanResultToProxyCheckResult(candidate, colo string) edgetunnel.ProxyCheckResult {
	host, port, _ := proxyIPCDNAddress(candidate)
	portNumber, _ := strconv.Atoi(port)
	result := edgetunnel.ProxyCheckResult{
		Candidate: candidate, Success: true, ProxyIP: host, PortRemote: portNumber,
		ProbeSource: "local-cdn-scan", Colo: strings.TrimSpace(colo),
		CloudflareCDNChecked: true, CloudflareCDNOK: true, CloudflareCDNColo: strings.TrimSpace(colo),
		Message:   "复用 CDN 扫描已确认的 Cloudflare 边缘连通结果；跳过重复探测",
		TimeStamp: time.Now().UTC().Format(time.RFC3339Nano),
	}
	result.Timestamp = result.TimeStamp
	probe := localWorkerProbe{Stage: "complete", OK: true, Target: "CDN 扫描结果（复用）"}
	result.ProbeResults, _ = json.Marshal(map[string]localWorkerProbe{"cdn_scan_reused": probe})
	return result
}

func localTraceResultToProxyCheckResult(candidate string, trace proxyIPCloudflareTrace) edgetunnel.ProxyCheckResult {
	host, port, _ := proxyIPCDNAddress(candidate)
	portNumber, _ := strconv.Atoi(port)
	result := edgetunnel.ProxyCheckResult{
		Candidate: candidate, Success: true, ProxyIP: host, PortRemote: portNumber,
		ProbeSource: "local-cdn-trace", Colo: trace.Colo,
		CloudflareCDNChecked: true, CloudflareCDNOK: true, CloudflareCDNColo: trace.Colo,
		Message:   "本地 Cloudflare Trace 通过；已确认候选可经 Cloudflare 边缘访问，IPv4/IPv6 出口能力未单独探测",
		TimeStamp: time.Now().UTC().Format(time.RFC3339Nano),
	}
	result.Timestamp = result.TimeStamp
	status := trace.StatusCode
	probe := localWorkerProbe{
		Stage: "complete", ConnectMS: durationMilliseconds(trace.ConnectTime),
		TLSMS: durationMilliseconds(trace.TLSHandshake), HTTPMS: durationMilliseconds(trace.HTTPTime),
		StatusCode: &status, OK: true, Target: "speed.cloudflare.com/cdn-cgi/trace",
		Exit: &localWorkerExit{IP: trace.ExitIP, IPType: ipFamilyLabelForAddress(trace.ExitIP), Colo: trace.Colo, Country: trace.Country},
	}
	result.ProbeResults, _ = json.Marshal(map[string]localWorkerProbe{"trace": probe})
	return result
}

func ipFamilyLabelForAddress(value string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return ""
	}
	if addr.Is4() {
		return "ipv4"
	}
	return "ipv6"
}

func displayLocalProbeError(raw string) string {
	replacer := strings.NewReplacer(
		"https://"+edgetunnel.DefaultIPv4ProbeHost, "IPv4 出口探针",
		"http://"+edgetunnel.DefaultIPv4ProbeHost, "IPv4 出口探针",
		"https://"+edgetunnel.DefaultIPv6ProbeHost, "IPv6 出口探针",
		"http://"+edgetunnel.DefaultIPv6ProbeHost, "IPv6 出口探针",
		edgetunnel.DefaultIPv4ProbeHost, "IPv4 出口探针",
		edgetunnel.DefaultIPv6ProbeHost, "IPv6 出口探针",
	)
	return replacer.Replace(strings.TrimSpace(raw))
}

func localProbeFailureMessage(result edgetunnel.LocalProxyIPResult) string {
	parts := make([]string, 0, 2)
	for _, family := range []string{"ipv4", "ipv6"} {
		if probe, ok := result.ProbeResults[family]; ok && !probe.OK && strings.TrimSpace(probe.Error) != "" {
			parts = append(parts, family+": "+truncateDiagnostic(displayLocalProbeError(probe.Error), 140))
		}
	}
	return strings.Join(parts, "；")
}

func summarizeProxyIPErrorStrings(values []string) string {
	if len(values) == 0 {
		return "无失败项"
	}
	counts := make(map[string]int)
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		category := "其他"
		lower := strings.ToLower(value)
		timedOut := strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline")
		switch {
		case strings.Contains(lower, "tcp") || strings.Contains(lower, "dial tcp"):
			category = "TCP"
			if timedOut {
				category = "TCP 超时"
			}
		case strings.Contains(lower, "tls") || strings.Contains(lower, "certificate") || strings.Contains(lower, "x509"):
			category = "TLS"
			if timedOut {
				category = "TLS 超时"
			}
		case strings.Contains(lower, "http") || strings.Contains(lower, "status"):
			category = "HTTP"
			if timedOut {
				category = "HTTP 超时"
			}
		case strings.Contains(lower, "json") || strings.Contains(lower, "exit ip") || strings.Contains(lower, "public ip") || strings.Contains(lower, "公网 ip") || strings.Contains(lower, "uag") || strings.Contains(lower, "colo") || strings.Contains(lower, "响应解析"):
			category = "响应解析"
		case timedOut:
			category = "其他超时"
		}
		counts[category]++
	}
	order := []string{"TCP", "TCP 超时", "TLS", "TLS 超时", "HTTP", "HTTP 超时", "响应解析", "其他超时", "其他"}
	parts := make([]string, 0, len(counts))
	for _, category := range order {
		if count := counts[category]; count > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", category, count))
		}
	}
	return strings.Join(parts, " · ")
}

func runLocalProxyIPChecks(ctx context.Context, candidates []string, concurrency int, onProgress func(done, total, succeeded, dualStack int)) []localProxyIPWorkResult {
	if concurrency <= 0 {
		concurrency = defaultProxyIPLocalConcurrency
	}
	workers := min(concurrency, len(candidates))
	results := make([]localProxyIPWorkResult, len(candidates))
	for index, candidate := range candidates {
		results[index].candidate = candidate
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	var completed atomic.Int64
	var succeeded atomic.Int64
	var dualStack atomic.Int64
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				candidate := candidates[index]
				result, checkErr := edgetunnel.CheckProxyIP(ctx, candidate, edgetunnel.ProxyIPProbeConfig{Timeout: proxyIPLocalTimeout})
				results[index] = localProxyIPWorkResult{candidate: candidate, result: result, err: checkErr}
				if result.Success {
					succeeded.Add(1)
				}
				if result.Success && result.DualStack {
					dualStack.Add(1)
				}
				current := int(completed.Add(1))
				if onProgress != nil {
					onProgress(current, len(candidates), int(succeeded.Load()), int(dualStack.Load()))
				}
			}
		}()
	}
feed:
	for index := range candidates {
		select {
		case <-ctx.Done():
			break feed
		case jobs <- index:
		}
	}
	close(jobs)
	wg.Wait()
	// Results left without a CheckedAt timestamp were never started because
	// the task was cancelled; they remain unknown and are not counted invalid.
	for index := range results {
		if results[index].result.CheckedAt.IsZero() {
			results[index].err = ctx.Err()
		}
	}
	if onProgress != nil {
		onProgress(int(completed.Load()), len(candidates), int(succeeded.Load()), int(dualStack.Load()))
	}
	return results
}

func localResultToProxyCheckResult(candidate string, local edgetunnel.LocalProxyIPResult) edgetunnel.ProxyCheckResult {
	result := edgetunnel.ProxyCheckResult{
		Candidate: candidate, Success: local.Success, ProxyIP: local.ProxyIP, PortRemote: local.PortRemote, ProbeSource: "local-go",
		InferredStack: local.InferredStack, SupportsIPv4: local.SupportsIPv4, SupportsIPv6: local.SupportsIPv6,
		DualStack: local.DualStack, Message: "本地 TCP/TLS/HTTP 探测",
	}
	if local.ResponseTime > 0 {
		result.ResponseTime, _ = json.Marshal(float64(local.ResponseTime) / float64(time.Millisecond))
	}
	if !local.CheckedAt.IsZero() {
		result.TimeStamp = local.CheckedAt.Format(time.RFC3339Nano)
		result.Timestamp = result.TimeStamp
	}
	probes := make(map[string]localWorkerProbe, 2)
	for family, probe := range local.ProbeResults {
		stage := "complete"
		if !probe.OK {
			switch {
			case strings.HasPrefix(probe.Error, "tcp connect"):
				stage = "tcp_connect"
			case strings.HasPrefix(probe.Error, "tls handshake") || strings.HasPrefix(probe.Error, "tls certificate"):
				stage = "tls_handshake"
			case strings.Contains(probe.Error, "http write"):
				stage = "http_write"
			case strings.Contains(probe.Error, "http read"):
				stage = "http_read"
			default:
				stage = "http_parse"
			}
		}
		target := "IPv4 出口探针"
		if family == "ipv6" {
			target = "IPv6 出口探针"
		}
		converted := localWorkerProbe{
			Stage: stage, Target: target, ConnectMS: durationMilliseconds(probe.ConnectTime),
			TLSMS: durationMilliseconds(probe.TLSHandshake), HTTPMS: durationMilliseconds(probe.HTTPTime),
			OK: probe.OK, Error: displayLocalProbeError(probe.Error),
		}
		if probe.StatusCode > 0 {
			status := probe.StatusCode
			converted.StatusCode = &status
		}
		if probe.OK {
			converted.Exit = &localWorkerExit{
				IP: probe.ExitIP, IPType: probe.ExitIPType, Colo: probe.ExitColo,
				ASN: probe.ExitASN, ASOrganization: probe.ExitOrg,
				Country: probe.ExitCountry, City: probe.ExitCity,
			}
		}
		probes[family] = converted
	}
	if len(probes) > 0 {
		result.ProbeResults, _ = json.Marshal(probes)
	}
	if local.Success {
		result.Message = "本地探测通过；无需在线 API 复核"
	} else {
		result.Message = "本地探测未通过；等待在线 API 兜底"
	}
	return result
}

func durationMilliseconds(value time.Duration) *float64 {
	if value <= 0 {
		return nil
	}
	milliseconds := float64(value) / float64(time.Millisecond)
	return &milliseconds
}

func (s *ScanService) runProxyIPOnlineFallback(
	ctx context.Context,
	checker edgetunnel.ProxyIPChecker,
	fallbackInputs []string,
	localResults map[string]edgetunnel.ProxyCheckResult,
	localErrors map[string]string,
	summary *ProxyIPTaskSummary,
) {
	if len(fallbackInputs) == 0 {
		return
	}
	if strings.TrimSpace(checker.Endpoint) == "" {
		for _, input := range fallbackInputs {
			row := proxyIPUnknownResult(input, "在线 API 未配置；本地探测未通过，无法确认其在其他网络是否可达")
			row.ProbeSource = "local-go"
			preservePreferredIPTraceEvidence(&row, localResults[proxyIPCandidateKey(input)])
			summary.Results = append(summary.Results, row)
			summary.RuntimeErrors++
		}
		return
	}

	fallbackStarted := time.Now()
	summary.WorkerFallback = len(fallbackInputs)
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[ProxyIP 在线 API 兜底] 本地未确认 %d 个输入；现在才识别 API 并提交远程网络探测。", len(fallbackInputs))})
	checker = checker.DetectAPI(ctx)
	summary.Provider = string(checker.APIProvider())

	// Resolve domain inputs from the online provider only when local DNS failed
	// or a DNS/TXT record itself returned another hostname. Literal IP targets
	// go straight to /check without a needless /resolve request.
	checkTargets := make([]string, 0, len(fallbackInputs))
	resolveInputs := make([]string, 0)
	for _, input := range fallbackInputs {
		if proxyIPCandidateAddress(input) != "" {
			checkTargets = append(checkTargets, input)
		} else {
			resolveInputs = append(resolveInputs, input)
		}
	}
	if len(resolveInputs) > 0 && ctx.Err() == nil {
		resolved, resolveErr := checker.ResolveMany(ctx, resolveInputs)
		if resolveErr != nil {
			summary.ResolveErrors += len(resolveInputs)
			for _, input := range resolveInputs {
				message := "在线 DNS 解析失败：" + resolveErr.Error()
				row := proxyIPUnknownResult(input, message)
				row.ProbeSource = "online-api-fallback"
				summary.Results = append(summary.Results, row)
				summary.RuntimeErrors++
			}
		} else {
			resolvedByInput := make(map[string]edgetunnel.ProxyIPResolveItem, len(resolved))
			for _, item := range resolved {
				resolvedByInput[proxyIPCandidateKey(item.Input)] = item
			}
			for _, input := range resolveInputs {
				item, ok := resolvedByInput[proxyIPCandidateKey(input)]
				if !ok {
					summary.ResolveErrors++
					summary.RuntimeErrors++
					row := proxyIPUnknownResult(input, "在线 DNS 解析未返回该输入")
					row.ProbeSource = "online-api-fallback"
					summary.Results = append(summary.Results, row)
					continue
				}
				if item.Error != "" || len(item.Targets) == 0 {
					summary.ResolveErrors++
					summary.RuntimeErrors++
					message := item.Error
					if message == "" {
						message = "在线 DNS 解析没有返回候选"
					}
					row := proxyIPUnknownResult(input, "在线 DNS 解析失败："+message)
					row.ProbeSource = "online-api-fallback"
					summary.Results = append(summary.Results, row)
					continue
				}
				checkTargets = append(checkTargets, item.Targets...)
			}
		}
	}

	uniqueTargets := make([]string, 0, len(checkTargets))
	seen := make(map[string]struct{}, len(checkTargets))
	for _, candidate := range checkTargets {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		key := proxyIPCandidateKey(candidate)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		if edgetunnel.IsCloudflareOfficialCandidate(candidate) {
			result := edgetunnel.ProxyCheckResult{Candidate: candidate, Skipped: true, ProbeSource: "skipped", SkipReason: "Cloudflare 官方网段不是第三方 ProxyIP 中转地址，已跳过检测"}
			edgetunnel.ClassifyProxyIPResult(&result)
			summary.Results = append(summary.Results, result)
			summary.Skipped++
			continue
		}
		uniqueTargets = append(uniqueTargets, candidate)
	}

	if len(uniqueTargets) == 0 || ctx.Err() != nil {
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[ProxyIP 在线 API 兜底] 没有可提交的 IP 目标；耗时 %s。", time.Since(fallbackStarted).Round(time.Millisecond))})
		return
	}
	s.emit("scan:progress", ScanProgress{
		Phase: "proxyip-online", Done: 0, Total: len(uniqueTargets),
		Alive: summary.Success, Qualified: countProxyIPDualStackResults(summary.Results),
		Message: fmt.Sprintf("在线兜底 0/%d", len(uniqueTargets)),
	})
	onlineSuccessBase := summary.Success
	onlineDualStackBase := countProxyIPDualStackResults(summary.Results)
	remoteRows, checkErr := checker.CheckBatchWithResultProgress(ctx, uniqueTargets, func(done, total, alive, dualStack int) {
		s.emit("scan:progress", ScanProgress{
			Phase: "proxyip-online", Done: done, Total: total,
			Alive: onlineSuccessBase + alive, Qualified: onlineDualStackBase + dualStack,
			Message: fmt.Sprintf("在线 API 兜底 %s/%s", strconv.Itoa(done), strconv.Itoa(total)),
		})
	})
	remoteByCandidate := make(map[string]edgetunnel.ProxyCheckResult, len(remoteRows))
	for index, row := range remoteRows {
		key := proxyIPCandidateKey(row.Candidate)
		if key == "" && len(remoteRows) == len(uniqueTargets) && index < len(uniqueTargets) {
			row.Candidate = uniqueTargets[index]
			key = proxyIPCandidateKey(row.Candidate)
		}
		if key != "" {
			remoteByCandidate[key] = row
		}
	}
	for _, candidate := range uniqueTargets {
		key := proxyIPCandidateKey(candidate)
		row, found := remoteByCandidate[key]
		if !found {
			message := "在线 API 未返回该候选的明确结果"
			if checkErr != nil {
				message += "：" + checkErr.Error()
			}
			row = proxyIPUnknownResult(candidate, message)
		}
		preservePreferredIPTraceEvidence(&row, localResults[key])
		if !row.Success && row.RuntimeError == "" {
			edgetunnel.NormalizeProxyCheckResult(&row)
		}
		edgetunnel.ClassifyProxyIPResult(&row)
		edgetunnel.MarkCloudflareWorkerPlatformLimit(&row, checker.APIProvider())
		if !row.Success {
			messageParts := make([]string, 0, 2)
			if message := strings.TrimSpace(row.Message); message != "" {
				messageParts = append(messageParts, message)
			}
			if localMessage := strings.TrimSpace(localErrors[key]); localMessage != "" {
				messageParts = append(messageParts, "本地探测："+truncateDiagnostic(localMessage, 180))
			}
			if len(messageParts) > 0 {
				row.Message = strings.Join(messageParts, "；")
			}
		}
		row.ProbeSource = "online-api-fallback"
		if summary.APIResponseFormat == "" && row.ResponseFormat != "" {
			summary.APIResponseFormat = row.ResponseFormat
		}
		if row.Success {
			summary.Success++
			summary.WorkerFallbackSuccess++
			s.emit("scan:log", ScanLog{Message: formatProxyIPSuccessLog(row)})
		} else if row.RuntimeError != "" {
			summary.RuntimeErrors++
		} else {
			summary.Invalid++
		}
		summary.Results = append(summary.Results, row)
	}
	s.emit("scan:progress", ScanProgress{
		Phase: "proxyip-online", Done: len(uniqueTargets), Total: len(uniqueTargets),
		Alive: summary.Success, Qualified: countProxyIPDualStackResults(summary.Results),
		Message: fmt.Sprintf("在线 API 兜底完成 %d/%d", len(uniqueTargets), len(uniqueTargets)),
	})
	summary.WorkerFallback = max(summary.WorkerFallback, len(uniqueTargets))
	if checkErr != nil && ctx.Err() == nil {
		// A fallback API failure must not turn an otherwise successful local-first
		// scan into a task-wide failure. Individual unresolved candidates already
		// carry RuntimeError and remain unknown in the result table.
		s.emit("scan:log", ScanLog{Message: "[ProxyIP 在线 API 兜底] 请求异常；未获得明确结论的候选保留为 unknown：" + checkErr.Error()})
	}
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf(
		"[ProxyIP 在线 API 兜底] 完成：provider=%s；提交 %d；远程确认可用 %d；耗时 %s。",
		checker.APIProvider(), summary.WorkerFallback, summary.WorkerFallbackSuccess, time.Since(fallbackStarted).Round(time.Millisecond),
	)})
}

func proxyIPUnknownResult(candidate, message string) edgetunnel.ProxyCheckResult {
	return edgetunnel.ProxyCheckResult{Candidate: candidate, RuntimeError: message, Message: message}
}

func proxyIPCandidateKey(candidate string) string {
	candidate = strings.TrimSpace(strings.TrimSuffix(candidate, "/"))
	if host, port, err := net.SplitHostPort(candidate); err == nil {
		if addr, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil {
			candidate = net.JoinHostPort(addr.Unmap().String(), port)
		} else {
			candidate = strings.ToLower(net.JoinHostPort(host, port))
		}
	}
	return strings.ToLower(candidate)
}
