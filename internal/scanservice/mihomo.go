// internal/scanservice/mihomo.go
package scanservice

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/sinspired/CloudflareBestIP/internal/cloudflareip"
	"github.com/sinspired/CloudflareBestIP/internal/edgetunnel"
	"github.com/sinspired/CloudflareBestIP/internal/githubproxy"
	"github.com/sinspired/CloudflareBestIP/internal/mihomocheck"
	"github.com/sinspired/CloudflareBestIP/task"
)

const (
	mihomoMaxSubscriptionBytes    = 8 << 20
	mihomoMaxTasks                = 1000
	defaultMihomoConcurrency      = 100
	maxMihomoConcurrency          = 1000
	defaultMihomoSpeedConcurrency = 2
	maxMihomoSpeedConcurrency     = 1000
	mihomoTargetConcurrency       = 80
	maxMihomoProxyIPCandidates    = 3
	defaultMihomoSpeedTestURL     = "https://cachefly.cachefly.net/50mb.test"
)

type MihomoTargetCheck struct {
	Status string `json:"status"`
	Value  string `json:"value,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type MihomoResult struct {
	Name                  string                       `json:"name"`
	Protocol              string                       `json:"protocol"`
	Network               string                       `json:"network,omitempty"`
	TLS                   bool                         `json:"tls,omitempty"`
	Reality               bool                         `json:"reality,omitempty"`
	SNI                   string                       `json:"sni,omitempty"`
	Host                  string                       `json:"host,omitempty"`
	Flow                  string                       `json:"flow,omitempty"`
	Cipher                string                       `json:"cipher,omitempty"`
	Fingerprint           string                       `json:"fingerprint,omitempty"`
	ALPN                  string                       `json:"alpn,omitempty"`
	Server                string                       `json:"server"`
	Port                  int                          `json:"port"`
	ProxyIP               string                       `json:"proxyIP,omitempty"`
	ProxyIPAPIValidated   bool                         `json:"proxyIPAPIValidated,omitempty"`
	ServerCandidate       string                       `json:"serverCandidate,omitempty"`
	ServerOverride        bool                         `json:"serverOverride,omitempty"`
	Baseline              bool                         `json:"baseline,omitempty"`
	SourceID              string                       `json:"sourceID,omitempty"`
	ProxyIPExitComparison string                       `json:"proxyIPExitComparison,omitempty"`
	TransportStatus       string                       `json:"transportStatus,omitempty"`
	Checks                map[string]MihomoTargetCheck `json:"checks,omitempty"`
	Cloudflare            bool                         `json:"cloudflare"`
	CloudflareChecked     bool                         `json:"cloudflareChecked"`
	CloudflareStatusCode  int                          `json:"cloudflareStatusCode,omitempty"`
	Google                bool                         `json:"google"`
	CFLocation            string                       `json:"cfLocation,omitempty"`
	CFColo                string                       `json:"cfColo,omitempty"`
	CFExitIP              string                       `json:"cfExitIP,omitempty"`
	CFExitIPKnown         bool                         `json:"cfExitIPKnown"`
	CFExitIPOfficial      bool                         `json:"cfExitIPOfficial"`
	CFExitCountry         string                       `json:"cfExitCountry,omitempty"`
	CFExitCountryCode     string                       `json:"cfExitCountryCode,omitempty"`
	CFExitOrg             string                       `json:"cfExitOrg,omitempty"`
	CFExitASN             string                       `json:"cfExitASN,omitempty"`
	CFExitNetworkType     string                       `json:"cfExitNetworkType,omitempty"`
	CFExitIPInfoSource    string                       `json:"cfExitIPInfoSource,omitempty"`
	ChatGPT               bool                         `json:"chatGPT"`
	ChatGPTSession        bool                         `json:"chatGPTSession"`
	OpenAIWeb             bool                         `json:"openAIWeb"`
	OpenAIAPI             bool                         `json:"openAIAPI"`
	OpenAIClient          bool                         `json:"openAIClient"`
	YouTube               string                       `json:"youtube,omitempty"`
	YouTubeFallback       bool                         `json:"youtubeFallback,omitempty"`
	GoogleCountry         string                       `json:"googleCountry,omitempty"`
	Netflix               bool                         `json:"netflix"`
	NetflixStatus         int                          `json:"netflixStatus,omitempty"`
	Disney                bool                         `json:"disney"`
	DisneyKnown           bool                         `json:"disneyKnown"`
	DisneySoon            bool                         `json:"disneySoon,omitempty"`
	DisneyBanned          bool                         `json:"disneyBanned,omitempty"`
	DisneyRegion          string                       `json:"disneyRegion,omitempty"`
	DisneyStage           string                       `json:"disneyStage,omitempty"`
	DisneyReason          string                       `json:"disneyReason,omitempty"`
	ProxyConfigYAML       string                       `json:"proxyConfigYAML,omitempty"`
	ShareURI              string                       `json:"shareURI,omitempty"`
	Gemini                string                       `json:"gemini,omitempty"`
	GeminiFallback        bool                         `json:"geminiFallback,omitempty"`
	TikTok                string                       `json:"tiktok,omitempty"`
	SpeedMBps             float64                      `json:"speedMBps,omitempty"`
	LatencyMS             int64                        `json:"latencyMs"`
	Success               bool                         `json:"success"`
	Error                 string                       `json:"error,omitempty"`
}

type MihomoSummary struct {
	Mode                       string         `json:"mode"`
	Stopped                    bool           `json:"stopped"`
	Total                      int            `json:"total"`
	Success                    int            `json:"success"`
	CandidateTotal             int            `json:"candidateTotal"`
	CandidateSuccess           int            `json:"candidateSuccess"`
	CandidateRejected          int            `json:"candidateRejected"`
	CandidateUntested          int            `json:"candidateUntested"`
	CandidateTransportFailures int            `json:"candidateTransportFailures"`
	BaselineTotal              int            `json:"baselineTotal"`
	BaselineSuccess            int            `json:"baselineSuccess"`
	TransportFailures          int            `json:"transportFailures"`
	ElapsedSeconds             float64        `json:"elapsedSeconds"`
	ProxyIPProvider            string         `json:"proxyIPProvider,omitempty"`
	ProxyIPAPIFormat           string         `json:"proxyIPAPIFormat,omitempty"`
	ProxyIPAPITotal            int            `json:"proxyIPAPITotal,omitempty"`
	ProxyIPAPIValid            int            `json:"proxyIPAPIValid,omitempty"`
	ProxyIPAPIInvalid          int            `json:"proxyIPAPIInvalid,omitempty"`
	ProxyIPAPIErrors           int            `json:"proxyIPAPIErrors,omitempty"`
	Results                    []MihomoResult `json:"results"`
	ServiceError               string         `json:"serviceError,omitempty"`
}

type mihomoTask struct {
	mapping             map[string]any
	shareURI            string
	originalURI         string
	name                string
	sourceName          string
	sourceID            string
	proxyIP             string
	proxyIPFallbacks    []string
	serverCandidate     string
	serverOverride      bool
	baseline            bool
	cloudflareOnly      bool
	serverConnectivity  bool
	proxyIPAPIValidated bool
}

func isGitHubSubscriptionHost(host string) bool {
	if strings.Contains(host, "://") {
		return githubproxy.IsGitHubURL(strings.TrimSpace(host))
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return host == "github.com" || strings.HasSuffix(host, ".github.com") ||
		host == "raw.githubusercontent.com" || host == "githubusercontent.com" ||
		strings.HasSuffix(host, ".githubusercontent.com")
}

func mustSubscriptionHost(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

var builtInGitHubProxyGroup = append([]string(nil), githubproxy.BuiltInGroup...)

func githubProxyDownloadURL(originURL, proxyPrefix string) (string, bool) {
	return githubproxy.ProxyURL(originURL, proxyPrefix)
}

func fetchMihomoSubscription(ctx context.Context, input string) ([]byte, string, bool, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, "", false, errors.New("请先填写订阅 URL、节点 URI 或订阅内容")
	}
	u, err := url.Parse(input)
	if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		originURL := u.String()
		body, directErr := fetchSubscriptionURL(ctx, originURL)
		if directErr == nil {
			return body, originURL, false, nil
		}
		if !githubproxy.IsGitHubURL(originURL) {
			return nil, originURL, false, directErr
		}
		excluded := make([]string, 0, 2)
		for attempt := 0; attempt < 2; attempt++ {
			proxy, selectErr := githubproxy.BestExcluding(ctx, excluded...)
			if selectErr != nil {
				return nil, originURL, false, fmt.Errorf("GitHub 原地址下载失败: %v；内置代理组检测失败: %w", directErr, selectErr)
			}
			proxyURL, _ := githubProxyDownloadURL(originURL, proxy)
			body, proxyErr := fetchSubscriptionURL(ctx, proxyURL)
			if proxyErr == nil {
				return body, originURL, true, nil
			}
			githubproxy.Invalidate(proxy)
			excluded = append(excluded, proxy)
			directErr = fmt.Errorf("原地址失败: %v；代理 %s 失败: %w", directErr, proxy, proxyErr)
		}
		return nil, originURL, false, directErr
	}
	if len(input) > mihomoMaxSubscriptionBytes {
		return nil, "inline", false, errors.New("订阅内容超过 8 MiB 限制")
	}
	return []byte(input), "inline", false, nil
}

func fetchSubscriptionURL(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "CloudflareBestIP/1.0")
	req.Header.Set("Accept", "text/plain,application/yaml,application/json,*/*")
	client := &http.Client{Timeout: 25 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("获取订阅失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("订阅服务器返回 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, mihomoMaxSubscriptionBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取订阅失败: %w", err)
	}
	if len(body) > mihomoMaxSubscriptionBytes {
		return nil, fmt.Errorf("订阅内容超过 %d MiB 限制", mihomoMaxSubscriptionBytes>>20)
	}
	if len(body) == 0 {
		return nil, errors.New("订阅响应为空")
	}
	return body, nil
}

func buildMihomoTasks(data []byte, source string, candidates []string, mode string) ([]mihomoTask, []string, error) {
	var tasks []mihomoTask
	var notes []string

	if mode != "proxyip" && mode != "server" {
		mode = "original"
		candidates = nil
	}
	if mode != "original" && len(candidates) == 0 {
		return nil, notes, errors.New("当前替换模式需要先导入至少一个候选地址")
	}

	decoded, decodeErr := edgetunnel.DecodeSubscription(data)
	var nodes []edgetunnel.Node
	if decodeErr == nil {
		nodes, decodeErr = edgetunnel.ParseSubscription(decoded)
	}
	if decodeErr == nil && len(nodes) > 0 {
		if mode == "original" {
			// URI 输入已经是客户端可导入格式。逐条解析用于检测，同时保留
			// 原始 URI，复制时不再经过 YAML -> URI 的二次序列化。
			for _, node := range nodes {
				mappings, err := mihomocheck.ParseSubscriptionData([]byte(node.URI), source)
				if err != nil || len(mappings) == 0 {
					if err != nil {
						notes = append(notes, fmt.Sprintf("跳过 %s：URI 解析失败：%v", node.Name, err))
					}
					continue
				}
				mapping := mappings[0]
				name := mihomoFirstNonEmpty(node.Name, mihomoMapString(mapping, "name"), node.Server)
				tasks = append(tasks, mihomoTask{mapping: mapping, name: name, shareURI: node.URI})
			}
			if len(tasks) == 0 {
				return nil, notes, errors.New("没有解析到可检测的 URI 节点")
			}
			return limitMihomoTasks(tasks, &notes), notes, nil
		}

		candidateTasks := 0
		for nodeIndex, node := range nodes {
			name := mihomoFirstNonEmpty(node.Name, node.Server)
			baseMappings, baseErr := mihomocheck.ParseSubscriptionData([]byte(node.URI), "")
			if baseErr == nil && len(baseMappings) > 0 && len(tasks) < mihomoMaxTasks {
				baseline := baseMappings[0]
				baselineName := name + " | 原节点基准"
				baseline["name"] = baselineName
				tasks = append(tasks, mihomoTask{
					mapping: baseline, name: baselineName, sourceID: strconv.Itoa(nodeIndex), baseline: true,
					shareURI:       node.URI,
					cloudflareOnly: mode == "proxyip", serverConnectivity: mode == "server",
				})
			} else {
				detail := "Mihomo 未解析出原始节点配置"
				if baseErr != nil {
					detail = baseErr.Error()
				}
				notes = append(notes, fmt.Sprintf("无法建立 %s 的原节点基准：%s", name, detail))
			}

			for candidateIndex, candidate := range candidates {
				// ProxyIP candidates are attempted in order per node. Build only the
				// first task now and keep the remaining candidates as bounded fallbacks.
				if mode == "proxyip" && candidateIndex > 0 {
					continue
				}
				if len(tasks) >= mihomoMaxTasks {
					notes = append(notes, fmt.Sprintf("检测任务达到 %d 上限，已截断剩余组合", mihomoMaxTasks))
					return tasks, notes, nil
				}
				var updated string
				var updateErr error
				if mode == "proxyip" {
					updated, updateErr = edgetunnel.OverrideProxyIP(node.URI, candidate)
				} else {
					updated, updateErr = edgetunnel.OverrideServer(node.URI, candidate)
				}
				if updateErr != nil {
					action := "替换 Server"
					if mode == "proxyip" {
						action = "注入 ProxyIP"
					}
					notes = append(notes, fmt.Sprintf("跳过 %s + %s：无法%s：%v", name, candidate, action, updateErr))
					if mode == "proxyip" && strings.Contains(updateErr.Error(), "neither path nor serviceName") {
						break
					}
					continue
				}
				mappings, mapErr := mihomocheck.ParseSubscriptionData([]byte(updated), "")
				if mapErr != nil || len(mappings) == 0 {
					notes = append(notes, fmt.Sprintf("跳过 %s + %s：Mihomo 转换失败：%v", name, candidate, mapErr))
					continue
				}
				mapping := mappings[0]
				if mode == "proxyip" {
					mapping["name"] = fmt.Sprintf("%s | Worker ProxyIP %s", name, candidate)
					tasks = append(tasks, mihomoTask{
						mapping: mapping, name: mihomoMapString(mapping, "name"), sourceID: strconv.Itoa(nodeIndex),
						shareURI: updated, originalURI: node.URI, sourceName: name, proxyIP: candidate,
						proxyIPFallbacks: append([]string(nil), candidates[candidateIndex+1:]...), cloudflareOnly: true,
					})
				} else {
					mapping["name"] = fmt.Sprintf("%s | Server %s", name, candidate)
					tasks = append(tasks, mihomoTask{
						mapping: mapping, name: mihomoMapString(mapping, "name"), sourceID: strconv.Itoa(nodeIndex), shareURI: updated,
						serverCandidate: candidate, serverOverride: true, serverConnectivity: true,
					})
				}
				candidateTasks++
				moreCandidateTasks := mode != "proxyip" && candidateIndex < len(candidates)-1
				if len(tasks) >= mihomoMaxTasks && (moreCandidateTasks || nodeIndex < len(nodes)-1) {
					notes = append(notes, fmt.Sprintf("检测任务达到 %d 上限，已截断剩余组合", mihomoMaxTasks))
					return tasks, notes, nil
				}
			}
		}
		if candidateTasks == 0 {
			if mode == "proxyip" {
				return nil, notes, errors.New("EdgeTunnel 订阅中没有可注入 Worker ProxyIP 的节点；请确认节点传输配置包含 Path 或 serviceName")
			}
			return nil, notes, errors.New("没有可替换 Server 的有效节点")
		}
		return tasks, notes, nil
	}

	if mode == "proxyip" {
		if decodeErr != nil {
			return nil, notes, fmt.Errorf("Worker ProxyIP 注入仅支持 EdgeTunnel 的 VLESS、Trojan、Shadowsocks URI：%w", decodeErr)
		}
		return nil, notes, errors.New("Worker ProxyIP 注入仅支持 EdgeTunnel URI；Mihomo / Clash YAML 请使用 Server 替换模式")
	}

	mappings, parseErr := mihomocheck.ParseSubscriptionData(data, source)
	if parseErr != nil {
		return nil, notes, fmt.Errorf("Mihomo 订阅解析失败: %w", parseErr)
	}
	if mode == "original" {
		// 某些 URI 输入可能未走 EdgeTunnel 专用解析分支，但仍能被
		// Mihomo 转换器识别。此时必须从原始输入按节点顺序恢复 URI，
		// 不能只依赖 mihomoShareURI 重新序列化（会丢失原始参数和编码）。
		rawURIs := extractMihomoRawURIs(data)
		for i, mapping := range mappings {
			shareURI := ""
			if i < len(rawURIs) {
				shareURI = rawURIs[i]
			}
			tasks = append(tasks, mihomoTask{mapping: mapping, name: mihomoMapString(mapping, "name"), shareURI: shareURI})
		}
		return limitMihomoTasks(tasks, &notes), notes, nil
	}

	for mappingIndex, mapping := range mappings {
		name := mihomoMapString(mapping, "name")
		sourceID := strconv.Itoa(mappingIndex)
		baseline := maps.Clone(mapping)
		baselineName := name + " | 原节点基准"
		baseline["name"] = baselineName
		tasks = append(tasks, mihomoTask{mapping: baseline, name: baselineName, sourceID: sourceID, baseline: true, serverConnectivity: true})
		for _, candidate := range candidates {
			if len(tasks) >= mihomoMaxTasks {
				notes = append(notes, fmt.Sprintf("检测任务达到 %d 上限，已截断剩余组合", mihomoMaxTasks))
				return tasks, notes, nil
			}
			host, port, hasPort, err := edgetunnel.ParseServerCandidate(candidate)
			if err != nil {
				notes = append(notes, fmt.Sprintf("跳过 %s + %s：%v", name, candidate, err))
				continue
			}
			variant := maps.Clone(mapping)
			variant["server"] = host
			if hasPort {
				portNumber, _ := strconv.Atoi(port)
				variant["port"] = portNumber
			}
			variantName := fmt.Sprintf("%s | Server %s", name, candidate)
			variant["name"] = variantName
			tasks = append(tasks, mihomoTask{mapping: variant, name: variantName, sourceID: sourceID, serverCandidate: candidate, serverOverride: true, serverConnectivity: true})
		}
	}
	if len(tasks) == 0 {
		return nil, notes, errors.New("订阅中没有可替换 Server 的有效节点")
	}
	return tasks, notes, nil
}

// extractMihomoRawURIs returns supported share links exactly as entered. It is
// intentionally independent of the Mihomo converter so URI spelling, query
// ordering, escaping and fragments are not reconstructed from YAML mappings.
func extractMihomoRawURIs(data []byte) []string {
	text := strings.TrimSpace(strings.TrimPrefix(string(data), "\uFEFF"))
	if decoded, err := edgetunnel.DecodeSubscription(data); err == nil {
		text = decoded
	}
	var uris []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), "\r"))
		lower := strings.ToLower(line)
		if !strings.HasPrefix(lower, "vless://") && !strings.HasPrefix(lower, "trojan://") && !strings.HasPrefix(lower, "ss://") {
			continue
		}
		if parsed, err := url.Parse(line); err == nil && parsed.Hostname() != "" {
			uris = append(uris, line)
		}
	}
	return uris
}

func limitMihomoTasks(tasks []mihomoTask, notes *[]string) []mihomoTask {
	if len(tasks) > mihomoMaxTasks {
		*notes = append(*notes, fmt.Sprintf("检测任务达到 %d 上限，已截断剩余节点", mihomoMaxTasks))
		return tasks[:mihomoMaxTasks]
	}
	return tasks
}

func validateMihomoProxyIPCandidate(ctx context.Context, candidate string) (string, error) {
	endpoint, err := edgetunnel.NormalizeProxyEndpoint(candidate)
	if err != nil {
		return "", err
	}
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", fmt.Errorf("无效的 Worker ProxyIP 地址：%w", err)
	}
	addresses := make([]netip.Addr, 0, 2)
	if addr, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil {
		addresses = append(addresses, addr.Unmap())
	} else {
		resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		resolved, resolveErr := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", host)
		cancel()
		if resolveErr != nil {
			return "", fmt.Errorf("ProxyIP 域名 %s DNS 解析失败：%w", host, resolveErr)
		}
		addresses = append(addresses, resolved...)
	}
	if len(addresses) == 0 {
		return "", fmt.Errorf("ProxyIP %s 没有解析到 IP", host)
	}
	for _, addr := range addresses {
		if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
			return "", fmt.Errorf("ProxyIP %s 解析到非公网地址 %s", host, addr)
		}
		known, official := cloudflareip.CheckAddr(addr)
		if !known {
			return "", fmt.Errorf("无法确认 ProxyIP %s 的 Cloudflare 网段归属，已跳过以避免误用官方 CDN IP", addr)
		}
		if official {
			return "", fmt.Errorf("%s 属于 Cloudflare 官方 CDN 网段，不能作为 Worker ProxyIP；可用于替换节点 Server", addr)
		}
	}
	return endpoint, nil
}

func buildMihomoProxyIPFallbackTask(base mihomoTask, candidate string, apiValidated bool) (mihomoTask, error) {
	updated, err := edgetunnel.OverrideProxyIP(base.originalURI, candidate)
	if err != nil {
		return mihomoTask{}, fmt.Errorf("无法注入备用 ProxyIP %s：%w", candidate, err)
	}
	mappings, err := mihomocheck.ParseSubscriptionData([]byte(updated), "")
	if err != nil || len(mappings) == 0 {
		if err == nil {
			err = errors.New("Mihomo 未生成代理配置")
		}
		return mihomoTask{}, fmt.Errorf("备用 ProxyIP %s 配置转换失败：%w", candidate, err)
	}
	mapping := mappings[0]
	name := fmt.Sprintf("%s | Worker ProxyIP %s", base.sourceName, candidate)
	mapping["name"] = name
	return mihomoTask{
		mapping: mapping, name: mihomoMapString(mapping, "name"), sourceID: base.sourceID,
		shareURI: updated, originalURI: base.originalURI, sourceName: base.sourceName, proxyIP: candidate,
		cloudflareOnly: true, proxyIPAPIValidated: apiValidated,
	}, nil
}

func marshalMihomoProxyConfig(mapping map[string]any) string {
	if len(mapping) == 0 {
		return ""
	}
	proxy := make(map[string]any, len(mapping))
	for key, value := range mapping {
		switch strings.ToLower(key) {
		case "sub_url", "sub_tag", "history_score", "last_result", "source_url":
			continue
		default:
			proxy[key] = value
		}
	}
	if len(proxy) == 0 {
		return ""
	}
	payload := struct {
		Proxies []map[string]any `yaml:"proxies"`
	}{Proxies: []map[string]any{proxy}}
	data, err := yaml.Marshal(payload)
	if err != nil {
		return ""
	}
	return string(data)
}

func normalizeMihomoConcurrency(value int) int {
	if value <= 0 {
		return defaultMihomoConcurrency
	}
	return min(value, maxMihomoConcurrency)
}

func normalizeMihomoSpeedConcurrency(value int) int {
	if value <= 0 {
		return defaultMihomoSpeedConcurrency
	}
	return min(value, maxMihomoSpeedConcurrency)
}

func proxyCheckLatencyMS(raw json.RawMessage) (float64, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, false
	}
	var numeric float64
	if err := json.Unmarshal(raw, &numeric); err == nil && numeric >= 0 {
		return numeric, true
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return 0, false
	}
	text = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(strings.ToLower(text)), "ms"))
	numeric, err := strconv.ParseFloat(text, 64)
	return numeric, err == nil && numeric >= 0
}

// mihomoProxyIPCandidateKey normalizes a candidate for comparisons across
// API results, resolved addresses and raw input strings.
func mihomoProxyIPCandidateKey(candidate string) string {
	candidate = strings.TrimSpace(candidate)
	if normalized, err := edgetunnel.NormalizeProxyEndpoint(candidate); err == nil {
		return strings.ToLower(normalized)
	}
	return strings.ToLower(candidate)
}

// mihomoProxyIPFallbackCandidates only falls back to candidates that were not
// explicitly rejected by the remote ProxyIP checker. Resolved candidates are
// already locally validated; raw inputs are validated here before use.
func mihomoProxyIPFallbackCandidates(ctx context.Context, resolved, raw []string, rejectedSets ...map[string]struct{}) []string {
	selected := make([]string, 0, maxMihomoProxyIPCandidates)
	seen := make(map[string]struct{}, maxMihomoProxyIPCandidates)
	rejected := make(map[string]struct{})
	for _, set := range rejectedSets {
		for key := range set {
			rejected[mihomoProxyIPCandidateKey(key)] = struct{}{}
		}
	}
	add := func(candidate string, validate bool) {
		if len(selected) >= maxMihomoProxyIPCandidates || ctx.Err() != nil {
			return
		}
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			return
		}
		if validate {
			validated, err := validateMihomoProxyIPCandidate(ctx, candidate)
			if err != nil {
				return
			}
			candidate = validated
		}
		key := mihomoProxyIPCandidateKey(candidate)
		if _, explicitlyRejected := rejected[key]; explicitlyRejected {
			return
		}
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		selected = append(selected, candidate)
	}
	for _, candidate := range resolved {
		add(candidate, false)
	}
	for _, candidate := range raw {
		add(candidate, true)
	}
	return selected
}

func (s *ScanService) runMihomoCheck(ctx context.Context, options ScanOptions) {
	started := time.Now()
	summary := MihomoSummary{Mode: options.MihomoMode, Results: make([]MihomoResult, 0)}
	defer func() {
		summary.Stopped = errors.Is(ctx.Err(), context.Canceled)
		summary.ElapsedSeconds = time.Since(started).Seconds()
		if summary.Total > 0 && summary.ServiceError == "" {
			title := "Mihomo 实测完成"
			if summary.Stopped {
				title = "Mihomo 实测已停止"
			}
			body := fmt.Sprintf("实测 %d 个节点，测活通过 %d 个，传输失败 %d 个，耗时 %.1f 秒。", summary.Total, summary.Success, summary.TransportFailures, summary.ElapsedSeconds)
			if summary.Mode == "proxyip" {
				body = fmt.Sprintf("ProxyIP 候选 %d 个，Cloudflare CDN 可达 %d 个，未通过 %d 个，未验证 %d 个，耗时 %.1f 秒。", summary.CandidateTotal, summary.CandidateSuccess, summary.CandidateRejected, summary.CandidateUntested, summary.ElapsedSeconds)
			}
			s.notifyOS(title, body)
		}
		s.emit("mihomo:complete", summary)
	}()

	s.emit("scan:progress", ScanProgress{Phase: "prepare", Message: "正在获取并解析订阅"})
	data, source, usedGitHubProxy, err := fetchMihomoSubscription(ctx, options.SubscriptionInput)
	if isGitHubSubscriptionHost(mustSubscriptionHost(options.SubscriptionInput)) {
		if usedGitHubProxy {
			s.emit("scan:log", ScanLog{Message: "GitHub 订阅已使用当前可用的 GitHub Proxy 加速下载。"})
		} else {
			s.emit("scan:log", ScanLog{Message: "内置 GitHub 代理组暂无可用代理，改用原始订阅地址。"})
		}
	}
	if err != nil {
		summary.ServiceError = err.Error()
		s.emit("scan:error", ScanError{Message: err.Error()})
		return
	}
	mihomoMode := options.MihomoMode
	if mihomoMode != "proxyip" && mihomoMode != "server" {
		mihomoMode = "original"
	}
	summary.Mode = mihomoMode
	var candidates []string
	if mihomoMode != "original" {
		rawCandidates := splitProxyIPInputs(options.ProxyIPCandidates)
		if mihomoMode == "proxyip" {
			seen := make(map[string]struct{}, len(rawCandidates))
			rejectedCount := 0
			rejectedSamples := make([]string, 0, 3)
			for _, candidate := range rawCandidates {
				validated, validationErr := validateMihomoProxyIPCandidate(ctx, candidate)
				if validationErr != nil {
					rejectedCount++
					if len(rejectedSamples) < cap(rejectedSamples) {
						rejectedSamples = append(rejectedSamples, candidate+"："+validationErr.Error())
					}
					continue
				}
				if _, exists := seen[validated]; exists {
					continue
				}
				seen[validated] = struct{}{}
				candidates = append(candidates, validated)
			}
			if rejectedCount > 0 {
				message := fmt.Sprintf("[ProxyIP 候选过滤] 跳过 %d 个非公网、官方网段或格式不正确的地址", rejectedCount)
				if len(rejectedSamples) > 0 {
					message += "；示例：" + strings.Join(rejectedSamples, "；")
				}
				s.emit("scan:log", ScanLog{Message: message})
			}
		} else {
			seen := make(map[string]struct{}, len(rawCandidates))
			for _, candidate := range rawCandidates {
				host, port, hasPort, parseErr := edgetunnel.ParseServerCandidate(candidate)
				if parseErr != nil {
					s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[跳过 Server 候选] %s | %v", candidate, parseErr)})
					continue
				}
				normalized := host
				if strings.Contains(host, ":") {
					normalized = "[" + host + "]"
				}
				if hasPort {
					normalized = net.JoinHostPort(host, port)
				}
				if _, exists := seen[normalized]; exists {
					continue
				}
				seen[normalized] = struct{}{}
				candidates = append(candidates, normalized)
			}
		}
		if len(candidates) == 0 {
			message := "没有有效的候选地址可供 Server 替换"
			if mihomoMode == "proxyip" {
				message = "没有符合条件的 Worker ProxyIP 候选；需要公网且不属于 Cloudflare 官方 CDN 网段的反代地址，实际连通性将在注入后通过 Cloudflare Trace 验证"
			}
			summary.ServiceError = message
			s.emit("scan:error", ScanError{Message: message})
			return
		}
	}

	// ProxyIP injection has two independent checks: remote API prefiltering is
	// an optimization, while the final verdict comes from the real Mihomo test.
	// If the API is unavailable or cannot confirm a candidate, try only a small
	// locally validated subset instead of aborting the node test.
	apiValidatedCandidates := make(map[string]struct{})
	if mihomoMode == "proxyip" {
		checker := (edgetunnel.ProxyIPChecker{
			Endpoint:       options.WorkerEndpoint,
			Token:          options.WorkerToken,
			Provider:       "auto",
			OnNetworkRoute: s.proxyAPINetworkRouteLogger(),
		}).DetectAPI(ctx)
		summary.ProxyIPProvider = string(checker.APIProvider())
		s.emit("scan:log", ScanLog{Message: "正在筛选 ProxyIP 候选；最终是否可用以 Mihomo 实际连接结果为准。"})
		s.emit("scan:progress", ScanProgress{Phase: "mihomo-resolve", Done: 0, Total: len(candidates), Message: fmt.Sprintf("正在准备 %d 个候选地址", len(candidates))})

		resolvedCandidates := make([]string, 0, len(candidates))
		seenResolved := make(map[string]struct{}, len(candidates))
		processed := 0
		addResolved := func(items []edgetunnel.ProxyIPResolveItem) {
			for _, item := range items {
				if item.Error != "" {
					summary.ProxyIPAPIErrors++
				}
				for _, target := range item.Targets {
					validated, validationErr := validateMihomoProxyIPCandidate(ctx, target)
					if validationErr != nil {
						continue
					}
					if _, exists := seenResolved[validated]; exists {
						continue
					}
					seenResolved[validated] = struct{}{}
					resolvedCandidates = append(resolvedCandidates, validated)
				}
			}
		}

		// Resolve a small first chunk, then verify one real candidate before
		// resolving the rest of the library. Report each chunk to keep progress
		// moving even when some inputs require DNS resolution.
		var resolveErr error
		for processed < len(candidates) && len(resolvedCandidates) == 0 {
			if ctx.Err() != nil {
				return
			}
			end := min(processed+15, len(candidates))
			resolved, err := checker.ResolveMany(ctx, candidates[processed:end])
			addResolved(resolved)
			processed = end
			resolveErr = err
			s.emit("scan:progress", ScanProgress{Phase: "mihomo-resolve", Done: processed, Total: len(candidates), Message: fmt.Sprintf("已准备 %d/%d 个候选地址", processed, len(candidates))})
			if resolveErr != nil {
				summary.ProxyIPAPIErrors++
				break
			}
		}

		apiResults := make([]edgetunnel.ProxyCheckResult, 0, len(resolvedCandidates))
		rejectedCandidates := make(map[string]struct{})
		if len(resolvedCandidates) > 0 && ctx.Err() == nil {
			first, preflightErr := preflightProxyIPCandidate(ctx, checker, resolvedCandidates[0])
			if preflightErr != nil {
				summary.ProxyIPAPIErrors++
				s.emit("scan:log", ScanLog{Message: "远程筛选服务暂不可用，将改用少量候选进行 Mihomo 实测。"})
			} else if isProxyIPAPICapabilityError(first.RuntimeError) {
				summary.ProxyIPAPIErrors++
				summary.ProxyIPAPIFormat = first.ResponseFormat
				s.emit("scan:log", ScanLog{Message: "远程服务暂不支持所需探测，将改用少量候选进行 Mihomo 实测。"})
			} else {
				summary.ProxyIPAPIFormat = first.ResponseFormat
				apiResults = append(apiResults, first)
				if processed < len(candidates) {
					resolved, err := checker.ResolveMany(ctx, candidates[processed:])
					addResolved(resolved)
					processed = len(candidates)
					s.emit("scan:progress", ScanProgress{Phase: "mihomo-resolve", Done: processed, Total: len(candidates), Message: fmt.Sprintf("已准备 %d/%d 个候选地址", processed, len(candidates))})
					if err != nil {
						summary.ProxyIPAPIErrors++
						s.emit("scan:log", ScanLog{Message: "部分候选无法完成远程解析，继续使用已解析地址。"})
					}
				}
				summary.ProxyIPAPITotal = len(resolvedCandidates)
				s.emit("scan:progress", ScanProgress{Phase: "mihomo-preflight", Done: 1, Total: len(resolvedCandidates), Message: fmt.Sprintf("正在远程筛选候选 1/%d", len(resolvedCandidates))})
				if len(resolvedCandidates) > 1 {
					remaining, checkErr := checker.CheckBatchWithProgress(ctx, resolvedCandidates[1:], func(done, total int) {
						progressDone := min(1+done, len(resolvedCandidates))
						s.emit("scan:progress", ScanProgress{Phase: "mihomo-preflight", Done: progressDone, Total: len(resolvedCandidates), Message: fmt.Sprintf("正在远程筛选候选 %d/%d", progressDone, len(resolvedCandidates))})
					})
					apiResults = append(apiResults, remaining...)
					if checkErr != nil {
						summary.ProxyIPAPIErrors++
						s.emit("scan:log", ScanLog{Message: "远程筛选未能完成全部候选，继续使用已取得的结果。"})
					}
				}
			}
		}

		summary.ProxyIPAPITotal = len(resolvedCandidates)
		// Prefer a lower remote probe time, but only retain confirmed positives.
		sort.SliceStable(apiResults, func(i, j int) bool {
			left, leftOK := proxyCheckLatencyMS(apiResults[i].ResponseTime)
			right, rightOK := proxyCheckLatencyMS(apiResults[j].ResponseTime)
			if leftOK != rightOK {
				return leftOK
			}
			return leftOK && left < right
		})
		submittedCandidates := make(map[string]struct{}, len(resolvedCandidates))
		for _, candidate := range resolvedCandidates {
			submittedCandidates[mihomoProxyIPCandidateKey(candidate)] = struct{}{}
		}
		seenAPIResults := make(map[string]struct{}, len(apiResults))
		validCandidates := make([]string, 0, len(apiResults))
		for index := range apiResults {
			result := &apiResults[index]
			edgetunnel.NormalizeProxyCheckResult(result)
			key := mihomoProxyIPCandidateKey(result.Candidate)
			// Only accept a response for an endpoint that was actually submitted.
			// This prevents malformed or mismatched API payloads from injecting an
			// unrelated address into the Mihomo configuration.
			if _, submitted := submittedCandidates[key]; key == "" || !submitted {
				summary.ProxyIPAPIErrors++
				continue
			}
			if _, duplicate := seenAPIResults[key]; duplicate {
				continue
			}
			seenAPIResults[key] = struct{}{}
			// A response without a recognized schema or with a runtime error is
			// unresolved, not an authoritative negative.
			if result.RuntimeError != "" || strings.TrimSpace(result.ResponseFormat) == "" {
				summary.ProxyIPAPIErrors++
				continue
			}
			if result.Success {
				validCandidates = append(validCandidates, result.Candidate)
				summary.ProxyIPAPIValid++
			} else {
				// Only a well-formed candidate-level negative is authoritative.
				summary.ProxyIPAPIInvalid++
				rejectedCandidates[key] = struct{}{}
			}
		}
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("远程筛选结果：有效 %d · 无效 %d · 未确认 %d。", summary.ProxyIPAPIValid, summary.ProxyIPAPIInvalid, summary.ProxyIPAPIErrors)})
		if len(validCandidates) == 0 {
			fallback := mihomoProxyIPFallbackCandidates(ctx, resolvedCandidates, candidates, rejectedCandidates)
			if len(fallback) == 0 {
				if len(rejectedCandidates) > 0 && summary.ProxyIPAPIErrors == 0 {
					summary.ServiceError = "远程 ProxyIP 检测已明确判定候选无效，未继续注入这些地址。"
				} else if len(rejectedCandidates) > 0 {
					summary.ServiceError = "远程检测已排除明确无效的 ProxyIP；其余候选未取得可用结论，没有可安全继续实测的地址。"
				} else {
					summary.ServiceError = "没有可用于 Mihomo 实测的公网 ProxyIP 候选。"
				}
				s.emit("scan:error", ScanError{Message: summary.ServiceError})
				return
			}
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf("远程筛选未能确认候选；排除已明确无效的 %d 个地址后，使用 %d 个未判定候选进行 Mihomo 实测。", len(rejectedCandidates), len(fallback))})
			candidates = fallback
		} else {
			if len(validCandidates) > maxMihomoProxyIPCandidates {
				s.emit("scan:log", ScanLog{Message: fmt.Sprintf("从 %d 个有效候选中选取探测耗时较短的 %d 个进行节点实测。", len(validCandidates), maxMihomoProxyIPCandidates)})
				validCandidates = validCandidates[:maxMihomoProxyIPCandidates]
			}
			for _, candidate := range validCandidates {
				apiValidatedCandidates[mihomoProxyIPCandidateKey(candidate)] = struct{}{}
			}
			candidates = validCandidates
		}
	}

	concurrency := normalizeMihomoConcurrency(options.MihomoConcurrency)
	speedConcurrency := normalizeMihomoSpeedConcurrency(options.MihomoSpeedConcurrency)
	speedLimit := make(chan struct{}, speedConcurrency)
	tasks, notes, err := buildMihomoTasks(data, source, candidates, mihomoMode)
	for _, note := range notes {
		s.emit("scan:log", ScanLog{Message: note})
	}
	if err != nil {
		summary.ServiceError = err.Error()
		s.emit("scan:error", ScanError{Message: err.Error()})
		return
	}
	if mihomoMode == "proxyip" {
		for index := range tasks {
			if tasks[index].baseline {
				continue
			}
			_, tasks[index].proxyIPAPIValidated = apiValidatedCandidates[mihomoProxyIPCandidateKey(tasks[index].proxyIP)]
		}
	}
	summary.Total = len(tasks)
	if mihomoMode == "original" {
		uriCount := 0
		for _, task := range tasks {
			if strings.TrimSpace(task.shareURI) != "" {
				uriCount++
			}
		}
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("URI 导出数据：已保留 %d/%d 个原始分享链接", uriCount, len(tasks))})
	}
	for _, task := range tasks {
		if task.baseline {
			summary.BaselineTotal++
		} else {
			summary.CandidateTotal++
		}
	}
	speedURLInput := mihomoFirstNonEmpty(options.MihomoSpeedTestURL, options.SpeedTestURL)
	speedTestURL := configureMihomoRuntime(speedURLInput, options.MihomoSpeedTest)
	summary.Results = make([]MihomoResult, len(tasks))
	modeLabel := "原订阅节点"
	candidateLabel := "候选替换"
	if mihomoMode == "proxyip" {
		modeLabel, candidateLabel = "Worker ProxyIP 注入组合 + 原节点基准", "Worker ProxyIP 候选"
	} else if mihomoMode == "server" {
		modeLabel, candidateLabel = "Server 替换组合 + 原节点基准", "Server 候选"
	}
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("Mihomo：%s；解析 %d 个任务（%s %d 个，原节点基准 %d 个）；Google 204 测活并发 %d，解锁目标并发 %d，下载测速并发 %d", modeLabel, len(tasks), candidateLabel, summary.CandidateTotal, summary.BaselineTotal, concurrency, mihomoTargetConcurrency, speedConcurrency)})
	if options.MihomoSpeedTest && speedTestURL != "" {
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("Mihomo 下载测速目标：%s", speedTestURL)})
	}
	s.emit("scan:progress", ScanProgress{Phase: "mihomo", Done: 0, Total: len(tasks), Message: "已解析代理节点，准备并发实测"})
	if mihomoMode == "proxyip" {
		s.emit("scan:log", ScanLog{Message: "Worker ProxyIP 只接受非 Cloudflare 官方 CDN 网段的公网反代地址。它写入 EdgeTunnel Path 的 proxyip 参数，改变 Worker 访问 Cloudflare CDN 失败时的回退出口；节点 Server、端口、UUID、SNI、Host 和传输参数保持不变。"})
	} else if mihomoMode == "server" {
		s.emit("scan:log", ScanLog{Message: "正在替换客户端连接 EdgeTunnel 的 Server 地址；候选带端口时使用候选端口，不带端口时保留节点原端口。TLS SNI、WebSocket Host、Path、UUID 和传输参数保持不变。"})
	}

	targetLimit := make(chan struct{}, mihomoTargetConcurrency)
	jobs := make(chan int)
	var wg sync.WaitGroup
	var resultMu sync.Mutex
	done := 0
	workerCount := min(concurrency, len(tasks))
	var nodeNameMu sync.Mutex
	nodeNameCounters := make(map[string]int)
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if ctx.Err() != nil {
					return
				}
				task := tasks[index]
				result := runMihomoTask(ctx, task, options.MihomoMediaCheck, options.MihomoSpeedTest, speedTestURL, targetLimit, speedLimit)
				if mihomoMode == "proxyip" && !task.baseline && result.TransportStatus == "connected" && !result.Cloudflare && ctx.Err() == nil {
					baseTask := task
					fallbacks := task.proxyIPFallbacks
					for _, fallback := range fallbacks {
						if ctx.Err() != nil || result.Cloudflare {
							break
						}
						s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[尝试备用 ProxyIP] %s | 首选地址未通过，正在测试 %s", baseTask.sourceName, fallback)})
						retryTask, retryErr := buildMihomoProxyIPFallbackTask(baseTask, fallback, func() bool {
							_, ok := apiValidatedCandidates[mihomoProxyIPCandidateKey(fallback)]
							return ok
						}())
						if retryErr != nil {
							s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[备用 ProxyIP 跳过] %s | %s", baseTask.sourceName, retryErr.Error())})
							continue
						}
						task = retryTask
						result = runMihomoTask(ctx, task, options.MihomoMediaCheck, options.MihomoSpeedTest, speedTestURL, targetLimit, speedLimit)
						if result.Cloudflare {
							s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[备用 ProxyIP 可用] %s | %s", task.sourceName, task.proxyIP)})
						} else {
							detail := mihomoFirstNonEmpty(result.Error, result.Checks["cloudflare"].Detail, result.Checks["transport"].Detail, "Cloudflare Trace 未通过")
							s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[备用 ProxyIP 未通过] %s | %s | %s", task.sourceName, task.proxyIP, detail)})
						}
					}
				}
				// Apply one deterministic, URI/YAML-safe name after all test tags are known.
				finalizeMihomoResultName(&result, nodeNameCounters, &nodeNameMu)
				summary.Results[index] = result
				passed := result.Success
				if mihomoMode == "proxyip" {
					passed = result.Cloudflare
				}
				resultMu.Lock()
				if tasks[index].baseline {
					if passed {
						summary.BaselineSuccess++
					}
				} else {
					if passed {
						summary.Success++
						summary.CandidateSuccess++
					} else if mihomoMode == "proxyip" {
						if !result.CloudflareChecked {
							summary.CandidateUntested++
						} else {
							summary.CandidateRejected++
						}
					}
					if result.TransportStatus == "failed" || result.TransportStatus == "error" {
						if mihomoMode == "proxyip" {
							summary.CandidateTransportFailures++
						}
					}
				}
				if result.TransportStatus == "failed" {
					summary.TransportFailures++
				}
				done++
				current := done
				alive := summary.Success
				resultMu.Unlock()
				label := result.Name
				if label == "" {
					label = result.Server
				}
				if result.TransportStatus == "error" {
					s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[节点配置错误] %s | %s", label, mihomoFirstNonEmpty(result.Error, "无法创建代理客户端"))})
				} else if result.TransportStatus == "failed" {
					s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[Google 204 测活失败] %s | %s；已跳过测速和解锁检测", label, mihomoFirstNonEmpty(result.Checks["transport"].Detail, "未能取得 HTTP 204"))})
				} else if mihomoMode == "proxyip" {
					openAITag := mihomoOpenAITagLabel(result)
					if result.Cloudflare {
						s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[Cloudflare CDN 可达] %s | %s | Trace IP=%s | 地区=%s | 机房=%s | %d ms", label, openAITag, result.CFExitIP, result.CFLocation, result.CFColo, result.LatencyMS)})
					} else if !result.CloudflareChecked {
						detail := mihomoFirstNonEmpty(result.Error, result.Checks["transport"].Detail, "没有收到 Cloudflare HTTP 响应")
						s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[ProxyIP 候选未完成验证] %s | %s | %s", label, openAITag, detail)})
					} else {
						detail := mihomoFirstNonEmpty(result.Checks["cloudflare"].Detail, result.Checks["cloudflare"].Value, result.Error, "Cloudflare Trace 未通过")
						s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[Cloudflare CDN 未通过] %s | %s | %s", label, openAITag, detail)})
					}
				} else if result.Success {
					s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[测活通过] %s | OpenAI=%s | Google=%s | YouTube=%s | Netflix=%s | Disney+=%s | Gemini=%s | TikTok=%s | %d ms", label, mihomoLogStatus(result.Checks["openai_web"]), mihomoLogStatus(result.Checks["google"]), mihomoLogStatus(result.Checks["youtube"]), mihomoLogStatus(result.Checks["netflix"]), mihomoLogStatusWithDetail(result.Checks["disney"]), mihomoLogStatus(result.Checks["gemini"]), mihomoLogStatus(result.Checks["tiktok"]), result.LatencyMS)})
				} else {
					s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[测活失败] %s | %s", label, mihomoFirstNonEmpty(result.Error, "代理连接未建立"))})
				}
				s.emit("scan:progress", ScanProgress{Phase: "mihomo", Done: current, Total: len(tasks), Alive: alive, Qualified: alive, Message: fmt.Sprintf("Mihomo 实测 %d/%d", current, len(tasks))})
			}
		}()
	}
feedLoop:
	for i := range tasks {
		select {
		case <-ctx.Done():
			break feedLoop
		case jobs <- i:
		}
	}
	close(jobs)
	wg.Wait()
	if ctx.Err() == nil {
		s.enrichMihomoExitMetadata(ctx, summary.Results, task.ISPAPIKeys{
			IPAPI: options.IPInfoAPIKey, ProxyCheck: options.IPInfoAPIKeyProxyCheck,
			IPLocate: options.IPInfoAPIKeyIPLocate, IPData: options.IPInfoAPIKeyIPData,
		})
	}
	if ctx.Err() == nil {
		// Rebuild names in source order after metadata enrichment so numbering is
		// deterministic and country fallback information is reflected in YAML/URI.
		nameCounters := make(map[string]int)
		for i := range summary.Results {
			if summary.Results[i].Name == "" && summary.Results[i].Server == "" {
				continue
			}
			finalizeMihomoResultName(&summary.Results[i], nameCounters, nil)
		}
	}
	if mihomoMode == "proxyip" {
		compareProxyIPExitIPs(summary.Results)
	}
	if ctx.Err() == nil {
		s.emit("scan:progress", ScanProgress{Phase: "complete", Done: len(tasks), Total: len(tasks), Alive: summary.Success, Qualified: summary.Success, Message: "Mihomo 实测完成"})
		if summary.BaselineTotal > 0 {
			if mihomoMode == "proxyip" {
				gptWeb, gptPlus, sameExit, changedExit := 0, 0, 0, 0
				for _, item := range summary.Results {
					if item.Baseline {
						continue
					}
					if item.OpenAIWeb {
						gptWeb++
					}
					if item.OpenAIClient {
						gptPlus++
					}
					if item.ProxyIPExitComparison == "same" {
						sameExit++
					}
					if item.ProxyIPExitComparison == "changed" {
						changedExit++
					}
				}
				s.emit("scan:log", ScanLog{Message: fmt.Sprintf("Worker ProxyIP 检测完成：Cloudflare CDN 可达 %d/%d；GPT 可用 %d（GPT⁺ %d）；出口 IP 与原节点相同 %d、不同 %d（仅作对照，不能单独证明参数是否生效）；Trace 未通过 %d；未完成验证 %d（入口/链路失败 %d）；原节点基准可达 %d/%d", summary.CandidateSuccess, summary.CandidateTotal, gptWeb, gptPlus, sameExit, changedExit, summary.CandidateRejected, summary.CandidateUntested, summary.CandidateTransportFailures, summary.BaselineSuccess, summary.BaselineTotal)})
				if summary.BaselineSuccess > 0 && summary.CandidateSuccess > 0 {
					s.emit("scan:log", ScanLog{Message: "说明：原节点基准中已有可直接访问 Cloudflare CDN 的节点。对这些节点，Worker 可能没有触发 ProxyIP 回退；本次只能确认注入参数后 CDN 可达，不能证明该候选反代实际被调用。需要通过 Worker 侧日志确认回退分支，或在直连失败的网络条件下复测。"})
				} else if summary.BaselineSuccess == 0 && summary.CandidateSuccess > 0 {
					s.emit("scan:log", ScanLog{Message: "说明：原节点基准未通过 Cloudflare CDN 探测，而注入候选后通过；这与 ProxyIP 回退生效的预期一致。"})
				} else if summary.BaselineSuccess > 0 && summary.CandidateSuccess == 0 {
					s.emit("scan:log", ScanLog{Message: "诊断：原节点可访问 Cloudflare CDN，但注入 Worker ProxyIP 后未通过。请检查候选反代是否支持 Cloudflare CDN 连接、端口是否正确，以及当前 Worker 是否识别该 Path 参数。"})
				} else {
					s.emit("scan:log", ScanLog{Message: "诊断：原节点和注入候选均未通过 Cloudflare CDN 探测。先检查原节点 Server、DNS、TLS / SNI、Host，再检查 Worker 版本与 ProxyIP 反代入口。"})
				}
			} else {
				variantLabel := "Server 替换组合"
				if mihomoMode != "server" {
					variantLabel = "替换组合"
				}
				s.emit("scan:log", ScanLog{Message: fmt.Sprintf("Mihomo 检测完成：%s测活通过 %d/%d；原节点基准测活通过 %d/%d；测活失败 %d 个", variantLabel, summary.CandidateSuccess, summary.CandidateTotal, summary.BaselineSuccess, summary.BaselineTotal, summary.TransportFailures)})
				if summary.BaselineSuccess > 0 && summary.CandidateSuccess == 0 {
					s.emit("scan:log", ScanLog{Message: "诊断：原节点基准可用，但所有 Server 替换组合均未建立连接。检查候选地址和端口是否开放，并确认原节点 SNI、Host 与该入口匹配。"})
				} else if summary.BaselineSuccess == 0 && summary.CandidateSuccess == 0 {
					s.emit("scan:log", ScanLog{Message: "诊断：原节点基准和 Server 替换组合均未建立代理连接；先检查原节点 Server、DNS、TLS / SNI、Host 和传输配置。"})
				}
			}
		} else {
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf("Mihomo 检测完成：%d/%d 个节点 Google 204 测活通过；测活失败 %d 个", summary.Success, summary.Total, summary.TransportFailures)})
		}
	} else {
		s.emit("scan:log", ScanLog{Message: "Mihomo 实测已停止，保留已完成结果"})
	}
	// Remove zero-value entries for tasks that were never dispatched after cancellation.
	if ctx.Err() != nil {
		filtered := summary.Results[:0]
		for _, result := range summary.Results {
			if result.Name != "" || result.Server != "" || result.Error != "" {
				filtered = append(filtered, result)
			}
		}
		summary.Results = filtered
	}
}

func runMihomoProxyIPTask(ctx context.Context, result MihomoResult, client *http.Client, targetLimit chan struct{}) MihomoResult {
	var (
		cloudflareOK, cloudflareReceived              bool
		cloudflareStatus                              int
		cloudflareLocation, cloudflareIP              string
		cloudflareErr                                 error
		homeOK, cookiesOK, clientOK                   bool
		homeIP, homeLoc, homeColo                     string
		homeErr, cookiesErr, clientErr                error
		cloudflareRan, homeRan, cookiesRan, clientRan bool
	)
	var wg sync.WaitGroup
	launch := func(run func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = runMihomoTarget(ctx, targetLimit, func() string { return errorString(run()) })
		}()
	}
	launch(func() error {
		cloudflareRan = true
		cloudflareOK, cloudflareReceived, cloudflareStatus, cloudflareLocation, cloudflareIP, cloudflareErr = mihomocheck.CheckCloudflareDetailed(client)
		return cloudflareErr
	})
	launch(func() error {
		homeRan = true
		homeOK, homeIP, homeLoc, homeColo, homeErr = checkChatGPTHome(client)
		return homeErr
	})
	launch(func() error {
		cookiesRan = true
		cookiesOK, cookiesErr = mihomocheck.CheckOpenAICookies(client)
		return cookiesErr
	})
	launch(func() error {
		clientRan = true
		clientOK, clientErr = mihomocheck.CheckOpenAIClient(client)
		return clientErr
	})
	wg.Wait()

	result.Cloudflare = cloudflareOK
	result.CloudflareChecked = cloudflareReceived
	result.CloudflareStatusCode = cloudflareStatus
	result.ChatGPT = homeOK
	result.OpenAIWeb = cookiesOK || clientOK
	result.OpenAIClient = cookiesOK && clientOK
	result.CFExitIP = mihomoFirstNonEmpty(homeIP, cloudflareIP)
	result.CFLocation = mihomoFirstNonEmpty(homeLoc, cloudflareLocation)
	result.CFColo = homeColo
	result.CFExitIPKnown, result.CFExitIPOfficial = cloudflareip.Check(result.CFExitIP)
	if net.ParseIP(homeIP) != nil {
		result.Cloudflare = true
		result.CloudflareChecked = true
		result.CloudflareStatusCode = http.StatusOK
	}

	if result.Cloudflare {
		result.Checks["cloudflare"] = MihomoTargetCheck{Status: "available", Value: "Cloudflare CDN 可访问，Trace / 204 检测通过"}
	} else if cloudflareReceived {
		result.Checks["cloudflare"] = makeMihomoTargetCheck(false, "Cloudflare 有响应，但 Trace 未通过", cloudflareErr)
	} else {
		result.Checks["cloudflare"] = MihomoTargetCheck{Status: "not_tested", Value: "未收到 Cloudflare HTTP 响应", Detail: cloudflareErrString(cloudflareErr)}
	}
	if homeRan {
		result.Checks["chatgpt"] = makeMihomoTargetCheck(homeOK, "ChatGPT 首页 HTTP 可访问", homeErr)
	} else {
		result.Checks["chatgpt"] = MihomoTargetCheck{Status: "not_tested", Value: "未检测（任务已取消）"}
	}
	if cookiesRan {
		switch {
		case cookiesErr != nil:
			result.Checks["openai_cookies"] = makeMihomoTargetCheck(false, "", cookiesErr)
		case cookiesOK:
			result.Checks["openai_cookies"] = MihomoTargetCheck{Status: "available", Value: "cookie_requirements 未标记 unsupported_country"}
		default:
			result.Checks["openai_cookies"] = MihomoTargetCheck{Status: "restricted", Value: "cookie_requirements 标记 unsupported_country"}
		}
	} else {
		result.Checks["openai_cookies"] = MihomoTargetCheck{Status: "not_tested", Value: "未检测（任务已取消）"}
	}
	if clientRan {
		switch {
		case clientErr != nil:
			result.Checks["openai_ios"] = makeMihomoTargetCheck(false, "", clientErr)
		case clientOK:
			result.Checks["openai_ios"] = MihomoTargetCheck{Status: "available", Value: "客户端地区信号未发现地区 / VPN 限制标记"}
		default:
			result.Checks["openai_ios"] = MihomoTargetCheck{Status: "restricted", Value: "客户端地区信号发现 unsupported_country / vpn 标记"}
		}
	} else {
		result.Checks["openai_ios"] = MihomoTargetCheck{Status: "not_tested", Value: "未检测（任务已取消）"}
	}
	if result.OpenAIWeb {
		result.Checks["openai_web"] = MihomoTargetCheck{Status: "available", Value: "Web 检测通过（Cookie / 客户端地区信号至少一项通过）"}
	} else if cookiesErr != nil || clientErr != nil {
		checkErr := cookiesErr
		if checkErr == nil {
			checkErr = clientErr
		}
		result.Checks["openai_web"] = makeMihomoTargetCheck(false, "", checkErr)
	} else if cookiesRan && clientRan {
		result.Checks["openai_web"] = MihomoTargetCheck{Status: "restricted", Value: "Cookie 与客户端地区信号均标记地区 / VPN 不支持"}
	} else {
		result.Checks["openai_web"] = MihomoTargetCheck{Status: "not_tested", Value: "未检测（任务已取消）"}
	}
	if result.OpenAIClient {
		result.Checks["openai_client"] = MihomoTargetCheck{Status: "available", Value: "客户端检测通过（Cookie 与客户端地区信号均通过）"}
	} else if result.OpenAIWeb {
		result.Checks["openai_client"] = MihomoTargetCheck{Status: "partial", Value: "仅部分地区检测通过；客户端可用性未确认"}
	} else if cookiesRan && clientRan {
		result.Checks["openai_client"] = MihomoTargetCheck{Status: "restricted", Value: "客户端地区检测未通过"}
	} else {
		result.Checks["openai_client"] = MihomoTargetCheck{Status: "not_tested", Value: "未检测（任务已取消）"}
	}
	for _, key := range []string{"chatgpt_session", "openai_api", "google", "google_country", "youtube", "netflix", "disney", "gemini", "tiktok"} {
		result.Checks[key] = MihomoTargetCheck{Status: "not_tested", Value: "未检测", Detail: "Worker ProxyIP 模式只验证 Cloudflare CDN 与 OpenAI Cookie / 客户端地区信号"}
	}

	cloudflareResponded := cloudflareRan && (cloudflareErr == nil || cloudflareReceived)
	openAIResponded := (homeRan && (homeErr == nil || !isMihomoTransportFailure(homeErr))) ||
		(cookiesRan && (cookiesErr == nil || !isMihomoTransportFailure(cookiesErr))) ||
		(clientRan && (clientErr == nil || !isMihomoTransportFailure(clientErr)))
	switch {
	case cloudflareResponded || openAIResponded:
		result.TransportStatus = "connected"
		result.Checks["transport"] = MihomoTargetCheck{Status: "available", Value: "Cloudflare / OpenAI 目标已收到 HTTP 响应"}
	case ctx.Err() != nil:
		result.TransportStatus = "unknown"
		result.Checks["transport"] = MihomoTargetCheck{Status: "not_tested", Value: "任务已取消"}
	case isMihomoProxyHandshakeFailure(cloudflareErr) || isMihomoTransportFailure(homeErr) || isMihomoTransportFailure(cookiesErr) || isMihomoTransportFailure(clientErr):
		result.TransportStatus = "failed"
		result.Checks["transport"] = MihomoTargetCheck{Status: "failed", Value: "代理连接未建立", Detail: mihomoFirstNonEmpty(cloudflareErrString(cloudflareErr), errorString(homeErr), errorString(cookiesErr), errorString(clientErr))}
	default:
		result.TransportStatus = "unknown"
		result.Checks["transport"] = MihomoTargetCheck{Status: "unknown", Value: "尚未确认代理链路"}
	}
	for index, err := range []error{cloudflareErr, homeErr, cookiesErr, clientErr} {
		if err != nil {
			message := err.Error()
			if index == 0 && result.Cloudflare {
				message = "Cloudflare 204 / 备用 Trace 预检未通过，但 ChatGPT Cloudflare Trace 已通过：" + message
			}
			result.Error = appendError(result.Error, message)
		}
	}
	result.Success = result.Cloudflare
	if !result.Success && result.Error == "" {
		result.Error = "未能通过 Cloudflare CDN 检测；ProxyIP 候选不能据此判定为可用"
	}
	return result
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// mihomoShareURI serializes the effective Mihomo proxy mapping into a
// client-importable share URI. It deliberately uses the post-rewrite mapping,
// so Server/ProxyIP variants export their effective endpoint rather than the
// original subscription endpoint.
//
// The serializer only emits protocols with a defined/common share-link form.
// Unsupported protocols return an empty string instead of producing a
// misleading or incomplete link.
func mihomoShareURI(m map[string]any) string {
	get := func(key string) string { return mihomoMapString(m, key) }
	proto := strings.ToLower(get("type"))
	switch proto {
	case "shadowsocks":
		proto = "ss"
	case "socks":
		proto = "socks5"
	}
	server := strings.TrimSpace(get("server"))
	port := mihomoMapPort(m["port"])
	if server == "" || port < 1 || port > 65535 {
		return ""
	}
	address := net.JoinHostPort(server, strconv.Itoa(port))
	name := get("name")

	q := url.Values{}
	add := func(key, value string) {
		if value = strings.TrimSpace(value); value != "" && value != "<nil>" {
			q.Set(key, value)
		}
	}
	addBool := func(key string, value any) {
		if enabled, ok := value.(bool); ok && enabled {
			q.Set(key, "1")
		}
	}
	addALPN := func() {
		alpn := mihomoStringList(m["alpn"])
		if alpn == "" {
			alpn = mihomoStringList(mihomoNestedMap(m, "tls")["alpn"])
		}
		add("alpn", strings.ReplaceAll(alpn, ", ", ","))
	}

	tlsMap := mihomoNestedMap(m, "tls")
	tlsEnabled := false
	switch value := m["tls"].(type) {
	case bool:
		tlsEnabled = value
	case map[string]any:
		tlsEnabled = value["enabled"] != false
	}
	reality := mihomoNestedMap(m, "reality-opts")
	if nested := mihomoNestedMap(tlsMap, "reality-opts"); len(nested) > 0 {
		reality = nested
	}
	addTLS := func() {
		if len(reality) > 0 {
			add("security", "reality")
			add("pbk", mihomoFirstNonEmpty(mihomoMapString(reality, "public-key"), mihomoMapString(reality, "public_key")))
			add("sid", mihomoFirstNonEmpty(mihomoMapString(reality, "short-id"), mihomoMapString(reality, "short_id")))
		} else if tlsEnabled {
			add("security", "tls")
		}
		add("sni", mihomoFirstNonEmpty(get("servername"), get("sni"), mihomoMapString(tlsMap, "servername"), mihomoMapString(tlsMap, "server-name")))
		add("fp", mihomoFirstNonEmpty(get("client-fingerprint"), mihomoMapString(tlsMap, "client-fingerprint"), mihomoMapString(tlsMap, "fingerprint")))
		addALPN()
		addBool("allowInsecure", m["skip-cert-verify"])
		if len(tlsMap) > 0 {
			addBool("allowInsecure", tlsMap["insecure"])
		}
	}
	addName := func(uri string) string {
		if name == "" {
			return uri
		}
		return uri + "#" + url.PathEscape(name)
	}

	switch proto {
	case "vless", "trojan":
		user := get("uuid")
		if proto == "trojan" {
			user = get("password")
		}
		if user == "" {
			return ""
		}
		network := strings.ToLower(get("network"))
		if network != "" && network != "tcp" {
			add("type", network)
		}
		switch network {
		case "ws":
			ws := mihomoNestedMap(m, "ws-opts")
			add("path", mihomoMapString(ws, "path"))
			add("host", mihomoFirstNonEmpty(mihomoMapString(mihomoNestedMap(ws, "headers"), "Host"), mihomoMapString(mihomoNestedMap(ws, "headers"), "host")))
		case "grpc":
			grpc := mihomoNestedMap(m, "grpc-opts")
			add("serviceName", mihomoMapString(grpc, "grpc-service-name"))
		case "xhttp", "splithttp":
			xhttp := mihomoNestedMap(m, "xhttp-opts")
			add("path", mihomoMapString(xhttp, "path"))
			add("host", mihomoMapString(xhttp, "host"))
			add("mode", mihomoMapString(xhttp, "mode"))
		case "httpupgrade":
			h := mihomoNestedMap(m, "http-upgrade-opts")
			add("path", mihomoMapString(h, "path"))
			add("host", mihomoFirstNonEmpty(mihomoMapString(mihomoNestedMap(h, "headers"), "Host"), mihomoMapString(mihomoNestedMap(h, "headers"), "host")))
		}
		addTLS()
		add("flow", get("flow"))
		if proto == "vless" {
			add("encryption", mihomoFirstNonEmpty(get("encryption"), "none"))
		}
		return addName(proto + "://" + url.User(user).String() + "@" + address + querySuffix(q))

	case "ss":
		method, password := get("cipher"), get("password")
		if method == "" || password == "" {
			return ""
		}
		userinfo := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + password))
		if plugin := get("plugin"); plugin != "" {
			options := mihomoNestedMap(m, "plugin-opts")
			parts := []string{plugin}
			for _, key := range []string{"mode", "tls", "host", "path", "mux", "skip-cert-verify"} {
				value, exists := options[key]
				if !exists || value == nil {
					continue
				}
				switch typed := value.(type) {
				case bool:
					if typed {
						parts = append(parts, key)
					}
				case string:
					if typed != "" {
						parts = append(parts, key+"="+typed)
					}
				default:
					parts = append(parts, key+"="+fmt.Sprint(value))
				}
			}
			add("plugin", strings.Join(parts, ";"))
		}
		return addName("ss://" + userinfo + "@" + address + querySuffix(q))

	case "vmess":
		payload := map[string]string{
			"v": "2", "ps": name, "add": server, "port": strconv.Itoa(port),
			"id": get("uuid"), "aid": get("alterId"), "scy": get("cipher"),
			"net": mihomoFirstNonEmpty(get("network"), "tcp"), "tls": "",
		}
		if payload["aid"] == "" || payload["aid"] == "<nil>" {
			payload["aid"] = "0"
		}
		if payload["scy"] == "" || payload["scy"] == "<nil>" {
			payload["scy"] = "auto"
		}
		if payload["id"] == "" {
			return ""
		}
		switch payload["net"] {
		case "ws":
			ws := mihomoNestedMap(m, "ws-opts")
			payload["path"] = mihomoMapString(ws, "path")
			payload["host"] = mihomoFirstNonEmpty(mihomoMapString(mihomoNestedMap(ws, "headers"), "Host"), mihomoMapString(mihomoNestedMap(ws, "headers"), "host"))
		case "grpc":
			payload["path"] = mihomoMapString(mihomoNestedMap(m, "grpc-opts"), "grpc-service-name")
		}
		if tlsEnabled || len(reality) > 0 {
			payload["tls"] = "tls"
			payload["sni"] = mihomoFirstNonEmpty(get("servername"), get("sni"), mihomoMapString(tlsMap, "servername"))
		}
		if fp := mihomoFirstNonEmpty(get("client-fingerprint"), mihomoMapString(tlsMap, "client-fingerprint")); fp != "" {
			payload["fp"] = fp
		}
		if alpn := mihomoStringList(m["alpn"]); alpn != "" {
			payload["alpn"] = strings.ReplaceAll(alpn, ", ", ",")
		}
		encoded, err := json.Marshal(payload)
		if err != nil {
			return ""
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(encoded)

	case "hysteria2", "hy2":
		password := get("password")
		if password == "" {
			return ""
		}
		add("sni", mihomoFirstNonEmpty(get("sni"), get("servername")))
		add("obfs", get("obfs"))
		add("obfs-password", get("obfs-password"))
		add("alpn", strings.ReplaceAll(mihomoStringList(m["alpn"]), ", ", ","))
		addBool("insecure", m["skip-cert-verify"])
		add("upmbps", get("up"))
		add("downmbps", get("down"))
		return addName("hysteria2://" + url.User(password).String() + "@" + address + querySuffix(q))

	case "tuic":
		uuid, password := get("uuid"), get("password")
		if uuid == "" || password == "" {
			return ""
		}
		add("congestion_control", get("congestion-controller"))
		add("udp_relay_mode", get("udp-relay-mode"))
		add("sni", mihomoFirstNonEmpty(get("sni"), get("servername")))
		add("alpn", strings.ReplaceAll(mihomoStringList(m["alpn"]), ", ", ","))
		addBool("allowInsecure", m["skip-cert-verify"])
		return addName("tuic://" + url.UserPassword(uuid, password).String() + "@" + address + querySuffix(q))

	case "anytls":
		password := get("password")
		if password == "" {
			return ""
		}
		add("sni", mihomoFirstNonEmpty(get("sni"), get("servername")))
		add("alpn", strings.ReplaceAll(mihomoStringList(m["alpn"]), ", ", ","))
		addBool("insecure", m["skip-cert-verify"])
		return addName("anytls://" + url.User(password).String() + "@" + address + querySuffix(q))

	case "socks5", "http":
		scheme := proto
		if proto == "http" && tlsEnabled {
			scheme = "https"
		}
		var user *url.Userinfo
		username, password := get("username"), get("password")
		if username != "" || password != "" {
			user = url.UserPassword(username, password)
		}
		prefix := scheme + "://"
		if user != nil {
			prefix += user.String() + "@"
		}
		return addName(prefix + address)
	}
	return ""
}

func querySuffix(values url.Values) string {
	if len(values) == 0 {
		return ""
	}
	return "?" + values.Encode()
}

func runMihomoTask(ctx context.Context, task mihomoTask, mediaCheck, speedTest bool, speedURL string, targetLimit, speedLimit chan struct{}) (result MihomoResult) {
	result.Name = task.name
	result.ProxyIP = task.proxyIP
	result.ProxyIPAPIValidated = task.proxyIPAPIValidated
	result.ServerCandidate = task.serverCandidate
	result.ServerOverride = task.serverOverride
	result.Baseline = task.baseline
	result.SourceID = task.sourceID
	result.Protocol = strings.ToUpper(mihomoMapString(task.mapping, "type"))
	result.Network, result.TLS, result.Reality, result.SNI, result.Host, result.Flow, result.Cipher, result.ALPN, result.Fingerprint = mihomoProxyNodeDetails(task.mapping)
	result.Server = mihomoMapString(task.mapping, "server")
	result.Port = mihomoMapPort(task.mapping["port"])
	result.Checks = make(map[string]MihomoTargetCheck)
	result.ProxyConfigYAML = marshalMihomoProxyConfig(task.mapping)
	result.ShareURI = task.shareURI
	if result.ShareURI == "" {
		result.ShareURI = mihomoShareURI(task.mapping)
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			result.Success = false
			result.TransportStatus = "unknown"
			result.Error = fmt.Sprintf("Mihomo 检测异常: %v", recovered)
		}
	}()

	client, createErr := mihomocheck.CreateClientWithContext(ctx, task.mapping)
	if createErr != nil || client == nil || client.Client == nil {
		result.TransportStatus = "error"
		result.Error = "节点配置无法创建代理客户端"
		if createErr != nil {
			result.Error += ": " + createErr.Error()
		}
		result.Checks["transport"] = MihomoTargetCheck{Status: "error", Value: "代理客户端创建失败", Detail: result.Error}
		return result
	}
	var closeOnce sync.Once
	closeClient := func() { closeOnce.Do(client.Close) }
	stopCancel := context.AfterFunc(ctx, closeClient)
	defer stopCancel()
	defer closeClient()

	if targetLimit == nil {
		targetLimit = make(chan struct{}, 8)
	}
	// Every Mihomo test starts with the same strict liveness gate. Only an exact
	// HTTP 204 from Google allows the node to proceed to service and speed checks.
	if !applyMihomoLiveness(ctx, client.Client, &result) {
		return result
	}
	if task.cloudflareOnly {
		proxyIPResult := runMihomoProxyIPTask(ctx, result, client.Client, targetLimit)
		proxyIPResult.Google = true
		proxyIPResult.LatencyMS = result.LatencyMS
		proxyIPResult.TransportStatus = "connected"
		proxyIPResult.Success = proxyIPResult.Cloudflare
		proxyIPResult.Checks["google"] = result.Checks["google"]
		proxyIPResult.Checks["transport"] = result.Checks["transport"]
		return proxyIPResult
	}
	// Google HTTP 204 is already confirmed. Run unlock and speed checks in parallel.
	targetErrors := make([]string, 14)
	var cloudflareOK, cloudflareReceived bool
	var cloudflareStatus int
	var cloudflareLocation, cloudflareIP string
	var cloudflareErr error
	var chatGPTExitIP, chatGPTLoc, chatGPTColo string
	var chatGPTOK, chatGPTSessionOK, openAIAPIOK, netflixOK bool
	var netflixStatusCode int
	var tikTokRegion string
	var chatGPTErr, cookieErr, clientErr, sessionErr, apiErr error
	var googleCountryErr, youtubeErr, netflixErr, disneyErr, geminiErr, tikTokErr error
	var openAICookiesOK, openAIClientOK bool
	var googleCountry, youtubePageRegion string
	var speedMBps float64
	var speedErr error
	var disneyStatus mihomocheck.DisneyStatus
	var geminiStatus mihomocheck.GeminiStatus
	var wg sync.WaitGroup
	launchWithLimit := func(index int, limit chan struct{}, check func() string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			targetErrors[index] = runMihomoTarget(ctx, limit, check)
		}()
	}
	launch := func(index int, check func() string) { launchWithLimit(index, targetLimit, check) }

	launch(13, func() string {
		cloudflareOK, cloudflareReceived, cloudflareStatus, cloudflareLocation, cloudflareIP, cloudflareErr = mihomocheck.CheckCloudflareDetailed(client.Client)
		if cloudflareErr != nil {
			return "Cloudflare CDN: " + cloudflareErr.Error()
		}
		return ""
	})
	launch(0, func() string {
		var err error
		chatGPTOK, chatGPTExitIP, chatGPTLoc, chatGPTColo, err = checkChatGPTHome(client.Client)
		chatGPTErr = err
		if err != nil {
			return "ChatGPT 网页: " + err.Error()
		}
		return ""
	})
	launch(1, func() string {
		openAICookiesOK, cookieErr = mihomocheck.CheckOpenAICookies(client.Client)
		if cookieErr != nil {
			return "OpenAI Cookie: " + cookieErr.Error()
		}
		return ""
	})
	launch(2, func() string {
		openAIClientOK, clientErr = mihomocheck.CheckOpenAIClient(client.Client)
		if clientErr != nil {
			return "OpenAI 客户端地区信号: " + clientErr.Error()
		}
		return ""
	})
	launch(3, func() string {
		chatGPTSessionOK, sessionErr = mihomocheck.CheckChatGPTSession(client.Client)
		if sessionErr != nil {
			return "ChatGPT 登录态: " + sessionErr.Error()
		}
		return ""
	})
	launch(4, func() string {
		openAIAPIOK, apiErr = mihomocheck.CheckOpenAIAPI(client.Client)
		if apiErr != nil {
			return "OpenAI API: " + apiErr.Error()
		}
		return ""
	})
	if mediaCheck {
		launch(5, func() string {
			googleCountry, googleCountryErr = mihomocheck.GetGoogleCountry(client.Client)
			if googleCountryErr != nil {
				return "Google 政策地区: " + googleCountryErr.Error()
			}
			return ""
		})
	}
	if mediaCheck {
		launch(7, func() string {
			youtubePageRegion, youtubeErr = mihomocheck.CheckYoutube(client.Client)
			if youtubeErr != nil {
				return "YouTube: " + youtubeErr.Error()
			}
			return ""
		})
		launch(8, func() string {
			netflixOK, netflixStatusCode, netflixErr = mihomocheck.CheckNetflix(client.Client)
			if netflixErr != nil {
				return "Netflix: " + netflixErr.Error()
			}
			return ""
		})
		launch(9, func() string {
			disneyStatus, disneyErr = mihomocheck.CheckDisneyDetailed(client.Client)
			if disneyErr != nil {
				return "Disney+: " + disneyErr.Error()
			}
			return ""
		})
		launch(10, func() string {
			geminiStatus, geminiErr = mihomocheck.CheckGemini(client.Client)
			if geminiErr != nil && !errors.Is(geminiErr, mihomocheck.ErrGeminiBotDetected) {
				return "Gemini: " + geminiErr.Error()
			}
			return ""
		})
		launch(11, func() string {
			tikTokRegion, tikTokErr = mihomocheck.CheckTikTok(client.Client)
			if tikTokErr != nil {
				return "TikTok: " + tikTokErr.Error()
			}
			return ""
		})
	}
	if speedTest {
		launchWithLimit(12, speedLimit, func() string {
			speedMBpsVal, err := measureMihomoSpeed(ctx, client.Client.Transport, speedURL, 20<<20, 10*time.Second)
			speedErr = err
			if err != nil {
				return "测速: " + err.Error()
			}
			speedMBps = speedMBpsVal
			return ""
		})
	}

	wg.Wait()
	if speedErr == nil && speedMBps > 0 {
		result.SpeedMBps = speedMBps
	}
	result.ChatGPT = chatGPTOK
	result.ChatGPTSession = chatGPTSessionOK
	result.OpenAIAPI = openAIAPIOK
	result.Google = true // The mandatory Google HTTP 204 preflight already passed.
	result.Netflix, result.NetflixStatus = netflixOK, netflixStatusCode
	result.TikTok = tikTokRegion
	if googleCountry != "" {
		result.GoogleCountry = googleCountry
	}
	result.OpenAIWeb = openAICookiesOK || openAIClientOK
	result.OpenAIClient = openAICookiesOK && openAIClientOK
	if mediaCheck {
		region, fallback, noPremium := mihomocheck.ResolveYouTubeRegion(youtubePageRegion, googleCountry)
		result.YouTubeFallback = fallback
		if region != "" {
			result.YouTube = region
			if noPremium {
				result.YouTube += "⁻"
			}
		}
		if fallback {
			targetErrors[7] = ""
		}
		if errors.Is(geminiErr, mihomocheck.ErrGeminiBotDetected) && googleCountry != "" {
			geminiStatus = mihomocheck.CheckGeminiByCountry(googleCountry)
			geminiErr = nil
			result.GeminiFallback = true
		}
		result.Gemini = geminiStatus.Label()
		result.Disney, result.DisneyKnown = disneyStatus.Supported, disneyStatus.Determined
		result.DisneySoon, result.DisneyBanned = disneyStatus.Soon, disneyStatus.Banned
		result.DisneyRegion = disneyStatus.Region
		result.DisneyStage, result.DisneyReason = disneyStatus.Stage, disneyStatus.Reason
	}

	result.Cloudflare = cloudflareOK
	result.CloudflareChecked = cloudflareReceived
	result.CloudflareStatusCode = cloudflareStatus
	result.CFExitIP = mihomoFirstNonEmpty(chatGPTExitIP, cloudflareIP)
	result.CFLocation = mihomoFirstNonEmpty(chatGPTLoc, cloudflareLocation)
	result.CFColo = chatGPTColo
	result.CFExitIPKnown, result.CFExitIPOfficial = cloudflareip.Check(result.CFExitIP)
	if net.ParseIP(chatGPTExitIP) != nil {
		result.Cloudflare = true
		result.CloudflareChecked = true
		if !cloudflareOK {
			result.CloudflareStatusCode = http.StatusOK
		}
		result.Checks["cloudflare"] = MihomoTargetCheck{Status: "available", Value: "ChatGPT Cloudflare Trace 返回有效出口 IP"}
	} else if cloudflareOK {
		value := "Cloudflare CDN 可访问"
		if cloudflareStatus == http.StatusNoContent {
			value = "Cloudflare generate_204 返回 HTTP 204"
		}
		result.Checks["cloudflare"] = MihomoTargetCheck{Status: "available", Value: value}
	} else if cloudflareReceived {
		result.Checks["cloudflare"] = makeMihomoTargetCheck(false, "Cloudflare 有 HTTP 响应，但 CDN / Trace 检查未通过", cloudflareErr)
	} else {
		result.Checks["cloudflare"] = MihomoTargetCheck{Status: "not_tested", Value: "未收到 Cloudflare HTTP 响应", Detail: cloudflareErrString(cloudflareErr)}
	}
	for index, targetErr := range targetErrors {
		if targetErr == "" {
			continue
		}
		if index == 13 && result.Cloudflare {
			targetErr = "Cloudflare 204 / 备用 Trace 预检未通过，但 ChatGPT Cloudflare Trace 已通过：" + strings.TrimPrefix(targetErr, "Cloudflare CDN: ")
		}
		result.Error = appendError(result.Error, targetErr)
	}
	if ctx.Err() != nil {
		result.Error = appendError(result.Error, ctx.Err().Error())
		return result
	}

	result.Checks["chatgpt"] = makeMihomoTargetCheck(result.ChatGPT, "ChatGPT 首页 HTTP 可访问（不代表地区解锁或已登录）", chatGPTErr)
	result.Checks["chatgpt_session"] = makeMihomoTargetCheck(result.ChatGPTSession, "已检测到登录态", sessionErr)
	if !result.ChatGPTSession && sessionErr == nil {
		result.Checks["chatgpt_session"] = MihomoTargetCheck{Status: "not_logged_in", Value: "未登录或无会话 Cookie"}
	}
	if cookieErr != nil {
		result.Checks["openai_cookies"] = makeMihomoTargetCheck(false, "", cookieErr)
	} else if openAICookiesOK {
		result.Checks["openai_cookies"] = MihomoTargetCheck{Status: "available", Value: "cookie_requirements 未标记 unsupported_country"}
	} else {
		result.Checks["openai_cookies"] = MihomoTargetCheck{Status: "restricted", Value: "cookie_requirements 标记 unsupported_country"}
	}
	if clientErr != nil {
		result.Checks["openai_ios"] = makeMihomoTargetCheck(false, "", clientErr)
	} else if openAIClientOK {
		result.Checks["openai_ios"] = MihomoTargetCheck{Status: "available", Value: "客户端地区信号未发现地区 / VPN 限制标记"}
	} else {
		result.Checks["openai_ios"] = MihomoTargetCheck{Status: "restricted", Value: "客户端地区信号发现 unsupported_country / vpn 标记"}
	}
	if result.OpenAIWeb {
		result.Checks["openai_web"] = MihomoTargetCheck{Status: "available", Value: "Web 检测通过（Cookie / 客户端地区信号至少一项通过）"}
	} else if cookieErr != nil || clientErr != nil {
		checkErr := cookieErr
		if checkErr == nil {
			checkErr = clientErr
		}
		result.Checks["openai_web"] = makeMihomoTargetCheck(false, "", checkErr)
	} else {
		result.Checks["openai_web"] = MihomoTargetCheck{Status: "restricted", Value: "Cookie 与客户端地区信号均标记地区 / VPN 不支持"}
	}
	if result.OpenAIClient {
		result.Checks["openai_client"] = MihomoTargetCheck{Status: "available", Value: "客户端检测通过（Cookie 与客户端地区信号均通过）"}
	} else if result.OpenAIWeb {
		result.Checks["openai_client"] = MihomoTargetCheck{Status: "partial", Value: "仅部分地区检测通过；客户端可用性未确认"}
	} else {
		result.Checks["openai_client"] = MihomoTargetCheck{Status: "restricted", Value: "客户端地区检测未通过"}
	}
	if result.OpenAIAPI {
		result.Checks["openai_api"] = MihomoTargetCheck{Status: "reachable", Value: "API 服务端有响应（未验证 API Key）"}
	} else {
		result.Checks["openai_api"] = makeMihomoTargetCheck(false, "", apiErr)
	}
	result.Checks["google"] = MihomoTargetCheck{Status: "available", Value: "Google generate_204 返回 HTTP 204，测活通过"}
	if mediaCheck {
		if result.GoogleCountry != "" {
			result.Checks["google_country"] = MihomoTargetCheck{Status: "available", Value: "Google Country version = " + result.GoogleCountry}
		} else {
			result.Checks["google_country"] = MihomoTargetCheck{Status: "unknown", Value: "Google 政策页未取得地区码"}
		}
		switch {
		case result.YouTubeFallback && result.YouTube != "" && !strings.HasSuffix(result.YouTube, "⁻"):
			detail := "Google 政策页地区兜底；YouTube Premium 未完成独立验证"
			if youtubeErr != nil {
				detail += "；YouTube 页面请求失败：" + youtubeErr.Error()
			}
			result.Checks["youtube"] = MihomoTargetCheck{Status: "partial", Value: result.YouTube + " · 使用 Google 政策地区", Detail: detail}
		case youtubeErr != nil:
			result.Checks["youtube"] = makeMihomoTargetCheck(false, "", youtubeErr)
		case result.YouTube == "CN":
			result.Checks["youtube"] = MihomoTargetCheck{Status: "restricted", Value: "CN · YouTube 不可用"}
		case result.YouTube == "BLOCKED":
			result.Checks["youtube"] = MihomoTargetCheck{Status: "restricted", Value: "YouTube 返回地区 / 网络限制响应"}
		case strings.HasSuffix(result.YouTube, "⁻") && strings.TrimSuffix(result.YouTube, "⁻") != "":
			result.Checks["youtube"] = MihomoTargetCheck{Status: "available", Value: strings.TrimSuffix(result.YouTube, "⁻") + " · YouTube 可访问；Premium 不支持"}
		case result.YouTube == "⁻":
			result.Checks["youtube"] = MihomoTargetCheck{Status: "unknown", Value: "检测到 Premium 不支持标记，但未取得地区码"}
		case result.YouTube != "":
			value := strings.TrimSuffix(result.YouTube, "⁻") + " · YouTube 地区"
			if result.YouTubeFallback {
				value += "（Google 政策页兜底）"
			}
			if strings.HasSuffix(result.YouTube, "⁻") {
				value += "；Premium 不支持"
				result.Checks["youtube"] = MihomoTargetCheck{Status: "available", Value: value}
			} else if result.YouTubeFallback {
				value += "；Premium 未完成独立验证"
				result.Checks["youtube"] = MihomoTargetCheck{Status: "partial", Value: value}
			} else {
				value += "；Premium 地区标记正常"
				result.Checks["youtube"] = MihomoTargetCheck{Status: "available", Value: value}
			}
		default:
			result.Checks["youtube"] = MihomoTargetCheck{Status: "unknown", Value: "页面未返回可识别的地区标记"}
		}
		if netflixErr != nil {
			result.Checks["netflix"] = makeMihomoTargetCheck(false, "", netflixErr)
		} else if result.Netflix {
			result.Checks["netflix"] = MihomoTargetCheck{Status: "available", Value: "测试标题 81280792 返回 HTTP 200"}
		} else {
			result.Checks["netflix"] = MihomoTargetCheck{Status: "unavailable", Value: fmt.Sprintf("测试标题 81280792 返回 HTTP %d（要求 200）", result.NetflixStatus)}
		}
		if disneyErr != nil {
			result.Checks["disney"] = makeMihomoTargetCheck(false, "", disneyErr)
		} else if result.DisneyKnown && result.Disney {
			result.Checks["disney"] = MihomoTargetCheck{Status: "available", Value: "Disney+ 地区支持", Detail: fmt.Sprintf("%s 阶段：%s", result.DisneyStage, result.DisneyReason)}
		} else if result.DisneyBanned {
			result.Checks["disney"] = MihomoTargetCheck{Status: "restricted", Value: "Disney+ IP 被服务端拒绝", Detail: fmt.Sprintf("%s 阶段：%s", result.DisneyStage, result.DisneyReason)}
		} else if result.DisneySoon {
			result.Checks["disney"] = MihomoTargetCheck{Status: "restricted", Value: "Disney+ 当前地区尚未正式支持（Soon）", Detail: fmt.Sprintf("%s 阶段：%s", result.DisneyStage, result.DisneyReason)}
		} else if result.DisneyKnown {
			result.Checks["disney"] = MihomoTargetCheck{Status: "restricted", Value: "Disney+ 当前出口地区不受支持", Detail: fmt.Sprintf("%s 阶段：%s", result.DisneyStage, result.DisneyReason)}
		} else {
			result.Checks["disney"] = MihomoTargetCheck{Status: "unknown", Value: "Disney+ 未返回明确的地区支持标记，无法判定", Detail: result.DisneyReason}
		}
		if geminiErr != nil {
			result.Checks["gemini"] = makeMihomoTargetCheck(false, "", geminiErr)
		} else if geminiStatus.Region == "" {
			result.Checks["gemini"] = MihomoTargetCheck{Status: "unknown", Value: geminiStatus.Label()}
		} else if result.GeminiFallback {
			result.Checks["gemini"] = MihomoTargetCheck{Status: "partial", Value: result.Gemini + "（Gemini 触发人机验证，使用 Google 政策地区兜底）"}
		} else {
			switch geminiStatus.Access {
			case mihomocheck.GeminiAccessBlocked:
				result.Checks["gemini"] = MihomoTargetCheck{Status: "restricted", Value: result.Gemini}
			case mihomocheck.GeminiAccessSuspect:
				result.Checks["gemini"] = MihomoTargetCheck{Status: "suspect", Value: result.Gemini}
			default:
				if geminiStatus.Region == "" {
					result.Checks["gemini"] = MihomoTargetCheck{Status: "unknown", Value: "Gemini 页面未提供 viewer session 地区标记，无法判定"}
				} else {
					result.Checks["gemini"] = MihomoTargetCheck{Status: "available", Value: result.Gemini}
				}
			}
		}
		if tikTokErr != nil {
			result.Checks["tiktok"] = makeMihomoTargetCheck(false, "", tikTokErr)
		} else if result.TikTok != "" {
			result.Checks["tiktok"] = MihomoTargetCheck{Status: "available", Value: "页面返回 region = " + result.TikTok}
		} else {
			result.Checks["tiktok"] = MihomoTargetCheck{Status: "unknown", Value: "TikTok 未返回 region 国家码，无法判定"}
		}
	} else {
		for _, key := range []string{"google_country", "youtube", "netflix", "disney", "gemini", "tiktok"} {
			result.Checks[key] = MihomoTargetCheck{Status: "not_tested", Value: "未检测", Detail: "已关闭媒体平台检测"}
		}
	}

	// Service-region restrictions do not change the passed Google 204 liveness gate.
	result.Success = result.TransportStatus == "connected"
	return result
}

func cloudflareErrString(err error) string {
	if err == nil {
		return ""
	}
	return "Cloudflare Trace: " + err.Error()
}

func mihomoLogStatusWithDetail(check MihomoTargetCheck) string {
	value := mihomoLogStatus(check)
	if check.Detail == "" {
		return value
	}
	detail := strings.Join(strings.Fields(check.Detail), " ")
	if len(detail) > 160 {
		detail = detail[:157] + "..."
	}
	return value + "（" + detail + "）"
}

func compareProxyIPExitIPs(results []MihomoResult) {
	baseline := make(map[string]string)
	for _, result := range results {
		if result.Baseline && result.SourceID != "" && net.ParseIP(result.CFExitIP) != nil {
			baseline[result.SourceID] = net.ParseIP(result.CFExitIP).String()
		}
	}
	for i := range results {
		if results[i].Baseline || results[i].SourceID == "" {
			continue
		}
		baseIP := baseline[results[i].SourceID]
		candidateIP := net.ParseIP(results[i].CFExitIP)
		if baseIP == "" || candidateIP == nil {
			results[i].ProxyIPExitComparison = "unknown"
		} else if baseIP == candidateIP.String() {
			results[i].ProxyIPExitComparison = "same"
		} else {
			results[i].ProxyIPExitComparison = "changed"
		}
	}
}

func mihomoOpenAITagLabel(result MihomoResult) string {
	if result.OpenAIClient {
		return "OpenAI=GPT⁺"
	}
	if result.OpenAIWeb {
		return "OpenAI=GPT"
	}
	if result.Checks["openai_web"].Status == "not_tested" {
		return "OpenAI=未检测"
	}
	return "OpenAI=未通过"
}

func mihomoLogStatus(check MihomoTargetCheck) string {
	if check.Value != "" {
		return check.Value
	}
	if check.Status != "" {
		return check.Status
	}
	return "未检测"
}

func makeMihomoTargetCheck(ok bool, value string, err error) MihomoTargetCheck {
	if ok {
		return MihomoTargetCheck{Status: "available", Value: value}
	}
	if err == nil {
		return MihomoTargetCheck{Status: "unavailable", Value: "目标未通过检测"}
	}
	message := strings.ToLower(err.Error())
	status := "error"
	switch {
	case isMihomoTransportFailure(err):
		status = "transport_error"
	case strings.Contains(message, "challenge"), strings.Contains(message, "captcha"), strings.Contains(message, "人机验证"), strings.Contains(message, "http 429"):
		status = "challenge"
	case strings.Contains(message, "http 403"), strings.Contains(message, "http 451"), strings.Contains(message, "地区或网络限制"):
		status = "restricted"
	}
	return MihomoTargetCheck{Status: status, Value: mihomoStatusLabel(status), Detail: err.Error()}
}

func mihomoStatusLabel(status string) string {
	switch status {
	case "transport_error":
		return "代理连接失败"
	case "challenge":
		return "触发人机验证"
	case "restricted":
		return "地区或网络受限"
	case "error":
		return "检测异常"
	default:
		return "未通过检测"
	}
}

func isMihomoProxyHandshakeFailure(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "failed to dial websocket") ||
		strings.Contains(message, "websocket: bad handshake") ||
		strings.Contains(message, "websocket handshake") ||
		(strings.Contains(message, "unexpected status: 502") && strings.Contains(message, "websocket"))
}

func isMihomoTransportFailure(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "unexpected status: 502") && strings.Contains(message, "websocket") {
		return true
	}
	for _, marker := range []string{
		"failed to dial websocket", "websocket: bad handshake", "websocket handshake",
		"failed to dial", "connection refused", "connection reset", "network is unreachable",
		"no such host", "i/o timeout", "context deadline exceeded", "context canceled", "tls handshake timeout",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func formatMihomoTransportError(err error) string {
	if err == nil {
		return "代理连接未建立；目标服务未检测"
	}
	message := err.Error()
	lower := strings.ToLower(message)
	if strings.Contains(lower, "502") && strings.Contains(lower, "websocket") {
		return "代理 WebSocket 握手失败：上游返回 HTTP 502；已跳过其他目标检测"
	}
	if len(message) > 180 {
		message = message[:180] + "…"
	}
	return "代理连接未建立：" + message + "；已跳过其他目标检测"
}

func runMihomoTarget(ctx context.Context, limit chan struct{}, check func() string) string {
	var lastError string
	for attempt := range 3 {
		select {
		case limit <- struct{}{}:
			if ctx.Err() != nil {
				<-limit
				return ""
			}
			lastError = check()
			<-limit
		case <-ctx.Done():
			return ""
		}
		if lastError == "" || !isMihomoTransportFailure(errors.New(lastError)) || attempt == 2 {
			return lastError
		}
		delay := time.Duration(200*(attempt+1)+rand.IntN(150)) * time.Millisecond
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ""
		case <-timer.C:
		}
	}
	return lastError
}

func appendError(current, next string) string {
	if next == "" {
		return current
	}
	if current == "" {
		return next
	}
	return current + "; " + next
}

func mihomoFirstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func mihomoMapString(mapping map[string]any, key string) string {
	value, ok := mapping[key]
	if !ok || value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

func configureMihomoRuntime(speedURL string, speedEnabled bool) string {
	if !speedEnabled {
		return ""
	}
	speedURL = strings.TrimSpace(speedURL)
	if speedURL == "" {
		speedURL = "https://speed.cloudflare.com/__down?bytes=20000000"
	} else if !strings.HasPrefix(speedURL, "http://") && !strings.HasPrefix(speedURL, "https://") {
		speedURL = "https://" + speedURL
	}
	return speedURL
}

func inspectMihomoSubscription(data []byte, source string) (SubscriptionInfo, error) {
	if decoded, err := edgetunnel.DecodeSubscription(data); err == nil {
		nodes, parseErr := edgetunnel.ParseSubscription(decoded)
		if parseErr == nil {
			info := SubscriptionInfo{NodeCount: len(nodes), Nodes: make([]SubscriptionNodeInfo, 0, len(nodes))}
			for _, node := range nodes {
				mappings, mapErr := mihomocheck.ParseSubscriptionData([]byte(node.URI), source)
				if mapErr != nil || len(mappings) == 0 {
					continue
				}
				mapping := mappings[0]
				config, marshalErr := yaml.Marshal(mapping)
				if marshalErr != nil {
					continue
				}
				tls := mihomoNestedMap(mapping, "tls")
				reality := mihomoNestedMap(mapping, "reality-opts")
				ws := mihomoNestedMap(mapping, "ws-opts")
				grpc := mihomoNestedMap(mapping, "grpc-opts")
				info.Nodes = append(info.Nodes, SubscriptionNodeInfo{
					Name: node.Name, Scheme: node.Scheme, Server: node.Server, Port: node.Port,
					ProxyIP: node.ProxyIP, HasUUID: node.HasUUID, SNI: node.SNI, Host: node.Host,
					Network: node.Network, HasPath: node.Path != "", TLS: mapping["tls"] != nil && mapping["tls"] != false,
					Reality: len(reality) > 0, Fingerprint: mihomoFirstNonEmpty(mihomoMapString(tls, "fingerprint"), mihomoMapString(mapping, "client-fingerprint")),
					Flow: mihomoMapString(mapping, "flow"), Cipher: mihomoMapString(mapping, "cipher"), ALPN: mihomoStringList(mapping["alpn"]),
					ServiceName: mihomoMapString(grpc, "grpc-service-name"), Path: mihomoFirstNonEmpty(mihomoMapString(ws, "path"), mihomoMapString(mapping, "path")),
					ConfigYAML: string(config), RawURI: node.URI, ShareURI: node.URI, Source: source,
				})
			}
			return info, nil
		}
	}

	mappings, err := mihomocheck.ParseSubscriptionData(data, source)
	if err != nil {
		return SubscriptionInfo{}, fmt.Errorf("Mihomo 订阅解析失败: %w", err)
	}
	info := SubscriptionInfo{NodeCount: len(mappings), Nodes: make([]SubscriptionNodeInfo, 0, len(mappings))}
	for _, mapping := range mappings {
		tls := mihomoNestedMap(mapping, "tls")
		ws := mihomoNestedMap(mapping, "ws-opts")
		grpc := mihomoNestedMap(mapping, "grpc-opts")
		xhttp := mihomoNestedMap(mapping, "xhttp-opts")
		headers := mihomoNestedMap(ws, "headers")
		host := mihomoMapString(headers, "Host")
		if host == "" {
			host = mihomoMapString(headers, "host")
		}
		path := mihomoMapString(ws, "path")
		serviceName := mihomoMapString(grpc, "grpc-service-name")
		if path == "" {
			path = serviceName
		}
		if path == "" {
			path = mihomoMapString(xhttp, "path")
		}
		if host == "" {
			host = mihomoMapString(xhttp, "host")
		}
		uuid := mihomoMapString(mapping, "uuid")
		reality := mihomoNestedMap(mapping, "reality-opts")
		tlsEnabled := mapping["tls"] != nil && mapping["tls"] != false
		fingerprint := mihomoFirstNonEmpty(mihomoMapString(tls, "fingerprint"), mihomoMapString(mapping, "client-fingerprint"))
		flow := mihomoMapString(mapping, "flow")
		cipher := mihomoMapString(mapping, "cipher")
		alpn := mihomoStringList(mapping["alpn"])
		if alpn == "" {
			alpn = mihomoStringList(tls["alpn"])
		}
		config, marshalErr := yaml.Marshal(mapping)
		if marshalErr != nil {
			return SubscriptionInfo{}, fmt.Errorf("序列化节点 %q 失败: %w", mihomoMapString(mapping, "name"), marshalErr)
		}
		info.Nodes = append(info.Nodes, SubscriptionNodeInfo{
			Name: mihomoMapString(mapping, "name"), Scheme: mihomoMapString(mapping, "type"),
			Server: mihomoMapString(mapping, "server"), Port: mihomoMapPort(mapping["port"]),
			HasUUID: uuid != "", SNI: mihomoFirstNonEmpty(mihomoMapString(mapping, "servername"), mihomoMapString(mapping, "sni"), mihomoMapString(tls, "servername"), mihomoMapString(tls, "sni")),
			Host: host, Network: mihomoMapString(mapping, "network"), HasPath: path != "", TLS: tlsEnabled,
			Reality: len(reality) > 0, Fingerprint: fingerprint, Flow: flow, Cipher: cipher, ALPN: alpn,
			ServiceName: serviceName, Path: path, ConfigYAML: string(config), ShareURI: mihomoShareURI(mapping), Source: source,
		})
	}
	return info, nil
}

func mihomoStringList(value any) string {
	switch values := value.(type) {
	case []string:
		return strings.Join(values, ", ")
	case []any:
		parts := make([]string, 0, len(values))
		for _, item := range values {
			if text := strings.TrimSpace(fmt.Sprint(item)); text != "" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, ", ")
	case string:
		return strings.TrimSpace(values)
	default:
		return ""
	}
}

func mihomoNestedMap(mapping map[string]any, key string) map[string]any {
	value, _ := mapping[key].(map[string]any)
	return value
}

func mihomoMapPort(value any) int {
	switch port := value.(type) {
	case int:
		return port
	case int32:
		return int(port)
	case int64:
		return int(port)
	case uint16:
		return int(port)
	case uint32:
		return int(port)
	case float64:
		return int(port)
	case string:
		parsed, _ := strconv.Atoi(strings.TrimSpace(port))
		return parsed
	default:
		return 0
	}
}

func checkChatGPTHome(client *http.Client) (bool, string, string, string, error) {
	var exitIP, loc, colo string
	var traceErr error

	traceReq, err := http.NewRequest(http.MethodGet, "https://chatgpt.com/cdn-cgi/trace", nil)
	if err == nil {
		traceReq.Header.Set("User-Agent", "CloudflareBestIP/1.0 (+https://github.com/sinspired/CloudflareBestIP)")
		traceResp, requestErr := client.Do(traceReq)
		if requestErr != nil {
			traceErr = requestErr
		} else {
			traceBody, readErr := io.ReadAll(io.LimitReader(traceResp.Body, 16*1024))
			_ = traceResp.Body.Close()
			if readErr != nil {
				traceErr = readErr
			} else if traceResp.StatusCode >= http.StatusOK && traceResp.StatusCode < http.StatusMultipleChoices {
				for _, line := range strings.Split(string(traceBody), "\n") {
					key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
					if !ok {
						continue
					}
					switch key {
					case "ip":
						exitIP = value
					case "loc":
						loc = value
					case "colo":
						colo = value
					}
				}
			} else {
				traceErr = fmt.Errorf("trace HTTP %d", traceResp.StatusCode)
			}
		}
	} else {
		traceErr = err
	}

	req, err := http.NewRequest(http.MethodGet, "https://chatgpt.com/", nil)
	if err != nil {
		return false, exitIP, loc, colo, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := client.Do(req)
	if err != nil {
		if traceErr != nil {
			return false, exitIP, loc, colo, fmt.Errorf("首页请求失败: %v；Trace 请求失败: %w", err, traceErr)
		}
		return false, exitIP, loc, colo, err
	}
	defer resp.Body.Close()
	if strings.EqualFold(resp.Header.Get("Cf-Mitigated"), "challenge") {
		return false, exitIP, loc, colo, errors.New("触发 Cloudflare 人机验证")
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusBadRequest {
		return false, exitIP, loc, colo, fmt.Errorf("首页 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return false, exitIP, loc, colo, err
	}
	lower := strings.ToLower(string(body))
	if strings.Contains(lower, "cf-chl-") || strings.Contains(lower, "challenge-platform") || strings.Contains(lower, "just a moment") {
		return false, exitIP, loc, colo, errors.New("页面触发 Cloudflare 人机验证")
	}
	return true, exitIP, loc, colo, nil
}

func measureMihomoSpeed(ctx context.Context, transport http.RoundTripper, speedURL string, maxBytes int64, sampleWindow time.Duration) (float64, error) {
	if transport == nil {
		return 0, errors.New("代理 Transport 不可用")
	}
	if maxBytes <= 0 {
		maxBytes = 20 << 20
	}
	if sampleWindow <= 0 {
		sampleWindow = 10 * time.Second
	}
	// 首包握手/重定向最多等 15 秒；收到响应头后再单独开启 10 秒下载采样窗口
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second+sampleWindow)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, speedURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "identity")

	speedClient := &http.Client{Transport: transport}
	resp, err := speedClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return 0, fmt.Errorf("测速地址返回 HTTP %d", resp.StatusCode)
	}

	stopSample := time.AfterFunc(sampleWindow, cancel)
	defer stopSample.Stop()

	buf := make([]byte, 32*1024)
	var totalBytes int64
	started := time.Now()

	for totalBytes < maxBytes {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			totalBytes += int64(n)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			// 10 秒采样窗口到了或流提前结束，只要读到 >= 64KB 就算有效测速结果
			if ctx.Err() == nil && totalBytes >= 64*1024 && time.Since(started) >= 300*time.Millisecond {
				break
			}
			return 0, readErr
		}
	}

	elapsed := time.Since(started)
	if totalBytes < 64*1024 || elapsed <= 0 {
		return 0, fmt.Errorf("有效测速数据不足（仅读取 %d 字节）", totalBytes)
	}
	return float64(totalBytes) / (1024 * 1024) / elapsed.Seconds(), nil
}
