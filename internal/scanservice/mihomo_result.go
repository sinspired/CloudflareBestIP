// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/sinspired/CloudflareBestIP/internal/mihomocheck"
)

// applyMihomoLiveness is the normal-node gate into download and unlock checks.
// Only an explicitly injected ProxyIP candidate uses the dedicated Trace gate;
// a ProxyIP marker already present in an original node is supplementary evidence.
func applyMihomoLiveness(ctx context.Context, client *http.Client, result *MihomoResult) bool {
	return applyMihomoLivenessWithTimeout(ctx, client, result, 6*time.Second)
}

func applyMihomoLivenessWithTimeout(ctx context.Context, client *http.Client, result *MihomoResult, timeout time.Duration) bool {
	if result.Checks == nil {
		result.Checks = make(map[string]MihomoTargetCheck)
	}
	_ = timeout // The configured timeout is applied to proxy dialing, not the full HTTP request.
	var latency time.Duration
	var probeProtocol string
	var err error
	if strings.EqualFold(result.Network, "xhttp") || strings.EqualFold(result.Network, "splithttp") {
		latency, probeProtocol, _, err = mihomocheck.CheckGoogleGenerate204WithDiagnostics(ctx, client)
	} else {
		latency, err = mihomocheck.CheckGoogleGenerate204WithLatency(ctx, client)
	}
	if err == nil {
		// Latency is only the successful endpoint RTT, not time spent on a
		// failed fallback endpoint before it.
		result.LatencyMS = latency.Milliseconds()
		result.Google = true
		result.Success = true
		result.TransportStatus = "connected"
		googleCheck := MihomoTargetCheck{Status: "available", Value: "节点测活通过"}
		if probeProtocol != "" {
			googleCheck.Detail = "探测响应协议：" + probeProtocol
		}
		result.Checks["google"] = googleCheck
		result.Checks["transport"] = MihomoTargetCheck{Status: "available", Value: "节点测活通过"}
		return true
	}

	result.LatencyMS = 0
	result.Google = false
	result.Success = false
	if ctx != nil && ctx.Err() != nil {
		result.TransportStatus = "unknown"
		result.Error = ctx.Err().Error()
		result.Checks["google"] = MihomoTargetCheck{Status: "not_tested", Value: "测活已取消"}
		result.Checks["transport"] = MihomoTargetCheck{Status: "not_tested", Value: "测活已取消"}
		setMihomoSkippedChecks(result, "任务已取消")
		return false
	}

	brief := mihomoBriefLivenessError(err)
	result.TransportStatus = "failed"
	result.Error = err.Error()
	result.Checks["google"] = MihomoTargetCheck{Status: "failed", Value: "Google generate_204 未返回 HTTP 204", Detail: brief}
	result.Checks["transport"] = MihomoTargetCheck{Status: "failed", Value: "测活失败", Detail: brief}
	setMihomoSkippedChecks(result, "Google 204 测活未通过，已跳过")
	return false
}

// ProxyIP changes the Worker fallback path rather than the destination used
// by a normal internet probe. Validate it against ChatGPT's Cloudflare edge,
// which directly exercises the path ProxyIP is meant to serve.
func applyMihomoProxyIPLivenessWithTimeout(ctx context.Context, client *http.Client, result *MihomoResult, timeout time.Duration) bool {
	if result.Checks == nil {
		result.Checks = make(map[string]MihomoTargetCheck)
	}
	_ = timeout // The configured timeout is applied to proxy dialing, not the full HTTP request.
	started := time.Now()
	location, exitIP, colo, err := mihomocheck.CheckChatGPTCloudflareTrace(ctx, client)
	if err == nil {
		result.LatencyMS = time.Since(started).Milliseconds()
		result.CFLocation = location
		result.CFExitIP = exitIP
		result.CFColo = colo
		result.Google = false
		result.Success = true
		result.TransportStatus = "connected"
		result.Checks["liveness"] = MihomoTargetCheck{Status: "available", Value: "ChatGPT Cloudflare Trace 测活通过", Detail: "loc=" + location}
		result.Checks["transport"] = MihomoTargetCheck{Status: "available", Value: "Cloudflare 链路测活通过"}
		result.Checks["google"] = MihomoTargetCheck{Status: "not_tested", Value: "ProxyIP 模式使用 ChatGPT Cloudflare Trace，不以 Google 204 判定"}
		return true
	}
	result.LatencyMS = 0
	result.Success = false
	if ctx != nil && ctx.Err() != nil {
		result.TransportStatus = "unknown"
		result.Error = ctx.Err().Error()
		result.Checks["liveness"] = MihomoTargetCheck{Status: "not_tested", Value: "测活已取消"}
		result.Checks["transport"] = MihomoTargetCheck{Status: "not_tested", Value: "测活已取消"}
		setMihomoSkippedChecks(result, "任务已取消")
		return false
	}
	brief := mihomoBriefCloudflareTraceError(err)
	result.TransportStatus = "failed"
	result.Error = err.Error()
	result.Checks["liveness"] = MihomoTargetCheck{Status: "failed", Value: "ChatGPT Cloudflare Trace 未返回有效 loc", Detail: brief}
	result.Checks["transport"] = MihomoTargetCheck{Status: "failed", Value: "Cloudflare 链路测活失败", Detail: brief}
	result.Checks["google"] = MihomoTargetCheck{Status: "not_tested", Value: "ProxyIP 模式不使用 Google 204 判定"}
	setMihomoSkippedChecks(result, "Cloudflare Trace 测活未通过，已跳过")
	return false
}

func setMihomoSkippedChecks(result *MihomoResult, reason string) {
	for _, key := range []string{
		"cloudflare", "chatgpt", "chatgpt_session", "openai_cookies", "openai_ios", "openai_web", "openai_client", "openai_api",
		"google_country", "youtube", "netflix", "disney", "gemini", "tiktok", "muse", "speed",
	} {
		result.Checks[key] = MihomoTargetCheck{Status: "not_tested", Value: "未检测", Detail: reason}
	}
}

func mihomoBriefCloudflareTraceError(err error) string {
	brief := mihomoBriefLivenessError(err)
	if brief == "无法连接 Google 204" {
		return "无法连接 ChatGPT Cloudflare Trace"
	}
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "cloudflare trace 返回 http") {
		return "Cloudflare Trace HTTP 状态异常"
	}
	return brief
}

func mihomoBriefLivenessError(err error) string {
	if err == nil {
		return "Google 204 测活失败"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "请求超时"
	}
	var networkErr net.Error
	if errors.As(err, &networkErr) && networkErr.Timeout() {
		return "连接超时"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "DNS 解析失败"
	}
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "connection refused"):
		return "连接被拒绝"
	case strings.Contains(message, "network is unreachable"), strings.Contains(message, "no route to host"):
		return "网络不可达"
	case strings.Contains(message, "tls"), strings.Contains(message, "certificate"):
		return "TLS 握手失败"
	case strings.Contains(message, "generate_204 返回 http"):
		return "Google 未返回 HTTP 204"
	default:
		return "无法连接 Google 204"
	}
}

func mihomoProxyNodeDetails(mapping map[string]any) (network string, tlsEnabled, realityEnabled bool, sni, host, flow, cipher, alpn, fingerprint string) {
	network = strings.ToUpper(strings.TrimSpace(mihomoMapString(mapping, "network")))
	tlsMap := mihomoNestedMap(mapping, "tls")
	switch value := mapping["tls"].(type) {
	case bool:
		tlsEnabled = value
	case map[string]any:
		tlsEnabled = value["enabled"] != false
	case nil:
		tlsEnabled = false
	default:
		tlsEnabled = true
	}
	reality := mihomoNestedMap(mapping, "reality-opts")
	if nested := mihomoNestedMap(tlsMap, "reality-opts"); len(nested) > 0 {
		reality = nested
	}
	realityEnabled = len(reality) > 0
	if realityEnabled {
		tlsEnabled = true
	}
	sni = mihomoFirstNonEmpty(
		mihomoMapString(mapping, "servername"), mihomoMapString(mapping, "sni"),
		mihomoMapString(tlsMap, "servername"), mihomoMapString(tlsMap, "server-name"), mihomoMapString(tlsMap, "sni"),
		mihomoMapString(reality, "server-name"), mihomoMapString(reality, "servername"), mihomoMapString(reality, "sni"),
	)
	for _, key := range []string{"ws-opts", "http-opts", "http-upgrade-opts", "xhttp-opts"} {
		options := mihomoNestedMap(mapping, key)
		headers := mihomoNestedMap(options, "headers")
		host = mihomoFirstNonEmpty(host, mihomoMapString(headers, "Host"), mihomoMapString(headers, "host"), mihomoMapString(options, "host"))
	}
	flow = mihomoMapString(mapping, "flow")
	cipher = mihomoMapString(mapping, "cipher")
	alpn = mihomoStringList(mapping["alpn"])
	if alpn == "" {
		alpn = mihomoStringList(tlsMap["alpn"])
	}
	fingerprint = mihomoFirstNonEmpty(mihomoMapString(mapping, "client-fingerprint"), mihomoMapString(tlsMap, "fingerprint"), mihomoMapString(tlsMap, "client-fingerprint"))
	return
}

func mihomoProxyNodeTransportDetails(mapping map[string]any) (path, mode, serviceName string) {
	xhttp := mihomoNestedMap(mapping, "xhttp-opts")
	ws := mihomoNestedMap(mapping, "ws-opts")
	http := mihomoNestedMap(mapping, "http-opts")
	httpUpgrade := mihomoNestedMap(mapping, "http-upgrade-opts")
	grpc := mihomoNestedMap(mapping, "grpc-opts")
	serviceName = mihomoMapString(grpc, "grpc-service-name")
	network := strings.ToLower(mihomoMapString(mapping, "network"))
	switch network {
	case "xhttp", "splithttp":
		path = mihomoAnyString(xhttp["path"])
	case "ws", "websocket":
		path = mihomoAnyString(ws["path"])
	case "grpc":
		path = serviceName
	case "http":
		path = mihomoAnyString(http["path"])
	case "httpupgrade":
		path = mihomoAnyString(httpUpgrade["path"])
	}
	path = mihomoFirstNonEmpty(path,
		mihomoAnyString(ws["path"]), mihomoAnyString(http["path"]),
		serviceName, mihomoAnyString(xhttp["path"]),
		mihomoAnyString(httpUpgrade["path"]), mihomoMapString(mapping, "path"))
	mode = mihomoFirstNonEmpty(mihomoMapString(xhttp, "mode"), mihomoMapString(ws, "mode"), mihomoMapString(http, "mode"), mihomoMapString(httpUpgrade, "mode"))
	return
}

func mihomoAnyString(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case []string:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			if strings.TrimSpace(item) != "" {
				parts = append(parts, strings.TrimSpace(item))
			}
		}
		return strings.Join(parts, ", ")
	case []any:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			if text := strings.TrimSpace(fmt.Sprint(item)); text != "" && text != "<nil>" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, ", ")
	default:
		return ""
	}
}

func mihomoCountryCode(result MihomoResult) string {
	for _, candidate := range []string{
		result.CFExitCountryCode,
		result.CFLocation,
		result.GoogleCountry,
		strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(result.YouTube), "ˣ"), "⁻"),
		result.TikTok,
	} {
		if code := mihomoTwoLetterCode(candidate); code != "" {
			return code
		}
	}
	return ""
}

// CountryCodeToFlag converts an ISO alpha-2 country code to its flag.
func CountryCodeToFlag(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return "🏴‍☠️"
	}
	return string([]rune{
		rune(code[0]-'A') + 0x1F1E6,
		rune(code[1]-'A') + 0x1F1E6,
	})
}

func mihomoTwoLetterCode(value string) string {
	value = strings.ToUpper(strings.TrimSpace(value))
	if len(value) != 2 || value[0] < 'A' || value[0] > 'Z' || value[1] < 'A' || value[1] > 'Z' {
		return ""
	}
	return value[:2]
}

func mihomoNameTags(result MihomoResult, country string) []string {
	tags := make([]string, 0, 8)
	if result.OpenAIClient {
		tags = append(tags, "GPT⁺")
	} else if result.OpenAIWeb {
		tags = append(tags, "GPT")
	}
	if result.YouTube != "" {
		region := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(result.YouTube), "ˣ"), "⁻")
		tag := "YT"
		if code := mihomoTwoLetterCode(region); code != "" && code != country {
			tag += "-" + code
		}
		tags = append(tags, tag)
	}
	if result.Netflix {
		tags = append(tags, "NF")
	}
	if result.Disney {
		tags = append(tags, "D+")
	}
	if result.Checks["gemini"].Status == "available" && strings.TrimSpace(result.Gemini) != "" {
		tags = append(tags, "GM")
	}
	if region := mihomoTwoLetterCode(result.TikTok); region != "" {
		tag := "TK"
		if region != country {
			tag += "-" + region
		}
		tags = append(tags, tag)
	}
	if result.SpeedMBps > 0 {
		speed := strconv.FormatFloat(result.SpeedMBps, 'f', 2, 64)
		speed = strings.TrimRight(strings.TrimRight(speed, "0"), ".")
		tags = append(tags, speed+"MB/s")
	}
	return tags
}

func finalizeMihomoResultName(result *MihomoResult, counters map[string]int, mu *sync.Mutex) {
	if result == nil {
		return
	}
	country := mihomoCountryCode(*result)
	if counters == nil {
		counters = make(map[string]int)
	}
	var sequence int
	if mu != nil {
		mu.Lock()
		counters[country]++
		sequence = counters[country]
		mu.Unlock()
	} else {
		counters[country]++
		sequence = counters[country]
	}
	result.Name = fmt.Sprintf("%s%s_%d", CountryCodeToFlag(country), country, sequence)
	if tags := mihomoNameTags(*result, country); len(tags) > 0 {
		result.Name += "|" + strings.Join(tags, "|")
	}
	result.ProxyConfigYAML = renameMihomoProxyYAML(result.ProxyConfigYAML, result.Name)
	result.ShareURI = renameMihomoShareURI(result.ShareURI, result.Name)
}

func renameMihomoProxyYAML(raw, name string) string {
	if strings.TrimSpace(raw) == "" || name == "" {
		return raw
	}
	var document struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(raw), &document); err != nil || len(document.Proxies) == 0 {
		return raw
	}
	document.Proxies[0]["name"] = name
	encoded, err := yaml.Marshal(document)
	if err != nil {
		return raw
	}
	return string(encoded)
}

func renameMihomoShareURI(raw, name string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || name == "" {
		return raw
	}
	if strings.HasPrefix(strings.ToLower(raw), "vmess://") {
		payload := raw
		if schemeEnd := strings.Index(payload, "://"); schemeEnd >= 0 {
			payload = payload[schemeEnd+3:]
		}
		if hash := strings.IndexByte(payload, '#'); hash >= 0 {
			payload = payload[:hash]
		}
		for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			decoded, err := encoding.DecodeString(payload)
			if err != nil {
				continue
			}
			var document map[string]any
			if json.Unmarshal(decoded, &document) != nil {
				continue
			}
			document["ps"] = name
			updated, err := json.Marshal(document)
			if err != nil {
				break
			}
			return "vmess://" + base64.StdEncoding.EncodeToString(updated) + "#" + url.PathEscape(name)
		}
	}
	if hash := strings.IndexByte(raw, '#'); hash >= 0 {
		raw = raw[:hash]
	}
	return raw + "#" + url.PathEscape(name)
}
