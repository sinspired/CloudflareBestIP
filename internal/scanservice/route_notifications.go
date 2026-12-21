package scanservice

import (
	"fmt"
	"strings"

	"github.com/sinspired/CloudflareBestIP/internal/routeinfo"
)

func isEnglishNotificationLocale(locale string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(locale)), "en")
}

func appendPremiumRouteCount(body, locale string, count int) string {
	if count < 0 {
		return body
	}
	if isEnglishNotificationLocale(locale) {
		return fmt.Sprintf("%s · Premium-route IPs: %d", strings.TrimSpace(body), count)
	}
	return fmt.Sprintf("%s · 精品线路 IP %d 个", strings.TrimSpace(body), count)
}

func premiumRouteCompletionNotification(locale string, checked, matched int) (string, string) {
	if isEnglishNotificationLocale(locale) {
		return "Route detection complete", fmt.Sprintf("Checked %d IPs · premium-route IPs: %d", checked, matched)
	}
	return "线路检测完成", fmt.Sprintf("检测 %d 个 IP · 发现 %d 个精品线路 IP", checked, matched)
}

func lineTraceCompletionNotification(locale string, checked, matched int) (string, string) {
	if isEnglishNotificationLocale(locale) {
		return "Route test complete", fmt.Sprintf("Tested %d targets · targets with premium routes: %d", checked, matched)
	}
	return "线路测试完成", fmt.Sprintf("完成 %d 个目标 · 识别到 %d 个经过精品线路的目标", checked, matched)
}

func hasPremiumRouteSegments(segments []routeinfo.PremiumRouteSegment) bool {
	for _, segment := range segments {
		if segment.RouteTier == "premium" {
			return true
		}
	}
	return false
}

func countPremiumRouteEvidence(evidence map[string]routeinfo.PremiumRouteEvidence) int {
	count := 0
	for _, item := range evidence {
		if hasPremiumRouteSegments(item.Segments) {
			count++
		}
	}
	return count
}

func countPremiumRouteScanResults(results []ScanResult) (checked, matched int) {
	checkedIPs := make(map[string]struct{}, len(results))
	matchedIPs := make(map[string]struct{}, len(results))
	for _, result := range results {
		ip := strings.TrimSpace(result.IP)
		if ip == "" || result.PremiumRouteStatus == "" {
			continue
		}
		checkedIPs[ip] = struct{}{}
		if hasPremiumRouteSegments(result.PremiumRouteSegments) {
			matchedIPs[ip] = struct{}{}
		}
	}
	return len(checkedIPs), len(matchedIPs)
}
