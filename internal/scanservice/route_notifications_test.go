package scanservice

import (
	"testing"

	"github.com/sinspired/CloudflareBestIP/internal/routeinfo"
)

func TestPremiumRouteNotificationsUseLocaleAndConciseCounts(t *testing.T) {
	title, body := premiumRouteCompletionNotification("zh-CN", 12, 3)
	if title != "线路检测完成" || body != "检测 12 个 IP · 发现 3 个精品线路 IP" {
		t.Fatalf("Chinese route notification = %q / %q", title, body)
	}
	title, body = premiumRouteCompletionNotification("en-US", 12, 3)
	if title != "Route detection complete" || body != "Checked 12 IPs · premium-route IPs: 3" {
		t.Fatalf("English route notification = %q / %q", title, body)
	}
}

func TestAppendPremiumRouteCountAndUniqueScanIPs(t *testing.T) {
	if got := appendPremiumRouteCount("Scan complete", "en", 2); got != "Scan complete · Premium-route IPs: 2" {
		t.Fatalf("appendPremiumRouteCount() = %q", got)
	}
	results := []ScanResult{
		{IP: "192.0.2.1", PremiumRouteStatus: "reached", PremiumRouteSegments: []routeinfo.PremiumRouteSegment{{RouteTier: "premium"}}},
		{IP: "192.0.2.1", Port: 8443, PremiumRouteStatus: "reached", PremiumRouteSegments: []routeinfo.PremiumRouteSegment{{RouteTier: "premium"}}},
		{IP: "192.0.2.2", PremiumRouteStatus: "incomplete"},
		{IP: "192.0.2.3"},
		{IP: "192.0.2.4", PremiumRouteStatus: "reached", PremiumRouteSegments: []routeinfo.PremiumRouteSegment{{RouteTier: "egress"}}},
	}
	checked, matched := countPremiumRouteScanResults(results)
	if checked != 3 || matched != 1 {
		t.Fatalf("countPremiumRouteScanResults() = (%d, %d), want (3, 1)", checked, matched)
	}
}

func TestCountPremiumRouteEvidenceCountsUniqueTargets(t *testing.T) {
	evidence := map[string]routeinfo.PremiumRouteEvidence{
		"192.0.2.1": {Segments: []routeinfo.PremiumRouteSegment{{RouteTier: "premium"}}},
		"192.0.2.2": {Segments: []routeinfo.PremiumRouteSegment{{RouteTier: "egress"}}},
		"192.0.2.3": {Segments: []routeinfo.PremiumRouteSegment{{RouteTier: "premium"}, {RouteTier: "egress"}}},
	}
	if got := countPremiumRouteEvidence(evidence); got != 2 {
		t.Fatalf("countPremiumRouteEvidence() = %d, want 2", got)
	}
}

func TestLineTraceCompletionNotification(t *testing.T) {
	title, body := lineTraceCompletionNotification("zh", 8, 2)
	if title != "线路测试完成" || body != "完成 8 个目标 · 识别到 2 个经过精品线路的目标" {
		t.Fatalf("Chinese line-trace notification = %q / %q", title, body)
	}
	title, body = lineTraceCompletionNotification("en-US", 8, 2)
	if title != "Route test complete" || body != "Tested 8 targets · targets with premium routes: 2" {
		t.Fatalf("English line-trace notification = %q / %q", title, body)
	}
}
