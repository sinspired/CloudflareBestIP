package engine

import (
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/routeinfo"
)

func TestQuotedIPv4UDPMatchesOnlyCurrentProbe(t *testing.T) {
	target := netip.MustParseAddr("64.83.27.142")
	quote := make([]byte, 28)
	quote[0] = 0x45 // IPv4 header, 20 bytes.
	binary.BigEndian.PutUint16(quote[2:4], 28)
	quote[8] = 64 // TTL.
	quote[9] = 17 // UDP.
	copy(quote[16:20], target.AsSlice())
	binary.BigEndian.PutUint16(quote[20:22], 55123)
	binary.BigEndian.PutUint16(quote[22:24], 33435)
	if !quotedIPv4UDPMatches(quote, target, 55123, 33435) {
		t.Fatal("expected matching IPv4 UDP quote to be accepted")
	}
	if quotedIPv4UDPMatches(quote, target, 55123, 33436) {
		t.Fatal("quote for another destination port must be ignored")
	}
	if quotedIPv4UDPMatches(quote, netip.MustParseAddr("64.83.27.143"), 55123, 33435) {
		t.Fatal("quote for another destination IP must be ignored")
	}
}

func TestQuotedIPv6UDPMatchesOnlyCurrentProbe(t *testing.T) {
	target := netip.MustParseAddr("2001:db8:1234::10")
	quote := make([]byte, 48)
	quote[0] = 0x60 // IPv6.
	quote[6] = 17   // UDP, no extension headers.
	copy(quote[24:40], target.AsSlice())
	binary.BigEndian.PutUint16(quote[40:42], 55124)
	binary.BigEndian.PutUint16(quote[42:44], 33436)
	if !quotedIPv6UDPMatches(quote, target, 55124, 33436) {
		t.Fatal("expected matching IPv6 UDP quote to be accepted")
	}
	if quotedIPv6UDPMatches(quote, target, 55124, 33437) {
		t.Fatal("quote for another destination port must be ignored")
	}
	if quotedIPv6UDPMatches(quote, netip.MustParseAddr("2001:db8:1234::11"), 55124, 33436) {
		t.Fatal("quote for another destination IP must be ignored")
	}
}

func TestTraceUDPHopsStopsWhenDestinationIsReached(t *testing.T) {
	var sent []int
	hops, reached, err := traceUDPHops(context.Background(), LineTraceOptions{MaxHops: 8, ProbesPerHop: 2, ProbeTimeout: time.Millisecond}, func(ttl, probeIndex int) error {
		sent = append(sent, ttl*10+probeIndex)
		return nil
	}, func(ttl int, _ []int, _, _ time.Time) ([]LineTraceHop, bool, error) {
		return []LineTraceHop{{TTL: ttl, IP: "64.83.27.142"}}, ttl == 2, nil
	})
	if err != nil {
		t.Fatalf("traceUDPHops returned error: %v", err)
	}
	if !reached || len(hops) != 2 || len(sent) != 4 || sent[0] != 10 || sent[1] != 11 || sent[2] != 20 || sent[3] != 21 {
		t.Fatalf("trace did not send multiple samples and stop at the destination: reached=%v hops=%v sent=%v", reached, hops, sent)
	}
}

func TestClassifyLineTraceResultDistinguishesSilentTimeoutPlaceholders(t *testing.T) {
	silentHops := []LineTraceHop{
		{TTL: 1, TimedOut: true},
		{TTL: 2, TimedOut: true},
		{TTL: 3, TimedOut: true},
	}
	status, message := classifyLineTraceResult(nil, nil, nil, false, silentHops)
	if status != "no_route" || !strings.Contains(message, "未收到") {
		t.Fatalf("silent TTL placeholders classified as %q (%q), want no_route", status, message)
	}

	status, message = classifyLineTraceResult(nil, nil, nil, false, []LineTraceHop{{TTL: 1, TimedOut: true}, {TTL: 2, IP: "192.0.2.1"}})
	if status != "incomplete" || message != "" {
		t.Fatalf("a partially observed path classified as %q (%q), want incomplete", status, message)
	}

	status, _ = classifyLineTraceResult(nil, nil, nil, true, []LineTraceHop{{TTL: 1, IP: "192.0.2.10"}})
	if status != "reached" {
		t.Fatalf("reached path classified as %q, want reached", status)
	}
}

func TestPremiumRouteEvidenceDiagnosticExplainsTraceVisibility(t *testing.T) {
	diagnostic := PremiumRouteEvidenceDiagnostic(map[string]routeinfo.PremiumRouteEvidence{
		"192.0.2.1": {Status: "no_route", ASNDataReady: true, ASNPrefixCount: 500},
		"192.0.2.2": {Status: "incomplete", Hops: 3, UnknownHops: 2, ASNDataReady: true, ASNPrefixCount: 500},
	})
	for _, expected := range []string{"无逐跳响应 1", "收到 3 个跳点响应", "ASN 未识别 2", "BGP 数据就绪 2/2", "500 条前缀", "部分响应跳点"} {
		if !strings.Contains(diagnostic, expected) {
			t.Fatalf("diagnostic %q does not include %q", diagnostic, expected)
		}
	}

	noTargetMatch := PremiumRouteEvidenceDiagnostic(map[string]routeinfo.PremiumRouteEvidence{
		"192.0.2.3": {Status: "reached", Hops: 4, ASNDataReady: true, ASNPrefixCount: 500, PathASNs: []string{"AS64500", "AS64501"}},
	})
	if !strings.Contains(noTargetMatch, "已识别到其他 ASN") {
		t.Fatalf("diagnostic should distinguish a traced route without target ASNs: %q", noTargetMatch)
	}

	silent := PremiumRouteEvidenceDiagnostic(map[string]routeinfo.PremiumRouteEvidence{
		"192.0.2.4": {Status: "no_route", Error: "Go 原生 UDP/ICMP 探测未收到可解析的逐跳响应", ASNDataReady: true, ASNPrefixCount: 500},
	})
	if !strings.Contains(silent, "全部目标均未收到可解析的 ICMP 跳点响应") {
		t.Fatalf("diagnostic should call out a fully silent route trace: %q", silent)
	}
}

func TestPremiumRouteProbeCountDefaultsToThreeAndIsBounded(t *testing.T) {
	if got := normalizedProbesPerHop(0); got != 3 {
		t.Fatalf("default probes per hop = %d, want 3", got)
	}
	if got := normalizedProbesPerHop(99); got != 10 {
		t.Fatalf("probe count upper bound = %d, want 10", got)
	}
	if goTraceProbeInterval != 50*time.Millisecond || premiumRouteProbeTimeout != 900*time.Millisecond || premiumRouteMaxHops != 24 || premiumRouteMaxConcurrent != 8 {
		t.Fatalf("unexpected bounded route defaults: interval=%s timeout=%s hops=%d concurrency=%d", goTraceProbeInterval, premiumRouteProbeTimeout, premiumRouteMaxHops, premiumRouteMaxConcurrent)
	}
}

func TestPremiumRouteTraceDeferralRequiresBothOptionsAndRelayCandidates(t *testing.T) {
	candidates := []latencyTestResult{{ip: "38.207.178.214"}}
	if shouldDeferPremiumRouteTrace(false, true, candidates) {
		t.Fatal("disabled premium-route detection must not defer a route trace")
	}
	if shouldDeferPremiumRouteTrace(true, false, candidates) {
		t.Fatal("manual ProxyIP mode must not defer the initial route trace")
	}
	if !shouldDeferPremiumRouteTrace(true, true, candidates) {
		t.Fatal("enabled auto ProxyIP with relay candidates should defer the route trace")
	}
	if shouldDeferPremiumRouteTrace(true, true, []latencyTestResult{{ip: "172.64.41.44"}}) {
		t.Fatal("official-only results do not create an automatic ProxyIP follow-up")
	}
}

func TestAutoProxyIPDefersRouteTraceOnlyWhenRelayCandidatesExist(t *testing.T) {
	if hasNonOfficialCloudflareRouteCandidate([]latencyTestResult{{ip: "172.64.41.44"}}) {
		t.Fatal("a result containing only an official Cloudflare IP should not defer route tracing")
	}
	if !hasNonOfficialCloudflareRouteCandidate([]latencyTestResult{{ip: "172.64.41.44"}, {ip: "38.207.178.214"}}) {
		t.Fatal("a result containing a non-Cloudflare candidate should defer route tracing")
	}
}

func TestLineTraceASNIndexLoadsCacheAndUsesLongestPrefix(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"ip_AS58807_CMIN2_CIDR.txt":  "45.67.88.0/23\n45.67.90.0/24\n2001:4860:1000::/48\n",
		"ip_AS4809_CN2_CIDR.txt":     "45.67.90.0/24\n45.67.90.8/32\n",
		"ip_AS9929_9929_CIDR.txt":    "45.67.91.0/24\n",
		"ip_AS10099_CUG_CIDR.txt":    "45.67.92.0/24\n",
		"ip_AS58453_CMI_CIDR.txt":    "45.67.93.0/24\n",
		"ip_AS23764_CTGNet_CIDR.txt": "45.67.94.0/24\n",
	}
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		lib := findIPLibrary(t, name)
		if err := writeLibraryCacheRevision(lib, path); err != nil {
			t.Fatalf("write cache revision for %s: %v", name, err)
		}
	}
	index, count := loadLineTraceASNPrefixIndex(dir)
	if count != 8 {
		t.Fatalf("loaded unique prefix count = %d, want 8", count)
	}
	if got, ok := matchLineTraceASNPrefix("45.67.89.1", index); !ok || got.ASN != "AS58807" {
		t.Fatalf("broad prefix match = %#v, %v", got, ok)
	}
	if got, ok := matchLineTraceASNPrefix("45.67.90.4", index); ok || got.ASN != "" {
		t.Fatalf("conflicting prefix must remain ambiguous: %#v, %v", got, ok)
	}
	if got, ok := matchLineTraceASNPrefix("45.67.90.8", index); !ok || got.ASN != "AS4809" {
		t.Fatalf("longest prefix match = %#v, %v", got, ok)
	}
	if got, ok := matchLineTraceASNPrefix("2001:4860:1000::1", index); !ok || got.ASN != "AS58807" {
		t.Fatalf("IPv6 prefix match = %#v, %v", got, ok)
	}
	for ip, wantASN := range map[string]string{
		"45.67.92.1": "AS10099",
		"45.67.93.1": "AS58453",
		"45.67.94.1": "AS23764",
	} {
		if got, ok := matchLineTraceASNPrefix(ip, index); !ok || got.ASN != wantASN {
			t.Errorf("%s prefix match = %#v, %v; want %s", ip, got, ok, wantASN)
		}
	}
}

func TestLineTraceASNIndexIgnoresStaleCache(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ip_AS58807_CMIN2_CIDR.txt")
	if err := os.WriteFile(path, []byte("45.67.88.0/23\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	index, count := loadLineTraceASNPrefixIndex(dir)
	if count != 0 || len(index) != 0 {
		t.Fatalf("stale cache should not be used: count=%d index=%d", count, len(index))
	}
}

func TestLineTraceASNMatchCanonicalizesMappedIPv4(t *testing.T) {
	prefix := netip.MustParsePrefix("45.67.88.0/23")
	index := map[netip.Prefix]candidateASNInfo{prefix: {ASN: "AS58807", Org: "CMIN2"}}
	if got, ok := matchLineTraceASNPrefix("::ffff:45.67.88.9", index); !ok || got.ASN != "AS58807" {
		t.Fatalf("IPv4-mapped match = %#v, %v", got, ok)
	}
}

func TestExtractRouteASNEvidenceMatchesOnlyObservedTargetASNs(t *testing.T) {
	trace := LineTraceResult{Hops: []LineTraceHop{
		{TTL: 1, ASN: "AS123"},
		{TTL: 2, ASN: "AS10099"},
		{TTL: 3, ASN: "AS58453"},
		{TTL: 4, ASN: "AS23764"},
		{TTL: 5, ASN: "AS58807"},
		{TTL: 6, ASN: "AS9929"},
		{TTL: 7, ASN: "AS4809"},
		{TTL: 8, ASN: "AS4134"},
	}}
	path, matched := extractRouteASNEvidence(trace, premiumRouteASNs)
	if strings.Join(path, ",") != "AS123,AS10099,AS58453,AS23764,AS58807,AS9929,AS4809,AS4134" {
		t.Fatalf("path ASN sequence = %v", path)
	}
	if strings.Join(matched, ",") != "AS10099,AS58453,AS23764,AS58807,AS9929,AS4809" {
		t.Fatalf("matched target ASNs = %v, want all six supported route networks", matched)
	}
}

func TestPremiumRouteSegmentsFromHopsFindsAllSupportedLinesAtAnyHop(t *testing.T) {
	hops := []LineTraceHop{
		{TTL: 1, ASN: "AS4134"}, // 普通骨干网不作为精品线路标记。
		{TTL: 4, ASN: "AS10099"},
		{TTL: 7, ASN: "AS58453"},
		{TTL: 11, ASN: "AS23764"},
		{TTL: 15, ASN: "AS58807"},
		{TTL: 18, ASN: "AS9929"},
		{TTL: 22, ASN: "AS4809"},
		{TTL: 23, ASN: "AS58807"},
	}
	segments := premiumRouteSegmentsFromHops(hops)
	if len(segments) != 6 {
		t.Fatalf("segment count = %d, want 6: %#v", len(segments), segments)
	}
	want := []string{"AS10099", "AS58453", "AS23764", "AS58807", "AS9929", "AS4809"}
	for i, asn := range want {
		if segments[i].ASN != asn {
			t.Fatalf("segment %d ASN = %s, want %s", i, segments[i].ASN, asn)
		}
	}
	if segments[0].Line != "10099 / CUG" || segments[1].Line != "CMI" || segments[2].Line != "CTGNet" || segments[3].Line != "CMIN2" || segments[4].Line != "9929 / CUII" || segments[5].Line != "CN2" {
		t.Fatalf("unexpected line labels: %#v", segments)
	}
	if segments[3].HopStart != 15 || segments[3].HopEnd != 15 {
		t.Fatalf("segment hop marker should preserve the first observed hop, got %#v", segments[3])
	}
}

func TestCountUniqueLiteralIPsCanonicalizesMappedIPv4(t *testing.T) {
	ips := []string{
		"1.1.1.1",
		"::ffff:1.1.1.1",
		"2001:db8::1",
		" 2001:db8::1 ",
		"not-an-ip",
	}
	if got := countUniqueLiteralIPs(ips); got != 2 {
		t.Fatalf("unique IP count = %d, want 2", got)
	}
}

func TestPremiumRouteBGPReadinessRequiresAllTargetASNs(t *testing.T) {
	dir := t.TempDir()
	for _, asn := range premiumRouteASNs[:len(premiumRouteASNs)-1] {
		lib, ok := findBGPASNLibrary(asn)
		if !ok {
			t.Fatalf("missing BGP library for %s", asn)
		}
		name := lib.Name
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("45.67.88.0/24\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := writeLibraryCacheRevision(lib, path); err != nil {
			t.Fatal(err)
		}
	}
	if premiumRouteBGPOriginCachesReady(dir) {
		t.Fatalf("premium BGP data must not be ready while %s is missing", premiumRouteASNs[len(premiumRouteASNs)-1])
	}
	lastLibrary, _ := findBGPASNLibrary(premiumRouteASNs[len(premiumRouteASNs)-1])
	path := filepath.Join(dir, lastLibrary.Name)
	if err := os.WriteFile(path, []byte("45.67.89.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeLibraryCacheRevision(lastLibrary, path); err != nil {
		t.Fatal(err)
	}
	if !premiumRouteBGPOriginCachesReady(dir) {
		t.Fatal("premium BGP data should be ready when all target validated caches exist")
	}
}

func TestPremiumRouteASNSetExcludesOrdinaryBackbones(t *testing.T) {
	for _, asn := range []string{"AS58807", "AS9929", "AS4809", "AS10099", "AS58453", "AS23764"} {
		if !isPremiumRouteASN(asn) {
			t.Errorf("expected %s to be a recognized route indicator", asn)
		}
	}
	for _, asn := range []string{"AS4134", "AS4837", "AS9808", "AS4812"} {
		if isPremiumRouteASN(asn) {
			t.Errorf("ordinary/regional network %s must not be marked as premium", asn)
		}
	}
}

func TestGeneralLineTraceKeepsAvailablePremiumFeedsWhenAnotherTargetFeedIsMissing(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"ip_AS58807_CMIN2_CIDR.txt": "45.67.88.0/24\n",
		"ip_AS4809_CN2_CIDR.txt":    "45.67.89.0/24\n",
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := writeLibraryCacheRevision(findIPLibrary(t, name), path); err != nil {
			t.Fatal(err)
		}
	}
	generalIndex, _ := loadLineTraceASNPrefixIndex(dir)
	if got, ok := matchLineTraceASNPrefix("45.67.88.9", generalIndex); !ok || got.ASN != "AS58807" {
		t.Fatalf("general line tracing should retain available AS58807 feed: %#v, %v", got, ok)
	}
	premiumIndex, _ := loadLineTraceASNPrefixIndexWithPremiumGate(dir, true)
	if _, ok := matchLineTraceASNPrefix("45.67.88.9", premiumIndex); ok {
		t.Fatal("automatic premium-route detection must not expose partial target-ASN feeds")
	}
}
