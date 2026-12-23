package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/routeinfo"
)

func TestRoutePeerIPAcceptsIPAndDatagramAddresses(t *testing.T) {
	tests := []struct {
		name string
		peer net.Addr
		want string
	}{
		{name: "raw IP socket", peer: &net.IPAddr{IP: net.ParseIP("192.0.2.1")}, want: "192.0.2.1"},
		{name: "ICMP datagram socket wrapped as UDPAddr", peer: &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 0}, want: "2001:db8::1"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := routePeerIP(test.peer); got != test.want {
				t.Fatalf("routePeerIP(%v) = %q, want %q", test.peer, got, test.want)
			}
		})
	}
}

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
	hops, reached, err := traceUDPHops(context.Background(), LineTraceOptions{MaxHops: 8, ProbesPerHop: 2, ProbeTimeout: time.Millisecond}, func(ttl, probeIndex int) (time.Time, error) {
		sent = append(sent, ttl*10+probeIndex)
		return time.Now(), nil
	}, func(ttl int, remotePorts []int, sentAt map[int]time.Time, _ time.Time) ([]LineTraceHop, bool, error) {
		if len(remotePorts) != 2 || len(sentAt) != 2 {
			t.Fatalf("probe correlation map is incomplete: ports=%v sentAt=%v", remotePorts, sentAt)
		}
		for _, port := range remotePorts {
			if sentAt[port].IsZero() {
				t.Fatalf("missing send timestamp for UDP destination port %d", port)
			}
		}
		return []LineTraceHop{{TTL: ttl, IP: "64.83.27.142"}}, ttl == 2, nil
	})
	if err != nil {
		t.Fatalf("traceUDPHops returned error: %v", err)
	}
	if !reached || len(hops) != 2 || len(sent) != 4 || sent[0] != 10 || sent[1] != 11 || sent[2] != 20 || sent[3] != 21 {
		t.Fatalf("trace did not send multiple samples and stop at the destination: reached=%v hops=%v sent=%v", reached, hops, sent)
	}
}

func TestTraceUDPHopsContinuesAfterSilentHops(t *testing.T) {
	probes := 0
	const maxHops = 8
	hops, reached, err := traceUDPHops(context.Background(), LineTraceOptions{MaxHops: maxHops, ProbesPerHop: 1, ProbeTimeout: time.Millisecond}, func(ttl, probeIndex int) (time.Time, error) {
		probes++
		return time.Now(), nil
	}, func(ttl int, _ []int, _ map[int]time.Time, _ time.Time) ([]LineTraceHop, bool, error) {
		// Routers may suppress early TTL-expired messages while a later hop
		// or the destination still responds. Silence must not truncate the path.
		if ttl == maxHops {
			return []LineTraceHop{{IP: "192.0.2.8"}}, true, nil
		}
		return nil, false, nil
	})
	if err != nil {
		t.Fatalf("silent trace returned error: %v", err)
	}
	if !reached || probes != maxHops || len(hops) != maxHops || hops[len(hops)-1].IP != "192.0.2.8" {
		t.Fatalf("trace stopped before a later responding destination: reached=%v probes=%d hops=%+v", reached, probes, hops)
	}
}

func TestTraceUDPHopsContinuesAfterSilentRunFollowingObservedHop(t *testing.T) {
	probes := 0
	const maxHops = 9
	hops, reached, err := traceUDPHops(context.Background(), LineTraceOptions{MaxHops: maxHops, ProbesPerHop: 1, ProbeTimeout: time.Millisecond}, func(ttl, probeIndex int) (time.Time, error) {
		probes++
		return time.Now(), nil
	}, func(ttl int, _ []int, _ map[int]time.Time, _ time.Time) ([]LineTraceHop, bool, error) {
		if ttl == 2 {
			return []LineTraceHop{{IP: "192.0.2.2"}}, false, nil
		}
		if ttl == maxHops {
			return []LineTraceHop{{IP: "192.0.2.9"}}, true, nil
		}
		return nil, false, nil
	})
	if err != nil {
		t.Fatalf("trace returned error: %v", err)
	}
	if !reached || probes != maxHops || len(hops) != maxHops || hops[len(hops)-1].IP != "192.0.2.9" {
		t.Fatalf("silent middle hops hid the later destination: reached=%v probes=%d hops=%+v", reached, probes, hops)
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
		"192.0.2.1": {Status: "no_route", ASNDataReady: true},
		"192.0.2.2": {Status: "incomplete", Hops: 3, UnknownHops: 2, ASNDataReady: true, ASNPrefixCount: 500},
	})
	for _, expected := range []string{"目标 2 个", "不完整 1", "无响应 1", "中间跳点 3", "BGP 前缀库 2/2 就绪"} {
		if !strings.Contains(diagnostic, expected) {
			t.Fatalf("diagnostic %q does not include %q", diagnostic, expected)
		}
	}

	noTargetMatch := PremiumRouteEvidenceDiagnostic(map[string]routeinfo.PremiumRouteEvidence{
		"192.0.2.3": {Status: "reached", Hops: 4, ASNDataReady: true, ASNPrefixCount: 500, PathASNs: []string{"AS64500", "AS64501"}},
	})
	if !strings.Contains(noTargetMatch, "已识别到其他 ASN，未命中已配置线路 ASN") {
		t.Fatalf("diagnostic should distinguish a traced route without target ASNs: %q", noTargetMatch)
	}

	silent := PremiumRouteEvidenceDiagnostic(map[string]routeinfo.PremiumRouteEvidence{
		"192.0.2.4": {Status: "no_route", Error: "Go 原生逐跳探测未收到可解析的 ICMP 跳点响应", ASNDataReady: true},
	})
	if !strings.Contains(silent, "未收到逐跳响应") {
		t.Fatalf("diagnostic should call out a fully silent route trace: %q", silent)
	}
}

func TestRouteProbePacerBoundsAggregateRate(t *testing.T) {
	pacer := newRouteProbePacer(100)
	start := time.Now()
	if err := pacer.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := pacer.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 7*time.Millisecond {
		t.Fatalf("two consecutive slots were not rate-limited: elapsed=%s", elapsed)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := pacer.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled pacer wait error = %v, want context.Canceled", err)
	}
}

func TestPremiumRouteProbeCountDefaultsToThreeAndIsBounded(t *testing.T) {
	if got := normalizedProbesPerHop(0); got != 3 {
		t.Fatalf("default probes per hop = %d, want 3", got)
	}
	if got := normalizedProbesPerHop(99); got != 10 {
		t.Fatalf("probe count upper bound = %d, want 10", got)
	}
	if goTraceProbeInterval != 50*time.Millisecond || premiumRouteProbeTimeout != 900*time.Millisecond || premiumRouteMaxHops != 32 || premiumRouteMaxConcurrent != DefaultPremiumRouteConcurrency {
		t.Fatalf("unexpected bounded route defaults: interval=%s timeout=%s hops=%d concurrency=%d", goTraceProbeInterval, premiumRouteProbeTimeout, premiumRouteMaxHops, premiumRouteMaxConcurrent)
	}
}

func TestPremiumRouteProbeRateScalesWithConcurrencyAndIsCapped(t *testing.T) {
	if got := normalizePremiumRouteConcurrency(0); got != DefaultPremiumRouteConcurrency {
		t.Fatalf("zero route concurrency normalizes to %d, want default %d", got, DefaultPremiumRouteConcurrency)
	}
	if got := normalizePremiumRouteConcurrency(MaxPremiumRouteConcurrency + 1); got != MaxPremiumRouteConcurrency {
		t.Fatalf("route concurrency upper bound = %d, want %d", got, MaxPremiumRouteConcurrency)
	}
	tests := []struct {
		concurrency int
		want        int
	}{
		{concurrency: 0, want: 320},
		{concurrency: 1, want: 50},
		{concurrency: 10, want: 50},
		{concurrency: 32, want: 160},
		{concurrency: 64, want: 320},
		{concurrency: 128, want: 640},
		{concurrency: 256, want: 800},
		{concurrency: 512, want: 800},
	}
	for _, test := range tests {
		if got := premiumRouteProbeRateForConcurrency(test.concurrency); got != test.want {
			t.Errorf("premiumRouteProbeRateForConcurrency(%d) = %d, want %d", test.concurrency, got, test.want)
		}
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

func TestCountPremiumRouteTargetsUsesDistinctTargetsAndPremiumTier(t *testing.T) {
	results := []LineTraceResult{
		{Target: LineTestTargetInfo{IP: "203.0.113.1"}, Hops: []LineTraceHop{{TTL: 3, IP: "192.0.2.1", ASN: "AS58807", ReplyKind: "time_exceeded"}}},
		{Target: LineTestTargetInfo{IP: "203.0.113.1"}, Hops: []LineTraceHop{{TTL: 4, IP: "192.0.2.2", ASN: "AS4809", ReplyKind: "time_exceeded"}}},
		{Target: LineTestTargetInfo{IP: "203.0.113.2"}, Hops: []LineTraceHop{{TTL: 3, IP: "192.0.2.3", ASN: "AS10099", ReplyKind: "time_exceeded"}}},
		{Target: LineTestTargetInfo{IP: "203.0.113.3"}, Hops: []LineTraceHop{{TTL: 3, IP: "192.0.2.4", ASN: "AS9929", ReplyKind: "time_exceeded"}, {TTL: 4, IP: "192.0.2.5", ASN: "AS10099", ReplyKind: "time_exceeded"}}},
	}
	if got := CountPremiumRouteTargets(results); got != 2 {
		t.Fatalf("CountPremiumRouteTargets() = %d, want 2", got)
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
		{TTL: 1, ASN: "AS123", ReplyKind: "time_exceeded"},
		{TTL: 2, ASN: "AS10099", ReplyKind: "time_exceeded"},
		{TTL: 3, ASN: "AS58453", ReplyKind: "time_exceeded"},
		{TTL: 4, ASN: "AS23764", ReplyKind: "time_exceeded"},
		{TTL: 5, ASN: "AS58807", ReplyKind: "time_exceeded"},
		{TTL: 6, ASN: "AS9929", ReplyKind: "time_exceeded"},
		{TTL: 7, ASN: "AS4809", ReplyKind: "time_exceeded"},
		{TTL: 8, ASN: "AS4134", ReplyKind: "time_exceeded"},
	}}
	path, matched := extractRouteASNEvidence(trace, routeEvidenceASNs)
	if strings.Join(path, ",") != "AS123,AS10099,AS58453,AS23764,AS58807,AS9929,AS4809,AS4134" {
		t.Fatalf("path ASN sequence = %v", path)
	}
	if strings.Join(matched, ",") != "AS10099,AS58453,AS23764,AS58807,AS9929,AS4809,AS4134" {
		t.Fatalf("matched target ASNs = %v, want all supported route-evidence networks", matched)
	}
}

func TestIsTransitRouteHopRequiresTransitResponseAndNotTarget(t *testing.T) {
	target := netip.MustParseAddr("192.0.2.10")
	cases := []struct {
		name string
		hop  LineTraceHop
		want bool
	}{
		{name: "router time exceeded", hop: LineTraceHop{IP: "192.0.2.1", ReplyKind: "time_exceeded"}, want: true},
		{name: "destination address", hop: LineTraceHop{IP: "192.0.2.10", ReplyKind: "time_exceeded"}},
		{name: "destination reply", hop: LineTraceHop{IP: "192.0.2.10", ReplyKind: "destination", Destination: true}},
		{name: "unreachable", hop: LineTraceHop{IP: "192.0.2.1", ReplyKind: "unreachable"}},
		{name: "unexpected", hop: LineTraceHop{IP: "192.0.2.1", ReplyKind: "unexpected"}},
		{name: "missing response type", hop: LineTraceHop{IP: "192.0.2.2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTransitRouteHop(tc.hop, target); got != tc.want {
				t.Fatalf("isTransitRouteHop(%+v) = %v, want %v", tc.hop, got, tc.want)
			}
		})
	}
}

func TestExtractRouteASNEvidenceExcludesDestinationAndNonTransitResponses(t *testing.T) {
	trace := LineTraceResult{Hops: []LineTraceHop{
		{TTL: 3, IP: "192.0.2.10", ASN: "AS58807", ReplyKind: "destination", Destination: true},
		{TTL: 4, IP: "192.0.2.11", ASN: "AS58453", ReplyKind: "unreachable"},
		{TTL: 5, IP: "192.0.2.12", ASN: "AS10099", ReplyKind: "time_exceeded"},
	}}
	path, matched := extractRouteASNEvidence(trace, routeEvidenceASNs)
	if strings.Join(path, ",") != "AS10099" || strings.Join(matched, ",") != "AS10099" {
		t.Fatalf("only TTL_EXPIRED transit evidence should participate in ASN matching: path=%v matched=%v", path, matched)
	}
	segments := premiumRouteSegmentsFromHops(trace.Hops)
	if len(segments) != 1 || segments[0].ASN != "AS10099" || segments[0].HopCount != 1 {
		t.Fatalf("destination/unreachable responses leaked into route segments: %+v", segments)
	}
}

func TestPremiumRouteSegmentsFromHopsFindsAllSupportedLinesAtAnyHop(t *testing.T) {
	hops := []LineTraceHop{
		{TTL: 1, ASN: "AS4134"}, // 普通骨干网不作为精品线路标记。
		{TTL: 4, ASN: "AS10099", ReplyKind: "time_exceeded"},
		{TTL: 7, ASN: "AS58453", ReplyKind: "time_exceeded"},
		{TTL: 11, ASN: "AS23764", ReplyKind: "time_exceeded"},
		{TTL: 15, ASN: "AS58807", ReplyKind: "time_exceeded"},
		{TTL: 18, ASN: "AS9929", ReplyKind: "time_exceeded"},
		{TTL: 22, ASN: "AS4809", ReplyKind: "time_exceeded"},
		{TTL: 23, ASN: "AS58807", ReplyKind: "time_exceeded"},
	}
	segments := premiumRouteSegmentsFromHops(hops)
	if len(segments) != 7 {
		t.Fatalf("segment count = %d, want 7 contiguous route segments (AS58807 occurs twice): %#v", len(segments), segments)
	}
	want := []string{"AS10099", "AS58453", "AS23764", "AS58807", "AS9929", "AS4809", "AS58807"}
	for i, asn := range want {
		if segments[i].ASN != asn {
			t.Fatalf("segment %d ASN = %s, want %s", i, segments[i].ASN, asn)
		}
	}
	if segments[0].Line != "CUG" || segments[1].Line != "CMI" || segments[2].Line != "CTGNet" || segments[3].Line != "CMIN2" || segments[4].Line != "9929 / CUII" || segments[5].Line != "CN2" {
		t.Fatalf("unexpected line labels: %#v", segments)
	}
	if segments[3].HopStart != 15 || segments[3].HopEnd != 15 || segments[6].HopStart != 23 || segments[6].HopEnd != 23 {
		t.Fatalf("repeated ASN at disjoint path positions must remain separate segments, got %#v", segments)
	}
}

func TestParseRIPEASNAndClassifyOriginCandidate(t *testing.T) {
	for _, ip := range []string{"10.0.0.1", "100.64.0.1", "fc00::1", "203.0.113.7", "2001:db8::7"} {
		if isRIPEResourceIP(ip) {
			t.Fatalf("non-public/documentation router address %s must not be sent to RIPE RIS", ip)
		}
	}
	if !isRIPEResourceIP("8.8.8.8") {
		t.Fatal("public unicast address should be eligible for RIPE RIS verification")
	}
	for input, want := range map[string]string{`58807`: "AS58807", `"AS58453"`: "AS58453", `"9929"`: "AS9929"} {
		got, err := parseRIPEASN([]byte(input))
		if err != nil || got != want {
			t.Fatalf("parseRIPEASN(%s) = %q, %v; want %q", input, got, err, want)
		}
	}
	if _, err := parseRIPEASN([]byte(`"AS0"`)); err == nil {
		t.Fatal("zero ASN must be rejected")
	}

	cases := []struct {
		name      string
		candidate string
		info      ripeOriginInfo
		want      string
	}{
		{name: "single origin matches", candidate: "AS58807", info: ripeOriginInfo{ASNs: []string{"AS58807"}}, want: "confirmed"},
		{name: "single origin conflicts", candidate: "AS58807", info: ripeOriginInfo{ASNs: []string{"AS64500"}}, want: "mismatch"},
		{name: "MOAS contains candidate", candidate: "AS58807", info: ripeOriginInfo{ASNs: []string{"AS58807", "AS64500"}}, want: "ambiguous"},
		{name: "not announced", candidate: "AS58807", info: ripeOriginInfo{}, want: "unrouted"},
		{name: "lookup unavailable", candidate: "AS58807", info: ripeOriginInfo{Error: "offline"}, want: "unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyRIPEOriginCandidate(tc.candidate, tc.info); got != tc.want {
				t.Fatalf("verdict = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRIPEOriginVerificationDeduplicatesAndCachesHopAddresses(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if got := r.URL.Query().Get("resource"); got != "8.8.8.8" {
			t.Errorf("RIPE resource = %q, want 8.8.8.8", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","data":{"prefix":"8.8.8.0/24","asns":[58807]}}`))
	}))
	defer server.Close()

	dir := t.TempDir()
	traces := []LineTraceResult{
		{Target: LineTestTargetInfo{IP: "198.51.100.10"}, Hops: []LineTraceHop{
			{TTL: 4, IP: "8.8.8.8", ASN: "AS58807", ReplyKind: "time_exceeded"},
			{TTL: 5, IP: "203.0.113.7", ASN: "AS58807", ReplyKind: "time_exceeded"},
		}},
		{Target: LineTestTargetInfo{IP: "198.51.100.11"}, Hops: []LineTraceHop{{TTL: 5, IP: "8.8.8.8", ASN: "AS9929", ReplyKind: "time_exceeded"}}},
	}
	verifyRouteHopOriginsAtEndpoint(context.Background(), traces, dir, server.URL, server.Client())
	if got := requests.Load(); got != 1 {
		t.Fatalf("unique hop IP should be queried once, got %d requests", got)
	}
	if traces[0].Hops[0].RIPEValidation != "confirmed" || traces[0].Hops[0].RIPEPrefix != "8.8.8.0/24" {
		t.Fatalf("matching local candidate was not independently confirmed: %+v", traces[0].Hops[0])
	}
	if traces[0].Hops[1].RIPEValidation != "not_public" {
		t.Fatalf("documentation hop must retain not_public verdict: %+v", traces[0].Hops[1])
	}
	if traces[1].Hops[0].RIPEValidation != "mismatch" {
		t.Fatalf("conflicting local candidate should be flagged: %+v", traces[1].Hops[0])
	}

	cached := []LineTraceResult{{Hops: []LineTraceHop{{IP: "8.8.8.8", ASN: "AS58807", ReplyKind: "time_exceeded"}}}}
	verifyRouteHopOriginsAtEndpoint(context.Background(), cached, dir, server.URL, server.Client())
	if got := requests.Load(); got != 1 {
		t.Fatalf("fresh RIPE cache should avoid repeat query, got %d requests", got)
	}
	if cached[0].Hops[0].RIPEValidation != "confirmed" {
		t.Fatalf("cached validation verdict = %q, want confirmed", cached[0].Hops[0].RIPEValidation)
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

func TestRouteEvidenceBGPReadinessRequiresAllTargetASNs(t *testing.T) {
	dir := t.TempDir()
	for _, asn := range routeEvidenceASNs[:len(routeEvidenceASNs)-1] {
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
	if routeEvidenceBGPOriginCachesReady(dir) {
		t.Fatalf("route-evidence BGP data must not be ready while %s is missing", routeEvidenceASNs[len(routeEvidenceASNs)-1])
	}
	lastLibrary, _ := findBGPASNLibrary(routeEvidenceASNs[len(routeEvidenceASNs)-1])
	path := filepath.Join(dir, lastLibrary.Name)
	if err := os.WriteFile(path, []byte("45.67.89.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeLibraryCacheRevision(lastLibrary, path); err != nil {
		t.Fatal(err)
	}
	if !routeEvidenceBGPOriginCachesReady(dir) {
		t.Fatal("route-evidence BGP data should be ready when all target validated caches exist")
	}
}

func TestPremiumRouteASNSetExcludesOrdinaryBackbones(t *testing.T) {
	for _, asn := range []string{"AS58807", "AS9929", "AS4809", "AS23764"} {
		if !isPremiumRouteASN(asn) {
			t.Errorf("expected %s to be a premium line", asn)
		}
	}
	for _, asn := range []string{"AS10099", "AS58453", "AS4134", "AS4837", "AS4538", "AS23910", "AS23911", "AS24348", "AS7497", "AS7641", "AS9808", "AS4812"} {
		if isPremiumRouteASN(asn) {
			t.Errorf("ordinary/regional network %s must not be marked as premium", asn)
		}
	}
	if routeTierForASN("AS10099", false) != "egress" || routeTierForASN("AS10099", true) != "premium" {
		t.Fatal("AS10099 must be an ordinary exit by itself and premium only when the route also contains AS9929")
	}
}

func TestRouteEvidenceASNsHaveRefreshableVersionedPrefixLibraries(t *testing.T) {
	for _, asn := range routeEvidenceASNs {
		if !isRouteEvidenceASN(asn) {
			t.Errorf("%s is not included in route evidence ASN mapping", asn)
		}
		lib, ok := findBGPASNLibrary(asn)
		if !ok || lib.EnsureBGPASN != asn || lib.CacheRevision != "bgp-origin-v2" {
			t.Errorf("%s has no refreshable/versioned BGP prefix library: %+v", asn, lib)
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
	premiumIndex, _ := loadLineTraceASNPrefixIndexWithCompleteEvidenceGate(dir, true)
	if _, ok := matchLineTraceASNPrefix("45.67.88.9", premiumIndex); ok {
		t.Fatal("automatic route detection must not expose partial target-ASN feeds")
	}
}

func TestOrdinaryRouteEvidenceIsVisibleButDoesNotCountAsPremium(t *testing.T) {
	trace := LineTraceResult{
		Target: LineTestTargetInfo{IP: "1.1.1.1"},
		Hops: []LineTraceHop{
			{TTL: 4, IP: "8.8.8.8", ASN: "AS4538", ReplyKind: "time_exceeded", RIPEValidation: "confirmed"},
			{TTL: 5, IP: "9.9.9.9", ASN: "AS23910", ReplyKind: "time_exceeded", RIPEValidation: "confirmed"},
			{TTL: 6, IP: "208.67.222.222", ASN: "AS7497", ReplyKind: "time_exceeded", RIPEValidation: "confirmed"},
			{TTL: 7, IP: "4.2.2.2", ASN: "AS7641", ReplyKind: "time_exceeded", RIPEValidation: "confirmed"},
		},
	}
	segments, matchedTTLs, matchedResponders, confirmedTTLs, evidenceLevel, verification, position := summarizePremiumRouteTrace(trace)
	if len(segments) != 4 {
		t.Fatalf("ordinary route segments = %d, want 4: %#v", len(segments), segments)
	}
	for _, segment := range segments {
		if segment.RouteTier != "egress" {
			t.Errorf("ordinary ASN %s has route tier %q, want egress", segment.ASN, segment.RouteTier)
		}
	}
	if matchedTTLs != 0 || matchedResponders != 0 || confirmedTTLs != 0 || evidenceLevel != "" || verification != "" {
		t.Fatalf("ordinary routes must not inflate premium evidence: TTL=%d responders=%d confirmed=%d level=%q verification=%q", matchedTTLs, matchedResponders, confirmedTTLs, evidenceLevel, verification)
	}
	if position != "unknown" {
		t.Fatalf("ordinary-only route position = %q, want unknown", position)
	}
}

func TestPremiumRouteEvidenceCountsDistinctTTLsNotResponderRecords(t *testing.T) {
	trace := LineTraceResult{
		Target:  LineTestTargetInfo{IP: "43.153.16.136"},
		Reached: true,
		Hops: []LineTraceHop{
			{TTL: 1, IP: "192.168.1.1", ReplyKind: "time_exceeded"},
			{TTL: 2, IP: "10.82.176.1", ReplyKind: "time_exceeded"},
			{TTL: 3, IP: "183.248.135.117", ReplyKind: "time_exceeded"},
			{TTL: 10, IP: "223.120.6.218", ASN: "AS58807", ReplyKind: "time_exceeded", RIPEValidation: "confirmed"},
			{TTL: 10, IP: "223.120.6.18", ASN: "AS58807", ReplyKind: "time_exceeded", RIPEValidation: "confirmed"},
			{TTL: 18, IP: "43.153.16.136", ReplyKind: "destination", Destination: true},
		},
	}
	segments, ttlCount, responderCount, confirmedTTLCount, level, verification, position := summarizePremiumRouteTrace(trace)
	if ttlCount != 1 || responderCount != 2 || confirmedTTLCount != 1 {
		t.Fatalf("same-TTL ECMP responders must count as one hop: ttls=%d responders=%d confirmedTTLs=%d", ttlCount, responderCount, confirmedTTLCount)
	}
	if level != "single_hop" || verification != "confirmed" || position != "transit" {
		t.Fatalf("unexpected route tier: level=%s verification=%s position=%s", level, verification, position)
	}
	if len(segments) != 1 || segments[0].HopCount != 1 || segments[0].ResponderCount != 2 || segments[0].Position != "transit" || segments[0].RIPEStatus != "confirmed" {
		t.Fatalf("unexpected single-hop segment aggregation: %+v", segments)
	}
}

func TestPremiumRouteEvidenceGroupsConsecutiveTTLsIntoMultiHopSegment(t *testing.T) {
	trace := LineTraceResult{
		Target:  LineTestTargetInfo{IP: "104.36.184.7"},
		Reached: true,
		Hops: []LineTraceHop{
			{TTL: 1, IP: "192.168.1.1", ReplyKind: "time_exceeded"},
			{TTL: 2, IP: "10.82.176.1", ReplyKind: "time_exceeded"},
			{TTL: 3, IP: "183.248.135.117", ReplyKind: "time_exceeded"},
			{TTL: 10, IP: "223.120.141.70", ASN: "AS58807", ReplyKind: "time_exceeded", RIPEValidation: "confirmed"},
			{TTL: 11, IP: "223.120.141.6", ASN: "AS58807", ReplyKind: "time_exceeded", RIPEValidation: "confirmed"},
		},
	}
	segments, ttlCount, responderCount, confirmedTTLCount, level, verification, position := summarizePremiumRouteTrace(trace)
	if ttlCount != 2 || responderCount != 2 || confirmedTTLCount != 2 || level != "multi_hop" || verification != "confirmed" || position != "transit" {
		t.Fatalf("unexpected multi-hop summary: ttl=%d responders=%d confirmed=%d level=%s verify=%s position=%s", ttlCount, responderCount, confirmedTTLCount, level, verification, position)
	}
	if len(segments) != 1 || segments[0].HopStart != 10 || segments[0].HopEnd != 11 || segments[0].HopCount != 2 {
		t.Fatalf("consecutive CMIN2 hops should be grouped into TTL 10-11 segment: %+v", segments)
	}
}

func TestPremiumRouteEvidenceCanContainBothAccessSideAndTransitSegments(t *testing.T) {
	trace := LineTraceResult{
		Target: LineTestTargetInfo{IP: "104.36.184.7"},
		Hops: []LineTraceHop{
			{TTL: 1, IP: "192.168.1.1", ReplyKind: "time_exceeded"},
			{TTL: 2, IP: "10.82.176.1", ReplyKind: "time_exceeded"},
			{TTL: 3, IP: "183.248.135.117", ReplyKind: "time_exceeded"},
			{TTL: 4, IP: "223.120.6.18", ASN: "AS58453", ReplyKind: "time_exceeded", RIPEValidation: "confirmed"},
			{TTL: 10, IP: "223.120.141.70", ASN: "AS58807", ReplyKind: "time_exceeded", RIPEValidation: "confirmed"},
		},
	}
	segments, ttlCount, _, _, level, verification, position := summarizePremiumRouteTrace(trace)
	if ttlCount != 1 || level != "single_hop" || verification != "confirmed" || position != "transit" {
		t.Fatalf("ordinary CMI segment must not inflate premium evidence or position: ttl=%d level=%s verification=%s position=%s", ttlCount, level, verification, position)
	}
	if len(segments) != 2 || segments[0].Position != "access_side" || segments[1].Position != "transit" {
		t.Fatalf("expected access-side and transit segments, got %+v", segments)
	}
}

func TestPremiumRouteEvidencePreservesSingleHopWhenRIPEUnavailable(t *testing.T) {
	trace := LineTraceResult{Target: LineTestTargetInfo{IP: "43.130.105.166"}, Hops: []LineTraceHop{
		{TTL: 3, IP: "183.248.135.117", ReplyKind: "time_exceeded"},
		{TTL: 9, IP: "223.120.32.10", ASN: "AS58807", ReplyKind: "time_exceeded", RIPEValidation: "unavailable"},
	}}
	segments, ttlCount, _, _, level, verification, position := summarizePremiumRouteTrace(trace)
	if len(segments) != 1 || ttlCount != 1 || level != "single_hop" || verification != "unverified" || position != "transit" {
		t.Fatalf("a valid one-hop local candidate must remain visible when independent verification is unavailable: segments=%+v ttl=%d level=%s verification=%s position=%s", segments, ttlCount, level, verification, position)
	}
}

func TestLineTraceDestinationTTLUsesFirstDestinationReply(t *testing.T) {
	trace := LineTraceResult{Hops: []LineTraceHop{
		{TTL: 9, IP: "223.120.3.90", ReplyKind: "time_exceeded"},
		{TTL: 18, IP: "203.0.113.8", ReplyKind: "destination", Destination: true},
		{TTL: 17, IP: "203.0.113.8", ReplyKind: "destination"},
	}}
	if got := lineTraceDestinationTTL(trace); got != 17 {
		t.Fatalf("lineTraceDestinationTTL() = %d, want first destination TTL 17", got)
	}
}

func TestPremiumRouteLineMetadataClassifiesInternationalAndBackbone(t *testing.T) {
	cases := []struct {
		asn      string
		wantType string
		wantTier string
	}{
		{asn: "AS58807", wantType: "international", wantTier: "premium"},
		{asn: "AS58453", wantType: "international", wantTier: "egress"},
		{asn: "AS10099", wantType: "international", wantTier: "egress"},
		{asn: "AS23764", wantType: "international", wantTier: "premium"},
		{asn: "AS9929", wantType: "backbone", wantTier: "premium"},
		{asn: "AS4809", wantType: "backbone", wantTier: "premium"},
		{asn: "AS4538", wantTier: "egress"},
		{asn: "AS23910", wantTier: "egress"},
		{asn: "AS23911", wantTier: "egress"},
		{asn: "AS24348", wantTier: "egress"},
		{asn: "AS7497", wantTier: "egress"},
		{asn: "AS7641", wantTier: "egress"},
	}
	for _, test := range cases {
		segment, ok := premiumRouteLineMetadata(test.asn)
		if !ok || segment.RouteType != test.wantType || segment.RouteTier != test.wantTier {
			t.Errorf("premiumRouteLineMetadata(%s) = (%+v, %v), want routeType %q and routeTier %q", test.asn, segment, ok, test.wantType, test.wantTier)
		}
	}
}

func TestPremiumRouteHopDetailsPreservesTTLTimeoutAndCMINetwork(t *testing.T) {
	input := []LineTraceHop{
		{TTL: 1, TimedOut: true},
		{TTL: 2, IP: "203.0.113.2", ASN: "AS58453", Org: "China Mobile International", ReplyKind: "time_exceeded", RTTMillis: 18.5, RIPEValidation: "confirmed"},
		{TTL: 2, IP: "203.0.113.3", ASN: "AS58453", Org: "China Mobile International", ReplyKind: "time_exceeded", RTTMillis: 19.2},
		{TTL: 3, IP: "198.51.100.8", ReplyKind: "destination", Destination: true},
		{TTL: 4, IP: "198.51.100.9", ASN: "AS23911", ReplyKind: "time_exceeded"},
	}
	got := premiumRouteHopDetails(input)
	if len(got) != 5 {
		t.Fatalf("expected all 5 observed hop records, got %d", len(got))
	}
	if got[0].TTL != 1 || !got[0].TimedOut {
		t.Fatalf("timeout TTL was not preserved: %#v", got[0])
	}
	if got[1].TTL != 2 || got[1].Line != "CMI" || got[1].Color != "mobile" {
		t.Fatalf("CMI metadata was not attached: %#v", got[1])
	}
	if !got[3].Destination || got[3].ReplyKind != "destination" {
		t.Fatalf("destination marker was not preserved: %#v", got[3])
	}
	if got[4].Line != "CERNET2" || got[4].RouteTier != "egress" || got[4].Color != "cernet" {
		t.Fatalf("CERNET2 metadata was not attached: %#v", got[4])
	}
}
