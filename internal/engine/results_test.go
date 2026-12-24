package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sinspired/CloudflareBestIP/task"
)

func TestCalculateDownloadSpeed(t *testing.T) {
	tests := []struct {
		name        string
		n           int64
		elapsed     time.Duration
		readErr     error
		contextErr  error
		wantPartial bool
		wantError   bool
	}{
		{name: "complete response", n: 2 << 20, elapsed: 2 * time.Second},
		{name: "timeout keeps partial sample", n: 1 << 20, elapsed: 2 * time.Second, readErr: context.DeadlineExceeded, contextErr: context.DeadlineExceeded, wantPartial: true},
		{name: "user cancellation keeps partial sample", n: 512 << 10, elapsed: time.Second, readErr: context.Canceled, contextErr: context.Canceled, wantPartial: true},
		{name: "unexpected read error preserves diagnostic sample", n: 1 << 20, elapsed: time.Second, readErr: errors.New("connection reset"), wantPartial: true, wantError: true},
		{name: "no data is rejected", elapsed: time.Second, wantError: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			speed, partial, err := calculateDownloadSpeed(tt.n, tt.elapsed, tt.readErr, tt.contextErr != nil)
			if (err != nil) != tt.wantError {
				t.Fatalf("error = %v, wantError %v", err, tt.wantError)
			}
			if partial != tt.wantPartial {
				t.Fatalf("partial = %v, want %v", partial, tt.wantPartial)
			}
			if tt.n > 0 && speed <= 0 {
				t.Fatalf("speed = %v, want positive sample speed", speed)
			}
		})
	}
}

func TestFormatDownloadSpeed(t *testing.T) {
	if got := formatDownloadSpeed(0.0001); got != "0.000100" {
		t.Fatalf("formatDownloadSpeed(0.0001) = %q", got)
	}
	if got := formatDownloadSpeed(0.00007); got != "0.000070" {
		t.Fatalf("formatDownloadSpeed(0.00007) = %q", got)
	}
	if got := formatDownloadSpeed(0.12567); got != "0.1257" {
		t.Fatalf("formatDownloadSpeed(0.12567) = %q", got)
	}
	if got := formatDownloadSpeed(12.345); got != "12.35" {
		t.Fatalf("formatDownloadSpeed(12.345) = %q", got)
	}
}

func TestMeasureDownloadSpeedUsesSameOriginFetchHeaders(t *testing.T) {
	const payloadSize = 1 << 20
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := "http://" + r.Host
		if r.Header.Get("Origin") != origin {
			t.Errorf("Origin = %q, want %q", r.Header.Get("Origin"), origin)
		}
		if r.Header.Get("Referer") != origin+"/" {
			t.Errorf("Referer = %q, want %q", r.Header.Get("Referer"), origin+"/")
		}
		if r.Header.Get("Sec-Fetch-Mode") != "cors" || r.Header.Get("Sec-Fetch-Dest") != "empty" {
			t.Errorf("missing browser fetch metadata headers: %v", r.Header)
		}
		w.Header().Set("Content-Length", strconv.Itoa(payloadSize))
		_, _ = w.Write([]byte(strings.Repeat("x", payloadSize)))
	}))
	defer server.Close()

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}

	previousURL := config.SpeedTestURL
	config.SpeedTestURL = server.URL + "/__down?bytes=1048576"
	t.Cleanup(func() { config.SpeedTestURL = previousURL })

	speed, partial, err := measureDownloadSpeed(context.Background(), latencyTestResult{ip: host, port: port})
	if err != nil {
		t.Fatalf("measureDownloadSpeed() error = %v", err)
	}
	if partial || speed <= 0 {
		t.Fatalf("measureDownloadSpeed() = (%v, %v), want a complete positive sample", speed, partial)
	}
}

func TestResponseStatusErrorIncludesCloudflareRay(t *testing.T) {
	resp := &http.Response{
		Status:     "403 Forbidden",
		StatusCode: http.StatusForbidden,
		Header:     http.Header{"Cf-Ray": []string{"test-ray-id"}},
		Body:       io.NopCloser(strings.NewReader("Sorry, you have been blocked. Attention Required! | Cloudflare")),
	}
	err := responseStatusError(resp, "测速服务器")
	if !strings.Contains(err.Error(), "HTTP 403") || !strings.Contains(err.Error(), "test-ray-id") || !strings.Contains(err.Error(), "Cloudflare 安全策略拦截") {
		t.Fatalf("responseStatusError() = %v, missing status or Cloudflare diagnostics", err)
	}
}

func TestIsOfficialCloudflareCIDRLibrary(t *testing.T) {
	for _, name := range []string{"ip_CFV4_CIDR.txt", "ip_CFV6_CIDR.txt", "/tmp/IP_CFV4_CIDR.TXT"} {
		if !isOfficialCloudflareCIDRLibrary(name) {
			t.Errorf("isOfficialCloudflareCIDRLibrary(%q) = false", name)
		}
	}
	for _, name := range []string{"ip_CFv4IPDB.txt", "ip_CFv6IPDB.txt", "custom-cidr.txt"} {
		if isOfficialCloudflareCIDRLibrary(name) {
			t.Errorf("isOfficialCloudflareCIDRLibrary(%q) = true, want false", name)
		}
	}
}

func TestParseOfficialCloudflareCIDRHonorsDedicatedCandidateLimit(t *testing.T) {
	input := strings.NewReader("9.9.9.0/24\n8.8.8.0/24\n1.1.1.0/24\n")
	targets, err := parseOfficialCloudflareCIDR(input, 443, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 10 {
		t.Fatalf("got %d candidates, want 10", len(targets))
	}

	counts := map[string]int{
		"9.9.9.0/24": 0,
		"8.8.8.0/24": 0,
		"1.1.1.0/24": 0,
	}
	for _, target := range targets {
		addr := net.ParseIP(target.IP)
		if addr == nil {
			t.Fatalf("invalid sampled IP %q", target.IP)
		}
		for cidr := range counts {
			_, prefix, _ := net.ParseCIDR(cidr)
			if prefix.Contains(addr) {
				counts[cidr]++
				break
			}
		}
	}
	for cidr, count := range counts {
		if count == 0 {
			t.Fatalf("no candidates sampled from %s: %#v", cidr, counts)
		}
	}
	if counts["9.9.9.0/24"] != 4 || counts["8.8.8.0/24"] != 3 || counts["1.1.1.0/24"] != 3 {
		t.Fatalf("candidate budget was not evenly distributed: %#v", counts)
	}
}

func TestParseOfficialCloudflareCIDRGlobalLimitOverridesPerPrefixBaseline(t *testing.T) {
	input := strings.NewReader("9.0.0.0/16\n")
	targets, err := parseOfficialCloudflareCIDR(input, 443, 5000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(targets); got != 5000 {
		t.Fatalf("global candidate limit produced %d candidates with per-prefix baseline 1000; want 5000", got)
	}
	for _, target := range targets {
		addr, parseErr := netip.ParseAddr(target.IP)
		if parseErr != nil || !netip.MustParsePrefix("9.0.0.0/16").Contains(addr) {
			t.Fatalf("sampled address %q is outside 9.0.0.0/16", target.IP)
		}
	}
}

func TestParseOfficialCloudflareCIDRReassignsBudgetFromSmallPrefixes(t *testing.T) {
	input := strings.NewReader("9.9.9.0/24\n8.0.0.0/16\n")
	targets, err := parseOfficialCloudflareCIDR(input, 443, 5000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(targets); got != 5000 {
		t.Fatalf("global candidate limit produced %d candidates when prefixes contain enough addresses; want 5000", got)
	}
	counts := map[string]int{"9.9.9.0/24": 0, "8.0.0.0/16": 0}
	for _, target := range targets {
		addr, parseErr := netip.ParseAddr(target.IP)
		if parseErr != nil {
			t.Fatalf("invalid sampled IP %q: %v", target.IP, parseErr)
		}
		for cidr := range counts {
			if netip.MustParsePrefix(cidr).Contains(addr) {
				counts[cidr]++
				break
			}
		}
	}
	if counts["9.9.9.0/24"] != 256 || counts["8.0.0.0/16"] != 4744 {
		t.Fatalf("small-prefix budget was not reassigned to the larger prefix: %#v", counts)
	}
}

func TestParseOfficialCloudflareCIDRSmallBudgetSpreadsAcrossPrefixes(t *testing.T) {
	input := strings.NewReader("9.9.9.0/24\n8.8.8.0/24\n1.1.1.0/24\n")
	targets, err := parseOfficialCloudflareCIDR(input, 443, 2, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 {
		t.Fatalf("got %d candidates, want 2", len(targets))
	}
	if targets[0].IP == targets[1].IP {
		t.Fatalf("duplicate samples: %#v", targets)
	}
	prefixes := map[string]*net.IPNet{}
	for _, cidr := range []string{"9.9.9.0/24", "8.8.8.0/24", "1.1.1.0/24"} {
		_, prefix, _ := net.ParseCIDR(cidr)
		prefixes[cidr] = prefix
	}
	sampled := make(map[string]struct{})
	for _, target := range targets {
		ip := net.ParseIP(target.IP)
		for cidr, prefix := range prefixes {
			if prefix.Contains(ip) {
				sampled[cidr] = struct{}{}
				break
			}
		}
	}
	if len(sampled) != 2 {
		t.Fatalf("expected samples from two distinct prefixes, got %#v", targets)
	}
}

func TestParseOfficialCloudflareCIDRUsesPerPrefixQuota(t *testing.T) {
	input := strings.NewReader("9.9.9.0/24\n8.8.8.0/24\n")
	targets, err := parseOfficialCloudflareCIDR(input, 443, 0, 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 8 {
		t.Fatalf("all-mode CIDR expansion generated %d candidates, want 8", len(targets))
	}
}

func TestParseCleanIPFormat(t *testing.T) {
	content := strings.NewReader("172.64.229.172:443#CleanIP优选 | 全网 | 38ms\n104.18.40.99:443#CleanIP优选 | 电信 | 46ms\n[2606:4700:90d7::1]:443#CleanIP优选 | IPv6\n")
	targets, err := parseIPTargets(content, 443)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 3 {
		t.Fatalf("got %d targets, want 3: %#v", len(targets), targets)
	}
	if targets[0] != (IPPort{IP: "172.64.229.172", Port: 443}) {
		t.Fatalf("first target = %#v", targets[0])
	}
	if targets[1] != (IPPort{IP: "104.18.40.99", Port: 443}) {
		t.Fatalf("second target = %#v", targets[1])
	}
	if targets[2].IP != "2606:4700:90d7::1" || targets[2].Port != 443 {
		t.Fatalf("IPv6 target = %#v", targets[2])
	}
}

func TestParseMetadataRichCommunityIPFormats(t *testing.T) {
	content := strings.NewReader(strings.Join([]string{
		"IP地址,端口,TLS,数据中心,地区,城市,网络延迟",
		"IP地址,端口,TLS,数据中心,地区,城市,网络延迟",
		"**154.9.227.100**,**443**,true,LAX,北美洲,美国洛杉矶,**0**:ms",
		"**155.103.116.198**,**8443**,true,LAX,北美洲,美国洛杉矶,**0**:ms",
		"| IP 地址 | 端口 | TLS | 数据中心 | 地区 | 城市 | 网络延迟 |",
		"| **38.246.236.104** | **443** | true | LAX | 北美洲 | 美国洛杉矶 | **0**:ms |",
		"192.0.2.10;2053;true;LAX;北美洲;美国洛杉矶;3:ms",
		"198.51.100.20\t8443\ttrue\tLAX\t北美洲\t美国洛杉矶\t0:ms",
	}, "\n"))
	targets, err := parseIPTargets(content, 443)
	if err != nil {
		t.Fatal(err)
	}
	want := []IPPort{
		{IP: "154.9.227.100", Port: 443},
		{IP: "155.103.116.198", Port: 8443},
		{IP: "38.246.236.104", Port: 443},
		{IP: "192.0.2.10", Port: 2053},
		{IP: "198.51.100.20", Port: 8443},
	}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("metadata-rich IP candidates = %#v, want %#v", targets, want)
	}
}

func TestReadProxyIPFileParsesCleanIPAnnotatedCandidates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ip_CleanIP.txt")
	content := "172.64.229.172:443#CleanIP优选 | 全网 | 38ms\n104.18.40.99:443#CleanIP优选 | 电信 | 46ms\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readProxyIPFile(path, 443, 250)
	if err != nil {
		t.Fatalf("readProxyIPFile failed to parse CleanIP feed: %v", err)
	}
	want := []IPPort{{IP: "172.64.229.172", Port: 443}, {IP: "104.18.40.99", Port: 443}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CleanIP ProxyIP candidates = %#v, want %#v", got, want)
	}
}

func TestParseIPTargetsHonorsCandidateLimit(t *testing.T) {
	content := strings.NewReader("203.0.113.1\n203.0.113.2\n203.0.113.3\n203.0.113.4\n")
	targets, err := parseIPTargetsLimited(content, 443, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0].IP != "203.0.113.1" || targets[1].IP != "203.0.113.2" {
		t.Fatalf("parseIPTargetsLimited() = %#v, want the first two unique addresses", targets)
	}
}

func TestParseIPTargetsZeroLimitIsUnlimited(t *testing.T) {
	content := strings.NewReader("203.0.113.1\n203.0.113.2\n203.0.113.3\n203.0.113.4\n")
	targets, err := parseIPTargetsLimited(content, 443, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 4 {
		t.Fatalf("parseIPTargetsLimited(limit=0) returned %d targets, want all 4", len(targets))
	}
}

func TestValidateFlagsAllowsUnlimitedAndLargeCandidateLimits(t *testing.T) {
	previous := config
	t.Cleanup(func() { config = previous })

	for _, limit := range []int{0, 500_000_000} {
		config = DefaultOptions()
		config.MaxCandidates = limit
		if err := validateFlags(); err != nil {
			t.Fatalf("validateFlags() rejected MaxCandidates=%d: %v", limit, err)
		}
	}

	config = DefaultOptions()
	config.MaxCandidates = -1
	if err := validateFlags(); err == nil {
		t.Fatal("validateFlags() accepted a negative MaxCandidates")
	}
}

func TestCustomCIDRExpansionIgnoresSamplingAndRespectsCandidateLimit(t *testing.T) {
	previous := config
	config = DefaultOptions()
	config.CIDRSamples = 64 // This setting must not cap a user-supplied CIDR list.
	config.MaxCandidates = 5000
	config.MaxThreads = 1 // Deliberately unlike the 5,000-address candidate limit.
	t.Cleanup(func() { config = previous })

	targets, err := parseIPTargetsWithPortsLimited(strings.NewReader("109.102.0.0/15\n"), []int{443}, config.MaxCandidates)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(targets); got != 5000 {
		t.Fatalf("CIDR produced %d IP:port targets, want the 5,000 global candidate limit (independent of CIDRSamples=%d and MaxThreads=%d)", got, config.CIDRSamples, config.MaxThreads)
	}
	prefix := netip.MustParsePrefix("109.102.0.0/15")
	address := netip.MustParseAddr("109.102.0.0")
	for index, target := range targets {
		parsed, parseErr := netip.ParseAddr(target.IP)
		if parseErr != nil || !prefix.Contains(parsed) {
			t.Fatalf("expanded address %q is outside %s", target.IP, prefix)
		}
		if parsed != address {
			t.Fatalf("expanded address[%d] = %s, want sequential address %s", index, parsed, address)
		}
		address = address.Next()
	}
}

func TestCustomCIDRCanExpandEntireSlash15WhenUnlimited(t *testing.T) {
	previous := config
	config = DefaultOptions()
	config.CIDRSamples = 64
	config.MaxCandidates = 0
	t.Cleanup(func() { config = previous })

	targets, err := parseIPTargetsWithPortsLimited(strings.NewReader("109.102.0.0/15\n"), []int{443}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(targets), 131072; got != want {
		t.Fatalf("full /15 expansion produced %d targets, want %d", got, want)
	}
	if targets[0].IP != "109.102.0.0" || targets[len(targets)-1].IP != "109.103.255.255" {
		t.Fatalf("unexpected /15 expansion boundaries: first=%s last=%s", targets[0].IP, targets[len(targets)-1].IP)
	}
}

func TestUnlimitedCustomCIDRExpansionHasSafetyCeiling(t *testing.T) {
	previous := config
	config = DefaultOptions()
	t.Cleanup(func() { config = previous })
	if _, err := parseIPTargetsWithPortsLimited(strings.NewReader("2001:db8::/64\n"), []int{443}, 0); err == nil || !strings.Contains(err.Error(), "安全展开限制") {
		t.Fatalf("expected an unbounded IPv6 prefix to hit the safety ceiling, got %v", err)
	}
}

func TestParseCIDRHonorsRemainingCandidateLimit(t *testing.T) {
	previous := config.CIDRSamples
	config.CIDRSamples = 64
	t.Cleanup(func() { config.CIDRSamples = previous })
	targets, err := parseIPTargetsLimited(strings.NewReader("9.9.9.0/24\n"), 443, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 3 {
		t.Fatalf("parseIPTargetsLimited(CIDR) returned %d entries, want 3", len(targets))
	}
}

func TestCloudflarePortGroupsAndDefaults(t *testing.T) {
	wantHTTP := []int{80, 8080, 8880, 2052, 2082, 2086, 2095}
	wantHTTPS := []int{443, 2053, 2083, 2087, 2096, 8443}
	wantDefaults := []int{443}
	if got := CloudflareHTTPPorts(); !equalPorts(got, wantHTTP) {
		t.Fatalf("HTTP ports = %v, want %v", got, wantHTTP)
	}
	if got := CloudflareHTTPSPorts(); !equalPorts(got, wantHTTPS) {
		t.Fatalf("HTTPS ports = %v, want %v", got, wantHTTPS)
	}
	if got := DefaultCloudflarePorts(); !equalPorts(got, wantDefaults) {
		t.Fatalf("default ports = %v, want %v", got, wantDefaults)
	}
}

func TestExpandPortRange(t *testing.T) {
	tests := []struct {
		name    string
		start   int
		end     int
		want    []int
		wantErr bool
	}{
		{name: "disabled", want: nil},
		{name: "inclusive range", start: 8000, end: 8003, want: []int{8000, 8001, 8002, 8003}},
		{name: "single port", start: 443, end: 443, want: []int{443}},
		{name: "full range", start: 1, end: 65535},
		{name: "missing end", start: 8000, wantErr: true},
		{name: "out of range", start: 0, end: 10, wantErr: true},
		{name: "reversed", start: 9000, end: 8000, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ExpandPortRange(tt.start, tt.end)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ExpandPortRange() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.name == "full range" {
				if len(got) != 65535 || got[0] != 1 || got[len(got)-1] != 65535 {
					t.Fatalf("full range bounds = len %d, first/last %d/%d", len(got), got[0], got[len(got)-1])
				}
				return
			}
			if !equalPorts(got, tt.want) {
				t.Fatalf("ExpandPortRange() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNormalizeDefaultAndCustomHTTPSPorts(t *testing.T) {
	if got, want := NormalizeDefaultPorts([]int{443, 5000, 3001, 0, 65536, 5000}), []int{443, 5000, 3001}; !equalPorts(got, want) {
		t.Fatalf("NormalizeDefaultPorts() = %v, want %v", got, want)
	}
	if got, want := NormalizeCustomHTTPSPorts([]int{5000, 3001, 80, 443, 8443, 65536, 5000}), []int{5000, 3001}; !equalPorts(got, want) {
		t.Fatalf("NormalizeCustomHTTPSPorts() = %v, want %v", got, want)
	}
	if got, want := IncludeCustomHTTPSPorts([]int{443, 80}, []int{5000, 3001, 5000}), []int{443, 80, 5000, 3001}; !equalPorts(got, want) {
		t.Fatalf("IncludeCustomHTTPSPorts() = %v, want %v", got, want)
	}
}

func TestCustomHTTPSPortsAreProbedWithTLS(t *testing.T) {
	for _, port := range []int{5000, 3001} {
		if !useTLSForPort(true, port) {
			t.Errorf("custom HTTPS port %d was not marked TLS", port)
		}
	}
	if useTLSForPort(false, 5000) {
		t.Fatal("custom HTTPS port should respect the global TLS switch")
	}
	if !useTLSForPort(true, 8443) {
		t.Fatal("Cloudflare HTTPS port 8443 should remain TLS")
	}
	if useTLSForPort(true, 8080) {
		t.Fatal("Cloudflare HTTP port 8080 should remain plain HTTP")
	}
}

func TestValidateFlagsAcceptsMultiPortSelectionWithoutLegacyPort(t *testing.T) {
	previous := config
	t.Cleanup(func() { config = previous })

	config = DefaultOptions()
	config.DefaultPort = 0
	config.DefaultPorts = []int{443, 8443, 2096, 80}
	if err := validateFlags(); err != nil {
		t.Fatalf("validateFlags() rejected valid multi-port configuration: %v", err)
	}

	config = DefaultOptions()
	config.DefaultPorts = []int{443, 8081}
	if err := validateFlags(); err != nil {
		t.Fatalf("validateFlags() rejected a valid custom default port: %v", err)
	}

	config = DefaultOptions()
	config.DefaultPorts = []int{443, 443}
	if err := validateFlags(); err == nil {
		t.Fatal("validateFlags() accepted duplicate default ports")
	}
}

func TestValidateFlagsAcceptsAndRejectsCustomHTTPSPorts(t *testing.T) {
	previous := config
	t.Cleanup(func() { config = previous })

	config = DefaultOptions()
	config.DefaultPorts = []int{443, 5000, 3001}
	config.CustomHTTPSPorts = []int{5000, 3001}
	if err := validateFlags(); err != nil {
		t.Fatalf("validateFlags() rejected valid custom HTTPS ports: %v", err)
	}

	config.CustomHTTPSPorts = []int{5000, 443}
	if err := validateFlags(); err == nil {
		t.Fatal("validateFlags() accepted an HTTPS preset as a custom HTTPS port")
	}
}

func equalPorts(got, want []int) bool {
	if len(got) != len(want) {
		return false
	}
	for index := range want {
		if got[index] != want[index] {
			return false
		}
	}
	return true
}

func TestParseIPTargetsWithPortsExpandsOnlyPortlessAddresses(t *testing.T) {
	input := strings.NewReader("192.0.2.1\n192.0.2.2:12345\n2001:db8::1\n[2001:db8::2]:8443\n")
	ports := []int{443, 8443, 2096}
	targets, err := parseIPTargetsWithPortsLimited(input, ports, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []IPPort{
		{IP: "192.0.2.1", Port: 443},
		{IP: "192.0.2.1", Port: 8443},
		{IP: "192.0.2.1", Port: 2096},
		{IP: "192.0.2.2", Port: 12345},
		{IP: "2001:db8::1", Port: 443},
		{IP: "2001:db8::1", Port: 8443},
		{IP: "2001:db8::1", Port: 2096},
		{IP: "2001:db8::2", Port: 8443},
	}
	if len(targets) != len(want) {
		t.Fatalf("got %d targets, want %d: %#v", len(targets), len(want), targets)
	}
	for index := range want {
		if targets[index] != want[index] {
			t.Errorf("target[%d] = %#v, want %#v", index, targets[index], want[index])
		}
	}
}

func TestParseIPTargetsWithCustomHTTPSPortsExpandsPortlessAddresses(t *testing.T) {
	input := strings.NewReader("192.0.2.10\n192.0.2.11:12345\n")
	ports := IncludeCustomHTTPSPorts([]int{443, 80}, []int{5000, 3001})
	targets, err := parseIPTargetsWithPortsLimited(input, ports, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []IPPort{
		{IP: "192.0.2.10", Port: 443},
		{IP: "192.0.2.10", Port: 80},
		{IP: "192.0.2.10", Port: 5000},
		{IP: "192.0.2.10", Port: 3001},
		{IP: "192.0.2.11", Port: 12345},
	}
	if len(targets) != len(want) {
		t.Fatalf("got %d targets, want %d: %#v", len(targets), len(want), targets)
	}
	for index := range want {
		if targets[index] != want[index] {
			t.Errorf("target[%d] = %#v, want %#v", index, targets[index], want[index])
		}
	}
}

func TestParseIPTargetsWithPortsLimitCountsUniqueIPs(t *testing.T) {
	input := strings.NewReader("192.0.2.1\n192.0.2.2\n192.0.2.3\n192.0.2.1:12345\n")
	targets, err := parseIPTargetsWithPortsLimited(input, []int{443, 8443, 2096}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 7 {
		t.Fatalf("got %d IP:port targets, want 6 default-port targets plus one explicit port for 2 IPs: %#v", len(targets), targets)
	}
	if targets[6] != (IPPort{IP: "192.0.2.1", Port: 12345}) {
		t.Fatalf("explicit port for an already selected IP was not preserved: %#v", targets[6])
	}
	if uniqueTargetIPCount(targets) != 2 {
		t.Fatalf("unique IP count = %d, want 2", uniqueTargetIPCount(targets))
	}
}

func TestParseOfficialCloudflareCIDRWithPortsLimitCountsIPs(t *testing.T) {
	input := strings.NewReader("1.1.1.0/24\n8.8.8.0/24\n")
	targets, err := parseOfficialCloudflareCIDRWithPorts(input, []int{443, 8443, 2096}, 2, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 6 {
		t.Fatalf("got %d IP:port targets, want 2 sampled IPs × 3 ports: %#v", len(targets), targets)
	}
	if uniqueTargetIPCount(targets) != 2 {
		t.Fatalf("unique IP count = %d, want 2", uniqueTargetIPCount(targets))
	}
}

func TestLimitProbeJobsByIPKeepsAllPortsForSelectedIPs(t *testing.T) {
	jobs := []probeJob{
		{IPPort: IPPort{IP: "192.0.2.1", Port: 443}, TLS: true},
		{IPPort: IPPort{IP: "192.0.2.1", Port: 8443}, TLS: true},
		{IPPort: IPPort{IP: "192.0.2.1", Port: 2096}, TLS: true},
		{IPPort: IPPort{IP: "192.0.2.2", Port: 443}, TLS: true},
		{IPPort: IPPort{IP: "192.0.2.2", Port: 8443}, TLS: true},
	}
	limited := limitProbeJobsByIP(jobs, 1)
	if len(limited) != 3 {
		t.Fatalf("got %d jobs for one IP, want all three ports", len(limited))
	}
	if uniqueProbeIPCount(limited) != 1 {
		t.Fatalf("unique IP count = %d, want 1", uniqueProbeIPCount(limited))
	}
	for _, job := range limited {
		if job.IP != "192.0.2.1" {
			t.Fatalf("unexpected IP after candidate limit: %s", job.IP)
		}
	}
}

func TestMakeProbeJobsUsesProtocolForCloudflarePortGroups(t *testing.T) {
	targets := make([]IPPort, 0, len(cloudflareHTTPPorts)+len(cloudflareHTTPSPorts))
	for _, port := range CloudflareHTTPPorts() {
		targets = append(targets, IPPort{IP: "192.0.2.1", Port: port})
	}
	for _, port := range CloudflareHTTPSPorts() {
		targets = append(targets, IPPort{IP: "192.0.2.1", Port: port})
	}
	jobs := makeProbeJobs(targets, true)
	for index, port := range CloudflareHTTPPorts() {
		if jobs[index].TLS {
			t.Errorf("HTTP port %d unexpectedly enabled TLS", port)
		}
	}
	for index, port := range CloudflareHTTPSPorts() {
		if !jobs[len(cloudflareHTTPPorts)+index].TLS {
			t.Errorf("HTTPS port %d did not enable TLS", port)
		}
	}
	disabledJobs := makeProbeJobs(targets, false)
	for _, job := range disabledJobs {
		if job.TLS {
			t.Errorf("TLS-disabled scan enabled TLS on port %d", job.Port)
		}
	}
}

func TestAppendUniqueProbeJobDeduplicatesByEndpoint(t *testing.T) {
	jobs := make([]probeJob, 0, 3)
	seen := make(map[IPPort]struct{})
	endpoint := IPPort{IP: "192.0.2.1", Port: 443}

	appendUniqueProbeJob(&jobs, seen, probeJob{IPPort: endpoint, TLS: true})
	appendUniqueProbeJob(&jobs, seen, probeJob{IPPort: endpoint, TLS: false})
	appendUniqueProbeJob(&jobs, seen, probeJob{IPPort: IPPort{IP: endpoint.IP, Port: 8443}, TLS: true})

	if len(jobs) != 2 {
		t.Fatalf("got %d jobs, want 2 unique IP:port endpoints", len(jobs))
	}
	if !jobs[0].TLS {
		t.Fatal("duplicate endpoint replaced the first source's protocol setting")
	}
}

func TestNormalizeDownloadURLUsesTargetProtocolWhenSchemeIsMissing(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		tls     bool
		want    string
		wantErr bool
	}{
		{name: "HTTP port", raw: "speed.example.test/download", want: "http://speed.example.test/download"},
		{name: "HTTPS port", raw: "speed.example.test/download", tls: true, want: "https://speed.example.test/download"},
		{name: "explicit HTTP scheme matches", raw: "http://speed.example.test/download", want: "http://speed.example.test/download"},
		{name: "explicit HTTPS scheme matches", raw: "https://speed.example.test/download", tls: true, want: "https://speed.example.test/download"},
		{name: "HTTP URL rejected for HTTPS target", raw: "http://speed.example.test/download", tls: true, wantErr: true},
		{name: "HTTPS URL rejected for HTTP target", raw: "https://speed.example.test/download", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeDownloadURL(tt.raw, tt.tls)
			if tt.wantErr {
				if err == nil {
					t.Fatal("normalizeDownloadURL() expected protocol mismatch error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("normalizeDownloadURL() = %q, want %q", got, tt.want)
			}
		})
	}
}

func uniqueTargetIPCount(targets []IPPort) int {
	seen := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		seen[target.IP] = struct{}{}
	}
	return len(seen)
}

func TestSetBrowserHeadersUsesModernNavigationProfile(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://cleanip.io/api/cf-best-ip?format=txt", nil)
	setBrowserHeaders(req)
	checks := map[string]string{
		"Sec-Fetch-Dest":            "document",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Site":            "none",
		"Sec-Fetch-User":            "?1",
		"Upgrade-Insecure-Requests": "1",
	}
	for header, want := range checks {
		if got := req.Header.Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	if !strings.Contains(req.Header.Get("User-Agent"), "Chrome/158.0.0.0") {
		t.Errorf("unexpected User-Agent: %q", req.Header.Get("User-Agent"))
	}
	if req.Header.Get("Sec-CH-UA-Platform") == "" || req.Header.Get("Sec-CH-UA") == "" {
		t.Error("missing client hint headers")
	}
}

func TestNewIEProxyClientAttemptsHTTP2(t *testing.T) {
	client := newIEProxyClient(time.Second)
	transport, ok := client.Transport.(*http.Transport)
	if !ok || !transport.ForceAttemptHTTP2 {
		t.Fatal("metadata HTTP transport must explicitly attempt HTTP/2")
	}
}

func TestEmbeddedLocationsDatabaseIsValid(t *testing.T) {
	locations, err := parseLocations(embeddedLocationsJSON)
	if err != nil {
		t.Fatalf("parse embedded locations: %v", err)
	}
	if len(locations) < 300 {
		t.Fatalf("embedded locations has %d records, want at least 300", len(locations))
	}
}

func TestMedianFloat64(t *testing.T) {
	if got := medianFloat64([]float64{9, 1, 5}); got != 5 {
		t.Fatalf("medianFloat64(odd) = %v, want 5", got)
	}
	if got := medianFloat64([]float64{10, 2, 8, 4}); got != 6 {
		t.Fatalf("medianFloat64(even) = %v, want 6", got)
	}
}

func TestMeasureDownloadSpeedRunsConfiguredRounds(t *testing.T) {
	const payloadSize = 128 << 10
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Length", strconv.Itoa(payloadSize))
		_, _ = w.Write([]byte(strings.Repeat("z", payloadSize)))
	}))
	defer server.Close()

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}

	previousURL, previousRounds := config.SpeedTestURL, config.SpeedTestRounds
	config.SpeedTestURL = server.URL + "/download"
	config.SpeedTestRounds = 3
	t.Cleanup(func() {
		config.SpeedTestURL, config.SpeedTestRounds = previousURL, previousRounds
	})

	speed, _, err := measureDownloadSpeed(context.Background(), latencyTestResult{ip: host, port: port})
	if err != nil {
		t.Fatalf("measureDownloadSpeed() error = %v", err)
	}
	if speed <= 0 {
		t.Fatalf("measureDownloadSpeed() = %v, want a positive sample", speed)
	}
	if requests != 3 {
		t.Fatalf("download requests = %d, want 3 rounds", requests)
	}
}

func TestNormalizeSNIDomain(t *testing.T) {
	valid := map[string]string{
		"cdn.example.com":    "cdn.example.com",
		" CDN.Example.COM. ": "cdn.example.com",
	}
	for input, want := range valid {
		got, err := normalizeSNIDomain(input)
		if err != nil || got != want {
			t.Errorf("normalizeSNIDomain(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"https://cdn.example.com", "cdn.example.com/path", "cdn.example.com:443", "1.1.1.1", "bad..example.com"} {
		if _, err := normalizeSNIDomain(input); err == nil {
			t.Errorf("normalizeSNIDomain(%q) expected error", input)
		}
	}
}

func TestNormalizeProbePath(t *testing.T) {
	valid := map[string]string{
		"":                         "/",
		"/":                        "/",
		"/ws":                      "/ws",
		"/edge-tunnel?token=a%2Fb": "/edge-tunnel?token=a%2Fb",
	}
	for input, want := range valid {
		got, err := normalizeProbePath(input)
		if err != nil || got != want {
			t.Errorf("normalizeProbePath(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"https://example.com/path", "example.com/path", "//example.com/path", "/path#fragment", "/bad\\path", "/path with space"} {
		if _, err := normalizeProbePath(input); err == nil {
			t.Errorf("normalizeProbePath(%q) expected error", input)
		}
	}
}

func TestCustomProbeTLSConfigUsesSNIDomain(t *testing.T) {
	got := customProbeTLSConfig(Options{SNIDomain: "edge.example.com"})
	if got == nil {
		t.Fatal("customProbeTLSConfig() = nil, want TLS config")
	}
	if got.ServerName != "edge.example.com" {
		t.Fatalf("TLS ServerName = %q, want edge.example.com", got.ServerName)
	}
	if got.MinVersion != tls.VersionTLS12 {
		t.Fatalf("TLS MinVersion = %v, want TLS 1.2", got.MinVersion)
	}
	if got := customProbeTLSConfig(Options{}); got != nil {
		t.Fatalf("customProbeTLSConfig() without SNI = %#v, want nil", got)
	}
}

func TestNormalizeCustomProbeOptions(t *testing.T) {
	opts := Options{SNIDomain: " CDN.Example.COM. ", HTTPHost: " origin.example.net ", ProbePath: "/ws?ed=2048", EnableTLS: true}
	if err := normalizeCustomProbeOptions(&opts); err != nil {
		t.Fatal(err)
	}
	if opts.SNIDomain != "cdn.example.com" || opts.HTTPHost != "origin.example.net" || opts.ProbePath != "/ws?ed=2048" {
		t.Fatalf("normalized custom probe options = %+v", opts)
	}
	if err := normalizeCustomProbeOptions(&Options{HTTPHost: "origin.example.net"}); err == nil {
		t.Fatal("HTTP Host without SNI should be rejected")
	}
	if err := normalizeCustomProbeOptions(&Options{SNIDomain: "cdn.example.com", EnableTLS: false}); err == nil {
		t.Fatal("custom SNI without TLS should be rejected")
	}
}

func TestCustomDomainResponseValidation(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
		body   string
		ray    string
		want   bool
	}{
		{name: "valid 200 from Cloudflare", status: http.StatusOK, body: "ok", ray: "ray-id-NRT", want: true},
		{name: "redirect from Cloudflare", status: http.StatusFound, body: "redirect", ray: "ray-id-NRT", want: true},
		{name: "404 root path unavailable but Cloudflare edge reached", status: http.StatusNotFound, body: "not found", ray: "ray-id-NRT", want: true},
		{name: "403 blocked", status: http.StatusForbidden, body: "blocked", ray: "ray-id-NRT", want: false},
		{name: "Cloudflare 5xx", status: http.StatusBadGateway, body: "origin error", ray: "ray-id-NRT", want: false},
		{name: "error 1034", status: http.StatusBadRequest, body: "Error code: 1034", ray: "ray-id-NRT", want: false},
		{name: "Cloudflare origin DNS error", status: http.StatusNotFound, body: "Error code: 1016", ray: "ray-id-NRT", want: false},
		{name: "missing CF-Ray", status: http.StatusOK, body: "ok", ray: "", want: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tt.status, Header: http.Header{"Cf-Ray": []string{tt.ray}}, Body: io.NopCloser(strings.NewReader(tt.body))}
			if got := isValidCustomDomainResponse(resp, []byte(tt.body)); got != tt.want {
				t.Fatalf("isValidCustomDomainResponse() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCustomDomainProbeUsesConfiguredHostAndCloudflareRay(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "origin.example.net" {
			t.Errorf("HTTP Host = %q, want origin.example.net", r.Host)
		}
		if r.URL.Path != "/edge-tunnel" || r.URL.Query().Get("token") != "test" {
			t.Errorf("request URI = %q, want /edge-tunnel?token=test", r.URL.RequestURI())
		}
		w.Header().Set("CF-Ray", "test-ray-id-NRT")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("origin route not found at this path"))
	}))
	defer server.Close()

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}

	previousConfig := config
	previousLocations, previousCountries, previousExcluded := locationMap, countries, excludedCountries
	config = DefaultOptions()
	config.SNIDomain = "scan.example.com"
	config.HTTPHost = "origin.example.net"
	config.ProbePath = "/edge-tunnel?token=test"
	config.TCPAttempts = 1
	config.LossLimit = 0.5
	config.TCPLimit = 2000
	config.HTTPLimit = 4000
	locationMap, countries, excludedCountries = nil, nil, nil
	t.Cleanup(func() {
		config = previousConfig
		locationMap, countries, excludedCountries = previousLocations, previousCountries, previousExcluded
	})

	result, ok := testTarget(context.Background(), probeJob{IPPort: IPPort{IP: host, Port: port}, TLS: false})
	if !ok {
		t.Fatal("testTarget() rejected a valid custom-domain response")
	}
	if result.dataCenter != "NRT" {
		t.Fatalf("data center = %q, want NRT", result.dataCenter)
	}
}

func TestCustomDomainProbeRetriesTransientHTTPFailureOnce(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("temporary upstream failure"))
			return
		}
		w.Header().Set("CF-Ray", "retry-ray-id-NRT")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}

	previousConfig := config
	previousLocations, previousCountries, previousExcluded := locationMap, countries, excludedCountries
	config = DefaultOptions()
	config.SNIDomain = "scan.example.com"
	config.TCPAttempts = 1
	config.LossLimit = 0.5
	config.TCPLimit = 2000
	config.HTTPLimit = 4000
	locationMap, countries, excludedCountries = nil, nil, nil
	t.Cleanup(func() {
		config = previousConfig
		locationMap, countries, excludedCountries = previousLocations, previousCountries, previousExcluded
	})

	result, ok := testTarget(context.Background(), probeJob{IPPort: IPPort{IP: host, Port: port}, TLS: false})
	if !ok {
		t.Fatal("testTarget() should recover after one transient HTTP response")
	}
	if result.httpAttempts != 2 || result.httpRetries != 1 || result.dataCenter != "NRT" {
		t.Fatalf("unexpected retry result: attempts=%d retries=%d colo=%s", result.httpAttempts, result.httpRetries, result.dataCenter)
	}
}

func TestDefaultOptionsMatchGUITwoTCPAttempts(t *testing.T) {
	if got := DefaultOptions().TCPAttempts; got != 2 {
		t.Fatalf("default TCP attempts = %d, want 2", got)
	}
}

func TestTCPSamplesWithinLossLimitTreatsThresholdAsInclusive(t *testing.T) {
	tests := []struct {
		attempts int
		received int
		limit    float64
		want     bool
	}{
		{attempts: 2, received: 1, limit: 0.5, want: true},
		{attempts: 2, received: 0, limit: 0.5, want: false},
		{attempts: 3, received: 2, limit: 0.5, want: true},
		{attempts: 4, received: 2, limit: 0.5, want: true},
		{attempts: 4, received: 1, limit: 0.5, want: false},
		{attempts: 3, received: 1, limit: 0.5, want: false},
		{attempts: 3, received: 1, limit: 0.25, want: false},
		{attempts: 0, received: 0, limit: 1, want: false},
	}
	for _, test := range tests {
		if got := tcpSamplesWithinLossLimit(test.attempts, test.received, test.limit); got != test.want {
			t.Errorf("tcpSamplesWithinLossLimit(%d, %d, %.2f) = %t, want %t", test.attempts, test.received, test.limit, got, test.want)
		}
	}
}

func TestMedianDurationReducesSingleLatencyOutlier(t *testing.T) {
	samples := []time.Duration{20 * time.Millisecond, 22 * time.Millisecond, 450 * time.Millisecond}
	if got, want := medianDuration(samples), 22*time.Millisecond; got != want {
		t.Fatalf("medianDuration() = %s, want %s", got, want)
	}
	evenSamples := []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 30 * time.Millisecond, 40 * time.Millisecond}
	if got, want := medianDuration(evenSamples), 25*time.Millisecond; got != want {
		t.Fatalf("medianDuration() for even sample count = %s, want %s", got, want)
	}
}

func TestHTTPRedirectFromCloudflareCountsAsReachable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("CF-Ray", "test-ray-id-SJC")
		w.Header().Set("Location", "https://speed.cloudflare.com/cdn-cgi/trace")
		w.WriteHeader(http.StatusMovedPermanently)
	}))
	defer server.Close()

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}

	previousConfig, previousRequestURL := config, requestURL
	previousLocations, previousCountries, previousExcluded := locationMap, countries, excludedCountries
	config = DefaultOptions()
	config.TCPAttempts = 1
	config.LossLimit = 0.5
	config.TCPLimit = 2000
	config.HTTPLimit = 4000
	requestURL = "speed.cloudflare.com/cdn-cgi/trace"
	locationMap, countries, excludedCountries = nil, nil, nil
	t.Cleanup(func() {
		config, requestURL = previousConfig, previousRequestURL
		locationMap, countries, excludedCountries = previousLocations, previousCountries, previousExcluded
	})

	result, ok := testTarget(context.Background(), probeJob{IPPort: IPPort{IP: host, Port: port}, TLS: false})
	if !ok {
		t.Fatal("testTarget() rejected an HTTP redirect that reached Cloudflare")
	}
	if result.dataCenter != "SJC" {
		t.Fatalf("data center = %q, want SJC", result.dataCenter)
	}
}

func TestExtractColoFromCFRay(t *testing.T) {
	if got := extractColoFromCFRay("abc123-NRT"); got != "NRT" {
		t.Fatalf("extractColoFromCFRay() = %q, want NRT", got)
	}
	if got := extractColoFromCFRay("abc123"); got != "" {
		t.Fatalf("extractColoFromCFRay() without suffix = %q, want empty", got)
	}
}

func TestReadProxyIPCandidatesFromExistingLibrary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy-candidates.txt")
	content := "1.2.3.4\n[2001:db8::1]:2053\n1.2.3.4:443\n1.2.3.4:443\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	items, err := ReadProxyIPCandidates(path, 8443, 0)
	if err != nil {
		t.Fatalf("ReadProxyIPCandidates() error = %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("ReadProxyIPCandidates() returned %d candidates, want 3 distinct IP/port pairs: %#v", len(items), items)
	}
	want := []IPPort{
		{IP: "1.2.3.4", Port: 8443},
		{IP: "2001:db8::1", Port: 2053},
		{IP: "1.2.3.4", Port: 443},
	}
	for i := range want {
		if items[i] != want[i] {
			t.Fatalf("candidate[%d] = %#v, want %#v", i, items[i], want[i])
		}
	}
}

func TestSelectISPEnrichmentTargetsRanksAllMeasuredBySpeedThenLatency(t *testing.T) {
	speedResults := []speedTestResult{
		{latencyTestResult: latencyTestResult{ip: "192.0.2.3", tcpDuration: 30 * time.Millisecond}, downloadSpeed: 80},
		{latencyTestResult: latencyTestResult{ip: "192.0.2.1", tcpDuration: 10 * time.Millisecond}, downloadSpeed: 50},
		{latencyTestResult: latencyTestResult{ip: "192.0.2.2", tcpDuration: 20 * time.Millisecond}, downloadSpeed: 90},
		{latencyTestResult: latencyTestResult{ip: "192.0.2.6", tcpDuration: 25 * time.Millisecond}, downloadSpeed: 95},
	}
	latency := []latencyTestResult{
		{ip: "192.0.2.4", tcpDuration: 5 * time.Millisecond},
		{ip: "192.0.2.1", tcpDuration: 10 * time.Millisecond}, // duplicate IP must not consume a slot
		{ip: "192.0.2.5", tcpDuration: 15 * time.Millisecond},
	}
	want := []string{"192.0.2.6", "192.0.2.2", "192.0.2.3", "192.0.2.1", "192.0.2.4"}
	got := selectISPEnrichmentTargets(speedResults, latency, 5)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("selectISPEnrichmentTargets() = %v, want %v", got, want)
	}
}

func TestSelectISPEnrichmentTargetsUsesLatencyWhenSpeedTestDisabled(t *testing.T) {
	latency := []latencyTestResult{
		{ip: "192.0.2.3", tcpDuration: 30 * time.Millisecond},
		{ip: "192.0.2.1", tcpDuration: 10 * time.Millisecond},
		{ip: "192.0.2.2", tcpDuration: 20 * time.Millisecond},
	}
	want := []string{"192.0.2.1", "192.0.2.2"}
	got := selectISPEnrichmentTargets(nil, latency, 2)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("selectISPEnrichmentTargets() = %v, want %v", got, want)
	}
}

func TestGetCachedIPTagOnlyUsesExistingIPMetadata(t *testing.T) {
	const cachedIP = "192.0.2.240"
	const uncachedIP = "192.0.2.241"
	ispInfoCache.Delete(cachedIP)
	ispInfoCache.Delete(uncachedIP)
	t.Cleanup(func() {
		ispInfoCache.Delete(cachedIP)
		ispInfoCache.Delete(uncachedIP)
	})

	if got := getCachedIPTag(uncachedIP, "JP", "scan"); got != "" {
		t.Fatalf("uncached IP unexpectedly produced metadata tag %q", got)
	}
	ispInfoCache.Store(cachedIP, &task.ISPInfo{
		CountryCode: "JP", Org: "Example Network", ASN: "AS64500", Details: "ISP", NativeKnown: true, IsNative: true,
	})
	if got := getCachedIPTag(cachedIP, "JP", "scan"); got == "" {
		t.Fatal("cached IP metadata did not produce a tag")
	}
}

func TestISPEnrichmentConcurrencyDefault(t *testing.T) {
	if DefaultOptions().IPInfoConcurrency != DefaultIPInfoConcurrency {
		t.Fatalf("default IP information concurrency = %d, want %d", DefaultOptions().IPInfoConcurrency, DefaultIPInfoConcurrency)
	}
}

func TestChooseISPEnrichmentTargetsWithoutSpeedTestUsesAllBelow100AndCapsAt100(t *testing.T) {
	makeAlive := func(count int) []latencyTestResult {
		items := make([]latencyTestResult, count)
		for i := range items {
			items[i] = latencyTestResult{ip: fmt.Sprintf("198.18.0.%d", i+1), tcpDuration: time.Duration(i+1) * time.Millisecond}
		}
		return items
	}

	below := chooseISPEnrichmentTargets(false, nil, makeAlive(99))
	if len(below) != 99 {
		t.Fatalf("selected %d IPs for a 99-IP scan, want all 99", len(below))
	}

	above := chooseISPEnrichmentTargets(false, nil, makeAlive(150))
	if len(above) != ispNoSpeedEnrichmentLimit {
		t.Fatalf("selected %d IPs for a 150-IP scan, want %d", len(above), ispNoSpeedEnrichmentLimit)
	}
	if above[0] != "198.18.0.1" || above[len(above)-1] != "198.18.0.100" {
		t.Fatalf("selected IPs are not the 100 lowest-latency unique addresses: first=%q last=%q", above[0], above[len(above)-1])
	}
}

func TestChooseISPEnrichmentTargetsWithSpeedTestUsesAllAliveWhenQualifiedBelow20(t *testing.T) {
	alive := make([]latencyTestResult, 50)
	for i := range alive {
		alive[i] = latencyTestResult{ip: fmt.Sprintf("198.19.0.%d", i+1), tcpDuration: time.Duration(i+1) * time.Millisecond}
	}
	qualified := make([]speedTestResult, 19)
	for i := range qualified {
		qualified[i] = speedTestResult{latencyTestResult: latencyTestResult{ip: fmt.Sprintf("203.0.113.%d", i+1)}, downloadSpeed: float64(i + 1)}
	}

	got := chooseISPEnrichmentTargets(true, qualified, alive)
	if len(got) != len(alive) {
		t.Fatalf("selected %d IPs when only 19 qualified, want all %d alive IPs", len(got), len(alive))
	}
	if got[0] != alive[0].ip || got[len(got)-1] != alive[len(alive)-1].ip {
		t.Fatalf("sparse qualified fallback should return all alive IPs by latency order; first=%q last=%q", got[0], got[len(got)-1])
	}
}

func TestChooseISPEnrichmentTargetsWithSpeedTestUsesAllQualifiedAt20OrMore(t *testing.T) {
	alive := []latencyTestResult{{ip: "192.0.2.100", tcpDuration: time.Millisecond}}
	qualified := make([]speedTestResult, 20)
	for i := range qualified {
		qualified[i] = speedTestResult{
			latencyTestResult: latencyTestResult{ip: fmt.Sprintf("203.0.113.%d", i+1), tcpDuration: time.Duration(i+1) * time.Millisecond},
			downloadSpeed:     float64(20 - i),
		}
	}

	got := chooseISPEnrichmentTargets(true, qualified, alive)
	if len(got) != len(qualified) {
		t.Fatalf("selected %d IPs when 20 qualified, want all %d qualified IPs only", len(got), len(qualified))
	}
	for _, result := range qualified {
		if !slices.Contains(got, result.ip) {
			t.Errorf("qualified IP %s was not selected", result.ip)
		}
	}
	if slices.Contains(got, alive[0].ip) {
		t.Fatalf("nonqualified alive IP %s should not be selected after reaching 20 qualified IPs", alive[0].ip)
	}
}

func TestLocationsJSONSourcesPreferWorkingMirrorBeforeBlockedOrigin(t *testing.T) {
	sources := locationsJSONSources()
	if len(sources) != 3 {
		t.Fatalf("got %d location sources, want 3", len(sources))
	}
	if sources[0] != "https://iata.isteed.cc/cloudflare-iata-full.json" {
		t.Fatalf("first location source = %q", sources[0])
	}
	if !strings.HasPrefix(sources[1], "https://raw.githubusercontent.com/") {
		t.Fatalf("second location source should be GitHub Raw, got %q", sources[1])
	}
	if sources[2] != locationsJsonUrl {
		t.Fatalf("official Cloudflare endpoint should be last, got %q", sources[2])
	}
}

func TestParseOfficialCloudflareCIDRHonorsGlobalTotalBudget(t *testing.T) {
	input := strings.NewReader("9.9.9.0/24\n8.8.8.0/24\n1.1.1.0/24\n")
	targets, err := parseOfficialCloudflareCIDR(input, 443, 4, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 4 {
		t.Fatalf("got %d targets, want 4", len(targets))
	}
	counts := map[string]int{
		"9.9.9.0/24": 0,
		"8.8.8.0/24": 0,
		"1.1.1.0/24": 0,
	}
	for _, target := range targets {
		ip := net.ParseIP(target.IP)
		for cidr := range counts {
			_, prefix, _ := net.ParseCIDR(cidr)
			if prefix.Contains(ip) {
				counts[cidr]++
				break
			}
		}
	}
	for cidr, count := range counts {
		if count > 2 {
			t.Fatalf("per-prefix limit exceeded for %s: %d", cidr, count)
		}
	}
}

func TestRouteEvidencePreferredRanksObservedTargetASNBeforeLatency(t *testing.T) {
	fastNoHit := latencyTestResult{ip: "192.0.2.1", tcpDuration: 10 * time.Millisecond}
	slowerHit := latencyTestResult{ip: "192.0.2.2", tcpDuration: 90 * time.Millisecond, routeTargetHit: true}
	if !routeEvidencePreferred(slowerHit, fastNoHit) {
		t.Fatal("candidate with observed target ASN should rank ahead of a faster candidate without a route hit")
	}
	if routeEvidencePreferred(fastNoHit, slowerHit) {
		t.Fatal("nonmatching candidate must not outrank target-ASN route evidence")
	}
}

func TestUsesDefaultCloudflareTraceProbe(t *testing.T) {
	if !usesDefaultCloudflareTraceProbe(DefaultOptions()) {
		t.Fatal("the default HTTPS CDN probe should be reusable as Cloudflare Trace evidence")
	}
	if usesDefaultCloudflareTraceProbe(Options{EnableTLS: false}) {
		t.Fatal("an HTTP-only CDN probe must not be reused as HTTPS Trace evidence")
	}
	if usesDefaultCloudflareTraceProbe(Options{EnableTLS: true, SNIDomain: "example.com"}) {
		t.Fatal("a custom SNI probe must not be reused as Cloudflare Trace evidence")
	}
}
