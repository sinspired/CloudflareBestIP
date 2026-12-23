package engine

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefinitiveNoContentSkipsGitHubMirrorRetry(t *testing.T) {
	if !isDefinitiveNoContent(errors.New("下载响应体为空")) {
		t.Fatal("empty raw payload should skip redundant GitHub mirrors after direct retry")
	}
	if !isDefinitiveNoContent(errors.New("Cloudflare 优选 CSV 没有数据行")) {
		t.Fatal("header-only/empty structured CSV should be treated as no data")
	}
	if !isDefinitiveNoContent(errors.New("下载文件大小无效: 0 bytes")) {
		t.Fatal("zero-byte TXT artifacts should skip redundant GitHub mirrors after direct retry")
	}
	if isDefinitiveNoContent(errors.New("连接超时")) {
		t.Fatal("network errors must still be eligible for mirror retry")
	}
}

func TestDownloadWithProxyFallbackRetriesDirectForHTTP403And404(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			primaryCalls, directCalls := 0, 0
			url := "https://example.test/ip-list.txt"
			want := []byte("198.51.100.10:443\n")
			body, primaryErr, directErr := downloadWithProxyFallback(
				url,
				func() ([]byte, error) {
					primaryCalls++
					return nil, fmt.Errorf("IP 库服务器返回 HTTP %d %s", status, http.StatusText(status))
				},
				func() ([]byte, error) {
					directCalls++
					return want, nil
				},
				nil,
			)
			if primaryErr != nil || directErr != nil {
				t.Fatalf("direct retry should recover from HTTP %d: primary=%v direct=%v", status, primaryErr, directErr)
			}
			if primaryCalls != 1 || directCalls != 1 || string(body) != string(want) {
				t.Fatalf("unexpected retry result: primary=%d direct=%d body=%q", primaryCalls, directCalls, body)
			}
		})
	}
}

func TestDownloadWithProxyFallbackDoesNotUseDirectWhenPrimarySucceeds(t *testing.T) {
	primaryCalls, directCalls := 0, 0
	want := []byte("198.51.100.10:443\n")
	body, primaryErr, directErr := downloadWithProxyFallback(
		"https://example.test/ip-list.txt",
		func() ([]byte, error) {
			primaryCalls++
			return want, nil
		},
		func() ([]byte, error) {
			directCalls++
			return nil, errors.New("direct fallback must not run")
		},
		nil,
	)
	if primaryErr != nil || directErr != nil || string(body) != string(want) {
		t.Fatalf("primary success should be returned unchanged: body=%q primary=%v direct=%v", body, primaryErr, directErr)
	}
	if primaryCalls != 1 || directCalls != 0 {
		t.Fatalf("unexpected fetch counts: primary=%d direct=%d", primaryCalls, directCalls)
	}
}

func TestDownloadWithProxyFallbackReturnsBothFailures(t *testing.T) {
	_, primaryErr, directErr := downloadWithProxyFallback(
		"https://example.test/ip-list.txt",
		func() ([]byte, error) { return nil, errors.New("HTTP 403 from system proxy") },
		func() ([]byte, error) { return nil, errors.New("HTTP 404 direct") },
		nil,
	)
	if primaryErr == nil || directErr == nil || !strings.Contains(primaryErr.Error(), "403") || !strings.Contains(directErr.Error(), "404") {
		t.Fatalf("expected both primary and direct diagnostics, got primary=%v direct=%v", primaryErr, directErr)
	}
}

func TestDownloadWithProxyFallbackRetriesDirectWhenValidationFails(t *testing.T) {
	primaryCalls, directCalls := 0, 0
	want := []byte("198.51.100.10:443\n")
	body, primaryErr, directErr := downloadWithProxyFallback(
		"https://example.test/ip-list.txt",
		func() ([]byte, error) {
			primaryCalls++
			return []byte("Cloudflare WAF page"), nil
		},
		func() ([]byte, error) {
			directCalls++
			return want, nil
		},
		func(content []byte) error {
			if !strings.Contains(string(content), "198.51.100.10") {
				return errors.New("内容校验失败")
			}
			return nil
		},
	)
	if primaryErr != nil || directErr != nil {
		t.Fatalf("direct retry should recover from validation failure: primary=%v direct=%v", primaryErr, directErr)
	}
	if primaryCalls != 1 || directCalls != 1 || string(body) != string(want) {
		t.Fatalf("unexpected retry result: primary=%d direct=%d body=%q", primaryCalls, directCalls, body)
	}
}

func TestDefinitiveGitHubNotFoundSkipsMirrorRetry(t *testing.T) {
	if !isDefinitiveNotFound(fmt.Errorf("IP 库服务器返回 HTTP 404 Not Found")) {
		t.Fatal("HTTP 404 should skip redundant GitHub mirrors after direct retry")
	}
	if !isDefinitiveNotFound(fmt.Errorf("IP 库服务器返回 HTTP 410 Gone")) {
		t.Fatal("HTTP 410 should be treated as a definitive missing path")
	}
	if isDefinitiveNotFound(fmt.Errorf("IP 库服务器返回 HTTP 403 Forbidden")) {
		t.Fatal("HTTP 403 may be transient/rate-limited and should still allow mirror fallback")
	}
}

func TestDownloadWithClientRejectsFilesOver50MiB(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint((50<<20)+1))
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	_, err := downloadWithClient(server.URL, newNoProxyClient(5*time.Second))
	if err == nil || !strings.Contains(err.Error(), "50 MiB") {
		t.Fatalf("downloadWithClient() error = %v, want 50 MiB limit diagnostic", err)
	}
}

func TestDownloadFileWithClientTreatsEmptyBodyAsDefinitiveNoContent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	fileName := filepath.Join(t.TempDir(), "empty.txt")
	err := downloadFileWithClient(server.URL, fileName, newNoProxyClient(5*time.Second))
	if err == nil || !isDefinitiveNoContent(err) {
		t.Fatalf("zero-byte upstream file should be a definitive no-content result, got %v", err)
	}
	if _, statErr := os.Stat(fileName); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("zero-byte upstream file should not create/replace a cache file, stat error = %v", statErr)
	}
}

func TestDownloadFileRetainsLastGoodCacheWhenNewContentIsInvalid(t *testing.T) {
	dir := t.TempDir()
	fileName := filepath.Join(dir, "ip.txt")
	if err := os.WriteFile(fileName, []byte("1.1.1.1:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not an IP library\n"))
	}))
	defer server.Close()

	if err := downloadFileWithClient(server.URL, fileName, newNoProxyClient(5*time.Second)); err == nil {
		t.Fatal("downloadFileWithClient() accepted invalid IP library content")
	}
	content, err := os.ReadFile(fileName)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "1.1.1.1:443\n" {
		t.Fatalf("last-good cache was overwritten: %q", content)
	}
}

func TestNoProxyClientBypassesSystemProxy(t *testing.T) {
	client := newNoProxyClient(5 * time.Second)
	defer client.CloseIdleConnections()
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("no-proxy client transport has type %T", client.Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("no-proxy client must use Proxy:nil to bypass the system proxy")
	}
}

func TestParseProxyIPCSVByExitASNUsesExitFieldNotIngressField(t *testing.T) {
	input := "ip,port,tls,delay_ms,speed_kbs,colo,cf_location,asn,isp,fail_count,first_seen,channel,net_type,exit_ip,exit_ipv6,exit_asn,exit_isp\n" +
		"198.51.100.10,443,true,50,1000,NRT,JP,AS979,Ingress ISP,0,,test,proxy,203.0.113.10,,AS4809,China Telecom\n" +
		"198.51.100.11,8443,true,60,900,NRT,JP,AS4809,China Telecom,0,,test,proxy,203.0.113.11,,AS58807,CMIN2\n" +
		"not-an-ip,443,true,50,1000,NRT,JP,AS4809,China Telecom,0,,test,proxy,203.0.113.12,,AS4809,China Telecom\n" +
		"198.51.100.12,0,true,50,1000,NRT,JP,AS4809,China Telecom,0,,test,proxy,203.0.113.13,,AS4809,China Telecom\n"
	got, err := parseProxyIPCSVByExitASN(strings.NewReader(input), "AS4809", 20)
	if err != nil {
		t.Fatalf("parseProxyIPCSVByExitASN returned error: %v", err)
	}
	want := []string{"198.51.100.10:443"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("exit ASN candidates = %v, want %v", got, want)
	}
}

func TestParseProxyIPCSVByExitASNDoesNotFallBackToIngressASN(t *testing.T) {
	input := "ip,port,asn,exit_asn\n198.51.100.10,443,AS4809,AS58807\n"
	if _, err := parseProxyIPCSVByExitASN(strings.NewReader(input), "AS4809", 10); err == nil || !strings.Contains(err.Error(), "出口") {
		t.Fatalf("expected an exit-ASN-specific no-match error, got %v", err)
	}
}

func TestParseCFMetaIPCSVUsesMetaAddressColumn(t *testing.T) {
	input := "IP,cf-meta-ip,端口,速度(Mbps),CF归属国,机房,TCP延迟(ms),TLS延迟(ms)\n" +
		"192.0.2.10,198.51.100.10,443,100,JP,NRT,40,50\n" +
		"192.0.2.11,2001:db8::11,8443,90,JP,NRT,45,55\n" +
		"192.0.2.12,198.51.100.10,443,100,JP,NRT,40,50\n" +
		"192.0.2.13,not-an-ip,443,100,JP,NRT,40,50\n"
	got, err := parseCFMetaIPCSV(strings.NewReader(input), 20)
	if err != nil {
		t.Fatalf("parseCFMetaIPCSV returned error: %v", err)
	}
	want := []string{"198.51.100.10:443", "[2001:db8::11]:8443"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("cf-meta-ip candidates = %v, want %v", got, want)
	}
}

func TestSharedCSVCacheIdentityIsSharedAcrossLineSelectors(t *testing.T) {
	url := "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips.csv"
	first := sharedArtifactCachePath(url, "tg-proxy-fetcher/scan_ips.csv")
	second := sharedArtifactCachePath(url, "tg-proxy-fetcher/scan_ips.csv")
	if first != second {
		t.Fatalf("same upstream source identity must share one cache path: %q != %q", first, second)
	}
	other := sharedArtifactCachePath(url, "another-provider/scan_ips.csv")
	if first == other {
		t.Fatal("different repositories/source identities must not share cache paths")
	}
	otherURL := "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/cf_ips.csv"
	if first == sharedArtifactCachePath(otherURL, "tg-proxy-fetcher/scan_ips.csv") {
		t.Fatal("different files from the same repository must not share cache paths")
	}
	branchURL := "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/dev/data/scan_ips.csv"
	if first != sharedArtifactCachePath(branchURL, "tg-proxy-fetcher/scan_ips.csv") {
		t.Fatal("changing a raw GitHub branch should not create a second cache for the same repository file")
	}
}

func TestParseIPVersePrefixList(t *testing.T) {
	input := "# AS58807 (test)\n203.0.113.0/24\n198.51.100.0/24\n1.2.3.4/24\n1.2.3.0/24\n"
	got, err := parseIPVersePrefixList(strings.NewReader(input), "AS58807")
	if err != nil {
		t.Fatalf("parseIPVersePrefixList returned error: %v", err)
	}
	// Documentation ranges are intentionally filtered; only public globally-routable data remains.
	if len(got) != 1 || got[0] != "1.2.3.0/24" {
		t.Fatalf("parseIPVersePrefixList = %v, want only 1.2.3.0/24", got)
	}
}

func TestOptimizedLineEvidenceOnlyLabelsStructuredCSVIPs(t *testing.T) {
	fileName := filepath.Join(t.TempDir(), "optimized.txt")
	if err := os.WriteFile(fileName, []byte("198.51.100.10:443\n198.51.100.11:443\n[2001:db8::10]:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lib := ipLibrary{CSVASN: "AS906", Provider: "TG-Proxy-Fetcher"}
	csvIPs := map[string]struct{}{
		"198.51.100.10": {},
		"2001:db8::10":  {},
	}
	if err := writeOptimizedLineEvidence(fileName, lib, csvIPs); err != nil {
		t.Fatalf("writeOptimizedLineEvidence() error = %v", err)
	}

	previous := candidateASNByIP
	candidateASNByIP = make(map[string]candidateASNInfo)
	t.Cleanup(func() { candidateASNByIP = previous })
	jobs := []probeJob{
		{IPPort: IPPort{IP: "198.51.100.10", Port: 443}}, // CSV: has exact ingress ASN evidence.
		{IPPort: IPPort{IP: "198.51.100.11", Port: 443}}, // supplemental TXT only: must not be labeled.
		{IPPort: IPPort{IP: "2001:db8::10", Port: 443}},  // CSV IPv6 candidate.
	}
	rememberCandidateASNFromEvidence(fileName, jobs, lib)
	if got := candidateASNByIP["198.51.100.10"].ASN; got != "AS906" {
		t.Fatalf("CSV candidate ASN = %q, want AS906", got)
	}
	if got := candidateASNByIP["198.51.100.10"].Org; got != "" {
		t.Fatalf("repository name must not be displayed as the network organization, got %q", got)
	}
	if got := candidateASNByIP["2001:db8::10"].ASN; got != "AS906" {
		t.Fatalf("IPv6 CSV candidate ASN = %q, want AS906", got)
	}
	if _, exists := candidateASNByIP["198.51.100.11"]; exists {
		t.Fatal("supplemental TXT candidate was incorrectly assigned the CSV ASN")
	}
}

func TestOptimizedLineEvidenceRejectsStaleCandidateFile(t *testing.T) {
	fileName := filepath.Join(t.TempDir(), "optimized.txt")
	if err := os.WriteFile(fileName, []byte("198.51.100.10:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeOptimizedLineEvidence(fileName, ipLibrary{CSVASN: "AS4809"}, map[string]struct{}{"198.51.100.10": {}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileName, []byte("198.51.100.11:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOptimizedLineEvidence(fileName); err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatalf("stale sidecar should be rejected, got %v", err)
	}
}

func TestParseCleanIPCarrierGroupsAreHintsNotASNProof(t *testing.T) {
	content := strings.NewReader(
		"172.64.229.172:443#CleanIP优选 | 全网 | 38ms\n" +
			"104.18.40.99:443#CleanIP优选 | 电信 | 46ms\n" +
			"104.17.107.153:443#CleanIP优选 | 移动 | 61ms\n" +
			"104.17.107.153:443#CleanIP优选 | 移动 | 61ms\n" +
			"[2606:4700:90d7::1]:443#CleanIP优选 | IPv6\n" +
			"198.51.100.22:8443#CleanIP优选 | 联通 | 72ms\n",
	)
	mobile, raw, matched, err := parseIPPortCandidatesByCommentTag(content, []int{443}, 100, "移动")
	if err != nil {
		t.Fatal(err)
	}
	if raw != 6 || matched != 2 {
		t.Fatalf("raw/matched = %d/%d, want 6/2", raw, matched)
	}
	if len(mobile) != 1 || mobile[0] != "104.17.107.153:443" {
		t.Fatalf("mobile candidates = %v, want one deduplicated mobile entry", mobile)
	}
	telecom, _, telecomMatched, err := parseIPPortCandidatesByCommentTag(strings.NewReader(
		"172.64.229.172:443#CleanIP优选 | 全网 | 38ms\n104.18.40.99:443#CleanIP优选 | 电信 | 46ms\n104.17.107.153:443#CleanIP优选 | 移动 | 61ms\n"), []int{443}, 100, "电信")
	if err != nil {
		t.Fatal(err)
	}
	if telecomMatched != 1 || len(telecom) != 1 || telecom[0] != "104.18.40.99:443" {
		t.Fatalf("telecom candidates = %v, matches=%d; want only the telecom-labelled item", telecom, telecomMatched)
	}
}

func TestParseTGScanPoolActiveCandidatesOnlyUsesLiveSection(t *testing.T) {
	content := strings.NewReader(`# 缓冲节点 - 2 个
192.0.2.10:443
192.0.2.11:8443
# 存活节点 (无失败) - 3 个
198.51.100.10:443
198.51.100.11:8443
198.51.100.12:443
# 失败节点 - 1 个
203.0.113.99:443
`)
	got, raw, live, err := parseTGScanPoolActiveCandidates(content, []int{443}, 20)
	if err != nil {
		t.Fatalf("parseTGScanPoolActiveCandidates() error = %v", err)
	}
	want := []string{"198.51.100.10:443", "198.51.100.11:8443", "198.51.100.12:443"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("live candidates = %v, want %v", got, want)
	}
	if raw != 6 || live != 3 {
		t.Fatalf("record counts raw=%d live=%d, want raw=6 live=3", raw, live)
	}
}

func TestParseTGScanPoolActiveCandidatesFailsClosedWithoutLiveSection(t *testing.T) {
	content := strings.NewReader(`# 缓冲节点 - 2 个
192.0.2.10:443
192.0.2.11:8443
`)
	got, _, _, err := parseTGScanPoolActiveCandidates(content, []int{443}, 20)
	if err == nil {
		t.Fatalf("expected missing live section error, got candidates %v", got)
	}
	if len(got) != 0 {
		t.Fatalf("buffer nodes must not be imported as active candidates: %v", got)
	}
}

func TestParseTGScanPoolActiveCandidatesSupportsUnsectionedLegacyList(t *testing.T) {
	content := strings.NewReader("198.51.100.10:443\n198.51.100.11\n")
	got, raw, live, err := parseTGScanPoolActiveCandidates(content, []int{443}, 20)
	if err != nil {
		t.Fatalf("legacy list parse error = %v", err)
	}
	if len(got) != 2 || raw != 2 || live != 0 {
		t.Fatalf("legacy result = %v, raw=%d live=%d; want 2 candidates, 2 raw records and no explicit live count", got, raw, live)
	}
}

func TestParseTGASNDirectoryEntriesOnlyReturnsVerifiedTargetFiles(t *testing.T) {
	body := []byte(`[
		{"name":"AS58807_ChinaMobile.txt","path":"data/scan_ips/AS58807_ChinaMobile.txt","type":"file","download_url":"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips/AS58807_ChinaMobile.txt"},
		{"name":"AS4809_ChinaTelecom.txt","path":"data/scan_ips/AS4809_ChinaTelecom.txt","type":"file","download_url":"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips/AS4809_ChinaTelecom.txt"},
		{"name":"AS58807_folder.txt","path":"data/scan_ips/AS58807_folder.txt","type":"dir","download_url":"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips/AS58807_folder.txt"},
		{"name":"AS58807_bad.txt","path":"data/scan_ips/AS58807_bad.txt","type":"file","download_url":"https://evil.example/AS58807_bad.txt"},
		{"name":"AS58807_other.txt","path":"data/other/AS58807_other.txt","type":"file","download_url":"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips/AS58807_other.txt"},
		{"name":"AS588070_not_target.txt","path":"data/scan_ips/AS588070_not_target.txt","type":"file","download_url":"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips/AS588070_not_target.txt"}
	]`)
	got, err := parseTGASNDirectoryEntries(body, "AS58807")
	if err != nil {
		t.Fatalf("parseTGASNDirectoryEntries() error: %v", err)
	}
	if len(got) != 1 || got[0].Name != "AS58807_ChinaMobile.txt" {
		t.Fatalf("ASN directory matches = %#v, want only target ASN .txt file", got)
	}
}

func TestParseTGASNDirectoryEntriesRejectsInvalidASNAndJSON(t *testing.T) {
	if _, err := parseTGASNDirectoryEntries([]byte(`[]`), "58807"); err == nil {
		t.Fatal("bare numeric ASN must be rejected; callers must specify AS prefix")
	}
	if _, err := parseTGASNDirectoryEntries([]byte(`not json`), "AS58807"); err == nil {
		t.Fatal("invalid directory JSON must be rejected")
	}
}

func TestAppendTGASNGroupCandidatesRoundRobinBalancesSources(t *testing.T) {
	var candidates []string
	seenEndpoints := make(map[string]struct{})
	seenIPs := make(map[string]struct{})
	sources := []tgASNGroupCandidateSource{
		{FileName: "AS58807_LargeISP.txt", Candidates: []string{"198.51.100.1:443", "198.51.100.2:443", "198.51.100.3:443"}},
		{FileName: "AS58807_SmallISP.txt", Candidates: []string{"203.0.113.1:443", "203.0.113.2:443"}},
	}
	added := appendTGASNGroupCandidatesRoundRobin(&candidates, seenEndpoints, seenIPs, sources, 4)
	if len(candidates) != 4 {
		t.Fatalf("merged candidates=%v, want 4", candidates)
	}
	if len(added) != 2 || added[0] != 2 || added[1] != 2 {
		t.Fatalf("per-source additions=%v, want [2 2]", added)
	}
	if candidates[0] != "198.51.100.1:443" || candidates[1] != "203.0.113.1:443" || candidates[2] != "198.51.100.2:443" || candidates[3] != "203.0.113.2:443" {
		t.Fatalf("round-robin candidate order=%v", candidates)
	}
}

func TestParseProxyIPCSVByNetTypeSelectsOnlyISPRows(t *testing.T) {
	input := "\ufeffip,port,tls,delay_ms,speed_kbs,colo,cf_location,asn,isp,fail_count,first_seen,channel,net_type,exit_ip,exit_ipv6,exit_asn,exit_isp\n" +
		"198.51.100.10,443,true,46,,DTW,US,AS12129,ISP A,0,,test,isp,198.51.100.10,,AS12129,ISP A\n" +
		"198.51.100.11,8443,true,62,,LAX,US,AS979,Business,0,,test,business,198.51.100.11,,AS979,Business\n" +
		"2001:db8::1,443,true,73,,NRT,JP,AS64500,ISP B,0,,test,isp,2001:db8::1,,AS64500,ISP B\n" +
		"198.51.100.10,443,true,74,,DTW,US,AS12129,ISP A duplicate,0,,test,isp,198.51.100.10,,AS12129,ISP A\n" +
		"not-an-ip,443,true,80,,NRT,JP,AS64500,Invalid,0,,test,isp,not-an-ip,,AS64500,Invalid\n" +
		"198.51.100.12,0,true,90,,NRT,JP,AS64500,Bad port,0,,test,isp,198.51.100.12,,AS64500,Bad port\n"
	got, rows, matched, err := parseProxyIPCSVByNetType(strings.NewReader(input), "ISP", 20)
	if err != nil {
		t.Fatalf("parseProxyIPCSVByNetType: %v", err)
	}
	want := []string{"198.51.100.10:443", "[2001:db8::1]:443"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("net_type=isp candidates = %v, want %v", got, want)
	}
	if rows != 6 || matched != 4 {
		t.Fatalf("row stats = rows %d, matched %d; want 6/4", rows, matched)
	}
}

func TestParseProxyIPCSVByNetTypeHonorsCandidateLimitAndCountsAllRows(t *testing.T) {
	input := "ip,port,net_type\n198.51.100.1,443,isp\n198.51.100.2,443,isp\n198.51.100.3,443,business\n"
	got, rows, matched, err := parseProxyIPCSVByNetType(strings.NewReader(input), "isp", 1)
	if err != nil {
		t.Fatalf("parseProxyIPCSVByNetType: %v", err)
	}
	if len(got) != 1 || rows != 3 || matched != 2 {
		t.Fatalf("limit/count result = %v rows=%d matched=%d; want 1 candidate, 3 rows, 2 matches", got, rows, matched)
	}
}

func TestValidateProxyIPNetTypeCSVFormatRequiresStructuredFields(t *testing.T) {
	if err := validateProxyIPNetTypeCSVFormat(strings.NewReader("ip,port,net_type\n198.51.100.1,443,isp\n")); err != nil {
		t.Fatalf("valid ProxyIP net_type CSV rejected: %v", err)
	}
	if err := validateProxyIPNetTypeCSVFormat(strings.NewReader("ip,port,exit_asn\n198.51.100.1,443,AS4809\n")); err == nil || !strings.Contains(err.Error(), "net_type") {
		t.Fatalf("CSV without net_type should be rejected, got %v", err)
	}
}

func TestParseProxyIPJSONByNetType(t *testing.T) {
	input := `[
		{"proxy":"64.49.28.173:8443","ip":"64.49.28.173","port":8443,"net_type":"isp"},
		{"proxy":"192.220.105.169:2087","ip":"192.220.105.169","port":2087,"net_type":"isp"},
		{"proxy":"216.167.95.121:443","ip":"216.167.95.121","port":443,"net_type":"business"},
		{"proxy":"64.49.28.173:8443","ip":"64.49.28.173","port":8443,"net_type":"isp"}
	]`
	got, rows, matched, err := parseProxyIPJSONByNetType([]byte(input), "isp", 20)
	if err != nil {
		t.Fatalf("parseProxyIPJSONByNetType: %v", err)
	}
	want := []string{"64.49.28.173:8443", "192.220.105.169:2087"}
	if strings.Join(got, "|") != strings.Join(want, "|") || rows != 4 || matched != 3 {
		t.Fatalf("JSON parse=%v rows=%d matched=%d, want %v / 4 / 3", got, rows, matched, want)
	}
}

func TestParseProxyIPJSONCategoryAttachmentWithoutNetType(t *testing.T) {
	input := `[{"proxy":"64.83.27.142:8443","ip":"64.83.27.142","port":8443}]`
	got, rows, matched, err := parseProxyIPJSONByNetType([]byte(input), "business", 10)
	if err != nil || len(got) != 1 || rows != 1 || matched != 1 {
		t.Fatalf("category attachment parse=%v rows=%d matched=%d err=%v", got, rows, matched, err)
	}
}

func TestParseProxyIPNetTypeTXTAttachment(t *testing.T) {
	body := []byte("64.83.27.142:8443\n216.167.95.121:443\n")
	got, rows, matched, format, err := parseProxyIPNetTypePayload(body, "isp", 10)
	if err != nil {
		t.Fatalf("parseProxyIPNetTypePayload: %v", err)
	}
	if format != "TXT" || rows != 2 || matched != 2 || len(got) != 2 {
		t.Fatalf("TXT parse=%v rows=%d matched=%d format=%s", got, rows, matched, format)
	}
}

func TestNormalizeProxyIPNetTypes(t *testing.T) {
	cases := map[string]string{"ISP": "isp", "residential": "isp", "BIZ": "business", "gov": "government", "EDU": "education"}
	for input, want := range cases {
		if got := normalizeProxyIPNetType(input); got != want {
			t.Errorf("normalizeProxyIPNetType(%q)=%q, want %q", input, got, want)
		}
	}
}
