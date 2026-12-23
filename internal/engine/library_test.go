package engine

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func findIPLibrary(t *testing.T, id string) ipLibrary {
	t.Helper()
	for _, library := range ipLibs {
		if library.Name == id {
			return library
		}
	}
	t.Fatalf("IP library %q not found", id)
	return ipLibrary{}
}

func TestIPLibraryMetadataIsComplete(t *testing.T) {
	for _, library := range ipLibs {
		if library.Category == "" {
			t.Errorf("%s has no category", library.Name)
		}
		if len(library.Modes) == 0 {
			t.Errorf("%s has no supported modes", library.Name)
		}
		if len(library.Tags) == 0 {
			t.Errorf("%s has no search tags", library.Name)
		}
		if len(library.URLs) == 0 {
			t.Errorf("%s has no source URLs", library.Name)
		}
		if library.MaxAge <= 0 {
			t.Errorf("%s has no cache expiry interval", library.Name)
		}
	}
}

func TestNewCommunitySourcesAreClassifiedByPurpose(t *testing.T) {
	tests := []struct {
		id       string
		category string
		mode     string
		provider string
		region   string
	}{
		{"ip_TG-CFBest.txt", "community-cdn", "cdn", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-Scan.txt", "community-cdn", "cdn", "sinspired/tg-proxy-fetcher", ""},
		{"ip_WeTestBest.txt", "tri-network-cdn", "cdn", "WeTest.vip", ""},
		{"ip_UOUINBest.txt", "tri-network-cdn", "cdn", "UOUIN", ""},
		{"ip_TG-CMIN2.txt", "optimized-line", "cdn", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-CN2.txt", "optimized-line", "cdn", "sinspired/tg-proxy-fetcher", ""},
		{"ip_HubbyleiBestCF.txt", "community-cdn", "cdn", "hubbylei/bestcf", ""},
		{"ip_AhangBestCF.txt", "community-cdn", "cdn", "ahang39/router", ""},
		{"ip_TG-9929.txt", "optimized-line", "cdn", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-Bandwagon-CF.txt", "optimized-line", "cdn", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-DMIT-CF.txt", "optimized-line", "cdn", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-Aeza-CF.txt", "optimized-line", "cdn", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-ByteVirt-CF.txt", "optimized-line", "cdn", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-DigitalOcean-CF.txt", "optimized-line", "cdn", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-AWS-14618-CF.txt", "optimized-line", "cdn", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-AWS-16509-CF.txt", "optimized-line", "cdn", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-OVH-CF.txt", "optimized-line", "cdn", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-Hetzner-CF.txt", "optimized-line", "cdn", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-Vultr-CF.txt", "optimized-line", "cdn", "sinspired/tg-proxy-fetcher", ""},
		{"ip_CleanIP.txt", "tri-network-cdn", "cdn", "CleanIP", ""},
		{"ip_SVIPBest.txt", "tri-network-cdn", "cdn", "SVIP-S", "陕西移动测试环境"},
		{"ip_SVIPFull.txt", "tri-network-cdn", "cdn", "SVIP-S", "陕西移动测试环境"},
		{"ip_LancelotTop100.txt", "tri-network-cdn", "cdn", "LancelotRar", "中国电信测试环境"},
		{"ip_TG-ProxyIP.txt", "proxyip-community", "proxyip", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-ProxyIP-Carrier.txt", "proxyip-community", "proxyip", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-ProxyIP-BIZ.txt", "proxyip-community", "proxyip", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-ProxyIP-GOV.txt", "proxyip-community", "proxyip", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-ProxyIP-EDU.txt", "proxyip-community", "proxyip", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-ProxyIP-CF.txt", "proxyip-community", "proxyip", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-ProxyIP-Exit-CMIN2.txt", "proxyip-community", "proxyip", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-ProxyIP-Exit-CMI.txt", "proxyip-community", "proxyip", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-ProxyIP-Exit-CN2.txt", "proxyip-community", "proxyip", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-ProxyIP-Exit-9929.txt", "proxyip-community", "proxyip", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-ProxyIP-Exit-DMIT.txt", "proxyip-community", "proxyip", "sinspired/tg-proxy-fetcher", ""},
		{"ip_TG-ProxyIP-Exit-Bandwagon.txt", "proxyip-community", "proxyip", "sinspired/tg-proxy-fetcher", ""},
		{"ip_XGonce-Cloudflare-IP.txt", "proxyip-community", "proxyip", "xgonce/Cloudflare_IP", ""},
		{"ip_CFnewProxyIP-JP.txt", "proxyip-community", "proxyip", "byJoey/cfnew-ipdb", "日本"},
		{"ip_CFnewProxyIP-HK.txt", "proxyip-community", "proxyip", "byJoey/cfnew-ipdb", "中国香港"},
		{"ip_CFnewProxyIP-SG.txt", "proxyip-community", "proxyip", "byJoey/cfnew-ipdb", "新加坡"},
	}

	for _, test := range tests {
		t.Run(test.id, func(t *testing.T) {
			library := findIPLibrary(t, test.id)
			if library.Category != test.category {
				t.Fatalf("category = %q, want %q", library.Category, test.category)
			}
			if !librarySupportsMode(library, test.mode) {
				t.Fatalf("library should support %q", test.mode)
			}
			if library.Provider != test.provider {
				t.Fatalf("provider = %q, want %q", library.Provider, test.provider)
			}
			if library.Region != test.region {
				t.Fatalf("region = %q, want %q", library.Region, test.region)
			}
			if len(library.URLs) == 0 || library.SourceURL == "" {
				t.Fatal("source URL metadata is incomplete")
			}
		})
	}
}

func TestEdgeTunnelCommunitySourceLinesParseAsIPPort(t *testing.T) {
	// Samples mirror the published WeTest and UOUIN TXT layouts. The parser
	// must keep the first IP:port field and ignore the EdgeTunnel #remark.
	input := strings.Join([]string{
		"162.159.198.1:443#WeTest优选 | 12-11 21:00 | BestCF.pages.dev",
		"172.64.229.138:443#麒麟优选 | 电信 | 172.64.229.138 | 51.79ms | 23.57mb/s",
	}, "\n")
	targets, err := parseIPTargets(strings.NewReader(input), 443)
	if err != nil {
		t.Fatalf("parseIPTargets returned error: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("parsed %d targets, want 2: %#v", len(targets), targets)
	}
	if targets[0] != (IPPort{IP: "162.159.198.1", Port: 443}) {
		t.Errorf("first target = %#v", targets[0])
	}
	if targets[1] != (IPPort{IP: "172.64.229.138", Port: 443}) {
		t.Errorf("second target = %#v", targets[1])
	}
}

func TestProxyIPOnlyLibrariesStayOutOfCDNAllSourceScan(t *testing.T) {
	for _, library := range ipLibs {
		if library.Category == "proxyip-community" && librarySupportsMode(library, "cdn") {
			t.Errorf("ProxyIP-only library %s must not enter CDN all-source scan", library.Name)
		}
	}
}

func TestCuratedCDNCandidateSourcesAreReusableForProxyIP(t *testing.T) {
	// These are bounded-by-parser IP/IP:port candidate feeds which use the same
	// cached files as the CDN tab. Reuse them for ProxyIP and Mihomo preflight too.
	wantReusable := []string{
		"txt.zip", "cm.txt", "ip_BestCF.txt", "ip_HubbyleiBestCF.txt", "ip_AhangBestCF.txt",
		"ip_SVIPBest.txt", "ip_SVIPFull.txt", "ip_WeTestBest.txt", "ip_UOUINBest.txt",
		"ip_LancelotTop100.txt", "ip_CleanIP.txt", "ip_TG-CFBest.txt",
	}
	for _, id := range wantReusable {
		library := findIPLibrary(t, id)
		if !librarySupportsMode(library, "cdn") || !librarySupportsMode(library, "proxyip") || !librarySupportsMode(library, "mihomo") {
			t.Errorf("curated CDN source %s must be shared by CDN, ProxyIP and Mihomo; modes=%v", id, library.Modes)
		}
	}

	// Curated VPS IP:port sources (not empty CMIN2/CN2 ingress groups) are
	// also valid ProxyIP/Mihomo candidates. CIDR samplers remain excluded.
	for _, library := range ipLibs {
		if library.Category != "optimized-line" {
			continue
		}
		isVPS := false
		for _, tag := range library.Tags {
			if strings.EqualFold(tag, "VPS") {
				isVPS = true
				break
			}
		}
		if !isVPS {
			continue
		}
		if !librarySupportsMode(library, "cdn") || !librarySupportsMode(library, "proxyip") || !librarySupportsMode(library, "mihomo") {
			t.Errorf("optimized VPS source %s must be shared by CDN, ProxyIP and Mihomo; modes=%v", library.Name, library.Modes)
		}
	}

	// Raw official Cloudflare address inventories, CIDR range samplers and
	// the unfiltered bulk scan pool intentionally stay out of ProxyIP default
	// aggregation: they are not curated, bounded endpoint candidate feeds.
	intentionallyExcluded := []string{
		"ip_CFv4IPDB.txt", "ip_CFv6IPDB.txt", "ip_CFV4_CIDR.txt", "ip_CFV6_CIDR.txt",
		"ip_TG-Scan.txt", "ip_AS4809_CN2_CIDR.txt", "ip_AS58807_CMIN2_CIDR.txt",
	}
	for _, id := range intentionallyExcluded {
		library := findIPLibrary(t, id)
		if librarySupportsMode(library, "proxyip") || librarySupportsMode(library, "mihomo") {
			t.Errorf("unfiltered / CIDR source %s must stay out of ProxyIP candidates; modes=%v", id, library.Modes)
		}
	}
}

func TestAvailableIPLibrariesCopiesMetadataSlices(t *testing.T) {
	libraries := AvailableIPLibraries()
	if len(libraries) == 0 {
		t.Fatal("expected built-in IP libraries")
	}
	for index := range libraries {
		if libraries[index].ID != "ip_TG-CFBest.txt" {
			continue
		}
		libraries[index].Tags[0] = "mutated"
		libraries[index].Modes[0] = "mutated"
		break
	}

	library := findIPLibrary(t, "ip_TG-CFBest.txt")
	if library.Tags[0] == "mutated" || library.Modes[0] == "mutated" {
		t.Fatal("AvailableIPLibraries exposed mutable slices from the global library registry")
	}
	for _, info := range AvailableIPLibraries() {
		if info.SourceURL == "" {
			t.Errorf("%s has no exposed source URL", info.ID)
		}
	}
}

func TestOptimizedLineLibrariesShareTGProxyFetcherStructuredScanPool(t *testing.T) {
	tests := []struct {
		id  string
		asn string
	}{
		{"ip_TG-CMIN2.txt", "AS58807"},
		{"ip_TG-CMI.txt", "AS58453"},
		{"ip_TG-CN2.txt", "AS4809"},
		{"ip_TG-9929.txt", "AS9929"},
		{"ip_TG-10099.txt", "AS10099"},
		{"ip_TG-Bandwagon-CF.txt", "AS25820"},
		{"ip_TG-DMIT-CF.txt", "AS906"},
	}
	const sharedID = "tg-proxy-fetcher/scan_ips.csv"
	var sharedURL string
	for _, test := range tests {
		t.Run(test.id, func(t *testing.T) {
			library := findIPLibrary(t, test.id)
			if library.CSVASN != test.asn {
				t.Fatalf("CSVASN = %q, want %q", library.CSVASN, test.asn)
			}
			if library.SharedSourceID != sharedID {
				t.Fatalf("SharedSourceID = %q, want %q", library.SharedSourceID, sharedID)
			}
			if len(library.URLs) != 1 || !strings.HasSuffix(library.URLs[0], "/data/scan_ips.csv") {
				t.Fatalf("expected exactly one shared structured scan CSV URL, got %q", library.URLs)
			}
			if strings.Contains(library.URLs[0], "/data/scan_ips/AS") {
				t.Fatalf("optimized line must not require an optional per-ASN text file: %q", library.URLs[0])
			}
			if sharedURL == "" {
				sharedURL = library.URLs[0]
			} else if library.URLs[0] != sharedURL {
				t.Fatalf("line selectors should share one upstream file: %q != %q", library.URLs[0], sharedURL)
			}
			if len(library.AdditionalCSVURLs) != 1 || !strings.HasSuffix(library.AdditionalCSVURLs[0], "/data/cf_ips.csv") {
				t.Fatalf("optimized line should also check the structured daily candidate CSV, got %q", library.AdditionalCSVURLs)
			}
			if !librarySupportsMode(library, "cdn") {
				t.Fatal("optimized line candidates must use the existing CDN scanner")
			}
		})
	}
}

func TestOptimizedLineUsesOnlyVerifiedASNInputsAndNoMixedPool(t *testing.T) {
	tests := []struct {
		id  string
		asn string
	}{
		{"ip_TG-CMIN2.txt", "AS58807"},
		{"ip_TG-CN2.txt", "AS4809"},
	}
	for _, test := range tests {
		library := findIPLibrary(t, test.id)
		if library.CSVASN != test.asn {
			t.Errorf("%s CSVASN=%q, want %q", test.id, library.CSVASN, test.asn)
		}
		if library.EnsureBGPASN != test.asn {
			t.Errorf("%s must refresh its local prefix index for exact candidate-origin filtering, got %q", test.id, library.EnsureBGPASN)
		}
		if library.SupplementalActiveScanPool || len(library.SupplementalURLs) != 0 {
			t.Errorf("%s must not mix the generic scan_ips.txt pool into a premium line source", test.id)
		}
		if library.CacheRevision != "tg-asn-origin-v2" {
			t.Errorf("%s cache revision=%q, want tg-asn-origin-v2 to invalidate old mixed-pool cache", test.id, library.CacheRevision)
		}
		if library.SupplementalCarrierTag != "" {
			t.Errorf("%s must not use CleanIP carrier labels in optimized-line candidates", test.id)
		}
		if !strings.HasPrefix(library.SupplementalASNDirectoryURL, "https://api.github.com/repos/sinspired/tg-proxy-fetcher/contents/data/scan_ips") {
			t.Errorf("%s must discover ASN attachment files only when they actually exist upstream", test.id)
		}
	}
}

func TestManualProxyIPPoolsAreSelectableButExcludedFromDefaultAggregate(t *testing.T) {
	for _, id := range allIndependentCIDRLibraryIDs() {
		library := findIPLibrary(t, id)
		if !librarySupportsMode(library, "proxyip") {
			t.Errorf("carrier CIDR source %s must be manually selectable for ProxyIP", id)
		}
		if !library.ProxyIPExcludeFromDefault || libraryInDefaultProxyIPAggregate(library) {
			t.Errorf("carrier CIDR source %s must stay out of the default ProxyIP aggregate", id)
		}
	}

	otc := findIPLibrary(t, "ip_TG-Scan.txt")
	if !librarySupportsMode(otc, "proxyip") {
		t.Fatal("OTC mixed scan pool must be manually selectable for ProxyIP")
	}
	if !otc.ProxyIPExcludeFromDefault || libraryInDefaultProxyIPAggregate(otc) {
		t.Fatal("OTC mixed scan pool must stay out of the default ProxyIP aggregate")
	}

	for _, id := range []string{"ip_CFV4_CIDR.txt", "ip_CFV6_CIDR.txt"} {
		library := findIPLibrary(t, id)
		if librarySupportsMode(library, "proxyip") {
			t.Errorf("Cloudflare official CIDR source %s must never be a ProxyIP source", id)
		}
	}

	available := make(map[string]IPLibraryInfo)
	for _, library := range AvailableIPLibraries() {
		available[library.ID] = library
	}
	for _, id := range append(allIndependentCIDRLibraryIDs(), "ip_TG-Scan.txt") {
		library, ok := available[id]
		if !ok {
			t.Errorf("manual ProxyIP source %s is missing from the source picker metadata", id)
			continue
		}
		if !librarySupportsMode(ipLibrary{Modes: library.Modes}, "proxyip") {
			t.Errorf("manual ProxyIP source %s does not expose proxyip mode: %v", id, library.Modes)
		}
	}
	if _, ok := available[carrierCIDRBundleID]; ok {
		t.Fatalf("retired carrier CIDR aggregate %q must not be exposed as a selectable source", carrierCIDRBundleID)
	}
	for _, id := range []string{"ip_CFV4_CIDR.txt", "ip_CFV6_CIDR.txt"} {
		if library, ok := available[id]; ok && librarySupportsMode(ipLibrary{Modes: library.Modes}, "proxyip") {
			t.Errorf("Cloudflare official CIDR source %s must not appear as a ProxyIP option", id)
		}
	}
}

func TestReadProxyIPCandidatesRejectsRetiredCIDRAggregates(t *testing.T) {
	for _, source := range []string{carrierCIDRBundleID, cidrBlindScanBundleID} {
		if _, err := readProxyIPCandidates(source, 443, 100); err == nil {
			t.Errorf("readProxyIPCandidates(%q) should reject retired / official CIDR aggregate", source)
		}
	}
}

func TestReadProxyIPCandidateCIDRUsesDefaultSampleBudgetAndRejectsOfficialCloudflareCIDR(t *testing.T) {
	dir := t.TempDir()
	cidrFile := filepath.Join(dir, "manual-cidr.txt")
	if err := os.WriteFile(cidrFile, []byte("192.0.2.0/24\n"), 0o600); err != nil {
		t.Fatalf("write test CIDR file: %v", err)
	}

	previous := config
	config = Options{}
	t.Cleanup(func() { config = previous })

	candidates, err := ReadProxyIPCandidatesWithDataDir(cidrFile, 443, 0, filepath.Join(dir, "data"))
	if err != nil {
		t.Fatalf("read manually selected CIDR source: %v", err)
	}
	if len(candidates) != DefaultOptions().CIDRSamples {
		t.Fatalf("manual CIDR source produced %d candidates, want the default per-prefix budget of %d", len(candidates), DefaultOptions().CIDRSamples)
	}
	if _, err := ReadProxyIPCandidatesWithDataDir("ip_CFV4_CIDR.txt", 443, 0, filepath.Join(dir, "data")); err == nil || !strings.Contains(err.Error(), "Cloudflare 官方 CDN 网段") {
		t.Fatalf("official Cloudflare CIDR should be rejected before download, got %v", err)
	}
}

func TestCarrierProxyIPLibraryUsesStructuredISPNetType(t *testing.T) {
	library := findIPLibrary(t, "ip_TG-ProxyIP-Carrier.txt")
	if library.ProxyIPNetType != "isp" {
		t.Fatalf("carrier source ProxyIPNetType = %q, want isp", library.ProxyIPNetType)
	}
	if library.CacheRevision != "otc-proxyip-category-v2" {
		t.Fatalf("carrier source cache revision = %q, want category parser revision v2", library.CacheRevision)
	}
	if len(library.URLs) < 3 || !strings.HasSuffix(library.URLs[0], "/data/proxyip.csv") || !strings.Contains(library.URLs[1], "ISP_") || !strings.HasSuffix(library.URLs[1], ".txt") || !strings.HasSuffix(library.URLs[2], ".json") {
		t.Fatalf("carrier source must try structured CSV then category TXT/JSON fallbacks, got %q", library.URLs)
	}
	for _, forbidden := range []string{"精品线路", "CMIN2", "CN2"} {
		for _, tag := range library.Tags {
			if tag == forbidden {
				t.Errorf("generic ISP ProxyIP source must not be labeled as premium line %q", forbidden)
			}
		}
	}
	for _, wanted := range []string{"运营商原生宽带", "ProxyIP"} {
		found := false
		for _, actual := range library.Tags {
			if actual == wanted {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("carrier ProxyIP source is missing tag %q", wanted)
		}
	}
	if !librarySupportsMode(library, "proxyip") || !librarySupportsMode(library, "mihomo") {
		t.Fatal("carrier source must use the existing ProxyIP and Mihomo validation flows")
	}
}

func TestValidateCFIPCSVFormatAcceptsHeaderOnlyScanPool(t *testing.T) {
	input := "ip,port,tls,delay_ms,speed_kbs,colo,cf_location,asn,isp,fail_count,first_seen,channel\n"
	if err := validateCFIPCSVFormat(strings.NewReader(input)); err != nil {
		t.Fatalf("header-only CSV should be accepted as an empty upstream artifact: %v", err)
	}
	if _, err := parseCFIPCSVByASN(strings.NewReader(input), "AS58807"); !errors.Is(err, errNoMatchingIngressCandidates) {
		t.Fatalf("header-only CSV should report no matching candidates, got %v", err)
	}
}

func TestParseCFIPCSVByASN(t *testing.T) {
	input := "\uFEFFip,port,tls,asn,isp\n" +
		"192.0.2.1,443,true,AS25820 BandwagonHost,IT7\n" +
		"192.0.2.1,443,true,AS25820 BandwagonHost,IT7\n" +
		"192.0.2.2,8443,true,AS906 DMIT,DMIT\n" +
		"192.0.2.3,443,true,AS12586 Another ASN,Other\n" +
		"not-an-ip,443,true,AS25820 BandwagonHost,IT7\n" +
		"192.0.2.4,0,true,AS25820 BandwagonHost,IT7\n"
	got, err := parseCFIPCSVByASN(strings.NewReader(input), "AS25820")
	if err != nil {
		t.Fatalf("parseCFIPCSVByASN returned error: %v", err)
	}
	want := []string{"192.0.2.1:443"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("parseCFIPCSVByASN = %v, want %v", got, want)
	}
}

func TestParseCFIPCSVByASNUsesIngressASNNotExitASN(t *testing.T) {
	input := "ip,port,asn,exit_ip,exit_asn\n" +
		"192.0.2.10,443,AS58807 CMIN2,198.51.100.10,AS1002\n" +
		"192.0.2.11,443,AS1002 Other,198.51.100.11,AS58807 CMIN2\n"
	got, err := parseCFIPCSVByASN(strings.NewReader(input), "AS58807")
	if err != nil {
		t.Fatalf("parseCFIPCSVByASN returned error: %v", err)
	}
	if len(got) != 1 || got[0] != "192.0.2.10:443" {
		t.Fatalf("CDN optimized source must filter the ingress asn column, got %v", got)
	}
}

func TestParseCFIPCSVByASNDoesNotMatchASPrefix(t *testing.T) {
	input := "ip,port,asn\n192.0.2.1,443,AS258200 Example\n"
	if _, err := parseCFIPCSVByASN(strings.NewReader(input), "AS25820"); err == nil {
		t.Fatal("expected no matching ASN candidate")
	}
}

func TestParseCFIPCSVByASNLimitStopsAtCandidateBudget(t *testing.T) {
	input := "ip,port,asn\n" +
		"192.0.2.1,443,AS58807 CMIN2\n" +
		"192.0.2.2,443,AS58807 CMIN2\n" +
		"192.0.2.3,443,AS58807 CMIN2\n"
	got, err := parseCFIPCSVByASNLimit(strings.NewReader(input), "AS58807", 2)
	if err != nil {
		t.Fatalf("parseCFIPCSVByASNLimit returned error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d candidates, want configured limit of 2: %v", len(got), got)
	}
}

func TestDynamicBGPLineSourcesHaveDistinctASNLabels(t *testing.T) {
	tests := []struct {
		id  string
		asn string
		tag string
	}{
		{"ip_AS58807_CMIN2_CIDR.txt", "AS58807", "CMIN2"},
		{"ip_AS58453_CMI_CIDR.txt", "AS58453", "CMI"},
		{"ip_AS4809_CN2_CIDR.txt", "AS4809", "CN2"},
		{"ip_AS9929_9929_CIDR.txt", "AS9929", "9929"},
		{"ip_AS10099_CUG_CIDR.txt", "AS10099", "CUG"},
		{"ip_AS906_DMIT_CIDR.txt", "AS906", "DMIT"},
		{"ip_AS25820_IT7_CIDR.txt", "AS25820", "IT7"},
		{"ip_AS4229_Zenlayer_CIDR.txt", "AS4229", "Zenlayer"},
		{"ip_AS20473_Vultr_CIDR.txt", "AS20473", "Vultr"},
		{"ip_AS16276_OVH_CIDR.txt", "AS16276", "OVH"},
		{"ip_AS24940_Hetzner_CIDR.txt", "AS24940", "Hetzner"},
		{"ip_AS14061_DigitalOcean_CIDR.txt", "AS14061", "DigitalOcean"},
		{"ip_AS63473_HostHatch_CIDR.txt", "AS63473", "HostHatch"},
		{"ip_AS4812_CN2_CIDR.txt", "AS4812", "上海电信"},
		{"ip_AS4134_163_CIDR.txt", "AS4134", "163"},
		{"ip_AS4837_Unicom169_CIDR.txt", "AS4837", "169"},
		{"ip_AS9808_MobileBackbone_CIDR.txt", "AS9808", "骨干网"},
	}
	for _, test := range tests {
		t.Run(test.asn, func(t *testing.T) {
			library := findIPLibrary(t, test.id)
			if library.BGPASN != test.asn {
				t.Fatalf("BGPASN = %q, want %q", library.BGPASN, test.asn)
			}
			if library.Format != "CIDR" || library.Category != "line-cidr" || !librarySupportsMode(library, "cdn") {
				t.Fatalf("unexpected line CIDR library metadata: %+v", library)
			}
			// SourceURL is the human-facing source/repository reference. The
			// ASN-specific RIPEstat endpoint is a fetch URL in URLs[0].
			if !strings.Contains(library.SourceURL, "ipverse/as-ip-blocks") {
				t.Fatalf("unexpected BGP source reference: %q", library.SourceURL)
			}
			if len(library.URLs) == 0 || !strings.Contains(library.URLs[0], "announced-prefixes") || !strings.Contains(library.URLs[0], "resource="+test.asn) {
				t.Fatalf("unexpected ASN-specific BGP fetch URL: %v", library.URLs)
			}
			found := false
			for _, tag := range library.Tags {
				if tag == test.tag {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("missing expected tag %q in %v", test.tag, library.Tags)
			}
		})
	}
}

func TestValidateCFIPCSVFormatDoesNotRequireASNMatch(t *testing.T) {
	validButUnmatched := "ip,port,asn\n192.0.2.1,443,AS99999 Example\n"
	if err := validateCFIPCSVFormat(strings.NewReader(validButUnmatched)); err != nil {
		t.Fatalf("valid CSV schema should pass before ASN filtering: %v", err)
	}
	if _, err := parseCFIPCSVByASN(strings.NewReader(validButUnmatched), "AS58807"); !errors.Is(err, errNoMatchingIngressCandidates) {
		t.Fatalf("ASN extraction should report a data no-match state, got %v", err)
	}
	if err := validateCFIPCSVFormat(strings.NewReader("<html>proxy error</html>")); err == nil {
		t.Fatal("HTML error page must fail CSV format validation")
	}
}

func TestProxyIPExitASNAndCommunitySourcesAreSeparate(t *testing.T) {
	exitSource := findIPLibrary(t, "ip_TG-ProxyIP-Exit-CMIN2.txt")
	if exitSource.ProxyIPExitASN != "AS58807" {
		t.Fatalf("CMIN2 ProxyIP source must filter exit_asn=AS58807, got %q", exitSource.ProxyIPExitASN)
	}
	if exitSource.CSVASN != "" || exitSource.BGPASN != "" {
		t.Fatal("ProxyIP exit-ASN source must not be treated as CDN entrance ASN or BGP CIDR")
	}
	community := findIPLibrary(t, "ip_XGonce-Cloudflare-IP.txt")
	if community.ProxyIPCSVFormat != "cf-meta-ip" || community.ProxyIPExitASN != "" {
		t.Fatalf("xgonce source must use cf-meta-ip parser, got format=%q exitASN=%q", community.ProxyIPCSVFormat, community.ProxyIPExitASN)
	}
	if librarySupportsMode(community, "cdn") || !librarySupportsMode(community, "proxyip") {
		t.Fatal("xgonce community ProxyIP source must not be added to CDN entrance sources")
	}
}

func TestAvailableLibrariesSeparateCarrierCIDRFromOptimizedOTC(t *testing.T) {
	libraries := AvailableIPLibraries()
	found := map[string]IPLibraryInfo{}
	for _, library := range libraries {
		found[library.ID] = library
	}
	for _, id := range []string{
		"ip_AS58807_CMIN2_CIDR.txt", "ip_AS58453_CMI_CIDR.txt", "ip_AS4809_CN2_CIDR.txt", "ip_AS23764_CTGNet_CIDR.txt",
		"ip_AS9929_9929_CIDR.txt", "ip_AS10099_CUG_CIDR.txt",
		"ip_AS4812_CN2_CIDR.txt", "ip_AS4134_163_CIDR.txt", "ip_AS4837_Unicom169_CIDR.txt", "ip_AS9808_MobileBackbone_CIDR.txt",
		"ip_AS4538_CERNET_CIDR.txt", "ip_AS7497_CSTNET_CIDR.txt", "ip_AS23910_CERNET2_CIDR.txt", "ip_AS23911_CERNET2_CIDR.txt",
		"ip_AS24348_CERNET2_CIDR.txt", "ip_AS7641_CBNET_CIDR.txt",
	} {
		library, ok := found[id]
		if !ok || library.Category != "line-cidr" || library.Format != "CIDR" {
			t.Errorf("%s should be exposed as an independent carrier CIDR source, got %+v", id, library)
		}
	}
	for _, id := range vpsCIDRLibraryIDs {
		library, ok := found[id]
		if !ok || library.Category != "line-cidr" || library.Format != "CIDR" || !librarySupportsMode(ipLibrary{Modes: library.Modes}, "cdn") {
			t.Errorf("%s should be exposed as an independent VPS/data-center CIDR source, got %+v", id, library)
		}
	}
	for _, id := range optimizedLineLibraryIDs {
		library, ok := found[id]
		if !ok || library.Category != "optimized-line" || library.Format != "IP:端口" {
			t.Errorf("%s should be exposed as an OTC optimized IP:port source, got %+v", id, library)
		}
	}
	if _, exists := found[carrierCIDRBundleID]; exists {
		t.Errorf("retired carrier CIDR aggregate %q must not be exposed", carrierCIDRBundleID)
	}
	if found[optimizedLineBundleID].Category != "optimized-line-bundle" {
		t.Errorf("optimized line bundle category = %q", found[optimizedLineBundleID].Category)
	}
	if found["ip_TG-Scan.txt"].Category != "community-cdn" {
		t.Errorf("OTC broad scan source should remain in community category, got %q", found["ip_TG-Scan.txt"].Category)
	}
	for _, id := range []string{"ip_SVIPBest.txt", "ip_SVIPFull.txt", "ip_WeTestBest.txt", "ip_UOUINBest.txt", "ip_LancelotTop100.txt", "ip_CleanIP.txt"} {
		if found[id].Category != "tri-network-cdn" {
			t.Errorf("%s should belong to the tri-network performance category, got %q", id, found[id].Category)
		}
	}
}

func TestLineBundlesDoNotMixCIDRAndCuratedIPPortSources(t *testing.T) {
	optimized := ipLibraryBundleMembers(optimizedLineBundleID)
	if len(optimized) == 0 {
		t.Fatal("optimized-line bundle is empty")
	}
	for _, id := range optimized {
		library := findIPLibrary(t, id)
		if library.Category != "optimized-line" || library.Format != "IP:端口" {
			t.Errorf("optimized-line member %s is not an OTC IP:port source", id)
		}
	}
	if migrated := normalizeSelectedIPLibraryIDs([]string{carrierCIDRBundleID}); strings.Join(migrated, "|") != cidrBlindScanBundleID {
		t.Fatalf("retired carrier CIDR aggregate should migrate to the bounded official scan, got %v", migrated)
	}
	for _, id := range allIndependentCIDRLibraryIDs() {
		library := findIPLibrary(t, id)
		if library.Category != "line-cidr" || library.Format != "CIDR" {
			t.Errorf("carrier CIDR member %s is not an independently selectable CIDR source", id)
		}
	}

	blindScan := ipLibraryBundleMembers(cidrBlindScanBundleID)
	if len(blindScan) != len(cidrBlindScanLibraryIDs) {
		t.Fatalf("unified CIDR blind-scan bundle has %d members, want %d", len(blindScan), len(cidrBlindScanLibraryIDs))
	}
	blindScanSet := make(map[string]struct{}, len(blindScan))
	for _, id := range blindScan {
		blindScanSet[id] = struct{}{}
		library := findIPLibrary(t, id)
		if library.Format != "CIDR" || !librarySupportsMode(library, "cdn") {
			t.Errorf("unified blind-scan member %s is not a CDN CIDR source", id)
		}
	}
	for _, id := range []string{"ip_CFV4_CIDR.txt", "ip_CFV6_CIDR.txt"} {
		if _, ok := blindScanSet[id]; !ok {
			t.Errorf("official blind-scan bundle is missing %s", id)
		}
	}
	for _, id := range allIndependentCIDRLibraryIDs() {
		if _, ok := blindScanSet[id]; ok {
			t.Errorf("official blind-scan bundle must not include carrier range %s", id)
		}
	}
	for _, item := range AvailableIPLibraries() {
		if item.ID != cidrBlindScanBundleID {
			continue
		}
		if item.Category != "cidr-blind-scan-bundle" || !containsString(item.Modes, "cdn") {
			t.Fatalf("unified blind-scan metadata is incorrect: %+v", item)
		}
		return
	}
	t.Fatal("unified CIDR blind-scan bundle is not exposed in the library catalog")
}

func TestRouteEvidenceASNLineSourcesHaveIndependentIPVerseFallback(t *testing.T) {
	for _, id := range []string{
		"ip_AS58807_CMIN2_CIDR.txt", "ip_AS58453_CMI_CIDR.txt", "ip_AS4809_CN2_CIDR.txt", "ip_AS23764_CTGNet_CIDR.txt",
		"ip_AS9929_9929_CIDR.txt", "ip_AS10099_CUG_CIDR.txt", "ip_AS906_DMIT_CIDR.txt", "ip_AS25820_IT7_CIDR.txt",
		"ip_AS4229_Zenlayer_CIDR.txt", "ip_AS20473_Vultr_CIDR.txt", "ip_AS16276_OVH_CIDR.txt", "ip_AS24940_Hetzner_CIDR.txt",
		"ip_AS14061_DigitalOcean_CIDR.txt", "ip_AS63473_HostHatch_CIDR.txt",
		"ip_AS4812_CN2_CIDR.txt", "ip_AS4134_163_CIDR.txt", "ip_AS4837_Unicom169_CIDR.txt", "ip_AS9808_MobileBackbone_CIDR.txt",
		"ip_AS4538_CERNET_CIDR.txt", "ip_AS7497_CSTNET_CIDR.txt", "ip_AS23910_CERNET2_CIDR.txt", "ip_AS23911_CERNET2_CIDR.txt",
		"ip_AS24348_CERNET2_CIDR.txt", "ip_AS7641_CBNET_CIDR.txt",
	} {
		lib := findIPLibrary(t, id)
		if lib.IPVerseASN == "" || lib.BGPASN != lib.IPVerseASN {
			t.Errorf("%s does not combine independent IPVerse and RIPEstat sources", id)
		}
	}
}

func TestCTGNetLibraryIsOnlyUsedForRouteEvidence(t *testing.T) {
	lib := findIPLibrary(t, "ip_AS23764_CTGNet_CIDR.txt")
	if lib.BGPASN != "AS23764" || lib.EnsureBGPASN != "AS23764" || lib.IPVerseASN != "AS23764" {
		t.Fatalf("CTGNet route library has inconsistent ASN metadata: %+v", lib)
	}
	if !librarySupportsMode(lib, "route") || librarySupportsMode(lib, "cdn") || librarySupportsMode(lib, "proxyip") || librarySupportsMode(lib, "mihomo") {
		t.Fatalf("CTGNet should only support internal route evidence, got modes=%v", lib.Modes)
	}
}

func TestTGProxyFetcherOptionalPerASNFilesMatchObservedRepositorySnapshot(t *testing.T) {
	dmit := findIPLibrary(t, "ip_TG-DMIT-CF.txt")
	bandwagon := findIPLibrary(t, "ip_TG-Bandwagon-CF.txt")
	if len(dmit.SupplementalURLs) != 1 || !strings.HasSuffix(dmit.SupplementalURLs[0], "/AS906_DMIT.txt") {
		t.Fatalf("DMIT optional file should match observed upstream listing, got %q", dmit.SupplementalURLs)
	}
	if len(bandwagon.SupplementalURLs) != 1 || !strings.HasSuffix(bandwagon.SupplementalURLs[0], "/AS25820_BandwagonHost.txt") {
		t.Fatalf("Bandwagon optional file should match observed upstream listing, got %q", bandwagon.SupplementalURLs)
	}
	aeza := findIPLibrary(t, "ip_TG-Aeza-CF.txt")
	byteVirt := findIPLibrary(t, "ip_TG-ByteVirt-CF.txt")
	if len(aeza.SupplementalURLs) != 1 || !strings.HasSuffix(aeza.SupplementalURLs[0], "/AS210644_Aeza.txt") || aeza.CSVASN != "AS210644" {
		t.Fatalf("Aeza optional file/source ASN mismatch: %+v", aeza)
	}
	if len(byteVirt.SupplementalURLs) != 1 || !strings.HasSuffix(byteVirt.SupplementalURLs[0], "/AS212336_ByteVirt.txt") || byteVirt.CSVASN != "AS212336" {
		t.Fatalf("ByteVirt optional file/source ASN mismatch: %+v", byteVirt)
	}
	for _, id := range []string{"ip_TG-CMIN2.txt", "ip_TG-CMI.txt", "ip_TG-CN2.txt", "ip_TG-9929.txt", "ip_TG-10099.txt"} {
		if lib := findIPLibrary(t, id); len(lib.SupplementalURLs) != 0 {
			t.Errorf("%s must not assume an unverified per-ASN text file exists: %q", id, lib.SupplementalURLs)
		}
	}
}

func TestSupplementalASNCIDRSeedsAreValidAndDoNotOverclaimPremiumASNs(t *testing.T) {
	want := map[string]string{
		"AS4134": "202.97.0.0/16", "AS4837": "219.158.0.0/16",
		"AS9808": "221.183.0.0/16", "AS9929": "218.105.0.0/16",
		"AS58807": "223.120.128.0/17",
	}
	for asn, expected := range want {
		seeds := normalizedASNCIDRSeeds(asn)
		if len(seeds) != 1 || seeds[0] != expected {
			t.Errorf("supplemental seeds for %s = %v, want [%s]", asn, seeds, expected)
		}
	}
	if got := normalizedASNCIDRSeeds("AS4809"); len(got) != 0 {
		t.Fatalf("AS4809 must rely on live BGP announcements rather than an old IRR-only seed; got %v", got)
	}
	if got := normalizedASNCIDRSeeds("AS58453"); len(got) != 0 {
		t.Fatalf("no hardcoded CMI seed was provided by the user; got %v", got)
	}
}

func TestSourceArtifactIDSeparatesFilesAndRepositories(t *testing.T) {
	scan := sourceArtifactID("https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips.csv")
	cf := sourceArtifactID("https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/cf_ips.csv")
	text := sourceArtifactID("https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips/AS906_DMIT.txt")
	if scan != "sinspired/tg-proxy-fetcher/data/scan_ips.csv" || cf != "sinspired/tg-proxy-fetcher/data/cf_ips.csv" || text != "sinspired/tg-proxy-fetcher/data/scan_ips/AS906_DMIT.txt" {
		t.Fatalf("unexpected shared source identities: scan=%q cf=%q txt=%q", scan, cf, text)
	}
	otherRepo := sourceArtifactID("https://raw.githubusercontent.com/example/another-feed/main/data/scan_ips.csv")
	if otherRepo == scan {
		t.Fatalf("different repositories must not share source identity: %q", otherRepo)
	}
}

func TestDefaultOptionsUseOfficialIPv4IPv6BlindScan(t *testing.T) {
	if got := DefaultOptions().File; got != cidrBlindScanBundleID {
		t.Fatalf("default source = %q, want %q", got, cidrBlindScanBundleID)
	}
	wantMembers := []string{"ip_CFV4_CIDR.txt", "ip_CFV6_CIDR.txt"}
	gotMembers := ipLibraryBundleMembers(cidrBlindScanBundleID)
	if strings.Join(gotMembers, "|") != strings.Join(wantMembers, "|") {
		t.Fatalf("official blind-scan members = %v, want only %v", gotMembers, wantMembers)
	}
}

func TestSelectedIPLibrariesCannotMergeAcrossCategories(t *testing.T) {
	tests := []struct {
		name    string
		ids     []string
		wantErr bool
	}{
		{name: "same optimized category", ids: []string{"ip_TG-CMIN2.txt", "ip_TG-CN2.txt"}},
		{name: "same community category", ids: []string{"ip_TG-CFBest.txt", "ip_HubbyleiBestCF.txt"}},
		{name: "same carrier CIDR category", ids: []string{"ip_AS58807_CMIN2_CIDR.txt", "ip_AS4809_CN2_CIDR.txt"}},
		{name: "mixed optimized and community", ids: []string{"ip_TG-CMIN2.txt", "ip_TG-CFBest.txt"}, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateSelectedIPLibraryCategory(test.ids)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateSelectedIPLibraryCategory(%v) error = %v, wantErr %t", test.ids, err, test.wantErr)
			}
		})
	}
}

func TestNormalizeSelectedIPLibraryIDsMergesSelectedSourcesWithinCategory(t *testing.T) {
	tests := []struct {
		name string
		ids  []string
		want []string
	}{
		{name: "single", ids: []string{"ip_TG-CMIN2.txt"}, want: []string{"ip_TG-CMIN2.txt"}},
		{name: "optimized line members are preserved for merge", ids: []string{"ip_TG-CMIN2.txt", "ip_TG-CN2.txt"}, want: []string{"ip_TG-CMIN2.txt", "ip_TG-CN2.txt"}},
		{name: "carrier CIDR members are preserved for merge", ids: []string{"ip_AS58807_CMIN2_CIDR.txt", "ip_AS4809_CN2_CIDR.txt"}, want: []string{"ip_AS58807_CMIN2_CIDR.txt", "ip_AS4809_CN2_CIDR.txt"}},
		{name: "unified CIDR blind scan is exclusive", ids: []string{cidrBlindScanBundleID, "ip_CleanIP.txt"}, want: []string{cidrBlindScanBundleID}},
		{name: "legacy friendly carrier source maps to OTC CMIN2", ids: []string{"mobile-line-bundle"}, want: []string{"ip_TG-CMIN2.txt"}},
		{name: "optimized bundle and selected members are preserved", ids: []string{"ip_TG-CMIN2.txt", optimizedLineBundleID, "ip_CleanIP.txt"}, want: []string{"ip_TG-CMIN2.txt", optimizedLineBundleID, "ip_CleanIP.txt"}},
		{name: "community sources are preserved for merge", ids: []string{"ip_CleanIP.txt", "ip_SVIPBest.txt"}, want: []string{"ip_CleanIP.txt", "ip_SVIPBest.txt"}},
		{name: "legacy all migrates to official blind scan", ids: []string{"ip_CleanIP.txt", "all"}, want: []string{cidrBlindScanBundleID}},
		{name: "retired carrier aggregate migrates to official blind scan", ids: []string{carrierCIDRBundleID}, want: []string{cidrBlindScanBundleID}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := normalizeSelectedIPLibraryIDs(test.ids)
			if strings.Join(got, "|") != strings.Join(test.want, "|") {
				t.Fatalf("normalizeSelectedIPLibraryIDs(%v) = %v, want %v", test.ids, got, test.want)
			}
		})
	}
}

func TestTGProxyFetcherOptimizedAndCIDRSourcesStayIndependent(t *testing.T) {
	optimized := findIPLibrary(t, "ip_TG-CMIN2.txt")
	if optimized.CSVASN != "AS58807" || optimized.SharedSourceID != "tg-proxy-fetcher/scan_ips.csv" || optimized.Format != "IP:端口" || optimized.Category != "optimized-line" {
		t.Fatalf("TG-Proxy-Fetcher CMIN2 source should be a pure filtered IP:port source, got CSVASN=%q shared=%q format=%q category=%q", optimized.CSVASN, optimized.SharedSourceID, optimized.Format, optimized.Category)
	}
	cidr := findIPLibrary(t, "ip_AS58807_CMIN2_CIDR.txt")
	if cidr.Format != "CIDR" || cidr.Category != "line-cidr" || cidr.BGPASN != "AS58807" {
		t.Fatalf("CMIN2 CIDR scan must remain separate, got format=%q category=%q BGPASN=%q", cidr.Format, cidr.Category, cidr.BGPASN)
	}
	if cidr.CacheRevision != "bgp-origin-v2" {
		t.Fatalf("CMIN2 BGP CIDR cache must reject unverified legacy prefixes, got revision=%q", cidr.CacheRevision)
	}
	cn2 := findIPLibrary(t, "ip_AS4809_CN2_CIDR.txt")
	if cn2.CacheRevision != "bgp-origin-v2" {
		t.Fatalf("CN2 BGP CIDR cache must reject unverified legacy prefixes, got revision=%q", cn2.CacheRevision)
	}
}

func TestOptimizedLineSourceIsNotClassifiedAsCIDR(t *testing.T) {
	if isCIDRLibrary("ip_TG-CMIN2.txt") {
		t.Fatal("optimized CMIN2 IP:port source must not be treated as a CIDR source")
	}
	if !isCIDRLibrary("ip_AS58807_CMIN2_CIDR.txt") {
		t.Fatal("carrier CMIN2 CIDR source must be recognized by the source registry")
	}
}

func TestMigrateLegacyCIDRFallbackCacheRemainsUnverifiedUntilRefreshed(t *testing.T) {
	previous := config
	config = DefaultOptions()
	config.DataDir = t.TempDir()
	if err := EnsureDataLayout(config.DataDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { config = previous })

	oldPath := dataPath("ip_TG-CMIN2.txt")
	legacy := "223.120.0.0/16\n59.43.0.0/16\n"
	if err := os.WriteFile(oldPath, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}

	lib := findIPLibrary(t, "ip_TG-CMIN2.txt")
	migrated, err := migrateLegacyCIDRFallbackCache(lib, oldPath)
	if err != nil {
		t.Fatalf("migrateLegacyCIDRFallbackCache() error = %v", err)
	}
	if !migrated {
		t.Fatal("expected legacy CMIN2 CIDR cache to migrate")
	}
	newPath := dataPath("ip_AS58807_CMIN2_CIDR.txt")
	body, err := os.ReadFile(newPath)
	if err != nil {
		t.Fatalf("read migrated CIDR cache: %v", err)
	}
	if string(body) != legacy {
		t.Fatalf("migrated content = %q, want %q", body, legacy)
	}
	if !isCIDRPrefixListFile(newPath) {
		t.Fatal("migrated CMIN2 cache is not recognized as a CIDR prefix list")
	}
	if libraryCacheRevisionMatches(findIPLibrary(t, "ip_AS58807_CMIN2_CIDR.txt"), newPath) {
		t.Fatal("legacy CMIN2 CIDR content must not be considered current BGP evidence without a version marker")
	}
	if _, err := os.Stat(oldPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy optimized path should be removed, stat error = %v", err)
	}
}

func TestOptimizedLineSourceRejectsCIDRCacheButAcceptsIPPort(t *testing.T) {
	dir := t.TempDir()
	cidrPath := filepath.Join(dir, "cidr.txt")
	if err := os.WriteFile(cidrPath, []byte("223.120.0.0/16\n59.43.0.0/16\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lib := findIPLibrary(t, "ip_TG-CMIN2.txt")
	if err := validateIPLibraryForSource(lib, cidrPath); err == nil {
		t.Fatal("optimized line source must reject CIDR content")
	}

	ipPortPath := filepath.Join(dir, "optimized.txt")
	if err := os.WriteFile(ipPortPath, []byte("1.1.1.1:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateIPLibraryForSource(lib, ipPortPath); err != nil {
		t.Fatalf("optimized line source should accept IP:port content: %v", err)
	}
}

func TestNewCommunityFeedFormatsUseExistingIPParser(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []IPPort
	}{
		{
			name:  "Hubbylei plain IP",
			input: "104.19.145.169\n",
			want:  []IPPort{{IP: "104.19.145.169", Port: 443}},
		},
		{
			name:  "Ahang IP port with test comment",
			input: "162.159.194.42:443#美国圣何塞|137ms|37MB/s\n",
			want:  []IPPort{{IP: "162.159.194.42", Port: 443}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseIPTargetsWithPortsLimited(strings.NewReader(test.input), []int{443}, 0)
			if err != nil {
				t.Fatalf("parseIPTargetsWithPortsLimited() error = %v", err)
			}
			if len(got) != len(test.want) {
				t.Fatalf("parsed targets = %#v, want %#v", got, test.want)
			}
			for i := range got {
				if got[i] != test.want[i] {
					t.Fatalf("parsed target[%d] = %#v, want %#v", i, got[i], test.want[i])
				}
			}
		})
	}
}

func TestSelectedRouteEvidenceASNsUsesOnlySelectedOptimizedLines(t *testing.T) {
	previous := config
	t.Cleanup(func() { config = previous })

	config = Options{File: "ip_TG-CMIN2.txt"}
	if got := strings.Join(selectedRouteEvidenceASNs(), ","); got != "AS58807" {
		t.Fatalf("CMIN2 route evidence ASNs = %q, want AS58807", got)
	}

	config = Options{InputFiles: []string{"ip_TG-CN2.txt"}}
	if got := strings.Join(selectedRouteEvidenceASNs(), ","); got != "AS4809" {
		t.Fatalf("CN2 route evidence ASNs = %q, want AS4809", got)
	}

	config = Options{File: "ip_HubbyleiBestCF.txt"}
	if got := selectedRouteEvidenceASNs(); len(got) != 0 {
		t.Fatalf("community source should not automatically trigger premium-line traceroute: %v", got)
	}

	config = Options{File: "ip_TG-CMIN2.txt", DirectIP: "192.0.2.1"}
	if got := selectedRouteEvidenceASNs(); len(got) != 0 {
		t.Fatalf("direct IP mode should not trigger selected-library route evidence: %v", got)
	}
}

func TestOptimizedLineEvidenceLabelsTGASNGroupFilesSeparatelyFromCSV(t *testing.T) {
	fileName := filepath.Join(t.TempDir(), "optimized.txt")
	if err := os.WriteFile(fileName, []byte("198.51.100.10:443\n198.51.100.11:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	groups := []optimizedLineGroupEvidence{{
		ASN: "AS58807", FileName: "AS58807_ChinaMobile.txt", IPs: []string{"198.51.100.10"},
	}}
	if err := writeOptimizedLineEvidenceWithGroups(fileName, ipLibrary{CSVASN: "AS58807"}, nil, groups); err != nil {
		t.Fatalf("writeOptimizedLineEvidenceWithGroups() error: %v", err)
	}
	previous := candidateASNByIP
	candidateASNByIP = make(map[string]candidateASNInfo)
	t.Cleanup(func() { candidateASNByIP = previous })
	jobs := []probeJob{
		{IPPort: IPPort{IP: "198.51.100.10", Port: 443}},
		{IPPort: IPPort{IP: "198.51.100.11", Port: 443}},
	}
	rememberCandidateASNFromEvidence(fileName, jobs, ipLibrary{CSVASN: "AS58807"})
	got := candidateASNByIP["198.51.100.10"]
	if got.ASN != "AS58807" || !strings.Contains(got.Source, "AS58807_ChinaMobile.txt") || !strings.Contains(got.Source, "非本机 BGP/Traceroute 实测") {
		t.Fatalf("ASN-group evidence should be separately described as upstream file-name claim, got %#v", got)
	}
	if _, exists := candidateASNByIP["198.51.100.11"]; exists {
		t.Fatal("unlisted candidate must not inherit ASN group claim")
	}
}

func TestDataPathUnderCategorizesRuntimeFiles(t *testing.T) {
	root := t.TempDir()
	cases := map[string]string{
		"ip_HubbyleiBestCF.txt":                   filepath.Join(root, "ip-lists", "ip_HubbyleiBestCF.txt"),
		"ip_TG-CMIN2.txt":                         filepath.Join(root, "ip-lists", "ip_TG-CMIN2.txt"),
		"ip_TG-CMIN2.txt.cache-revision":          filepath.Join(root, "ip-lists", "ip_TG-CMIN2.txt.cache-revision"),
		"ip_TG-CMIN2.txt.evidence.json":           filepath.Join(root, "ip-lists", "ip_TG-CMIN2.txt.evidence.json"),
		filepath.Join("source-cache", "scan.csv"): filepath.Join(root, "cache", "sources", "scan.csv"),
		"locations.json":                          filepath.Join(root, "cache", "locations.json"),
		"result_Tg-Cmin2.csv":                     filepath.Join(root, "results", "cdn", "result_Tg-Cmin2.csv"),
		"result_Unqualified.csv":                  filepath.Join(root, "results", "unqualified", "result_Unqualified.csv"),
		"result_ProxyIP.csv":                      filepath.Join(root, "results", "proxyip", "result_ProxyIP.csv"),
		"result_Mihomo.csv":                       filepath.Join(root, "results", "mihomo", "result_Mihomo.csv"),
		"result.csv":                              filepath.Join(root, "results", "cdn", "result.csv"),
	}
	for input, expected := range cases {
		if got := dataPathUnder(root, input); got != expected {
			t.Errorf("dataPathUnder(%q) = %q, want %q", input, got, expected)
		}
	}
	if err := EnsureDataLayout(root); err != nil {
		t.Fatalf("EnsureDataLayout failed: %v", err)
	}
	for _, folder := range []string{"ip-lists", "cache/sources", "results/cdn", "results/unqualified", "results/proxyip", "results/mihomo", "results/exports", "tmp"} {
		if info, err := os.Stat(filepath.Join(root, folder)); err != nil || !info.IsDir() {
			t.Errorf("data folder %s was not created: info=%v err=%v", folder, info, err)
		}
	}
}

func TestCommunityOriginASNPrefilterExcludesCloudflareOfficialAnycast(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := EnsureDataLayout(dataDir); err != nil {
		t.Fatal(err)
	}
	oldConfig := config
	oldCandidateASN := candidateASNByIP
	config = DefaultOptions()
	config.DataDir = dataDir
	config.EnableTLS = true
	candidateASNByIP = make(map[string]candidateASNInfo)
	defer func() {
		config = oldConfig
		candidateASNByIP = oldCandidateASN
	}()

	prefixLib := findIPLibrary(t, "ip_AS58807_CMIN2_CIDR.txt")
	prefixFile := dataPathUnder(dataDir, prefixLib.Name)
	if err := os.WriteFile(prefixFile, []byte("223.120.128.0/17\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeLibraryCacheRevision(prefixLib, prefixFile); err != nil {
		t.Fatal(err)
	}
	// Premium-origin filtering requires both AS4809 and AS58807 caches so
	// overlapping MOAS prefixes cannot be misclassified.
	cn2Lib := findIPLibrary(t, "ip_AS4809_CN2_CIDR.txt")
	cn2File := dataPathUnder(dataDir, cn2Lib.Name)
	if err := os.WriteFile(cn2File, []byte("9.9.0.0/16\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeLibraryCacheRevision(cn2Lib, cn2File); err != nil {
		t.Fatal(err)
	}
	communityFile := dataPathUnder(dataDir, "ip_HubbyleiBestCF.txt")
	input := "223.120.128.5:443\n223.120.128.5:8443\n104.16.1.1:443\n8.8.8.8:443\n"
	if err := os.WriteFile(communityFile, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}

	candidates, stats := loadCommunityCandidatesByOriginASN("AS58807", dataDir)
	if stats.Sources != 1 || stats.UniqueIPs != 3 {
		t.Fatalf("unexpected source stats: %+v", stats)
	}
	if stats.CloudflareOfficial != 1 {
		t.Fatalf("Cloudflare official Anycast should be counted and excluded, got stats %+v", stats)
	}
	if stats.TargetMatches != 1 || stats.OtherOrUnknown != 1 {
		t.Fatalf("expected one target-origin IP and one other IP, got %+v", stats)
	}
	if len(candidates) != 2 || candidates[0].IP != "223.120.128.5" || candidates[1].Port != 8443 {
		t.Fatalf("the ASN filter should retain every configured port for a matching IP: %+v", candidates)
	}
}

func TestLineTraceASNIndexRejectsUnversionedLegacyPremiumCIDRCache(t *testing.T) {
	dataDir := t.TempDir()
	if err := EnsureDataLayout(dataDir); err != nil {
		t.Fatal(err)
	}
	lib := findIPLibrary(t, "ip_AS58807_CMIN2_CIDR.txt")
	path := dataPathUnder(dataDir, lib.Name)
	if err := os.WriteFile(path, []byte("223.120.128.0/17\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cn2Lib := findIPLibrary(t, "ip_AS4809_CN2_CIDR.txt")
	cn2Path := dataPathUnder(dataDir, cn2Lib.Name)
	if err := os.WriteFile(cn2Path, []byte("9.9.0.0/16\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeLibraryCacheRevision(cn2Lib, cn2Path); err != nil {
		t.Fatal(err)
	}
	index, _ := loadLineTraceASNPrefixIndex(dataDir)
	if _, ok := matchLineTraceASNPrefix("223.120.128.9", index); ok {
		t.Fatal("unversioned legacy prefix cache must not classify candidate origins")
	}
	if err := os.WriteFile(libraryCacheRevisionPath(path), []byte(lib.CacheRevision+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	index, _ = loadLineTraceASNPrefixIndex(dataDir)
	info, ok := matchLineTraceASNPrefix("223.120.128.9", index)
	if !ok || info.ASN != "AS58807" {
		t.Fatalf("current-version BGP prefix cache should classify the address, got info=%+v ok=%t", info, ok)
	}
}

func TestLoadCachedCandidateASNPrefixesRejectsUnversionedLegacyCache(t *testing.T) {
	oldConfig := config
	oldIndex := candidateASNPrefixIndex
	config = DefaultOptions()
	dataDir := t.TempDir()
	config.DataDir = dataDir
	candidateASNPrefixIndex = make(map[netip.Prefix]candidateASNInfo)
	t.Cleanup(func() {
		config = oldConfig
		candidateASNPrefixIndex = oldIndex
	})
	if err := EnsureDataLayout(dataDir); err != nil {
		t.Fatal(err)
	}
	lib := findIPLibrary(t, "ip_AS58807_CMIN2_CIDR.txt")
	path := dataPath(lib.Name)
	if err := os.WriteFile(path, []byte("223.120.128.0/17\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cn2Lib := findIPLibrary(t, "ip_AS4809_CN2_CIDR.txt")
	cn2Path := dataPath(cn2Lib.Name)
	if err := os.WriteFile(cn2Path, []byte("9.9.0.0/16\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeLibraryCacheRevision(cn2Lib, cn2Path); err != nil {
		t.Fatal(err)
	}
	loadCachedCandidateASNPrefixes()
	if _, ok := matchCandidateASNPrefix("223.120.128.9"); ok {
		t.Fatal("unversioned legacy CMIN2 cache must not enter the shared candidate ASN index")
	}
	if err := writeLibraryCacheRevision(lib, path); err != nil {
		t.Fatal(err)
	}
	candidateASNPrefixIndex = make(map[netip.Prefix]candidateASNInfo)
	loadCachedCandidateASNPrefixes()
	info, ok := matchCandidateASNPrefix("223.120.128.9")
	if !ok || info.ASN != "AS58807" {
		t.Fatalf("versioned CMIN2 BGP cache should load into the shared index, got info=%+v ok=%t", info, ok)
	}
}

func TestPremiumASNSeedDoesNotUseBroadCMIN2Aggregate(t *testing.T) {
	prefixes := normalizedASNCIDRSeeds("AS58807")
	if len(prefixes) != 1 || prefixes[0] != "223.120.128.0/17" {
		t.Fatalf("CMIN2 seed must use the currently observed /17, got %v", prefixes)
	}
	index := map[netip.Prefix]candidateASNInfo{
		netip.MustParsePrefix(prefixes[0]): {ASN: "AS58807"},
	}
	if _, ok := matchLineTraceASNPrefix("223.120.128.8", index); !ok {
		t.Fatal("address inside the announced AS58807 /17 must match")
	}
	if _, ok := matchLineTraceASNPrefix("223.120.1.8", index); ok {
		t.Fatal("address outside the announced AS58807 /17 must not match")
	}
}

func TestAvailableIPLibrariesIncludesProxyIPOnlySources(t *testing.T) {
	available := make(map[string]IPLibraryInfo)
	for _, library := range AvailableIPLibraries() {
		available[library.ID] = library
	}
	for _, id := range []string{"ip_TG-ProxyIP.txt", "ip_TG-ProxyIP-Exit-CMIN2.txt", "ip_TG-ProxyIP-Exit-CN2.txt", "ip_TG-ProxyIP-Carrier.txt", "ip_TG-ProxyIP-BIZ.txt", "ip_TG-ProxyIP-GOV.txt", "ip_TG-ProxyIP-EDU.txt", "ip_CFnewProxyIP-JP.txt"} {
		library, ok := available[id]
		if !ok {
			t.Errorf("ProxyIP-only library %s is missing from frontend metadata", id)
			continue
		}
		if !librarySupportsMode(ipLibrary{Modes: library.Modes}, "proxyip") {
			t.Errorf("library %s does not expose proxyip mode: %v", id, library.Modes)
		}
	}
	for _, id := range []string{"ip_CleanIP.txt", "ip_HubbyleiBestCF.txt", "ip_AhangBestCF.txt", "ip_BestCF.txt", "ip_TG-CFBest.txt"} {
		library, ok := available[id]
		if !ok {
			t.Errorf("shared CDN/ProxyIP source %s is missing from frontend metadata", id)
			continue
		}
		if !librarySupportsMode(ipLibrary{Modes: library.Modes}, "proxyip") {
			t.Errorf("shared source %s does not expose ProxyIP mode: %v", id, library.Modes)
		}
	}
}

func TestGenericCIDRParserAcceptsCarrierASNAndSkipsReservedRanges(t *testing.T) {
	input := "223.120.128.0/17\n10.0.0.0/8\n192.0.2.0/24\n"
	targets, err := parseCIDRWithPorts(strings.NewReader(input), []int{443}, 8, 4)
	if err != nil {
		t.Fatalf("generic CIDR parser rejected AS58807 prefix: %v", err)
	}
	if len(targets) == 0 {
		t.Fatal("generic CIDR parser returned no samples for a valid public AS58807 prefix")
	}
	allowed := netip.MustParsePrefix("223.120.128.0/17")
	for _, target := range targets {
		addr := netip.MustParseAddr(target.IP)
		if !allowed.Contains(addr) {
			t.Errorf("sample %s is outside the globally routable AS58807 prefix; private/reserved ranges must be skipped", target.IP)
		}
	}
}

func TestOTCProxyIPCategoryLibrariesAreSeparated(t *testing.T) {
	cases := []struct {
		id, netType, wantTag string
	}{
		{"ip_TG-ProxyIP-Carrier.txt", "isp", "运营商原生网络"},
		{"ip_TG-ProxyIP-BIZ.txt", "business", "商业专线"},
		{"ip_TG-ProxyIP-GOV.txt", "government", "政务网络"},
		{"ip_TG-ProxyIP-EDU.txt", "education", "高校教育"},
	}
	for _, item := range cases {
		library := findIPLibrary(t, item.id)
		if library.ProxyIPNetType != item.netType {
			t.Errorf("%s net_type=%q, want %q", item.id, library.ProxyIPNetType, item.netType)
		}
		found := false
		for _, tag := range library.Tags {
			if tag == item.wantTag {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s missing category tag %q", item.id, item.wantTag)
		}
	}
}

func TestTGCuratedVPSASNFilesAreRegistered(t *testing.T) {
	ids := []string{
		"ip_TG-DigitalOcean-CF.txt", "ip_TG-AWS-14618-CF.txt", "ip_TG-AWS-16509-CF.txt",
		"ip_TG-OVH-CF.txt", "ip_TG-Hetzner-CF.txt", "ip_TG-Vultr-CF.txt",
		"ip_TG-Contabo-141995-CF.txt", "ip_TG-Contabo-51167-CF.txt", "ip_TG-HostHatch-CF.txt",
		"ip_TG-Linode-CF.txt", "ip_TG-TencentCloud-CF.txt", "ip_TG-OracleCloud-CF.txt",
		"ip_TG-Netcup-CF.txt", "ip_TG-UpCloud-CF.txt", "ip_TG-xTomJapan-CF.txt",
		"ip_TG-Sakura-CF.txt", "ip_TG-Hostkey-CF.txt", "ip_TG-M247-CF.txt",
	}
	for _, id := range ids {
		library := findIPLibrary(t, id)
		if !strings.HasPrefix(library.CSVASN, "AS") || len(library.SupplementalURLs) != 1 {
			t.Errorf("%s missing explicit ASN CSV filter or upstream attachment", id)
		}
		if !strings.Contains(library.SupplementalURLs[0], "/data/scan_ips/AS") {
			t.Errorf("%s has unexpected supplemental URL %q", id, library.SupplementalURLs[0])
		}
	}
}

func TestProxyIPLibraryPriorityPromotesProductiveSources(t *testing.T) {
	cases := []struct {
		id   string
		want int
	}{
		{"ip_TG-ProxyIP-Carrier.txt", 0},
		{"ip_TG-ProxyIP-Exit-DMIT.txt", 0},
		{"ip_TG-ProxyIP-Exit-Bandwagon.txt", 0},
		{"ip_TG-ProxyIP-BIZ.txt", 1},
		{"ip_TG-ProxyIP.txt", 1},
		{"ip_TG-ProxyIP-Exit-CMIN2.txt", 3},
		{"ip_TG-ProxyIP-Exit-CMI.txt", 3},
		{"ip_TG-ProxyIP-Exit-CN2.txt", 3},
	}
	for _, item := range cases {
		if got := proxyIPLibraryPriority(ipLibrary{Name: item.id}); got != item.want {
			t.Errorf("proxyIPLibraryPriority(%q) = %d, want %d", item.id, got, item.want)
		}
	}
}
