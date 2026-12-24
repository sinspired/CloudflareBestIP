package engine

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestLoadAndMergeMultipleCustomInputSources(t *testing.T) {
	previousConfig := config
	t.Cleanup(func() { config = previousConfig })
	config = DefaultOptions()
	config.DataDir = t.TempDir()
	config.EnableTLS = true
	config.CustomHTTPSPorts = []int{5000}
	config.MaxCandidates = 0

	firstPath := filepath.Join(t.TempDir(), "first.txt")
	secondPath := filepath.Join(t.TempDir(), "second.txt")
	if err := os.WriteFile(firstPath, []byte("1.1.1.1:443\n1.0.0.1:80\n8.8.4.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secondPath, []byte("1.1.1.1:443\n8.8.8.8:5000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("9.9.9.9:443\n"))
	}))
	defer server.Close()

	sources := []string{firstPath, secondPath, server.URL + "/third.txt"}
	jobs := make([]probeJob, 0)
	seen := make(map[IPPort]struct{})
	for _, source := range sources {
		loaded, err := loadCustomInputSourceJobs(source)
		if err != nil {
			t.Fatalf("loadCustomInputSourceJobs(%q): %v", source, err)
		}
		for _, job := range loaded {
			appendUniqueProbeJob(&jobs, seen, job)
		}
	}

	if len(jobs) != 6 {
		t.Fatalf("merged jobs = %d, want 6 unique IP:port endpoints: %#v", len(jobs), jobs)
	}
	gotTLS := make(map[IPPort]bool, len(jobs))
	for _, job := range jobs {
		gotTLS[job.IPPort] = job.TLS
	}
	if !gotTLS[IPPort{IP: "1.1.1.1", Port: 443}] {
		t.Fatal("port 443 should retain TLS")
	}
	if gotTLS[IPPort{IP: "1.0.0.1", Port: 80}] {
		t.Fatal("port 80 should be plain HTTP")
	}
	if !gotTLS[IPPort{IP: "8.8.8.8", Port: 5000}] {
		t.Fatal("custom HTTPS port 5000 should use TLS by default")
	}
	if !gotTLS[IPPort{IP: "8.8.4.4", Port: 5000}] {
		t.Fatal("portless IPs expanded to a custom HTTPS port should use TLS")
	}
	if !gotTLS[IPPort{IP: "9.9.9.9", Port: 443}] {
		t.Fatal("HTTPS endpoint from HTTP(S) source should retain TLS on port 443")
	}
}

func TestResolveCustomInputSourceTreatsWindowsDriveAsLocalPath(t *testing.T) {
	previousConfig := config
	t.Cleanup(func() { config = previousConfig })
	config = DefaultOptions()

	_, err := resolveCustomInputSource(`C:\Users\Public\ips.txt`)
	if err == nil {
		t.Fatal("nonexistent Windows path should report a local file error")
	}
	if strings.Contains(err.Error(), "不支持的 URL 协议") {
		t.Fatalf("Windows drive path was interpreted as a URL scheme: %v", err)
	}
}

func TestParseCustomInputExpandsIPv4WildcardOctetsAndKeepsPorts(t *testing.T) {
	previousConfig := config
	t.Cleanup(func() { config = previousConfig })
	config = DefaultOptions()

	input := strings.NewReader(strings.Join([]string{
		"192.0.2.*:8443",
		"198.51.x.10",
		"203.+.113.5",
	}, "\n"))
	targets, err := parseIPTargetsWithPortsLimited(input, []int{443}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 256*3 {
		t.Fatalf("wildcard expansion produced %d targets, want %d", len(targets), 256*3)
	}
	seen := make(map[IPPort]struct{}, len(targets))
	for _, target := range targets {
		seen[target] = struct{}{}
	}
	for _, target := range []IPPort{
		{IP: "192.0.2.0", Port: 8443},
		{IP: "192.0.2.255", Port: 8443},
		{IP: "198.51.0.10", Port: 443},
		{IP: "198.51.255.10", Port: 443},
		{IP: "203.0.113.5", Port: 443},
		{IP: "203.255.113.5", Port: 443},
	} {
		if _, ok := seen[target]; !ok {
			t.Errorf("expanded target missing: %#v", target)
		}
	}
}

func TestParseCustomInputSupportsCIDRPortsAndWildcardCIDR(t *testing.T) {
	previousConfig := config
	t.Cleanup(func() { config = previousConfig })
	config = DefaultOptions()
	config.CIDRSamples = 4

	cidrTargets, err := parseIPTargetsWithPortsLimited(strings.NewReader("192.0.2.0/30:8443\n"), []int{443}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(cidrTargets) != 4 {
		t.Fatalf("CIDR with explicit port yielded %d targets, want 4: %#v", len(cidrTargets), cidrTargets)
	}
	for _, target := range cidrTargets {
		if target.Port != 8443 {
			t.Errorf("CIDR explicit port = %d, want 8443", target.Port)
		}
	}
	portBeforePrefix, err := parseIPTargetsWithPortsLimited(strings.NewReader("192.0.2.0:8443/30\n"), []int{443}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(portBeforePrefix) != 4 || portBeforePrefix[0].Port != 8443 {
		t.Fatalf("IPv4:port/CIDR parse = %#v, want 4 targets on port 8443", portBeforePrefix)
	}
	ipv6PortBeforePrefix, err := parseIPTargetsWithPortsLimited(strings.NewReader("[2001:db8::]:8443/126\n"), []int{443}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(ipv6PortBeforePrefix) != 4 || ipv6PortBeforePrefix[0].Port != 8443 {
		t.Fatalf("[IPv6]:port/CIDR parse = %#v, want 4 targets on port 8443", ipv6PortBeforePrefix)
	}

	config.CIDRSamples = 2
	wildcardTargets, err := parseIPTargetsWithPortsLimited(strings.NewReader("198.51.x.7/24:9443\n"), []int{443}, 600)
	if err != nil {
		t.Fatal(err)
	}
	if len(wildcardTargets) != 600 {
		t.Fatalf("wildcard CIDR yielded %d targets, want the 600-IP candidate limit (not CIDRSamples=2): %#v", len(wildcardTargets), wildcardTargets)
	}
	for _, target := range wildcardTargets {
		if target.Port != 9443 {
			t.Errorf("wildcard CIDR explicit port = %d, want 9443", target.Port)
		}
		address := net.ParseIP(target.IP).To4()
		if address == nil || address[0] != 198 || address[1] != 51 || address[2] > 2 {
			t.Errorf("wildcard CIDR produced unexpected sampled address %q", target.IP)
		}
	}
}

func TestCustomSourceFileAndURLShareWildcardAndCIDRParser(t *testing.T) {
	previousConfig := config
	t.Cleanup(func() { config = previousConfig })
	config = DefaultOptions()
	config.DataDir = t.TempDir()
	config.CIDRSamples = 4
	config.MaxCandidates = 300

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("198.51.100.x:8443\n203.0.113.0/29:9443\n"))
	}))
	defer server.Close()

	filePath := filepath.Join(t.TempDir(), "custom.txt")
	if err := os.WriteFile(filePath, []byte("192.0.2.0/29:9443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileJobs, err := loadCustomInputSourceJobs(filePath)
	if err != nil {
		t.Fatalf("load local custom source: %v", err)
	}
	if len(fileJobs) != 8 {
		t.Fatalf("local CIDR source produced %d jobs, want 8 (independent of CIDRSamples=4)", len(fileJobs))
	}
	for _, job := range fileJobs {
		if job.Port != 9443 {
			t.Errorf("local CIDR port = %d, want 9443", job.Port)
		}
	}

	urlJobs, err := loadCustomInputSourceJobs(server.URL + "/wildcard.txt")
	if err != nil {
		t.Fatalf("load URL wildcard source: %v", err)
	}
	if len(urlJobs) != 264 {
		t.Fatalf("URL wildcard + CIDR source produced %d jobs, want 256 wildcard + 8 CIDR addresses", len(urlJobs))
	}
	for _, job := range urlJobs {
		if strings.HasPrefix(job.IP, "198.51.100.") && job.Port != 8443 {
			t.Errorf("URL wildcard port = %d, want 8443", job.Port)
		}
		if strings.HasPrefix(job.IP, "203.0.113.") && job.Port != 9443 {
			t.Errorf("URL CIDR port = %d, want 9443", job.Port)
		}
	}
}

func TestWildcardCIDRUsesCandidateLimitInsteadOfRandomSampling(t *testing.T) {
	previousConfig := config
	t.Cleanup(func() { config = previousConfig })
	config = DefaultOptions()
	config.CIDRSamples = 8 // Built-in inventory sampling must not affect custom input.

	targets, err := parseIPTargetsWithPortsLimited(strings.NewReader("*.*.*.*/0\n"), []int{443}, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 8 {
		t.Fatalf("wildcard /0 produced %d targets, want the 8-IP candidate limit", len(targets))
	}
	for index, target := range targets {
		if target.Port != 443 {
			t.Errorf("wildcard /0 port = %d, want 443", target.Port)
		}
		want := netip.AddrFrom4([4]byte{0, 0, 0, byte(index)}).String()
		if target.IP != want {
			t.Errorf("wildcard /0 target[%d] = %s, want sequential address %s", index, target.IP, want)
		}
	}
}

func TestCustomWildcardExpansionRequiresLimitForHugePatterns(t *testing.T) {
	previousConfig := config
	t.Cleanup(func() { config = previousConfig })
	config = DefaultOptions()
	config.MaxCandidates = 0

	if _, err := parseIPTargetsWithPortsLimited(strings.NewReader("*.*.*.*\n"), []int{443}, 0); err == nil || !strings.Contains(err.Error(), "安全展开限制") {
		t.Fatalf("unbounded four-octet wildcard error = %v, want safety limit error", err)
	}

	limited, err := parseIPTargetsWithPortsLimited(strings.NewReader("*.*.*.*\n"), []int{443}, 5)
	if err != nil {
		t.Fatalf("bounded wildcard expansion failed: %v", err)
	}
	if len(limited) != 5 {
		t.Fatalf("bounded wildcard produced %d targets, want 5", len(limited))
	}
}

func TestParseCustomSourceTableRowsWithCIDRAndWildcardTemplates(t *testing.T) {
	previousConfig := config
	t.Cleanup(func() { config = previousConfig })
	config = DefaultOptions()
	config.CIDRSamples = 4

	input := strings.NewReader(strings.Join([]string{
		"IP,Port,Region",
		"*.0.2.1,8443,US",
		"198.51.100.0/30,9443,EU",
	}, "\n"))
	targets, err := parseIPTargetsWithPortsLimited(input, []int{443}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 260 {
		t.Fatalf("table rows produced %d targets, want 256 wildcard + 4 expanded CIDR addresses", len(targets))
	}
	seen := make(map[IPPort]struct{}, len(targets))
	for _, target := range targets {
		seen[target] = struct{}{}
	}
	for _, target := range []IPPort{
		{IP: "0.0.2.1", Port: 8443},
		{IP: "255.0.2.1", Port: 8443},
		{IP: "198.51.100.0", Port: 9443},
		{IP: "198.51.100.3", Port: 9443},
	} {
		if _, ok := seen[target]; !ok {
			t.Errorf("table row target missing: %#v", target)
		}
	}
}

func TestParseCustomSourceTablePrefersEmbeddedPortOverAdjacentColumn(t *testing.T) {
	previousConfig := config
	t.Cleanup(func() { config = previousConfig })
	config = DefaultOptions()
	config.CIDRSamples = 4

	input := strings.NewReader(strings.Join([]string{
		"IP,Port,Region",
		"198.51.x.7:8443,443,US",
		"192.0.2.0/30:9443,443,EU",
	}, "\n"))
	targets, err := parseIPTargetsWithPortsLimited(input, []int{443}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 260 {
		t.Fatalf("table rows produced %d targets, want 256 wildcard + 4 expanded CIDR addresses", len(targets))
	}
	for _, target := range targets {
		if strings.HasPrefix(target.IP, "198.51.") && target.Port != 8443 {
			t.Errorf("embedded wildcard port = %d, want 8443: %+v", target.Port, target)
		}
		if strings.HasPrefix(target.IP, "192.0.2.") && target.Port != 9443 {
			t.Errorf("embedded CIDR port = %d, want 9443: %+v", target.Port, target)
		}
	}
}

func TestParseCustomIPTargetsForInlineManualInput(t *testing.T) {
	fullMask, err := ParseCustomIPTargets("x.x.x.x", 443, 4, 64)
	if err != nil {
		t.Fatalf("parse fully wildcard mask: %v", err)
	}
	if len(fullMask) != 4 {
		t.Fatalf("fully wildcard mask produced %d targets, want 4", len(fullMask))
	}

	targets, err := ParseCustomIPTargets("203.0.113.x:8443", 443, 4, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 4 {
		t.Fatalf("inline wildcard produced %d targets, want 4", len(targets))
	}
	for index, target := range targets {
		if target.IP != "203.0.113."+strconv.Itoa(index) || target.Port != 8443 {
			t.Errorf("inline target[%d] = %#v, want 203.0.113.%d:8443", index, target, index)
		}
	}
}

func TestParseCustomIPTargetsSupportsIPv6CIDRAndRejectsMalformedIPv4Template(t *testing.T) {
	v6Targets, err := ParseCustomIPTargets("2001:db8::/126", 8443, 4, 4)
	if err != nil {
		t.Fatalf("parse IPv6 CIDR: %v", err)
	}
	if len(v6Targets) != 4 {
		t.Fatalf("IPv6 CIDR produced %d targets, want 4", len(v6Targets))
	}
	for _, target := range v6Targets {
		if target.Port != 8443 || net.ParseIP(target.IP) == nil || !strings.Contains(target.IP, ":") {
			t.Errorf("unexpected IPv6 target: %#v", target)
		}
	}

	if _, err := ParseCustomIPTargets("123.x.22.11.11", 443, 256, 64); err == nil || !strings.Contains(err.Error(), "恰好四个段") {
		t.Fatalf("malformed five-octet wildcard error = %v, want four-octet validation", err)
	}
}
