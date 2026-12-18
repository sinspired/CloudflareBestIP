package engine

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseRIPEstatAnnouncedPrefixesFiltersAndDeduplicates(t *testing.T) {
	body := `{"status":"ok","data":{"prefixes":[` +
		`{"prefix":"1.1.1.0/24"},` +
		`{"prefix":"1.1.1.0/24"},` +
		`{"prefix":"2606:4700::/48"},` +
		`{"prefix":"100.64.0.0/10"},` +
		`{"prefix":"198.18.0.0/15"},` +
		`{"prefix":"192.0.2.0/24"},` +
		`{"prefix":"2001:db8::/32"},` +
		`{"prefix":"10.0.0.0/8"},` +
		`{"prefix":"0.0.0.0/0"},` +
		`{"prefix":"not-a-prefix"}]}}`

	got, err := parseRIPEstatAnnouncedPrefixes([]byte(body), "AS58807")
	if err != nil {
		t.Fatalf("parseRIPEstatAnnouncedPrefixes() error = %v", err)
	}
	want := []string{"1.1.1.0/24", "2606:4700::/48"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("prefixes = %v, want %v", got, want)
	}
}

func TestParseRIPEstatAnnouncedPrefixesRejectsBadStatusAndEmptyResults(t *testing.T) {
	for _, body := range []string{
		`{"status":"error","data":{"prefixes":[]}}`,
		`{"status":"ok","data":{"prefixes":[{"prefix":"100.64.0.0/10"}]}}`,
	} {
		if _, err := parseRIPEstatAnnouncedPrefixes([]byte(body), "AS58807"); err == nil {
			t.Fatalf("expected invalid RIPEstat response to fail: %s", body)
		}
	}
}

func TestCandidateASNPrefixLongestMatchAndConflict(t *testing.T) {
	previous := candidateASNPrefixIndex
	candidateASNPrefixIndex = make(map[netip.Prefix]candidateASNInfo)
	t.Cleanup(func() { candidateASNPrefixIndex = previous })

	dir := t.TempDir()
	broad := filepath.Join(dir, "broad.txt")
	narrow := filepath.Join(dir, "narrow.txt")
	conflict := filepath.Join(dir, "conflict.txt")
	if err := os.WriteFile(broad, []byte("1.1.1.0/24\n2.2.2.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(narrow, []byte("1.1.1.0/25\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conflict, []byte("2.2.2.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := rememberCandidateASNPrefixes(broad, "AS58807", "CMIN2"); err != nil {
		t.Fatal(err)
	}
	if err := rememberCandidateASNPrefixes(narrow, "AS4809", "CN2"); err != nil {
		t.Fatal(err)
	}
	if err := rememberCandidateASNPrefixes(conflict, "AS9929", "CUII"); err != nil {
		t.Fatal(err)
	}

	if got, ok := matchCandidateASNPrefix("1.1.1.20"); !ok || got.ASN != "AS4809" {
		t.Fatalf("longest-prefix match = (%+v, %v), want AS4809", got, ok)
	}
	if got, ok := matchCandidateASNPrefix("1.1.1.200"); !ok || got.ASN != "AS58807" {
		t.Fatalf("broad-prefix match = (%+v, %v), want AS58807", got, ok)
	}
	if got, ok := matchCandidateASNPrefix("2.2.2.20"); ok || got.ASN != "" {
		t.Fatalf("overlapping-origin prefix = (%+v, %v), want ambiguous/no tag", got, ok)
	}
}

func TestRememberCandidateASNPrefixesRejectsFilesWithoutUsableCIDR(t *testing.T) {
	previous := candidateASNPrefixIndex
	candidateASNPrefixIndex = make(map[netip.Prefix]candidateASNInfo)
	t.Cleanup(func() { candidateASNPrefixIndex = previous })

	fileName := filepath.Join(t.TempDir(), "invalid-prefixes.txt")
	if err := os.WriteFile(fileName, []byte("not-a-cidr\n10.0.0.0/8\n192.0.2.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := rememberCandidateASNPrefixes(fileName, "AS58807", "CMIN2"); err == nil {
		t.Fatal("expected a cache without globally scannable CIDRs to fail")
	}
}

func TestRememberCandidateASNDoesNotMislabelDuplicateIPFromDifferentSources(t *testing.T) {
	previous := candidateASNByIP
	candidateASNByIP = make(map[string]candidateASNInfo)
	t.Cleanup(func() { candidateASNByIP = previous })

	job := []probeJob{{IPPort: IPPort{IP: "1.1.1.1", Port: 443}}}
	rememberCandidateASN(job, "AS58807", "CMIN2", "source one")
	rememberCandidateASN(job, "AS4809", "CN2", "source two")
	if got := candidateASNByIP["1.1.1.1"]; got.ASN != "" || !strings.Contains(got.Source, "不自动标注") {
		t.Fatalf("duplicate ASN candidate was not made ambiguous: %+v", got)
	}
}

func TestParseRouteViewsASNPrefixesFiltersAndDeduplicates(t *testing.T) {
	body := `[
		"1.1.1.0/24",
		"1.1.1.0/24",
		"2606:4700::/48",
		"100.64.0.0/10",
		"198.51.100.0/24",
		"10.0.0.0/8",
		"not-a-prefix"
	]`
	got, err := parseRouteViewsASNPrefixes([]byte(body), "AS58807")
	if err != nil {
		t.Fatalf("parseRouteViewsASNPrefixes() error = %v", err)
	}
	want := []string{"1.1.1.0/24", "2606:4700::/48"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("prefixes = %v, want %v", got, want)
	}
}

func TestParseRouteViewsASNPrefixesRejectsInvalidASNAndEmptyResults(t *testing.T) {
	if _, err := parseRouteViewsASNPrefixes([]byte(`["1.1.1.0/24"]`), "58807"); err == nil {
		t.Fatal("expected invalid ASN to fail")
	}
	if _, err := parseRouteViewsASNPrefixes([]byte(`["100.64.0.0/10","not-a-prefix"]`), "AS58807"); err == nil {
		t.Fatal("expected empty usable prefix set to fail")
	}
}

func TestFeatureLineForASN(t *testing.T) {
	tests := []struct {
		name string
		asn  string
		want string
	}{
		{name: "CN2 ASN does not imply product tier", asn: "AS4809 China Telecom", want: "CN2（AS4809）"},
		{name: "CUG", asn: "AS10099 China Unicom Global", want: "CUG"},
		{name: "CMI", asn: "AS58453 China Mobile International", want: "CMI"},
		{name: "CMIN2", asn: `"AS58807 China Mobile International"`, want: "CMIN2"},
		{name: "CTGNet", asn: "AS23764 China Telecom Global", want: "CTGNet"},
		{name: "Shanghai Telecom is not CN2", asn: "AS4812", want: "上海电信网络"},
		{name: "CERNET", asn: "AS4538", want: "CERNET"},
		{name: "CSTNET", asn: "AS7497 China Science and Technology Network", want: "CSTNET"},
		{name: "unknown", asn: "AS1002 Bytefilter LLC", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := featureLineForASN(tt.asn); got != tt.want {
				t.Fatalf("featureLineForASN(%q) = %q, want %q", tt.asn, got, tt.want)
			}
		})
	}
}

func TestFeatureLineASNsHaveIndependentCIDRSources(t *testing.T) {
	for asn, line := range featureLines {
		found := false
		for _, library := range ipLibs {
			if library.IPVerseASN == asn && library.BGPASN == asn && library.Format == "CIDR" {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("feature line %s (%s) has no dedicated CIDR source", asn, line.Line)
		}
	}
}

func TestReconcileCandidateASNRequiresEvidenceAgreement(t *testing.T) {
	provider := candidateASNInfo{ASN: "AS58807", Source: "TG CSV ingress asn"}
	bgp := candidateASNInfo{ASN: "AS58807", Source: "local BGP prefix"}
	got, ok, conflict := reconcileCandidateASN(candidateASNInfo{}, provider, bgp)
	if !ok || conflict || got.ASN != "AS58807" {
		t.Fatalf("matching evidence reconciliation = %#v, ok=%v conflict=%v", got, ok, conflict)
	}
	if !strings.Contains(got.Source, "TG CSV ingress asn") || !strings.Contains(got.Source, "local BGP prefix") {
		t.Fatalf("matching evidence sources were not preserved: %q", got.Source)
	}

	conflicting := candidateASNInfo{ASN: "AS4809", Source: "external IP intelligence"}
	got, ok, conflict = reconcileCandidateASN(conflicting, provider, bgp)
	if ok || !conflict || got.ASN != "" || got.Org != "多源 ASN 冲突" {
		t.Fatalf("conflicting evidence must not choose one ASN: %#v, ok=%v conflict=%v", got, ok, conflict)
	}
	if !strings.Contains(got.Source, "AS4809") || !strings.Contains(got.Source, "AS58807") {
		t.Fatalf("conflict diagnostic does not identify both claims: %q", got.Source)
	}

	ambiguous := candidateASNInfo{Org: "多起源前缀", Source: "RIPEstat 多 ASN 重叠；不自动标注"}
	got, ok, conflict = reconcileCandidateASN(candidateASNInfo{}, provider, ambiguous)
	if ok || !conflict || got.ASN != "" {
		t.Fatalf("ambiguous BGP evidence must not be overridden by a single upstream claim: %#v, ok=%v conflict=%v", got, ok, conflict)
	}
}

func TestCountScannableASNPrefixesFiltersInvalidAndSpecialRanges(t *testing.T) {
	fileName := filepath.Join(t.TempDir(), "asn-prefixes.txt")
	body := strings.Join([]string{
		"45.67.88.0/23",  // public announced prefix
		"10.0.0.0/8",     // private
		"192.0.2.0/24",   // documentation range
		"not-a-cidr",     // malformed
		"2606:4700::/48", // public IPv6 announced prefix
	}, "\n")
	if err := os.WriteFile(fileName, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	count, err := countScannableASNPrefixes(fileName)
	if err != nil {
		t.Fatalf("countScannableASNPrefixes() error = %v", err)
	}
	if count != 2 {
		t.Fatalf("count = %d, want 2", count)
	}
}

func TestCountScannableASNPrefixesRejectsEmptyUsableFile(t *testing.T) {
	fileName := filepath.Join(t.TempDir(), "empty-asn-prefixes.txt")
	if err := os.WriteFile(fileName, []byte("not-a-cidr\n10.0.0.0/8\n192.0.2.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := countScannableASNPrefixes(fileName); err == nil {
		t.Fatal("expected no usable public prefixes to be rejected")
	}
}
