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
	hops, reached, err := traceUDPHops(context.Background(), LineTraceOptions{MaxHops: 8, ProbeTimeout: time.Millisecond}, func(ttl int) error {
		sent = append(sent, ttl)
		return nil
	}, func(ttl int, _ time.Time) (LineTraceHop, bool, bool, error) {
		return LineTraceHop{TTL: ttl, IP: "64.83.27.142"}, ttl == 2, true, nil
	})
	if err != nil {
		t.Fatalf("traceUDPHops returned error: %v", err)
	}
	if !reached || len(hops) != 2 || len(sent) != 2 || sent[0] != 1 || sent[1] != 2 {
		t.Fatalf("trace did not stop at the destination: reached=%v hops=%v sent=%v", reached, hops, sent)
	}
}

func TestLineTraceASNIndexLoadsCacheAndUsesLongestPrefix(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"ip_AS58807_CMIN2_CIDR.txt": "45.67.88.0/23\n45.67.90.0/24\n2001:4860:1000::/48\n",
		"ip_AS4809_CN2_CIDR.txt":    "45.67.90.0/24\n45.67.90.8/32\n",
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
	if count != 4 {
		t.Fatalf("loaded unique prefix count = %d, want 4", count)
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
		{TTL: 2, ASN: "AS58807"},
		{TTL: 3, ASN: "AS58807"},
		{TTL: 4, ASN: "AS4809"},
	}}
	path, matched := extractRouteASNEvidence(trace, []string{"AS58807"})
	if strings.Join(path, ",") != "AS123,AS58807,AS4809" {
		t.Fatalf("path ASN sequence = %v", path)
	}
	if strings.Join(matched, ",") != "AS58807" {
		t.Fatalf("matched target ASNs = %v, want AS58807", matched)
	}
}
