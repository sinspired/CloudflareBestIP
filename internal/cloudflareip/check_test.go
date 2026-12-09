package cloudflareip

import (
	"net/netip"
	"testing"
)

func TestCheckEmbeddedCloudflareRanges(t *testing.T) {
	tests := []struct {
		name  string
		ip    string
		known bool
		match bool
	}{
		{name: "official ipv4", ip: "172.64.41.44", known: true, match: true},
		{name: "official ipv4 104.24", ip: "104.24.12.1", known: true, match: true},
		{name: "Cloudflare ASN address outside published CDN ranges", ip: "104.28.12.1", known: true},
		{name: "Cloudflare registered ASN but not official CDN range", ip: "150.230.63.93", known: true},
		{name: "Cloudflare DNS IPv4 outside CDN ranges", ip: "1.0.0.1", known: true},
		{name: "Cloudflare DNS IPv4 second address outside CDN ranges", ip: "1.1.1.1", known: true},
		{name: "official ipv6", ip: "2a06:98c0:3600::103", known: true, match: true},
		{name: "Cloudflare ASN IPv6 outside published CDN ranges", ip: "2001:868:100:5300::1", known: true},
		{name: "Cloudflare ASN IPv6 second address outside published CDN ranges", ip: "2600:cc0a:c003::1", known: true},
		{name: "non cloudflare ipv4", ip: "23.141.4.185", known: true},
		{name: "outside adjacent ipv4", ip: "172.72.0.1", known: true},
		{name: "outside adjacent ipv6", ip: "2a06:98c8::1", known: true},
		{name: "private address", ip: "192.168.1.1", known: true},
		{name: "invalid", ip: "not-an-ip"},
		{name: "empty", ip: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			known, match := Check(tt.ip)
			if known != tt.known || match != tt.match {
				t.Fatalf("Check(%q) = (%v, %v), want (%v, %v)", tt.ip, known, match, tt.known, tt.match)
			}
		})
	}
}

func TestCheckAddrMappedIPv4(t *testing.T) {
	known, match := CheckAddr(netip.MustParseAddr("::ffff:172.64.41.44"))
	if !known || !match {
		t.Fatalf("CheckAddr(mapped IPv4) = (%v, %v), want (true, true)", known, match)
	}
}

func TestCheckAddrInvalid(t *testing.T) {
	known, match := CheckAddr(netip.Addr{})
	if known || match {
		t.Fatalf("CheckAddr(invalid) = (%v, %v), want (false, false)", known, match)
	}
}

func TestParsePrefixAcceptsHostAddress(t *testing.T) {
	prefix, err := parsePrefix("193.136.250.200")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := prefix.String(), "193.136.250.200/32"; got != want {
		t.Fatalf("parsePrefix() = %q, want %q", got, want)
	}
}
