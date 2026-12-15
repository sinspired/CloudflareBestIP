// Package cloudflareip classifies IP addresses using Cloudflare's published
// CDN/proxy prefixes. ASN ownership is separate metadata and is not enough to
// classify an address as an official Cloudflare CDN IP.
package cloudflareip

import (
	"bufio"
	"fmt"
	"net/netip"
	"strings"

	"github.com/sinspired/CloudflareBestIP/internal/data"
)

const (
	ipv4File = "cloudflare_cdn_ipv4.txt"
	ipv6File = "cloudflare_cdn_ipv6.txt"
)

type prefixIndex struct {
	ipv4 [33]map[netip.Addr]struct{}
	ipv6 [129]map[netip.Addr]struct{}
}

var cloudflareRanges = loadCloudflareRanges()

func loadCloudflareRanges() prefixIndex {
	var index prefixIndex
	load := func(name string, ipv4 bool) {
		file, err := data.CloudflareCDN.Open(name)
		if err != nil {
			panic(err)
		}
		defer file.Close()

		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 4096), 1024*1024)
		for lineNo := 1; scanner.Scan(); lineNo++ {
			rawLine := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
			// The embedded files append IPinfo company-API prefixes after this
			// marker. They are useful for metadata, but are not Cloudflare's
			// published CDN ranges and must never authorize EdgeTunnel rewrites.
			if strings.Contains(strings.ToLower(rawLine), "ip-company api") {
				break
			}
			line, _, _ := strings.Cut(rawLine, "#")
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}

			prefix, err := parsePrefix(line)
			if err != nil {
				panic(fmt.Errorf("%s:%d: %w", name, lineNo, err))
			}
			if prefix.Addr().Is4() != ipv4 {
				panic(fmt.Errorf("%s:%d: address family mismatch: %s", name, lineNo, prefix))
			}
			prefix = prefix.Masked()
			bits := prefix.Bits()
			if ipv4 {
				if index.ipv4[bits] == nil {
					index.ipv4[bits] = make(map[netip.Addr]struct{})
				}
				index.ipv4[bits][prefix.Addr()] = struct{}{}
			} else {
				if index.ipv6[bits] == nil {
					index.ipv6[bits] = make(map[netip.Addr]struct{})
				}
				index.ipv6[bits][prefix.Addr()] = struct{}{}
			}
		}
		if err := scanner.Err(); err != nil {
			panic(fmt.Errorf("read %s: %w", name, err))
		}
	}

	load(ipv4File, true)
	load(ipv6File, false)
	return index
}

func parsePrefix(value string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Masked(), nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	if addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("zone identifiers are not allowed: %s", value)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// Check reports whether ip is valid and whether it belongs to Cloudflare's
// published CDN/proxy prefixes. Cloudflare ASN ownership alone is not treated
// as an official CDN address. A valid IP outside those prefixes is known but
// not matched; malformed input remains unknown.
func Check(ip string) (known, cloudflare bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false, false
	}
	return CheckAddr(addr)
}

// CheckAddr is the netip form of Check.
func CheckAddr(addr netip.Addr) (known, cloudflare bool) {
	if !addr.IsValid() {
		return false, false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		for bits, entries := range cloudflareRanges.ipv4 {
			if entries == nil {
				continue
			}
			if _, ok := entries[netip.PrefixFrom(addr, bits).Masked().Addr()]; ok {
				return true, true
			}
		}
		return true, false
	}
	for bits, entries := range cloudflareRanges.ipv6 {
		if entries == nil {
			continue
		}
		if _, ok := entries[netip.PrefixFrom(addr, bits).Masked().Addr()]; ok {
			return true, true
		}
	}
	return true, false
}
