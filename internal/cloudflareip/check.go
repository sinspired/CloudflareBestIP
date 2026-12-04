// Package cloudflareip classifies IP addresses against Cloudflare's official
// CDN ranges bundled by github.com/sinspired/checkip.
package cloudflareip

import (
	"log/slog"
	"net/netip"
	"strings"
	"sync"

	"github.com/sinspired/checkip/pkg/ipinfo"
)

var (
	clientOnce sync.Once
	client     *ipinfo.Client
	clientErr  error
)

func getClient() (*ipinfo.Client, error) {
	clientOnce.Do(func() {
		// Only the embedded CDN CIDR database is needed. Sentinel entries keep
		// New from restoring the default remote API lists.
		client, clientErr = ipinfo.New(
			ipinfo.WithIPAPIs("disabled"),
			ipinfo.WithGeoAPIs("disabled"),
		)
		if clientErr != nil {
			slog.Warn("初始化 Cloudflare 官方 IP 判断失败", "error", clientErr)
		}
	})
	return client, clientErr
}

// Check reports whether ip can be classified and whether it belongs to an
// official Cloudflare CDN range. It never treats malformed input or an
// initialization failure as a non-Cloudflare address.
func Check(ip string) (known, official bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false, false
	}
	return CheckAddr(addr)
}

// CheckAddr is the netip form of Check.
func CheckAddr(addr netip.Addr) (known, official bool) {
	if !addr.IsValid() {
		return false, false
	}
	addr = addr.Unmap()
	c, err := getClient()
	if err != nil || c == nil {
		return false, false
	}
	info := &ipinfo.IPData{}
	if addr.Is4() {
		info.IPv4 = addr.String()
	} else {
		info.IPv6 = addr.String()
	}
	return true, c.CheckCDN(info)
}
