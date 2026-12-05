package data

import "embed"

//go:embed cloudflare_cdn_ipv4.txt cloudflare_cdn_ipv6.txt
var CloudflareCDN embed.FS
