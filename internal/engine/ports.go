package engine

import "fmt"

// Cloudflare's published proxy ports are split by the protocol Cloudflare
// expects on the proxied connection. Users may add additional HTTPS ports for
// third-party reverse proxies; those custom ports are TLS-probed by default.
var (
	cloudflareHTTPPorts  = []int{80, 8080, 8880, 2052, 2082, 2086, 2095}
	cloudflareHTTPSPorts = []int{443, 2053, 2083, 2087, 2096, 8443}
)

// DefaultCloudflarePorts returns the default HTTPS port used for IPs without
// an explicit port in the GUI.
func DefaultCloudflarePorts() []int {
	return []int{443}
}

// CloudflareHTTPPorts returns a copy of Cloudflare's supported HTTP ports.
func CloudflareHTTPPorts() []int {
	return append([]int(nil), cloudflareHTTPPorts...)
}

// CloudflareHTTPSPorts returns a copy of Cloudflare's supported HTTPS ports.
func CloudflareHTTPSPorts() []int {
	return append([]int(nil), cloudflareHTTPSPorts...)
}

// NormalizeDefaultPorts drops out-of-range values and duplicates while
// preserving the user's selection order. Custom ports are valid defaults too.
func NormalizeDefaultPorts(ports []int) []int {
	if len(ports) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(ports))
	result := make([]int, 0, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 {
			continue
		}
		if _, ok := seen[port]; ok {
			continue
		}
		seen[port] = struct{}{}
		result = append(result, port)
	}
	return result
}

// NormalizeCloudflarePorts is kept as a compatibility alias for callers from
// older integrations. Default-port selections now also support custom ports.
func NormalizeCloudflarePorts(ports []int) []int {
	return NormalizeDefaultPorts(ports)
}

// IncludeCustomHTTPSPorts merges custom HTTPS ports into the selected fallback
// port list without reordering existing selections or introducing duplicates.
func IncludeCustomHTTPSPorts(defaultPorts, customHTTPSPorts []int) []int {
	ports := NormalizeDefaultPorts(defaultPorts)
	seen := make(map[int]struct{}, len(ports)+len(customHTTPSPorts))
	for _, port := range ports {
		seen[port] = struct{}{}
	}
	for _, port := range NormalizeCustomHTTPSPorts(customHTTPSPorts) {
		if _, exists := seen[port]; exists {
			continue
		}
		seen[port] = struct{}{}
		ports = append(ports, port)
	}
	return ports
}

// NormalizeCustomHTTPSPorts returns valid custom HTTPS ports only. Published
// Cloudflare ports are already represented by the built-in HTTP/HTTPS groups.
func NormalizeCustomHTTPSPorts(ports []int) []int {
	if len(ports) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(ports))
	result := make([]int, 0, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 || IsCloudflareHTTPPort(port) || IsCloudflareHTTPSPort(port) {
			continue
		}
		if _, exists := seen[port]; exists {
			continue
		}
		seen[port] = struct{}{}
		result = append(result, port)
	}
	return result
}

// ExpandPortRange returns every port in an inclusive range. A zero/zero range
// is treated as disabled; partially specified or out-of-range values fail.
func ExpandPortRange(start, end int) ([]int, error) {
	if start == 0 && end == 0 {
		return nil, nil
	}
	if start < 1 || start > 65535 || end < 1 || end > 65535 || start > end {
		return nil, fmt.Errorf("自定义端口范围必须满足 1 ≤ 起始端口 ≤ 结束端口 ≤ 65535")
	}
	ports := make([]int, end-start+1)
	for i := range ports {
		ports[i] = start + i
	}
	return ports, nil
}

// IsCloudflareHTTPPort reports whether the port is one of Cloudflare's
// published HTTP proxy ports.
func IsCloudflareHTTPPort(port int) bool {
	for _, supported := range cloudflareHTTPPorts {
		if port == supported {
			return true
		}
	}
	return false
}

// IsCloudflareHTTPSPort reports whether the port is one of Cloudflare's
// published HTTPS proxy ports.
func IsCloudflareHTTPSPort(port int) bool {
	for _, supported := range cloudflareHTTPSPorts {
		if port == supported {
			return true
		}
	}
	return false
}

// defaultPorts returns the configured GUI multi-port selection. Custom HTTPS
// ports are automatically included so every portless address expands to them.
// CLI callers continue to use DefaultPort when DefaultPorts is empty.
func defaultPorts(opts Options) []int {
	ports := NormalizeDefaultPorts(opts.DefaultPorts)
	if len(ports) == 0 && opts.DefaultPort > 0 {
		ports = []int{opts.DefaultPort}
	}
	if len(ports) == 0 {
		ports = []int{443}
	}
	return IncludeCustomHTTPSPorts(ports, opts.CustomHTTPSPorts)
}

// useTLSForPort uses TLS for every non-Cloudflare-HTTP port when TLS probing
// is enabled. User-defined ports are treated as HTTPS by default; HTTP-only
// endpoints can still be supplied through the explicit HTTP input modes.
func useTLSForPort(enabled bool, port int) bool {
	return enabled && !IsCloudflareHTTPPort(port)
}
