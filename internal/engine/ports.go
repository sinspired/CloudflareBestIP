package engine

// Cloudflare's published proxy ports are split by the protocol Cloudflare
// expects on the proxied connection. Users may add additional HTTP ports for
// third-party reverse proxies; those custom ports are tracked separately.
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

// IncludeCustomHTTPPorts merges custom HTTP ports into the selected fallback
// port list without reordering existing selections or introducing duplicates.
func IncludeCustomHTTPPorts(defaultPorts, customHTTPPorts []int) []int {
	ports := NormalizeDefaultPorts(defaultPorts)
	seen := make(map[int]struct{}, len(ports)+len(customHTTPPorts))
	for _, port := range ports {
		seen[port] = struct{}{}
	}
	for _, port := range NormalizeCustomHTTPPorts(customHTTPPorts) {
		if _, exists := seen[port]; exists {
			continue
		}
		seen[port] = struct{}{}
		ports = append(ports, port)
	}
	return ports
}

// NormalizeCustomHTTPPorts returns valid custom HTTP ports only. Published
// Cloudflare ports are already represented by the built-in HTTP/HTTPS groups.
func NormalizeCustomHTTPPorts(ports []int) []int {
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

func isCustomHTTPPort(port int, customHTTPPorts []int) bool {
	for _, custom := range customHTTPPorts {
		if custom == port {
			return true
		}
	}
	return false
}

// defaultPorts returns the configured GUI multi-port selection. Custom HTTP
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
	return IncludeCustomHTTPPorts(ports, opts.CustomHTTPPorts)
}

func useTLSForPort(enabled bool, port int, customHTTPPortSets ...[]int) bool {
	if !enabled || IsCloudflareHTTPPort(port) {
		return false
	}
	for _, customHTTPPorts := range customHTTPPortSets {
		if isCustomHTTPPort(port, customHTTPPorts) {
			return false
		}
	}
	return true
}
