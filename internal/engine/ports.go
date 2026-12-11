package engine

// Cloudflare proxy ports are split by the protocol Cloudflare expects on the
// proxied connection. Keep this list aligned with Cloudflare's published
// Network ports documentation.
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

// NormalizeCloudflarePorts drops unsupported values and duplicate ports while
// preserving the user's selection order.
func NormalizeCloudflarePorts(ports []int) []int {
	if len(ports) == 0 {
		return nil
	}
	allowed := make(map[int]struct{}, len(cloudflareHTTPPorts)+len(cloudflareHTTPSPorts))
	for _, port := range cloudflareHTTPPorts {
		allowed[port] = struct{}{}
	}
	for _, port := range cloudflareHTTPSPorts {
		allowed[port] = struct{}{}
	}
	seen := make(map[int]struct{}, len(ports))
	result := make([]int, 0, len(ports))
	for _, port := range ports {
		if _, ok := allowed[port]; !ok {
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

// defaultPorts returns the configured GUI multi-port selection. CLI callers
// continue to use DefaultPort when DefaultPorts is empty.
func defaultPorts(opts Options) []int {
	if len(opts.DefaultPorts) > 0 {
		return NormalizeCloudflarePorts(opts.DefaultPorts)
	}
	if opts.DefaultPort > 0 {
		return []int{opts.DefaultPort}
	}
	return []int{443}
}

func useTLSForPort(enabled bool, port int) bool {
	return enabled && !IsCloudflareHTTPPort(port)
}
