// SPDX-License-Identifier: GPL-3.0-only
package edgetunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultIPv4ProbeHost  = "ipv4.090227.xyz"
	DefaultIPv6ProbeHost  = "ipv6.090227.xyz"
	defaultProbeTimeout   = 10 * time.Second
	defaultProbeReadLimit = 64 * 1024
	defaultProbeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

// ProxyIPProbeResult describes one protocol-family probe. A successful result
// means the candidate completed TCP + TLS + HTTP and returned a valid exit IP.
type ProxyIPProbeResult struct {
	Family       string        `json:"family"`
	OK           bool          `json:"ok"`
	ConnectTime  time.Duration `json:"connect_time"`
	TLSHandshake time.Duration `json:"tls_handshake_time"`
	HTTPTime     time.Duration `json:"http_time"`
	StatusCode   int           `json:"status_code,omitempty"`
	ExitIP       string        `json:"exit_ip,omitempty"`
	ExitIPType   string        `json:"exit_ip_type,omitempty"`
	ExitCountry  string        `json:"exit_country,omitempty"`
	ExitCity     string        `json:"exit_city,omitempty"`
	ExitASN      string        `json:"exit_asn,omitempty"`
	ExitOrg      string        `json:"exit_org,omitempty"`
	ExitColo     string        `json:"exit_colo,omitempty"`
	Error        string        `json:"error,omitempty"`
}

// LocalProxyIPResult is the native Go equivalent of the useful /check fields.
// CheckerRegion is intentionally empty: a local probe is not running in a
// Cloudflare Worker colo.
type LocalProxyIPResult struct {
	Candidate     string                        `json:"candidate"`
	Success       bool                          `json:"success"`
	ProxyIP       string                        `json:"proxyIP"`
	PortRemote    int                           `json:"portRemote"`
	InferredStack string                        `json:"inferred_stack"`
	SupportsIPv4  bool                          `json:"supports_ipv4"`
	SupportsIPv6  bool                          `json:"supports_ipv6"`
	DualStack     bool                          `json:"dual_stack"`
	ResponseTime  time.Duration                 `json:"response_time"`
	CheckedAt     time.Time                     `json:"checked_at"`
	ProbeResults  map[string]ProxyIPProbeResult `json:"probe_results"`
}

type ProxyIPProbeConfig struct {
	IPv4ProbeHost string
	IPv6ProbeHost string
	Timeout       time.Duration
	ReadLimit     int64
	Dialer        *net.Dialer
}

func (c ProxyIPProbeConfig) normalized() ProxyIPProbeConfig {
	if c.IPv4ProbeHost == "" {
		c.IPv4ProbeHost = DefaultIPv4ProbeHost
	}
	if c.IPv6ProbeHost == "" {
		c.IPv6ProbeHost = DefaultIPv6ProbeHost
	}
	if c.Timeout <= 0 {
		c.Timeout = defaultProbeTimeout
	}
	if c.ReadLimit <= 0 {
		c.ReadLimit = defaultProbeReadLimit
	}
	if c.Dialer == nil {
		c.Dialer = &net.Dialer{Timeout: c.Timeout, KeepAlive: 0}
	}
	return c
}

// CheckProxyIP performs the same essential test as CF-Workers-CheckProxyIP:
// connect to the candidate, TLS handshake with each probe hostname as SNI,
// then GET / and parse the returned exit-IP JSON. It is a local-network probe,
// not a Cloudflare-colo probe.
func CheckProxyIP(ctx context.Context, candidate string, config ProxyIPProbeConfig) (LocalProxyIPResult, error) {
	endpoint, err := normalizeProbeCandidate(candidate)
	if err != nil {
		return LocalProxyIPResult{}, err
	}
	config = config.normalized()
	host, port, _ := net.SplitHostPort(endpoint)
	result := LocalProxyIPResult{
		Candidate: candidate, ProxyIP: host,
		PortRemote: mustPort(port), CheckedAt: time.Now().UTC(),
		ProbeResults: make(map[string]ProxyIPProbeResult, 2),
	}

	probes := []struct{ key, host, family string }{
		{"ipv4", config.IPv4ProbeHost, "ipv4"},
		{"ipv6", config.IPv6ProbeHost, "ipv6"},
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, probe := range probes {
		probe := probe
		wg.Add(1)
		go func() {
			defer wg.Done()
			probeResult := runProxyIPProbe(ctx, endpoint, probe.host, probe.family, config)
			mu.Lock()
			result.ProbeResults[probe.key] = probeResult
			mu.Unlock()
		}()
	}
	wg.Wait()

	v4, v6 := result.ProbeResults["ipv4"], result.ProbeResults["ipv6"]
	result.SupportsIPv4 = v4.OK && v4.ExitIPType == "ipv4"
	result.SupportsIPv6 = v6.OK && v6.ExitIPType == "ipv6"
	result.DualStack = result.SupportsIPv4 && result.SupportsIPv6
	switch {
	case result.DualStack:
		result.InferredStack = "dual_stack"
	case result.SupportsIPv4:
		result.InferredStack = "ipv4_only"
	case result.SupportsIPv6:
		result.InferredStack = "ipv6_only"
	default:
		result.InferredStack = "unknown"
	}
	result.Success = v4.OK || v6.OK
	// Match the Worker metric: average only successful family probes. A timed-out
	// second family must not inflate the displayed latency of a usable relay.
	var successfulConnectTime time.Duration
	var successfulProbes int
	for _, probe := range []ProxyIPProbeResult{v4, v6} {
		if probe.OK && probe.ConnectTime > 0 {
			successfulConnectTime += probe.ConnectTime
			successfulProbes++
		}
	}
	if successfulProbes > 0 {
		result.ResponseTime = successfulConnectTime / time.Duration(successfulProbes)
	}
	if !result.Success {
		return result, fmt.Errorf("ProxyIP %s failed both exit probes: IPv4: %s; IPv6: %s", endpoint, v4.Error, v6.Error)
	}
	return result, nil
}

func runProxyIPProbe(ctx context.Context, endpoint, probeHost, family string, config ProxyIPProbeConfig) ProxyIPProbeResult {
	result := ProxyIPProbeResult{Family: family}
	dialCtx, cancelDial := context.WithTimeout(ctx, config.Timeout)
	started := time.Now()
	conn, err := config.Dialer.DialContext(dialCtx, "tcp", endpoint)
	cancelDial()
	result.ConnectTime = time.Since(started)
	if err != nil {
		result.Error = "tcp connect: " + err.Error()
		return result
	}
	defer conn.Close()

	// Match the Worker: give TCP connect, TLS handshake, and HTTP response
	// independent budgets instead of sharing one end-to-end deadline.
	tlsCtx, cancelTLS := context.WithTimeout(ctx, config.Timeout)
	defer cancelTLS()
	_ = conn.SetDeadline(time.Now().Add(config.Timeout))

	// The upstream Worker intentionally ignores chain/date validation but
	// checks the leaf certificate hostname. Reproduce that policy explicitly.
	started = time.Now()
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         probeHost,
		InsecureSkipVerify: true, //nolint:gosec -- VerifyHostname below is intentional.
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(tlsCtx); err != nil {
		result.TLSHandshake = time.Since(started)
		result.Error = "tls handshake: " + err.Error()
		return result
	}
	result.TLSHandshake = time.Since(started)
	if state := tlsConn.ConnectionState(); len(state.PeerCertificates) > 0 {
		if err := state.PeerCertificates[0].VerifyHostname(probeHost); err != nil {
			result.Error = "tls certificate hostname mismatch: " + err.Error()
			return result
		}
	}

	httpCtx, cancelHTTP := context.WithTimeout(ctx, config.Timeout)
	defer cancelHTTP()
	_ = conn.SetDeadline(time.Now().Add(config.Timeout))
	started = time.Now()
	request, _ := http.NewRequestWithContext(httpCtx, http.MethodGet, "https://"+probeHost+"/", nil)
	request.Header.Set("Host", probeHost)
	request.Header.Set("Accept", "application/json, text/plain, */*")
	request.Header.Set("Accept-Language", "en-US,en;q=0.9")
	request.Header.Set("User-Agent", defaultProbeUserAgent)
	request.Header.Set("Accept-Encoding", "identity")
	request.Close = true
	if err := request.Write(tlsConn); err != nil {
		result.HTTPTime = time.Since(started)
		result.Error = "http write: " + err.Error()
		return result
	}
	response, err := http.ReadResponse(bufio.NewReader(io.LimitReader(tlsConn, config.ReadLimit)), request)
	result.HTTPTime = time.Since(started)
	if err != nil {
		result.Error = "http read: " + err.Error()
		return result
	}
	defer response.Body.Close()
	result.StatusCode = response.StatusCode
	if response.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("unexpected HTTP status %d", response.StatusCode)
		return result
	}
	var payload struct {
		IP             string          `json:"ip"`
		IPAddress      string          `json:"ipAddress"`
		IPType         string          `json:"ipType"`
		Country        string          `json:"country"`
		City           string          `json:"city"`
		ASN            json.RawMessage `json:"asn"`
		ASOrganization string          `json:"asOrganization"`
		Colo           string          `json:"colo"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, config.ReadLimit)).Decode(&payload); err != nil {
		result.Error = "decode probe JSON: " + err.Error()
		return result
	}
	exitIP := strings.TrimSpace(payload.IP)
	if exitIP == "" {
		exitIP = strings.TrimSpace(payload.IPAddress)
	}
	parsed, valid := parseGloballyRoutableProbeIP(exitIP)
	if !valid {
		result.Error = "probe JSON missing a valid public exit IP"
		return result
	}
	result.ExitIP = parsed.String()
	if parsed.Is4() {
		result.ExitIPType = "ipv4"
	} else {
		result.ExitIPType = "ipv6"
	}
	result.ExitCountry, result.ExitCity = payload.Country, payload.City
	result.ExitASN = jsonScalarText(payload.ASN)
	result.ExitOrg, result.ExitColo = payload.ASOrganization, payload.Colo
	result.OK = true
	return result
}

// parseGloballyRoutableProbeIP mirrors the Worker's exit-IP validation. The
// family is inferred from the address itself rather than trusting an optional
// ipType field supplied by the probe endpoint.
var (
	probeIPv4ReservedPrefixes = mustProbePrefixes(
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	)
	probeIPv6ReservedPrefixes = mustProbePrefixes(
		"2001::/23", "2001:2::/48", "2001:10::/28", "2001:20::/28",
		"2001:db8::/32", "2002::/16", "3fff::/16",
	)
	probeIPv6GlobalPrefix = netip.MustParsePrefix("2000::/3")
)

func mustProbePrefixes(raw ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(raw))
	for _, value := range raw {
		prefixes = append(prefixes, netip.MustParsePrefix(value))
	}
	return prefixes
}

func parseGloballyRoutableProbeIP(value string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return netip.Addr{}, false
	}
	if addr.Is4() {
		for _, prefix := range probeIPv4ReservedPrefixes {
			if prefix.Contains(addr) {
				return netip.Addr{}, false
			}
		}
		return addr, true
	}
	if !probeIPv6GlobalPrefix.Contains(addr) {
		return netip.Addr{}, false
	}
	for _, prefix := range probeIPv6ReservedPrefixes {
		if prefix.Contains(addr) {
			return netip.Addr{}, false
		}
	}
	return addr, true
}

// jsonScalarText accepts API fields represented as either JSON strings or
// numbers. Probe providers have returned both forms for ASN over time.
func jsonScalarText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	text := strings.TrimSpace(string(raw))
	if text == "" || text == "null" {
		return ""
	}
	var value string
	if err := json.Unmarshal(raw, &value); err == nil {
		return strings.TrimSpace(value)
	}
	return strings.Trim(text, `"`)
}

func normalizeProbeCandidate(candidate string) (string, error) {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return "", errors.New("ProxyIP candidate is empty")
	}
	if addrPort, err := netip.ParseAddrPort(candidate); err == nil {
		if addrPort.Port() == 0 {
			return "", errors.New("ProxyIP port must be 1..65535")
		}
		return net.JoinHostPort(addrPort.Addr().String(), strconv.Itoa(int(addrPort.Port()))), nil
	}
	if addr, err := netip.ParseAddr(strings.Trim(candidate, "[]")); err == nil {
		return net.JoinHostPort(addr.String(), "443"), nil
	}
	host, port, err := net.SplitHostPort(candidate)
	if err != nil {
		if strings.Contains(candidate, ":") {
			return "", fmt.Errorf("invalid ProxyIP candidate %q: %w", candidate, err)
		}
		host, port = candidate, "443"
	}
	if host == "" || strings.ContainsAny(host, "/?#@ \t\r\n") {
		return "", errors.New("invalid ProxyIP hostname")
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return "", errors.New("ProxyIP port must be 1..65535")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(portNumber))), nil
}

func mustPort(value string) int { port, _ := strconv.Atoi(value); return port }

// ProxyIPResolver is the DNS subset used by ResolveProxyCandidates.
type ProxyIPResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// ResolveProxyCandidates mirrors upstream /resolve: direct IPs are retained;
// hostnames are expanded through TXT, A and AAAA records and deduplicated.
func ResolveProxyCandidates(ctx context.Context, input string, resolver ProxyIPResolver) ([]string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, errors.New("ProxyIP input is empty")
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	host, port, err := parseResolveTarget(input)
	if err != nil {
		return nil, err
	}
	if match := tpPortPattern.FindStringSubmatch(strings.ToLower(host)); len(match) == 2 {
		if p, parseErr := strconv.Atoi(match[1]); parseErr == nil && p > 0 && p <= 65535 {
			port = p
		}
	}
	if addr, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil {
		return []string{net.JoinHostPort(addr.String(), strconv.Itoa(port))}, nil
	}

	type txtAnswer struct {
		values []string
		err    error
	}
	type ipAnswer struct {
		values []net.IPAddr
		err    error
	}
	txtCh := make(chan txtAnswer, 1)
	ipCh := make(chan ipAnswer, 1)
	go func() { values, e := resolver.LookupTXT(ctx, host); txtCh <- txtAnswer{values, e} }()
	go func() { values, e := resolver.LookupIPAddr(ctx, host); ipCh <- ipAnswer{values, e} }()
	txtResult, ipResult := <-txtCh, <-ipCh
	seen := map[string]struct{}{}
	results := make([]string, 0, len(txtResult.values)+len(ipResult.values))
	add := func(candidate string) {
		candidate = strings.TrimSpace(strings.Trim(candidate, `"`))
		if candidate == "" {
			return
		}
		if _, ok := seen[candidate]; ok {
			return
		}
		seen[candidate] = struct{}{}
		results = append(results, candidate)
	}
	if txtResult.err == nil {
		for _, record := range txtResult.values {
			for _, part := range strings.Split(record, ",") {
				add(part)
			}
		}
	}
	if ipResult.err == nil {
		for _, ip := range ipResult.values {
			if v4 := ip.IP.To4(); v4 != nil {
				add(net.JoinHostPort(v4.String(), strconv.Itoa(port)))
			} else if v6 := ip.IP.To16(); v6 != nil {
				add(net.JoinHostPort(v6.String(), strconv.Itoa(port)))
			}
		}
	}
	valid := results[:0]
	canonicalSeen := map[string]struct{}{}
	for _, candidate := range results {
		canonical, err := normalizeProbeCandidate(candidate)
		if err != nil {
			continue
		}
		if _, ok := canonicalSeen[canonical]; ok {
			continue
		}
		canonicalSeen[canonical] = struct{}{}
		valid = append(valid, canonical)
	}
	results = valid
	if len(results) == 0 {
		return nil, fmt.Errorf("could not resolve ProxyIP domain %q", host)
	}
	return results, nil
}

var tpPortPattern = regexp.MustCompile(`\.tp([0-9]{1,5})\.`)

func parseResolveTarget(input string) (host string, port int, err error) {
	port = 443
	if strings.HasPrefix(input, "[") {
		end := strings.LastIndex(input, "]")
		if end < 0 {
			return "", 0, fmt.Errorf("invalid IPv6 target %q", input)
		}
		host = input[1:end]
		if len(input) > end+1 {
			if input[end+1] != ':' {
				return "", 0, fmt.Errorf("invalid target %q", input)
			}
			port, err = strconv.Atoi(input[end+2:])
		}
	} else if strings.Count(input, ":") == 1 {
		var p string
		host, p, _ = strings.Cut(input, ":")
		if p != "" {
			port, err = strconv.Atoi(p)
		}
	} else {
		host = input
	}
	if err != nil || port < 1 || port > 65535 || host == "" {
		return "", 0, fmt.Errorf("invalid ProxyIP target %q", input)
	}
	return host, port, nil
}
