// Package edgetunnel contains dependency-free helpers for EdgeTunnel
// subscriptions. It deliberately does not import Mihomo so the core app's
// current BSD-2-Clause license is not silently changed by a GPL dependency.
package edgetunnel

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Node is one supported proxy URI from an EdgeTunnel mixed subscription.
type Node struct {
	URI     string
	Name    string
	Scheme  string
	Server  string
	Port    int
	ProxyIP string
}

var supportedSchemes = map[string]struct{}{
	"vless":  {},
	"trojan": {},
	"ss":     {},
}

// MihomoSubscriptionURL changes an EdgeTunnel subscription URL to request
// Clash/Mihomo YAML. The Worker recognizes target=clash; b64/base64 must be
// removed because those flags force the Worker back to mixed URI output.
func MihomoSubscriptionURL(rawURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http") {
		return "", errors.New("subscription URL must use HTTP or HTTPS")
	}
	if u.Hostname() == "" {
		return "", errors.New("subscription URL has no host")
	}
	q := u.Query()
	q.Del("b64")
	q.Del("base64")
	q.Set("target", "clash")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// DecodeSubscription accepts a plain URI list or a Base64-wrapped list.
// EdgeTunnel may vary the wrapping according to target/UA/query parameters.
func DecodeSubscription(body []byte) (string, error) {
	text := strings.TrimSpace(strings.TrimPrefix(string(body), "\uFEFF"))
	if text == "" {
		return "", errors.New("subscription response is empty")
	}
	if containsProxyURI(text) {
		return text, nil
	}

	compact := strings.Join(strings.Fields(text), "")
	decoders := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, decoder := range decoders {
		decoded, err := decoder.DecodeString(compact)
		if err != nil {
			continue
		}
		candidate := strings.TrimSpace(strings.TrimPrefix(string(decoded), "\uFEFF"))
		if containsProxyURI(candidate) {
			return candidate, nil
		}
	}
	return "", errors.New("subscription response is neither a proxy URI list nor a recognized Base64 URI list")
}

// ParseSubscription parses supported protocol URI lines and keeps each URI's
// original spelling so userinfo, query parameters and fragment are preserved.
func ParseSubscription(text string) ([]Node, error) {
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	nodes := make([]Node, 0)
	seen := make(map[string]struct{})
	var rejected int
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		u, err := url.Parse(line)
		if err != nil {
			rejected++
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		if _, ok := supportedSchemes[scheme]; !ok || u.Hostname() == "" {
			rejected++
			continue
		}
		if _, exists := seen[line]; exists {
			continue
		}
		seen[line] = struct{}{}
		port, _ := strconv.Atoi(u.Port())
		nodes = append(nodes, Node{
			URI: line, Name: u.Fragment, Scheme: scheme,
			Server: u.Hostname(), Port: port, ProxyIP: ExtractProxyIP(line),
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("no supported vless/trojan/ss URI found (rejected %d lines)", rejected)
	}
	return nodes, nil
}

// OverrideServer changes only the URI authority host. It preserves the
// original port, authentication, TLS SNI, transport Host, Path and fragment.
// This is the CDN-edge-IP variant operation, not the ProxyIP operation.
func OverrideServer(rawURI, candidateIP string) (string, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return "", err
	}
	if _, ok := supportedSchemes[strings.ToLower(u.Scheme)]; !ok || u.Hostname() == "" {
		return "", errors.New("unsupported or invalid proxy URI")
	}
	addr, err := netip.ParseAddr(strings.Trim(candidateIP, "[]"))
	if err != nil {
		return "", fmt.Errorf("invalid candidate IP %q: %w", candidateIP, err)
	}
	port := u.Port()
	if port == "" {
		return "", errors.New("proxy URI has no explicit port")
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return "", fmt.Errorf("invalid proxy URI port %q", port)
	}
	u.Host = net.JoinHostPort(addr.String(), port)
	return u.String(), nil
}

var (
	proxyPathMarker = regexp.MustCompile(`(?i)/(proxyip=|proxyip\.|pyip=|ip=)([^/?#]+)`)
	proxyHostname   = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?))*\.?$`)
)

// OverrideProxyIP changes the Worker-side ProxyIP marker embedded in the
// transport path/serviceName. The node server is intentionally untouched.
func OverrideProxyIP(rawURI, candidate string) (string, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return "", err
	}
	if _, ok := supportedSchemes[strings.ToLower(u.Scheme)]; !ok || u.Hostname() == "" {
		return "", errors.New("unsupported or invalid proxy URI")
	}
	endpoint, err := normalizeProxyEndpoint(candidate)
	if err != nil {
		return "", err
	}
	q := u.Query()
	key := "path"
	pathValue := q.Get(key)
	if pathValue == "" {
		key = "serviceName"
		pathValue = q.Get(key)
	}
	if pathValue != "" {
		updated, replaced := replaceProxyPathMarker(pathValue, endpoint)
		if !replaced {
			updated = appendProxyPathMarker(pathValue, endpoint)
		}
		q.Set(key, updated)
		u.RawQuery = q.Encode()
		return u.String(), nil
	}

	// EdgeTunnel's Shadowsocks URI stores the WebSocket path inside the
	// v2ray-plugin query value instead of a top-level `path` parameter.
	plugin := q.Get("plugin")
	if plugin != "" && strings.HasPrefix(strings.ToLower(plugin), "v2ray-plugin") {
		parts := strings.Split(plugin, ";")
		pathIndex := -1
		for index := 1; index < len(parts); index++ {
			name, _, _ := strings.Cut(parts[index], "=")
			if strings.EqualFold(name, "path") {
				pathIndex = index
				break
			}
		}
		if pathIndex >= 0 {
			pathValue = strings.TrimPrefix(parts[pathIndex], strings.SplitN(parts[pathIndex], "=", 2)[0]+"=")
		} else {
			pathIndex = len(parts)
			parts = append(parts, "")
			pathValue = "/"
		}
		updated, replaced := replaceProxyPathMarker(pathValue, endpoint)
		if !replaced {
			updated = appendProxyPathMarker(pathValue, endpoint)
		}
		parts[pathIndex] = "path=" + updated
		q.Set("plugin", strings.Join(parts, ";"))
		u.RawQuery = q.Encode()
		return u.String(), nil
	}
	return "", errors.New("proxy URI has neither path nor serviceName nor v2ray-plugin path parameter")
}

// ExtractProxyIP returns the currently embedded Worker ProxyIP override, if
// present. It never confuses the URI authority server with the downstream IP.
func ExtractProxyIP(rawURI string) string {
	u, err := url.Parse(rawURI)
	if err != nil {
		return ""
	}
	q := u.Query()
	if value := q.Get("proxyip"); value != "" {
		return value
	}
	pathValue := q.Get("path")
	if pathValue == "" {
		pathValue = q.Get("serviceName")
	}
	if pathValue == "" {
		plugin := q.Get("plugin")
		for _, part := range strings.Split(plugin, ";") {
			name, value, ok := strings.Cut(part, "=")
			if ok && strings.EqualFold(name, "path") {
				pathValue = value
				break
			}
		}
	}
	pathPart, queryPart, hasQuery := strings.Cut(pathValue, "?")
	if hasQuery {
		for _, part := range strings.Split(queryPart, "&") {
			key, value, _ := strings.Cut(part, "=")
			decodedKey, err := url.QueryUnescape(key)
			if err == nil && strings.EqualFold(decodedKey, "proxyip") {
				decodedValue, err := url.QueryUnescape(value)
				if err == nil {
					return decodedValue
				}
				return value
			}
		}
	}
	match := proxyPathMarker.FindStringSubmatch(pathPart)
	if len(match) == 3 {
		return match[2]
	}
	return ""
}

func containsProxyURI(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "vless://") || strings.Contains(lower, "trojan://") || strings.Contains(lower, "ss://")
}

func normalizeProxyEndpoint(candidate string) (string, error) {
	candidate = strings.TrimSpace(candidate)
	if addrPort, err := netip.ParseAddrPort(candidate); err == nil {
		if addrPort.Port() == 0 {
			return "", errors.New("ProxyIP port must be between 1 and 65535")
		}
		return net.JoinHostPort(addrPort.Addr().String(), strconv.Itoa(int(addrPort.Port()))), nil
	}
	if addr, err := netip.ParseAddr(strings.Trim(candidate, "[]")); err == nil {
		return net.JoinHostPort(addr.String(), "443"), nil
	}
	// EdgeTunnel also accepts hostnames for ProxyIP. Allow a validated
	// host:port form without accepting arbitrary URL syntax or path injection.
	host, port, err := net.SplitHostPort(candidate)
	if err != nil || host == "" {
		return "", fmt.Errorf("invalid ProxyIP endpoint %q (expected IP or host:port)", candidate)
	}
	if strings.ContainsAny(host, "/?#@ \t\r\n") || !proxyHostname.MatchString(host) {
		return "", errors.New("invalid ProxyIP hostname")
	}
	portNum, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNum == 0 {
		return "", errors.New("ProxyIP port must be between 1 and 65535")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(portNum))), nil
}

func replaceProxyPathMarker(pathValue, endpoint string) (string, bool) {
	// A WS path may itself contain a query. EdgeTunnel reads proxyip from
	// request query as well as path markers, so update that embedded query
	// before deciding to append a path marker.
	pathPart, queryPart, hasQuery := strings.Cut(pathValue, "?")
	if hasQuery {
		parts := strings.Split(queryPart, "&")
		for index, part := range parts {
			key, _, _ := strings.Cut(part, "=")
			decodedKey, err := url.QueryUnescape(key)
			if err == nil && strings.EqualFold(decodedKey, "proxyip") {
				// Keep the nested query unescaped here. The outer VLESS/Trojan
				// URI encoder will encode the entire transport path exactly once.
				parts[index] = key + "=" + endpoint
				return pathPart + "?" + strings.Join(parts, "&"), true
			}
		}
	}
	loc := proxyPathMarker.FindStringSubmatchIndex(pathPart)
	if loc == nil {
		return pathValue, false
	}
	// Keep the marker's canonical spelling and replace only its value.
	updated := pathPart[:loc[4]] + endpoint + pathPart[loc[5]:]
	if hasQuery {
		updated += "?" + queryPart
	}
	return updated, true
}

func appendProxyPathMarker(pathValue, endpoint string) string {
	pathPart, query, hasQuery := strings.Cut(pathValue, "?")
	pathPart = strings.TrimRight(pathPart, "/") + "/proxyip=" + endpoint
	if hasQuery {
		return pathPart + "?" + query
	}
	return pathPart
}
