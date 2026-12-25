// SPDX-License-Identifier: GPL-3.0-only
// Package mihomocheck contains the small local subscription parser and
// HTTP-over-Mihomo adapter used by the Mihomo inspection screen.
package mihomocheck

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	mihomoconvert "github.com/metacubex/mihomo/common/convert"
	"go.yaml.in/yaml/v3"
)

const maxSubscriptionBytes = 8 << 20

func ParseSubscriptionData(data []byte, _ string) ([]map[string]any, error) {
	if len(data) == 0 || len(data) > maxSubscriptionBytes {
		return nil, errors.New("订阅内容为空或超过 8 MiB 限制")
	}
	text := strings.TrimSpace(strings.TrimPrefix(string(data), "\uFEFF"))
	if text == "" {
		return nil, errors.New("订阅内容为空")
	}

	candidates := []string{text}
	if decoded := decodeBase64Subscription(text); decoded != "" && decoded != text {
		candidates = append(candidates, decoded)
	}
	var lastErr error
	for _, candidate := range candidates {
		mappings, yamlText, uriErr := parseMixedSubscription(candidate)
		root, yamlErr := parseSubscriptionYAML(yamlText)
		if yamlErr == nil {
			mappings = append(mappings, mappingsFromYAMLRoot(root)...)
		} else if len(mappings) == 0 {
			lastErr = fmt.Errorf("订阅既不是支持的节点 URI，也不是有效 YAML/JSON: %w", yamlErr)
			if uriErr != nil {
				lastErr = fmt.Errorf("%w（URI 解析：%v）", lastErr, uriErr)
			}
		}
		if len(mappings) > 0 {
			return deduplicateMappings(mappings), nil
		}
		if lastErr == nil && uriErr != nil {
			lastErr = uriErr
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("未找到 Clash/Mihomo proxies、sing-box outbounds 或支持的代理 URI")
}

// parseMixedSubscription batch-converts proxy URIs with Mihomo and leaves the
// non-URI lines for YAML/JSON parsing. This avoids treating a mixed URI + YAML
// subscription as an all-or-nothing format.
func parseMixedSubscription(text string) ([]map[string]any, string, error) {
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	mappings := make([]map[string]any, 0)
	nonURILines := make([]string, 0)
	uriLines := make([]string, 0)
	var firstErr error
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			nonURILines = append(nonURILines, scanner.Text())
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(line, "://") && isSupportedProxyScheme(strings.SplitN(lower, "://", 2)[0]) {
			scheme := strings.SplitN(lower, "://", 2)[0]
			// VMess is a Base64-encoded JSON payload. Parse it locally first so
			// transport values such as XHTTP retain path/host/mode consistently.
			if scheme == "vmess" {
				if mapping, fallbackErr := parseProxyURI(line); fallbackErr == nil {
					mappings = append(mappings, mapping)
					continue
				}
			}
			uriLines = append(uriLines, line)
			continue
		}
		nonURILines = append(nonURILines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, "", err
	}

	// Mihomo's converter accepts multiple share links in one payload. Batch
	// conversion keeps mixed/multi-node subscriptions on the same path as
	// Mihomo itself instead of invoking the converter once per line.
	if len(uriLines) > 0 {
		converted, convertErr := mihomoconvert.ConvertsV2Ray([]byte(strings.Join(uriLines, "\n")))
		if convertErr == nil && len(converted) > 0 {
			normalizeConvertedMappings(converted)
			patchMihomoECHOptions(converted, uriLines)
			mappings = append(mappings, converted...)
		} else {
			// If the batch contains an unsupported/malformed URI, retry entries
			// individually and use the local parser only as a compatibility
			// fallback. A bad line must not discard valid neighbours.
			for _, line := range uriLines {
				parsed, err := mihomoconvert.ConvertsV2Ray([]byte(line))
				if err == nil && len(parsed) > 0 {
					normalizeConvertedMappings(parsed)
					patchMihomoECHOptions(parsed, []string{line})
					mappings = append(mappings, parsed...)
					continue
				}
				mapping, fallbackErr := parseProxyURI(line)
				if fallbackErr == nil {
					mappings = append(mappings, mapping)
				} else if firstErr == nil {
					firstErr = fallbackErr
				}
			}
		}
	}
	return deduplicateMappings(mappings), strings.Join(nonURILines, "\n"), firstErr
}

func isSupportedProxyScheme(scheme string) bool {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic", "socks", "socks5", "http", "https":
		return true
	default:
		return false
	}
}

func parseSubscriptionYAML(text string) (map[string]any, error) {
	var root map[string]any
	if strings.TrimSpace(text) == "" {
		return root, nil
	}
	if err := yaml.Unmarshal([]byte(text), &root); err != nil {
		return nil, err
	}
	return root, nil
}

func mappingsFromYAMLRoot(root map[string]any) []map[string]any {
	if len(root) == 0 {
		return nil
	}
	if raw, ok := root["proxies"]; ok {
		return mapSlice(raw)
	}
	if raw, ok := root["outbounds"]; ok {
		outbounds := mapSlice(raw)
		mappings := make([]map[string]any, 0, len(outbounds))
		for _, outbound := range outbounds {
			if mapping := singBoxOutboundToMihomo(outbound); mapping != nil {
				mappings = append(mappings, mapping)
			}
		}
		return mappings
	}
	if _, ok := root["type"]; ok {
		return []map[string]any{root}
	}
	return nil
}

func deduplicateMappings(mappings []map[string]any) []map[string]any {
	if len(mappings) < 2 {
		return mappings
	}
	seen := make(map[string]struct{}, len(mappings))
	result := make([]map[string]any, 0, len(mappings))
	for _, mapping := range mappings {
		encoded, err := json.Marshal(mapping)
		if err != nil {
			result = append(result, mapping)
			continue
		}
		key := string(encoded)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, mapping)
	}
	return result
}

func mapSlice(value any) []map[string]any {
	items, ok := value.([]any)
	if !ok {
		if typed, yes := value.([]map[string]any); yes {
			return typed
		}
		return nil
	}
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		switch v := item.(type) {
		case map[string]any:
			out = append(out, v)
		case map[any]any:
			converted := make(map[string]any, len(v))
			for key, value := range v {
				if text, ok := key.(string); ok {
					converted[text] = value
				}
			}
			if len(converted) > 0 {
				out = append(out, converted)
			}
		}
	}
	return out
}

func decodeBase64Subscription(text string) string {
	compact := strings.Join(strings.Fields(text), "")
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		decoded, err := encoding.DecodeString(compact)
		if err == nil {
			candidate := strings.TrimSpace(strings.TrimPrefix(string(decoded), "\uFEFF"))
			if strings.Contains(candidate, "://") || strings.Contains(candidate, "proxies:") || strings.Contains(candidate, "outbounds:") || strings.Contains(candidate, "\"proxies\"") || strings.HasPrefix(candidate, "---") {
				return candidate
			}
		}
	}
	return ""
}

func parseURIList(text string) ([]map[string]any, error) {
	mappings, _, err := parseMixedSubscription(text)
	if len(mappings) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("没有找到支持的代理 URI")
	}
	return mappings, nil
}

func normalizeConvertedMappings(mappings []map[string]any) {
	for _, mapping := range mappings {
		if port := intValue(mapping["port"]); port > 0 {
			mapping["port"] = port
		}
		if stringValue(mapping["name"]) == "" {
			mapping["name"] = fmt.Sprintf("%s:%v", stringValue(mapping["server"]), mapping["port"])
		}
	}
}

// patchMihomoECHOptions restores ECH options omitted by Mihomo's V2Ray URI
// converter. Mihomo remains responsible for normal URI conversion; this
// compatibility pass only copies the ECH query parameter from the matching
// source URI to the converted proxy mapping.
func patchMihomoECHOptions(mappings []map[string]any, links []string) {
	if len(mappings) == 0 || len(links) == 0 {
		return
	}
	hasECH := false
	for _, raw := range links {
		if strings.Contains(raw, "ech=") {
			hasECH = true
			break
		}
	}
	if !hasECH {
		return
	}

	type uriECHSource struct {
		query url.Values
		name  string
		used  bool
	}
	sources := make(map[string][]*uriECHSource)
	for _, raw := range links {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		query := u.Query()
		key := mihomoURIMatchKey(
			normalizeMihomoProxyType(u.Scheme),
			u.Hostname(),
			u.Port(),
			uriCredential(u),
		)
		if key == "" {
			continue
		}
		sources[key] = append(sources[key], &uriECHSource{query: query, name: strings.TrimSpace(u.Fragment)})
	}
	if len(sources) == 0 {
		return
	}

	for _, mapping := range mappings {
		typ := normalizeMihomoProxyType(stringValue(mapping["type"]))
		port := stringValue(mapping["port"])
		if port == "" {
			port = strconv.Itoa(intValue(mapping["port"]))
		}
		key := mihomoURIMatchKey(typ, stringValue(mapping["server"]), port, mappingCredential(mapping))
		candidates := sources[key]
		if len(candidates) == 0 {
			continue
		}

		// Prefer an exact fragment/name match when several links share the same
		// endpoint and credentials; otherwise preserve the converter's input order.
		name := strings.TrimSpace(stringValue(mapping["name"]))
		var source *uriECHSource
		for _, candidate := range candidates {
			if !candidate.used && candidate.name != "" && candidate.name == name {
				source = candidate
				break
			}
		}
		if source == nil {
			for _, candidate := range candidates {
				if !candidate.used {
					source = candidate
					break
				}
			}
		}
		if source == nil {
			continue
		}
		source.used = true

		if _, alreadyConverted := mapping["ech-opts"]; alreadyConverted {
			continue
		}
		if echOpts := parseECHParam(source.query.Get("ech")); echOpts != nil {
			mapping["ech-opts"] = echOpts
			// ECH is a TLS extension. Some share-link converters do not infer TLS
			// from ech=, so make the dependency explicit when restoring the option.
			mapping["tls"] = true
		}
	}
}

func mihomoURIMatchKey(typ, host, port, credential string) string {
	typ = normalizeMihomoProxyType(typ)
	host = strings.ToLower(strings.TrimSpace(host))
	port = strings.TrimSpace(port)
	if port == "" && (typ == "hysteria2" || typ == "anytls") {
		port = "443"
	}
	if typ == "" || host == "" || port == "" {
		return ""
	}
	return strings.Join([]string{typ, host, port, credential}, "\x00")
}

func normalizeMihomoProxyType(typ string) string {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "hy2":
		return "hysteria2"
	case "hy":
		return "hysteria"
	default:
		return strings.ToLower(strings.TrimSpace(typ))
	}
}

func uriCredential(u *url.URL) string {
	if u == nil || u.User == nil {
		return ""
	}
	return u.User.Username()
}

func mappingCredential(mapping map[string]any) string {
	return first(stringValue(mapping["uuid"]), stringValue(mapping["password"]), stringValue(mapping["token"]))
}

// parseECHParam converts the common share-link ECH forms into Mihomo's
// ech-opts structure. A non-empty static value is treated as an encoded
// ECHConfigList unless it is a boolean or a DNS resolver expression.
func parseECHParam(raw string) map[string]any {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "false") || raw == "0" {
		return nil
	}
	if strings.EqualFold(raw, "true") || raw == "1" {
		return map[string]any{"enable": true}
	}
	if plus := strings.IndexByte(raw, '+'); plus > 0 && strings.Contains(raw[plus+1:], "://") {
		domain := strings.TrimSpace(raw[:plus])
		opts := map[string]any{"enable": true}
		if domain != "" && !strings.Contains(domain, "://") {
			opts["query-server-name"] = domain
		}
		return opts
	}
	if strings.Contains(raw, "://") {
		return map[string]any{"enable": true}
	}
	return map[string]any{"enable": true, "config": raw}
}

func parseURIListFallback(text string) ([]map[string]any, error) {
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	mappings := make([]map[string]any, 0)
	seen := make(map[string]struct{})
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		mapping, err := parseProxyURI(line)
		if err != nil {
			continue
		}
		if _, exists := seen[line]; exists {
			continue
		}
		seen[line] = struct{}{}
		mappings = append(mappings, mapping)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(mappings) == 0 {
		return nil, errors.New("没有找到支持的代理 URI")
	}
	return mappings, nil
}

func parseProxyURI(line string) (map[string]any, error) {
	if strings.HasPrefix(strings.ToLower(line), "vmess://") {
		return parseVMessURI(line)
	}
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("代理 URI 格式无效")
	}
	scheme := strings.ToLower(u.Scheme)
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 || port > 65535 {
		return nil, errors.New("代理 URI 端口无效")
	}
	query := u.Query()
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = u.Hostname()
	}
	mapping := map[string]any{"type": scheme, "name": name, "server": u.Hostname(), "port": port}

	switch scheme {
	case "vless":
		if u.User == nil || u.User.Username() == "" {
			return nil, errors.New("VLESS 缺少 UUID")
		}
		mapping["uuid"] = u.User.Username()
		mapping["udp"] = true
		mapping["encryption"] = first(query.Get("encryption"), "none")
		if flow := query.Get("flow"); flow != "" {
			mapping["flow"] = flow
		}
		applyTransport(mapping, query)
		applyTLS(mapping, query, false)
	case "trojan":
		if u.User == nil || u.User.Username() == "" {
			return nil, errors.New("Trojan 缺少密码")
		}
		mapping["password"] = u.User.Username()
		mapping["udp"] = true
		applyTransport(mapping, query)
		applyTLS(mapping, query, true)
	case "ss":
		cipher, password := parseShadowsocksCredentials(u.User)
		if cipher == "" || password == "" {
			return nil, errors.New("Shadowsocks 用户信息无效")
		}
		mapping["cipher"] = cipher
		mapping["password"] = password
		mapping["udp"] = true
		applyShadowsocksPlugin(mapping, query.Get("plugin"))
	case "hysteria2", "hy2":
		if u.User == nil || u.User.Username() == "" {
			return nil, errors.New("Hysteria2 缺少密码")
		}
		mapping["type"] = "hysteria2"
		mapping["password"] = u.User.Username()
		mapping["tls"] = true
		mapping["servername"] = first(query.Get("sni"), query.Get("peer"), u.Hostname())
		if obfs := query.Get("obfs"); obfs != "" {
			mapping["obfs"] = obfs
		}
		if password := query.Get("obfs-password"); password != "" {
			mapping["obfs-password"] = password
		}
	case "tuic":
		if u.User == nil || u.User.Username() == "" {
			return nil, errors.New("TUIC 缺少 UUID")
		}
		mapping["uuid"] = u.User.Username()
		if password, ok := u.User.Password(); ok {
			mapping["password"] = password
		}
		mapping["udp"] = true
		mapping["congestion-controller"] = first(query.Get("congestion_control"), "bbr")
		mapping["udp-relay-mode"] = first(query.Get("udp_relay_mode"), "native")
		mapping["tls"] = true
		mapping["servername"] = first(query.Get("sni"), u.Hostname())
	case "socks5", "socks":
		mapping["type"] = "socks5"
		mapping["udp"] = true
		if u.User != nil {
			mapping["username"] = u.User.Username()
			if password, ok := u.User.Password(); ok {
				mapping["password"] = password
			}
		}
	case "http", "https":
		mapping["type"] = "http"
		if scheme == "https" || query.Get("tls") == "1" {
			mapping["tls"] = true
		}
		if u.User != nil {
			mapping["username"] = u.User.Username()
			if password, ok := u.User.Password(); ok {
				mapping["password"] = password
			}
		}
	default:
		return nil, fmt.Errorf("不支持的代理 URI 协议: %s", scheme)
	}
	if echOpts := parseECHParam(query.Get("ech")); echOpts != nil {
		mapping["tls"] = true
		mapping["ech-opts"] = echOpts
	}
	return mapping, nil
}

func parseShadowsocksCredentials(user *url.Userinfo) (string, string) {
	if user == nil {
		return "", ""
	}
	raw := user.String()
	if decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(raw, "=")); err == nil {
		raw = string(decoded)
	} else if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil {
		raw = string(decoded)
	}
	cipher, password, ok := strings.Cut(raw, ":")
	if !ok {
		return "", ""
	}
	return strings.TrimSpace(cipher), password
}

func applyTransport(mapping map[string]any, query url.Values) {
	network := strings.ToLower(first(query.Get("type"), "tcp"))
	mapping["network"] = network
	switch network {
	case "ws", "websocket":
		host := query.Get("host")
		path := first(query.Get("path"), "/")
		headers := map[string]any{}
		if host != "" {
			headers["Host"] = host
		}
		mapping["network"] = "ws"
		mapping["ws-opts"] = map[string]any{"path": path, "headers": headers}
	case "grpc":
		mapping["grpc-opts"] = map[string]any{"grpc-service-name": first(query.Get("serviceName"), query.Get("path"))}
	case "http":
		host := query.Get("host")
		path := first(query.Get("path"), "/")
		headers := map[string]any{}
		if host != "" {
			headers["Host"] = host
		}
		mapping["http-opts"] = map[string]any{"path": []any{path}, "headers": headers}
	case "xhttp", "splithttp":
		mapping["network"] = "xhttp"
		xhttpOpts := map[string]any{"path": first(query.Get("path"), "/")}
		if host := query.Get("host"); host != "" {
			xhttpOpts["host"] = host
		}
		if mode := query.Get("mode"); mode != "" {
			xhttpOpts["mode"] = mode
		}
		applyXHTTPExtra(query.Get("extra"), xhttpOpts)
		mapping["xhttp-opts"] = xhttpOpts
	case "httpupgrade":
		host := query.Get("host")
		path := first(query.Get("path"), "/")
		headers := map[string]any{}
		if host != "" {
			headers["Host"] = host
		}
		mapping["network"] = "httpupgrade"
		mapping["http-upgrade-opts"] = map[string]any{"path": path, "headers": headers}
	}
}

func applyXHTTPExtra(raw string, options map[string]any) {
	if strings.TrimSpace(raw) == "" || options == nil {
		return
	}
	var extra map[string]any
	if err := json.Unmarshal([]byte(raw), &extra); err != nil || len(extra) == 0 {
		return
	}
	fields := []struct{ source, target string }{
		{"noGRPCHeader", "no-grpc-header"},
		{"xPaddingBytes", "x-padding-bytes"},
		{"xPaddingObfsMode", "x-padding-obfs-mode"},
		{"xPaddingKey", "x-padding-key"},
		{"xPaddingHeader", "x-padding-header"},
		{"xPaddingPlacement", "x-padding-placement"},
		{"xPaddingMethod", "x-padding-method"},
		{"uplinkHTTPMethod", "uplink-http-method"},
		{"sessionPlacement", "session-placement"},
		{"sessionKey", "session-key"},
		{"sessionTable", "session-table"},
		{"sessionLength", "session-length"},
		{"seqPlacement", "seq-placement"},
		{"seqKey", "seq-key"},
		{"uplinkDataPlacement", "uplink-data-placement"},
		{"uplinkDataKey", "uplink-data-key"},
		{"uplinkChunkSize", "uplink-chunk-size"},
		{"scMaxEachPostBytes", "sc-max-each-post-bytes"},
		{"scMinPostsIntervalMs", "sc-min-posts-interval-ms"},
		{"maxReceiveBufferPerStream", "max-receive-buffer-per-stream"},
	}
	for _, field := range fields {
		if value, ok := extra[field.source]; ok && value != nil {
			options[field.target] = value
		}
	}
	if xmux, ok := extra["xmux"].(map[string]any); ok && len(xmux) > 0 {
		reuse := make(map[string]any)
		for source, target := range map[string]string{
			"maxConnections": "max-connections", "maxConcurrency": "max-concurrency",
			"cMaxReuseTimes": "c-max-reuse-times", "hMaxRequestTimes": "h-max-request-times",
			"hMaxReusableSecs": "h-max-reusable-secs", "hKeepAlivePeriod": "h-keep-alive-period",
		} {
			if value, exists := xmux[source]; exists && value != nil {
				reuse[target] = value
			}
		}
		if len(reuse) > 0 {
			options["reuse-settings"] = reuse
		}
	}
}

func applyTLS(mapping map[string]any, query url.Values, defaultTLS bool) {
	security := strings.ToLower(query.Get("security"))
	tlsEnabled := defaultTLS || security == "tls" || security == "reality" || query.Get("tls") == "1"
	if !tlsEnabled {
		return
	}
	mapping["tls"] = true
	servername := first(query.Get("sni"), query.Get("servername"), query.Get("peer"))
	if servername != "" {
		mapping["servername"] = servername
	}
	if fp := first(query.Get("fp"), query.Get("fingerprint")); fp != "" {
		mapping["client-fingerprint"] = fp
	}
	if alpn := query.Get("alpn"); alpn != "" {
		mapping["alpn"] = strings.Split(alpn, ",")
	}
	if security == "reality" {
		mapping["reality-opts"] = map[string]any{
			"public-key": first(query.Get("pbk"), query.Get("publicKey")),
			"short-id":   first(query.Get("sid"), query.Get("shortId")),
		}
	}
}

func applyShadowsocksPlugin(mapping map[string]any, raw string) {
	if raw == "" {
		return
	}
	parts := strings.Split(raw, ";")
	plugin := strings.TrimSpace(parts[0])
	options := map[string]any{}
	for _, part := range parts[1:] {
		key, value, ok := strings.Cut(part, "=")
		if ok {
			options[strings.TrimSpace(key)] = strings.TrimSpace(value)
		} else if strings.EqualFold(part, "tls") {
			options["tls"] = true
		}
	}
	switch plugin {
	case "v2ray-plugin":
		mapping["plugin"] = "v2ray-plugin"
		mapping["plugin-opts"] = options
	case "obfs-local", "simple-obfs":
		mapping["plugin"] = "obfs"
		mapping["plugin-opts"] = map[string]any{"mode": options["obfs"], "host": options["obfs-host"]}
	default:
		mapping["plugin"] = plugin
		mapping["plugin-opts"] = options
	}
}

func parseVMessURI(raw string) (map[string]any, error) {
	encoded := strings.TrimPrefix(raw, "vmess://")
	var decoded []byte
	var err error
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		decoded, err = encoding.DecodeString(strings.TrimSpace(encoded))
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, errors.New("VMess Base64 解码失败")
	}
	var payload map[string]any
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return nil, fmt.Errorf("VMess JSON 解析失败: %w", err)
	}
	server := stringValue(payload["add"])
	port := intValue(payload["port"])
	uuid := stringValue(payload["id"])
	if server == "" || port <= 0 || uuid == "" {
		return nil, errors.New("VMess 缺少服务器、端口或 UUID")
	}
	mapping := map[string]any{
		"type": "vmess", "name": first(stringValue(payload["ps"]), server),
		"server": server, "port": port, "uuid": uuid,
		"alterId": intValue(payload["aid"]), "cipher": first(stringValue(payload["scy"]), "auto"), "udp": true,
	}
	network := strings.ToLower(first(stringValue(payload["net"]), "tcp"))
	mapping["network"] = network
	if network == "ws" {
		host := stringValue(payload["host"])
		path := first(stringValue(payload["path"]), "/")
		headers := map[string]any{}
		if host != "" {
			headers["Host"] = host
		}
		mapping["network"] = "ws"
		mapping["ws-opts"] = map[string]any{"path": path, "headers": headers}
	} else if network == "httpupgrade" {
		host := stringValue(payload["host"])
		path := first(stringValue(payload["path"]), "/")
		headers := map[string]any{}
		if host != "" {
			headers["Host"] = host
		}
		mapping["http-upgrade-opts"] = map[string]any{"path": path, "headers": headers}
	} else if network == "http" {
		host := stringValue(payload["host"])
		path := first(stringValue(payload["path"]), "/")
		headers := map[string]any{}
		if host != "" {
			headers["Host"] = host
		}
		mapping["http-opts"] = map[string]any{"path": []any{path}, "headers": headers}
	} else if network == "xhttp" || network == "splithttp" {
		xhttp := map[string]any{"path": first(stringValue(payload["path"]), "/")}
		if host := stringValue(payload["host"]); host != "" {
			xhttp["host"] = host
		}
		if mode := stringValue(payload["mode"]); mode != "" {
			xhttp["mode"] = mode
		}
		mapping["network"] = "xhttp"
		mapping["xhttp-opts"] = xhttp
	}
	if security := strings.ToLower(stringValue(payload["tls"])); security == "tls" || security == "true" {
		mapping["tls"] = true
		if sni := first(stringValue(payload["sni"]), stringValue(payload["host"])); sni != "" {
			mapping["servername"] = sni
		}
	}
	return mapping, nil
}

func singBoxOutboundToMihomo(input map[string]any) map[string]any {
	typ := strings.ToLower(stringValue(input["type"]))
	if typ == "" || typ == "direct" || typ == "block" || typ == "dns" {
		return nil
	}
	mapping := map[string]any{
		"type":   typ,
		"name":   first(stringValue(input["tag"]), typ),
		"server": stringValue(input["server"]),
		"port":   intValue(input["server_port"]),
	}
	for _, key := range []string{"uuid", "password", "method", "username", "plugin", "network", "flow", "alter_id", "cipher"} {
		if value, ok := input[key]; ok {
			mapping[key] = value
		}
	}
	// Map the shared TCP dial options to Mihomo's proxy-level equivalents.
	if value, ok := input["tcp_fast_open"]; ok {
		mapping["tfo"] = value
	}
	if value, ok := input["tcp_multi_path"]; ok {
		mapping["mptcp"] = value
	}
	// sing-box spells this field with an underscore; Mihomo uses a hyphen.
	if packetEncoding := strings.TrimSpace(stringValue(input["packet_encoding"])); packetEncoding != "" {
		mapping["packet-encoding"] = packetEncoding
	}
	if typ == "shadowsocks" {
		if method := stringValue(input["method"]); method != "" {
			mapping["cipher"] = method
		}
	}
	if tls, ok := input["tls"].(map[string]any); ok {
		tlsEnabled := true
		if enabled, exists := tls["enabled"].(bool); exists {
			tlsEnabled = enabled
		}
		mapping["tls"] = tlsEnabled
		if tlsEnabled {
			if serverName := stringValue(tls["server_name"]); serverName != "" {
				mapping["servername"] = serverName
			}
			if alpn, exists := tls["alpn"]; exists {
				mapping["alpn"] = alpn
			}
			if insecure, exists := tls["insecure"].(bool); exists {
				mapping["skip-cert-verify"] = insecure
			}
			if utls, ok := tls["utls"].(map[string]any); ok {
				utlsEnabled := true
				if enabled, exists := utls["enabled"].(bool); exists {
					utlsEnabled = enabled
				}
				if fingerprint := strings.TrimSpace(stringValue(utls["fingerprint"])); utlsEnabled && fingerprint != "" {
					mapping["client-fingerprint"] = fingerprint
				}
			}
			if reality, ok := tls["reality"].(map[string]any); ok {
				mapping["reality-opts"] = map[string]any{"public-key": reality["public_key"], "short-id": reality["short_id"]}
			}
		}
	}
	if transport, ok := input["transport"].(map[string]any); ok {
		network := strings.ToLower(stringValue(transport["type"]))
		mapping["network"] = network
		if network == "ws" {
			headers := map[string]any{}
			if rawHeaders, ok := transport["headers"].(map[string]any); ok {
				if host := stringValue(rawHeaders["Host"]); host != "" {
					headers["Host"] = host
				}
			}
			mapping["ws-opts"] = map[string]any{"path": first(stringValue(transport["path"]), "/"), "headers": headers}
		} else if network == "grpc" {
			mapping["grpc-opts"] = map[string]any{"grpc-service-name": transport["service_name"]}
		} else if network == "http" {
			headers := map[string]any{}
			if rawHosts, ok := transport["host"].([]any); ok && len(rawHosts) > 0 {
				headers["Host"] = rawHosts
			}
			mapping["http-opts"] = map[string]any{"path": transport["path"], "headers": headers}
		} else if network == "httpupgrade" {
			headers := map[string]any{}
			if rawHeaders, ok := transport["headers"].(map[string]any); ok {
				if host := stringValue(rawHeaders["Host"]); host != "" {
					headers["Host"] = host
				}
			}
			mapping["http-upgrade-opts"] = map[string]any{"path": first(stringValue(transport["path"]), "/"), "headers": headers}
		} else if network == "xhttp" || network == "splithttp" {
			xhttp := map[string]any{"path": first(stringValue(transport["path"]), "/")}
			if host := stringValue(transport["host"]); host != "" {
				xhttp["host"] = host
			}
			if mode := stringValue(transport["mode"]); mode != "" {
				xhttp["mode"] = mode
			}
			mapping["network"] = "xhttp"
			mapping["xhttp-opts"] = xhttp
		}
	}
	if mapping["server"] == "" || intValue(mapping["port"]) <= 0 {
		return nil
	}
	return mapping
}

func stringValue(value any) string {
	if value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

func intValue(value any) int {
	switch v := value.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(v)
		return n
	default:
		return 0
	}
}

func first(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
