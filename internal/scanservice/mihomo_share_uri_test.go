package scanservice

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/url"
	"strings"
	"testing"
)

func TestMihomoShareURIUsesEffectiveEndpoint(t *testing.T) {
	mapping := map[string]any{
		"type": "vless", "name": "edge node", "server": "198.51.100.8", "port": 443,
		"uuid": "00000000-0000-0000-0000-000000000001", "network": "ws",
		"ws-opts": map[string]any{"path": "/proxy", "headers": map[string]any{"Host": "cdn.example.com"}},
		"tls":     true, "servername": "origin.example.com", "client-fingerprint": "chrome",
	}
	uri := mihomoShareURI(mapping)
	for _, part := range []string{"vless://", "198.51.100.8:443", "type=ws", "path=%2Fproxy", "host=cdn.example.com", "security=tls", "sni=origin.example.com", "fp=chrome"} {
		if !strings.Contains(uri, part) {
			t.Fatalf("URI %q does not contain %q", uri, part)
		}
	}
}

func TestMihomoShareURIUnsupportedProtocol(t *testing.T) {
	if got := mihomoShareURI(map[string]any{"type": "wireguard", "server": "example.com", "port": 443}); got != "" {
		t.Fatalf("unsupported protocol should not produce a URI: %q", got)
	}
}

func TestExtractMihomoRawURIsPreservesOriginalText(t *testing.T) {
	input := "\ufeff# source\nvless://123e4567-e89b-12d3-a456-426614174000@example.com:2053?path=%2Fvless-argo%3Fed%3D2560&security=tls&encryption=none&insecure=0&host=cdn.example.com&fp=firefox&type=ws&allowInsecure=0&sni=cdn.example.com#node-name\n"
	got := extractMihomoRawURIs([]byte(input))
	if len(got) != 1 {
		t.Fatalf("got %d raw URIs, want 1", len(got))
	}
	want := "vless://123e4567-e89b-12d3-a456-426614174000@example.com:2053?path=%2Fvless-argo%3Fed%3D2560&security=tls&encryption=none&insecure=0&host=cdn.example.com&fp=firefox&type=ws&allowInsecure=0&sni=cdn.example.com#node-name"
	if got[0] != want {
		t.Fatalf("raw URI was modified:\n got: %s\nwant: %s", got[0], want)
	}
}

func TestMihomoShareURIReflectsEachRewrittenServer(t *testing.T) {
	base := map[string]any{
		"type": "vless", "name": "same-node", "server": "origin.example.com", "port": 443,
		"uuid": "123e4567-e89b-12d3-a456-426614174000", "network": "ws",
		"ws-opts": map[string]any{"path": "/edge", "headers": map[string]any{"Host": "cdn.example.com"}},
		"tls":     true, "servername": "origin.example.com",
	}
	first := maps.Clone(base)
	first["server"] = "198.51.100.10"
	second := maps.Clone(base)
	second["server"] = "198.51.100.11"

	firstURI, secondURI := mihomoShareURI(first), mihomoShareURI(second)
	if firstURI == "" || secondURI == "" || firstURI == secondURI {
		t.Fatalf("each rewritten node must have its own URI: first=%q second=%q", firstURI, secondURI)
	}
	if !strings.Contains(firstURI, "198.51.100.10:443") || !strings.Contains(secondURI, "198.51.100.11:443") {
		t.Fatalf("URI did not use effective Server values: first=%q second=%q", firstURI, secondURI)
	}
}

func TestMihomoShareURIPreservesVLESSRealityAndTransportOptions(t *testing.T) {
	mapping := map[string]any{
		"type": "vless", "name": "reality xhttp", "server": "203.0.113.8", "port": 8443,
		"uuid": "123e4567-e89b-12d3-a456-426614174000", "network": "xhttp", "flow": "xtls-rprx-vision",
		"encryption": "none", "xhttp-opts": map[string]any{"path": "/upload?ed=2560", "host": "cdn.example.com", "mode": "packet-up"},
		"tls": true, "servername": "sni.example.com", "client-fingerprint": "firefox",
		"reality-opts": map[string]any{"public-key": "public-key-value", "short-id": "abcd"},
		"alpn":         []any{"h2", "http/1.1"},
	}
	uri := mihomoShareURI(mapping)
	for _, part := range []string{
		"vless://", "203.0.113.8:8443", "type=xhttp", "path=%2Fupload%3Fed%3D2560",
		"host=cdn.example.com", "mode=packet-up", "security=reality", "pbk=public-key-value",
		"sid=abcd", "sni=sni.example.com", "fp=firefox", "flow=xtls-rprx-vision", "alpn=h2%2Chttp%2F1.1",
	} {
		if !strings.Contains(uri, part) {
			t.Fatalf("URI %q does not contain %q", uri, part)
		}
	}
}

func TestMihomoShareURIVMessEncodesXHTTPTransport(t *testing.T) {
	mapping := map[string]any{
		"type": "vmess", "name": "vmess-xhttp", "server": "vm.example.com", "port": 443,
		"uuid": "123e4567-e89b-12d3-a456-426614174000", "alterId": 0, "cipher": "auto", "network": "xhttp",
		"xhttp-opts": map[string]any{"path": "/vmess?ed=2560", "host": "cdn.example.com", "mode": "packet-up"},
		"tls":        true, "servername": "sni.example.com",
	}
	uri := mihomoShareURI(mapping)
	if !strings.HasPrefix(uri, "vmess://") {
		t.Fatalf("unexpected VMess URI: %q", uri)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(uri, "vmess://"))
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]string
	if err := json.Unmarshal(decoded, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["net"] != "xhttp" || payload["path"] != "/vmess?ed=2560" || payload["host"] != "cdn.example.com" || payload["mode"] != "packet-up" {
		t.Fatalf("VMess XHTTP fields were not serialized: %#v", payload)
	}
}

func TestMihomoShareURISupportsAdditionalCommonProtocols(t *testing.T) {
	tests := []struct {
		name     string
		mapping  map[string]any
		prefix   string
		contains []string
	}{
		{
			name:    "hysteria2",
			mapping: map[string]any{"type": "hysteria2", "name": "hy2", "server": "hy.example.com", "port": 443, "password": "p@ss", "servername": "sni.example.com", "obfs": "salamander", "obfs-password": "obfs-secret", "alpn": []any{"h3"}},
			prefix:  "hysteria2://p%40ss@hy.example.com:443", contains: []string{"sni=sni.example.com", "obfs=salamander", "obfs-password=obfs-secret", "alpn=h3"},
		},
		{
			name:    "tuic",
			mapping: map[string]any{"type": "tuic", "name": "tuic", "server": "tuic.example.com", "port": 443, "uuid": "user-id", "password": "p@ss", "congestion-controller": "bbr", "udp-relay-mode": "native", "servername": "sni.example.com"},
			prefix:  "tuic://user-id:p%40ss@tuic.example.com:443", contains: []string{"congestion_control=bbr", "udp_relay_mode=native", "sni=sni.example.com"},
		},
		{
			name:    "anytls",
			mapping: map[string]any{"type": "anytls", "name": "anytls", "server": "any.example.com", "port": 443, "password": "p@ss", "servername": "sni.example.com"},
			prefix:  "anytls://p%40ss@any.example.com:443", contains: []string{"sni=sni.example.com"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			uri := mihomoShareURI(tt.mapping)
			if !strings.HasPrefix(uri, tt.prefix) {
				t.Fatalf("URI %q does not start with %q", uri, tt.prefix)
			}
			for _, part := range tt.contains {
				if !strings.Contains(uri, part) {
					t.Fatalf("URI %q does not contain %q", uri, part)
				}
			}
		})
	}
}

func TestMihomoShareURISupportsShadowsocksPlugin(t *testing.T) {
	mapping := map[string]any{
		"type": "ss", "name": "ss-plugin", "server": "ss.example.com", "port": 8388,
		"cipher": "chacha20-ietf-poly1305", "password": "p@ss:word", "plugin": "v2ray-plugin",
		"plugin-opts": map[string]any{"mode": "websocket", "tls": true, "host": "cdn.example.com", "path": "/ss"},
	}
	uri := mihomoShareURI(mapping)
	if !strings.HasPrefix(uri, "ss://") || !strings.Contains(uri, "ss.example.com:8388") ||
		!strings.Contains(uri, "plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fss") {
		t.Fatalf("Shadowsocks plugin URI is incomplete: %q", uri)
	}
}

func TestMihomoShareURIVMessEncodesTransport(t *testing.T) {
	mapping := map[string]any{
		"type": "vmess", "name": "vmess-ws", "server": "vm.example.com", "port": 443,
		"uuid": "123e4567-e89b-12d3-a456-426614174000", "alterId": 0, "cipher": "auto", "network": "ws",
		"ws-opts": map[string]any{"path": "/vmess", "headers": map[string]any{"Host": "cdn.example.com"}},
		"tls":     true, "servername": "sni.example.com",
	}
	uri := mihomoShareURI(mapping)
	if !strings.HasPrefix(uri, "vmess://") {
		t.Fatalf("unexpected VMess URI: %q", uri)
	}
	encoded := strings.TrimPrefix(uri, "vmess://")
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode VMess URI: %v", err)
	}
	var payload map[string]string
	if err := json.Unmarshal(decoded, &payload); err != nil {
		t.Fatalf("parse VMess payload: %v", err)
	}
	for key, want := range map[string]string{"add": "vm.example.com", "port": "443", "net": "ws", "path": "/vmess", "host": "cdn.example.com", "tls": "tls", "sni": "sni.example.com"} {
		if payload[key] != want {
			t.Errorf("payload[%q] = %q, want %q", key, payload[key], want)
		}
	}
}

func TestMihomoShareURIPreservesXHTTPExtraOptions(t *testing.T) {
	mapping := map[string]any{
		"type": "vless", "name": "xhttp with padding", "server": "203.0.113.8", "port": 8443,
		"uuid": "123e4567-e89b-12d3-a456-426614174000", "network": "xhttp", "tls": true,
		"xhttp-opts": map[string]any{
			"path": "/", "host": "cdn.example.com", "mode": "packet-up", "x-padding-bytes": "100-500",
			"reuse-settings": map[string]any{"max-connections": "3"},
		},
	}
	uri := mihomoShareURI(mapping)
	parsed, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	var extra map[string]any
	if err := json.Unmarshal([]byte(parsed.Query().Get("extra")), &extra); err != nil {
		t.Fatalf("XHTTP extra was not serialized as JSON: %q (%v)", parsed.Query().Get("extra"), err)
	}
	if extra["xPaddingBytes"] != "100-500" {
		t.Fatalf("XHTTP padding option was lost: %#v", extra)
	}
	xmux, ok := extra["xmux"].(map[string]any)
	if !ok || xmux["maxConnections"] != "3" {
		t.Fatalf("XHTTP xmux option was lost: %#v", extra)
	}
}
