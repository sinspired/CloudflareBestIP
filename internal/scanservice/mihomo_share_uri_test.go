package scanservice

import (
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
	if got := mihomoShareURI(map[string]any{"type": "hysteria2", "server": "example.com", "port": 443}); got != "" {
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
