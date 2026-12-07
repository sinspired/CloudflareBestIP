package mihomocheck

import (
	"net/url"
	"testing"
)

func TestParseVLESSURI(t *testing.T) {
	got, err := ParseSubscriptionData([]byte("vless://123e4567-e89b-12d3-a456-426614174000@example.com:443?encryption=none&security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=%2Fedge#JP-01"), "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("节点数=%d，期望 1", len(got))
	}
	if got[0]["type"] != "vless" || got[0]["server"] != "example.com" || got[0]["servername"] != "cdn.example.com" {
		t.Fatalf("VLESS 字段解析不正确: %#v", got[0])
	}
}

func TestParseMihomoYAML(t *testing.T) {
	input := []byte("proxies:\n  - name: test-node\n    type: trojan\n    server: example.com\n    port: 443\n    password: secret\n    sni: example.com\n")
	got, err := ParseSubscriptionData(input, "test.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0]["type"] != "trojan" {
		t.Fatalf("YAML 节点解析不正确: %#v", got)
	}
}

func TestSingBoxWebSocketWithoutHeadersDoesNotPanic(t *testing.T) {
	input := []byte("outbounds:\n  - type: vless\n    tag: ws-node\n    server: example.com\n    server_port: 443\n    uuid: 123e4567-e89b-12d3-a456-426614174000\n    tls:\n      enabled: true\n    transport:\n      type: ws\n      path: /edge\n")
	got, err := ParseSubscriptionData(input, "sing-box.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0]["type"] != "vless" {
		t.Fatalf("sing-box 节点解析不正确: %#v", got)
	}
}

func TestParseVLESSXHTTPURIUsesMihomoConverter(t *testing.T) {
	extra := url.QueryEscape(`{"xPaddingBytes":"100-1000","uplinkHTTPMethod":"POST","scMaxEachPostBytes":65536,"xmux":{"maxConcurrency":8}}`)
	uri := "vless://123e4567-e89b-12d3-a456-426614174000@edge.example.com:443?encryption=none&security=tls&sni=origin.example.com&fp=chrome&type=xhttp&host=cdn.example.com&path=%2Fupload&mode=packet-up&extra=" + extra + "#edge-xhttp"

	got, err := ParseSubscriptionData([]byte(uri), "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("节点数=%d，期望 1", len(got))
	}
	node := got[0]
	if node["network"] != "xhttp" {
		t.Fatalf("network=%v，期望 xhttp", node["network"])
	}
	if node["server"] != "edge.example.com" || node["port"] != 443 {
		t.Fatalf("服务器信息转换不正确: %#v", node)
	}
	if node["servername"] != "origin.example.com" {
		t.Fatalf("SNI 丢失: %#v", node)
	}
	opts, ok := node["xhttp-opts"].(map[string]any)
	if !ok {
		t.Fatalf("缺少 xhttp-opts: %#v", node)
	}
	for key, want := range map[string]any{"path": "/upload", "host": "cdn.example.com", "mode": "packet-up", "x-padding-bytes": "100-1000", "uplink-http-method": "POST"} {
		if opts[key] != want {
			t.Errorf("xhttp-opts[%q]=%v，期望 %v", key, opts[key], want)
		}
	}
	if opts["sc-max-each-post-bytes"] != 65536 {
		t.Errorf("sc-max-each-post-bytes=%v，期望 65536", opts["sc-max-each-post-bytes"])
	}
	reuse, ok := opts["reuse-settings"].(map[string]any)
	if !ok || reuse["max-concurrency"] != "8" {
		t.Errorf("XMUX 转换不正确: %#v", opts["reuse-settings"])
	}
}
