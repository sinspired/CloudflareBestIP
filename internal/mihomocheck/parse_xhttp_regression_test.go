package mihomocheck

import "testing"

func TestParseSubscriptionDataConvertsSingleVLESSXHTTPURI(t *testing.T) {
	input := "vless://123e4567-e89b-12d3-a456-426614174000@edge.example.com:443?encryption=none&security=tls&sni=origin.example.com&type=xhttp&host=cdn.example.com&path=%2Fupload&mode=packet-up#edge-01"
	mappings, err := ParseSubscriptionData([]byte(input), "inline")
	if err != nil {
		t.Fatal(err)
	}
	if len(mappings) != 1 {
		t.Fatalf("解析节点数量=%d，期望 1 个", len(mappings))
	}
	if mappings[0]["type"] != "vless" || mappings[0]["network"] != "xhttp" {
		t.Fatalf("VLESS XHTTP 转换结果不正确: %#v", mappings[0])
	}
	opts, ok := mappings[0]["xhttp-opts"].(map[string]any)
	if !ok || opts["path"] != "/upload" || opts["host"] != "cdn.example.com" || opts["mode"] != "packet-up" {
		t.Fatalf("XHTTP 参数丢失或转换错误: %#v", mappings[0]["xhttp-opts"])
	}
}

func TestParseProxyURIXHTTPKeepsExtraAndDefaultsMissingPath(t *testing.T) {
	input := "vless://123e4567-e89b-12d3-a456-426614174000@edge.example.com:8443?security=reality&type=xhttp&extra=%7B%22xPaddingBytes%22%3A%22100-500%22%2C%22xmux%22%3A%7B%22maxConnections%22%3A%223%22%7D%7D"
	mapping, err := parseProxyURI(input)
	if err != nil {
		t.Fatal(err)
	}
	opts, ok := mapping["xhttp-opts"].(map[string]any)
	if !ok {
		t.Fatalf("missing xhttp-opts: %#v", mapping)
	}
	if opts["path"] != "/" || opts["x-padding-bytes"] != "100-500" {
		t.Fatalf("XHTTP default path or padding was lost: %#v", opts)
	}
	reuse, ok := opts["reuse-settings"].(map[string]any)
	if !ok || reuse["max-connections"] != "3" {
		t.Fatalf("XHTTP xmux settings were not converted: %#v", opts)
	}
}

func TestParseSubscriptionDataPreservesUserVLESSXHTTPShareLink(t *testing.T) {
	input := "vless://a9a6e99f-1338-4afc-8de3-1e9b46875de5@45.78.54.163:29896?encryption=none&type=xhttp&security=tls&sni=hidnsxhttp.stevesteven.hidns.co&fp=chrome&host=hidnsxhttp.stevesteven.hidns.co&path=/proxyip%3Dsjc.o00o.ooo&mode=stream-one&extra=%7B%22xPaddingHeader%22:%229a6e99%22,%22xPaddingKey%22:%22_e9b468%22,%22xPaddingMethod%22:%22tokenish%22,%22xPaddingObfsMode%22:true,%22xPaddingPlacement%22:%22queryInHeader%22%7D#KIX2"
	mappings, err := ParseSubscriptionData([]byte(input), "inline")
	if err != nil {
		t.Fatal(err)
	}
	if len(mappings) != 1 {
		t.Fatalf("parsed nodes=%d, want 1", len(mappings))
	}
	mapping := mappings[0]
	if mapping["type"] != "vless" || mapping["network"] != "xhttp" || mapping["server"] != "45.78.54.163" || mapping["port"] != 29896 {
		t.Fatalf("unexpected XHTTP mapping: %#v", mapping)
	}
	if mapping["servername"] != "hidnsxhttp.stevesteven.hidns.co" {
		t.Fatalf("SNI was not preserved: %#v", mapping["servername"])
	}
	opts, ok := mapping["xhttp-opts"].(map[string]any)
	if !ok {
		t.Fatalf("missing xhttp-opts: %#v", mapping)
	}
	want := map[string]any{
		"host":                "hidnsxhttp.stevesteven.hidns.co",
		"path":                "/proxyip=sjc.o00o.ooo",
		"mode":                "stream-one",
		"x-padding-header":    "9a6e99",
		"x-padding-key":       "_e9b468",
		"x-padding-method":    "tokenish",
		"x-padding-obfs-mode": true,
		"x-padding-placement": "queryInHeader",
	}
	for key, expected := range want {
		if got := opts[key]; got != expected {
			t.Errorf("xhttp-opts[%q]=%#v, want %#v", key, got, expected)
		}
	}
}
