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
