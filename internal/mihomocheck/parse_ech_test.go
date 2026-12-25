// SPDX-License-Identifier: GPL-3.0-only
package mihomocheck

import (
	"net/url"
	"testing"
)

const echTestUUID = "123e4567-e89b-12d3-a456-426614174000"

func TestParseSubscriptionDataRestoresECHFromVLESSURI(t *testing.T) {
	input := "vless://" + echTestUUID + "@ech.example.com:443?encryption=none&security=tls&sni=origin.example.com&ech=YWJjZGVmZw#ech-node"
	mappings, err := ParseSubscriptionData([]byte(input), "ech-uri")
	if err != nil {
		t.Fatal(err)
	}
	if len(mappings) != 1 {
		t.Fatalf("解析节点数量=%d，期望 1 个：%#v", len(mappings), mappings)
	}
	mapping := mappings[0]
	if mapping["tls"] != true {
		t.Fatalf("ECH 节点应明确启用 TLS：%#v", mapping)
	}
	opts, ok := mapping["ech-opts"].(map[string]any)
	if !ok {
		t.Fatalf("Mihomo 转换结果缺少 ech-opts：%#v", mapping)
	}
	if opts["enable"] != true || opts["config"] != "YWJjZGVmZw" {
		t.Fatalf("静态 ECHConfigList 转换错误：%#v", opts)
	}
}

func TestParseSubscriptionDataRestoresECHQueryServerName(t *testing.T) {
	echValue := url.QueryEscape("ech-query.example.com+https://dns.example.com/dns-query")
	input := "vless://" + echTestUUID + "@ech.example.com:443?security=tls&ech=" + echValue
	mappings, err := ParseSubscriptionData([]byte(input), "ech-dns-uri")
	if err != nil {
		t.Fatal(err)
	}
	if len(mappings) != 1 {
		t.Fatalf("解析节点数量=%d，期望 1 个：%#v", len(mappings), mappings)
	}
	opts, ok := mappings[0]["ech-opts"].(map[string]any)
	if !ok || opts["enable"] != true || opts["query-server-name"] != "ech-query.example.com" {
		t.Fatalf("ECH DNS 查询域名转换错误：%#v", mappings[0])
	}
}

func TestPatchMihomoECHOptionsMatchesEachSourceURI(t *testing.T) {
	firstURI := "vless://" + echTestUUID + "@same.example.com:443?security=tls&ech=first-config#first"
	secondURI := "vless://" + echTestUUID + "@same.example.com:443?security=tls&ech=second-config#second"
	mappings := []map[string]any{
		{"type": "vless", "name": "first", "server": "same.example.com", "port": 443, "uuid": echTestUUID},
		{"type": "vless", "name": "second", "server": "same.example.com", "port": 443, "uuid": echTestUUID},
	}
	patchMihomoECHOptions(mappings, []string{firstURI, secondURI})
	for index, expected := range []string{"first-config", "second-config"} {
		opts, ok := mappings[index]["ech-opts"].(map[string]any)
		if !ok || opts["config"] != expected {
			t.Errorf("节点 %d 的 ECH 配置=%#v，期望 %q", index, mappings[index]["ech-opts"], expected)
		}
	}
}

func TestParseProxyURIECHEnablesTLSAndSupportsBooleanValues(t *testing.T) {
	mapping, err := parseProxyURI("vless://" + echTestUUID + "@ech.example.com:443?ech=true")
	if err != nil {
		t.Fatal(err)
	}
	if mapping["tls"] != true {
		t.Fatalf("ech=true 应启用 TLS：%#v", mapping)
	}
	opts, ok := mapping["ech-opts"].(map[string]any)
	if !ok || opts["enable"] != true {
		t.Fatalf("ech=true 转换错误：%#v", mapping)
	}

	mapping, err = parseProxyURI("vless://" + echTestUUID + "@ech.example.com:443?security=tls&ech=false")
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := mapping["ech-opts"]; exists {
		t.Fatalf("ech=false 不应生成 ech-opts：%#v", mapping)
	}
}

func TestPatchMihomoECHOptionsDoesNotShiftWhenNeighbourHasNoECH(t *testing.T) {
	plainURI := "vless://" + echTestUUID + "@same.example.com:443?security=tls#plain"
	echURI := "vless://" + echTestUUID + "@same.example.com:443?security=tls&ech=ech-config#ech"
	mappings := []map[string]any{
		{"type": "vless", "name": "plain", "server": "same.example.com", "port": 443, "uuid": echTestUUID},
		{"type": "vless", "name": "ech", "server": "same.example.com", "port": 443, "uuid": echTestUUID},
	}
	patchMihomoECHOptions(mappings, []string{plainURI, echURI})
	if _, exists := mappings[0]["ech-opts"]; exists {
		t.Fatalf("不带 ECH 的节点不应继承相邻节点配置：%#v", mappings[0])
	}
	opts, ok := mappings[1]["ech-opts"].(map[string]any)
	if !ok || opts["config"] != "ech-config" {
		t.Fatalf("ECH 配置未匹配到正确节点：%#v", mappings[1])
	}
}

func TestParseECHParamPreservesBase64PlusCharacters(t *testing.T) {
	opts := parseECHParam("YWJj+ZGVm/gh=")
	if opts["config"] != "YWJj+ZGVm/gh=" || opts["enable"] != true {
		t.Fatalf("静态 ECHConfigList 中的加号不应被误识别为 DNS 分隔符：%#v", opts)
	}
}
