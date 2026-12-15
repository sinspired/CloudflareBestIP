// SPDX-License-Identifier: GPL-3.0-only
package edgetunnel

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestOverrideProxyIPPreservesTransportQuery(t *testing.T) {
	input := "vless://2efd764d-0e7b-432d-a1db-afa71730993c@www.visa.com:2053?path=%2Fvless-argo%3Fed%3D2560&security=tls&encryption=none&host=122.twperfect.com&sni=122.twperfect.com&type=ws#node"
	got, err := OverrideProxyIP(input, "162.159.136.212")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	path := u.Query().Get("path")
	if path != "/vless-argo?ed=2560&proxyip=162.159.136.212:443" {
		t.Fatalf("unexpected injected path: %q", path)
	}
	if u.Query().Get("security") != "tls" || u.Query().Get("host") != "122.twperfect.com" || u.Query().Get("sni") != "122.twperfect.com" {
		t.Fatal("injection changed unrelated transport settings")
	}
}

func TestOverrideProxyIPUsesPathMarkerWithoutQuery(t *testing.T) {
	input := "vless://2efd764d-0e7b-432d-a1db-afa71730993c@example.com:443?path=%2Fvless-argo&type=ws"
	got, err := OverrideProxyIP(input, "proxyip.cmliussss.net")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if path := u.Query().Get("path"); path != "/vless-argo/proxyip=proxyip.cmliussss.net:443" {
		t.Fatalf("unexpected injected path: %q", path)
	}
}

func TestOverrideProxyIPRealityXHTTPPreservesExtraAndInjectsPath(t *testing.T) {
	const extra = `{"xPaddingObfsMode":true,"xPaddingMethod":"tokenish","xPaddingPlacement":"queryInHeader","xPaddingHeader":"9a6e99","xPaddingKey":"_e9b468","xmux":{"maxConnections":1,"maxConcurrency":0,"cMaxReuseTimes":0,"hMaxRequestTimes":0,"hMaxReusableSecs":3600,"hKeepAlivePeriod":0}}`
	input := "vless://a9a6e99f-1338-4afc-8de3-1e9b46875de5@104.16.184.241:443?security=reality&type=xhttp&mode=stream-one&extra=" + url.QueryEscape(extra) + "&host=edtwin.stevecf.workers.dev&fp=chrome&sni=edtwin.stevecf.workers.dev&path=%2F&encryption=none&alpn=h3&pbk=public-key&sid=short-id#HKG-HK-IPv4"
	got, err := OverrideProxyIP(input, "sjc.o00o.ooo")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if path := q.Get("path"); path != "/proxyip=sjc.o00o.ooo:443" {
		t.Fatalf("REALITY + XHTTP ProxyIP path = %q", path)
	}
	for key, want := range map[string]string{
		"security": "reality", "type": "xhttp", "mode": "stream-one",
		"host": "edtwin.stevecf.workers.dev", "sni": "edtwin.stevecf.workers.dev",
		"fp": "chrome", "pbk": "public-key", "sid": "short-id", "encryption": "none",
	} {
		if got := q.Get(key); got != want {
			t.Errorf("query %s changed: got %q, want %q", key, got, want)
		}
	}
	var gotExtra map[string]any
	if err := json.Unmarshal([]byte(q.Get("extra")), &gotExtra); err != nil {
		t.Fatalf("XHTTP extra JSON became invalid: %v (%q)", err, q.Get("extra"))
	}
	if gotExtra["xPaddingObfsMode"] != true || gotExtra["xPaddingMethod"] != "tokenish" || gotExtra["xPaddingPlacement"] != "queryInHeader" || gotExtra["xPaddingHeader"] != "9a6e99" || gotExtra["xPaddingKey"] != "_e9b468" {
		t.Fatalf("XHTTP padding settings changed: %#v", gotExtra)
	}
	xmux, ok := gotExtra["xmux"].(map[string]any)
	if !ok || xmux["maxConnections"] != float64(1) || xmux["maxConcurrency"] != float64(0) || xmux["hMaxReusableSecs"] != float64(3600) {
		t.Fatalf("XHTTP xmux settings changed: %#v", gotExtra["xmux"])
	}
}

func TestOverrideProxyIPCreatesMissingXHTTPPath(t *testing.T) {
	input := "vless://2efd764d-0e7b-432d-a1db-afa71730993c@example.com:8443?security=reality&type=xhttp&host=cdn.example.com&sni=origin.example.com"
	got, err := OverrideProxyIP(input, "1.1.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if path := u.Query().Get("path"); path != "/proxyip=1.1.1.1:443" {
		t.Fatalf("missing XHTTP path was not created: %q", path)
	}
	if u.Query().Get("type") != "xhttp" || u.Query().Get("host") != "cdn.example.com" || u.Query().Get("sni") != "origin.example.com" {
		t.Fatalf("creating a path changed other transport settings: %q", got)
	}
}

func TestOverrideProxyIPCreatesMissingWSPath(t *testing.T) {
	input := "vless://1e6a2bfe-1b28-4924-8f9c-b8190f0fbe5d@104.25.255.227:2096?encryption=none&fp=chrome&host=tian.xiaoyaozi.cloud-ip.cc&security=tls&sni=tian.xiaoyaozi.cloud-ip.cc&type=ws#US_1"
	got, err := OverrideProxyIP(input, "47.75.104.211:443")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if path := q.Get("path"); path != "/proxyip=47.75.104.211:443" {
		t.Fatalf("missing WS path was not created: %q", path)
	}
	if q.Get("type") != "ws" || q.Get("host") != "tian.xiaoyaozi.cloud-ip.cc" || q.Get("sni") != "tian.xiaoyaozi.cloud-ip.cc" {
		t.Fatalf("creating a WS path changed unrelated parameters: %q", got)
	}
}

func TestOverrideProxyIPMappingCreatesMissingWSPath(t *testing.T) {
	mapping := map[string]any{
		"type": "vless", "uuid": "1e6a2bfe-1b28-4924-8f9c-b8190f0fbe5d",
		"server": "104.25.255.227", "port": 2096, "network": "ws", "tls": true,
		"servername": "tian.xiaoyaozi.cloud-ip.cc",
		"ws-opts":    map[string]any{"headers": map[string]any{"Host": "tian.xiaoyaozi.cloud-ip.cc"}},
	}
	if err := OverrideProxyIPMapping(mapping, "47.75.104.211:443"); err != nil {
		t.Fatal(err)
	}
	wsOptions := mappingMap(mapping["ws-opts"])
	if got := fmt.Sprint(wsOptions["path"]); got != "/proxyip=47.75.104.211:443" {
		t.Fatalf("missing ws-opts.path was not created: %q", got)
	}
	if got := mappingMap(wsOptions["headers"])["Host"]; got != "tian.xiaoyaozi.cloud-ip.cc" {
		t.Fatalf("WS Host changed during path injection: %v", got)
	}
	if _, exists := mapping["path"]; exists {
		t.Fatal("ProxyIP path must not be written to the top-level mapping")
	}
}

func TestOverrideProxyIPDoesNotInventPathForTCPReality(t *testing.T) {
	input := "vless://2efd764d-0e7b-432d-a1db-afa71730993c@example.com:443?security=reality&type=tcp&sni=origin.example.com"
	if _, err := OverrideProxyIP(input, "1.1.1.1:443"); err == nil {
		t.Fatal("TCP/REALITY must not receive a synthetic transport path")
	}
}

func TestNormalizeProxyEndpointDefaultsBareHostnameTo443(t *testing.T) {
	got, err := normalizeProxyEndpoint("proxyip.cmliussss.net")
	if err != nil {
		t.Fatal(err)
	}
	if got != "proxyip.cmliussss.net:443" {
		t.Fatalf("got %q", got)
	}
}

func TestOverrideProxyIPPreservesFullVLESSTransportParameters(t *testing.T) {
	input := "vless://2efd764d-0e7b-432d-a1db-afa71730993c@www.visa.com:2053?path=%2Fvless-argo%3Fed%3D2560&security=tls&encryption=none&insecure=0&host=122.twperfect.com&fp=firefox&type=ws&allowInsecure=0&sni=122.twperfect.com#FreeV2rayNode-US-Google_Cloud"
	got, err := OverrideProxyIP(input, "162.159.136.212")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Host != "www.visa.com:2053" {
		t.Fatalf("server changed: %q", u.Host)
	}
	if q.Get("path") != "/vless-argo?ed=2560&proxyip=162.159.136.212:443" {
		t.Fatalf("unexpected injected path: %q", q.Get("path"))
	}
	for key, want := range map[string]string{
		"security": "tls", "encryption": "none", "insecure": "0", "host": "122.twperfect.com",
		"fp": "firefox", "type": "ws", "allowInsecure": "0", "sni": "122.twperfect.com",
	} {
		if got := q.Get(key); got != want {
			t.Errorf("%s changed: got %q, want %q", key, got, want)
		}
	}
	if u.Fragment != "FreeV2rayNode-US-Google_Cloud" {
		t.Fatalf("fragment changed: %q", u.Fragment)
	}
}

func TestInjectedProxyIPSurvivesSubscriptionParsing(t *testing.T) {
	input := "vless://2efd764d-0e7b-432d-a1db-afa71730993c@www.visa.com:2053?path=%2Fvless-argo%3Fed%3D2560&security=tls&host=122.twperfect.com&sni=122.twperfect.com&type=ws"
	injected, err := OverrideProxyIP(input, "1.1.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := ParseSubscription(injected)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 {
		t.Fatalf("parsed %d nodes, want 1", len(nodes))
	}
	wantPath := "/vless-argo?ed=2560&proxyip=1.1.1.1:443"
	if nodes[0].Path != wantPath {
		t.Fatalf("parsed path = %q, want %q", nodes[0].Path, wantPath)
	}
	if got := ExtractProxyIP(injected); got != "1.1.1.1:443" {
		t.Fatalf("ExtractProxyIP() = %q", got)
	}
}

func TestOverrideServerPreservesEdgeTunnelTransportParameters(t *testing.T) {
	input := "vless://2efd764d-0e7b-432d-a1db-afa71730993c@www.visa.com:2053?path=%2Fvless-argo%3Fed%3D2560&security=tls&encryption=none&insecure=0&host=122.twperfect.com&fp=firefox&type=ws&allowInsecure=0&sni=122.twperfect.com#FreeV2rayNode-US-Google_Cloud"
	got, err := OverrideServer(input, "1.1.1.1:8443")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "1.1.1.1:8443" {
		t.Fatalf("server = %q, want %q", u.Host, "1.1.1.1:8443")
	}
	q := u.Query()
	for key, want := range map[string]string{
		"path": "/vless-argo?ed=2560", "security": "tls", "encryption": "none", "insecure": "0",
		"host": "122.twperfect.com", "fp": "firefox", "type": "ws", "allowInsecure": "0", "sni": "122.twperfect.com",
	} {
		if got := q.Get(key); got != want {
			t.Errorf("%s changed: got %q, want %q", key, got, want)
		}
	}
	if u.Fragment != "FreeV2rayNode-US-Google_Cloud" {
		t.Fatalf("fragment changed: %q", u.Fragment)
	}
}

func TestOverrideServerWithoutCandidatePortKeepsOriginalPort(t *testing.T) {
	input := "vless://2efd764d-0e7b-432d-a1db-afa71730993c@www.visa.com:2053?security=tls&type=ws"
	got, err := OverrideServer(input, "162.159.136.212")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "162.159.136.212:2053" {
		t.Fatalf("server = %q, want %q", u.Host, "162.159.136.212:2053")
	}
}

func TestOverrideProxyIPMappingRejectsAmbiguousTransportWhenNetworkMissing(t *testing.T) {
	mapping := map[string]any{
		"type":       "vless",
		"ws-opts":    map[string]any{"path": "/ws"},
		"xhttp-opts": map[string]any{"path": "/xhttp", "mode": "packet-up"},
	}
	if err := OverrideProxyIPMapping(mapping, "1.1.1.1:443"); err == nil {
		t.Fatal("ambiguous transport must not silently inject into an arbitrary option map")
	}
	if _, exists := mapping["path"]; exists {
		t.Fatalf("ProxyIP must never be written to a top-level path: %#v", mapping)
	}
	ws := mappingMap(mapping["ws-opts"])
	xhttp := mappingMap(mapping["xhttp-opts"])
	if ws["path"] != "/ws" || xhttp["path"] != "/xhttp" || xhttp["mode"] != "packet-up" {
		t.Fatalf("ambiguous injection must leave all transport options untouched: %#v", mapping)
	}
}

func TestOverrideProxyIPMappingDoesNotGuessForExplicitTCPNetwork(t *testing.T) {
	mapping := map[string]any{
		"type":    "vless",
		"network": "tcp",
		"ws-opts": map[string]any{"path": "/unused-ws"},
	}
	if err := OverrideProxyIPMapping(mapping, "1.1.1.1:443"); err == nil {
		t.Fatal("explicit tcp network must not inject into stale ws-opts")
	}
	options := mappingMap(mapping["ws-opts"])
	if options["path"] != "/unused-ws" {
		t.Fatalf("dormant ws path was changed: %#v", mapping)
	}
	if _, exists := mapping["path"]; exists {
		t.Fatalf("unexpected top-level path: %#v", mapping)
	}
}

func TestOverrideProxyIPMappingSupportsMihomoTransportOptions(t *testing.T) {
	tests := []struct {
		name    string
		mapping map[string]any
		pathKey string
		want    string
	}{
		{name: "ws", mapping: map[string]any{"type": "vless", "network": "ws", "ws-opts": map[string]any{"path": "/ws", "headers": map[string]any{"Host": "cdn.example.com"}}}, pathKey: "ws-opts"},
		{name: "http", mapping: map[string]any{"type": "vless", "network": "http", "http-opts": map[string]any{"path": []any{"/http"}}}, pathKey: "http-opts"},
		{name: "grpc", mapping: map[string]any{"type": "vless", "network": "grpc", "grpc-opts": map[string]any{"grpc-service-name": "edge"}}, pathKey: "grpc-opts", want: "grpc-service-name"},
		{name: "xhttp", mapping: map[string]any{"type": "vless", "network": "xhttp", "xhttp-opts": map[string]any{"path": "/xhttp", "mode": "packet-up"}}, pathKey: "xhttp-opts"},
		{name: "http-upgrade", mapping: map[string]any{"type": "vless", "network": "httpupgrade", "http-upgrade-opts": map[string]any{"path": "/upgrade"}}, pathKey: "http-upgrade-opts"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := OverrideProxyIPMapping(tt.mapping, "1.1.1.1:443"); err != nil {
				t.Fatal(err)
			}
			options := mappingMap(tt.mapping[tt.pathKey])
			field := tt.want
			if field == "" {
				field = "path"
			}
			var actual string
			switch value := options[field].(type) {
			case string:
				actual = value
			case []any:
				if len(value) > 0 {
					actual, _ = value[0].(string)
				}
			}
			if !strings.Contains(actual, "/proxyip=1.1.1.1:443") {
				t.Fatalf("ProxyIP marker missing from %s: %q", field, actual)
			}
			if tt.name == "xhttp" && options["mode"] != "packet-up" {
				t.Fatalf("XHTTP mode was changed: %#v", options)
			}
		})
	}
}

func TestOverrideProxyIPMappingRealityXHTTPPreservesOptions(t *testing.T) {
	reality := map[string]any{"public-key": "public-key", "short-id": "short-id"}
	xhttp := map[string]any{
		"path": "/", "host": "edtwin.stevecf.workers.dev", "mode": "stream-one",
		"x-padding-obfs-mode": true, "x-padding-method": "tokenish",
		"x-padding-placement": "queryInHeader", "x-padding-header": "9a6e99",
		"x-padding-key": "_e9b468",
		"reuse-settings": map[string]any{
			"max-connections": "1", "max-concurrency": "0", "c-max-reuse-times": "0",
			"h-max-request-times": "0", "h-max-reusable-secs": "3600", "h-keep-alive-period": 0,
		},
	}
	mapping := map[string]any{
		"type": "vless", "network": "xhttp", "tls": true,
		"reality-opts": reality, "xhttp-opts": xhttp,
		"servername": "edtwin.stevecf.workers.dev",
	}
	if err := OverrideProxyIPMapping(mapping, "sjc.o00o.ooo"); err != nil {
		t.Fatal(err)
	}
	gotXHTTP := mappingMap(mapping["xhttp-opts"])
	if got := gotXHTTP["path"]; got != "/proxyip=sjc.o00o.ooo:443" {
		t.Fatalf("XHTTP Path injected at wrong value: %v", got)
	}
	for key, want := range map[string]any{
		"host": "edtwin.stevecf.workers.dev", "mode": "stream-one",
		"x-padding-obfs-mode": true, "x-padding-method": "tokenish",
		"x-padding-placement": "queryInHeader", "x-padding-header": "9a6e99",
		"x-padding-key": "_e9b468",
	} {
		if gotXHTTP[key] != want {
			t.Errorf("xhttp-opts.%s changed: got %#v, want %#v", key, gotXHTTP[key], want)
		}
	}
	gotReuse := mappingMap(gotXHTTP["reuse-settings"])
	if gotReuse["max-connections"] != "1" || gotReuse["h-max-reusable-secs"] != "3600" {
		t.Errorf("XHTTP reuse-settings changed: %#v", gotReuse)
	}
	gotReality := mappingMap(mapping["reality-opts"])
	if gotReality["public-key"] != "public-key" || gotReality["short-id"] != "short-id" {
		t.Errorf("REALITY credentials changed: %#v", gotReality)
	}
	if _, exists := mapping["path"]; exists {
		t.Fatal("ProxyIP Path must not be written to the top-level mapping")
	}
}

func TestOverrideProxyIPMappingNeverWritesTopLevelPath(t *testing.T) {
	mapping := map[string]any{
		"type":    "vless",
		"network": "xhttp",
		"server":  "edge.example.com",
		"xhttp-opts": map[string]any{
			"path": "/edge",
			"mode": "packet-up",
		},
	}
	if err := OverrideProxyIPMapping(mapping, "1.1.1.1:443"); err != nil {
		t.Fatal(err)
	}
	if _, exists := mapping["path"]; exists {
		t.Fatalf("unexpected top-level path after injection: %#v", mapping)
	}
	options := mappingMap(mapping["xhttp-opts"])
	path, _ := options["path"].(string)
	if !strings.Contains(path, "/proxyip=1.1.1.1:443") || options["mode"] != "packet-up" {
		t.Fatalf("XHTTP path/mode not preserved: %#v", options)
	}
}

func TestOverrideProxyIPMappingTreatsNullPathAsEmpty(t *testing.T) {
	mapping := map[string]any{
		"type":       "vless",
		"network":    "xhttp",
		"xhttp-opts": map[string]any{"path": nil, "mode": "stream"},
	}
	if err := OverrideProxyIPMapping(mapping, "1.1.1.1:443"); err != nil {
		t.Fatal(err)
	}
	options := mappingMap(mapping["xhttp-opts"])
	path, _ := options["path"].(string)
	if !strings.Contains(path, "/proxyip=1.1.1.1:443") || options["mode"] != "stream" {
		t.Fatalf("null XHTTP path was not safely initialized: %#v", options)
	}
	if _, exists := mapping["path"]; exists {
		t.Fatalf("ProxyIP must not be written to top-level path: %#v", mapping)
	}
}

func TestOverrideProxyIPMappingUsesShadowsocksV2RayPluginPath(t *testing.T) {
	mapping := map[string]any{
		"type":        "ss",
		"plugin":      "v2ray-plugin",
		"network":     "ws",
		"plugin-opts": map[string]any{"path": "/ws", "host": "cdn.example.com"},
	}
	if err := OverrideProxyIPMapping(mapping, "1.1.1.1:443"); err != nil {
		t.Fatal(err)
	}
	options := mappingMap(mapping["plugin-opts"])
	path, _ := options["path"].(string)
	if !strings.Contains(path, "/proxyip=1.1.1.1:443") || options["host"] != "cdn.example.com" {
		t.Fatalf("Shadowsocks plugin options not preserved: %#v", options)
	}
	if _, exists := mapping["path"]; exists {
		t.Fatalf("unexpected top-level path: %#v", mapping)
	}
}

func TestOverrideProxyIPMappingCreatesMissingXHTTPOptsAndPath(t *testing.T) {
	mapping := map[string]any{"type": "vless", "network": "xhttp"}
	if err := OverrideProxyIPMapping(mapping, "1.1.1.1:443"); err != nil {
		t.Fatal(err)
	}
	options := mappingMap(mapping["xhttp-opts"])
	path, ok := options["path"].(string)
	if !ok || path != "/proxyip=1.1.1.1:443" {
		t.Fatalf("missing xhttp-opts.path was not created inside the active transport: %#v", mapping)
	}
	if _, exists := mapping["path"]; exists {
		t.Fatalf("ProxyIP marker must not be written to the top-level path: %#v", mapping)
	}
}

func TestOverrideProxyIPMappingInjectsIntoEmptyTransportPath(t *testing.T) {
	mapping := map[string]any{
		"type": "vless", "network": "xhttp",
		"xhttp-opts": map[string]any{"path": "", "mode": "stream-one"},
	}
	if err := OverrideProxyIPMapping(mapping, "1.1.1.1:443"); err != nil {
		t.Fatal(err)
	}
	options := mappingMap(mapping["xhttp-opts"])
	path, _ := options["path"].(string)
	if !strings.Contains(path, "/proxyip=1.1.1.1:443") {
		t.Fatalf("empty XHTTP path should receive ProxyIP marker: %#v", mapping)
	}
	if options["mode"] != "stream-one" {
		t.Fatalf("XHTTP mode should be preserved: %#v", options)
	}
}
