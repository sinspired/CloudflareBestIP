// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

const testEdgeTunnelURI = "vless://2efd764d-0e7b-432d-a1db-afa71730993c@www.visa.com:2053?path=%2Fvless-argo%3Fed%3D2560&security=tls&encryption=none&host=122.twperfect.com&sni=122.twperfect.com&type=ws#test-node"
const testEdgeTunnelSecondURI = "vless://2efd764d-0e7b-432d-a1db-afa71730993c@www.microsoft.com:2053?path=%2Fvless-argo%3Fed%3D2560&security=tls&encryption=none&host=122.twperfect.com&sni=122.twperfect.com&type=ws#test-node-2"

func testEdgeTunnelSubscription() []byte {
	return []byte(testEdgeTunnelURI + "\n" + testEdgeTunnelSecondURI)
}

func TestMihomoChatGPTHomeCanPassWhenTraceTLSFails(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "chatgpt.com" && req.URL.Path == "/cdn-cgi/trace" {
			return nil, errors.New("x509: certificate is valid for wwwqa.microsoft.com, not chatgpt.com")
		}
		if req.URL.Host == "chatgpt.com" && req.URL.Path == "/" {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"cookie_consent_required":false}`)),
				Request:    req,
			}, nil
		}
		t.Fatalf("unexpected ChatGPT probe: %s", req.URL)
		return nil, nil
	})}
	check := checkChatGPTHome(context.Background(), client)
	if !check.OK || check.Error != nil {
		t.Fatalf("ChatGPT homepage should pass independently of Trace TLS failure: %+v", check)
	}
	if check.TraceError == nil {
		t.Fatal("expected ChatGPT Trace TLS failure to remain visible as separate evidence")
	}
}

func TestMihomoOpenAIAvailabilityUsesChatGPTHomeAsWebSignal(t *testing.T) {
	webOK, clientReady := mihomoOpenAIAvailability(false, false, true)
	if !webOK || clientReady {
		t.Fatalf("homepage-only signal = web %t, client %t; want web available and client not confirmed", webOK, clientReady)
	}
	webOK, clientReady = mihomoOpenAIAvailability(true, true, false)
	if !webOK || !clientReady {
		t.Fatalf("both regional signals = web %t, client %t; want both available", webOK, clientReady)
	}
	webOK, clientReady = mihomoOpenAIAvailability(false, false, false)
	if webOK || clientReady {
		t.Fatalf("no positive signal = web %t, client %t; want both false", webOK, clientReady)
	}
}

func TestNormalizeMihomoServerFallbackCandidates(t *testing.T) {
	candidates, rejected := normalizeMihomoServerFallbackCandidates("104.16.184.241:443\n[2606:4700::1]:8443\n104.16.184.241:443\ninvalid/path")
	if len(candidates) != 2 {
		t.Fatalf("normalized %d candidates, want 2: %v", len(candidates), candidates)
	}
	if candidates[0] != "104.16.184.241:443" || candidates[1] != "[2606:4700::1]:8443" {
		t.Fatalf("unexpected normalized Server candidates: %v", candidates)
	}
	if len(rejected) != 1 || !strings.Contains(rejected[0], "invalid/path") {
		t.Fatalf("rejected candidates = %v, want one invalid address", rejected)
	}

	tasks := []mihomoTask{{proxyIP: "66.253.43.133:443", proxyIPServerFallbacks: []string{"edge.example:443"}}, {baseline: true}}
	added, rejected := appendMihomoServerFallbackCandidates(tasks, "104.16.184.241:443\nedge.example:443")
	if added != 1 || len(rejected) != 0 {
		t.Fatalf("append candidates = %d, rejected=%v; want one new last-resort candidate and none rejected", added, rejected)
	}
	if got := strings.Join(tasks[0].proxyIPServerFallbacks, ","); got != "edge.example:443" {
		t.Fatalf("subscription sibling Server fallback order changed: %q", got)
	}
	if got := strings.Join(tasks[0].proxyIPServerLastResortFallbacks, ","); got != "104.16.184.241:443" {
		t.Fatalf("previous optimized IPs should be stored as last resort, got %q", got)
	}
	if len(tasks[1].proxyIPServerFallbacks) != 0 || len(tasks[1].proxyIPServerLastResortFallbacks) != 0 {
		t.Fatalf("baseline should not receive Server fallback candidates: %+v", tasks[1])
	}
}

func TestMihomoCredentialIDSupportsVLESSAndTrojanWithoutExposingSecrets(t *testing.T) {
	vlessA := map[string]any{
		"type": "vless",
		"uuid": "2efd764d-0e7b-432d-a1db-afa71730993c",
	}
	vlessB := map[string]any{
		"type": "vless",
		"uuid": "2efd764d-0e7b-432d-a1db-afa71730993c",
	}
	trojanA := map[string]any{"type": "trojan", "password": "a-private-trojan-password"}
	trojanB := map[string]any{"type": "trojan", "password": "a-private-trojan-password"}
	trojanOther := map[string]any{"type": "trojan", "password": "different-password"}

	for name, mapping := range map[string]map[string]any{
		"vless":  vlessA,
		"trojan": trojanA,
	} {
		t.Run(name, func(t *testing.T) {
			has, identity := mihomoCredentialID(mapping)
			if !has || identity == "" {
				t.Fatalf("credential identity missing: has=%t identity=%q", has, identity)
			}
			for _, secret := range []string{mihomoMapString(mapping, "password"), mihomoMapString(mapping, "uuid")} {
				if secret != "" && strings.Contains(identity, secret) {
					t.Fatalf("credential identity exposes raw credential: %q", identity)
				}
			}
		})
	}
	_, vlessID := mihomoCredentialID(vlessA)
	_, sameVLESSID := mihomoCredentialID(vlessB)
	_, trojanID := mihomoCredentialID(trojanA)
	_, sameTrojanID := mihomoCredentialID(trojanB)
	_, otherTrojanID := mihomoCredentialID(trojanOther)
	if vlessID != sameVLESSID || trojanID != sameTrojanID || trojanID == otherTrojanID {
		t.Fatalf("credential identities are not stable/distinct: VLESS=%q/%q Trojan=%q/%q/%q", vlessID, sameVLESSID, trojanID, sameTrojanID, otherTrojanID)
	}
	if has, identity := mihomoCredentialID(map[string]any{"type": "trojan"}); has || identity != "" {
		t.Fatalf("empty Trojan credential should not be eligible: has=%t identity=%q", has, identity)
	}
}

func TestMihomoRealityXHTTPUsesSharedSNIWhenHostIsOmitted(t *testing.T) {
	const uuid = "f8d52ece-fad4-478d-875d-df6eed3befa7"
	const sni = "cdn.study.golangwikito.cfd"
	mappings := []map[string]any{
		{
			"type": "vless", "uuid": uuid, "server": "r8.pythonmakemigreat.wiki", "port": 8443,
			"network": "xhttp", "tls": true, "servername": sni,
			"reality-opts": map[string]any{"public-key": "test-key", "short-id": "abcd"},
			"xhttp-opts":   map[string]any{"path": "/", "mode": "packet-up"},
		},
		{
			"type": "vless", "uuid": uuid, "server": "155.212.186.109", "port": 8443,
			"network": "xhttp", "tls": true, "servername": sni,
			"reality-opts": map[string]any{"public-key": "test-key", "short-id": "abcd"},
			"xhttp-opts":   map[string]any{"path": "/", "mode": "packet-up"},
		},
	}
	firstIdentity := mihomoEdgeTunnelIdentity(mappings[0])
	if firstIdentity == "" || firstIdentity != mihomoEdgeTunnelIdentity(mappings[1]) {
		t.Fatalf("REALITY + XHTTP nodes without Host but with shared SNI should share identity: %q / %q", firstIdentity, mihomoEdgeTunnelIdentity(mappings[1]))
	}
	groups := mihomoSharedEdgeTunnelGroups(mappings)
	if len(groups) != 1 || len(groups[0]) != 2 {
		t.Fatalf("shared REALITY + XHTTP group was not recognized: %#v", groups)
	}

	tasks, notes, err := buildMihomoTasksFromMappingsForSource(mappings, nil, []string{"66.253.43.133:443"}, "proxyip", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 3 || tasks[2].proxyIP == "" {
		t.Fatalf("want 2 original baselines plus 1 shared ProxyIP variant, got %d tasks; notes=%v", len(tasks), notes)
	}
	if !tasks[2].proxyIPOverride {
		t.Fatal("injected ProxyIP task should be marked as a ProxyIP replacement")
	}
	if tasks[0].proxyIPOverride || tasks[1].proxyIPOverride {
		t.Fatal("original baseline tasks must not be marked as ProxyIP replacements")
	}
	xhttp := mihomoNestedMap(tasks[2].mapping, "xhttp-opts")
	if !strings.Contains(mihomoMapString(xhttp, "path"), "proxyip=66.253.43.133:443") {
		t.Fatalf("ProxyIP marker should be added to xhttp-opts.path: %#v", tasks[2].mapping)
	}
	if got := tasks[2].proxyIPServerFallbacks; len(got) != 1 || got[0] != "155.212.186.109:8443" {
		t.Fatalf("same SNI+UUID Server should be the fallback: %v", got)
	}
}

func TestBuildMihomoTasksFindsLikelyXHTTPNodesInMixedSubscription(t *testing.T) {
	mappings := []map[string]any{
		{
			"type": "vless", "uuid": "123e4567-e89b-12d3-a456-426614174000", "server": "xhttp-one.example.com", "port": 443,
			"network": "xhttp", "tls": true, "servername": "cdn-one.example.com",
			"xhttp-opts": map[string]any{"host": "cdn-one.example.com", "path": "/one"},
		},
		{
			"type": "vless", "uuid": "123e4567-e89b-12d3-a456-426614174001", "server": "xhttp-two.example.com", "port": 443,
			"network": "xhttp", "tls": true, "servername": "cdn-two.example.com",
			"xhttp-opts": map[string]any{"host": "cdn-two.example.com", "path": "/two"},
		},
		{
			"type": "vless", "uuid": "123e4567-e89b-12d3-a456-426614174002", "server": "ordinary.example.com", "port": 443,
			"network": "ws", "tls": true, "servername": "origin.example.com",
			"ws-opts": map[string]any{"headers": map[string]any{"Host": "cdn.example.com"}, "path": "/ws"},
		},
	}
	tasks, _, err := buildMihomoTasksFromMappingsForSource(mappings, nil, []string{"66.253.43.133:443"}, "proxyip", true)
	if err != nil {
		t.Fatal(err)
	}
	var proxySources []string
	for _, item := range tasks {
		if !item.baseline && item.proxyIP != "" {
			proxySources = append(proxySources, item.sourceName)
		}
	}
	if len(proxySources) != 2 {
		t.Fatalf("only the two likely XHTTP nodes should be tried, got %d candidates: %v", len(proxySources), proxySources)
	}
	for _, source := range proxySources {
		if strings.Contains(source, "ordinary.example.com") {
			t.Fatalf("ordinary WS node should not be a singleton EdgeTunnel candidate: %v", proxySources)
		}
	}
}

func TestMihomoRealityTCPIsNotAProxyIPPathTransport(t *testing.T) {
	mapping := map[string]any{
		"type": "vless", "uuid": "f8d52ece-fad4-478d-875d-df6eed3befa7",
		"server": "109.66.98.47", "port": 443, "network": "tcp", "tls": true,
		"servername":   "76574ct.nl8.h1clayd.click",
		"reality-opts": map[string]any{"public-key": "test-key", "short-id": "abcd"},
	}
	if identity := mihomoEdgeTunnelIdentity(mapping); identity != "" {
		t.Fatalf("REALITY + TCP must not qualify for Path-based ProxyIP injection: %q", identity)
	}
	if mihomoProxyIPPathTransport("tcp") {
		t.Fatal("TCP must not be treated as a Path-capable transport")
	}
}

func TestBuildMihomoTasksSeparatesProxyIPEgressAndServerIngress(t *testing.T) {
	proxyTasks, _, err := buildMihomoTasks(testEdgeTunnelSubscription(), "", []string{"162.159.136.212"}, "proxyip")
	if err != nil {
		t.Fatal(err)
	}
	if len(proxyTasks) != 3 {
		t.Fatalf("ProxyIP mode produced %d tasks, want 2 baselines + one shared candidate", len(proxyTasks))
	}
	if !proxyTasks[0].baseline || !proxyTasks[0].skipCloudflareCheck || proxyTasks[0].serverConnectivity {
		t.Fatalf("unexpected ProxyIP baseline task flags: %+v", proxyTasks[0])
	}
	if !proxyTasks[1].baseline || !proxyTasks[1].skipCloudflareCheck || proxyTasks[1].serverConnectivity {
		t.Fatalf("unexpected second ProxyIP baseline task flags: %+v", proxyTasks[1])
	}
	if proxyTasks[2].baseline || !proxyTasks[2].skipCloudflareCheck || proxyTasks[2].serverConnectivity {
		t.Fatalf("unexpected ProxyIP candidate task flags: %+v", proxyTasks[2])
	}
	if proxyTasks[2].serverCandidate != "" || proxyTasks[2].proxyIP == "" {
		t.Fatalf("ProxyIP candidate was confused with Server candidate: %+v", proxyTasks[2])
	}
	if proxyTasks[0].sourceID == "" || proxyTasks[0].sourceID != proxyTasks[2].sourceID {
		t.Fatalf("ProxyIP baseline and candidate should share a comparison ID: baseline=%q candidate=%q", proxyTasks[0].sourceID, proxyTasks[2].sourceID)
	}

	serverTasks, _, err := buildMihomoTasks(testEdgeTunnelSubscription(), "", []string{"1.1.1.1:8443"}, "server")
	if err != nil {
		t.Fatal(err)
	}
	if len(serverTasks) != 3 {
		t.Fatalf("Server mode produced %d tasks, want 2 baselines + one shared candidate", len(serverTasks))
	}
	if !serverTasks[0].baseline || !serverTasks[0].serverConnectivity || serverTasks[0].skipCloudflareCheck {
		t.Fatalf("unexpected Server baseline task flags: %+v", serverTasks[0])
	}
	if !serverTasks[1].baseline || !serverTasks[1].serverConnectivity || serverTasks[1].skipCloudflareCheck {
		t.Fatalf("unexpected second Server baseline task flags: %+v", serverTasks[1])
	}
	if serverTasks[2].baseline || !serverTasks[2].serverOverride || !serverTasks[2].serverConnectivity || serverTasks[2].skipCloudflareCheck {
		t.Fatalf("unexpected Server candidate task flags: %+v", serverTasks[2])
	}
	if serverTasks[2].mapping["server"] != "1.1.1.1" || serverTasks[2].mapping["port"] != 8443 {
		t.Fatalf("Server candidate was not applied to the URI authority: server=%v port=%v", serverTasks[2].mapping["server"], serverTasks[2].mapping["port"])
	}
}

func TestBuildMihomoTasksUsesSharedEdgeTunnelProfileOnce(t *testing.T) {
	first := "vless://2efd764d-0e7b-432d-a1db-afa71730993c@www.visa.com:2053?path=%2Fvless-argo%3Fed%3D2560&security=tls&encryption=none&host=122.twperfect.com&sni=122.twperfect.com&type=ws#edge-a"
	second := "vless://2efd764d-0e7b-432d-a1db-afa71730993c@www.microsoft.com:2053?path=%2Fvless-argo%3Fed%3D2560&security=tls&encryption=none&host=122.twperfect.com&sni=122.twperfect.com&type=ws#edge-b"
	input := []byte(first + "\n" + second)

	serverCandidates := []string{"1.1.1.1:8443", "1.0.0.1:8443", "8.8.8.8:443"}
	serverTasks, notes, err := buildMihomoTasks(input, "", serverCandidates, "server")
	if err != nil {
		t.Fatal(err)
	}
	if len(serverTasks) != 2+len(serverCandidates) {
		t.Fatalf("shared EdgeTunnel Server mode generated %d tasks, want 2 baselines + %d shared variants; notes=%v", len(serverTasks), len(serverCandidates), notes)
	}
	baselineCount := 0
	var serverVariants []mihomoTask
	for _, item := range serverTasks {
		if item.baseline {
			baselineCount++
		} else {
			serverVariants = append(serverVariants, item)
		}
	}
	if baselineCount != 2 || len(serverVariants) != len(serverCandidates) {
		t.Fatalf("unexpected Server tasks: %d baselines, %d variants; want 2 and %d", baselineCount, len(serverVariants), len(serverCandidates))
	}
	for index, candidate := range serverCandidates {
		variant := serverVariants[index]
		if variant.serverCandidate != candidate {
			t.Fatalf("Server variant[%d] = %+v, want candidate %q", index, variant, candidate)
		}
	}

	proxyCandidates := []string{"23.141.4.185:443", "23.141.4.186:443", "23.141.4.187:443"}
	proxyTasks, proxyNotes, err := buildMihomoTasks(input, "", proxyCandidates, "proxyip")
	if err != nil {
		t.Fatal(err)
	}
	if len(proxyTasks) != 2+len(proxyCandidates) {
		t.Fatalf("shared EdgeTunnel ProxyIP mode generated %d tasks, want 2 baselines + %d independent candidate tasks; notes=%v", len(proxyTasks), len(proxyCandidates), proxyNotes)
	}
	var proxyBaselineCount int
	var proxyVariants []mihomoTask
	for index := range proxyTasks {
		if proxyTasks[index].baseline {
			proxyBaselineCount++
		} else {
			proxyVariants = append(proxyVariants, proxyTasks[index])
		}
	}
	if proxyBaselineCount != 2 || len(proxyVariants) != len(proxyCandidates) {
		t.Fatalf("unexpected shared EdgeTunnel ProxyIP task counts: %d baselines, %d variants; tasks=%#v", proxyBaselineCount, len(proxyVariants), proxyTasks)
	}
	for index, variant := range proxyVariants {
		if variant.proxyIP != proxyCandidates[index] || variant.baseline {
			t.Fatalf("ProxyIP variant[%d] = %q, want independent candidate %q", index, variant.proxyIP, proxyCandidates[index])
		}
	}
}

func TestBuildMihomoTasksGroupsEdgeTunnelProfilesInMixedSubscription(t *testing.T) {
	edgeA := "vless://2efd764d-0e7b-432d-a1db-afa71730993c@www.visa.com:2053?path=%2Fvless-argo%3Fed%3D2560&security=tls&encryption=none&host=122.twperfect.com&sni=122.twperfect.com&type=ws#edge-a"
	edgeB := "vless://2efd764d-0e7b-432d-a1db-afa71730993c@www.microsoft.com:2053?path=%2Fvless-argo%3Fed%3D2560&security=tls&encryption=none&host=122.twperfect.com&sni=122.twperfect.com&type=ws#edge-b"
	ordinary := "vless://aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa@ordinary.example.com:443?path=%2Fordinary&security=tls&encryption=none&host=ordinary.example.com&sni=ordinary.example.com&type=ws#ordinary"
	input := []byte(edgeA + "\n" + edgeB + "\n" + ordinary)
	candidates := []string{"1.1.1.1:8443", "1.0.0.1:8443"}

	serverTasks, _, err := buildMihomoTasks(input, "", candidates, "server")
	if err != nil {
		t.Fatal(err)
	}
	if len(serverTasks) != 3 {
		t.Fatalf("mixed Server mode generated %d tasks, want only 3 source-node checks because the whole subscription is not shared", len(serverTasks))
	}
	for _, item := range serverTasks {
		if !item.baseline || item.serverOverride {
			t.Fatalf("non-uniform subscription must not create Server replacements: %+v", item)
		}
	}

	proxyTasks, proxyNotes, err := buildMihomoTasks(input, "", candidates, "proxyip")
	if err != nil {
		t.Fatal(err)
	}
	if len(proxyTasks) != 3+len(candidates) {
		t.Fatalf("mixed ProxyIP mode generated %d tasks, want 3 baselines + %d independent candidates for the two-node shared-identity subset", len(proxyTasks), len(candidates))
	}
	var proxyVariants int
	for _, item := range proxyTasks {
		if item.proxyIP != "" {
			proxyVariants++
			if len(item.proxyIPServerFallbacks) != 1 || item.proxyIPServerFallbacks[0] != "www.microsoft.com:2053" {
				t.Fatalf("same-identity EdgeTunnel subset should keep sibling Server as fallback: %+v", item.proxyIPServerFallbacks)
			}
		}
	}
	if proxyVariants != len(candidates) || !strings.Contains(strings.Join(proxyNotes, " "), "其他普通节点跳过 ProxyIP") {
		t.Fatalf("mixed source should only replace its likely EdgeTunnel subset: variants=%d notes=%v", proxyVariants, proxyNotes)
	}
}

func TestBuildMihomoTasksAllowsManualSingleEdgeTunnelNode(t *testing.T) {
	const input = `proxies:
  - name: "manual EdgeTunnel"
    type: vless
    server: origin.example.com
    port: 443
    uuid: 2efd764d-0e7b-432d-a1db-afa71730993c
    tls: true
    network: xhttp
    servername: edge.example.com
    xhttp-opts:
      host: edge.example.com
      path: /tunnel
      mode: auto
`
	tasks, notes, err := buildMihomoTasksForGroups([]mihomoSubscriptionInputGroup{{Source: "本地配置", Data: input}}, []string{"66.253.43.133:443"}, "proxyip")
	if err != nil {
		t.Fatalf("build manual EdgeTunnel tasks: %v", err)
	}
	var candidateCount int
	for _, item := range tasks {
		if item.proxyIP != "" {
			candidateCount++
			injectedPath := mihomoMapString(mihomoNestedMap(item.mapping, "xhttp-opts"), "path")
			if mihomoMapString(item.mapping, "network") != "xhttp" || !strings.HasPrefix(injectedPath, "/tunnel") || !strings.Contains(injectedPath, "proxyip=") || mihomoMapString(mihomoNestedMap(item.mapping, "xhttp-opts"), "mode") != "auto" {
				t.Fatalf("manual EdgeTunnel transport was not preserved during ProxyIP injection: %#v", item.mapping)
			}
		}
	}
	if candidateCount != 1 || !strings.Contains(strings.Join(notes, " "), "手动输入节点") {
		t.Fatalf("manual singleton should be ProxyIP eligible: candidates=%d notes=%v", candidateCount, notes)
	}
}

func TestBuildMihomoTasksRecognizesXHTTPProxyIPAndServerFallback(t *testing.T) {
	const input = `proxies:
  - name: "US XHTTP"
    type: vless
    server: 172.64.157.133
    port: 443
    uuid: e7a235f3-0255-4b62-9155-53d1fcb79e2e
    tls: true
    network: xhttp
    servername: b8.c0-8.ccwu.cc
    xhttp-opts:
      host: b8.c0-8.ccwu.cc
      path: /dJTZFccXsg4w7D2445t
      mode: auto
  - name: "US XHTTP alternate Server"
    type: vless
    server: 104.16.184.241
    port: 443
    uuid: e7a235f3-0255-4b62-9155-53d1fcb79e2e
    tls: true
    network: xhttp
    servername: b8.c0-8.ccwu.cc
    xhttp-opts:
      host: b8.c0-8.ccwu.cc
      path: /dJTZFccXsg4w7D2445t
      mode: auto
`
	candidates := []string{"66.253.43.133:443"}
	tasks, _, err := buildMihomoTasks([]byte(input), "https://edge.example/sub", candidates, "proxyip")
	if err != nil {
		t.Fatalf("build XHTTP ProxyIP tasks: %v", err)
	}
	var injected *mihomoTask
	for index := range tasks {
		if tasks[index].proxyIP != "" {
			injected = &tasks[index]
			break
		}
	}
	if injected == nil {
		t.Fatalf("expected a ProxyIP candidate task, got %#v", tasks)
	}
	if mihomoMapString(injected.mapping, "network") != "xhttp" {
		t.Fatalf("network = %q, want xhttp", mihomoMapString(injected.mapping, "network"))
	}
	_, tlsEnabled, realityEnabled, _, host, _, _, _, _ := mihomoProxyNodeDetails(injected.mapping)
	if !tlsEnabled || realityEnabled || host != "b8.c0-8.ccwu.cc" {
		t.Fatalf("unexpected XHTTP EdgeTunnel identity: tls=%t reality=%t host=%q", tlsEnabled, realityEnabled, host)
	}
	if len(injected.proxyIPServerFallbacks) != 1 || injected.proxyIPServerFallbacks[0] != "104.16.184.241:443" {
		t.Fatalf("XHTTP sibling Server fallbacks = %v, want [104.16.184.241:443]", injected.proxyIPServerFallbacks)
	}
	if mihomoEdgeTunnelIdentity(injected.mapping) == "" {
		t.Fatal("XHTTP node should have a valid EdgeTunnel identity")
	}
}

func TestBuildMihomoTasksKeepsSourceBoundariesForEdgeTunnelEligibility(t *testing.T) {
	const uuid = "2efd764d-0e7b-432d-a1db-afa71730993c"
	edge := []byte(strings.Join([]string{
		"vless://" + uuid + "@one.example.com:2053?security=tls&host=shared.example.com&sni=shared.example.com&type=ws&path=%2Fone#edge-one",
		"trojan://custom-trojan-password@two.example.com:2053?security=tls&host=shared.example.com&sni=shared.example.com&type=ws&path=%2Ftwo#edge-two",
	}, "\n"))
	ordinary := []byte("vless://aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa@ordinary.example.com:443?security=tls&host=ordinary.example.com&type=ws&path=%2F#ordinary")
	groups := []mihomoSubscriptionInputGroup{
		{Source: "https://edge.example/sub", Data: string(edge)},
		{Source: "https://ordinary.example/sub", Data: string(ordinary)},
	}
	candidates := []string{"1.1.1.1:8443", "1.0.0.1:8443"}

	tasks, notes, err := buildMihomoTasksForGroups(groups, candidates, "server")
	if err != nil {
		t.Fatalf("build grouped Server tasks: %v; notes=%v", err, notes)
	}
	baselineCount, replacementCount := 0, 0
	for _, task := range tasks {
		if task.baseline {
			baselineCount++
		} else if task.serverOverride {
			replacementCount++
		}
	}
	if baselineCount != 3 || replacementCount != len(candidates) {
		t.Fatalf("source-level EdgeTunnel eligibility was not preserved: baseline=%d replacements=%d tasks=%#v", baselineCount, replacementCount, tasks)
	}
}

func TestSmallSubscriptionProxyIPTriesEachNode(t *testing.T) {
	mappings := []map[string]any{
		{
			"name": "single ordinary VLESS WS", "type": "vless", "uuid": "123e4567-e89b-12d3-a456-426614174000",
			"server": "origin-one.example.com", "port": 443, "network": "ws",
			"ws-opts": map[string]any{"path": "/one"},
		},
		{
			"name": "second ordinary VLESS WS", "type": "vless", "uuid": "123e4567-e89b-12d3-a456-426614174001",
			"server": "origin-two.example.com", "port": 8443, "network": "ws",
			"ws-opts": map[string]any{"path": "/two"},
		},
	}
	candidates := []string{"66.253.43.133:443"}
	tasks, notes, err := buildMihomoTasksFromMappingsForSource(mappings, nil, candidates, "proxyip", true)
	if err != nil {
		t.Fatalf("build small-subscription ProxyIP tasks: %v", err)
	}
	var injected []string
	for _, item := range tasks {
		if item.proxyIP != "" {
			injected = append(injected, item.sourceName)
		}
	}
	if len(injected) != 2 {
		t.Fatalf("small subscription should inject each path-capable node, got %d candidates (%v); notes=%v", len(injected), injected, notes)
	}
	if !strings.Contains(strings.Join(notes, " "), "少于 10 个节点") {
		t.Fatalf("small-subscription rule should be reported in notes: %v", notes)
	}
}

func TestNineNodeSubscriptionTriesProxyIPForEveryPathCapableNode(t *testing.T) {
	mappings := make([]map[string]any, 9)
	for index := range mappings {
		mappings[index] = map[string]any{
			"name": fmt.Sprintf("small subscription node %d", index+1),
			"type": "vless", "uuid": fmt.Sprintf("123e4567-e89b-12d3-a456-%012d", index+1),
			"server": fmt.Sprintf("origin-%d.example.com", index+1), "port": 443,
			"network": "ws", "ws-opts": map[string]any{"path": fmt.Sprintf("/proxy-%d", index+1)},
		}
	}
	tasks, notes, err := buildMihomoTasksFromMappingsForSource(mappings, nil, []string{"66.253.43.133:443"}, "proxyip", true)
	if err != nil {
		t.Fatalf("build 9-node small-subscription ProxyIP tasks: %v", err)
	}
	var replacements int
	for _, item := range tasks {
		if item.proxyIP != "" {
			replacements++
		}
	}
	if replacements != 9 {
		t.Fatalf("9-node subscription should try all 9 path-capable nodes, got %d; notes=%v", replacements, notes)
	}
}

func TestSmallSubscriptionProxyIPReportsUnsupportedNodeIndividually(t *testing.T) {
	mappings := []map[string]any{
		{
			"name": "path-capable node", "type": "vless", "uuid": "123e4567-e89b-12d3-a456-426614174000",
			"server": "ws-origin.example.com", "port": 443, "network": "ws",
			"ws-opts": map[string]any{"path": "/proxy"},
		},
		{
			"name": "tcp node", "type": "vless", "uuid": "123e4567-e89b-12d3-a456-426614174001",
			"server": "tcp-origin.example.com", "port": 443, "network": "tcp",
		},
	}
	tasks, notes, err := buildMihomoTasksFromMappingsForSource(mappings, nil, []string{"66.253.43.133:443"}, "proxyip", true)
	if err != nil {
		t.Fatalf("build mixed small-subscription ProxyIP tasks: %v", err)
	}
	var replacements int
	for _, item := range tasks {
		if item.proxyIP != "" {
			replacements++
		}
	}
	if replacements != 1 {
		t.Fatalf("only the path-capable node should get a ProxyIP task, got %d; notes=%v", replacements, notes)
	}
	if !strings.Contains(strings.Join(notes, " "), "tcp node") {
		t.Fatalf("unsupported node should be reported individually, notes=%v", notes)
	}
}

func TestSmallSubscriptionServerReplacementTriesEveryNode(t *testing.T) {
	mappings := []map[string]any{
		{"name": "single ordinary node", "type": "vless", "uuid": "123e4567-e89b-12d3-a456-426614174000", "server": "origin.example.com", "port": 443, "network": "tcp"},
	}
	tasks, notes, err := buildMihomoTasksFromMappingsForSource(mappings, nil, []string{"203.0.113.10:8443"}, "server", true)
	if err != nil {
		t.Fatalf("build small-subscription Server tasks: %v", err)
	}
	var replacements int
	for _, item := range tasks {
		if item.serverOverride {
			replacements++
		}
	}
	if replacements != 1 {
		t.Fatalf("single-node subscription should still get Server replacement, got %d; notes=%v", replacements, notes)
	}
}

func TestTenNodeSubscriptionKeepsLargeSubscriptionEligibilityRules(t *testing.T) {
	mappings := make([]map[string]any, 10)
	for index := range mappings {
		mappings[index] = map[string]any{
			"name": fmt.Sprintf("ordinary node %d", index+1), "type": "vless",
			"uuid":   fmt.Sprintf("123e4567-e89b-12d3-a456-%012d", index+1),
			"server": fmt.Sprintf("origin-%d.example.com", index+1), "port": 443,
			"network": "ws", "tls": true,
			"ws-opts": map[string]any{"path": "/proxy"},
		}
	}
	for _, mode := range []string{"proxyip", "server"} {
		tasks, _, err := buildMihomoTasksFromMappingsForSource(mappings, nil, []string{"66.253.43.133:443"}, mode, true)
		if err != nil {
			t.Fatalf("build 10-node %s tasks: %v", mode, err)
		}
		for _, item := range tasks {
			if item.proxyIP != "" || item.serverOverride {
				t.Fatalf("10-node subscription should keep existing eligibility rules, got unexpected replacement in mode %s: %+v", mode, item)
			}
		}
	}
}

func TestBuildMihomoTasksDoesNotMultiplyLargeEdgeTunnelSubscription(t *testing.T) {
	const sharedUUID = "2efd764d-0e7b-432d-a1db-afa71730993c"
	lines := make([]string, 100)
	for index := range lines {
		lines[index] = fmt.Sprintf(
			"vless://%s@edge-%03d.example.com:2053?path=%%2Fvless-argo%%3Fed%%3D2560&security=tls&encryption=none&host=122.twperfect.com&sni=122.twperfect.com&type=ws#edge-%03d",
			sharedUUID, index+1, index+1,
		)
	}
	input := []byte(strings.Join(lines, "\n"))
	candidates := []string{"1.1.1.1:8443", "1.0.0.1:8443", "8.8.8.8:443"}

	serverTasks, _, err := buildMihomoTasks(input, "", candidates, "server")
	if err != nil {
		t.Fatal(err)
	}
	if want := 100 + len(candidates); len(serverTasks) != want {
		t.Fatalf("100-node EdgeTunnel Server mode generated %d tasks, want %d", len(serverTasks), want)
	}

	proxyTasks, _, err := buildMihomoTasks(input, "", candidates, "proxyip")
	if err != nil {
		t.Fatal(err)
	}
	if want := 100 + len(candidates); len(proxyTasks) != want {
		t.Fatalf("100-node EdgeTunnel ProxyIP mode generated %d tasks, want %d (100 baselines + one task per candidate)", len(proxyTasks), want)
	}
}

func TestBuildMihomoTasksInjectsEveryProxyIPCandidateIndependently(t *testing.T) {
	candidates := []string{
		"8.6.112.220:443", "104.29.126.111:443", "104.29.124.41:443", "38.207.178.214:443",
		"35.206.237.173:443", "35.206.247.113:443", "64.110.100.232:443", "140.83.48.48:443",
		"140.83.63.147:443", "115.1.222.80:443", "47.236.143.149:443", "162.128.68.89:443",
		"162.128.86.157:443", "67.230.167.174:443", "74.211.96.40:443", "144.34.239.207:443",
		"51.222.30.98:8443", "141.164.34.193:443", "193.124.41.236:443", "45.148.119.149:443",
		"78.47.203.106:8443", "79.137.207.26:8443", "209.38.38.145:443", "77.83.245.48:443",
		"201.51.23.254:443", "188.137.250.67:443", "144.31.98.46:443", "80.240.22.234:443",
	}
	tasks, _, err := buildMihomoTasks(testEdgeTunnelSubscription(), "", candidates, "proxyip")
	if err != nil {
		t.Fatal(err)
	}
	if want := 2 + len(candidates); len(tasks) != want {
		t.Fatalf("ProxyIP mode produced %d tasks, want 2 baselines and %d independent candidate tasks", len(tasks), len(candidates))
	}
	if !tasks[0].baseline || !tasks[1].baseline {
		t.Fatalf("first two tasks should be the source-node baselines: %#v", tasks[:2])
	}
	for index, candidate := range candidates {
		task := tasks[index+2]
		if task.baseline || task.proxyIP != candidate {
			t.Fatalf("candidate task[%d] = baseline:%t proxyIP:%q, want %q", index, task.baseline, task.proxyIP, candidate)
		}
		if task.originalURI != testEdgeTunnelURI || task.sourceName == "" || task.shareURI == "" {
			t.Fatalf("candidate task[%d] did not preserve original URI/name/share URI: %+v", index, task)
		}
		path, _, _ := mihomoProxyNodeTransportDetails(task.mapping)
		if !strings.Contains(path, "proxyip="+candidate) {
			t.Fatalf("candidate task[%d] path = %q, want marker for %q", index, path, candidate)
		}
	}
}

func TestFilterMihomoSummaryResultsForDisplayHidesProxyIPBaselines(t *testing.T) {
	results := []MihomoResult{
		{Name: "source baseline", Baseline: true, Success: true},
		{Name: "ProxyIP success", ProxyIP: "47.75.104.211:443", Success: true},
		{Name: "ProxyIP failure", ProxyIP: "66.253.43.133:443", Success: false},
	}
	proxyResults := filterMihomoSummaryResultsForDisplay("proxyip", append([]MihomoResult(nil), results...))
	if len(proxyResults) != 2 {
		t.Fatalf("ProxyIP display results = %d, want 2 candidate results", len(proxyResults))
	}
	for _, result := range proxyResults {
		if result.Baseline {
			t.Fatalf("baseline leaked into ProxyIP result list: %+v", result)
		}
	}
	originalResults := filterMihomoSummaryResultsForDisplay("original", append([]MihomoResult(nil), results...))
	if len(originalResults) != len(results) {
		t.Fatalf("original mode should retain its complete result list: %d, want %d", len(originalResults), len(results))
	}
}

func TestNormalizeMihomoProxyIPCandidateDoesNotPrecheckCDNOrReachability(t *testing.T) {
	for _, candidate := range []string{
		"172.64.41.44:443", // Cloudflare published range: Mihomo must decide.
		"192.0.2.10:8443",  // Documentation/private-use test address: no reachability precheck.
		"proxy.example.com:443",
	} {
		got, err := normalizeMihomoProxyIPCandidate(candidate)
		if err != nil {
			t.Fatalf("candidate %q was rejected before Mihomo testing: %v", candidate, err)
		}
		if got == "" {
			t.Fatalf("candidate %q normalized to an empty value", candidate)
		}
	}
}

func TestCompareProxyIPExitIPs(t *testing.T) {
	results := []MihomoResult{
		{SourceID: "0", Baseline: true, CFExitIP: "203.0.113.10"},
		{SourceID: "0", CFExitIP: "203.0.113.10"},
		{SourceID: "0", CFExitIP: "198.51.100.20"},
		{SourceID: "1", CFExitIP: "198.51.100.21"},
	}
	compareProxyIPExitIPs(results)
	if results[1].ProxyIPExitComparison != "same" || results[2].ProxyIPExitComparison != "changed" || results[3].ProxyIPExitComparison != "unknown" {
		t.Fatalf("unexpected exit IP comparisons: same=%q changed=%q missingBaseline=%q", results[1].ProxyIPExitComparison, results[2].ProxyIPExitComparison, results[3].ProxyIPExitComparison)
	}
}

func TestProxyCheckLatencyMS(t *testing.T) {
	tests := []struct {
		name string
		raw  json.RawMessage
		want float64
		ok   bool
	}{
		{name: "number", raw: json.RawMessage(`28`), want: 28, ok: true},
		{name: "string with unit", raw: json.RawMessage(`"467ms"`), want: 467, ok: true},
		{name: "unknown", raw: json.RawMessage(`null`), ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := proxyCheckLatencyMS(tt.raw)
			if ok != tt.ok || ok && got != tt.want {
				t.Fatalf("proxyCheckLatencyMS(%s) = %v, %v; want %v, %v", tt.raw, got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestOriginalXHTTPProxyIPMarkerRemainsGoogle204Task(t *testing.T) {
	mapping := map[string]any{
		"name":       "KIX2",
		"type":       "vless",
		"server":     "45.78.54.163",
		"port":       29896,
		"uuid":       "a9a6e99f-1338-4afc-8de3-1e9b46875de5",
		"network":    "xhttp",
		"tls":        true,
		"servername": "hidnsxhttp.stevesteven.hidns.co",
		"xhttp-opts": map[string]any{
			"host": "hidnsxhttp.stevesteven.hidns.co",
			"path": "/proxyip=sjc.o00o.ooo",
			"mode": "stream-one",
		},
	}
	shareURI := "vless://a9a6e99f-1338-4afc-8de3-1e9b46875de5@45.78.54.163:29896?type=xhttp&path=%2Fproxyip%3Dsjc.o00o.ooo#KIX2"
	tasks, _, err := buildMihomoTasksFromMappingsForSource(
		[]map[string]any{mapping},
		map[string]string{mihomoMappingKey(mapping): shareURI},
		nil,
		"original",
		true,
	)
	if err != nil {
		t.Fatalf("build original node task: %v", err)
	}
	if len(tasks) != 1 {
		t.Fatalf("tasks=%d, want 1", len(tasks))
	}
	if tasks[0].proxyIP != "sjc.o00o.ooo" {
		t.Fatalf("ProxyIP marker was not preserved: %q", tasks[0].proxyIP)
	}
	if tasks[0].proxyIPOverride {
		t.Fatal("original node must not be marked as an injected ProxyIP task")
	}
	if mihomoTaskUsesProxyIPLiveness(tasks[0]) {
		t.Fatal("original node with a ProxyIP path marker must still use Google 204 liveness")
	}
}

func TestMihomoDiagnosticProxyConfigRedactsSecretsAndKeepsTransportFields(t *testing.T) {
	mapping := map[string]any{
		"type":       "vless",
		"server":     "45.78.54.163",
		"port":       29896,
		"uuid":       "a9a6e99f-1338-4afc-8de3-1e9b46875de5",
		"servername": "hidnsxhttp.stevesteven.hidns.co",
		"network":    "xhttp",
		"xhttp-opts": map[string]any{
			"host":                "hidnsxhttp.stevesteven.hidns.co",
			"path":                "/proxyip=sjc.o00o.ooo",
			"mode":                "stream-one",
			"x-padding-key":       "_e9b468",
			"x-padding-header":    "9a6e99",
			"x-padding-method":    "tokenish",
			"x-padding-obfs-mode": true,
			"x-padding-placement": "queryInHeader",
		},
	}
	output := marshalMihomoDiagnosticProxyConfig(mapping)
	for _, secret := range []string{"a9a6e99f-1338-4afc-8de3-1e9b46875de5", "_e9b468"} {
		if strings.Contains(output, secret) {
			t.Fatalf("diagnostic YAML leaked secret %q: %s", secret, output)
		}
	}
	for _, field := range []string{"network: xhttp", "server: 45.78.54.163", "mode: stream-one", "/proxyip=sjc.o00o.ooo", "hidnsxhttp.stevesteven.hidns.co"} {
		if !strings.Contains(output, field) {
			t.Fatalf("diagnostic YAML lost field %q: %s", field, output)
		}
	}
}
