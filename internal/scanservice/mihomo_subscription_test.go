package scanservice

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/mihomocheck"
)

func TestGitHubProxyDownloadURL(t *testing.T) {
	tests := []struct {
		name      string
		origin    string
		proxy     string
		want      string
		wantProxy bool
	}{
		{
			name:      "raw github is proxied",
			origin:    "https://raw.githubusercontent.com/user/repo/main/config.yaml",
			proxy:     "https://ghproxy.example/",
			want:      "https://ghproxy.example/https://raw.githubusercontent.com/user/repo/main/config.yaml",
			wantProxy: true,
		},
		{
			name:      "github.com is proxied",
			origin:    "https://github.com/user/repo/raw/branch/sub.yaml",
			proxy:     "https://ghproxy.example",
			want:      "https://ghproxy.example/https://github.com/user/repo/raw/branch/sub.yaml",
			wantProxy: true,
		},
		{
			name:      "non github provider stays direct",
			origin:    "https://sub.example.com/profile.yaml",
			proxy:     "https://ghproxy.example/",
			want:      "https://sub.example.com/profile.yaml",
			wantProxy: false,
		},
		{
			name:      "empty proxy stays direct",
			origin:    "https://raw.githubusercontent.com/user/repo/main/config.yaml",
			proxy:     "",
			want:      "https://raw.githubusercontent.com/user/repo/main/config.yaml",
			wantProxy: false,
		},
		{
			name:      "lookalike host is not github",
			origin:    "https://github.com.attacker.example/config.yaml",
			proxy:     "https://ghproxy.example/",
			want:      "https://github.com.attacker.example/config.yaml",
			wantProxy: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, usedProxy := githubProxyDownloadURL(tt.origin, tt.proxy)
			if got != tt.want {
				t.Fatalf("githubProxyDownloadURL() URL = %q, want %q", got, tt.want)
			}
			if usedProxy != tt.wantProxy {
				t.Fatalf("githubProxyDownloadURL() usedProxy = %v, want %v", usedProxy, tt.wantProxy)
			}
		})
	}
}

func TestBuiltInGitHubProxyGroup(t *testing.T) {
	want := []string{
		"https://gh-proxy.com/",
		"https://githubdog.com/",
		"https://axisnow.gh-proxy.org/",
		"https://q-github.cnxiaobai.com/",
		"https://gh.wglee.org/",
		"https://hk.gh-proxy.org/",
		"https://gh.oevery.me/",
		"https://cdn.gh-proxy.org/",
		"https://b.yesican.top/",
		"https://gh.iinx.top/",
		"https://ghproxy.gopher.ink/",
		"https://github.abyss.moe/",
		"https://git-clone.ccrui.dev/",
		"https://gh.qsd.onl/",
		"https://gh.dev.438250.xyz/",
		"https://github.732086.xyz/",
		"https://github.180280.xyz/",
		"https://github.dpik.top/",
	}
	if len(builtInGitHubProxyGroup) != len(want) {
		t.Fatalf("built-in GitHub proxy count = %d, want %d", len(builtInGitHubProxyGroup), len(want))
	}
	seen := make(map[string]bool, len(builtInGitHubProxyGroup))
	for i, proxy := range builtInGitHubProxyGroup {
		if proxy != want[i] {
			t.Errorf("built-in proxy[%d] = %q, want %q", i, proxy, want[i])
		}
		if !strings.HasPrefix(proxy, "https://") || !strings.HasSuffix(proxy, "/") {
			t.Errorf("invalid built-in GitHub proxy URL: %q", proxy)
		}
		if seen[proxy] {
			t.Errorf("duplicate built-in GitHub proxy URL: %q", proxy)
		}
		seen[proxy] = true
	}
}

const testEdgeTunnelXHTTPURI = "vless://123e4567-e89b-12d3-a456-426614174000@edge.example.com:443?encryption=none&security=tls&sni=origin.example.com&type=xhttp&host=cdn.example.com&path=%2Fupload&mode=packet-up#edge-01"

func TestInspectMihomoSubscriptionPreservesOriginalURI(t *testing.T) {
	info, err := inspectMihomoSubscription([]byte(testEdgeTunnelXHTTPURI), "inline")
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Nodes) != 1 {
		t.Fatalf("node count = %d, want 1", len(info.Nodes))
	}
	node := info.Nodes[0]
	if node.RawURI != testEdgeTunnelXHTTPURI {
		t.Fatalf("raw URI was not preserved: got %q", node.RawURI)
	}
	if node.ShareURI != testEdgeTunnelXHTTPURI {
		t.Fatalf("share URI should retain the original URI: got %q", node.ShareURI)
	}
	if strings.TrimSpace(node.ConfigYAML) == "" {
		t.Fatal("parsed URI should also provide editable Mihomo YAML")
	}
}

func TestInspectMihomoSubscriptionMatchesRawURIsByParsedNode(t *testing.T) {
	first := testEdgeTunnelXHTTPURI
	second := "trojan://secret@trojan.example.com:443?type=ws&host=cdn.example.com&path=%2Fsocket#trojan-node"
	input := "vless://missing-uuid.example.com:443\n" + first + "\n" + second
	info, err := inspectMihomoSubscription([]byte(input), "inline")
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Nodes) != 2 {
		t.Fatalf("got %d valid nodes, want 2: %#v", len(info.Nodes), info.Nodes)
	}
	if info.Nodes[0].RawURI != first || info.Nodes[1].RawURI != second {
		t.Fatalf("raw URIs were paired with the wrong parsed nodes: %#v", info.Nodes)
	}
}

func TestInspectMihomoSubscriptionPreservesBase64VMessURI(t *testing.T) {
	payload := map[string]string{
		"v": "2", "ps": "vmess-xhttp", "add": "104.16.0.1", "port": "443",
		"id": "123e4567-e89b-12d3-a456-426614174000", "aid": "0", "scy": "auto",
		"net": "xhttp", "tls": "tls", "path": "/vmess", "host": "cdn.example.com", "mode": "packet-up",
	}
	encodedPayload, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	rawURI := "vmess://" + base64.StdEncoding.EncodeToString(encodedPayload)
	wrapped := base64.StdEncoding.EncodeToString([]byte(rawURI))
	info, err := inspectMihomoSubscription([]byte(wrapped), "inline")
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Nodes) != 1 || info.Nodes[0].RawURI != rawURI {
		t.Fatalf("Base64 VMess raw URI was not retained: %#v", info.Nodes)
	}
	if info.Nodes[0].Network != "xhttp" || info.Nodes[0].Path != "/vmess" || info.Nodes[0].Mode != "packet-up" {
		t.Fatalf("VMess XHTTP transport details missing: %#v", info.Nodes[0])
	}
}

func TestInspectSubscriptionTreatsHTTPProxyURIAsNode(t *testing.T) {
	service := &ScanService{}
	input := "http://user:pass@proxy.example.com:8080\nhttp://plain-proxy.example.com:3128"
	info, err := service.InspectSubscription(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Nodes) != 2 {
		t.Fatalf("HTTP proxy URIs parsed as %d nodes, want 2: %#v", len(info.Nodes), info.Nodes)
	}
	if info.Nodes[0].Scheme != "http" || info.Nodes[0].Server != "proxy.example.com" || info.Nodes[1].Server != "plain-proxy.example.com" {
		t.Fatalf("HTTP proxy node fields are incorrect: %#v", info.Nodes)
	}
}

func TestInspectMihomoSubscriptionGeneratesURIForYAMLNode(t *testing.T) {
	input := `proxies:
  - name: yaml-node
    type: vless
    server: edge.example.com
    port: 443
    uuid: 123e4567-e89b-12d3-a456-426614174000
    network: ws
    tls: true
    servername: origin.example.com
    ws-opts:
      path: /proxy
      headers:
        Host: cdn.example.com
`
	info, err := inspectMihomoSubscription([]byte(input), "inline")
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Nodes) != 1 {
		t.Fatalf("node count = %d, want 1", len(info.Nodes))
	}
	node := info.Nodes[0]
	if node.RawURI != "" {
		t.Fatalf("YAML input should not be marked as original raw URI: %q", node.RawURI)
	}
	if !strings.HasPrefix(node.ShareURI, "vless://") {
		t.Fatalf("YAML node should expose a generated editable URI, got %q", node.ShareURI)
	}
	for _, part := range []string{"edge.example.com:443", "type=ws", "path=%2Fproxy", "host=cdn.example.com"} {
		if !strings.Contains(node.ShareURI, part) {
			t.Errorf("generated URI %q does not contain %q", node.ShareURI, part)
		}
	}
}

func TestBuildMihomoTasksOriginalModeDoesNotInjectCandidates(t *testing.T) {
	tasks, _, err := buildMihomoTasks([]byte(testEdgeTunnelXHTTPURI), "inline", []string{"8.8.8.8:443"}, "original")
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 1 {
		t.Fatalf("任务数=%d，期望 1", len(tasks))
	}
	if tasks[0].proxyIP != "" {
		t.Fatalf("原订阅模式不应附带 ProxyIP: %#v", tasks[0])
	}
	if tasks[0].shareURI != testEdgeTunnelXHTTPURI {
		t.Fatalf("原订阅 URI 必须原样保留：got %q", tasks[0].shareURI)
	}
	opts, ok := tasks[0].mapping["xhttp-opts"].(map[string]any)
	if !ok || opts["path"] != "/upload" {
		t.Fatalf("原始 XHTTP Path 未保留: %#v", tasks[0].mapping)
	}
	if path, mode, _ := mihomoProxyNodeTransportDetails(tasks[0].mapping); path != "/upload" || mode != "packet-up" {
		t.Fatalf("XHTTP path/mode 未提取: path=%q mode=%q", path, mode)
	}
}

func TestBuildMihomoTasksProxyIPModeInjectsPath(t *testing.T) {
	second := strings.Replace(testEdgeTunnelXHTTPURI, "@edge.example.com", "@edge-2.example.com", 1)
	second = strings.Replace(second, "#edge-01", "#edge-02", 1)
	tasks, _, err := buildMihomoTasks([]byte(testEdgeTunnelXHTTPURI+"\n"+second), "inline", []string{"8.8.8.8:443"}, "proxyip")
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 3 {
		t.Fatalf("ProxyIP 模式应生成两个原节点基准和一个共享候选任务，实际 %d 个: %#v", len(tasks), tasks)
	}
	if !tasks[0].baseline || tasks[0].proxyIP != "" || !tasks[1].baseline {
		t.Fatalf("前两个任务应为不注入候选的原节点基准: %#v", tasks[:2])
	}
	if tasks[0].shareURI != testEdgeTunnelXHTTPURI {
		t.Fatalf("第一个原节点基准必须保留原始 URI：got %q", tasks[0].shareURI)
	}
	baselineOpts, ok := tasks[0].mapping["xhttp-opts"].(map[string]any)
	if !ok || baselineOpts["path"] != "/upload" {
		t.Fatalf("原节点基准的 XHTTP Path 不应被修改: %#v", tasks[0].mapping)
	}

	candidate := tasks[2]
	if candidate.baseline || candidate.proxyIP != "8.8.8.8:443" {
		t.Fatalf("ProxyIP 候选未正确记录: %#v", candidate)
	}
	parsedShare, parseErr := url.Parse(candidate.shareURI)
	if parseErr != nil || candidate.shareURI == "" || candidate.shareURI == testEdgeTunnelXHTTPURI || !strings.Contains(parsedShare.Query().Get("path"), "proxyip=8.8.8.8:443") {
		t.Fatalf("ProxyIP 候选必须保留替换后的 URI：got %q, err=%v", candidate.shareURI, parseErr)
	}
	opts, ok := candidate.mapping["xhttp-opts"].(map[string]any)
	if !ok || !strings.Contains(mihomoMapString(opts, "path"), "/proxyip=8.8.8.8:443") {
		t.Fatalf("ProxyIP Path 未注入到 XHTTP 配置: %#v", candidate.mapping)
	}
}

func TestBuildMihomoTasksProxyIPRequiresCandidates(t *testing.T) {
	_, _, err := buildMihomoTasks([]byte(testEdgeTunnelXHTTPURI), "inline", nil, "proxyip")
	if err == nil || !strings.Contains(err.Error(), "至少一个候选") {
		t.Fatalf("空候选时应返回明确错误，实际: %v", err)
	}
}

func TestNormalizeMihomoConcurrency(t *testing.T) {
	for input, want := range map[int]int{0: defaultMihomoConcurrency, -1: defaultMihomoConcurrency, 1: 1, 8: 8, 100: 100, 256: 256, 1000: maxMihomoConcurrency} {
		if got := normalizeMihomoConcurrency(input); got != want {
			t.Errorf("normalizeMihomoConcurrency(%d)=%d，期望 %d", input, got, want)
		}
	}
}

func TestRunMihomoTargetHonorsConcurrencyLimit(t *testing.T) {
	limit := make(chan struct{}, 2)
	var active atomic.Int32
	var maximum atomic.Int32
	var wg sync.WaitGroup

	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = runMihomoTarget(context.Background(), limit, func() string {
				current := active.Add(1)
				for previous := maximum.Load(); current > previous; previous = maximum.Load() {
					if maximum.CompareAndSwap(previous, current) {
						break
					}
				}
				time.Sleep(5 * time.Millisecond)
				active.Add(-1)
				return ""
			})
		}()
	}
	wg.Wait()

	if got := maximum.Load(); got != 2 {
		t.Fatalf("目标检测最大并发=%d，期望达到信号量上限 2", got)
	}
}

func TestMihomoMapPortAcceptsString(t *testing.T) {
	if got := mihomoMapPort("443"); got != 443 {
		t.Fatalf("mihomoMapPort(\"443\")=%d，期望 443", got)
	}
	if got := mihomoMapPort("443/tcp"); got != 0 {
		t.Fatalf("mihomoMapPort 应拒绝非纯数字端口，实际=%d", got)
	}
}

func TestInspectSubscriptionBuildsEditableConfigsAndCombinesMultipleNodes(t *testing.T) {
	second := "vless://123e4567-e89b-12d3-a456-426614174001@edge2.example.com:8443?encryption=none&security=tls&sni=origin2.example.com&type=ws&host=cdn2.example.com&path=%2Fws#edge-02"
	service := &ScanService{}
	info, err := service.InspectSubscription(testEdgeTunnelXHTTPURI + "\n" + second)
	if err != nil {
		t.Fatal(err)
	}
	if info.NodeCount != 2 || len(info.Nodes) != 2 {
		t.Fatalf("解析节点数=%d，期望 2；节点=%#v", info.NodeCount, info.Nodes)
	}
	for i, node := range info.Nodes {
		if strings.TrimSpace(node.ConfigYAML) == "" {
			t.Errorf("节点 %d 未返回可编辑配置", i)
		}
		if !strings.Contains(node.ConfigYAML, "server:") || !strings.Contains(node.ConfigYAML, "type: vless") {
			t.Errorf("节点 %d 配置不完整：%s", i, node.ConfigYAML)
		}
	}
}

func TestInspectSubscriptionFetchesMultipleLinksAndCombinesInlineNodes(t *testing.T) {
	inlineNode := "vless://123e4567-e89b-12d3-a456-426614174001@edge2.example.com:8443?encryption=none&security=tls&type=ws&host=cdn2.example.com&path=%2Fws#edge-02"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/one":
			_, _ = fmt.Fprint(w, testEdgeTunnelXHTTPURI)
		case "/two":
			_, _ = fmt.Fprint(w, inlineNode)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	for _, input := range []string{
		server.URL + "/one\n" + server.URL + "/two",
		server.URL + "/one\n" + inlineNode,
	} {
		info, err := (&ScanService{}).InspectSubscription(input)
		if err != nil {
			t.Fatal(err)
		}
		if info.NodeCount != 2 || len(info.Nodes) != 2 {
			t.Fatalf("多来源混合解析节点数=%d，期望 2", info.NodeCount)
		}
		if info.Nodes[0].Source == "" || info.Nodes[1].Source == "" {
			t.Fatalf("订阅来源未保留：%#v", info.Nodes)
		}
	}
}

func TestEditedNodeYAMLCanBePassedToMihomoTaskBuilder(t *testing.T) {
	info, err := (&ScanService{}).InspectSubscription(testEdgeTunnelXHTTPURI + "\nvless://123e4567-e89b-12d3-a456-426614174001@edge2.example.com:8443?encryption=none&security=tls&type=ws&host=cdn2.example.com&path=%2Fws#edge-02")
	if err != nil {
		t.Fatal(err)
	}
	var input strings.Builder
	input.WriteString("proxies:\n")
	for _, node := range info.Nodes {
		lines := strings.Split(strings.TrimSpace(node.ConfigYAML), "\n")
		for lineIndex, line := range lines {
			if lineIndex == 0 {
				input.WriteString("  - " + line + "\n")
			} else {
				input.WriteString("    " + line + "\n")
			}
		}
	}
	tasks, _, err := buildMihomoTasks([]byte(input.String()), "edited", nil, "original")
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 2 {
		t.Fatalf("编辑后的节点配置进入检测任务数=%d，期望 2", len(tasks))
	}
}

func TestBuildMihomoTasksProxyIPModeSerializesVMessXHTTPRewrite(t *testing.T) {
	payload := map[string]string{
		"v": "2", "ps": "vmess-xhttp", "add": "vmess.example.com", "port": "443",
		"id": "123e4567-e89b-12d3-a456-426614174000", "aid": "0", "scy": "auto",
		"net": "xhttp", "tls": "tls", "path": "/vmess", "host": "cdn.example.com", "mode": "packet-up",
	}
	encodedPayload, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	rawURI := "vmess://" + base64.StdEncoding.EncodeToString(encodedPayload)
	wrapped := base64.StdEncoding.EncodeToString([]byte(rawURI))
	tasks, _, err := buildMihomoTasks([]byte(wrapped), "inline", []string{"8.8.8.8:443"}, "proxyip")
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 2 || tasks[1].shareURI == "" {
		t.Fatalf("VMess XHTTP replacement URI missing: %#v", tasks)
	}
	serialized := strings.TrimPrefix(tasks[1].shareURI, "vmess://")
	decoded, err := base64.StdEncoding.DecodeString(serialized)
	if err != nil {
		t.Fatal(err)
	}
	var rewritten map[string]string
	if err := json.Unmarshal(decoded, &rewritten); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rewritten["path"], "/proxyip=8.8.8.8:443") || rewritten["mode"] != "packet-up" || rewritten["net"] != "xhttp" {
		t.Fatalf("VMess XHTTP rewrite lost path/mode: %#v", rewritten)
	}
}

func TestBuildMihomoTasksProxyIPModeSupportsMihomoYAMLTransports(t *testing.T) {
	input := `proxies:
  - name: ws-node
    type: vless
    server: 104.16.0.1
    port: 443
    uuid: 123e4567-e89b-12d3-a456-426614174000
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example.com
  - name: http-node
    type: vless
    server: 104.16.0.2
    port: 443
    uuid: 123e4567-e89b-12d3-a456-426614174000
    network: http
    http-opts:
      path: [/http]
  - name: grpc-node
    type: vless
    server: 104.16.0.3
    port: 443
    uuid: 123e4567-e89b-12d3-a456-426614174000
    network: grpc
    grpc-opts:
      grpc-service-name: edge-service
  - name: xhttp-node
    type: vless
    server: 104.16.0.4
    port: 443
    uuid: 123e4567-e89b-12d3-a456-426614174000
    network: xhttp
    xhttp-opts:
      path: /xhttp
      host: cdn.example.com
      mode: packet-up
`
	tasks, notes, err := buildMihomoTasks([]byte(input), "inline", []string{"8.8.8.8:443"}, "proxyip")
	if err != nil {
		t.Fatalf("ProxyIP YAML 替换失败: %v; notes=%v", err, notes)
	}
	if len(tasks) != 8 {
		t.Fatalf("任务数=%d，期望 4 个基准 + 4 个候选任务: %#v", len(tasks), tasks)
	}
	seen := map[string]bool{}
	for _, item := range tasks {
		if item.baseline {
			continue
		}
		path, mode, service := mihomoProxyNodeTransportDetails(item.mapping)
		if !strings.Contains(path, "/proxyip=8.8.8.8:443") {
			t.Errorf("节点 %s Path 未注入: %q; mapping=%#v", item.name, path, item.mapping)
		}
		if mode == "packet-up" && item.mapping["network"] != "xhttp" {
			t.Errorf("XHTTP mode 与 network 不匹配: %#v", item.mapping)
		}
		if mihomoMapString(item.mapping, "network") == "grpc" && !strings.Contains(service, "/proxyip=8.8.8.8:443") {
			t.Errorf("gRPC service name 未注入: %q", service)
		}
		seen[strings.Split(item.name, " | ")[0]] = true
	}
	if len(seen) != 4 {
		t.Fatalf("候选节点覆盖不完整: %#v", seen)
	}
}

func TestMihomoSharedEdgeTunnelRequiresEveryNodeToMatch(t *testing.T) {
	const uuid = "123e4567-e89b-12d3-a456-426614174000"
	first := "vless://" + uuid + "@one.example.com:443?type=ws&security=tls&sni=origin.example.com&host=cdn.example.com&path=%2Fedge#one"
	second := "vless://" + uuid + "@two.example.com:443?type=ws&security=tls&sni=origin.example.com&host=cdn.example.com&path=%2Fedge#two"
	ordinary := "vless://123e4567-e89b-12d3-a456-426614174001@three.example.com:443?type=ws&security=tls&sni=other.example.com&host=other.example.com&path=%2Fedge#ordinary"
	input := []byte(first + "\n" + second + "\n" + ordinary)
	mappings, err := mihomocheck.ParseSubscriptionData(input, "inline")
	if err != nil {
		t.Fatal(err)
	}
	if groups := mihomoSharedEdgeTunnelGroups(mappings); len(groups) != 0 {
		t.Fatalf("a matching subset must not qualify as an EdgeTunnel subscription: %#v", groups)
	}
	info, err := inspectMihomoSubscription(input, "inline")
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Profiles) != 1 && len(info.Profiles) != 0 {
		t.Fatalf("unexpected profile count: %#v", info.Profiles)
	}
	for _, profile := range info.Profiles {
		if profile.IsEdgeTunnel {
			t.Fatalf("non-uniform subscription was misidentified as EdgeTunnel: %#v", profile)
		}
	}
	tasks, notes, err := buildMihomoTasks(input, "inline", []string{"1.1.1.1:8443"}, "server")
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 3 {
		t.Fatalf("non-uniform subscription should only produce source-node checks, got %d tasks: %v", len(tasks), notes)
	}
	for _, item := range tasks {
		if !item.baseline || item.serverOverride {
			t.Fatalf("unexpected replacement task for a non-uniform subscription: %+v", item)
		}
	}
}

func TestMihomoSharedEdgeTunnelAllowsMixedProtocolsAndDifferentPaths(t *testing.T) {
	const uuid = "123e4567-e89b-12d3-a456-426614174000"
	const host = "edge.example.com"
	mappings := []map[string]any{
		{
			"type": "vless", "uuid": uuid, "server": "one.example.com", "port": 443, "network": "ws",
			"ws-opts": map[string]any{"path": "/vless-a", "headers": map[string]any{"Host": host}},
		},
		{
			"type": "vless", "uuid": strings.ToUpper(uuid), "server": "two.example.com", "port": 443, "network": "xhttp",
			"xhttp-opts": map[string]any{"path": "/vless-b", "host": host, "mode": "packet-up"},
		},
		{
			"type": "trojan", "password": "worker-custom-trojan-password", "server": "three.example.com", "port": 443, "network": "httpupgrade",
			"http-upgrade-opts": map[string]any{"path": "/trojan-a", "host": host},
		},
		{
			"type": "trojan", "password": "worker-custom-trojan-password", "server": "four.example.com", "port": 443, "network": "ws",
			"ws-opts": map[string]any{"path": "/trojan-b", "headers": map[string]any{"Host": host}},
		},
	}
	groups := mihomoSharedEdgeTunnelGroups(mappings)
	if len(groups) != 1 || len(groups[0]) != len(mappings) {
		t.Fatalf("mixed VLESS/Trojan with shared credentials and Host should qualify despite different paths/transports: %#v", groups)
	}

	changedPassword := cloneMihomoMapping(mappings[3])
	changedPassword["password"] = "another-password"
	invalid := append([]map[string]any(nil), mappings[:3]...)
	invalid = append(invalid, changedPassword)
	if groups := mihomoSharedEdgeTunnelGroups(invalid); len(groups) != 0 {
		t.Fatalf("different Trojan passwords in one source must invalidate the heuristic: %#v", groups)
	}

	changedHost := cloneMihomoMapping(mappings[3])
	changedHost["ws-opts"].(map[string]any)["headers"].(map[string]any)["Host"] = "other.example.com"
	invalid = append([]map[string]any(nil), mappings[:3]...)
	invalid = append(invalid, changedHost)
	if groups := mihomoSharedEdgeTunnelGroups(invalid); len(groups) != 0 {
		t.Fatalf("different transport Hosts in one source must invalidate the heuristic: %#v", groups)
	}
}

func TestMihomoCloudflareServerNodesCanBeTargetedIndividually(t *testing.T) {
	first := "vless://123e4567-e89b-12d3-a456-426614174000@104.16.0.1:443?type=ws&security=tls&sni=origin-a.example.com&host=cdn-a.example.com&path=%2Fa#cf-a"
	second := "vless://123e4567-e89b-12d3-a456-426614174001@ordinary.example.com:443?type=ws&security=tls&sni=origin-b.example.com&host=cdn-b.example.com&path=%2Fb#ordinary"
	input := []byte(first + "\n" + second)
	serverTasks, notes, err := buildMihomoTasks(input, "inline", []string{"1.1.1.1:8443"}, "server")
	if err != nil {
		t.Fatal(err)
	}
	if len(serverTasks) != 3 {
		t.Fatalf("want 2 baselines plus one Cloudflare-server replacement, got %d: %v", len(serverTasks), notes)
	}
	if !serverTasks[0].baseline || !serverTasks[1].baseline || !serverTasks[2].serverOverride || serverTasks[2].mapping["server"] != "1.1.1.1" {
		t.Fatalf("unexpected individual Cloudflare Server target tasks: %#v", serverTasks)
	}
	proxyTasks, proxyNotes, err := buildMihomoTasks(input, "inline", []string{"8.8.8.8:443"}, "proxyip")
	if err != nil {
		t.Fatal(err)
	}
	if len(proxyTasks) != 3 || !proxyTasks[2].skipCloudflareCheck || proxyTasks[2].proxyIP != "8.8.8.8:443" {
		t.Fatalf("want 2 baselines and a ProxyIP candidate only for Cloudflare Server node: tasks=%#v notes=%v", proxyTasks, proxyNotes)
	}
}

func TestInspectMihomoSubscriptionRecognizesRealityXHTTPBySNI(t *testing.T) {
	const uuid = "f8d52ece-fad4-478d-875d-df6eed3befa7"
	const sni = "cdn.study.golangwikito.cfd"
	first := "vless://" + uuid + "@r8.pythonmakemigreat.wiki:8443?security=reality&type=xhttp&path=%2F&sni=" + sni + "&fp=chrome&pbk=QrNs0ew7snHqLfpVXS9RAhlRzgAzzGZK9fXmDcx9xHI&mode=packet-up&encryption=none#FI_1"
	second := "vless://" + uuid + "@155.212.186.109:8443?security=reality&type=xhttp&path=%2F&sni=" + sni + "&fp=chrome&pbk=QrNs0ew7snHqLfpVXS9RAhlRzgAzzGZK9fXmDcx9xHI&mode=packet-up&encryption=none#FI_2"
	info, err := inspectMihomoSubscription([]byte(first+"\n"+second), "inline")
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Nodes) != 2 || !info.Nodes[0].TLS || !info.Nodes[0].Reality || info.Nodes[0].SNI != sni {
		t.Fatalf("REALITY/XHTTP node details were not recognized: %#v", info.Nodes)
	}
	if len(info.Profiles) != 1 || !info.Profiles[0].IsEdgeTunnel || info.Profiles[0].SharedHost != sni {
		t.Fatalf("shared EdgeTunnel profile should use SNI when transport Host is absent: %#v", info.Profiles)
	}
}

func TestInspectMihomoSubscriptionDetectsSharedEdgeTunnelParameters(t *testing.T) {
	const uuid = "123e4567-e89b-12d3-a456-426614174000"
	input := "vless://" + uuid + "@one.example.com:443?type=xhttp&security=tls&sni=origin.example.com&host=cdn.example.com&path=%2Fedge&mode=packet-up#one\n" +
		"vless://" + uuid + "@two.example.com:443?type=xhttp&security=tls&sni=origin.example.com&host=cdn.example.com&path=%2Fedge&mode=packet-up#two"
	info, err := inspectMihomoSubscription([]byte(input), "inline")
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Nodes) != 2 {
		t.Fatalf("node count=%d, want 2", len(info.Nodes))
	}
	if len(info.Profiles) != 1 {
		t.Fatalf("shared profile count=%d, want 1: %#v", len(info.Profiles), info.Profiles)
	}
	profile := info.Profiles[0]
	if !profile.IsEdgeTunnel || profile.SharedHost != "cdn.example.com" || profile.SharedNetwork != "xhttp" || profile.SharedPath != "/edge" || profile.SharedMode != "packet-up" {
		t.Fatalf("EdgeTunnel profile not extracted correctly: %#v", profile)
	}
	if strings.Contains(profile.SharedUUID, uuid) || profile.SharedUUID == "" {
		t.Fatalf("shared UUID should be masked: %q", profile.SharedUUID)
	}
}
