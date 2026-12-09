package scanservice

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
}

func TestBuildMihomoTasksProxyIPModeInjectsPath(t *testing.T) {
	tasks, _, err := buildMihomoTasks([]byte(testEdgeTunnelXHTTPURI), "inline", []string{"8.8.8.8:443"}, "proxyip")
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 2 {
		t.Fatalf("ProxyIP 模式应生成原节点基准和候选任务，实际 %d 个: %#v", len(tasks), tasks)
	}
	if !tasks[0].baseline || tasks[0].proxyIP != "" {
		t.Fatalf("第一个任务应为不注入候选的原节点基准: %#v", tasks[0])
	}
	if tasks[0].shareURI != testEdgeTunnelXHTTPURI {
		t.Fatalf("原节点基准必须保留原始 URI：got %q", tasks[0].shareURI)
	}
	baselineOpts, ok := tasks[0].mapping["xhttp-opts"].(map[string]any)
	if !ok || baselineOpts["path"] != "/upload" {
		t.Fatalf("原节点基准的 XHTTP Path 不应被修改: %#v", tasks[0].mapping)
	}

	candidate := tasks[1]
	if candidate.baseline || candidate.proxyIP != "8.8.8.8:443" {
		t.Fatalf("ProxyIP 候选未正确记录: %#v", candidate)
	}
	if candidate.shareURI == "" || candidate.shareURI == testEdgeTunnelXHTTPURI || !strings.Contains(candidate.shareURI, "proxyip=8.8.8.8:443") {
		t.Fatalf("ProxyIP 候选必须保留替换后的 URI：got %q", candidate.shareURI)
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

func TestInspectSubscriptionFetchesMultipleLinks(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/one":
			_, _ = fmt.Fprint(w, testEdgeTunnelXHTTPURI)
		case "/two":
			_, _ = fmt.Fprint(w, "vless://123e4567-e89b-12d3-a456-426614174001@edge2.example.com:8443?encryption=none&security=tls&type=ws&host=cdn2.example.com&path=%2Fws#edge-02")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	info, err := (&ScanService{}).InspectSubscription(server.URL + "/one\n" + server.URL + "/two")
	if err != nil {
		t.Fatal(err)
	}
	if info.NodeCount != 2 || len(info.Nodes) != 2 {
		t.Fatalf("多订阅解析节点数=%d，期望 2", info.NodeCount)
	}
	if info.Nodes[0].Source == "" || info.Nodes[1].Source == "" {
		t.Fatalf("订阅来源未保留：%#v", info.Nodes)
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
		for _, line := range strings.Split(strings.TrimSpace(node.ConfigYAML), "\n") {
			input.WriteString("  " + line + "\n")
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
