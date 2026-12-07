package githubproxy

import (
	"strings"
	"testing"
)

func TestBuiltInGroupContainsConfiguredCandidates(t *testing.T) {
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
	if len(BuiltInGroup) != len(want) {
		t.Fatalf("内置 GitHub 代理数量 = %d，期望 %d", len(BuiltInGroup), len(want))
	}
	for i := range want {
		if BuiltInGroup[i] != want[i] {
			t.Errorf("代理组第 %d 项 = %q，期望 %q", i, BuiltInGroup[i], want[i])
		}
	}
}

func TestProxyURLOnlyWrapsOfficialGitHubHosts(t *testing.T) {
	const prefix = "https://gh-proxy.example/"
	cases := []struct {
		input string
		want  bool
	}{
		{"https://raw.githubusercontent.com/user/repo/main/ip.txt", true},
		{"https://github.com/user/repo/archive/main.zip", true},
		{"https://api.github.com/repos/user/repo/contents/file", true},
		{"https://codeload.github.com/user/repo/zip/refs/heads/main", true},
		{"https://objects.githubusercontent.com/file", true},
		{"https://cdn.jsdelivr.net/gh/user/repo/file", false},
		{"https://github.com.example.invalid/user/repo", false},
		{"https://example.com/raw.githubusercontent.com/file", false},
	}
	for _, item := range cases {
		gotURL, got := ProxyURL(item.input, prefix)
		if got != item.want {
			t.Errorf("ProxyURL(%q) enabled=%t，期望 %t", item.input, got, item.want)
		}
		if got {
			if !strings.HasPrefix(gotURL, prefix) || !strings.Contains(gotURL, item.input) {
				t.Errorf("代理 URL 未正确保留原地址: %q", gotURL)
			}
		} else if gotURL != item.input {
			t.Errorf("非 GitHub 地址不应改写: %q", gotURL)
		}
	}
}

func TestExcludedProxyIsNotSelectedFromGroup(t *testing.T) {
	if !isExcluded("https://gh-proxy.com", []string{"https://gh-proxy.com/"}) {
		t.Fatal("排除列表应忽略代理地址尾部斜杠差异")
	}
	if isExcluded("https://githubdog.com/", []string{"https://gh-proxy.com/"}) {
		t.Fatal("未排除的代理不应被过滤")
	}
}
