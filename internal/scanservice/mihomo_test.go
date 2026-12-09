// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

const testEdgeTunnelURI = "vless://2efd764d-0e7b-432d-a1db-afa71730993c@www.visa.com:2053?path=%2Fvless-argo%3Fed%3D2560&security=tls&encryption=none&host=122.twperfect.com&sni=122.twperfect.com&type=ws#test-node"

func TestBuildMihomoTasksSeparatesProxyIPEgressAndServerIngress(t *testing.T) {
	proxyTasks, _, err := buildMihomoTasks([]byte(testEdgeTunnelURI), "", []string{"162.159.136.212"}, "proxyip")
	if err != nil {
		t.Fatal(err)
	}
	if len(proxyTasks) != 2 {
		t.Fatalf("ProxyIP mode produced %d tasks, want baseline + candidate", len(proxyTasks))
	}
	if !proxyTasks[0].baseline || !proxyTasks[0].cloudflareOnly || proxyTasks[0].serverConnectivity {
		t.Fatalf("unexpected ProxyIP baseline task flags: %+v", proxyTasks[0])
	}
	if proxyTasks[1].baseline || !proxyTasks[1].cloudflareOnly || proxyTasks[1].serverConnectivity {
		t.Fatalf("unexpected ProxyIP candidate task flags: %+v", proxyTasks[1])
	}
	if proxyTasks[1].serverCandidate != "" || proxyTasks[1].proxyIP == "" {
		t.Fatalf("ProxyIP candidate was confused with Server candidate: %+v", proxyTasks[1])
	}
	if proxyTasks[0].sourceID == "" || proxyTasks[0].sourceID != proxyTasks[1].sourceID {
		t.Fatalf("ProxyIP baseline and candidate should share a comparison ID: baseline=%q candidate=%q", proxyTasks[0].sourceID, proxyTasks[1].sourceID)
	}

	serverTasks, _, err := buildMihomoTasks([]byte(testEdgeTunnelURI), "", []string{"1.1.1.1:8443"}, "server")
	if err != nil {
		t.Fatal(err)
	}
	if len(serverTasks) != 2 {
		t.Fatalf("Server mode produced %d tasks, want baseline + candidate", len(serverTasks))
	}
	if !serverTasks[0].baseline || !serverTasks[0].serverConnectivity || serverTasks[0].cloudflareOnly {
		t.Fatalf("unexpected Server baseline task flags: %+v", serverTasks[0])
	}
	if serverTasks[1].baseline || !serverTasks[1].serverOverride || !serverTasks[1].serverConnectivity || serverTasks[1].cloudflareOnly {
		t.Fatalf("unexpected Server candidate task flags: %+v", serverTasks[1])
	}
	if serverTasks[1].mapping["server"] != "1.1.1.1" || serverTasks[1].mapping["port"] != 8443 {
		t.Fatalf("Server candidate was not applied to the URI authority: server=%v port=%v", serverTasks[1].mapping["server"], serverTasks[1].mapping["port"])
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestBuildMihomoTasksUsesOrderedProxyIPFallbacksPerNode(t *testing.T) {
	candidates := []string{"23.141.4.185:443", "23.141.4.186:443", "23.141.4.187:443"}
	tasks, _, err := buildMihomoTasks([]byte(testEdgeTunnelURI), "", candidates, "proxyip")
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 2 {
		t.Fatalf("ProxyIP mode produced %d tasks, want one baseline and one primary candidate task", len(tasks))
	}
	primary := tasks[1]
	if primary.baseline || primary.proxyIP != candidates[0] {
		t.Fatalf("unexpected primary candidate task: %+v", primary)
	}
	if primary.originalURI != testEdgeTunnelURI || primary.sourceName == "" {
		t.Fatalf("primary task did not preserve source URI/name: %+v", primary)
	}
	if len(primary.proxyIPFallbacks) != 2 || primary.proxyIPFallbacks[0] != candidates[1] || primary.proxyIPFallbacks[1] != candidates[2] {
		t.Fatalf("fallback candidates are not retained in priority order: %v", primary.proxyIPFallbacks)
	}

	fallback, err := buildMihomoProxyIPFallbackTask(primary, candidates[1], true)
	if err != nil {
		t.Fatal(err)
	}
	if fallback.proxyIP != candidates[1] || !fallback.proxyIPAPIValidated || fallback.baseline {
		t.Fatalf("unexpected fallback task metadata: %+v", fallback)
	}
	if !strings.Contains(fallback.shareURI, "proxyip=23.141.4.186:443") {
		t.Fatalf("fallback candidate was not injected into the original URI: %s", fallback.shareURI)
	}
}

func TestRunMihomoProxyIPTaskChecksOpenAIAlongsideCloudflare(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		status := http.StatusOK
		body := "{}"
		switch {
		case req.URL.Host == "cp.cloudflare.com":
			status, body = http.StatusNoContent, ""
		case req.URL.Host == "chatgpt.com" && strings.HasSuffix(req.URL.Path, "/cdn-cgi/trace"):
			body = "ip=172.64.41.44\nloc=US\ncolo=LAX\n"
		case req.URL.Host == "chatgpt.com":
			body = "<html>ChatGPT</html>"
		case req.URL.Host == "api.openai.com" || req.URL.Host == "ios.chat.openai.com":
			body = "{}"
		default:
			return nil, fmt.Errorf("unexpected target: %s", req.URL)
		}
		return &http.Response{
			StatusCode: status,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	})}

	result := runMihomoProxyIPTask(context.Background(), MihomoResult{Checks: make(map[string]MihomoTargetCheck)}, client, make(chan struct{}, 4))
	if !result.Cloudflare || !result.OpenAIWeb || !result.OpenAIClient {
		t.Fatalf("ProxyIP task did not produce expected CF and GPT+ verdicts: %+v", result)
	}
	if result.CFExitIP != "172.64.41.44" || !result.CFExitIPKnown || !result.CFExitIPOfficial {
		t.Fatalf("Cloudflare exit IP classification is incorrect: %+v", result)
	}
	if result.Checks["openai_web"].Status != "available" || result.Checks["openai_client"].Status != "available" {
		t.Fatalf("OpenAI checks are not marked available: %+v", result.Checks)
	}
	if result.Checks["netflix"].Status != "not_tested" {
		t.Fatalf("ProxyIP mode should not run unrelated media checks: %+v", result.Checks["netflix"])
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

func TestRunMihomoProxyIPTaskUsesChatGPTTraceAsCloudflareFallback(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		status := http.StatusForbidden
		body := "blocked"
		switch {
		case req.URL.Host == "chatgpt.com" && strings.HasSuffix(req.URL.Path, "/cdn-cgi/trace"):
			status, body = http.StatusOK, "ip=172.64.41.44\nloc=US\ncolo=LAX\n"
		case req.URL.Host == "chatgpt.com":
			status, body = http.StatusOK, "<html>ChatGPT</html>"
		case req.URL.Host == "api.openai.com" || req.URL.Host == "ios.chat.openai.com":
			status, body = http.StatusOK, "{}"
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})}
	result := runMihomoProxyIPTask(context.Background(), MihomoResult{Checks: make(map[string]MihomoTargetCheck)}, client, make(chan struct{}, 4))
	if !result.Cloudflare || result.Checks["cloudflare"].Status != "available" {
		t.Fatalf("ChatGPT Cloudflare Trace should override a failed secondary preflight: %+v", result)
	}
	if result.CloudflareStatusCode != http.StatusOK || result.CFExitIP != "172.64.41.44" {
		t.Fatalf("unexpected fallback trace details: status=%d ip=%q", result.CloudflareStatusCode, result.CFExitIP)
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

func TestMihomoProxyIPFallbackCandidatesUsesSmallValidatedSet(t *testing.T) {
	got := mihomoProxyIPFallbackCandidates(context.Background(), []string{"23.141.4.185:443", "23.141.4.185:443"}, []string{"23.141.4.186:443", "172.64.41.44:443", "23.141.4.187:443"})
	if len(got) != maxMihomoProxyIPCandidates {
		t.Fatalf("fallback candidates = %v, want %d validated unique candidates", got, maxMihomoProxyIPCandidates)
	}
	if got[0] != "23.141.4.185:443" || got[1] != "23.141.4.186:443" || got[2] != "23.141.4.187:443" {
		t.Fatalf("unexpected fallback order or Cloudflare official candidate: %v", got)
	}
}

func TestMihomoProxyIPCandidateKeyNormalizesEndpoint(t *testing.T) {
	tests := []struct {
		left  string
		right string
	}{
		{left: "168.138.212.80", right: "168.138.212.80:443"},
		{left: "[2606:4700:20::ac43:4919]:443", right: "[2606:4700:20::ac43:4919]:443"},
		{left: "EXAMPLE.COM", right: "example.com:443"},
	}
	for _, test := range tests {
		if left, right := mihomoProxyIPCandidateKey(test.left), mihomoProxyIPCandidateKey(test.right); left != right {
			t.Errorf("candidate keys differ for equivalent endpoints %q and %q: %q != %q", test.left, test.right, left, right)
		}
	}
}

func TestMihomoProxyIPFallbackCandidatesExcludesExplicitAPIRejections(t *testing.T) {
	rejected := map[string]struct{}{
		"23.141.4.185:443": {},
		"23.141.4.186:443": {},
	}
	got := mihomoProxyIPFallbackCandidates(
		context.Background(),
		[]string{"23.141.4.185:443", "23.141.4.186:443", "23.141.4.187:443"},
		[]string{"23.141.4.188:443"},
		rejected,
	)
	if len(got) != 2 || got[0] != "23.141.4.187:443" || got[1] != "23.141.4.188:443" {
		t.Fatalf("fallback must skip explicitly rejected candidates, got %v", got)
	}
}
