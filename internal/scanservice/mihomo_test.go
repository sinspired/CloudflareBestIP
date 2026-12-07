// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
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
