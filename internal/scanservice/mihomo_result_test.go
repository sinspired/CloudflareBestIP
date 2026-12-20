// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

type mihomoRoundTripFunc func(*http.Request) (*http.Response, error)

func (f mihomoRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func mihomoTestResponse(req *http.Request, status int) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    req,
	}
}

func mihomoTestResponseWithBody(req *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

func TestApplyMihomoLivenessRequiresGoogle204(t *testing.T) {
	t.Run("both exact 204 endpoints pass", func(t *testing.T) {
		var hosts []string
		client := &http.Client{Transport: mihomoRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method != http.MethodHead || req.URL.Path != "/generate_204" {
				t.Fatalf("unexpected liveness request: %s %s", req.Method, req.URL)
			}
			hosts = append(hosts, req.URL.Host)
			return mihomoTestResponse(req, http.StatusNoContent), nil
		})}
		result := MihomoResult{}
		if !applyMihomoLiveness(context.Background(), client, &result) {
			t.Fatalf("liveness unexpectedly failed: %+v", result)
		}
		if strings.Join(hosts, ",") != "gstatic.com,www.google.com" || !result.Success || !result.Google || result.TransportStatus != "connected" {
			t.Fatalf("unexpected pass state: hosts=%v result=%+v", hosts, result)
		}
	})

	t.Run("200 fails and later checks are skipped", func(t *testing.T) {
		calls := 0
		client := &http.Client{Transport: mihomoRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			return mihomoTestResponse(req, http.StatusOK), nil
		})}
		result := MihomoResult{}
		if applyMihomoLiveness(context.Background(), client, &result) {
			t.Fatalf("HTTP 200 must not pass liveness: %+v", result)
		}
		if calls != 1 || result.Success || result.Google || result.TransportStatus != "failed" {
			t.Fatalf("unexpected fail state: calls=%d result=%+v", calls, result)
		}
		if result.LatencyMS != 0 {
			t.Fatalf("failed liveness must not expose a Google 204 latency: %d ms", result.LatencyMS)
		}
		if result.Checks["youtube"].Status != "not_tested" || result.Checks["speed"].Status != "not_tested" {
			t.Fatalf("post-liveness checks were not skipped: %+v", result.Checks)
		}
		if result.Checks["transport"].Detail != "Google 未返回 HTTP 204" {
			t.Fatalf("expected concise failure reason, got %q", result.Checks["transport"].Detail)
		}
	})
}

func TestApplyMihomoProxyIPLivenessUsesCloudflareTrace(t *testing.T) {
	client := &http.Client{Transport: mihomoRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.Host != "chatgpt.com" || req.URL.Path != "/cdn-cgi/trace" {
			t.Fatalf("unexpected ProxyIP liveness request: %s %s", req.Method, req.URL)
		}
		return mihomoTestResponseWithBody(req, http.StatusOK, "ip=203.0.113.8\nloc=TW\ncolo=TPE\n"), nil
	})}
	result := MihomoResult{}
	if !applyMihomoProxyIPLivenessWithTimeout(context.Background(), client, &result, time.Second) {
		t.Fatalf("ProxyIP Cloudflare Trace liveness unexpectedly failed: %+v", result)
	}
	if !result.Success || result.Google || result.TransportStatus != "connected" || result.CFLocation != "TW" || result.CFExitIP != "203.0.113.8" {
		t.Fatalf("unexpected ProxyIP liveness state: %+v", result)
	}
	if result.Checks["liveness"].Status != "available" || result.Checks["google"].Status != "not_tested" {
		t.Fatalf("ProxyIP gate must pass on trace loc without Google 204: %+v", result.Checks)
	}
}

func TestApplyMihomoSpeedResultRecordsEnabledAndDisabledStates(t *testing.T) {
	t.Run("successful speed test is recorded", func(t *testing.T) {
		result := MihomoResult{}
		applyMihomoSpeedResult(&result, true, 18.75, nil)
		if !result.SpeedTested || result.SpeedMBps != 18.75 {
			t.Fatalf("speed result not recorded: %+v", result)
		}
		if got := result.Checks["speed"]; got.Status != "available" || got.Value != "18.75 MB/s" {
			t.Fatalf("unexpected successful speed check: %+v", got)
		}
	})

	t.Run("failed speed test remains visible", func(t *testing.T) {
		result := MihomoResult{}
		applyMihomoSpeedResult(&result, true, 0, errors.New("download request timed out"))
		if !result.SpeedTested || result.SpeedMBps != 0 {
			t.Fatalf("failed attempt was not recorded: %+v", result)
		}
		if got := result.Checks["speed"]; got.Status != "failed" || got.Detail != "download request timed out" {
			t.Fatalf("unexpected failed speed check: %+v", got)
		}
	})

	t.Run("disabled speed test remains untested", func(t *testing.T) {
		result := MihomoResult{}
		applyMihomoSpeedResult(&result, false, 0, nil)
		if result.SpeedTested || result.SpeedMBps != 0 {
			t.Fatalf("disabled speed test marked as run: %+v", result)
		}
		if got := result.Checks["speed"]; got.Status != "not_tested" || !strings.Contains(got.Detail, "已关闭") {
			t.Fatalf("unexpected disabled speed check: %+v", got)
		}
	})
}

func TestFinalizeMihomoResultNameUpdatesYAMLAndURI(t *testing.T) {
	result := MihomoResult{
		CFLocation:      "JP",
		OpenAIWeb:       true,
		OpenAIClient:    true,
		YouTube:         "JP",
		Netflix:         true,
		SpeedMBps:       25.5,
		ProxyConfigYAML: "proxies:\n  - name: old-name\n    type: vless\n    server: example.com\n    port: 443\n",
		ShareURI:        "vless://uuid@example.com:443?type=ws#old-name",
	}
	counters := make(map[string]int)
	finalizeMihomoResultName(&result, counters, nil)

	wantName := "🇯🇵JP_1|GPT⁺|YT|NF|25.5MB/s"
	if result.Name != wantName {
		t.Fatalf("name = %q, want %q", result.Name, wantName)
	}
	var yamlDocument struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(result.ProxyConfigYAML), &yamlDocument); err != nil {
		t.Fatalf("updated YAML cannot be parsed: %v\n%s", err, result.ProxyConfigYAML)
	}
	if len(yamlDocument.Proxies) != 1 || yamlDocument.Proxies[0]["name"] != wantName {
		t.Fatalf("YAML proxy name = %#v, want %q", yamlDocument.Proxies, wantName)
	}
	if strings.Contains(result.Name, " ") {
		t.Fatalf("generated node name contains whitespace: %q", result.Name)
	}
	parsed, err := url.Parse(result.ShareURI)
	if err != nil {
		t.Fatalf("URI parse failed: %v", err)
	}
	if parsed.Scheme != "vless" || parsed.Fragment != wantName || parsed.Query().Get("type") != "ws" {
		t.Fatalf("URI name/query not preserved: %q (%+v)", result.ShareURI, parsed)
	}
}

func TestFinalizeMihomoResultNameUsesCountryCounters(t *testing.T) {
	counters := make(map[string]int)
	first := MihomoResult{CFLocation: "US"}
	second := MihomoResult{CFLocation: "US"}
	finalizeMihomoResultName(&first, counters, nil)
	finalizeMihomoResultName(&second, counters, nil)
	if !strings.HasPrefix(first.Name, "🇺🇸US_1") || !strings.HasPrefix(second.Name, "🇺🇸US_2") {
		t.Fatalf("country sequence incorrect: first=%q second=%q", first.Name, second.Name)
	}
}

func TestMihomoProxyNodeDetails(t *testing.T) {
	mapping := map[string]any{
		"type":    "vless",
		"network": "ws",
		"tls": map[string]any{
			"enabled":      true,
			"servername":   "example.com",
			"alpn":         []any{"h2", "http/1.1"},
			"reality-opts": map[string]any{"public-key": "key"},
		},
		"ws-opts":            map[string]any{"headers": map[string]any{"Host": "cdn.example.com"}},
		"flow":               "xtls-rprx-vision",
		"client-fingerprint": "chrome",
	}
	network, tlsEnabled, realityEnabled, sni, host, flow, cipher, alpn, fingerprint := mihomoProxyNodeDetails(mapping)
	if network != "WS" || !tlsEnabled || !realityEnabled || sni != "example.com" || host != "cdn.example.com" || flow != "xtls-rprx-vision" || cipher != "" || alpn != "h2, http/1.1" || fingerprint != "chrome" {
		t.Fatalf("unexpected proxy details: network=%q tls=%t reality=%t sni=%q host=%q flow=%q cipher=%q alpn=%q fingerprint=%q", network, tlsEnabled, realityEnabled, sni, host, flow, cipher, alpn, fingerprint)
	}
}

func TestMakeMihomoTargetCheckDoesNotTreatGeneric403AsRegionBlock(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
	}{
		{name: "generic 403", err: errors.New("Disney+ token API 返回 HTTP 403")},
		{name: "generic 451 outside platform verdict", err: errors.New("Netflix 返回 HTTP 451")},
	} {
		t.Run(test.name, func(t *testing.T) {
			check := makeMihomoTargetCheck(false, "", test.err)
			if check.Status != "error" {
				t.Fatalf("generic status response classified as %q, want error: %+v", check.Status, check)
			}
		})
	}

	check := makeMihomoTargetCheck(false, "", errors.New("Disney+ token error_description=forbidden-location"))
	if check.Status != "restricted" {
		t.Fatalf("explicit geo marker classified as %q, want restricted", check.Status)
	}
}

func TestMihomoNameTagsMarksUnsupportedPremiumRegion(t *testing.T) {
	result := MihomoResult{
		CFLocation: "US",
		YouTube:    "CNˣ",
	}
	got := mihomoNameTags(result, "US")
	if !strings.Contains(strings.Join(got, "|"), "YT-CN") {
		t.Fatalf("expected unsupported Premium region to be tagged YT-CN, got %v", got)
	}
}

func TestMihomoCountryCodeTrimsYouTubePremiumMarker(t *testing.T) {
	result := MihomoResult{YouTube: "USˣ "}
	if got := mihomoCountryCode(result); got != "US" {
		t.Fatalf("expected country code US after trimming Premium marker, got %q", got)
	}
}

func TestApplyMihomoLivenessCapturesXHTTPProbeProtocol(t *testing.T) {
	client := &http.Client{Transport: mihomoRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodHead || req.URL.Host != "gstatic.com" {
			t.Fatalf("unexpected XHTTP liveness request: %s %s", req.Method, req.URL)
		}
		resp := mihomoTestResponse(req, http.StatusNoContent)
		resp.Proto = "HTTP/1.1"
		resp.ProtoMajor = 1
		resp.ProtoMinor = 1
		return resp, nil
	})}
	result := MihomoResult{Network: "XHTTP"}
	if !applyMihomoLiveness(context.Background(), client, &result) {
		t.Fatalf("XHTTP liveness unexpectedly failed: %+v", result)
	}
	if got := result.Checks["google"].Detail; !strings.Contains(got, "HTTP/1.1") {
		t.Fatalf("XHTTP Google check did not capture negotiated protocol: %q", got)
	}
}

func TestOriginalNodeProxyIPMarkerDoesNotChangeLivenessGate(t *testing.T) {
	original := mihomoTask{proxyIP: "sjc.o00o.ooo"}
	if mihomoTaskUsesProxyIPLiveness(original) {
		t.Fatal("an existing ProxyIP path marker must not switch an original node away from Google 204 liveness")
	}

	injected := mihomoTask{proxyIP: "sjc.o00o.ooo", proxyIPOverride: true}
	if !mihomoTaskUsesProxyIPLiveness(injected) {
		t.Fatal("an explicitly injected ProxyIP task must use the ProxyIP-specific liveness gate")
	}
}

func TestOriginalProxyIPTraceDiagnosticsNeverChangeGoogleLivenessVerdict(t *testing.T) {
	client := &http.Client{Transport: mihomoRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Host {
		case "chatgpt.com":
			return nil, errors.New("x509: certificate is valid for microsoft.com, not chatgpt.com")
		case "www.cloudflare.com":
			return mihomoTestResponseWithBody(req, http.StatusOK, "ip=203.0.113.7\nloc=JP\ncolo=NRT\n"), nil
		default:
			t.Fatalf("unexpected diagnostic host: %s", req.URL.Host)
			return nil, nil
		}
	})}
	result := MihomoResult{
		Success:         false,
		Google:          false,
		TransportStatus: "failed",
		Error:           "Google 204 测活请求失败",
		Checks:          make(map[string]MihomoTargetCheck),
	}

	appendMihomoOriginalProxyIPTraceDiagnostics(context.Background(), client, &result)

	if result.Success || result.Google || result.TransportStatus != "failed" || result.Error != "Google 204 测活请求失败" {
		t.Fatalf("supplementary traces changed the Google liveness verdict: %+v", result)
	}
	if result.Checks["chatgpt_trace"].Status != "failed" {
		t.Fatalf("ChatGPT trace failure was not recorded separately: %+v", result.Checks["chatgpt_trace"])
	}
	if result.Checks["proxyip_trace"].Status != "available" || !strings.Contains(result.Checks["proxyip_trace"].Detail, "203.0.113.7") {
		t.Fatalf("www.cloudflare.com trace success was not captured: check=%+v", result.Checks["proxyip_trace"])
	}
	if result.CFExitIP != "" || result.CFLocation != "" || result.CFColo != "" {
		t.Fatalf("supplementary probes must not overwrite the failed node's normal result metadata: %+v", result)
	}
}
