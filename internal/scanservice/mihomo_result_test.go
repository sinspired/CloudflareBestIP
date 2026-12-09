// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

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

func TestApplyMihomoLivenessRequiresGoogle204(t *testing.T) {
	t.Run("exact 204 passes", func(t *testing.T) {
		calls := 0
		client := &http.Client{Transport: mihomoRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.Method != http.MethodGet || req.URL.Host != "www.google.com" || req.URL.Path != "/generate_204" {
				t.Fatalf("unexpected liveness request: %s %s", req.Method, req.URL)
			}
			return mihomoTestResponse(req, http.StatusNoContent), nil
		})}
		result := MihomoResult{}
		if !applyMihomoLiveness(context.Background(), client, &result) {
			t.Fatalf("liveness unexpectedly failed: %+v", result)
		}
		if calls != 1 || !result.Success || !result.Google || result.TransportStatus != "connected" {
			t.Fatalf("unexpected pass state: calls=%d result=%+v", calls, result)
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
		if result.Checks["youtube"].Status != "not_tested" || result.Checks["speed"].Status != "not_tested" {
			t.Fatalf("post-liveness checks were not skipped: %+v", result.Checks)
		}
		if result.Checks["transport"].Detail != "Google 未返回 HTTP 204" {
			t.Fatalf("expected concise failure reason, got %q", result.Checks["transport"].Detail)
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
