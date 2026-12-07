// SPDX-License-Identifier: GPL-3.0-only
package edgetunnel

import (
	"net/url"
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
