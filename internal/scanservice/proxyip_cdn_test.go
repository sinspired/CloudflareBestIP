package scanservice

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestProxyIPCDNAddress(t *testing.T) {
	cases := []struct {
		name      string
		candidate string
		wantHost  string
		wantPort  string
		wantValid bool
	}{
		{name: "IPv4 with port", candidate: "192.0.2.10:8443", wantHost: "192.0.2.10", wantPort: "8443", wantValid: true},
		{name: "IPv6 with port", candidate: "[2001:db8::10]:443", wantHost: "2001:db8::10", wantPort: "443", wantValid: true},
		{name: "IP without port", candidate: "192.0.2.10", wantHost: "192.0.2.10", wantPort: "443", wantValid: true},
		{name: "IPv4-mapped IPv6", candidate: "[::ffff:192.0.2.10]:443", wantHost: "192.0.2.10", wantPort: "443", wantValid: true},
		{name: "hostname is not locally probed", candidate: "proxy.example:443", wantValid: false},
		{name: "invalid port", candidate: "192.0.2.10:70000", wantValid: false},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			host, port, ok := proxyIPCDNAddress(tt.candidate)
			if ok != tt.wantValid || host != tt.wantHost || port != tt.wantPort {
				t.Fatalf("proxyIPCDNAddress(%q) = (%q, %q, %v), want (%q, %q, %v)", tt.candidate, host, port, ok, tt.wantHost, tt.wantPort, tt.wantValid)
			}
		})
	}
}

func TestParseProxyIPCloudflareTrace(t *testing.T) {
	got, err := parseProxyIPCloudflareTrace([]byte("fl=123\nuag=Mozilla/5.0 (test)\nip=1.1.1.1\nloc=US\ncolo=SJC\n"))
	if err != nil {
		t.Fatalf("parseProxyIPCloudflareTrace: %v", err)
	}
	if got.ExitIP != "1.1.1.1" || got.Country != "US" || got.Colo != "SJC" {
		t.Fatalf("unexpected parsed trace: %+v", got)
	}
}

func TestFetchProxyIPCloudflareTrace(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/cdn-cgi/trace" || r.Host != "speed.cloudflare.com" {
			t.Errorf("unexpected probe request: %s %s Host=%s", r.Method, r.URL.Path, r.Host)
		}
		if r.Header.Get("User-Agent") != proxyIPCDNUserAgent {
			t.Errorf("unexpected User-Agent: %q", r.Header.Get("User-Agent"))
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("fl=123\nuag=Mozilla/5.0 (test)\nip=1.1.1.1\ncolo=NRT\n"))
	}))
	defer server.Close()

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{
		Proxy:           nil,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // Test server uses a self-signed certificate.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, parsed.Host)
		},
	}
	defer transport.CloseIdleConnections()

	colo, err := fetchProxyIPCloudflareTrace(context.Background(), transport)
	if err != nil {
		t.Fatalf("fetchProxyIPCloudflareTrace: %v", err)
	}
	if colo != "NRT" {
		t.Fatalf("colo = %q, want NRT", colo)
	}
}

func TestFetchProxyIPCloudflareTraceRejectsInvalidResponse(t *testing.T) {
	cases := []struct {
		name string
		code int
		body string
	}{
		{name: "wrong status", code: http.StatusForbidden, body: "blocked"},
		{name: "missing user agent marker", code: http.StatusOK, body: "colo=NRT\nip=1.1.1.1\n"},
		{name: "invalid colo", code: http.StatusOK, body: "uag=Mozilla/5.0\nip=1.1.1.1\ncolo=1234\n"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.code)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()
			parsed, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			transport := &http.Transport{
				Proxy:           nil,
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // Test server uses a self-signed certificate.
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, parsed.Host)
				},
			}
			defer transport.CloseIdleConnections()
			if colo, err := fetchProxyIPCloudflareTrace(context.Background(), transport); err == nil {
				t.Fatalf("unexpected success: colo=%q", colo)
			}
		})
	}
}
