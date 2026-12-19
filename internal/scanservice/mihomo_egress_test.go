// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

type mihomoNonCFExitRoundTripFunc func(*http.Request) (*http.Response, error)

func (f mihomoNonCFExitRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func mihomoTestHTTPResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    &http.Request{},
	}
}

func TestDetectMihomoNonCFExitIP(t *testing.T) {
	client := &http.Client{Transport: mihomoNonCFExitRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "checkip.amazonaws.com" {
			t.Fatalf("unexpected endpoint host %q", request.URL.Host)
		}
		return mihomoTestHTTPResponse(http.StatusOK, "203.0.113.10\n"), nil
	})}

	ip, err := detectMihomoNonCFExitIPAt(context.Background(), client, "https://checkip.amazonaws.com/")
	if err != nil {
		t.Fatalf("detectMihomoNonCFExitIPAt() error = %v", err)
	}
	if ip != "203.0.113.10" {
		t.Fatalf("detectMihomoNonCFExitIPAt() = %q, want 203.0.113.10", ip)
	}
}

func TestDetectMihomoNonCFExitIPRejectsRedirectAndInvalidAddress(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "redirect", status: http.StatusFound, body: "https://cloudflare.example/"},
		{name: "invalid IP", status: http.StatusOK, body: "not-an-ip"},
		{name: "private IP", status: http.StatusOK, body: "192.168.1.10"},
		{name: "error status", status: http.StatusServiceUnavailable, body: "temporarily unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &http.Client{Transport: mihomoNonCFExitRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return mihomoTestHTTPResponse(tt.status, tt.body), nil
			})}
			if ip, err := detectMihomoNonCFExitIPAt(context.Background(), client, "https://checkip.amazonaws.com/"); err == nil || ip != "" {
				t.Fatalf("expected rejection, got ip=%q err=%v", ip, err)
			}
		})
	}
}

func TestMihomoNonCFExitIPRegistrySharesOneMeasurementPerServerKey(t *testing.T) {
	registry := newMihomoNonCFExitIPRegistry()
	first := registry.measurement("source\x00vless\x00host\x00uuid\x00server-a:443")
	second := registry.measurement("source\x00vless\x00host\x00uuid\x00server-a:443")
	if first != second {
		t.Fatal("same Server identity should share one non-Cloudflare exit measurement")
	}

	var calls atomic.Int32
	client := &http.Client{Transport: mihomoNonCFExitRoundTripFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return mihomoTestHTTPResponse(http.StatusOK, "198.51.100.20\n"), nil
	})}
	for range 2 {
		ip, err := first.lookup(context.Background(), client, nil)
		if err != nil || ip != "198.51.100.20" {
			t.Fatalf("lookup() = %q, %v", ip, err)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("endpoint requests = %d, want exactly one", got)
	}
	if first.probeSource() != "122911" {
		t.Fatalf("probe source = %q, want first rotated provider 122911", first.probeSource())
	}

	otherServer := registry.measurement("source\x00vless\x00host\x00uuid\x00server-b:443")
	if otherServer == first {
		t.Fatal("different Server identity must get an independent measurement")
	}
}

func TestParseMihomoNonCFExitIPResponseSupportsGeoAPIShapes(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{name: "plain text", body: "203.0.113.10\n", want: "203.0.113.10"},
		{name: "lowercase ip", body: `{"ip":"198.51.100.20","country_code":"HK"}`, want: "198.51.100.20"},
		{name: "uppercase tor api ip", body: `{"IsTor":false,"IP":"192.0.2.30"}`, want: "192.0.2.30"},
		{name: "nested data", body: `{"status":"ok","data":{"client_ip":"8.8.8.8"}}`, want: "8.8.8.8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseMihomoNonCFExitIPResponse([]byte(tt.body))
			if err != nil {
				t.Fatalf("parseMihomoNonCFExitIPResponse() error = %v", err)
			}
			if got != tt.want {
				t.Fatalf("parseMihomoNonCFExitIPResponse() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseMihomoNonCFExitProbeResponseKeepsAvailableGeoFields(t *testing.T) {
	body := []byte(`{"ip":"198.51.100.24","country_code":"HK","country":"Hong Kong","asn":{"asn":"AS13335","name":"Example Transit"},"organization":"Example Network"}`)
	got, err := parseMihomoNonCFExitProbeResponse(body)
	if err != nil {
		t.Fatalf("parseMihomoNonCFExitProbeResponse() error = %v", err)
	}
	if got.IP != "198.51.100.24" || got.CountryCode != "HK" || got.Country != "Hong Kong" || got.ASN != "AS13335" || got.Org != "Example Network" {
		t.Fatalf("unexpected probe metadata: %+v", got)
	}
}

func TestParseMihomoNonCFExitIPResponseRejectsNonPublicAddresses(t *testing.T) {
	for _, body := range []string{
		`{"ip":"192.168.1.10"}`,
		`{"IP":"127.0.0.1"}`,
		`{"query":"not-an-ip"}`,
		`{"data":{"address":"10.0.0.1"}}`,
	} {
		if ip, err := parseMihomoNonCFExitIPResponse([]byte(body)); err == nil || ip != "" {
			t.Fatalf("expected rejection for %s, got ip=%q err=%v", body, ip, err)
		}
	}
}

func TestDetectMihomoNonCFExitIPRotatesAndFallsBackAfterRateLimit(t *testing.T) {
	var requested []string
	client := &http.Client{Transport: mihomoNonCFExitRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		requested = append(requested, request.URL.Host)
		switch request.URL.Host {
		case "first.test":
			return mihomoTestHTTPResponse(http.StatusTooManyRequests, `{"error":"rate limited"}`), nil
		case "second.test":
			return mihomoTestHTTPResponse(http.StatusOK, `{"IP":"203.0.113.90"}`), nil
		default:
			return mihomoTestHTTPResponse(http.StatusInternalServerError, "unavailable"), nil
		}
	})}
	providers := []mihomoNonCFIPProbeEndpoint{
		{name: "first", url: "https://first.test/api/ip"},
		{name: "second", url: "https://second.test/json"},
		{name: "third", url: "https://third.test/ip"},
	}
	ip, source, err := detectMihomoNonCFExitIPWithFallback(context.Background(), client, providers, 0)
	if err != nil {
		t.Fatalf("detectMihomoNonCFExitIPWithFallback() error = %v", err)
	}
	if ip != "203.0.113.90" || source != "second" {
		t.Fatalf("got ip=%q source=%q, want 203.0.113.90 / second", ip, source)
	}
	if strings.Join(requested, ",") != "first.test,second.test" {
		t.Fatalf("request order = %v, want first then second", requested)
	}
}

func TestMihomoNonCFExitRegistryRoundRobinProviderStart(t *testing.T) {
	registry := newMihomoNonCFExitIPRegistry()
	first := registry.measurement("source\x00vless\x00host\x00uuid\x00server-a:443")
	second := registry.measurement("source\x00vless\x00host\x00uuid\x00server-b:443")
	third := registry.measurement("source\x00vless\x00host\x00uuid\x00server-c:443")
	if first.startProvider != 0 || second.startProvider != 1%len(mihomoNonCFIPProbeEndpoints) || third.startProvider != 2%len(mihomoNonCFIPProbeEndpoints) {
		t.Fatalf("round-robin starts = %d, %d, %d", first.startProvider, second.startProvider, third.startProvider)
	}
	if first != registry.measurement("source\x00vless\x00host\x00uuid\x00server-a:443") {
		t.Fatal("same Server identity should reuse the same measurement and provider slot")
	}
}
