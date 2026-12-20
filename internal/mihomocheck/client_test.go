// SPDX-License-Identifier: GPL-3.0-only
package mihomocheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func testResponse(req *http.Request, status int, body string, headers http.Header) *http.Response {
	if headers == nil {
		headers = make(http.Header)
	}
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     headers,
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

func TestDialWithIPv4ARecordFallbackOnlyForIPVersionError(t *testing.T) {
	var attempted []string
	lookupCalls := 0
	dial := func(_ context.Context, address string) (net.Conn, error) {
		attempted = append(attempted, address)
		if address == "gstatic.com:443" {
			return nil, errors.New("dns resolve failed: ip version error")
		}
		conn, peer := net.Pipe()
		_ = peer.Close()
		return conn, nil
	}
	lookup := func(_ context.Context, host string) ([]net.IP, error) {
		lookupCalls++
		if host != "gstatic.com" {
			t.Fatalf("lookup host = %q, want gstatic.com", host)
		}
		return []net.IP{net.ParseIP("192.0.2.10")}, nil
	}
	conn, err := dialWithIPv4ARecordFallback(context.Background(), "gstatic.com:443", dial, lookup)
	if err != nil {
		t.Fatalf("IPv4 fallback failed: %v", err)
	}
	_ = conn.Close()
	if strings.Join(attempted, ",") != "gstatic.com:443,192.0.2.10:443" || lookupCalls != 1 {
		t.Fatalf("attempts=%v lookupCalls=%d", attempted, lookupCalls)
	}
}

func TestDialWithIPv4ARecordFallbackIgnoresOtherErrors(t *testing.T) {
	lookupCalls := 0
	dial := func(context.Context, string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}
	lookup := func(context.Context, string) ([]net.IP, error) {
		lookupCalls++
		return []net.IP{net.ParseIP("192.0.2.10")}, nil
	}
	_, err := dialWithIPv4ARecordFallback(context.Background(), "gstatic.com:443", dial, lookup)
	if err == nil || lookupCalls != 0 {
		t.Fatalf("err=%v lookupCalls=%d; expected original error without DNS fallback", err, lookupCalls)
	}
}

func TestCheckChatGPTCloudflareTraceUsesValidLoc(t *testing.T) {
	t.Run("loc is sufficient and metadata is returned", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method != http.MethodGet || req.URL.Host != "chatgpt.com" || req.URL.Path != "/cdn-cgi/trace" {
				t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
			}
			return testResponse(req, http.StatusOK, "fl=abc\nip=203.0.113.8\nloc=TW\ncolo=TPE\n", nil), nil
		})}
		location, exitIP, colo, err := CheckChatGPTCloudflareTraceWithTimeout(context.Background(), client, time.Second)
		if err != nil || location != "TW" || exitIP != "203.0.113.8" || colo != "TPE" {
			t.Fatalf("Cloudflare Trace = %q, %q, %q, %v", location, exitIP, colo, err)
		}
	})

	t.Run("missing loc is rejected", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return testResponse(req, http.StatusOK, "ip=203.0.113.8\ncolo=TPE\n", nil), nil
		})}
		if _, _, _, err := CheckChatGPTCloudflareTraceWithTimeout(context.Background(), client, time.Second); err == nil {
			t.Fatal("trace without loc must not pass")
		}
	})
	t.Run("malformed loc is rejected", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return testResponse(req, http.StatusOK, "loc=world\n", nil), nil
		})}
		if _, _, _, err := CheckChatGPTCloudflareTraceWithTimeout(context.Background(), client, time.Second); err == nil {
			t.Fatal("trace with malformed loc must not pass")
		}
	})
}

func TestCheckCloudflareDetailedDistinguishesTraceFromTransport(t *testing.T) {
	t.Run("Cloudflare 204 succeeds without trace lookup", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method != http.MethodHead || req.URL.Host != "cp.cloudflare.com" || req.URL.Path != "/generate_204" {
				t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
			}
			return testResponse(req, http.StatusNoContent, "", nil), nil
		})}
		ok, received, status, location, exitIP, err := checkCloudflareDetailed(client, nil)
		if err != nil || !ok || !received || status != http.StatusNoContent || location != "" || exitIP != "" {
			t.Fatalf("checkCloudflareDetailed() = %t, %t, %d, %q, %q, %v", ok, received, status, location, exitIP, err)
		}
	})

	t.Run("fallback trace succeeds after 204 probe fails", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch {
			case req.URL.Host == "cp.cloudflare.com":
				return testResponse(req, http.StatusForbidden, "blocked", nil), nil
			case req.URL.Host == "trace.test" && req.URL.Path == "/cdn-cgi/trace":
				return testResponse(req, http.StatusOK, "ip=203.0.113.8\nloc=JP\n", nil), nil
			default:
				t.Fatalf("unexpected request URL: %s", req.URL)
				return nil, nil
			}
		})}
		ok, received, status, location, exitIP, err := checkCloudflareDetailed(client, []string{"https://trace.test"})
		if err != nil || !ok || !received || status != http.StatusOK || location != "JP" || exitIP != "203.0.113.8" {
			t.Fatalf("checkCloudflareDetailed() = %t, %t, %d, %q, %q, %v", ok, received, status, location, exitIP, err)
		}
	})

	t.Run("HTTP response without valid trace", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return testResponse(req, http.StatusForbidden, "blocked", nil), nil
		})}
		ok, received, status, _, _, err := checkCloudflareDetailed(client, []string{"https://trace.test"})
		if err == nil || ok || !received || status != http.StatusForbidden {
			t.Fatalf("checkCloudflareDetailed() = %t, %t, %d, %v", ok, received, status, err)
		}
	})

	t.Run("no HTTP response", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("failed to dial WebSocket: unexpected status: 502 Bad Gateway")
		})}
		ok, received, status, _, _, err := checkCloudflareDetailed(client, []string{"https://trace.test"})
		if err == nil || ok || received || status != 0 {
			t.Fatalf("checkCloudflareDetailed() = %t, %t, %d, %v", ok, received, status, err)
		}
	})
}

func TestCheckGoogleGenerate204StopsAfterFirstSuccessfulEndpoint(t *testing.T) {
	var endpoints []string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodHead {
			t.Fatalf("method = %s, want HEAD", req.Method)
		}
		if req.URL.Path != "/generate_204" {
			t.Fatalf("unexpected endpoint path: %s", req.URL.Path)
		}
		endpoints = append(endpoints, req.URL.Host)
		return testResponse(req, http.StatusNoContent, "", nil), nil
	})}
	if err := CheckGoogleGenerate204(context.Background(), client); err != nil {
		t.Fatalf("CheckGoogleGenerate204() error = %v", err)
	}
	if strings.Join(endpoints, ",") != "gstatic.com" {
		t.Fatalf("endpoints = %v, want to stop after the first successful gstatic.com 204", endpoints)
	}
}

func TestCheckGoogleGenerate204RejectsAnyStatusOtherThan204(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusForbidden, http.StatusFound, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return testResponse(req, status, "not a 204 response", nil), nil
			})}
			err := CheckGoogleGenerate204(context.Background(), client)
			if err == nil {
				t.Fatalf("CheckGoogleGenerate204() unexpectedly accepted HTTP %d", status)
			}
		})
	}
}

func TestCheckGoogleGenerate204DoesNotFollowRedirects(t *testing.T) {
	var requestedHosts []string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requestedHosts = append(requestedHosts, req.URL.Host)
		header := make(http.Header)
		header.Set("Location", "https://example.com/login")
		return testResponse(req, http.StatusFound, "", header), nil
	})}
	err := CheckGoogleGenerate204(context.Background(), client)
	if err == nil {
		t.Fatal("redirect response must not pass liveness")
	}
	if strings.Join(requestedHosts, ",") != "gstatic.com,www.google.com" {
		t.Fatalf("requested hosts = %v, want only the two configured Google endpoints", requestedHosts)
	}
}

func TestCheckGoogleGenerate204FallsBackWhenGstaticRequestFails(t *testing.T) {
	var requestedHosts []string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requestedHosts = append(requestedHosts, req.URL.Host)
		if req.URL.Host == "gstatic.com" {
			return nil, errors.New("dns lookup failed")
		}
		return testResponse(req, http.StatusNoContent, "", nil), nil
	})}
	if err := CheckGoogleGenerate204(context.Background(), client); err != nil {
		t.Fatalf("www.google.com 204 should rescue gstatic DNS failure: %v", err)
	}
	if strings.Join(requestedHosts, ",") != "gstatic.com,www.google.com" {
		t.Fatalf("requested hosts = %v", requestedHosts)
	}
}

func TestCheckGoogleGenerate204LatencyExcludesFailedFallbackAttempt(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "gstatic.com" {
			time.Sleep(100 * time.Millisecond)
			return nil, errors.New("temporary resolver failure")
		}
		time.Sleep(10 * time.Millisecond)
		return testResponse(req, http.StatusNoContent, "", nil), nil
	})}
	latency, err := CheckGoogleGenerate204WithLatency(context.Background(), client)
	if err != nil {
		t.Fatalf("CheckGoogleGenerate204WithLatency() error = %v", err)
	}
	if latency >= 80*time.Millisecond {
		t.Fatalf("successful endpoint latency = %s; failed gstatic attempt should not be included", latency)
	}
}

func TestCheckGoogleRequiresBoth204Endpoints(t *testing.T) {
	var endpoints []string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodHead {
			t.Fatalf("method = %s, want HEAD", req.Method)
		}
		endpoints = append(endpoints, req.URL.Host)
		return testResponse(req, http.StatusNoContent, "", nil), nil
	})}
	ok, err := CheckGoogle(client)
	if err != nil || !ok {
		t.Fatalf("CheckGoogle() = %t, %v", ok, err)
	}
	if strings.Join(endpoints, ",") != "gstatic.com,www.google.com" {
		t.Fatalf("endpoints = %v", endpoints)
	}
}

func TestCheckYouTubeRedirectToSorryMarksCN(t *testing.T) {
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			header := make(http.Header)
			header.Set("Location", "https://www.google.com/sorry/index")
			return testResponse(req, http.StatusFound, "", header), nil
		}),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	region, err := CheckYoutube(client)
	if err != nil || region != "CN" {
		t.Fatalf("CheckYoutube() = %q, %v; want CN", region, err)
	}
}

func TestCheckYoutubeDetailedRequiresPremiumCapabilityMarker(t *testing.T) {
	t.Run("positive premium marker", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return testResponse(req, http.StatusOK, `<script>ytcfg.set({"INNERTUBE_CONTEXT_GL":"JP"}); ad-free</script>`, nil), nil
		})}
		got, err := CheckYoutubeDetailed(client)
		if err != nil || got.Region != "JP" || !got.Premium || got.Unsupported || got.NeedPolicyLookup {
			t.Fatalf("CheckYoutubeDetailed() = %+v, %v", got, err)
		}
	})
	t.Run("missing premium marker needs anonymous policy lookup", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return testResponse(req, http.StatusOK, `<script>ytcfg.set({"INNERTUBE_CONTEXT_GL":"GB"});</script>`, nil), nil
		})}
		got, err := CheckYoutubeDetailed(client)
		if err != nil || got.Region != "GB" || got.Premium || !got.Unsupported || !got.NeedPolicyLookup {
			t.Fatalf("CheckYoutubeDetailed() = %+v, %v", got, err)
		}
	})
	t.Run("CN signal is authoritative", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return testResponse(req, http.StatusOK, `<script>ytcfg.set({"INNERTUBE_CONTEXT_GL":"US","gl":"CN"});</script>`, nil), nil
		})}
		got, err := CheckYoutubeDetailed(client)
		if err != nil || !got.CNMarked || !got.Unsupported || got.NeedPolicyLookup || got.Region != "CN" {
			t.Fatalf("CheckYoutubeDetailed() = %+v, %v", got, err)
		}
	})
}

func TestCheckNetflixRequiresHTTP200(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/title/81280792" {
			t.Fatalf("path = %s", req.URL.Path)
		}
		return testResponse(req, http.StatusOK, `<html><title>LEGO Ninjago</title></html>`, nil), nil
	})}
	ok, status, err := CheckNetflix(client)
	if err != nil || !ok || status != http.StatusOK {
		t.Fatalf("CheckNetflix() = %t, %d, %v", ok, status, err)
	}
}

func TestCheckNetflixRejectsNon200(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return testResponse(req, http.StatusNotFound, "", nil), nil
	})}
	ok, status, err := CheckNetflix(client)
	if err == nil || ok || status != http.StatusNotFound {
		t.Fatalf("CheckNetflix() = %t, %d, %v; want false, 404, error", ok, status, err)
	}
}

func TestCheckNetflixRequiresRecognizableTargetPage(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return testResponse(req, http.StatusOK, `<html><title>Sign in</title></html>`, nil), nil
	})}
	ok, status, err := CheckNetflix(client)
	if err == nil || ok || status != http.StatusOK {
		t.Fatalf("CheckNetflix() = %t, %d, %v; want unrecognized page error", ok, status, err)
	}
}

func TestCheckNetflixDetailedReturnsLocalizedRegion(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		finalRequest := req.Clone(req.Context())
		finalRequest.URL = &url.URL{Scheme: "https", Host: "www.netflix.com", Path: "/gb-en/title/81280792"}
		response := testResponse(finalRequest, http.StatusOK, `<html><title>LEGO Ninjago</title></html>`, nil)
		return response, nil
	})}
	available, region, status, err := CheckNetflixDetailed(client)
	if err != nil || !available || region != "GB" || status != http.StatusOK {
		t.Fatalf("CheckNetflixDetailed() = %t, %q, %d, %v", available, region, status, err)
	}
}

func TestCheckYouTube451DoesNotTriggerGooglePolicyLookup(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return testResponse(req, http.StatusUnavailableForLegalReasons, "region unavailable", nil), nil
	})}
	got, err := CheckYoutubeDetailed(client)
	if err != nil || !got.Unsupported || got.NeedPolicyLookup {
		t.Fatalf("CheckYoutubeDetailed() = %+v, %v; HTTP 451 should not trigger policy fallback", got, err)
	}
}

func TestParseYouTubePage(t *testing.T) {
	for _, test := range []struct{ body, want string }{
		{`{"INNERTUBE_CONTEXT_GL":"JP"}`, "JP"},
		{`{"INNERTUBE_CONTEXT_GL":"US","message":"Premium is not available in your country"}`, "US⁻"},
		{`<a href="https://www.google.cn">`, "CN"},
	} {
		got := parseYouTubePage([]byte(test.body))
		if got != test.want {
			t.Errorf("parseYouTubePage(%q) = %q; want %q", test.body, got, test.want)
		}
	}
}

func TestParseGeminiStatus(t *testing.T) {
	normal, err := parseGeminiStatus([]byte(`[1,null,null,123,456,"JPN","en"]`))
	if err != nil || normal.Region != "JP" || normal.Access != GeminiAccessNormal {
		t.Fatalf("normal Gemini status = %+v, %v", normal, err)
	}
	blocked, err := parseGeminiStatus([]byte(`[1,null,null,123,456,"CHN","zh"]`))
	if err != nil || blocked.Access != GeminiAccessBlocked {
		t.Fatalf("blocked Gemini status = %+v, %v", blocked, err)
	}
	suspectBody := []byte(`[1,null,null,123,456,"CHN","zh"] [45700351,null,true,null,null,null,"edHLke"] [45631641,null,true,null,null,null,"XgpeRd"]`)
	suspect, err := parseGeminiStatus(suspectBody)
	if err != nil || suspect.Access != GeminiAccessSuspect {
		t.Fatalf("suspect Gemini status = %+v, %v", suspect, err)
	}
	unknown, err := parseGeminiStatus([]byte(`page markup changed`))
	if err != nil || unknown.Region != "" || unknown.Label() != "无法判定（页面未提供地区标记）" {
		t.Fatalf("unknown Gemini status = %+v, %v", unknown, err)
	}
}

func TestParseTikTokRegion(t *testing.T) {
	got, err := parseTikTokRegion([]byte(`{"region":"JP"}`))
	if err != nil || got != "JP" {
		t.Fatalf("parseTikTokRegion() = %q, %v", got, err)
	}
	if _, err := parseTikTokRegion([]byte(`{"status":"ok"}`)); err == nil {
		t.Fatal("expected missing region marker to fail")
	}
}

func TestCheckOpenAICookiesUsesExpectedBrowserHeaders(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.openai.com" || req.URL.Path != "/compliance/cookie_requirements" {
			t.Fatalf("unexpected cookie requirements request: %s", req.URL)
		}
		wantUA := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
		if req.Header.Get("User-Agent") != wantUA || req.Header.Get("Accept") != "application/json,*/*;q=0.8" || req.Header.Get("Accept-Language") != "en-US,en;q=0.9" {
			t.Fatalf("OpenAI cookie headers missing or incorrect: %#v", req.Header)
		}
		return testResponse(req, http.StatusOK, `{"cookie_consent_required":false}`, nil), nil
	})}
	ok, err := CheckOpenAICookies(client)
	if err != nil || !ok {
		t.Fatalf("CheckOpenAICookies() = %t, %v", ok, err)
	}
}

func TestCheckChatGPTSessionUsesSameOriginFetchHeaders(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "chatgpt.com" || req.URL.Path != "/api/auth/session" {
			t.Fatalf("unexpected ChatGPT session request: %s", req.URL)
		}
		if req.Header.Get("Accept") != "application/json" || req.Header.Get("Referer") != "https://chatgpt.com/" ||
			req.Header.Get("Origin") != "https://chatgpt.com" || req.Header.Get("Sec-Fetch-Site") != "same-origin" ||
			req.Header.Get("Sec-Fetch-Mode") != "cors" || req.Header.Get("Sec-Fetch-Dest") != "empty" {
			t.Fatalf("ChatGPT session headers missing or incorrect: %#v", req.Header)
		}
		return testResponse(req, http.StatusOK, `{"user":null}`, nil), nil
	})}
	ok, err := CheckChatGPTSession(client)
	if err != nil || ok {
		t.Fatalf("CheckChatGPTSession() = %t, %v; want anonymous session", ok, err)
	}
}

func TestChatGPTTraceUsesPlainTextHeaders(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "chatgpt.com" || req.URL.Path != "/cdn-cgi/trace" {
			t.Fatalf("unexpected ChatGPT Trace request: %s", req.URL)
		}
		if req.Header.Get("Accept") != "text/plain,*/*;q=0.8" || req.Header.Get("Cache-Control") != "no-cache" || req.Header.Get("User-Agent") == "" {
			t.Fatalf("ChatGPT Trace headers missing or incorrect: %#v", req.Header)
		}
		return testResponse(req, http.StatusOK, "ip=203.0.113.8\nloc=US\ncolo=LAX\n", nil), nil
	})}
	if _, _, _, err := CheckChatGPTCloudflareTraceWithTimeout(context.Background(), client, time.Second); err != nil {
		t.Fatalf("CheckChatGPTCloudflareTraceWithTimeout() error = %v", err)
	}
}

func TestChatGPTTLSFallbackRetriesOnlyHostnameMismatch(t *testing.T) {
	cert := &x509.Certificate{DNSNames: []string{"wwwqa.microsoft.com"}}
	fallbackCalls := 0
	transport := chatGPTTLSFallbackTransport{
		primary: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return nil, x509.HostnameError{Certificate: cert, Host: "chatgpt.com"}
		}),
		fallback: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			fallbackCalls++
			return testResponse(req, http.StatusOK, "ok", nil), nil
		}),
	}
	req, _ := http.NewRequest(http.MethodGet, "https://chatgpt.com/", nil)
	resp, err := transport.RoundTrip(req)
	if err != nil || resp == nil || resp.StatusCode != http.StatusOK || fallbackCalls != 1 {
		t.Fatalf("RoundTrip() = response %v, error %v, fallbackCalls %d", resp, err, fallbackCalls)
	}
}

func TestChatGPTTLSFallbackDoesNotRetryOtherHostsOrErrors(t *testing.T) {
	cert := &x509.Certificate{DNSNames: []string{"wwwqa.microsoft.com"}}
	for _, test := range []struct {
		name string
		url  string
		err  error
	}{
		{name: "other host", url: "https://api.openai.com/", err: x509.HostnameError{Certificate: cert, Host: "api.openai.com"}},
		{name: "non certificate error", url: "https://chatgpt.com/", err: errors.New("connection reset")},
	} {
		t.Run(test.name, func(t *testing.T) {
			fallbackCalls := 0
			transport := chatGPTTLSFallbackTransport{
				primary: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, test.err }),
				fallback: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					fallbackCalls++
					return testResponse(req, http.StatusOK, "ok", nil), nil
				}),
			}
			req, _ := http.NewRequest(http.MethodGet, test.url, nil)
			_, err := transport.RoundTrip(req)
			if err == nil || fallbackCalls != 0 {
				t.Fatalf("RoundTrip() error = %v, fallbackCalls = %d; expected original error with no fallback", err, fallbackCalls)
			}
		})
	}
}

func TestChatGPTTLSFallbackPreservesCertificateValidation(t *testing.T) {
	cert := &x509.Certificate{DNSNames: []string{"wwwqa.microsoft.com"}}
	hostnameErr := x509.HostnameError{Certificate: cert, Host: "chatgpt.com"}
	transport := chatGPTTLSFallbackTransport{
		primary:  roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, hostnameErr }),
		fallback: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, hostnameErr }),
	}
	req, _ := http.NewRequest(http.MethodGet, "https://chatgpt.com/", nil)
	_, err := transport.RoundTrip(req)
	var gotHostnameErr x509.HostnameError
	if !errors.As(err, &gotHostnameErr) {
		t.Fatalf("fallback must preserve hostname verification failure, got %v", err)
	}
}

func TestCheckChatGPTHomepageRequiresPositivePageMarker(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "chatgpt.com" || req.URL.Path != "/" {
			t.Fatalf("unexpected ChatGPT homepage request: %s", req.URL)
		}
		if req.Header.Get("Sec-Fetch-Mode") != "navigate" || req.Header.Get("Sec-Fetch-Dest") != "document" {
			t.Fatalf("ChatGPT homepage navigation headers missing: %#v", req.Header)
		}
		return testResponse(req, http.StatusOK, `{"cookie_consent_required":false}`, nil), nil
	})}
	ok, err := CheckChatGPTHomepage(client)
	if err != nil || !ok {
		t.Fatalf("CheckChatGPTHomepage() = %t, %v; want positive page marker", ok, err)
	}
}

func TestMihomoAdapterTransportBypassesSystemProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:18080")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:18080")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:18080")
	input := "vless://123e4567-e89b-12d3-a456-426614174000@edge.example.com:443?encryption=none&security=tls&sni=origin.example.com&type=xhttp&host=cdn.example.com&path=%2Fupload&mode=stream-one#edge"
	mappings, err := ParseSubscriptionData([]byte(input), "inline")
	if err != nil {
		t.Fatal(err)
	}
	client, err := CreateClientWithDialTimeout(context.Background(), mappings[0], time.Second)
	if err != nil {
		t.Fatalf("CreateClientWithDialTimeout() error = %v", err)
	}
	defer client.Close()
	contextLayer, ok := client.Client.Transport.(contextTransport)
	if !ok {
		t.Fatalf("client transport type = %T, want contextTransport", client.Client.Transport)
	}
	countingLayer, ok := contextLayer.base.(countingTransport)
	if !ok {
		t.Fatalf("context transport base type = %T, want countingTransport", contextLayer.base)
	}
	transport, ok := countingLayer.base.(*http.Transport)
	if !ok {
		t.Fatalf("counting transport base type = %T, want *http.Transport", countingLayer.base)
	}
	if transport.Proxy != nil {
		t.Fatal("Mihomo node probe transport must set Proxy:nil and bypass the system proxy")
	}
	if transport.DialContext == nil {
		t.Fatal("Mihomo node probe must dial through the adapter, not the default transport")
	}
	if transport.ForceAttemptHTTP2 {
		t.Fatal("XHTTP probe must not force an outer HTTP/2 session")
	}

	chatGPTLayer, ok := client.ChatGPTHTTPClient().Transport.(contextTransport)
	if !ok {
		t.Fatalf("ChatGPT transport type = %T, want contextTransport", client.ChatGPTHTTPClient().Transport)
	}
	chatGPTFallback, ok := chatGPTLayer.base.(chatGPTTLSFallbackTransport)
	if !ok {
		t.Fatalf("ChatGPT transport base type = %T, want chatGPTTLSFallbackTransport", chatGPTLayer.base)
	}
	for name, roundTripper := range map[string]http.RoundTripper{
		"primary":         chatGPTFallback.primary,
		"Chrome fallback": chatGPTFallback.fallback,
	} {
		counting, ok := roundTripper.(countingTransport)
		if !ok {
			t.Fatalf("%s transport type = %T, want countingTransport", name, roundTripper)
		}
		transport, ok := counting.base.(*http.Transport)
		if !ok {
			t.Fatalf("%s base transport type = %T, want *http.Transport", name, counting.base)
		}
		if transport.Proxy != nil {
			t.Fatalf("%s ChatGPT transport must set Proxy:nil", name)
		}
		if name == "Chrome fallback" && (transport.ForceAttemptHTTP2 || transport.DialTLSContext == nil) {
			t.Fatal("Chrome uTLS fallback must use its custom TLS dialer without net/http HTTP/2 upgrade")
		}
	}
}

func TestOpenAICountryMarkers(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "api.openai.com" {
			return testResponse(req, http.StatusOK, `{"unsupported_country":true}`, nil), nil
		}
		return testResponse(req, http.StatusOK, `{"type":"dc","cf_details":"Request is not allowed. Please try again later."}`, nil), nil
	})}
	cookiesOK, clientOK, cookiesErr, clientErr := CheckOpenAI(client)
	if cookiesErr != nil || clientErr != nil || cookiesOK || !clientOK {
		t.Fatalf("CheckOpenAI() = %t, %t, %v, %v", cookiesOK, clientOK, cookiesErr, clientErr)
	}
}

func TestCheckOpenAIClientUsesHomeFallbackOnlyForUnmarked403(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Host {
		case "ios.chat.openai.com":
			if req.Method != http.MethodGet || req.URL.Path != "/" {
				t.Fatalf("unexpected OpenAI client request: %s %s", req.Method, req.URL)
			}
			wantUA := "Mozilla/5.0 (iPhone; CPU iPhone OS 16_6_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/16G29 ChatGPT/3.0"
			if req.Header.Get("User-Agent") != wantUA ||
				req.Header.Get("Accept") != "application/json" ||
				req.Header.Get("X-Requested-With") != "com.openai.chatgpt" ||
				req.Header.Get("Origin") != "https://chat.openai.com" ||
				req.Header.Get("Referer") != "https://chat.openai.com/" ||
				req.Header.Get("Sec-Fetch-Mode") != "cors" ||
				req.Header.Get("Sec-Fetch-Dest") != "empty" ||
				req.Header.Get("Sec-CH-UA-Mobile") != "?1" {
				t.Fatalf("mobile client headers missing or incorrect: %#v", req.Header)
			}
			return testResponse(req, http.StatusForbidden, `{"status":"forbidden"}`, nil), nil
		case "chatgpt.com":
			if req.Header.Get("Sec-Fetch-Mode") != "navigate" || req.Header.Get("Sec-Fetch-Dest") != "document" ||
				req.Header.Get("Accept-Language") != "en-US,en;q=0.9" || req.Header.Get("Upgrade-Insecure-Requests") != "1" {
				t.Fatalf("ChatGPT navigation headers missing or incorrect: %#v", req.Header)
			}
			return testResponse(req, http.StatusOK, `{"cookie_consent_required":false}`, nil), nil
		default:
			t.Fatalf("unexpected OpenAI endpoint: %s", req.URL)
			return nil, nil
		}
	})}
	ok, err := CheckOpenAIClient(client)
	if err != nil || !ok {
		t.Fatalf("CheckOpenAIClient() = %t, %v; want successful homepage fallback", ok, err)
	}
}

func TestCheckOpenAIClientRejectsRegionMarkers(t *testing.T) {
	for _, body := range []string{`{"error":"unsupported_country"}`, `{"message":"you may be connected to a disallowed ISP"}`, `{"message":"sorry, you have been blocked"}`} {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return testResponse(req, http.StatusForbidden, body, nil), nil
		})}
		ok, err := CheckOpenAIClient(client)
		if err != nil || ok {
			t.Fatalf("CheckOpenAIClient(%q) = %t, %v; want false, nil", body, ok, err)
		}
	}
}

func TestCheckGoogleStopsWhenGstaticIsNot204(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return testResponse(req, http.StatusForbidden, "", nil), nil
	})}
	ok, err := CheckGoogle(client)
	if err != nil || ok || calls != 1 {
		t.Fatalf("CheckGoogle() = %t, %v; calls=%d", ok, err, calls)
	}
}

func TestCheckTikTokMissingRegionIsUnknown(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return testResponse(req, http.StatusOK, `{"status":"ok"}`, nil), nil
	})}
	region, err := CheckTikTok(client)
	if err != nil || region != "" {
		t.Fatalf("CheckTikTok() = %q, %v; want empty region and nil error", region, err)
	}
}

func TestCheckTikTokDistinguishesForbiddenFromUnavailable(t *testing.T) {
	t.Run("403 is unknown error", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return testResponse(req, http.StatusForbidden, "forbidden", nil), nil
		})}
		if region, err := CheckTikTok(client); err == nil || region != "" {
			t.Fatalf("CheckTikTok() = %q, %v; want 403 error", region, err)
		}
	})
	t.Run("451 has no region verdict", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return testResponse(req, http.StatusUnavailableForLegalReasons, "unavailable", nil), nil
		})}
		if region, err := CheckTikTok(client); err != nil || region != "" {
			t.Fatalf("CheckTikTok() = %q, %v; want unknown region without transport error", region, err)
		}
	})
}

func TestCheckDisneyReadsSupportedLocation(t *testing.T) {
	responses := []string{
		`{"assertion":"assertion-token"}`,
		`{"refresh_token":"refresh-token"}`,
		`{"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"US"}}}}}`,
	}
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if calls >= len(responses) {
			t.Fatalf("unexpected Disney request %s", req.URL)
		}
		calls++
		return testResponse(req, http.StatusOK, responses[calls-1], nil), nil
	})}
	status, err := checkDisneyDetailed(client, disneyTestEndpoints())
	if err != nil || !status.Determined || !status.Supported || status.Region != "US" || calls != 3 {
		t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
	}
}

func TestCheckDisneyMissingLocationMarkerIsUnknown(t *testing.T) {
	responses := []string{
		`{"assertion":"assertion-token"}`,
		`{"refresh_token":"refresh-token"}`,
		`{"extensions":{"sdk":{"session":{"location":{"countryCode":"US"}}}}}`,
	}
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return testResponse(req, http.StatusOK, responses[calls-1], nil), nil
	})}
	status, err := checkDisneyDetailed(client, disneyTestEndpoints())
	if err == nil || status.Determined || status.Supported || status.Banned {
		t.Fatalf("checkDisneyDetailed() = %+v, %v; want undetermined error", status, err)
	}
}

func TestCheckDisneyUsesExpectedThreeStepProtocol(t *testing.T) {
	responses := []string{
		`{"assertion":"assertion-token"}`,
		`{"refresh_token":"refresh-token"}`,
		`{"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"US"}}}}}`,
	}
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		defer func() { calls++ }()
		switch calls {
		case 0:
			if req.Method != http.MethodPost || req.URL.Path != "/devices" || req.Header.Get("Content-Type") != "application/json" {
				t.Fatalf("devices request = %s %s, Content-Type=%q", req.Method, req.URL, req.Header.Get("Content-Type"))
			}
		case 1:
			if req.Method != http.MethodPost || req.URL.Path != "/token" || req.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
				t.Fatalf("token request = %s %s, Content-Type=%q", req.Method, req.URL, req.Header.Get("Content-Type"))
			}
			body, err := io.ReadAll(req.Body)
			if err != nil {
				t.Fatal(err)
			}
			values, err := url.ParseQuery(string(body))
			if err != nil {
				t.Fatal(err)
			}
			if values.Get("subject_token") != "assertion-token" || values.Get("subject_token_type") != "urn:bamtech:params:oauth:token-type:device" {
				t.Fatalf("token form values = %#v", values)
			}
		case 2:
			if req.Method != http.MethodPost || req.URL.Path != "/graphql" {
				t.Fatalf("GraphQL request = %s %s", req.Method, req.URL)
			}
			body, err := io.ReadAll(req.Body)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(body), `"refreshToken":"refresh-token"`) {
				t.Fatalf("GraphQL body missing refresh token: %s", body)
			}
		default:
			t.Fatalf("unexpected Disney request: %s", req.URL)
		}
		return testResponse(req, http.StatusOK, responses[calls], nil), nil
	})}
	status, err := checkDisneyDetailed(client, disneyEndpoints{
		Devices: "https://disney.test/devices", Token: "https://disney.test/token", GraphQL: "https://disney.test/graphql",
	})
	if err != nil || !status.Determined || !status.Supported || status.Stage != "graphql" || calls != 3 {
		t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
	}
}

func TestCheckDisneyDetailedDistinguishesTokenAndGraphQLResults(t *testing.T) {
	t.Run("token forbidden location", func(t *testing.T) {
		responses := []string{
			`{"assertion":"assertion-token"}`,
			`{"error_description":"forbidden-location"}`,
		}
		calls := 0
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path == "/graphql" {
				t.Fatal("GraphQL must not be called after forbidden-location")
			}
			if calls >= len(responses) {
				t.Fatalf("unexpected Disney request: %s", req.URL)
			}
			calls++
			return testResponse(req, http.StatusOK, responses[calls-1], nil), nil
		})}
		status, err := checkDisneyDetailed(client, disneyEndpoints{
			Devices: "https://disney.test/devices", Token: "https://disney.test/token", GraphQL: "https://disney.test/graphql",
		})
		if err != nil || !status.Determined || status.Supported || status.Stage != "token" || !strings.Contains(status.Reason, "forbidden-location") || calls != 2 {
			t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
		}
	})

	t.Run("GraphQL supported-location false", func(t *testing.T) {
		responses := []string{
			`{"assertion":"assertion-token"}`,
			`{"refresh_token":"refresh-token"}`,
			`{"extensions":{"sdk":{"session":{"inSupportedLocation":false,"location":{"countryCode":"US"}}}}}`,
		}
		calls := 0
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if calls >= len(responses) {
				t.Fatalf("unexpected Disney request: %s", req.URL)
			}
			calls++
			return testResponse(req, http.StatusOK, responses[calls-1], nil), nil
		})}
		status, err := checkDisneyDetailed(client, disneyEndpoints{
			Devices: "https://disney.test/devices", Token: "https://disney.test/token", GraphQL: "https://disney.test/graphql",
		})
		if err != nil || !status.Determined || status.Supported || status.Soon || status.Region != "US" || status.Stage != "graphql" || !strings.Contains(status.Reason, "inSupportedLocation=false") || calls != 3 {
			t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
		}
	})
}

func disneyTestEndpoints() disneyEndpoints {
	return disneyEndpoints{
		Devices: "https://disney.test/devices",
		Token:   "https://disney.test/token",
		GraphQL: "https://disney.test/graphql",
	}
}

func TestCheckDisneyUsesJPRegionOverride(t *testing.T) {
	responses := []string{
		`{"assertion":"assertion-token"}`,
		`{"refresh_token":"refresh-token"}`,
		`{"extensions":{"sdk":{"session":{"inSupportedLocation":false,"location":{"countryCode":"JP"}}}}}`,
	}
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if calls >= len(responses) {
			t.Fatalf("unexpected Disney request: %s", req.URL)
		}
		calls++
		return testResponse(req, http.StatusOK, responses[calls-1], nil), nil
	})}
	status, err := checkDisneyDetailed(client, disneyTestEndpoints())
	if err != nil || !status.Determined || !status.Supported || status.Soon || status.Region != "JP" || calls != 3 {
		t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
	}
}

func TestCheckDisneyDoesNotFallbackToHomepageWhenGraphQLFails(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		switch req.URL.Path {
		case "/devices":
			return testResponse(req, http.StatusOK, `{"assertion":"assertion-token"}`, nil), nil
		case "/token":
			return testResponse(req, http.StatusOK, `{"refresh_token":"refresh-token"}`, nil), nil
		case "/graphql":
			return testResponse(req, http.StatusForbidden, `graphql endpoint blocked`, nil), nil
		default:
			t.Fatalf("unexpected Disney request (homepage fallback is disabled): %s", req.URL)
			return nil, nil
		}
	})}
	status, err := checkDisneyDetailed(client, disneyTestEndpoints())
	if err == nil || status.Determined || status.Supported || status.Banned || status.Stage != "graphql" || calls != 3 {
		t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
	}
}

func TestCheckDisneyDoesNotTreatGenericHTTP403AsRegionBan(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Path == "/devices" {
			return testResponse(req, http.StatusOK, `{"assertion":"assertion-token"}`, nil), nil
		}
		if req.URL.Path == "/token" {
			return testResponse(req, http.StatusForbidden, `<html>403 error</html>`, nil), nil
		}
		t.Fatalf("unexpected Disney request after HTTP 403: %s", req.URL)
		return nil, nil
	})}
	status, err := checkDisneyDetailed(client, disneyTestEndpoints())
	if err == nil || status.Determined || status.Supported || status.Banned || status.Stage != "token" || calls != 2 {
		t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
	}
}

func TestCheckDisneyMarksExplicitRegionRejection(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Path == "/devices" {
			return testResponse(req, http.StatusOK, `{"assertion":"assertion-token"}`, nil), nil
		}
		if req.URL.Path == "/token" {
			return testResponse(req, http.StatusForbidden, `{"error_description":"forbidden-location"}`, nil), nil
		}
		t.Fatalf("unexpected Disney request: %s", req.URL)
		return nil, nil
	})}
	status, err := checkDisneyDetailed(client, disneyTestEndpoints())
	if err != nil || !status.Determined || status.Supported || !status.Banned || status.Stage != "token" || calls != 2 {
		t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
	}
}

func TestCheckDisneyHTTP451IsRegionUnavailable(t *testing.T) {
	if !disneyIsBanned(http.StatusUnavailableForLegalReasons, []byte("blocked")) {
		t.Fatal("HTTP 451 should be treated as explicit region unavailability")
	}
}

func TestGeminiCountryFallbackIncludesEU(t *testing.T) {
	status := CheckGeminiByCountry("DE")
	if status.Region != "DE" || !status.IsEU || status.Access != GeminiAccessRegionOnly {
		t.Fatalf("Gemini fallback = %+v", status)
	}
}

func TestParseGoogleCountryVersion(t *testing.T) {
	for _, test := range []struct{ body, want string }{
		{`<span>Country version:</span><b>Japan</b>`, "JP"},
		{`Country version: United States`, "US"},
		{`Country version: United Arab Emirates`, "AE"},
		{`Country version: Germany`, "DE"},
		{`<script>"Vcenbf":"TW"</script>`, "TW"},
		{`<script>
[1,2,200,"JPN"]</script>`, "JP"},
	} {
		got, err := parseGoogleCountryVersion([]byte(test.body))
		if err != nil || got != test.want {
			t.Errorf("parseGoogleCountryVersion(%q) = %q, %v; want %q", test.body, got, err, test.want)
		}
	}
}

func TestResolveYouTubeRegion(t *testing.T) {
	for _, test := range []struct {
		page, google, want  string
		fallback, noPremium bool
	}{
		{"JP", "JP", "JP", false, false},
		{"US", "JP", "JP", true, false},
		{"", "DE", "DE", true, false},
		{"US⁻", "US", "US", false, true},
		{"US⁻", "JP", "JP", true, true},
		{"CN", "JP", "CN", false, false},
	} {
		got, fallback, noPremium := ResolveYouTubeRegion(test.page, test.google)
		if got != test.want || fallback != test.fallback || noPremium != test.noPremium {
			t.Errorf("ResolveYouTubeRegion(%q, %q) = %q, %t, %t; want %q, %t, %t", test.page, test.google, got, fallback, noPremium, test.want, test.fallback, test.noPremium)
		}
	}
}

func TestOpenAIHTTPErrorWithoutRegionMarkerIsNotSupported(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return testResponse(req, http.StatusServiceUnavailable, `<html>maintenance</html>`, nil), nil
	})}
	if ok, err := CheckOpenAICookies(client); err == nil || ok {
		t.Fatalf("CheckOpenAICookies() = %t, %v; want an error", ok, err)
	}
}

func TestCheckCloudflareFallsBackToValidTraceIP(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case req.Method == http.MethodHead && req.URL.Host == "cp.cloudflare.com" && req.URL.Path == "/generate_204":
			return testResponse(req, http.StatusForbidden, "blocked", nil), nil
		case req.Method == http.MethodGet && req.URL.Path == "/cdn-cgi/trace":
			return testResponse(req, http.StatusOK, "ip=198.51.100.10\nloc=JP\n", nil), nil
		default:
			t.Fatalf("unexpected endpoint: %s %s", req.Method, req.URL)
			return nil, nil
		}
	})}
	ok, region, ip, err := CheckCloudflare(client)
	if err != nil || !ok || region != "JP" || ip != "198.51.100.10" {
		t.Fatalf("CheckCloudflare() = %t, %q, %q, %v", ok, region, ip, err)
	}
}

func TestCheckCloudflareRejectsGenericHTTP200Page(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return testResponse(req, http.StatusOK, "<html>generic page</html>", nil), nil
	})}
	ok, _, _, err := CheckCloudflare(client)
	if err == nil || ok {
		t.Fatalf("CheckCloudflare() = %t, %v; want false and trace marker error", ok, err)
	}
}

func TestForceAttemptHTTP2ForNetwork(t *testing.T) {
	tests := []struct {
		network string
		want    bool
	}{
		{network: "xhttp", want: false},
		{network: "XHTTP", want: false},
		{network: "splithttp", want: false},
		{network: "ws", want: true},
		{network: "grpc", want: true},
		{network: "", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.network, func(t *testing.T) {
			if got := forceAttemptHTTP2ForNetwork(tt.network); got != tt.want {
				t.Fatalf("forceAttemptHTTP2ForNetwork(%q) = %t, want %t", tt.network, got, tt.want)
			}
		})
	}
}

func TestCheckGoogleGenerate204WithLatencyAndProtocol(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp := testResponse(req, http.StatusNoContent, "", nil)
		resp.Proto = "HTTP/1.1"
		resp.ProtoMajor = 1
		resp.ProtoMinor = 1
		resp.TLS = &tls.ConnectionState{NegotiatedProtocol: "http/1.1"}
		return resp, nil
	})}
	latency, protocol, err := CheckGoogleGenerate204WithLatencyAndProtocol(context.Background(), client)
	if err != nil {
		t.Fatalf("CheckGoogleGenerate204WithLatencyAndProtocol() error = %v", err)
	}
	if latency <= 0 {
		t.Fatalf("expected positive latency, got %s", latency)
	}
	if protocol != "HTTP/1.1 / ALPN=http/1.1" {
		t.Fatalf("protocol = %q, want HTTP/1.1 / ALPN=http/1.1", protocol)
	}
}

func TestCheckGoogleGenerate204FailureIncludesResponseProtocol(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp := testResponse(req, http.StatusForbidden, "blocked", nil)
		resp.Proto = "HTTP/2.0"
		resp.ProtoMajor = 2
		return resp, nil
	})}
	_, _, err := CheckGoogleGenerate204WithLatencyAndProtocol(context.Background(), client)
	if err == nil {
		t.Fatal("expected failed HTTP status")
	}
	if !strings.Contains(err.Error(), "HTTP 403（HTTP/2.0）") {
		t.Fatalf("error does not include response protocol: %v", err)
	}
}

func TestCheckGoogleGenerate204WithDiagnosticsRecordsFallbackAttempts(t *testing.T) {
	var hosts []string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		hosts = append(hosts, req.URL.Host)
		if req.URL.Host == "gstatic.com" {
			return nil, errors.New("temporary TLS route failure")
		}
		resp := testResponse(req, http.StatusNoContent, "", nil)
		resp.Proto = "HTTP/1.1"
		resp.ProtoMajor = 1
		resp.ProtoMinor = 1
		return resp, nil
	})}

	latency, protocol, diagnostics, err := CheckGoogleGenerate204WithDiagnostics(context.Background(), client)
	if err != nil {
		t.Fatalf("Google 204 fallback should pass: %v", err)
	}
	if latency <= 0 || protocol != "HTTP/1.1" {
		t.Fatalf("latency=%s protocol=%q", latency, protocol)
	}
	if strings.Join(hosts, ",") != "gstatic.com,www.google.com" {
		t.Fatalf("requested hosts = %v", hosts)
	}
	if len(diagnostics) != 2 {
		t.Fatalf("diagnostics=%d, want two endpoint records", len(diagnostics))
	}
	if !strings.Contains(diagnostics[0].RequestError, "temporary TLS route failure") {
		t.Fatalf("first endpoint error was not preserved: %+v", diagnostics[0])
	}
	if diagnostics[1].HTTPStatus != http.StatusNoContent || diagnostics[1].HTTPProtocol != "HTTP/1.1" {
		t.Fatalf("successful endpoint details missing: %+v", diagnostics[1])
	}
}

func TestContextTransportPreservesRequestDiagnosticContext(t *testing.T) {
	type contextKey struct{}
	key := contextKey{}
	baseCtx := context.WithValue(context.Background(), key, "diagnostic-value")
	req, err := http.NewRequestWithContext(baseCtx, http.MethodGet, "https://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req, diagnostic := newDiagnosticRequest(req)
	transport := contextTransport{
		ctx: context.Background(),
		base: roundTripFunc(func(got *http.Request) (*http.Response, error) {
			if got.Context().Value(key) != "diagnostic-value" {
				t.Fatal("request context value was dropped by contextTransport")
			}
			if probeDiagnosticFromContext(got.Context()) != diagnostic {
				t.Fatal("HTTP probe diagnostic context was dropped by contextTransport")
			}
			return testResponse(got, http.StatusOK, "ok", nil), nil
		}),
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
}

func TestCheckCloudflareTraceWithDiagnosticsCapturesEndpoint(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.Host != "www.cloudflare.com" || req.URL.Path != "/cdn-cgi/trace" {
			t.Fatalf("unexpected trace request: %s %s", req.Method, req.URL)
		}
		return testResponse(req, http.StatusOK, "ip=203.0.113.9\nloc=JP\ncolo=NRT\n", nil), nil
	})}
	location, exitIP, colo, diagnostic, err := CheckCloudflareTraceWithDiagnostics(
		context.Background(), client, "https://www.cloudflare.com/cdn-cgi/trace",
	)
	if err != nil || location != "JP" || exitIP != "203.0.113.9" || colo != "NRT" {
		t.Fatalf("trace = %q %q %q, %v", location, exitIP, colo, err)
	}
	if diagnostic == nil || diagnostic.URL != "https://www.cloudflare.com/cdn-cgi/trace" || diagnostic.HTTPStatus != http.StatusOK {
		t.Fatalf("missing trace diagnostic: %+v", diagnostic)
	}
}

func TestOpenAICookiesWithDiagnosticsReportsRegionalDecision(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.openai.com" || req.URL.Path != "/compliance/cookie_requirements" {
			t.Fatalf("unexpected request: %s", req.URL)
		}
		return testResponse(req, http.StatusOK, `{"unsupported_country":true}`, nil), nil
	})}
	ok, detail, err := CheckOpenAICookiesWithDiagnostics(client)
	if err != nil || ok || !strings.Contains(detail, "unsupported_country=true") {
		t.Fatalf("CheckOpenAICookiesWithDiagnostics() = %t, %q, %v", ok, detail, err)
	}
}

func TestCheckOpenAIClientWithDiagnosticsReportsHomepageFallback(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Host {
		case "ios.chat.openai.com":
			return testResponse(req, http.StatusForbidden, `{"status":"forbidden"}`, nil), nil
		case "chatgpt.com":
			return testResponse(req, http.StatusOK, `{"cookie_consent_required":false}`, nil), nil
		default:
			t.Fatalf("unexpected request: %s", req.URL)
			return nil, nil
		}
	})}
	ok, detail, err := CheckOpenAIClientWithDiagnostics(client)
	if err != nil || !ok || !strings.Contains(detail, "403 首页回退") || !strings.Contains(detail, "cookie_consent_required=false=true") {
		t.Fatalf("CheckOpenAIClientWithDiagnostics() = %t, %q, %v", ok, detail, err)
	}
}

func TestCheckChatGPTHomepageWithDiagnosticsReportsMissingMarker(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return testResponse(req, http.StatusOK, `<html><title>ChatGPT</title></html>`, nil), nil
	})}
	ok, detail, err := CheckChatGPTHomepageWithDiagnostics(client)
	if err == nil || ok || !strings.Contains(detail, "cookie_consent_required=false=false") {
		t.Fatalf("CheckChatGPTHomepageWithDiagnostics() = %t, %q, %v", ok, detail, err)
	}
}

func TestChatGPTTLSFallbackSummaryCountsRetry(t *testing.T) {
	stats := &chatGPTTLSFallbackStats{}
	cert := &x509.Certificate{DNSNames: []string{"wrong.example.com"}}
	hostnameErr := x509.HostnameError{Certificate: cert, Host: "chatgpt.com"}
	transport := chatGPTTLSFallbackTransport{
		primary: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, hostnameErr }),
		fallback: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return testResponse(req, http.StatusOK, "ok", nil), nil
		}),
		stats: stats,
	}
	req, _ := http.NewRequest(http.MethodGet, "https://chatgpt.com/", nil)
	if _, err := transport.RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip() error = %v", err)
	}
	got := stats.summary()
	if !strings.Contains(got, "域名不匹配 1 次") || !strings.Contains(got, "回退 1 次，成功 1 次") {
		t.Fatalf("unexpected TLS fallback summary: %s", got)
	}
}
