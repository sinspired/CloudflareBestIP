// SPDX-License-Identifier: GPL-3.0-only
package mihomocheck

import (
	"net/http"
	"testing"
)

func TestCheckXHomepageOnlyAndNoTraceRequest(t *testing.T) {
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		if req.Method != http.MethodGet || req.URL.Host != "x.com" || req.URL.Path != "/" {
			t.Fatalf("unexpected X request: %s %s", req.Method, req.URL)
		}
		body := `<html><head><meta name="twitter-site-verification" content="token"><script src="https://abs.twimg.com/x-web/x-web/entry-client.js"></script></head><body></body></html>`
		return testResponse(req, http.StatusOK, body, http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}), nil
	})}

	result, err := CheckX(client)
	if err != nil || !result.Accessible || result.IPv6Unsupported || requests != 1 {
		t.Fatalf("CheckX() = (%+v, %v), requests=%d; want one homepage request and access=true", result, err, requests)
	}
}

func TestCheckXRecognizesIPv6Fallback(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return testResponse(req, http.StatusOK, "IPv6\n", http.Header{"Content-Type": []string{"text/plain"}}), nil
	})}
	result, err := CheckX(client)
	if err != nil || result.Accessible || !result.IPv6Unsupported {
		t.Fatalf("CheckX() = (%+v, %v), want explicit IPv6-unsupported result", result, err)
	}
}

func TestCheckXLeavesChallengeAndGeneric403Undetermined(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		header http.Header
	}{
		{name: "Cloudflare challenge", status: http.StatusOK, body: `<html><title>Just a moment...</title><div id="challenge-platform"></div></html>`, header: http.Header{"CF-Mitigated": []string{"challenge"}}},
		{name: "generic forbidden", status: http.StatusForbidden, body: "Access denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return testResponse(req, tc.status, tc.body, tc.header), nil
			})}
			result, err := CheckX(client)
			if err != nil || result.Accessible || result.IPv6Unsupported {
				t.Fatalf("CheckX() = (%+v, %v), want undetermined", result, err)
			}
		})
	}
}

func TestCheckXRejectsUnrecognizedHTML(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return testResponse(req, http.StatusOK, `<html><body>IPv6 proxy diagnostic</body></html>`, nil), nil
	})}
	result, err := CheckX(client)
	if err != nil || result.Accessible || result.IPv6Unsupported {
		t.Fatalf("CheckX() = (%+v, %v), want unrecognized HTML to remain undetermined", result, err)
	}
}

func TestCheckXRejectsOffSiteRedirect(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "x.com" {
			t.Fatalf("unexpected off-site request: %s", req.URL)
		}
		resp := testResponse(req, http.StatusMovedPermanently, "", nil)
		resp.Header.Set("Location", "https://example.org/")
		return resp, nil
	})}
	result, err := CheckX(client)
	if err != nil || result.Accessible || result.IPv6Unsupported {
		t.Fatalf("CheckX() = (%+v, %v), want off-site redirect rejected", result, err)
	}
}

func TestCheckXIPv6ResponseIsCaseInsensitiveAndWhitespaceTolerant(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return testResponse(req, http.StatusOK, "  ipv6 \r\n", nil), nil
	})}
	result, err := CheckX(client)
	if err != nil || !result.IPv6Unsupported {
		t.Fatalf("CheckX() = (%+v, %v), want IPv6 unsupported", result, err)
	}
}
