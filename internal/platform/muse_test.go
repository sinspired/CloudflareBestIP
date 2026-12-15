// SPDX-License-Identifier: GPL-3.0-only
package platform

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type museRoundTripFunc func(*http.Request) (*http.Response, error)

func (fn museRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func museResponse(req *http.Request, status int, body string, finalURL string) *http.Response {
	request := req
	if finalURL != "" {
		parsed, _ := url.Parse(finalURL)
		request = req.Clone(req.Context())
		request.URL = parsed
	}
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    request,
	}
}

func TestCheckMuseAIClassification(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		body       string
		finalURL   string
		wantStatus string
		wantError  bool
	}{
		{name: "available", statusCode: http.StatusOK, body: "Muse homepage", wantStatus: "Yes"},
		{name: "legal restriction", statusCode: http.StatusUnavailableForLegalReasons, body: "", wantStatus: "No"},
		{name: "regional marker", statusCode: http.StatusOK, body: "unsupported_country", wantStatus: "No"},
		{name: "403 with regional marker", statusCode: http.StatusForbidden, body: "not available in your region", wantStatus: "No"},
		{name: "ambiguous 403", statusCode: http.StatusForbidden, body: "access denied", wantError: true},
		{name: "anti bot marker", statusCode: http.StatusOK, body: "sorry, something went wrong", wantStatus: "Risky"},
		{name: "auth redirect", statusCode: http.StatusOK, body: "", finalURL: "https://auth.muse.ai/login", wantStatus: "Risky"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := &http.Client{Transport: museRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet {
					t.Fatalf("method = %s, want GET", req.Method)
				}
				if !strings.Contains(req.Header.Get("User-Agent"), "Chrome/131.0.0.0") {
					t.Fatalf("unexpected User-Agent: %q", req.Header.Get("User-Agent"))
				}
				return museResponse(req, test.statusCode, test.body, test.finalURL), nil
			})}
			status, _, err := checkMuseAIURL(client, "https://muse.example.test")
			if (err != nil) != test.wantError {
				t.Fatalf("error = %v, wantError %t", err, test.wantError)
			}
			if status != test.wantStatus {
				t.Fatalf("status = %q, want %q", status, test.wantStatus)
			}
		})
	}
}

func TestCheckMuseAINilClient(t *testing.T) {
	if status, region, err := CheckMuseAI(nil); err == nil || status != "" || region != "" {
		t.Fatalf("CheckMuseAI(nil) = %q, %q, %v; want an error and empty result", status, region, err)
	}
}
