// SPDX-License-Identifier: GPL-3.0-only
package mihomocheck

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const xHomepageURL = "https://x.com/"

// XResult separates confirmed homepage access from the IPv6-only response
// currently returned by X for some IPv6 egress routes. An ordinary 403,
// challenge page, or unrecognized HTML response remains undetermined.
type XResult struct {
	Accessible      bool
	IPv6Unsupported bool
}

// CheckX checks the actual X homepage, not Cloudflare's /cdn-cgi/trace
// endpoint. Cloudflare serves that trace endpoint itself, so a successful
// trace only proves that the Cloudflare edge answered; it does not prove that
// X's web application is available through the same egress.
func CheckX(client *http.Client) (XResult, error) {
	if client == nil {
		return XResult{}, errors.New("X HTTP client is nil")
	}

	localClient := *client
	previousRedirect := localClient.CheckRedirect
	localClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		host := strings.ToLower(req.URL.Hostname())
		if host != "x.com" && host != "www.x.com" {
			return http.ErrUseLastResponse
		}
		if previousRedirect != nil {
			return previousRedirect(req, via)
		}
		if len(via) >= 10 {
			return errors.New("X homepage redirected more than 10 times")
		}
		return nil
	}

	req, err := http.NewRequest(http.MethodGet, xHomepageURL, nil)
	if err != nil {
		return XResult{}, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")

	resp, err := localClient.Do(req)
	if err != nil {
		return XResult{}, err
	}
	if resp == nil || resp.Body == nil {
		return XResult{}, errors.New("X returned an empty HTTP response")
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return XResult{}, fmt.Errorf("X homepage returned retryable HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return XResult{}, nil
	}
	if resp.Request == nil || resp.Request.URL == nil {
		return XResult{}, nil
	}
	finalHost := strings.ToLower(resp.Request.URL.Hostname())
	if finalHost != "x.com" && finalHost != "www.x.com" {
		return XResult{}, nil
	}

	// X's IPv6 refusal is currently a tiny plain-text "IPv6" response. Detect
	// it explicitly so the UI can distinguish it from a regional restriction.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return XResult{}, err
	}
	trimmedBody := strings.TrimSpace(strings.TrimPrefix(string(body), "\ufeff"))
	if strings.EqualFold(trimmedBody, "IPv6") {
		return XResult{IPv6Unsupported: true}, nil
	}

	if isXCloudflareChallenge(resp, body) {
		return XResult{}, nil
	}
	return XResult{Accessible: looksLikeXHomepage(body)}, nil
}

func isXCloudflareChallenge(resp *http.Response, body []byte) bool {
	if resp != nil && strings.EqualFold(resp.Header.Get("CF-Mitigated"), "challenge") {
		return true
	}
	lower := strings.ToLower(string(body))
	return strings.Contains(lower, "attention required! | cloudflare") ||
		strings.Contains(lower, "sorry, you have been blocked") ||
		strings.Contains(lower, "you are unable to access") ||
		strings.Contains(lower, "challenge-platform") ||
		strings.Contains(lower, "just a moment...")
}

func looksLikeXHomepage(body []byte) bool {
	lower := strings.ToLower(string(body))
	if !strings.Contains(lower, "<html") {
		return false
	}
	markers := []string{
		"abs.twimg.com/x-web/",
		"twitter-site-verification",
		"api.x.com",
		"log in to x",
		"data-testid=\"primarycolumn\"",
	}
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
