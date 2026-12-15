// SPDX-License-Identifier: GPL-3.0-only
package platform

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

const museURL = "https://muse.ai"

var museAntiBotMarkers = []string{
	"sorry, something went wrong",
	"static.facebook.com/images/logos",
}

var museRegionDeniedMarkers = []string{
	"not available in your country",
	"not available in your region",
	"unsupported_country",
}

// CheckMuseAI returns Yes, No, Risky, or an empty status with an error.
// AYM browser verification cannot be completed by a plain HTTP client.
func CheckMuseAI(httpClient *http.Client) (status, region string, err error) {
	return checkMuseAIURL(httpClient, museURL)
}

func checkMuseAIURL(httpClient *http.Client, rawURL string) (status, region string, err error) {
	if httpClient == nil {
		return "", "", fmt.Errorf("Muse AI: HTTP client is nil")
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return "", region, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", region, err
	}
	if resp == nil {
		return "", region, fmt.Errorf("Muse AI returned an empty response")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", region, err
	}

	lowerBody := strings.ToLower(string(body))
	for _, marker := range museRegionDeniedMarkers {
		if strings.Contains(lowerBody, marker) {
			return "No", region, nil
		}
	}
	if resp.StatusCode == http.StatusUnavailableForLegalReasons {
		return "No", region, nil
	}
	// A 403 without an explicit regional denial is ambiguous, not a block.
	if resp.StatusCode == http.StatusForbidden {
		return "", region, fmt.Errorf("Muse AI returned HTTP 403 without an explicit regional denial")
	}
	if resp.Request != nil && resp.Request.URL != nil && strings.EqualFold(resp.Request.URL.Hostname(), "auth.muse.ai") {
		return "Risky", region, nil
	}
	for _, marker := range museAntiBotMarkers {
		if strings.Contains(lowerBody, marker) {
			return "Risky", region, nil
		}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return "Yes", region, nil
	}
	return "", region, retryableHTTPError("Muse AI", resp.StatusCode)
}

func retryableHTTPError(service string, status int) error {
	return fmt.Errorf("%s returned retryable HTTP status %d", service, status)
}
