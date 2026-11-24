package task

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	gptProbeTimeout = 8 * time.Second
	gptProbeURL     = "https://chatgpt.com/"
)

// CheckGptProxy performs a local TCP/TLS/HTTP reachability check against the
// supplied endpoint. It is only a local diagnostic, not authoritative proof
// that the endpoint works as a Cloudflare Worker-side ProxyIP.
func CheckGptProxy(ip, port string) bool {
	if strings.TrimSpace(ip) == "" || strings.TrimSpace(port) == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), gptProbeTimeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 0}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: 4 * time.Second,
		DisableKeepAlives:     true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   gptProbeTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, gptProbeURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return false
	}
	return isChatGPTResponseAccessible(resp.StatusCode, resp.Header, body)
}

// isChatGPTResponseAccessible rejects redirects, HTTP errors and Cloudflare
// challenge/error pages. A generic HTTP 200 is not sufficient: require both a
// Cloudflare response marker and a ChatGPT page marker.
func isChatGPTResponseAccessible(status int, header http.Header, body []byte) bool {
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(header.Get("Cf-Mitigated")), "challenge") {
		return false
	}
	content := strings.ToLower(string(body))
	if content == "" || strings.Contains(content, "cf-error-code") ||
		strings.Contains(content, "cf-chl-") || strings.Contains(content, "challenge-platform") ||
		strings.Contains(content, "just a moment") {
		return false
	}
	return strings.TrimSpace(header.Get("Cf-Ray")) != "" && strings.Contains(content, "chatgpt")
}
