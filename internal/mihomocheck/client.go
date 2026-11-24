// SPDX-License-Identifier: GPL-3.0-only
package mihomocheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mihomoadapter "github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/constant"
)

type Client struct {
	Client    *http.Client
	BytesRead atomic.Uint64
	proxy     constant.Proxy
}

type countingTransport struct {
	base    http.RoundTripper
	counter *atomic.Uint64
}

type contextTransport struct {
	base http.RoundTripper
	ctx  context.Context
}

type cancelOnCloseBody struct {
	io.ReadCloser
	stop   func() bool
	cancel context.CancelFunc
	once   sync.Once
}

func (b *cancelOnCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(func() {
		if b.stop != nil {
			b.stop()
		}
		if b.cancel != nil {
			b.cancel()
		}
	})
	return err
}

func (t contextTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.ctx == nil {
		return t.base.RoundTrip(req)
	}
	ctx, cancel := context.WithCancel(t.ctx)
	// Preserve the request context created by net/http for Client.Timeout.
	// Both scan cancellation and the per-request deadline must be honored.
	stop := context.AfterFunc(req.Context(), cancel)
	resp, err := t.base.RoundTrip(req.WithContext(ctx))
	if err != nil {
		stop()
		cancel()
		return nil, err
	}
	if resp == nil || resp.Body == nil {
		stop()
		cancel()
		return resp, nil
	}
	resp.Body = &cancelOnCloseBody{ReadCloser: resp.Body, stop: stop, cancel: cancel}
	return resp, nil
}

type countingBody struct {
	io.ReadCloser
	counter *atomic.Uint64
}

func (b *countingBody) Read(data []byte) (int, error) {
	n, err := b.ReadCloser.Read(data)
	if n > 0 {
		b.counter.Add(uint64(n))
	}
	return n, err
}

func (t countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err == nil && resp != nil && resp.Body != nil {
		resp.Body = &countingBody{ReadCloser: resp.Body, counter: t.counter}
	}
	return resp, err
}

// CreateClient builds an HTTP client that sends TCP connections through a
// Mihomo proxy adapter. No subs-check-pro runtime/config package is required.
func CreateClient(mapping map[string]any) (*Client, error) {
	return CreateClientWithContext(context.Background(), mapping)
}

// CreateClientWithContext binds every outgoing HTTP request to the task context.
// Cancelling a Mihomo scan therefore aborts active trace / site / speed requests,
// not just the dispatch of the next node.
func CreateClientWithContext(ctx context.Context, mapping map[string]any) (*Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	proxy, err := mihomoadapter.ParseProxy(mapping)
	if err != nil {
		return nil, fmt.Errorf("解析代理节点失败: %w", err)
	}
	result := &Client{proxy: proxy}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			metadata := &constant.Metadata{NetWork: constant.TCP}
			if err := metadata.SetRemoteAddress(address); err != nil {
				return nil, fmt.Errorf("解析目标地址 %q 失败: %w", address, err)
			}
			conn, err := proxy.DialContext(ctx, metadata)
			if err != nil {
				return nil, err
			}
			return conn, nil
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   12 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
	}
	counted := countingTransport{base: transport, counter: &result.BytesRead}
	result.Client = &http.Client{
		Transport: contextTransport{base: counted, ctx: ctx},
		Timeout:   25 * time.Second,
	}
	return result, nil
}

func (c *Client) Close() {
	if c == nil {
		return
	}
	if c.Client != nil {
		c.Client.CloseIdleConnections()
	}
	if c.proxy != nil {
		_ = c.proxy.Close()
	}
}

func doLimited(client *http.Client, method, rawURL string, maxBytes int64) (*http.Response, []byte, error) {
	if client == nil {
		return nil, nil, errors.New("HTTP 客户端为空")
	}
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	_ = resp.Body.Close()
	if readErr != nil {
		return resp, nil, readErr
	}
	if int64(len(body)) > maxBytes {
		return resp, nil, fmt.Errorf("响应超过 %d bytes", maxBytes)
	}
	return resp, body, nil
}

func CheckCloudflare(client *http.Client) (bool, string, string) {
	resp, body, err := doLimited(client, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", 32<<10)
	if err != nil || resp == nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, "", ""
	}
	var location, exitIP string
	for _, line := range strings.Split(string(body), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "loc":
			location = value
		case "ip":
			exitIP = value
		}
	}
	return true, location, exitIP
}

func CheckOpenAI(client *http.Client) (bool, bool, error) {
	cookiesOK := false
	var errorsFound []error
	if resp, body, err := doLimited(client, http.MethodGet, "https://chatgpt.com/api/auth/session", 128<<10); err != nil {
		errorsFound = append(errorsFound, fmt.Errorf("ChatGPT 会话请求: %w", err))
	} else if resp != nil && resp.StatusCode == http.StatusOK {
		var session map[string]any
		if json.Unmarshal(body, &session) == nil {
			user, exists := session["user"]
			cookiesOK = exists && user != nil && user != false
		}
	}

	clientOK := false
	if resp, _, err := doLimited(client, http.MethodGet, "https://api.openai.com/v1/models", 128<<10); err != nil {
		errorsFound = append(errorsFound, fmt.Errorf("OpenAI API 请求: %w", err))
	} else if resp != nil {
		clientOK = resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusUnauthorized
		if !clientOK {
			errorsFound = append(errorsFound, fmt.Errorf("OpenAI API 返回 HTTP %d", resp.StatusCode))
		}
	}
	if len(errorsFound) > 0 {
		return cookiesOK, clientOK, errors.Join(errorsFound...)
	}
	return cookiesOK, clientOK, nil
}

func CheckYoutube(client *http.Client) (string, error) {
	resp, _, err := doLimited(client, http.MethodGet, "https://www.youtube.com/generate_204", 32<<10)
	if err != nil {
		return "", err
	}
	if resp == nil || (resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK) {
		if resp == nil {
			return "", errors.New("YouTube 无响应")
		}
		return "", fmt.Errorf("YouTube 返回 HTTP %d", resp.StatusCode)
	}
	if region := strings.TrimSpace(resp.Header.Get("X-Goog-Region")); region != "" {
		return strings.ToUpper(region), nil
	}
	return "可访问", nil
}

func CheckNetflix(client *http.Client) (bool, error) {
	resp, _, err := doLimited(client, http.MethodGet, "https://www.netflix.com/title/80018499", 128<<10)
	if err != nil {
		return false, err
	}
	if resp == nil || resp.StatusCode < 200 || resp.StatusCode >= 400 {
		if resp == nil {
			return false, errors.New("Netflix 无响应")
		}
		return false, fmt.Errorf("Netflix 返回 HTTP %d", resp.StatusCode)
	}
	return true, nil
}

func CheckDisney(client *http.Client) (bool, error) {
	resp, _, err := doLimited(client, http.MethodGet, "https://www.disneyplus.com/", 128<<10)
	if err != nil {
		return false, err
	}
	if resp == nil || resp.StatusCode < 200 || resp.StatusCode >= 400 {
		if resp == nil {
			return false, errors.New("Disney+ 无响应")
		}
		return false, fmt.Errorf("Disney+ 返回 HTTP %d", resp.StatusCode)
	}
	return true, nil
}

type GeminiStatus struct {
	Region string
}

var ErrGeminiBotDetected = errors.New("Gemini 检测遇到机器人验证")

func CheckGemini(client *http.Client) (GeminiStatus, error) {
	resp, body, err := doLimited(client, http.MethodGet, "https://gemini.google.com/app", 256<<10)
	if err != nil {
		return GeminiStatus{}, err
	}
	if resp == nil {
		return GeminiStatus{}, errors.New("Gemini 无响应")
	}
	if strings.EqualFold(resp.Header.Get("Cf-Mitigated"), "challenge") || resp.StatusCode == http.StatusTooManyRequests {
		return GeminiStatus{}, ErrGeminiBotDetected
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnavailableForLegalReasons {
		return GeminiStatus{}, fmt.Errorf("Gemini 地区或网络限制（HTTP %d）", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return GeminiStatus{}, fmt.Errorf("Gemini 返回 HTTP %d", resp.StatusCode)
	}
	region := strings.TrimSpace(resp.Header.Get("X-Goog-Region"))
	if region == "" {
		region = "可访问"
	}
	_ = body
	return GeminiStatus{Region: region}, nil
}

func GetGoogleCountry(client *http.Client) (string, error) {
	resp, _, err := doLimited(client, http.MethodGet, "https://www.google.com/generate_204", 16<<10)
	if err != nil {
		return "", err
	}
	if resp == nil || resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return "", errors.New("Google 国家/地区探测失败")
	}
	if country := strings.TrimSpace(resp.Header.Get("X-Goog-Region")); country != "" {
		return strings.ToUpper(country), nil
	}
	return "", errors.New("Google 未返回地区标记")
}

func CheckGeminiByCountry(country string) GeminiStatus {
	country = strings.ToUpper(strings.TrimSpace(country))
	if country == "" {
		return GeminiStatus{Region: "未知地区"}
	}
	return GeminiStatus{Region: country}
}

func CheckTikTok(client *http.Client) (string, error) {
	resp, _, err := doLimited(client, http.MethodGet, "https://www.tiktok.com/", 128<<10)
	if err != nil {
		return "", err
	}
	if resp == nil || resp.StatusCode < 200 || resp.StatusCode >= 400 {
		if resp == nil {
			return "", errors.New("TikTok 无响应")
		}
		return "", fmt.Errorf("TikTok 返回 HTTP %d", resp.StatusCode)
	}
	return "可访问", nil
}

func CheckSpeed(client *http.Client, rawURL string, maxBytes int64) (float64, error) {
	if maxBytes <= 0 {
		maxBytes = 20 << 20
	}
	if maxBytes > 200<<20 {
		maxBytes = 200 << 20
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "CloudflareBestIP-MihomoSpeedTest/1.0")
	started := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("测速地址返回 HTTP %d", resp.StatusCode)
	}
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return 0, err
	}
	elapsed := time.Since(started).Seconds()
	if n <= 0 || elapsed <= 0 {
		return 0, errors.New("测速未获得有效数据")
	}
	return float64(n) / elapsed / 1024, nil
}
