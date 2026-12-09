// SPDX-License-Identifier: GPL-3.0-only
package mihomocheck

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"regexp"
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
	setBrowserHeaders(req)
	return doRequestLimited(client, req, maxBytes)
}

func setBrowserHeaders(req *http.Request) {
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
}

func doRequestLimited(client *http.Client, req *http.Request, maxBytes int64) (*http.Response, []byte, error) {
	if client == nil {
		return nil, nil, errors.New("HTTP 客户端为空")
	}
	if maxBytes <= 0 {
		maxBytes = 256 << 10
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	if resp == nil {
		return nil, nil, errors.New("目标服务无响应")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return resp, nil, err
	}
	return resp, body, nil
}

var cfCdnTraceBases = []string{
	"https://4.ipw.cn",
	"https://www.cloudflare.com",
	"https://api.ipify.org",
	"https://iplark.com",
	"https://ifconfig.co",
	"https://api.ip2location.io",
	"https://api.ip.sb",
	"https://realip.cc",
	"https://ipapi.co",
	"https://free.freeipapi.com",
	"https://api.myip.com",
	"https://api.ipbase.com",
	"https://api.ipquery.io",
}

func CheckCloudflare(client *http.Client) (bool, string, string, error) {
	ok, _, _, location, exitIP, err := CheckCloudflareDetailed(client)
	return ok, location, exitIP, err
}

// CheckCloudflareDetailed mirrors the worker-facing CDN check: first test
// Cloudflare's 204 endpoint, then fall back to one randomized CDN Trace host.
// An HTTP response and a valid Trace result are tracked separately so callers
// do not confuse a reachable proxy with a usable Cloudflare CDN route.
func CheckCloudflareDetailed(client *http.Client) (ok, responseReceived bool, statusCode int, location, exitIP string, err error) {
	return checkCloudflareDetailed(client, cfCdnTraceBases)
}

func checkCloudflareDetailed(client *http.Client, traceBases []string) (ok, responseReceived bool, statusCode int, location, exitIP string, err error) {
	probeStatus, probeReceived, probeErr := checkCloudflare204(client)
	responseReceived = probeReceived
	statusCode = probeStatus
	if probeReceived && probeStatus == http.StatusNoContent {
		return true, true, probeStatus, "", "", nil
	}

	if len(traceBases) == 0 {
		if probeErr != nil {
			return false, responseReceived, statusCode, "", "", probeErr
		}
		return false, responseReceived, statusCode, "", "", fmt.Errorf("Cloudflare generate_204 返回 HTTP %d，且没有可用 Trace 备用地址", probeStatus)
	}

	bases := append([]string(nil), traceBases...)
	rand.Shuffle(len(bases), func(i, j int) { bases[i], bases[j] = bases[j], bases[i] })
	base := bases[0]
	traceLocation, traceIP, traceStatus, traceReceived, traceErr := fetchCloudflareTrace(client, base)
	responseReceived = responseReceived || traceReceived
	if traceReceived {
		statusCode = traceStatus
	}
	if net.ParseIP(traceIP) != nil && traceLocation != "" {
		return true, true, traceStatus, traceLocation, traceIP, nil
	}
	if probeErr != nil && traceErr != nil {
		err = fmt.Errorf("Cloudflare generate_204 探测失败：%v；Trace 备用地址 %s 失败：%w", probeErr, base, traceErr)
	} else if traceErr != nil {
		err = fmt.Errorf("Cloudflare Trace 备用地址 %s 失败：%w", base, traceErr)
	} else if probeErr != nil {
		err = probeErr
	} else {
		err = fmt.Errorf("Cloudflare generate_204 返回 HTTP %d；Trace 未返回有效 loc / ip", probeStatus)
	}
	return false, responseReceived, statusCode, traceLocation, traceIP, err
}

func checkCloudflare204(client *http.Client) (statusCode int, responseReceived bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "http://cp.cloudflare.com/generate_204", nil)
	if err != nil {
		return 0, false, err
	}
	setCloudflareHeaders(req)
	req.Close = true
	resp, err := client.Do(req)
	if err != nil {
		return 0, false, err
	}
	if resp == nil {
		return 0, false, errors.New("Cloudflare generate_204 无响应")
	}
	_ = resp.Body.Close()
	return resp.StatusCode, true, nil
}

func fetchCloudflareTrace(client *http.Client, baseURL string) (location, exitIP string, statusCode int, responseReceived bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	traceURL := strings.TrimRight(baseURL, "/") + "/cdn-cgi/trace"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, traceURL, nil)
	if err != nil {
		return "", "", 0, false, err
	}
	setCloudflareHeaders(req)
	resp, err := client.Do(req)
	if err != nil {
		return "", "", 0, false, err
	}
	if resp == nil {
		return "", "", 0, false, errors.New("Cloudflare Trace 无响应")
	}
	defer resp.Body.Close()
	responseReceived = true
	statusCode = resp.StatusCode
	if statusCode != http.StatusOK {
		return "", "", statusCode, true, fmt.Errorf("HTTP %d", statusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<10))
	if err != nil && err != io.EOF {
		return "", "", statusCode, true, err
	}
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
	if location == "" || net.ParseIP(exitIP) == nil {
		return location, exitIP, statusCode, true, errors.New("响应缺少有效 loc / ip 字段")
	}
	return location, exitIP, statusCode, true, nil
}

func setCloudflareHeaders(req *http.Request) {
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36")
	req.Header.Set("Accept-Language", "en-US,en;q=0.5")
	req.Header.Set("Sec-Ch-Ua", `"Chromium";v="122", "Google Chrome";v="122", "Not A(Brand";v="99"`)
	req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
	req.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8")
}

// CheckGoogleGenerate204 is the strict Mihomo liveness gate. It probes only
// https://www.google.com/generate_204 and accepts exactly HTTP 204.
func CheckGoogleGenerate204(parent context.Context, client *http.Client) error {
	if client == nil {
		return errors.New("HTTP 客户端为空")
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.google.com/generate_204", nil)
	if err != nil {
		return fmt.Errorf("创建 Google 204 测活请求失败: %w", err)
	}
	setBrowserHeaders(req)
	req.Header.Set("Accept", "*/*")
	req.Close = true

	// Do not follow redirects: a captive portal or proxy error page must not
	// be allowed to redirect to another URL and masquerade as a Google 204.
	probeClient := &http.Client{
		Transport: client.Transport,
		Timeout:   client.Timeout,
		Jar:       client.Jar,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := probeClient.Do(req)
	if err != nil {
		return fmt.Errorf("Google generate_204 请求失败: %w", err)
	}
	if resp == nil {
		return errors.New("Google generate_204 无响应")
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("Google generate_204 返回 HTTP %d，要求 HTTP 204", resp.StatusCode)
	}
	return nil
}

func CheckGoogle(client *http.Client) (bool, error) {
	gstaticOK, err := checkGoogleEndpoint(client, "https://gstatic.com/generate_204")
	if err != nil || !gstaticOK {
		return false, err
	}
	return checkGoogleEndpoint(client, "https://www.google.com/generate_204")
}

func checkGoogleEndpoint(client *http.Client, endpoint string) (bool, error) {
	req, err := http.NewRequest(http.MethodHead, endpoint, nil)
	if err != nil {
		return false, err
	}
	setBrowserHeaders(req)
	req.Close = true
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusNoContent, nil
}

// CheckOpenAI follows the provider's regional signals rather than treating a
// successful HTTP response as proof that OpenAI is supported in the region.
func CheckOpenAI(client *http.Client) (cookiesOK, clientOK bool, cookiesErr, clientErr error) {
	cookiesOK, cookiesErr = CheckOpenAICookies(client)
	clientOK, clientErr = CheckOpenAIClient(client)
	return
}

func CheckOpenAICookies(client *http.Client) (bool, error) {
	resp, body, err := doLimited(client, http.MethodGet, "https://api.openai.com/compliance/cookie_requirements", 64<<10)
	if err != nil {
		return false, err
	}
	unsupported := strings.Contains(strings.ToLower(string(body)), "unsupported_country")
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if unsupported {
			return false, nil
		}
		return false, fmt.Errorf("OpenAI cookie_requirements 返回 HTTP %d", resp.StatusCode)
	}
	return !unsupported, nil
}

func CheckOpenAIClient(client *http.Client) (bool, error) {
	req, err := http.NewRequest(http.MethodGet, "https://ios.chat.openai.com", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 16_6_0 like Mac OS X) AppleWebKit/537.36 (KHTML, like Gecko) Mobile/16G29 ChatGPT/3.0")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "com.openai.chatgpt")
	req.Header.Set("Referer", "https://chat.openai.com/")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Origin", "https://chat.openai.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("sec-ch-ua-mobile", "?1")
	_, body, err := doRequestLimited(client, req, 64<<10)
	if err != nil {
		return false, err
	}
	lower := strings.ToLower(string(body))
	return !strings.Contains(lower, "unsupported_country") && !strings.Contains(lower, "vpn"), nil
}

func CheckChatGPTSession(client *http.Client) (bool, error) {
	resp, body, err := doLimited(client, http.MethodGet, "https://chatgpt.com/api/auth/session", 128<<10)
	if err != nil {
		return false, err
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("ChatGPT 会话接口返回 HTTP %d", resp.StatusCode)
	}
	var session map[string]any
	if err := json.Unmarshal(body, &session); err != nil {
		return false, fmt.Errorf("ChatGPT 会话响应无法解析: %w", err)
	}
	user, exists := session["user"]
	return exists && user != nil && user != false, nil
}

func CheckOpenAIAPI(client *http.Client) (bool, error) {
	resp, _, err := doLimited(client, http.MethodGet, "https://api.openai.com/v1/models", 32<<10)
	if err != nil {
		return false, err
	}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusUnauthorized {
		return true, nil
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnavailableForLegalReasons {
		return false, nil
	}
	return false, fmt.Errorf("OpenAI API 返回 HTTP %d", resp.StatusCode)
}

var reYoutubeRegion = regexp.MustCompile(`"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"`)

func CheckYoutube(client *http.Client) (string, error) {
	req, err := http.NewRequest(http.MethodGet, "https://www.youtube.com/premium", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusMovedPermanently {
		location := resp.Header.Get("Location")
		if strings.Contains(location, "google.cn") || strings.Contains(location, "sorry") {
			return "CN", nil
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return "", fmt.Errorf("YouTube /premium 返回 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	if err != nil && err != io.EOF {
		return "", err
	}
	return parseYouTubePage(body), nil
}

func parseYouTubePage(body []byte) string {
	text := string(body)
	for _, signal := range []string{"www.google.cn", `"gl":"CN"`, `youtube.com/unsupported_browser`} {
		if strings.Contains(text, signal) {
			return "CN"
		}
	}
	region := ""
	if match := reYoutubeRegion.FindStringSubmatch(text); len(match) > 1 {
		region = match[1]
	}
	if strings.Contains(text, "Premium is not available in your country") {
		return region + "⁻"
	}
	return region
}

// ResolveYouTubeRegion combines the page marker with Google's policy country.
// A CN signal is authoritative; otherwise Google's country is the fallback when
// YouTube omits a region or disagrees with the policy page.
func ResolveYouTubeRegion(pageRegion, googleCountry string) (region string, fallback, noPremium bool) {
	noPremium = strings.HasSuffix(pageRegion, "⁻")
	pageRegion = strings.TrimSuffix(pageRegion, "⁻")
	if pageRegion == "CN" {
		return "CN", false, noPremium
	}
	if googleCountry != "" && (pageRegion == "" || pageRegion != googleCountry) {
		return googleCountry, true, noPremium
	}
	return pageRegion, false, noPremium
}

func CheckNetflix(client *http.Client) (bool, int, error) {
	const titleID = "81280792"
	req, err := http.NewRequest(http.MethodGet, "https://www.netflix.com/title/"+titleID, nil)
	if err != nil {
		return false, 0, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return false, 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK, resp.StatusCode, nil
}

type DisneyStatus struct {
	Supported  bool   `json:"supported"`
	Determined bool   `json:"determined"`
	Soon       bool   `json:"soon,omitempty"`
	Banned     bool   `json:"banned,omitempty"`
	Region     string `json:"region,omitempty"`
	Stage      string `json:"stage,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

type disneyEndpoints struct {
	Devices string
	Token   string
	GraphQL string
	Home    string
}

var defaultDisneyEndpoints = disneyEndpoints{
	Devices: "https://disney.api.edge.bamgrid.com/devices",
	Token:   "https://disney.api.edge.bamgrid.com/token",
	GraphQL: "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql",
	Home:    "https://www.disneyplus.com/",
}

var disneyMainPageRegionRE = regexp.MustCompile(`(?i)["']?region["']?\s*:\s*["']([a-z]{2})["']`)

const (
	disneyAuthorization = "Bearer ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84"
	disneyUserAgent     = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36"
)

func CheckDisney(client *http.Client) (supported, determined bool, err error) {
	status, err := CheckDisneyDetailed(client)
	return status.Supported, status.Determined, err
}

func CheckDisneyDetailed(client *http.Client) (DisneyStatus, error) {
	return checkDisneyDetailed(client, defaultDisneyEndpoints)
}

func checkDisneyDetailed(client *http.Client, endpoints disneyEndpoints) (DisneyStatus, error) {
	result := DisneyStatus{}

	result.Stage = "devices"
	status, _, body, err := disneyDoRequest(
		client, http.MethodPost, endpoints.Devices,
		strings.NewReader(`{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"windows","attributes":{}}`),
		"application/json", "application/json", true, 64<<10,
	)
	if disneyIsBanned(status, body) {
		return disneyBannedStatus(result, status), nil
	}
	if err != nil {
		return result, fmt.Errorf("Disney+ devices 阶段：%w", err)
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return result, fmt.Errorf("Disney+ devices API 返回 HTTP %d", status)
	}
	var device struct {
		Assertion string `json:"assertion"`
	}
	if err := json.Unmarshal(body, &device); err != nil {
		return result, fmt.Errorf("Disney+ devices 响应解析失败：%w", err)
	}
	if device.Assertion == "" {
		return result, errors.New("Disney+ devices API 未返回 assertion token")
	}

	result.Stage = "token"
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")
	form.Set("latitude", "0")
	form.Set("longitude", "0")
	form.Set("platform", "browser")
	form.Set("subject_token", device.Assertion)
	form.Set("subject_token_type", "urn:bamtech:params:oauth:token-type:device")
	status, _, body, err = disneyDoRequest(
		client, http.MethodPost, endpoints.Token,
		strings.NewReader(form.Encode()),
		"application/x-www-form-urlencoded", "application/json", true, 64<<10,
	)
	if disneyIsBanned(status, body) {
		return disneyBannedStatus(result, status), nil
	}
	if err != nil {
		return result, fmt.Errorf("Disney+ token 阶段：%w", err)
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return result, fmt.Errorf("Disney+ token API 返回 HTTP %d", status)
	}
	var token struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(body, &token); err != nil {
		return result, fmt.Errorf("Disney+ token 响应解析失败：%w", err)
	}
	if token.RefreshToken == "" {
		return result, errors.New("Disney+ token API 未返回 refresh_token")
	}

	// The homepage is a fallback signal when the GraphQL endpoint is unavailable.
	// Tests may omit Home to isolate the three API requests.
	pageRegion := ""
	unavailable := false
	var pageErr error
	if endpoints.Home != "" {
		result.Stage = "homepage"
		pageRegion, unavailable, pageErr = disneyCheckMainPage(client, endpoints.Home)
	}

	result.Stage = "graphql"
	payload := struct {
		Query     string `json:"query"`
		Variables struct {
			Input struct {
				RefreshToken string `json:"refreshToken"`
			} `json:"input"`
		} `json:"variables"`
	}{
		Query: `mutation refreshToken($input: RefreshTokenInput!) {
			refreshToken(refreshToken: $input) {
				activeSession { sessionId }
			}
		}`,
	}
	payload.Variables.Input.RefreshToken = token.RefreshToken
	graphqlBody, err := json.Marshal(payload)
	if err != nil {
		return result, fmt.Errorf("Disney+ GraphQL 请求编码失败：%w", err)
	}
	status, _, body, err = disneyDoRequest(
		client, http.MethodPost, endpoints.GraphQL,
		bytes.NewReader(graphqlBody),
		"application/json", "application/json", true, 64<<10,
	)
	if err != nil {
		return disneyFallbackMainPage(result, pageRegion, unavailable, pageErr, fmt.Errorf("Disney+ GraphQL 阶段：%w", err))
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return disneyFallbackMainPage(result, pageRegion, unavailable, pageErr, fmt.Errorf("Disney+ GraphQL API 返回 HTTP %d", status))
	}

	var graph struct {
		Extensions struct {
			SDK struct {
				Session struct {
					InSupportedLocation *bool `json:"inSupportedLocation"`
					Location            struct {
						CountryCode string `json:"countryCode"`
					} `json:"location"`
				} `json:"session"`
			} `json:"sdk"`
		} `json:"extensions"`
	}
	if err := json.Unmarshal(body, &graph); err != nil {
		return disneyFallbackMainPage(result, pageRegion, unavailable, pageErr, fmt.Errorf("Disney+ GraphQL 响应解析失败：%w", err))
	}

	session := graph.Extensions.SDK.Session
	region := strings.ToUpper(strings.TrimSpace(session.Location.CountryCode))
	if len(region) != 2 {
		return disneyFallbackMainPage(result, pageRegion, unavailable, pageErr, errors.New("Disney+ GraphQL 响应缺少有效 countryCode"))
	}
	result.Region = region

	// Disney+ may report JP as unsupported even though the service is available there.
	if region == "JP" {
		result.Supported = true
		result.Determined = true
		result.Reason = "日本地区按 Disney+ 实际可用规则判定为支持"
		return result, nil
	}
	if pageErr != nil {
		return result, fmt.Errorf("Disney+ homepage check failed: %w", pageErr)
	}
	if unavailable {
		result.Determined = true
		result.Stage = "homepage"
		result.Reason = "主页跳转到 preview / unavailable 页面"
		return result, nil
	}
	if session.InSupportedLocation == nil {
		if endpoints.Home == "" {
			result.Reason = "GraphQL 响应缺少 inSupportedLocation"
			return result, nil
		}
		return disneyFallbackMainPage(result, pageRegion, unavailable, pageErr, errors.New("Disney+ GraphQL 响应缺少 inSupportedLocation"))
	}

	result.Determined = true
	result.Supported = *session.InSupportedLocation
	result.Soon = !result.Supported
	if result.Supported {
		result.Reason = fmt.Sprintf("GraphQL inSupportedLocation=true（地区 %s）", region)
	} else {
		result.Reason = fmt.Sprintf("GraphQL inSupportedLocation=false（地区 %s）", region)
	}
	return result, nil
}

func disneyDoRequest(client *http.Client, method, endpoint string, body io.Reader, contentType, accept string, withAuth bool, maxBody int64) (status int, finalURL string, responseBody []byte, err error) {
	if client == nil {
		return 0, "", nil, errors.New("Disney+ HTTP client 为空")
	}
	req, err := http.NewRequest(method, endpoint, body)
	if err != nil {
		return 0, "", nil, err
	}
	req.Header.Set("User-Agent", disneyUserAgent)
	req.Header.Set("Accept", accept)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if withAuth {
		req.Header.Set("Authorization", disneyAuthorization)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()

	status = resp.StatusCode
	finalURL = req.URL.String()
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	responseBody, err = io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return status, finalURL, responseBody, fmt.Errorf("读取响应失败：%w", err)
	}
	if int64(len(responseBody)) > maxBody {
		return status, finalURL, responseBody, fmt.Errorf("响应超过 %d 字节", maxBody)
	}
	return status, finalURL, responseBody, nil
}

func disneyIsBanned(status int, body []byte) bool {
	if status == http.StatusForbidden {
		return true
	}
	text := strings.ToLower(string(body))
	return strings.Contains(text, "forbidden-location") || strings.Contains(text, "403 error")
}

func disneyBannedStatus(result DisneyStatus, status int) DisneyStatus {
	result.Determined = true
	result.Banned = true
	if status == http.StatusForbidden {
		result.Reason = "Disney+ API 返回 HTTP 403，当前出口 IP 被拒绝"
	} else {
		result.Reason = "Disney+ API 返回 forbidden-location / 403 error，当前出口 IP 被拒绝"
	}
	return result
}

func disneyCheckMainPage(client *http.Client, endpoint string) (region string, unavailable bool, err error) {
	status, finalURL, body, err := disneyDoRequest(client, http.MethodGet, endpoint, nil, "", "text/html,application/xhtml+xml", false, 2<<20)
	finalURL = strings.ToLower(finalURL)
	unavailable = strings.Contains(finalURL, "preview") || strings.Contains(finalURL, "unavailable")
	if unavailable {
		return "", true, nil
	}
	if err != nil {
		return "", false, err
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return "", false, fmt.Errorf("Disney+ homepage 返回 HTTP %d", status)
	}
	if match := disneyMainPageRegionRE.FindSubmatch(body); len(match) > 1 {
		region = strings.ToUpper(string(match[1]))
	}
	return region, false, nil
}

func disneyFallbackMainPage(result DisneyStatus, pageRegion string, unavailable bool, pageErr, cause error) (DisneyStatus, error) {
	if unavailable {
		result.Determined = true
		result.Stage = "homepage"
		result.Reason = "主页跳转到 preview / unavailable 页面"
		return result, nil
	}
	if pageErr != nil {
		return result, fmt.Errorf("%w; Disney+ homepage fallback failed: %v", cause, pageErr)
	}
	if pageRegion != "" {
		result.Supported = true
		result.Determined = true
		result.Region = pageRegion
		result.Stage = "homepage-fallback"
		result.Reason = fmt.Sprintf("GraphQL 检测失败，使用主页地区 %s 回退判定", pageRegion)
		return result, nil
	}
	return result, cause
}

type GeminiAccess uint8

const (
	GeminiAccessNormal GeminiAccess = iota
	GeminiAccessBlocked
	GeminiAccessSuspect
)

type GeminiStatus struct {
	Region string
	IsEU   bool
	Access GeminiAccess
}

var (
	reGeminiRegion = regexp.MustCompile(`\[1,null,null,\d+,\d+,\\?"([A-Z]{3})\\?"`)
	reGeminiEdHLke = regexp.MustCompile(`\[45700351,null,(true|false),null,null,null,\\?"edHLke\\?"\]`)
	reGeminiXgpeRd = regexp.MustCompile(`\[45631641,null,(true|false),null,null,null,\\?"XgpeRd\\?"\]`)
)

var geminiBlockedRegions = map[string]bool{
	"CHN": true, "RUS": true, "BLR": true, "CUB": true, "IRN": true, "PRK": true, "SYR": true,
}

var geminiEUMembers = map[string]bool{
	"AT": true, "BE": true, "BG": true, "CY": true, "CZ": true, "DE": true, "DK": true,
	"EE": true, "ES": true, "FI": true, "FR": true, "GR": true, "HR": true, "HU": true,
	"IE": true, "IT": true, "LT": true, "LU": true, "LV": true, "MT": true, "NL": true,
	"PL": true, "PT": true, "RO": true, "SE": true, "SI": true, "SK": true,
	"NO": true, "IS": true, "LI": true,
}

var geminiCountryCodes = map[string]string{
	"USA": "US", "CAN": "CA", "MEX": "MX", "GBR": "GB", "IRL": "IE", "FRA": "FR", "DEU": "DE",
	"ESP": "ES", "ITA": "IT", "NLD": "NL", "BEL": "BE", "CHE": "CH", "AUT": "AT", "SWE": "SE",
	"NOR": "NO", "DNK": "DK", "FIN": "FI", "POL": "PL", "PRT": "PT", "CZE": "CZ", "GRC": "GR",
	"BGR": "BG", "CYP": "CY", "EST": "EE", "HRV": "HR", "HUN": "HU", "LVA": "LV", "LTU": "LT",
	"LUX": "LU", "MLT": "MT", "ROU": "RO", "SVK": "SK", "SVN": "SI", "ISL": "IS", "LIE": "LI",
	"JPN": "JP", "KOR": "KR", "SGP": "SG", "HKG": "HK", "MAC": "MO", "CHN": "CN", "TWN": "TW",
	"AUS": "AU", "NZL": "NZ", "IND": "IN", "IDN": "ID", "MYS": "MY", "THA": "TH", "VNM": "VN",
	"PHL": "PH", "BRA": "BR", "ARG": "AR", "CHL": "CL", "COL": "CO", "ZAF": "ZA", "TUR": "TR",
	"ARE": "AE", "SAU": "SA", "ISR": "IL", "UKR": "UA", "RUS": "RU", "BLR": "BY", "CUB": "CU",
	"IRN": "IR", "PRK": "KP", "SYR": "SY", "EGY": "EG",
}

var ErrGeminiBotDetected = errors.New("Gemini 触发 Google /sorry/ 人机验证，不能据此判定地区封锁")

func CheckGemini(client *http.Client) (GeminiStatus, error) {
	localClient := *client
	botDetected := false
	localClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if strings.Contains(req.URL.Path, "/sorry/") {
			botDetected = true
			return http.ErrUseLastResponse
		}
		if len(via) >= 5 {
			return http.ErrUseLastResponse
		}
		return nil
	}
	req, err := http.NewRequest(http.MethodGet, "https://gemini.google.com/", nil)
	if err != nil {
		return GeminiStatus{}, err
	}
	setBrowserHeaders(req)
	resp, body, err := doRequestLimited(&localClient, req, 1<<20)
	if err != nil {
		return GeminiStatus{}, err
	}
	if botDetected || (resp.Request != nil && strings.Contains(resp.Request.URL.Path, "/sorry/")) {
		return GeminiStatus{}, ErrGeminiBotDetected
	}
	if resp.StatusCode != http.StatusOK {
		return GeminiStatus{}, fmt.Errorf("Gemini 返回 HTTP %d", resp.StatusCode)
	}
	return parseGeminiStatus(body)
}

func parseGeminiStatus(body []byte) (GeminiStatus, error) {
	match := reGeminiRegion.FindSubmatch(body)
	if len(match) < 2 {
		return GeminiStatus{}, nil
	}
	region3 := string(match[1])
	region := geminiCountryCodes[region3]
	if region == "" {
		region = region3
	}
	status := GeminiStatus{Region: region, IsEU: geminiEUMembers[region]}
	if !geminiBlockedRegions[region3] {
		status.Access = GeminiAccessNormal
		return status, nil
	}
	status.Access = GeminiAccessBlocked
	if matchGeminiFlag(reGeminiEdHLke, body) && matchGeminiFlag(reGeminiXgpeRd, body) {
		status.Access = GeminiAccessSuspect
	}
	return status, nil
}

func CheckGeminiByCountry(alpha2 string) GeminiStatus {
	alpha2 = strings.ToUpper(strings.TrimSpace(alpha2))
	region3 := map[string]string{
		"CN": "CHN", "RU": "RUS", "BY": "BLR", "CU": "CUB", "IR": "IRN", "KP": "PRK", "SY": "SYR",
	}[alpha2]
	if alpha2 == "" {
		return GeminiStatus{}
	}
	status := GeminiStatus{Region: alpha2, IsEU: geminiEUMembers[alpha2], Access: GeminiAccessNormal}
	if region3 != "" && geminiBlockedRegions[region3] {
		status.Access = GeminiAccessBlocked
	}
	return status
}

func matchGeminiFlag(pattern *regexp.Regexp, body []byte) bool {
	match := pattern.FindSubmatch(body)
	return len(match) > 1 && string(match[1]) == "true"
}

func (status GeminiStatus) Label() string {
	if status.Region == "" {
		return "无法判定（页面未提供地区标记）"
	}
	region := status.Region
	if status.IsEU {
		region += " · EU/EEA"
	}
	switch status.Access {
	case GeminiAccessBlocked:
		return region + " · 地区不支持"
	case GeminiAccessSuspect:
		return region + " · 功能标记疑似已开放，需复核"
	default:
		return region + " · 地区支持"
	}
}

func GetGoogleCountry(client *http.Client) (string, error) {
	resp, body, err := doLimited(client, http.MethodGet, "https://policies.google.com/terms?hl=en-US", 512<<10)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("Google policies 返回 HTTP %d", resp.StatusCode)
	}
	return parseGoogleCountryVersion(body)
}

func parseGoogleCountryVersion(body []byte) (string, error) {
	plain := strings.ToLower(html.UnescapeString(reHTMLTags.ReplaceAllString(string(body), " ")))
	const marker = "country version:"
	index := strings.Index(plain, marker)
	if index < 0 {
		return "", errors.New("Google policies 页面未找到 Country version 地区信息")
	}
	value := strings.TrimLeft(plain[index+len(marker):], " \t\r\n:：")
	bestName, bestCode := "", ""
	for name, code := range googleCountryCodes {
		if !strings.HasPrefix(value, name) || len(name) < len(bestName) {
			continue
		}
		if len(value) > len(name) && isASCIIAlpha(value[len(name)]) {
			continue
		}
		bestName, bestCode = name, code
	}
	if bestCode == "" {
		return "", fmt.Errorf("无法识别 Google Country version: %s", strings.TrimSpace(value))
	}
	return bestCode, nil
}

func isASCIIAlpha(value byte) bool {
	return value >= 'a' && value <= 'z'
}

var reHTMLTags = regexp.MustCompile(`<[^>]+>`)
var googleCountryCodes = map[string]string{
	"united states": "US", "united kingdom": "GB", "united arab emirates": "AE",
	"south korea": "KR", "north korea": "KP", "czech republic": "CZ", "czechia": "CZ",
	"hong kong": "HK", "macau": "MO", "taiwan": "TW", "new zealand": "NZ",
	"saudi arabia": "SA", "south africa": "ZA", "costa rica": "CR", "dominican republic": "DO",
	"russia": "RU", "belarus": "BY", "china": "CN", "cuba": "CU", "iran": "IR", "syria": "SY",
	"japan": "JP", "singapore": "SG", "canada": "CA", "australia": "AU", "germany": "DE",
	"france": "FR", "netherlands": "NL", "india": "IN", "brazil": "BR", "mexico": "MX",
	"ireland": "IE", "italy": "IT", "spain": "ES", "switzerland": "CH", "sweden": "SE",
	"norway": "NO", "denmark": "DK", "finland": "FI", "poland": "PL", "portugal": "PT",
	"austria": "AT", "belgium": "BE", "thailand": "TH", "malaysia": "MY", "indonesia": "ID",
	"philippines": "PH", "vietnam": "VN", "turkey": "TR", "israel": "IL", "ukraine": "UA",
	"egypt": "EG", "argentina": "AR", "chile": "CL", "colombia": "CO", "peru": "PE",
	"greece": "GR", "romania": "RO", "hungary": "HU", "bulgaria": "BG", "croatia": "HR",
	"slovakia": "SK", "slovenia": "SI", "estonia": "EE", "latvia": "LV", "lithuania": "LT",
	"luxembourg": "LU", "malta": "MT", "cyprus": "CY", "iceland": "IS", "liechtenstein": "LI",
}

func CheckTikTok(client *http.Client) (string, error) {
	req, err := http.NewRequest(http.MethodGet, "https://www.tiktok.com/", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	if err != nil && err != io.EOF {
		return "", err
	}
	region, err := parseTikTokRegion(body)
	if err != nil {
		return "", nil
	}
	return region, nil
}

func parseTikTokRegion(body []byte) (string, error) {
	match := regexp.MustCompile(`"region"\s*:\s*"([A-Z]{2})"`).FindSubmatch(body)
	if len(match) < 2 {
		return "", errors.New("TikTok 页面未找到 region 国家码")
	}
	return string(match[1]), nil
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
