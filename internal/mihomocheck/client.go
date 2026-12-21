// SPDX-License-Identifier: GPL-3.0-only
package mihomocheck

import (
	"bytes"
	"context"
	"crypto/x509"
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
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/constant"
	utls "github.com/metacubex/utls"
)

var enableMihomoIPv6Once sync.Once

type Client struct {
	Client                 *http.Client
	ChatGPTClient          *http.Client
	BytesRead              atomic.Uint64
	proxy                  constant.Proxy
	chatGPTTLSFallbackStat *chatGPTTLSFallbackStats
}

type chatGPTTLSFallbackStats struct {
	mu                   sync.Mutex
	primaryMismatchCount int
	fallbackAttemptCount int
	fallbackSuccessCount int
	lastPrimaryError     string
	lastFallbackError    string
}

func (s *chatGPTTLSFallbackStats) recordPrimaryMismatch(err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.primaryMismatchCount++
	if err != nil {
		s.lastPrimaryError = err.Error()
	}
}

func (s *chatGPTTLSFallbackStats) recordFallbackResult(err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fallbackAttemptCount++
	if err == nil {
		s.fallbackSuccessCount++
		s.lastFallbackError = ""
	} else {
		s.lastFallbackError = err.Error()
	}
}

func (s *chatGPTTLSFallbackStats) summary() string {
	if s == nil {
		return "TLS 回退统计不可用"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fallbackAttemptCount == 0 {
		return "未触发 Chrome TLS 回退"
	}
	text := fmt.Sprintf("标准 TLS 域名不匹配 %d 次；Chrome TLS 回退 %d 次，成功 %d 次",
		s.primaryMismatchCount, s.fallbackAttemptCount, s.fallbackSuccessCount)
	if s.lastFallbackError != "" {
		text += "；最近回退失败：" + s.lastFallbackError
	}
	return text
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
	// Preserve the request context (including httptrace hooks and diagnostic
	// values) created by the caller / net/http Client.Timeout, while still
	// cancelling it when the whole scan is stopped.
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(t.ctx, cancel)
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

func (t contextTransport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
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

func (t countingTransport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// chatGPTTLSFallbackTransport retries only chatgpt.com requests whose normal
// Go TLS handshake fails specifically because the returned certificate does
// not cover chatgpt.com. The retry uses a Chrome ClientHello, but still
// validates the certificate chain and hostname. It never disables TLS checks.
type chatGPTTLSFallbackTransport struct {
	primary  http.RoundTripper
	fallback http.RoundTripper
	stats    *chatGPTTLSFallbackStats
}

func (t chatGPTTLSFallbackTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.primary.RoundTrip(req)
	if err == nil || req == nil || req.URL == nil || !isChatGPTHost(req.URL.Hostname()) || !isCertificateHostnameMismatch(err) {
		return resp, err
	}
	if t.stats != nil {
		t.stats.recordPrimaryMismatch(err)
	}
	if req.Body != nil && req.GetBody == nil {
		if t.stats != nil {
			t.stats.recordFallbackResult(errors.New("请求体不可重放，跳过 Chrome TLS 回退"))
		}
		return resp, err
	}
	retry := req.Clone(req.Context())
	if req.Body != nil {
		body, bodyErr := req.GetBody()
		if bodyErr != nil {
			if t.stats != nil {
				t.stats.recordFallbackResult(bodyErr)
			}
			return nil, fmt.Errorf("ChatGPT Chrome TLS 重试无法复制请求体：%w", bodyErr)
		}
		retry.Body = body
	}
	retry.Close = true
	resp, retryErr := t.fallback.RoundTrip(retry)
	if t.stats != nil {
		t.stats.recordFallbackResult(retryErr)
	}
	if retryErr != nil {
		return nil, fmt.Errorf("标准 TLS 证书域名校验失败；Chrome TLS 重试也未通过：%w", retryErr)
	}
	return resp, nil
}

func (t chatGPTTLSFallbackTransport) CloseIdleConnections() {
	for _, transport := range []http.RoundTripper{t.primary, t.fallback} {
		if closer, ok := transport.(interface{ CloseIdleConnections() }); ok {
			closer.CloseIdleConnections()
		}
	}
}

func isChatGPTHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	return host == "chatgpt.com" || strings.HasSuffix(host, ".chatgpt.com")
}

func isCertificateHostnameMismatch(err error) bool {
	var hostnameErr x509.HostnameError
	return errors.As(err, &hostnameErr)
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
	return CreateClientWithDialTimeout(ctx, mapping, 6*time.Second)
}

// CreateClientWithDialTimeout applies the configured timeout to the adapter's
// connection-establishment call only. TLS handshake, response headers and the
// complete request have separate transport-level limits.
func CreateClientWithDialTimeout(ctx context.Context, mapping map[string]any, dialTimeout time.Duration) (*Client, error) {
	if dialTimeout <= 0 {
		dialTimeout = 6 * time.Second
	}
	// Mihomo's resolver package defaults to IPv6-disabled unless the global
	// runtime config enables it. These clients are standalone adapters, so make
	// the resolver behavior explicit; otherwise AAAA answers can fail with
	// "ip version error" before the proxy gets a chance to connect.
	enableMihomoIPv6Once.Do(func() { resolver.DisableIPv6 = false })
	if ctx == nil {
		ctx = context.Background()
	}
	proxy, err := mihomoadapter.ParseProxy(mapping)
	if err != nil {
		return nil, fmt.Errorf("解析代理节点失败: %w", err)
	}
	network, _ := mapping["network"].(string)
	network = strings.ToLower(strings.TrimSpace(network))
	forceHTTP2 := forceAttemptHTTP2ForNetwork(network)
	server, _ := mapping["server"].(string)
	port := strings.TrimSpace(fmt.Sprint(mapping["port"]))
	nodeAddress := net.JoinHostPort(strings.TrimSpace(server), port)
	result := &Client{proxy: proxy, chatGPTTLSFallbackStat: &chatGPTTLSFallbackStats{}}
	dialViaMihomo := func(parent context.Context, dialNetwork, address string) (net.Conn, error) {
		dialCtx, cancel := context.WithTimeout(parent, dialTimeout)
		defer cancel()
		started := time.Now()
		diagnostic := probeDiagnosticFromContext(parent)
		if diagnostic != nil {
			diagnostic.recordDialStart(address)
		}
		conn, dialErr := dialWithIPv4ARecordFallback(dialCtx, address, func(proxyCtx context.Context, remoteAddress string) (net.Conn, error) {
			metadata := &constant.Metadata{NetWork: constant.TCP}
			if err := metadata.SetRemoteAddress(remoteAddress); err != nil {
				return nil, fmt.Errorf("解析目标地址 %q 失败: %w", remoteAddress, err)
			}
			return proxy.DialContext(proxyCtx, metadata)
		}, lookupIPv4ARecords)
		if diagnostic != nil {
			diagnostic.recordDialResult(started, conn, dialErr)
		}
		if dialErr != nil && isXHTTPNetwork(network) {
			return nil, fmt.Errorf("XHTTP 节点 %s 代理拨号失败（目标 %s，耗时 %s）：%w", nodeAddress, address, time.Since(started).Round(time.Millisecond), dialErr)
		}
		return conn, dialErr
	}
	transport := &http.Transport{
		// Never inherit HTTP_PROXY / HTTPS_PROXY for a proxy-node probe.
		// Every request must enter through the Mihomo adapter below.
		// The node probe dials the selected node directly; it must not inherit the
		// system HTTP proxy. An OS VPN/TUN can still route the socket underneath.
		Proxy:       nil,
		DialContext: dialViaMihomo,
		// XHTTP / SplitHTTP already provide their own HTTP-based carrier. Do not
		// negotiate a second HTTP/2 session for the probe running inside that
		// carrier; nested HTTP/2 can fail with stream state errors.
		ForceAttemptHTTP2:     forceHTTP2,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
	}
	counted := countingTransport{base: transport, counter: &result.BytesRead}
	result.Client = &http.Client{
		Transport: contextTransport{base: counted, ctx: ctx},
		// Hard safety ceiling for a complete request; the user-facing liveness
		// setting is not applied here and only bounds DialContext above.
		Timeout: 30 * time.Second,
	}

	// ChatGPT-only fallback: some proxy paths handle Chrome's TLS ClientHello
	// correctly but return a mismatched certificate to Go's default ClientHello.
	// Retry only that hostname-verification failure with uTLS Chrome while
	// retaining normal certificate-chain and hostname verification.
	chromeTransport := &http.Transport{
		Proxy: nil,
		DialTLSContext: func(parent context.Context, dialNetwork, address string) (net.Conn, error) {
			rawConn, dialErr := dialViaMihomo(parent, dialNetwork, address)
			if dialErr != nil {
				return nil, dialErr
			}
			host, _, splitErr := net.SplitHostPort(address)
			if splitErr != nil {
				_ = rawConn.Close()
				return nil, splitErr
			}
			// net/http's built-in HTTP/2 upgrade path requires *crypto/tls.Conn.
			// uTLS returns its own UConn, so keep this narrowly scoped retry on
			// HTTP/1.1 instead of advertising h2 and risking an invalid type cast.
			tlsConn := utls.UClient(rawConn, &utls.Config{
				ServerName:         host,
				NextProtos:         []string{"http/1.1"},
				InsecureSkipVerify: false,
			}, utls.HelloChrome_Auto)
			handshakeCtx, cancel := context.WithTimeout(parent, 8*time.Second)
			defer cancel()
			if handshakeErr := tlsConn.HandshakeContext(handshakeCtx); handshakeErr != nil {
				_ = rawConn.Close()
				return nil, fmt.Errorf("Chrome TLS 握手失败：%w", handshakeErr)
			}
			return tlsConn, nil
		},
		ForceAttemptHTTP2:     false,
		ResponseHeaderTimeout: 8 * time.Second,
		IdleConnTimeout:       15 * time.Second,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
	}
	chromeCounted := countingTransport{base: chromeTransport, counter: &result.BytesRead}
	chatGPTTransport := chatGPTTLSFallbackTransport{primary: counted, fallback: chromeCounted, stats: result.chatGPTTLSFallbackStat}
	result.ChatGPTClient = &http.Client{
		Transport: contextTransport{base: chatGPTTransport, ctx: ctx},
		Timeout:   30 * time.Second,
	}
	return result, nil
}

func isXHTTPNetwork(network string) bool {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "xhttp", "splithttp":
		return true
	default:
		return false
	}
}

func forceAttemptHTTP2ForNetwork(network string) bool {
	return !isXHTTPNetwork(network)
}

// dialWithIPv4ARecordFallback retries only Mihomo's specific IPv6 version error
// with an IPv4 A record. The HTTP request URL is unchanged, so net/http still
// uses the original hostname for TLS SNI and the HTTP Host header.
func dialWithIPv4ARecordFallback(
	ctx context.Context,
	address string,
	dial func(context.Context, string) (net.Conn, error),
	lookup func(context.Context, string) ([]net.IP, error),
) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	conn, firstErr := dial(ctx, address)
	if firstErr == nil || !strings.Contains(strings.ToLower(firstErr.Error()), "ip version error") || ctx.Err() != nil {
		return conn, firstErr
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || net.ParseIP(host) != nil {
		return nil, firstErr
	}
	addresses, lookupErr := lookup(ctx, host)
	if lookupErr != nil {
		return nil, fmt.Errorf("%w；IPv4 A 记录查询失败：%v", firstErr, lookupErr)
	}
	var fallbackErrors []string
	for _, address := range addresses {
		ipv4 := address.To4()
		if ipv4 == nil {
			continue
		}
		fallbackAddress := net.JoinHostPort(ipv4.String(), port)
		fallbackConn, fallbackErr := dial(ctx, fallbackAddress)
		if fallbackErr == nil {
			return fallbackConn, nil
		}
		fallbackErrors = append(fallbackErrors, fallbackErr.Error())
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if len(fallbackErrors) == 0 {
		return nil, fmt.Errorf("%w；未查询到 IPv4 A 记录", firstErr)
	}
	return nil, fmt.Errorf("%w；IPv4 A 记录回退失败：%s", firstErr, strings.Join(fallbackErrors, "；"))
}

func lookupIPv4ARecords(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip4", host)
}

// CheckChatGPTCloudflareTrace verifies the Cloudflare path used by ProxyIP.
// Unlike Google 204, this request exercises chatgpt.com's Cloudflare edge and
// only requires a valid `loc` value in the trace response.
func CheckChatGPTCloudflareTrace(parent context.Context, client *http.Client) (location, exitIP, colo string, err error) {
	location, exitIP, colo, _, err = CheckChatGPTCloudflareTraceWithDiagnostics(parent, client)
	return location, exitIP, colo, err
}

// CheckChatGPTCloudflareTraceWithDiagnostics tests ChatGPT's Cloudflare trace
// and returns transport/TLS/HTTP diagnostics for troubleshooting.
func CheckChatGPTCloudflareTraceWithDiagnostics(parent context.Context, client *http.Client) (location, exitIP, colo string, diagnostic *HTTPProbeDiagnostic, err error) {
	return checkCloudflareTraceWithDiagnostics(parent, client, "https://chatgpt.com/cdn-cgi/trace")
}

// CheckCloudflareTraceWithDiagnostics tests a specified Cloudflare trace URL.
// Callers should use a fixed, trusted endpoint rather than user-provided URLs.
func CheckCloudflareTraceWithDiagnostics(parent context.Context, client *http.Client, endpoint string) (location, exitIP, colo string, diagnostic *HTTPProbeDiagnostic, err error) {
	return checkCloudflareTraceWithDiagnostics(parent, client, endpoint)
}

func CheckChatGPTCloudflareTraceWithTimeout(parent context.Context, client *http.Client, timeout time.Duration) (location, exitIP, colo string, err error) {
	if client == nil {
		return "", "", "", errors.New("HTTP 客户端为空")
	}
	if parent == nil {
		parent = context.Background()
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	location, exitIP, colo, _, err = CheckChatGPTCloudflareTraceWithDiagnostics(ctx, client)
	return location, exitIP, colo, err
}

func checkCloudflareTraceWithDiagnostics(parent context.Context, client *http.Client, endpoint string) (location, exitIP, colo string, diagnostic *HTTPProbeDiagnostic, err error) {
	if client == nil {
		return "", "", "", nil, errors.New("HTTP 客户端为空")
	}
	if parent == nil {
		parent = context.Background()
	}
	req, err := http.NewRequestWithContext(parent, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", "", nil, err
	}
	if strings.EqualFold(req.URL.Hostname(), "chatgpt.com") {
		setChatGPTTraceHeaders(req)
	} else {
		setCloudflareHeaders(req)
	}
	req.Close = true
	req, diagnostic = newDiagnosticRequest(req)
	started := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		diagnostic.recordError(started, err)
		return "", "", "", diagnostic, fmt.Errorf("Cloudflare Trace 请求失败: %w", err)
	}
	if resp == nil {
		diagnostic.recordError(started, errors.New("无响应"))
		return "", "", "", diagnostic, errors.New("Cloudflare Trace 无响应")
	}
	diagnostic.recordResponse(started, resp)
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", "", "", diagnostic, fmt.Errorf("Cloudflare Trace 返回 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		diagnostic.recordError(started, err)
		return "", "", "", diagnostic, fmt.Errorf("读取 Cloudflare Trace 失败: %w", err)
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
		case "colo":
			colo = value
		}
	}
	location = strings.ToUpper(strings.TrimSpace(location))
	if len(location) != 2 || location[0] < 'A' || location[0] > 'Z' || location[1] < 'A' || location[1] > 'Z' {
		return location, exitIP, colo, diagnostic, fmt.Errorf("Cloudflare Trace 返回无效 loc 字段: %q", location)
	}
	return location, exitIP, colo, diagnostic, nil
}

// AdapterImplementation reports the concrete Mihomo adapter implementation
// type without exposing node credentials or runtime configuration.
func (c *Client) AdapterImplementation() string {
	if c == nil || c.proxy == nil {
		return "unknown"
	}
	return fmt.Sprintf("%T", c.proxy)
}

// ChatGPTHTTPClient returns the regular Mihomo-backed client with a narrowly
// scoped, certificate-verifying Chrome TLS retry for chatgpt.com only.
func (c *Client) ChatGPTHTTPClient() *http.Client {
	if c == nil {
		return nil
	}
	if c.ChatGPTClient != nil {
		return c.ChatGPTClient
	}
	return c.Client
}

// ChatGPTTLSFallbackSummary reports only aggregate retry metadata. It never
// exposes request headers, credentials, cookies, or response bodies.
func (c *Client) ChatGPTTLSFallbackSummary() string {
	if c == nil {
		return "ChatGPT TLS 统计不可用"
	}
	return c.chatGPTTLSFallbackStat.summary()
}

func (c *Client) Close() {
	if c == nil {
		return
	}
	if c.Client != nil {
		c.Client.CloseIdleConnections()
	}
	if c.ChatGPTClient != nil {
		c.ChatGPTClient.CloseIdleConnections()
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

// SetChatGPTNavigationHeaders applies browser-navigation headers to the ChatGPT
// homepage probe. It is exported so the Mihomo scan service and OpenAI fallback
// use the same request shape.
func SetChatGPTNavigationHeaders(req *http.Request) {
	if req == nil {
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Upgrade-Insecure-Requests", "1")
}

func setChatGPTTraceHeaders(req *http.Request) {
	if req == nil {
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/plain,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
}

func setOpenAICookieHeaders(req *http.Request) {
	if req == nil {
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "application/json,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
}

func setOpenAIiOSClientHeaders(req *http.Request) {
	if req == nil {
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 16_6_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/16G29 ChatGPT/3.0")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "com.openai.chatgpt")
	req.Header.Set("Referer", "https://chat.openai.com/")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Origin", "https://chat.openai.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	req.Header.Set("Sec-CH-UA-Mobile", "?1")
}

func setChatGPTSessionHeaders(req *http.Request) {
	if req == nil {
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Referer", "https://chatgpt.com/")
	req.Header.Set("Origin", "https://chatgpt.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Dest", "empty")
}

func setOpenAIAPIHeaders(req *http.Request) {
	if req == nil {
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "application/json")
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

// CheckGoogleGenerate204 is the normal-node liveness probe. The configured
// timeout is applied to proxy dialing; endpoint response time is measured
// separately and only the first successful 204 is used as the liveness RTT.
func CheckGoogleGenerate204(parent context.Context, client *http.Client) error {
	_, err := CheckGoogleGenerate204WithLatency(parent, client)
	return err
}

// CheckGoogleGenerate204WithLatency returns the response time of the first
// endpoint that returns HTTP 204. A failed first endpoint is a fallback signal,
// not part of the successful endpoint's displayed latency.
func CheckGoogleGenerate204WithLatency(parent context.Context, client *http.Client) (time.Duration, error) {
	latency, _, err := CheckGoogleGenerate204WithLatencyAndProtocol(parent, client)
	return latency, err
}

// CheckGoogleGenerate204WithLatencyAndProtocol is the diagnostic variant used
// for XHTTP. It reports the negotiated HTTP version / ALPN so nested HTTP/2
// problems can be distinguished from proxy dialing, TLS and endpoint failures.
func CheckGoogleGenerate204WithLatencyAndProtocol(parent context.Context, client *http.Client) (time.Duration, string, error) {
	latency, protocol, _, err := CheckGoogleGenerate204WithDiagnostics(parent, client)
	return latency, protocol, err
}

// CheckGoogleGenerate204WithDiagnostics performs the normal-node liveness
// check and returns a per-endpoint trace. A successful HTTP 204 is the only
// success criterion; diagnostics never change the verdict.
func CheckGoogleGenerate204WithDiagnostics(parent context.Context, client *http.Client) (time.Duration, string, []HTTPProbeDiagnostic, error) {
	if client == nil {
		return 0, "", nil, errors.New("HTTP 客户端为空")
	}
	if parent == nil {
		parent = context.Background()
	}
	var diagnostics []HTTPProbeDiagnostic
	var requestErrors []string
	for _, endpoint := range []string{
		"https://gstatic.com/generate_204",
		"https://www.google.com/generate_204",
	} {
		req, err := http.NewRequestWithContext(parent, http.MethodHead, endpoint, nil)
		if err != nil {
			return 0, "", diagnostics, fmt.Errorf("创建 Google 204 测活请求失败: %w", err)
		}
		setBrowserHeaders(req)
		req.Close = true
		req, diagnostic := newDiagnosticRequest(req)
		probeClient := &http.Client{
			Transport: client.Transport,
			Timeout:   client.Timeout,
			Jar:       client.Jar,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		started := time.Now()
		resp, err := probeClient.Do(req)
		if err != nil {
			diagnostic.recordError(started, err)
			diagnostics = append(diagnostics, diagnostic.Snapshot())
			requestErrors = append(requestErrors, fmt.Sprintf("%s: %v", req.URL.Host, err))
			// A resolver/route-specific failure on gstatic must not prevent the
			// independent Google endpoint from proving the node is usable.
			continue
		}
		if resp == nil {
			diagnostic.recordError(started, errors.New("无响应"))
			diagnostics = append(diagnostics, diagnostic.Snapshot())
			requestErrors = append(requestErrors, fmt.Sprintf("%s 测活无响应", req.URL.Host))
			continue
		}
		diagnostic.recordResponse(started, resp)
		protocol := describeHTTPResponseProtocol(resp)
		statusCode := resp.StatusCode
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		diagnostics = append(diagnostics, diagnostic.Snapshot())
		if statusCode != http.StatusNoContent {
			requestErrors = append(requestErrors, fmt.Sprintf("%s/generate_204 返回 HTTP %d（%s）", req.URL.Host, statusCode, protocol))
			continue
		}
		return time.Since(started), protocol, diagnostics, nil
	}
	if len(requestErrors) > 0 {
		return 0, "", diagnostics, fmt.Errorf("Google 204 测活请求失败：%s", strings.Join(requestErrors, "；"))
	}
	return 0, "", diagnostics, errors.New("Google 204 测活失败")
}

func describeHTTPResponseProtocol(resp *http.Response) string {
	if resp == nil {
		return "未知协议"
	}
	protocol := strings.TrimSpace(resp.Proto)
	if protocol == "" {
		protocol = "HTTP 协议未知"
	}
	if resp.TLS != nil && strings.TrimSpace(resp.TLS.NegotiatedProtocol) != "" {
		protocol += " / ALPN=" + strings.TrimSpace(resp.TLS.NegotiatedProtocol)
	}
	return protocol
}

func CheckGoogleGenerate204WithTimeout(parent context.Context, client *http.Client, timeout time.Duration) error {
	if parent == nil {
		parent = context.Background()
	}
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	_, err := CheckGoogleGenerate204WithLatency(ctx, client)
	return err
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
	ok, _, err := CheckOpenAICookiesWithDiagnostics(client)
	return ok, err
}

// CheckOpenAICookiesWithDiagnostics returns a short, credential-free summary
// suitable for troubleshooting why the regional cookie signal did not pass.
func CheckOpenAICookiesWithDiagnostics(client *http.Client) (bool, string, error) {
	if client == nil {
		return false, "HTTP client 为空", errors.New("OpenAI Cookie HTTP client 为空")
	}
	req, err := http.NewRequest(http.MethodGet, "https://api.openai.com/compliance/cookie_requirements", nil)
	if err != nil {
		return false, "请求创建失败", err
	}
	setOpenAICookieHeaders(req)
	resp, body, err := doRequestLimited(client, req, 64<<10)
	if err != nil {
		return false, "请求 / TLS 失败", err
	}
	lower := strings.ToLower(string(body))
	unsupported := strings.Contains(lower, "unsupported_country")
	detail := fmt.Sprintf("HTTP %d，响应 %d bytes，unsupported_country=%t", resp.StatusCode, len(body), unsupported)
	if unsupported {
		return false, detail + "，地区限制标记", nil
	}
	if resp.StatusCode == http.StatusUnavailableForLegalReasons || resp.StatusCode == http.StatusForbidden {
		return false, detail + "，服务端拒绝", nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, detail, fmt.Errorf("OpenAI cookie_requirements 返回 HTTP %d", resp.StatusCode)
	}
	if len(body) == 0 {
		return false, detail + "，空响应", errors.New("OpenAI cookie_requirements 返回空响应")
	}
	return true, detail + "，未发现地区限制标记", nil
}

var cookieConsentRequiredFalse = regexp.MustCompile(`(?i)["']cookie_consent_required["']\s*:\s*false`)

func CheckOpenAIClient(client *http.Client) (bool, error) {
	ok, _, err := CheckOpenAIClientWithDiagnostics(client)
	return ok, err
}

// CheckOpenAIClientWithDiagnostics reports the iOS endpoint's response markers
// and any homepage fallback result without logging response bodies or tokens.
func CheckOpenAIClientWithDiagnostics(client *http.Client) (bool, string, error) {
	if client == nil {
		return false, "HTTP client 为空", errors.New("OpenAI 客户端为空")
	}
	req, err := http.NewRequest(http.MethodGet, "https://ios.chat.openai.com/", nil)
	if err != nil {
		return false, "请求创建失败", err
	}
	setOpenAIiOSClientHeaders(req)
	resp, body, err := doRequestLimited(client, req, 64<<10)
	if err != nil {
		return false, "请求 / TLS 失败", err
	}
	var rootPayload struct {
		CFDetails string `json:"cf_details"`
		Type      string `json:"type"`
	}
	_ = json.Unmarshal(body, &rootPayload)
	details := strings.ToLower(strings.TrimSpace(rootPayload.CFDetails))
	rootMarkerOK := strings.EqualFold(strings.TrimSpace(rootPayload.Type), "dc") &&
		strings.Contains(details, "request is not allowed. please try again later.")
	lower := strings.ToLower(string(body))
	unsupported := strings.Contains(lower, "unsupported_country") ||
		strings.Contains(lower, "you may be connected to a disallowed isp") ||
		strings.Contains(lower, "sorry, you have been blocked")
	detail := fmt.Sprintf("HTTP %d，响应 %d bytes，type=%q，DC 正向标记=%t，地区限制标记=%t",
		resp.StatusCode, len(body), strings.TrimSpace(rootPayload.Type), rootMarkerOK, unsupported)
	if rootMarkerOK {
		return true, detail + "，客户端入口正向", nil
	}
	if unsupported {
		return false, detail + "，命中地区 / ISP 限制标记", nil
	}
	if resp.StatusCode == http.StatusUnavailableForLegalReasons {
		return false, detail + "，HTTP 451 地区限制", nil
	}
	if resp.StatusCode == http.StatusForbidden {
		homeOK, homeDetail, homeErr := CheckChatGPTHomepageWithDiagnostics(client)
		fallbackDetail := detail + "；403 首页回退：" + homeDetail
		if homeErr != nil {
			return false, fallbackDetail, homeErr
		}
		return homeOK, fallbackDetail, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, detail, fmt.Errorf("OpenAI iOS endpoint 返回 HTTP %d", resp.StatusCode)
	}
	return false, detail + "，未识别到预期客户端正向标记", fmt.Errorf("OpenAI iOS endpoint 返回无法识别的响应（HTTP %d）", resp.StatusCode)
}

func probeChatGPTHome(client *http.Client) (bool, error) {
	ok, _, err := CheckChatGPTHomepageWithDiagnostics(client)
	return ok, err
}

// CheckChatGPTHomepage verifies the browser-facing ChatGPT homepage. A positive
// result is an independent web-access signal; it does not imply a logged-in
// session or full client/API availability.
func CheckChatGPTHomepage(client *http.Client) (bool, error) {
	ok, _, err := CheckChatGPTHomepageWithDiagnostics(client)
	return ok, err
}

// CheckChatGPTHomepageWithDiagnostics reports only response metadata and the
// specific page markers used by the web-availability verdict.
func CheckChatGPTHomepageWithDiagnostics(client *http.Client) (bool, string, error) {
	if client == nil {
		return false, "HTTP client 为空", errors.New("ChatGPT 首页 HTTP client 为空")
	}
	req, err := http.NewRequest(http.MethodGet, "https://chatgpt.com/", nil)
	if err != nil {
		return false, "请求创建失败", err
	}
	SetChatGPTNavigationHeaders(req)
	resp, body, err := doRequestLimited(client, req, 256<<10)
	if err != nil {
		return false, "请求 / TLS 失败", err
	}
	contentType := strings.TrimSpace(resp.Header.Get("Content-Type"))
	cfMitigated := strings.TrimSpace(resp.Header.Get("Cf-Mitigated"))
	marker := cookieConsentRequiredFalse.Match(body)
	lower := strings.ToLower(string(body))
	unsupported := strings.Contains(lower, "unsupported_country") || strings.Contains(lower, "not available in your country") || strings.Contains(lower, "disallowed isp")
	detail := fmt.Sprintf("HTTP %d，Content-Type=%q，响应 %d bytes，cookie_consent_required=false=%t，Cf-Mitigated=%q，地区限制标记=%t",
		resp.StatusCode, contentType, len(body), marker, cfMitigated, unsupported)
	if strings.EqualFold(cfMitigated, "challenge") {
		return false, detail + "，Cloudflare challenge", errors.New("ChatGPT 首页触发 Cloudflare 人机验证")
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnavailableForLegalReasons {
		return false, detail + "，访问被拒绝", fmt.Errorf("ChatGPT 首页访问被拒绝（HTTP %d）", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, detail, fmt.Errorf("ChatGPT 首页返回 HTTP %d", resp.StatusCode)
	}
	if unsupported {
		return false, detail + "，页面包含地区 / 网络限制标记", errors.New("ChatGPT 首页返回地区 / 网络限制标记")
	}
	if !marker {
		return false, detail + "，未命中网页可用标记", errors.New("ChatGPT 首页未返回预期的网页可用标记")
	}
	return true, detail + "，网页可用标记通过", nil
}

func CheckChatGPTSession(client *http.Client) (bool, error) {
	ok, _, err := CheckChatGPTSessionWithDiagnostics(client)
	return ok, err
}

func CheckChatGPTSessionWithDiagnostics(client *http.Client) (bool, string, error) {
	if client == nil {
		return false, "HTTP client 为空", errors.New("ChatGPT 会话 HTTP client 为空")
	}
	req, err := http.NewRequest(http.MethodGet, "https://chatgpt.com/api/auth/session", nil)
	if err != nil {
		return false, "请求创建失败", err
	}
	setChatGPTSessionHeaders(req)
	resp, body, err := doRequestLimited(client, req, 128<<10)
	if err != nil {
		return false, "请求 / TLS 失败", err
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Sprintf("HTTP %d，非 200", resp.StatusCode), fmt.Errorf("ChatGPT 会话接口返回 HTTP %d", resp.StatusCode)
	}
	var session map[string]any
	if err := json.Unmarshal(body, &session); err != nil {
		return false, fmt.Sprintf("HTTP 200，JSON 解析失败（%d bytes）", len(body)), fmt.Errorf("ChatGPT 会话响应无法解析: %w", err)
	}
	user, exists := session["user"]
	if exists && user != nil && user != false {
		return true, "HTTP 200，检测到 user 会话对象", nil
	}
	return false, "HTTP 200，user 为空或不存在（未登录 / 无会话 Cookie）", nil
}

func CheckOpenAIAPI(client *http.Client) (bool, error) {
	ok, _, err := CheckOpenAIAPIWithDiagnostics(client)
	return ok, err
}

func CheckOpenAIAPIWithDiagnostics(client *http.Client) (bool, string, error) {
	if client == nil {
		return false, "HTTP client 为空", errors.New("OpenAI API HTTP client 为空")
	}
	req, err := http.NewRequest(http.MethodGet, "https://api.openai.com/v1/models", nil)
	if err != nil {
		return false, "请求创建失败", err
	}
	setOpenAIAPIHeaders(req)
	resp, _, err := doRequestLimited(client, req, 32<<10)
	if err != nil {
		return false, "请求 / TLS 失败", err
	}
	detail := fmt.Sprintf("HTTP %d", resp.StatusCode)
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusUnauthorized {
		return true, detail + "，API 端点可达（未验证 Key）", nil
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnavailableForLegalReasons {
		return false, detail + "，API 端点拒绝访问", nil
	}
	return false, detail, fmt.Errorf("OpenAI API 返回 HTTP %d", resp.StatusCode)
}

var (
	reYoutubeRegion      = regexp.MustCompile(`"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"`)
	reYoutubeCountry     = regexp.MustCompile(`(?i)"countryCode"\s*:\s*"([A-Z]{2})"`)
	reYoutubeGLShort     = regexp.MustCompile(`(?i)"gl"\s*:\s*"([A-Z]{2})"`)
	reYoutubeCountryHTML = regexp.MustCompile(`(?i)id=["']country-code["'][^>]*>\s*([A-Z]{2})\s*<`)
	reYoutubeGLCN        = regexp.MustCompile(`(?i)"gl"\s*:\s*"CN"`)
	netflixUnavailableRE = regexp.MustCompile(`(?i)oh no!|this title (?:currently )?(?:isn['’]t|is not) available to watch in your country`)
)

var youtubeCNSignals = []*regexp.Regexp{
	regexp.MustCompile(`(?i)www\.google\.cn`),
	reYoutubeGLCN,
	regexp.MustCompile(`(?i)youtube\.com/unsupported_browser`),
}

type YouTubeResult struct {
	Region           string
	Premium          bool
	Unsupported      bool
	CNMarked         bool
	NeedPolicyLookup bool
}

// CheckYoutube 保留简化接口；⁻表示 YouTube 可访问但 Premium 未确认或不可用。
func CheckYoutube(client *http.Client) (string, error) {
	result, err := CheckYoutubeDetailed(client)
	if err != nil {
		return "", err
	}
	if result.CNMarked {
		return "CNˣ", nil
	}
	if result.Unsupported {
		if result.Region == "" {
			return "⁻", nil
		}
		return result.Region + "⁻", nil
	}
	if result.Premium && len(result.Region) == 2 {
		return result.Region, nil
	}
	return "", nil
}

// CheckYoutubeDetailed 将页面地区识别与 Premium 能力标记分开，避免仅凭国家码就认定 Premium 可用。
func CheckYoutubeDetailed(client *http.Client) (YouTubeResult, error) {
	var result YouTubeResult
	if client == nil {
		return result, errors.New("YouTube HTTP client 为空")
	}
	localClient := *client
	cnRedirect := false
	previousRedirect := localClient.CheckRedirect
	localClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if isYouTubeCNRedirect(req.URL) {
			cnRedirect = true
			return http.ErrUseLastResponse
		}
		if previousRedirect != nil {
			return previousRedirect(req, via)
		}
		if len(via) >= 10 {
			return errors.New("YouTube 重定向超过 10 次")
		}
		return nil
	}

	req, err := http.NewRequest(http.MethodGet, "https://www.youtube.com/premium?hl=en", nil)
	if err != nil {
		return result, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")

	resp, err := localClient.Do(req)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()

	isRedirect := resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusFound
	if cnRedirect || (isRedirect && isYouTubeCNRedirectLocation(resp.Header.Get("Location"))) {
		result.Region = "CN"
		result.Unsupported = true
		result.CNMarked = true
		return result, nil
	}
	finalHost := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalHost = strings.ToLower(resp.Request.URL.Hostname())
	}
	if finalHost == "google.cn" || strings.HasSuffix(finalHost, ".google.cn") {
		result.Region = "CN"
		result.Unsupported = true
		result.CNMarked = true
		return result, nil
	}
	if finalHost != "youtube.com" && finalHost != "www.youtube.com" && finalHost != "m.youtube.com" {
		return result, fmt.Errorf("YouTube 跳转到了非预期域名 %q", finalHost)
	}
	if resp.StatusCode == http.StatusUnavailableForLegalReasons {
		result.Unsupported = true
		return result, nil
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return result, fmt.Errorf("YouTube Premium 返回 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return result, err
	}
	lowerBody := bytes.ToLower(body)
	for _, pattern := range []*regexp.Regexp{reYoutubeRegion, reYoutubeCountry, reYoutubeGLShort, reYoutubeCountryHTML} {
		if match := pattern.FindSubmatch(body); len(match) > 1 {
			result.Region = strings.ToUpper(string(match[1]))
			break
		}
	}
	result.Premium = bytes.Contains(lowerBody, []byte("ad-free")) || bytes.Contains(lowerBody, []byte("spunlimited"))
	explicitPremiumUnavailable := bytes.Contains(lowerBody, []byte("premium is not available in your country")) ||
		bytes.Contains(lowerBody, []byte("premium is not available in your region"))
	hasPageEvidence := result.Region != "" || bytes.Contains(lowerBody, []byte("ytcfg.set(")) ||
		bytes.Contains(lowerBody, []byte("ytinitialdata")) || explicitPremiumUnavailable
	if result.Region == "CN" || explicitPremiumUnavailable || (!result.Premium && hasPageEvidence) {
		result.Unsupported = true
	}
	needsRegionFallback := result.Unsupported || (result.Premium && result.Region == "")
	if needsRegionFallback && hasYouTubeCNSignal(body) {
		result.Region = "CN"
		result.Unsupported = true
		result.CNMarked = true
	}
	result.NeedPolicyLookup = needsRegionFallback && !result.CNMarked
	return result, nil
}

func hasYouTubeCNSignal(body []byte) bool {
	for _, signal := range youtubeCNSignals {
		if signal.Match(body) {
			return true
		}
	}
	return false
}

func isYouTubeCNRedirect(target *url.URL) bool {
	if target == nil {
		return false
	}
	host := strings.ToLower(target.Hostname())
	path := strings.ToLower(target.EscapedPath())
	return host == "google.cn" || strings.HasSuffix(host, ".google.cn") || strings.Contains(path, "/sorry/") ||
		((host == "youtube.com" || host == "www.youtube.com") && strings.Contains(path, "/unsupported_browser"))
}

func isYouTubeCNRedirectLocation(location string) bool {
	if strings.TrimSpace(location) == "" {
		return false
	}
	target, err := url.Parse(location)
	if err == nil && isYouTubeCNRedirect(target) {
		return true
	}
	lower := strings.ToLower(location)
	return strings.Contains(lower, "google.cn") || strings.Contains(lower, "/sorry/") ||
		strings.Contains(lower, "youtube.com/unsupported_browser") || strings.TrimSpace(lower) == "/unsupported_browser"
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
	available, _, status, err := CheckNetflixDetailed(client)
	return available, status, err
}

// CheckNetflixDetailed returns the title-page region when Netflix redirects to
// a localized title URL. A generic 403 is an error, not a regional verdict.
func CheckNetflixDetailed(client *http.Client) (bool, string, int, error) {
	const titleID = "81280792"
	const titleName = "LEGO Ninjago"
	req, err := http.NewRequest(http.MethodGet, "https://www.netflix.com/title/"+titleID, nil)
	if err != nil {
		return false, "", 0, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := client.Do(req)
	if err != nil {
		return false, "", 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil {
		return false, "", resp.StatusCode, err
	}
	if netflixUnavailableRE.Match(body) {
		return false, "", resp.StatusCode, nil
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return false, "", resp.StatusCode, fmt.Errorf("Netflix title %s 返回 HTTP %d", titleID, resp.StatusCode)
	}
	if resp.Request == nil || resp.Request.URL == nil {
		return false, "", resp.StatusCode, fmt.Errorf("Netflix title %s 响应缺少最终 URL", titleID)
	}
	finalURL := resp.Request.URL
	finalHost := strings.ToLower(finalURL.Hostname())
	if (finalHost != "netflix.com" && !strings.HasSuffix(finalHost, ".netflix.com")) || !strings.Contains(finalURL.Path, "/title/"+titleID) {
		return false, "", resp.StatusCode, fmt.Errorf("Netflix title %s 已跳转到非目标影片页", titleID)
	}
	if !bytes.Contains(bytes.ToLower(body), []byte(strings.ToLower(titleName))) {
		return false, "", resp.StatusCode, fmt.Errorf("Netflix title %s 响应不是可识别的影片页面", titleID)
	}
	return true, netflixRegionFromURL(finalURL), resp.StatusCode, nil
}

func netflixRegionFromURL(finalURL *url.URL) string {
	if finalURL == nil {
		return ""
	}
	segments := strings.Split(strings.Trim(finalURL.Path, "/"), "/")
	for i := 1; i < len(segments); i++ {
		if segments[i] != "title" {
			continue
		}
		candidate := strings.ToUpper(strings.SplitN(segments[i-1], "-", 2)[0])
		if len(candidate) == 2 && candidate[0] >= 'A' && candidate[0] <= 'Z' && candidate[1] >= 'A' && candidate[1] <= 'Z' {
			return candidate
		}
	}
	return ""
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
}

var defaultDisneyEndpoints = disneyEndpoints{
	Devices: "https://disney.api.edge.bamgrid.com/devices",
	Token:   "https://disney.api.edge.bamgrid.com/token",
	GraphQL: "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql",
}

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

// checkDisneyDetailed 与用户提供的最终检测逻辑保持一致：匿名设备认证 → token → GraphQL。
// 只有 HTTP 451 或明确的地区拒绝标记才判定 IP 被地区策略拒绝；普通 403 是检测错误。
func checkDisneyDetailed(client *http.Client, endpoints disneyEndpoints) (DisneyStatus, error) {
	result := DisneyStatus{}
	if client == nil {
		return result, errors.New("Disney+ HTTP client 为空")
	}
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
		client, http.MethodPost, endpoints.Token, strings.NewReader(form.Encode()),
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
		RefreshToken     string `json:"refresh_token"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &token); err != nil {
		return result, fmt.Errorf("Disney+ token 响应解析失败：%w", err)
	}
	if strings.EqualFold(strings.TrimSpace(token.ErrorDescription), "forbidden-location") {
		return disneyBannedStatus(result, status), nil
	}
	if token.RefreshToken == "" {
		return result, errors.New("Disney+ token API 未返回 refresh_token")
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
		client, http.MethodPost, endpoints.GraphQL, bytes.NewReader(graphqlBody),
		"application/json", "application/json", true, 64<<10,
	)
	if disneyIsBanned(status, body) {
		return disneyBannedStatus(result, status), nil
	}
	if err != nil {
		return result, fmt.Errorf("Disney+ GraphQL 阶段：%w", err)
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return result, fmt.Errorf("Disney+ GraphQL API 返回 HTTP %d", status)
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
		return result, fmt.Errorf("Disney+ GraphQL 响应解析失败：%w", err)
	}
	session := graph.Extensions.SDK.Session
	region := strings.ToUpper(strings.TrimSpace(session.Location.CountryCode))
	if len(region) != 2 || session.InSupportedLocation == nil {
		return result, errors.New("Disney+ GraphQL 响应缺少地区支持信息")
	}
	result.Region = region
	result.Determined = true
	// Disney+ 对 JP 的 inSupportedLocation 标记存在特殊情况。
	if region == "JP" {
		result.Supported = true
		result.Reason = "日本地区按实际可用规则判定为支持"
		return result, nil
	}
	result.Supported = *session.InSupportedLocation
	if result.Supported {
		result.Reason = fmt.Sprintf("inSupportedLocation=true · %s", region)
	} else {
		result.Reason = fmt.Sprintf("inSupportedLocation=false · %s", region)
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
	if status == http.StatusUnavailableForLegalReasons {
		return true
	}
	text := strings.ToLower(string(body))
	for _, marker := range []string{
		"forbidden-location", "unsupported_country", "not available in your country", "not available in your region",
	} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

func disneyBannedStatus(result DisneyStatus, status int) DisneyStatus {
	result.Determined = true
	result.Banned = true
	if status == http.StatusUnavailableForLegalReasons {
		result.Reason = "HTTP 451 · 地区不可用"
	} else {
		result.Reason = "命中地区拒绝标记 · forbidden-location / unsupported_country"
	}
	return result
}

type GeminiAccess uint8

const (
	GeminiAccessNormal GeminiAccess = iota
	GeminiAccessBlocked
	GeminiAccessSuspect
	GeminiAccessRegionOnly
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
	if client == nil {
		return GeminiStatus{}, errors.New("Gemini HTTP client 为空")
	}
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
	status := GeminiStatus{Region: alpha2, IsEU: geminiEUMembers[alpha2], Access: GeminiAccessRegionOnly}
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
	case GeminiAccessRegionOnly:
		return region + " · 地区兜底"
	default:
		return region + " · 地区支持"
	}
}

var (
	rePoliciesCountryCode = regexp.MustCompile(`"Vcenbf"\s*:\s*"([A-Z]{2})"`)
	rePoliciesCountry     = regexp.MustCompile(`\d,\d,200,"([A-Z]{3})"`)
)

// GetGoogleCountry 查询匿名 Google 政策页地区；禁用 Cookie Jar，避免账号地区污染出口判断。
func GetGoogleCountry(client *http.Client) (string, error) {
	if client == nil {
		return "", errors.New("Google country HTTP client 为空")
	}
	anonymousClient := *client
	anonymousClient.Jar = nil
	resp, body, err := doLimited(&anonymousClient, http.MethodGet, "https://policies.google.com/terms?hl=en-US", 512<<10)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("Google policies 返回 HTTP %d", resp.StatusCode)
	}
	return parseGoogleCountryVersion(body)
}

func parseGoogleCountryVersion(body []byte) (string, error) {
	if match := rePoliciesCountryCode.FindSubmatch(body); len(match) > 1 {
		return string(match[1]), nil
	}
	if match := rePoliciesCountry.FindSubmatch(body); len(match) > 1 {
		if country := geminiCountryCodes[string(match[1])]; country != "" {
			return country, nil
		}
	}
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
	if client == nil {
		return "", errors.New("TikTok HTTP client 为空")
	}
	req, err := http.NewRequest(http.MethodGet, "https://www.tiktok.com/", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	bodyLimit := int64(128 * 1024)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		bodyLimit = 16 * 1024
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, bodyLimit))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if resp.StatusCode == http.StatusUnavailableForLegalReasons {
			return "", nil
		}
		if resp.StatusCode == http.StatusForbidden {
			return "", errors.New("TikTok 首页返回 HTTP 403，但没有地区判定标记")
		}
		return "", fmt.Errorf("TikTok 首页返回 HTTP %d", resp.StatusCode)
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
