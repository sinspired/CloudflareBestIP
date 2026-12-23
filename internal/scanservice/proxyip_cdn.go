// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/edgetunnel"
)

const (
	proxyIPCDNConcurrency = defaultProxyIPLocalConcurrency
	proxyIPCDNTimeout     = 10 * time.Second
	proxyIPCDNTraceURL    = "https://speed.cloudflare.com/cdn-cgi/trace"
	proxyIPCDNUserAgent   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

type proxyIPCloudflareTrace struct {
	ExitIP       string
	Country      string
	Colo         string
	StatusCode   int
	ConnectTime  time.Duration
	TLSHandshake time.Duration
	HTTPTime     time.Duration
}

// checkProxyIPCDN remains the optional post-scan CDN reachability check. The
// local-first ProxyIP path uses the same primitive as its first-stage probe.
func (s *ScanService) checkProxyIPCDN(ctx context.Context, results []edgetunnel.ProxyCheckResult) (checked, reachable int) {
	indices := make([]int, 0, len(results))
	for index := range results {
		if _, _, ok := proxyIPCDNAddress(results[index].Candidate); ok {
			indices = append(indices, index)
		}
	}
	if len(indices) == 0 {
		return 0, 0
	}

	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[本机 CDN 检测] 正在对 %d 个候选执行 Cloudflare Trace 轻量验证（最多 %d 路并发，不测速）…", len(indices), proxyIPCDNConcurrency)})
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(proxyIPCDNConcurrency, len(indices)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if ctx.Err() != nil {
					continue
				}
				trace, err := probeProxyIPCloudflareTrace(ctx, results[index].Candidate, proxyIPCDNTimeout)
				if ctx.Err() != nil {
					continue
				}
				results[index].CloudflareCDNChecked = true
				if err == nil {
					results[index].CloudflareCDNOK = true
					results[index].CloudflareCDNColo = trace.Colo
				}
			}
		}()
	}
feed:
	for _, index := range indices {
		select {
		case <-ctx.Done():
			break feed
		case jobs <- index:
		}
	}
	close(jobs)
	wg.Wait()
	for _, index := range indices {
		result := &results[index]
		if !result.CloudflareCDNChecked {
			continue
		}
		checked++
		if result.CloudflareCDNOK {
			reachable++
		}
	}
	if checked > 0 {
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[本机 CDN 检测完成] 可达 %d/%d 个候选；此结果独立于远程 ProxyIP 检测。", reachable, checked)})
	}
	return checked, reachable
}

func proxyIPCDNAddress(candidate string) (string, string, bool) {
	candidate = strings.TrimSpace(strings.SplitN(candidate, "#", 2)[0])
	if candidate == "" {
		return "", "", false
	}
	host, portText, err := net.SplitHostPort(candidate)
	if err != nil {
		if addr, parseErr := netip.ParseAddr(strings.Trim(candidate, "[]")); parseErr == nil {
			return addr.Unmap().String(), "443", true
		}
		return "", "", false
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return "", "", false
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", "", false
	}
	return addr.Unmap().String(), strconv.Itoa(port), true
}

// probeProxyIPCloudflareTrace forces the TCP connection to the candidate IP
// while keeping speed.cloudflare.com as both TLS SNI and HTTP Host. It is a
// genuine direct candidate probe and deliberately bypasses system HTTP proxies.
func probeProxyIPCloudflareTrace(ctx context.Context, candidate string, timeout time.Duration) (proxyIPCloudflareTrace, error) {
	trace := proxyIPCloudflareTrace{}
	host, port, ok := proxyIPCDNAddress(candidate)
	if !ok {
		return trace, fmt.Errorf("候选不是有效的 IP:端口")
	}
	if timeout <= 0 {
		timeout = proxyIPCDNTimeout
	}
	endpoint := net.JoinHostPort(host, port)
	var timingMu sync.Mutex
	var tlsStarted, requestStarted time.Time
	var connectErr, tlsErr error
	tlsFinished := false
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			started := time.Now()
			conn, err := (&net.Dialer{Timeout: timeout, KeepAlive: 0}).DialContext(ctx, network, endpoint)
			timingMu.Lock()
			trace.ConnectTime = time.Since(started)
			connectErr = err
			timingMu.Unlock()
			return conn, err
		},
		TLSClientConfig:       &tls.Config{ServerName: "speed.cloudflare.com", MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	defer transport.CloseIdleConnections()

	requestCtx, cancel := context.WithTimeout(ctx, 3*timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, proxyIPCDNTraceURL, nil)
	if err != nil {
		return trace, err
	}
	request.Header.Set("User-Agent", proxyIPCDNUserAgent)
	request.Header.Set("Accept", "text/plain, */*")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("Cache-Control", "no-cache")
	request.Close = true

	clientTrace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() {
			timingMu.Lock()
			tlsStarted = time.Now()
			timingMu.Unlock()
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			timingMu.Lock()
			if !tlsStarted.IsZero() {
				trace.TLSHandshake = time.Since(tlsStarted)
			}
			tlsFinished = true
			tlsErr = err
			timingMu.Unlock()
		},
		WroteRequest: func(httptrace.WroteRequestInfo) {
			timingMu.Lock()
			requestStarted = time.Now()
			timingMu.Unlock()
		},
	}
	request = request.WithContext(httptrace.WithClientTrace(request.Context(), clientTrace))
	client := &http.Client{Transport: transport, Timeout: 3 * timeout, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(request)
	if err != nil {
		timingMu.Lock()
		connectionError, handshakeError, handshakeFinished, requestStart := connectErr, tlsErr, tlsFinished, requestStarted
		connectTime, tlsTime := trace.ConnectTime, trace.TLSHandshake
		timingMu.Unlock()
		trace.ConnectTime, trace.TLSHandshake = connectTime, tlsTime
		if !requestStart.IsZero() {
			trace.HTTPTime = time.Since(requestStart)
		}
		switch {
		case connectionError != nil:
			return trace, fmt.Errorf("Cloudflare Trace TCP 连接失败：%w", err)
		case handshakeError != nil || !handshakeFinished:
			return trace, fmt.Errorf("Cloudflare Trace TLS 握手失败：%w", err)
		default:
			return trace, fmt.Errorf("Cloudflare Trace HTTP 请求失败：%w", err)
		}
	}
	defer resp.Body.Close()
	trace.StatusCode = resp.StatusCode
	bodyStarted := time.Now()
	timingMu.Lock()
	requestStart := requestStarted
	connectTime, tlsTime := trace.ConnectTime, trace.TLSHandshake
	timingMu.Unlock()
	trace.ConnectTime, trace.TLSHandshake = connectTime, tlsTime
	if !requestStart.IsZero() {
		trace.HTTPTime = time.Since(requestStart)
	} else {
		trace.HTTPTime = time.Since(bodyStarted)
	}
	if resp.StatusCode != http.StatusOK {
		return trace, fmt.Errorf("Cloudflare Trace HTTP 状态异常：%d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if !requestStart.IsZero() {
		trace.HTTPTime = time.Since(requestStart)
	} else {
		trace.HTTPTime = time.Since(bodyStarted)
	}
	if err != nil {
		return trace, fmt.Errorf("Cloudflare Trace HTTP 读取失败：%w", err)
	}
	parsed, err := parseProxyIPCloudflareTrace(body)
	if err != nil {
		return trace, fmt.Errorf("Cloudflare Trace 响应解析失败：%w", err)
	}
	parsed.StatusCode = trace.StatusCode
	parsed.ConnectTime = trace.ConnectTime
	parsed.TLSHandshake = trace.TLSHandshake
	parsed.HTTPTime = trace.HTTPTime
	return parsed, nil
}

func parseProxyIPCloudflareTrace(body []byte) (proxyIPCloudflareTrace, error) {
	values := make(map[string]string, 12)
	for _, line := range strings.Split(string(body), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			values[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	if !strings.HasPrefix(values["uag"], "Mozilla/5.0") {
		return proxyIPCloudflareTrace{}, fmt.Errorf("Cloudflare Trace 响应缺少有效的 uag 标记")
	}
	addr, err := netip.ParseAddr(values["ip"])
	if err != nil || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return proxyIPCloudflareTrace{}, fmt.Errorf("Cloudflare Trace 响应缺少有效的公网 ip")
	}
	colo := strings.ToUpper(values["colo"])
	if len(colo) != 3 {
		return proxyIPCloudflareTrace{}, fmt.Errorf("Cloudflare Trace 响应缺少有效的 colo")
	}
	for _, ch := range colo {
		if ch < 'A' || ch > 'Z' {
			return proxyIPCloudflareTrace{}, fmt.Errorf("Cloudflare Trace 响应缺少有效的 colo")
		}
	}
	return proxyIPCloudflareTrace{ExitIP: addr.String(), Country: strings.ToUpper(values["loc"]), Colo: colo}, nil
}

// fetchProxyIPCloudflareTrace is retained for focused transport tests.
func fetchProxyIPCloudflareTrace(parent context.Context, transport *http.Transport) (string, error) {
	ctx, cancel := context.WithTimeout(parent, proxyIPCDNTimeout)
	defer cancel()
	client := &http.Client{
		Transport: transport,
		Timeout:   proxyIPCDNTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, proxyIPCDNTraceURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", proxyIPCDNUserAgent)
	req.Header.Set("Accept", "text/plain, */*")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("Cloudflare Trace 请求失败：%w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("Cloudflare Trace 返回 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return "", fmt.Errorf("读取 Cloudflare Trace 失败：%w", err)
	}
	trace, err := parseProxyIPCloudflareTrace(body)
	if err != nil {
		return "", err
	}
	return trace.Colo, nil
}

func proxyIPTraceColo(body []byte) string {
	trace, err := parseProxyIPCloudflareTrace(body)
	if err != nil {
		return ""
	}
	return trace.Colo
}
