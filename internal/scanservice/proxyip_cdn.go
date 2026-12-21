package scanservice

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/edgetunnel"
)

const (
	proxyIPCDNConcurrency = 48
	proxyIPCDNTimeout     = 2500 * time.Millisecond
	proxyIPCDNTraceURL    = "https://speed.cloudflare.com/cdn-cgi/trace"
	proxyIPCDNUserAgent   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

// checkProxyIPCDN verifies each candidate independently from the local device.
// Proxy:nil intentionally bypasses Go HTTP proxy settings, but cannot bypass an
// OS-level Android VPN/TUN route; the mobile UI warns when such a route is likely.
// It reuses the CDN scanner's speed.cloudflare.com Trace endpoint and SNI,
// but skips repeated TCP sampling, latency thresholds, and download testing.
// This result is informational and must not replace the remote ProxyIP verdict.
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
				colo, err := probeProxyIPCloudflareCDN(ctx, results[index].Candidate)
				if ctx.Err() != nil {
					continue
				}
				results[index].CloudflareCDNChecked = true
				if err == nil {
					results[index].CloudflareCDNOK = true
					results[index].CloudflareCDNColo = colo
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
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[本机 CDN 检测完成] 可达 %d/%d 个候选；此结果独立于远程 ProxyIP 检测，不参与其有效/无效判定。", reachable, checked)})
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

func probeProxyIPCloudflareCDN(ctx context.Context, candidate string) (string, error) {
	host, port, ok := proxyIPCDNAddress(candidate)
	if !ok {
		return "", fmt.Errorf("候选不是有效的 IP:端口")
	}
	endpoint := net.JoinHostPort(host, port)
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: proxyIPCDNTimeout, KeepAlive: 0}
			return dialer.DialContext(ctx, network, endpoint)
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   proxyIPCDNTimeout,
		ResponseHeaderTimeout: proxyIPCDNTimeout,
		DisableKeepAlives:     true,
	}
	defer transport.CloseIdleConnections()
	return fetchProxyIPCloudflareTrace(ctx, transport)
}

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
	if !strings.Contains(string(body), "uag=Mozilla/5.0") {
		return "", fmt.Errorf("Cloudflare Trace 响应缺少有效的 uag 标记")
	}
	colo := proxyIPTraceColo(body)
	if colo == "" {
		return "", fmt.Errorf("Cloudflare Trace 响应缺少有效的 colo")
	}
	return colo, nil
}

func proxyIPTraceColo(body []byte) string {
	for _, line := range strings.Split(string(body), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || key != "colo" {
			continue
		}
		value = strings.ToUpper(strings.TrimSpace(value))
		if len(value) != 3 {
			return ""
		}
		for _, ch := range value {
			if ch < 'A' || ch > 'Z' {
				return ""
			}
		}
		return value
	}
	return ""
}
