// SPDX-License-Identifier: GPL-3.0-only
// Package githubproxy selects a working public GitHub download proxy.
package githubproxy

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mattn/go-ieproxy"
)

var BuiltInGroup = []string{
	"https://gh-proxy.com/",
	"https://githubdog.com/",
	"https://axisnow.gh-proxy.org/",
	"https://q-github.cnxiaobai.com/",
	"https://gh.wglee.org/",
	"https://hk.gh-proxy.org/",
	"https://gh.oevery.me/",
	"https://cdn.gh-proxy.org/",
	"https://b.yesican.top/",
	"https://gh.iinx.top/",
	"https://ghproxy.gopher.ink/",
	"https://github.abyss.moe/",
	"https://git-clone.ccrui.dev/",
	"https://gh.qsd.onl/",
	"https://gh.dev.438250.xyz/",
	"https://github.732086.xyz/",
	"https://github.180280.xyz/",
	"https://github.dpik.top/",
}

const (
	probeTarget = "https://raw.githubusercontent.com/golang/go/080aa8e9647e5211650f34f3a93fb493afbe396d/src/net/http/transport.go"
	probeSHA256 = "cbb44007f7cc4cd862acfdb70fbbf5bd89cd800de78a2905bfbc71900e7639e2"
	cacheTTL    = 5 * time.Minute
)

var state struct {
	sync.Mutex
	current  string
	expires  time.Time
	checking chan struct{}
}

// IsGitHubURL only matches official GitHub download hosts. Lookalike hosts and
// jsDelivr are intentionally excluded so the proxy cannot receive unrelated URLs.
func IsGitHubURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	return host == "github.com" || strings.HasSuffix(host, ".github.com") || host == "api.github.com" ||
		host == "raw.githubusercontent.com" || host == "githubusercontent.com" ||
		strings.HasSuffix(host, ".githubusercontent.com") || host == "objects.githubusercontent.com"
}

// ProxyURL wraps an official GitHub URL with a public proxy prefix.
func ProxyURL(rawURL, prefix string) (string, bool) {
	if !IsGitHubURL(rawURL) || strings.TrimSpace(prefix) == "" {
		return rawURL, false
	}
	return strings.TrimRight(strings.TrimSpace(prefix), "/") + "/" + rawURL, true
}

// Invalidate discards a cached proxy after a real download fails through it.
func Invalidate(prefix string) {
	prefix = strings.TrimRight(strings.TrimSpace(prefix), "/") + "/"
	state.Lock()
	if state.current == prefix {
		state.current = ""
		state.expires = time.Time{}
	}
	state.Unlock()
}

// Best returns a recently validated proxy or concurrently tests the built-in
// group. Concurrent callers share one probe round instead of starting duplicates.
func Best(ctx context.Context) (string, error) {
	return BestExcluding(ctx)
}

// BestExcluding selects a proxy from the built-in group while skipping any
// prefixes that already failed for the current download. This prevents a
// second retry from selecting the same proxy again after cache invalidation.
func BestExcluding(ctx context.Context, excluded ...string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		state.Lock()
		if state.current != "" && time.Now().Before(state.expires) && !isExcluded(state.current, excluded) {
			current := state.current
			state.Unlock()
			return current, nil
		}
		if wait := state.checking; wait != nil {
			state.Unlock()
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-wait:
				continue
			}
		}
		done := make(chan struct{})
		state.checking = done
		state.Unlock()

		prefix, err := selectBest(ctx, BuiltInGroup, excluded)

		state.Lock()
		if err == nil {
			state.current = prefix
			state.expires = time.Now().Add(cacheTTL)
		} else {
			state.current = ""
			state.expires = time.Time{}
		}
		state.checking = nil
		close(done)
		state.Unlock()
		return prefix, err
	}
}

func isExcluded(prefix string, excluded []string) bool {
	prefix = normalizePrefix(prefix)
	for _, item := range excluded {
		if normalizePrefix(item) == prefix {
			return true
		}
	}
	return false
}

func selectBest(ctx context.Context, group, excluded []string) (string, error) {
	if len(group) == 0 {
		return "", errors.New("GitHub 代理组为空")
	}
	available := make([]string, 0, len(group))
	for _, prefix := range group {
		if !isExcluded(prefix, excluded) {
			available = append(available, prefix)
		}
	}
	if len(available) == 0 {
		return "", errors.New("GitHub 代理组中没有未尝试的候选")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()

	type candidate struct {
		prefix string
		score  float64
	}
	jobs := make(chan string)
	results := make(chan candidate, len(group))
	workers := min(6, len(available))
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for prefix := range jobs {
				if probeCtx.Err() != nil {
					return
				}
				speed, elapsed, err := probe(probeCtx, prefix)
				if err == nil && elapsed > 0 {
					score := speed*0.7 + (1/elapsed.Seconds())*0.3
					results <- candidate{prefix: normalizePrefix(prefix), score: score}
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, prefix := range available {
			select {
			case <-probeCtx.Done():
				return
			case jobs <- prefix:
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()

	best := candidate{}
	for result := range results {
		if result.score > best.score {
			best = result
		}
	}
	if best.prefix != "" {
		return best.prefix, nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return "", errors.New("内置 GitHub 代理组全部检测失败")
}

func normalizePrefix(prefix string) string {
	return strings.TrimRight(strings.TrimSpace(prefix), "/") + "/"
}

func probe(ctx context.Context, prefix string) (float64, time.Duration, error) {
	prefix = normalizePrefix(prefix)
	probeURL := prefix + probeTarget
	client := &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			Proxy:                 nil,
			ForceAttemptHTTP2:     true,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   6 * time.Second,
			ResponseHeaderTimeout: 8 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("GitHub 代理重定向次数过多")
			}
			// A redirect to raw.githubusercontent.com means the request bypassed
			// the proxy and would repeat the original network failure.
			if len(via) > 0 && !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("User-Agent", "CloudflareBestIP-GitHubProxyCheck/1.0")
	started := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return 0, 0, err
	}
	if len(body) < 50<<10 {
		return 0, 0, fmt.Errorf("响应过小: %d bytes", len(body))
	}
	digest := sha256.Sum256(body)
	if hex.EncodeToString(digest[:]) != probeSHA256 {
		return 0, 0, errors.New("响应内容校验失败")
	}
	elapsed := time.Since(started)
	return float64(len(body)) / elapsed.Seconds() / 1024, elapsed, nil
}

// NewHTTPClient creates an HTTP client that retries GitHub requests through the
// built-in proxy pool when the direct request fails or is blocked.
func NewHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	baseTransport := &http.Transport{
		Proxy:                 ieproxy.GetProxyFunc(),
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
	}
	proxyTransport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{Timeout: timeout, Transport: &fallbackTransport{base: baseTransport, proxy: proxyTransport}}
}

type fallbackTransport struct {
	base  http.RoundTripper
	proxy http.RoundTripper
}

func (t *fallbackTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	directResp, directErr := t.base.RoundTrip(req)
	if req.Method != http.MethodGet || !IsGitHubURL(req.URL.String()) || !shouldRetryGitHubResponse(directResp, directErr) {
		return directResp, directErr
	}

	excluded := make([]string, 0, 2)
	for range 2 {
		prefix, err := BestExcluding(req.Context(), excluded...)
		if err != nil {
			break
		}
		proxiedURL, ok := ProxyURL(req.URL.String(), prefix)
		if !ok {
			break
		}
		parsedURL, err := url.Parse(proxiedURL)
		if err != nil {
			Invalidate(prefix)
			excluded = append(excluded, prefix)
			continue
		}
		proxyReq := req.Clone(req.Context())
		proxyReq.URL = parsedURL
		proxyReq.Host = ""
		if req.Body != nil {
			if req.GetBody == nil {
				break
			}
			proxyReq.Body, err = req.GetBody()
			if err != nil {
				break
			}
		}

		proxyTransport := t.proxy
		if proxyTransport == nil {
			proxyTransport = t.base
		}
		proxyResp, proxyErr := proxyTransport.RoundTrip(proxyReq)
		if proxyErr == nil && !shouldRetryGitHubResponse(proxyResp, nil) {
			if directResp != nil {
				_ = directResp.Body.Close()
			}
			return proxyResp, nil
		}
		if proxyResp != nil {
			_ = proxyResp.Body.Close()
		}
		Invalidate(prefix)
		excluded = append(excluded, prefix)
	}
	return directResp, directErr
}

func shouldRetryGitHubResponse(resp *http.Response, err error) bool {
	if err != nil {
		return true
	}
	if resp == nil {
		return false
	}
	return resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
}
