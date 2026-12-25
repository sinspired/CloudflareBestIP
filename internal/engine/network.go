package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mattn/go-ieproxy"
	"github.com/sinspired/CloudflareBestIP/internal/githubproxy"
)

func newIEProxyClient(timeout time.Duration) *http.Client {
	return newHTTPClient(timeout, ieproxy.GetProxyFunc())
}

func newNoProxyClient(timeout time.Duration) *http.Client {
	return newHTTPClient(timeout, nil)
}

func newHTTPClient(timeout time.Duration, proxy func(*http.Request) (*url.URL, error)) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 proxy,
			ForceAttemptHTTP2:     true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       30 * time.Second,
		},
	}
}

func setBrowserHeaders(req *http.Request) {
	const major = "158" // 与当前 Edge/Chromium 主版本保持一致；仅用于普通资源下载请求头。
	platform := "Windows"
	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + major + ".0.0.0 Safari/537.36 Edg/" + major + ".0.0.0"
	switch runtime.GOOS {
	case "android":
		platform = "Android"
		ua = "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + major + ".0.0.0 Mobile Safari/537.36"
	case "darwin":
		platform = "macOS"
		ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + major + ".0.0.0 Safari/537.36"
	case "linux":
		platform = "Linux"
		ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + major + ".0.0.0 Safari/537.36"
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7")
	req.Header.Set("Sec-CH-UA", `"Microsoft Edge";v="`+major+`", "Chromium";v="`+major+`", "Not_A Brand";v="99"`)
	req.Header.Set("Sec-CH-UA-Mobile", "?0")
	req.Header.Set("Sec-CH-UA-Platform", `"`+platform+`"`)
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Sec-Fetch-User", "?1")
	req.Header.Set("Upgrade-Insecure-Requests", "1")
}

// responseStatusError limits remote error details so WAF HTML pages do not flood the GUI log.
func responseStatusError(resp *http.Response, source string) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	text := strings.Join(strings.Fields(string(body)), " ")
	if runes := []rune(text); len(runes) > 260 {
		text = string(runes[:260]) + "…"
	}
	message := fmt.Sprintf("%s返回 HTTP %s（协议 %s）", source, resp.Status, resp.Proto)
	if ray := resp.Header.Get("CF-Ray"); ray != "" {
		message += "; CF-Ray=" + ray
	}
	if strings.Contains(strings.ToLower(string(body)), "sorry, you have been blocked") || strings.Contains(strings.ToLower(string(body)), "attention required! | cloudflare") {
		message += "（Cloudflare 安全策略拦截）"
	}
	if text != "" {
		message += "; 响应: " + text
	}
	return errors.New(message)
}

var metadataDownloadSemaphore = make(chan struct{}, 8)

// RouteViews guest access is limited to one API request per second. Requests
// across all selected ASNs share this limiter so a multi-line CIDR scan does
// not burst above the public endpoint's documented anonymous quota.
var (
	routeViewsRateMu   sync.Mutex
	routeViewsNextSlot time.Time
)

func waitRouteViewsRateLimit() {
	routeViewsRateMu.Lock()
	now := time.Now()
	slot := now
	if routeViewsNextSlot.After(slot) {
		slot = routeViewsNextSlot
	}
	routeViewsNextSlot = slot.Add(time.Second)
	routeViewsRateMu.Unlock()
	if delay := time.Until(slot); delay > 0 {
		time.Sleep(delay)
	}
}

// isDefinitiveNotFound identifies missing GitHub artifacts after the original URL
// has already been retried directly; it only suppresses redundant mirror attempts.
func isDefinitiveNotFound(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToUpper(err.Error())
	return strings.Contains(message, "HTTP 404") || strings.Contains(message, "HTTP 410")
}

// Empty upstream scan artifacts are a valid "no data in this mode" result.
// Do not send the same empty raw GitHub file through mirrors; try sibling
// artifacts (for example cf_ips.csv) and let the caller report no candidates.
func isDefinitiveNoContent(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "下载响应体为空") ||
		strings.Contains(message, "下载文件大小无效: 0 bytes") ||
		strings.Contains(message, "csv 没有数据行")
}

// 元数据下载先使用系统代理；任何请求、HTTP 状态或内容校验失败，
// 都先对同一原始 URL 使用 Proxy:nil 直连重试。GitHub 直连仍失败时，
// 才考虑内置 GitHub 代理组。多文件并发下载最多同时占用 8 个元数据连接。
func downloadWithIEProxy(downloadURL string) ([]byte, error) {
	return downloadWithIEProxyValidated(downloadURL, nil)
}

func downloadWithIEProxyValidated(downloadURL string, validate func([]byte) error) ([]byte, error) {
	metadataDownloadSemaphore <- struct{}{}
	defer func() { <-metadataDownloadSemaphore }()

	body, systemProxyErr, directErr := downloadWithProxyFallback(
		downloadURL,
		func() ([]byte, error) { return downloadWithIEProxyOnce(downloadURL) },
		func() ([]byte, error) { return downloadWithNoProxyOnce(downloadURL) },
		validate,
	)
	if systemProxyErr == nil {
		return body, nil
	}

	combinedErr := fmt.Errorf("系统代理下载失败: %v；绕过系统代理直连仍失败: %w", systemProxyErr, directErr)
	if !githubproxy.IsGitHubURL(downloadURL) || isDefinitiveNotFound(directErr) || isDefinitiveNoContent(directErr) {
		return nil, combinedErr
	}
	return retryGitHubProxy(downloadURL, combinedErr, func(proxyURL string) ([]byte, error) {
		body, fetchErr := downloadWithNoProxyOnce(proxyURL)
		if fetchErr == nil && validate != nil {
			fetchErr = validate(body)
		}
		return body, fetchErr
	})
}

// downloadWithProxyFallback always retries the exact same URL without the
// system proxy after any primary failure, including HTTP 403/404/429 and
// content-validation errors. Some system proxies return their own WAF/error
// pages for URLs that are reachable directly.
func downloadWithProxyFallback(
	downloadURL string,
	primaryFetch func() ([]byte, error),
	directFetch func() ([]byte, error),
	validate func([]byte) error,
) (body []byte, primaryErr, directErr error) {
	body, primaryErr = primaryFetch()
	if primaryErr == nil && validate != nil {
		primaryErr = validate(body)
	}
	if primaryErr == nil {
		return body, nil, nil
	}

	printf("\033[90m系统代理下载失败，正在绕过系统代理直连重试: %s；原因: %v\033[0m\n", downloadURL, primaryErr)
	body, directErr = directFetch()
	if directErr == nil && validate != nil {
		directErr = validate(body)
	}
	if directErr == nil {
		printf("\033[32m绕过系统代理直连下载成功: %s\033[0m\n", downloadURL)
		return body, nil, nil
	}
	return nil, primaryErr, directErr
}

func downloadWithIEProxyOnce(downloadURL string) ([]byte, error) {
	return downloadWithClient(downloadURL, newIEProxyClient(90*time.Second))
}

func downloadWithNoProxyOnce(downloadURL string) ([]byte, error) {
	return downloadWithClient(downloadURL, newNoProxyClient(90*time.Second))
}

func downloadWithClient(downloadURL string, client *http.Client) ([]byte, error) {
	const maxBodySize = 50 << 20 // 50 MiB; large CSV metadata needs more than the old 4 MiB ceiling.
	defer client.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, downloadURL, nil)
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %w", err)
	}
	setBrowserHeaders(req)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("下载时出错: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, responseStatusError(resp, "IP 库服务器")
	}
	if resp.ContentLength > maxBodySize {
		return nil, fmt.Errorf("元数据文件超过 50 MiB 上限: %d bytes", resp.ContentLength)
	}
	printf("\033[90m元数据下载协议: %s\033[0m\n", resp.Proto)

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize+1))
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}
	if len(body) == 0 {
		return nil, errors.New("下载响应体为空")
	}
	if len(body) > maxBodySize {
		return nil, fmt.Errorf("元数据文件超过 50 MiB 上限: 至少 %d bytes", len(body))
	}
	return body, nil
}

func downloadFile(downloadURL, fileName string) error {
	_, systemProxyErr, directErr := downloadWithProxyFallback(
		downloadURL,
		func() ([]byte, error) {
			if err := downloadFileOnce(downloadURL, fileName); err != nil {
				return nil, err
			}
			return []byte("ok"), nil
		},
		func() ([]byte, error) {
			if err := downloadFileOnceNoProxy(downloadURL, fileName); err != nil {
				return nil, err
			}
			return []byte("ok"), nil
		},
		nil,
	)
	if systemProxyErr == nil {
		return nil
	}

	combinedErr := fmt.Errorf("系统代理下载失败: %v；绕过系统代理直连仍失败: %w", systemProxyErr, directErr)
	if !githubproxy.IsGitHubURL(downloadURL) || isDefinitiveNotFound(directErr) || isDefinitiveNoContent(directErr) {
		return combinedErr
	}
	_, retryErr := retryGitHubProxy(downloadURL, combinedErr, func(proxyURL string) ([]byte, error) {
		if err := downloadFileOnceNoProxy(proxyURL, fileName); err != nil {
			return nil, err
		}
		return []byte("ok"), nil
	})
	return retryErr
}

func downloadFileOnce(downloadURL, fileName string) error {
	return downloadFileWithClient(downloadURL, fileName, newIEProxyClient(2*time.Minute))
}

func downloadFileOnceNoProxy(downloadURL, fileName string) error {
	return downloadFileWithClient(downloadURL, fileName, newNoProxyClient(2*time.Minute))
}

func downloadFileWithClient(downloadURL, fileName string, client *http.Client) error {
	const maxFileSize = 50 << 20
	defer client.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	setBrowserHeaders(req)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("下载失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return responseStatusError(resp, "IP 库服务器")
	}
	printf("\033[90mIP 库下载协议: %s\033[0m\n", resp.Proto)
	if resp.ContentLength > maxFileSize {
		return fmt.Errorf("文件超过大小限制: %d bytes", resp.ContentLength)
	}

	tmp, err := os.CreateTemp(filepath.Dir(fileName), ".iplib-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	n, copyErr := io.Copy(tmp, io.LimitReader(resp.Body, maxFileSize+1))
	if copyErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("写入下载文件失败: %w", copyErr)
	}
	if n == 0 || n > maxFileSize {
		_ = tmp.Close()
		return fmt.Errorf("下载文件大小无效: %d bytes", n)
	}
	if err := tmp.Chmod(0644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := validateIPLibraryFile(tmpName, fileName); err != nil {
		return err
	}
	if err := replaceFile(tmpName, fileName); err != nil {
		return fmt.Errorf("保存下载文件失败: %w", err)
	}

	printf("下载完成: %s (%d bytes)\n", fileName, n)
	return nil
}

func retryGitHubProxy(originURL string, directErr error, fetch func(string) ([]byte, error)) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	excluded := make([]string, 0, 2)
	for attempt := 0; attempt < 4; attempt++ {
		printf("\033[90m正在并发检测内置 GitHub 代理组（第 %d 次）...\033[0m\n", attempt+1)
		proxy, selectErr := githubproxy.BestExcluding(ctx, excluded...)
		if selectErr != nil {
			printf("\033[33mGitHub 代理组检测失败: %v\033[0m\n", selectErr)
			return nil, fmt.Errorf("GitHub 原地址下载失败: %v；内置代理组检测失败: %w", directErr, selectErr)
		}
		proxyURL, ok := githubproxy.ProxyURL(originURL, proxy)
		if !ok {
			return nil, directErr
		}
		printf("\033[90mGitHub 原地址不可用，代理组已选中 %s；使用 Proxy:nil 绕过系统代理重试: %s\033[0m\n", proxy, originURL)
		body, err := fetch(proxyURL)
		if err == nil {
			printf("\033[32mGitHub Proxy 下载成功: %s\033[0m\n", proxy)
			return body, nil
		}
		githubproxy.Invalidate(proxy)
		excluded = append(excluded, proxy)
		directErr = fmt.Errorf("原地址失败: %v；代理 %s 失败: %w", directErr, proxy, err)
	}
	return nil, directErr
}

func isZipFile(fileName string) bool {
	file, err := os.Open(fileName)
	if err != nil {
		return false
	}
	defer file.Close()
	header := make([]byte, 4)
	n, err := file.Read(header)
	return err == nil && n >= 2 && string(header[:2]) == "PK"
}

func validateIPLibraryFile(tempName, fileName string) error {
	file, err := os.Open(tempName)
	if err != nil {
		return err
	}
	defer file.Close()

	header := make([]byte, 4)
	n, readErr := file.Read(header)
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if strings.EqualFold(filepath.Ext(fileName), ".zip") || (readErr == nil && n >= 2 && string(header[:2]) == "PK") {
		if readErr != nil || n < 2 || string(header[:2]) != "PK" {
			return errors.New("下载内容不是有效的 ZIP 文件")
		}
		return nil
	}

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for lines := 0; scanner.Scan() && lines < 512; lines++ {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)

		if strings.Count(line, "\t") == 1 {
			parts := strings.SplitN(line, "\t", 2)
			line = net.JoinHostPort(strings.Trim(parts[0], "[]"), strings.TrimSpace(parts[1]))
		} else if fields := strings.Fields(line); len(fields) == 2 {
			line = net.JoinHostPort(strings.Trim(fields[0], "[]"), fields[1])
		}

		if _, err := netip.ParsePrefix(line); err == nil {
			return nil
		}
		if _, err := netip.ParseAddr(line); err == nil {
			return nil
		}
		if _, err := netip.ParseAddrPort(line); err == nil {
			return nil
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return errors.New("下载内容中未发现有效的 IP 地址或 CIDR，拒绝覆盖现有 IP 库")
}

func validateCFIPCSVFormat(reader io.Reader) error {
	csvReader := csv.NewReader(reader)
	csvReader.FieldsPerRecord = -1
	header, err := csvReader.Read()
	if err != nil {
		return fmt.Errorf("读取 Cloudflare 优选 CSV 表头失败: %w", err)
	}
	columns := make(map[string]struct{}, len(header))
	for _, name := range header {
		name = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(name, "\uFEFF")))
		columns[name] = struct{}{}
	}
	for _, required := range []string{"ip", "port", "asn"} {
		if _, exists := columns[required]; !exists {
			return fmt.Errorf("Cloudflare 优选 CSV 缺少 %s 列", required)
		}
	}
	for {
		_, readErr := csvReader.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return fmt.Errorf("Cloudflare 优选 CSV 数据格式无效: %w", readErr)
		}
	}
	// A header-only CSV is valid: the upstream Web mode may not populate the
	// attachment scan pool. Filtering then returns errNoMatchingIngressCandidates.
	return nil
}

var errNoMatchingIngressCandidates = errors.New("共享结构化表没有匹配的入口线路候选")

// parseCFIPCSVByASN extracts only usable IP:port rows belonging to a specific
// ingress ASN. The source CSV is metadata supplied by the upstream community;
// every extracted candidate is subsequently re-tested by this application's
// normal CDN scanner.
func parseCFIPCSVByASN(reader io.Reader, wantedASN string) ([]string, error) {
	return parseCFIPCSVByASNLimit(reader, wantedASN, 0)
}

func parseCFIPCSVByASNLimit(reader io.Reader, wantedASN string, candidateLimit int) ([]string, error) {
	wantedASN = strings.ToUpper(strings.TrimSpace(wantedASN))
	if wantedASN == "" {
		return nil, errors.New("ASN 筛选值为空")
	}
	csvReader := csv.NewReader(reader)
	csvReader.FieldsPerRecord = -1
	header, err := csvReader.Read()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("Cloudflare 优选 CSV 没有表头")
		}
		return nil, fmt.Errorf("读取 Cloudflare 优选 CSV 表头失败: %w", err)
	}
	columns := make(map[string]int, len(header))
	for index, name := range header {
		name = strings.TrimSpace(strings.TrimPrefix(name, "\uFEFF"))
		columns[strings.ToLower(name)] = index
	}
	ipColumn, hasIP := columns["ip"]
	portColumn, hasPort := columns["port"]
	asnColumn, hasASN := columns["asn"]
	if !hasIP || !hasPort || !hasASN {
		return nil, errors.New("Cloudflare 优选 CSV 缺少 ip / port / asn 列")
	}
	seen := make(map[string]struct{})
	results := make([]string, 0)
	for {
		row, readErr := csvReader.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("解析 Cloudflare 优选 CSV 数据行失败: %w", readErr)
		}
		maxColumn := ipColumn
		if portColumn > maxColumn {
			maxColumn = portColumn
		}
		if asnColumn > maxColumn {
			maxColumn = asnColumn
		}
		if len(row) <= maxColumn || !csvFieldHasToken(row[asnColumn], wantedASN) {
			continue
		}
		address, parseErr := netip.ParseAddr(strings.TrimSpace(row[ipColumn]))
		if parseErr != nil || !address.IsValid() {
			continue
		}
		port, parseErr := strconv.Atoi(strings.TrimSpace(row[portColumn]))
		if parseErr != nil || port < 1 || port > 65535 {
			continue
		}
		target := net.JoinHostPort(address.Unmap().String(), strconv.Itoa(port))
		if _, exists := seen[target]; exists {
			continue
		}
		seen[target] = struct{}{}
		results = append(results, target)
		if candidateLimit > 0 && len(results) >= candidateLimit {
			break
		}
	}
	if len(results) == 0 {
		return nil, fmt.Errorf("%w：的结构化 CSV 暂无 %s 入口候选；可切换到‘运营商网段’扫描", errNoMatchingIngressCandidates, wantedASN)
	}
	return results, nil
}

func parseProxyIPCSVByExitASN(reader io.Reader, wantedASN string, candidateLimit int) ([]string, error) {
	wantedASN = strings.ToUpper(strings.TrimSpace(wantedASN))
	if wantedASN == "" {
		return nil, errors.New("ProxyIP 出口 ASN 筛选值为空")
	}
	csvReader := csv.NewReader(reader)
	csvReader.FieldsPerRecord = -1
	header, err := csvReader.Read()
	if err != nil {
		return nil, fmt.Errorf("读取 OTC ProxyIP CSV 表头失败: %w", err)
	}
	columns := make(map[string]int, len(header))
	for index, field := range header {
		name := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(field, "\uFEFF")))
		columns[name] = index
	}
	ipColumn, hasIP := columns["ip"]
	portColumn, hasPort := columns["port"]
	exitASNColumn, hasExitASN := columns["exit_asn"]
	if !hasIP || !hasPort || !hasExitASN {
		return nil, errors.New("OTC ProxyIP CSV 缺少 ip / port / exit_asn 列；不能用入口 asn 代替出口 ASN")
	}
	maxColumn := max(ipColumn, max(portColumn, exitASNColumn))
	seen := make(map[string]struct{})
	results := make([]string, 0)
	for {
		row, readErr := csvReader.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("解析 OTC ProxyIP CSV 数据行失败: %w", readErr)
		}
		if len(row) <= maxColumn || !csvFieldHasToken(row[exitASNColumn], wantedASN) {
			continue
		}
		address, parseErr := netip.ParseAddr(strings.TrimSpace(row[ipColumn]))
		if parseErr != nil || !address.IsValid() {
			continue
		}
		port, parseErr := strconv.Atoi(strings.TrimSpace(row[portColumn]))
		if parseErr != nil || port < 1 || port > 65535 {
			continue
		}
		target := net.JoinHostPort(address.Unmap().String(), strconv.Itoa(port))
		if _, exists := seen[target]; exists {
			continue
		}
		seen[target] = struct{}{}
		results = append(results, target)
		if candidateLimit > 0 && len(results) >= candidateLimit {
			break
		}
	}
	if len(results) == 0 {
		return nil, fmt.Errorf("OTC ProxyIP 当前没有匹配出口 %s 的有效 IP:端口；这不代表入口 ASN 数据为空", wantedASN)
	}
	return results, nil
}

func validateProxyIPCSVFormat(reader io.Reader) error {
	csvReader := csv.NewReader(reader)
	csvReader.FieldsPerRecord = -1
	header, err := csvReader.Read()
	if err != nil {
		return fmt.Errorf("读取 OTC ProxyIP CSV 表头失败: %w", err)
	}
	columns := make(map[string]struct{}, len(header))
	for _, field := range header {
		columns[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(field, "\uFEFF")))] = struct{}{}
	}
	for _, required := range []string{"ip", "port", "exit_asn"} {
		if _, exists := columns[required]; !exists {
			return fmt.Errorf("OTC ProxyIP CSV 缺少 %s 列", required)
		}
	}
	rows := 0
	for {
		_, readErr := csvReader.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return fmt.Errorf("OTC ProxyIP CSV 数据格式无效: %w", readErr)
		}
		rows++
	}
	if rows == 0 {
		return errors.New("OTC ProxyIP CSV 没有数据行")
	}
	return nil
}

func parseCFMetaIPCSV(reader io.Reader, candidateLimit int) ([]string, error) {
	csvReader := csv.NewReader(reader)
	csvReader.FieldsPerRecord = -1
	header, err := csvReader.Read()
	if err != nil {
		return nil, fmt.Errorf("读取社区 ProxyIP CSV 表头失败: %w", err)
	}
	columns := make(map[string]int, len(header))
	for index, field := range header {
		columns[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(field, "\uFEFF")))] = index
	}
	metaIPColumn, hasMetaIP := columns["cf-meta-ip"]
	portColumn, hasPort := columns["端口"]
	if !hasMetaIP || !hasPort {
		return nil, errors.New("社区 ProxyIP CSV 缺少 cf-meta-ip / 端口列")
	}
	maxColumn := max(metaIPColumn, portColumn)
	seen := make(map[string]struct{})
	results := make([]string, 0)
	for {
		row, readErr := csvReader.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("解析社区 ProxyIP CSV 数据行失败: %w", readErr)
		}
		if len(row) <= maxColumn {
			continue
		}
		address, parseErr := netip.ParseAddr(strings.TrimSpace(row[metaIPColumn]))
		if parseErr != nil || !address.IsValid() {
			continue
		}
		port, parseErr := strconv.Atoi(strings.TrimSpace(row[portColumn]))
		if parseErr != nil || port < 1 || port > 65535 {
			continue
		}
		target := net.JoinHostPort(address.Unmap().String(), strconv.Itoa(port))
		if _, exists := seen[target]; exists {
			continue
		}
		seen[target] = struct{}{}
		results = append(results, target)
		if candidateLimit > 0 && len(results) >= candidateLimit {
			break
		}
	}
	if len(results) == 0 {
		return nil, errors.New("社区 ProxyIP CSV 当前没有有效 cf-meta-ip:端口")
	}
	return results, nil
}

func validateCFMetaIPCSVFormat(reader io.Reader) error {
	csvReader := csv.NewReader(reader)
	csvReader.FieldsPerRecord = -1
	header, err := csvReader.Read()
	if err != nil {
		return fmt.Errorf("读取社区 ProxyIP CSV 表头失败: %w", err)
	}
	columns := make(map[string]struct{}, len(header))
	for _, field := range header {
		columns[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(field, "\uFEFF")))] = struct{}{}
	}
	for _, required := range []string{"ip", "cf-meta-ip", "端口"} {
		if _, exists := columns[required]; !exists {
			return fmt.Errorf("社区 ProxyIP CSV 缺少 %s 列", required)
		}
	}
	rows := 0
	for {
		_, readErr := csvReader.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return fmt.Errorf("社区 ProxyIP CSV 数据格式无效: %w", readErr)
		}
		rows++
	}
	if rows == 0 {
		return errors.New("社区 ProxyIP CSV 没有数据行")
	}
	return nil
}

// optimizedLineEvidence stores separate provenance for CSV ingress-ASN rows and
// upstream ASN-named scan attachments. Mixed live-pool TXT candidates are never
// assigned an ASN. Group-file claims remain explicitly distinct from local BGP
// and traceroute observations.
type optimizedLineGroupEvidence struct {
	ASN      string   `json:"asn"`
	FileName string   `json:"fileName"`
	IPs      []string `json:"ips"`
}

type optimizedLineEvidence struct {
	Version         int                          `json:"version"`
	ASN             string                       `json:"asn"`
	Provider        string                       `json:"provider,omitempty"`
	Source          string                       `json:"source"`
	CandidateSHA256 string                       `json:"candidateSha256"`
	IPs             []string                     `json:"ips"`
	ASNGroupFiles   []optimizedLineGroupEvidence `json:"asnGroupFiles,omitempty"`
}

func optimizedLineEvidencePath(fileName string) string {
	return fileName + ".evidence.json"
}

func writeOptimizedLineEvidence(fileName string, lib ipLibrary, ips map[string]struct{}) error {
	return writeOptimizedLineEvidenceWithGroups(fileName, lib, ips, nil)
}

func writeOptimizedLineEvidenceWithGroups(fileName string, lib ipLibrary, ips map[string]struct{}, groups []optimizedLineGroupEvidence) error {
	content, err := os.ReadFile(fileName)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(content)
	items := make([]string, 0, len(ips))
	for ip := range ips {
		address, parseErr := netip.ParseAddr(strings.TrimSpace(ip))
		if parseErr != nil || !address.IsValid() {
			continue
		}
		items = append(items, address.Unmap().String())
	}
	sort.Strings(items)
	source := "结构化 CSV 的 asn 入口字段（上游声明，非本地 BGP 实测）"
	if provider := strings.TrimSpace(lib.Provider); provider != "" {
		source += "；来源仓库：" + provider
	}
	normalizedGroups := make([]optimizedLineGroupEvidence, 0, len(groups))
	for _, group := range groups {
		groupASN := strings.ToUpper(strings.TrimSpace(group.ASN))
		if groupASN == "" || !strings.EqualFold(groupASN, strings.TrimSpace(lib.CSVASN)) {
			continue
		}
		groupIPs := make([]string, 0, len(group.IPs))
		for _, rawIP := range group.IPs {
			address, parseErr := netip.ParseAddr(strings.TrimSpace(rawIP))
			if parseErr != nil || !address.IsValid() {
				continue
			}
			groupIPs = append(groupIPs, address.Unmap().String())
		}
		sort.Strings(groupIPs)
		if len(groupIPs) == 0 {
			continue
		}
		normalizedGroups = append(normalizedGroups, optimizedLineGroupEvidence{ASN: groupASN, FileName: filepath.Base(group.FileName), IPs: groupIPs})
	}
	evidence := optimizedLineEvidence{
		Version: 1, ASN: strings.ToUpper(strings.TrimSpace(lib.CSVASN)),
		Provider: strings.TrimSpace(lib.Provider), Source: source,
		CandidateSHA256: hex.EncodeToString(hash[:]), IPs: items, ASNGroupFiles: normalizedGroups,
	}
	body, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	path := optimizedLineEvidencePath(fileName)
	tmp, err := os.CreateTemp(filepath.Dir(path), ".optimized-line-evidence-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return replaceFile(tmpName, path)
}

func countGroupedASNIPs(groups []optimizedLineGroupEvidence) int {
	seen := make(map[string]struct{})
	for _, group := range groups {
		for _, ip := range group.IPs {
			seen[ip] = struct{}{}
		}
	}
	return len(seen)
}

func loadOptimizedLineEvidence(fileName string) (optimizedLineEvidence, error) {
	var evidence optimizedLineEvidence
	path := optimizedLineEvidencePath(fileName)
	body, err := os.ReadFile(path)
	if err != nil {
		return evidence, err
	}
	if err := json.Unmarshal(body, &evidence); err != nil {
		return optimizedLineEvidence{}, fmt.Errorf("解析线路候选证据失败: %w", err)
	}
	if evidence.Version != 1 || strings.TrimSpace(evidence.ASN) == "" {
		return optimizedLineEvidence{}, errors.New("线路候选证据版本或 ASN 无效")
	}
	candidates, err := os.ReadFile(fileName)
	if err != nil {
		return optimizedLineEvidence{}, err
	}
	hash := sha256.Sum256(candidates)
	if !strings.EqualFold(evidence.CandidateSHA256, hex.EncodeToString(hash[:])) {
		return optimizedLineEvidence{}, errors.New("线路候选证据与 IP:端口 文件版本不一致")
	}
	return evidence, nil
}

func writeIPLibraryCandidates(fileName, prefix string, candidates []string) error {
	if len(candidates) == 0 {
		return errors.New("没有可保存的 IP:端口候选")
	}
	if err := os.MkdirAll(filepath.Dir(fileName), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(fileName), prefix)
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	writer := bufio.NewWriter(tmp)
	for _, candidate := range candidates {
		if _, err := writer.WriteString(candidate + "\n"); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := validateIPLibraryFile(tmpName, fileName); err != nil {
		return fmt.Errorf("提取后的 IP:端口文件无效: %w", err)
	}
	return replaceFile(tmpName, fileName)
}

func parseProxyIPCSVByNetType(reader io.Reader, wantedType string, candidateLimit int) ([]string, int, int, error) {
	wantedType = normalizeProxyIPNetType(wantedType)
	if wantedType == "" {
		return nil, 0, 0, errors.New("ProxyIP net_type 筛选值为空")
	}
	csvReader := csv.NewReader(reader)
	csvReader.FieldsPerRecord = -1
	header, err := csvReader.Read()
	if err != nil {
		return nil, 0, 0, fmt.Errorf("读取 OTC ProxyIP CSV 表头失败: %w", err)
	}
	columns := make(map[string]int, len(header))
	for index, field := range header {
		name := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(field, "\uFEFF")))
		columns[name] = index
	}
	ipColumn, hasIP := columns["ip"]
	portColumn, hasPort := columns["port"]
	netTypeColumn, hasNetType := columns["net_type"]
	if !hasIP || !hasPort || !hasNetType {
		return nil, 0, 0, errors.New("OTC ProxyIP CSV 缺少 ip / port / net_type 列")
	}
	maxColumn := max(ipColumn, max(portColumn, netTypeColumn))
	seen := make(map[string]struct{})
	results := make([]string, 0)
	rows, matchedRows := 0, 0
	for {
		row, readErr := csvReader.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, rows, matchedRows, fmt.Errorf("解析 OTC ProxyIP CSV 数据行失败: %w", readErr)
		}
		rows++
		if len(row) <= maxColumn || normalizeProxyIPNetType(row[netTypeColumn]) != wantedType {
			continue
		}
		matchedRows++
		address, parseErr := netip.ParseAddr(strings.TrimSpace(row[ipColumn]))
		if parseErr != nil || !address.IsValid() {
			continue
		}
		port, parseErr := strconv.Atoi(strings.TrimSpace(row[portColumn]))
		if parseErr != nil || port < 1 || port > 65535 {
			continue
		}
		target := net.JoinHostPort(address.Unmap().String(), strconv.Itoa(port))
		if _, exists := seen[target]; exists {
			continue
		}
		if candidateLimit > 0 && len(results) >= candidateLimit {
			continue
		}
		seen[target] = struct{}{}
		results = append(results, target)
	}
	return results, rows, matchedRows, nil
}

func normalizeProxyIPNetType(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "isp", "residential", "home", "home-broadband", "residential-isp":
		return "isp"
	case "business", "biz", "commercial":
		return "business"
	case "government", "gov", "public-sector":
		return "government"
	case "education", "edu", "academic", "research":
		return "education"
	default:
		return value
	}
}

func validateProxyIPNetTypeCSVFormat(reader io.Reader) error {
	csvReader := csv.NewReader(reader)
	csvReader.FieldsPerRecord = -1
	header, err := csvReader.Read()
	if err != nil {
		return fmt.Errorf("读取 OTC ProxyIP CSV 表头失败: %w", err)
	}
	columns := make(map[string]struct{}, len(header))
	for _, field := range header {
		columns[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(field, "\uFEFF")))] = struct{}{}
	}
	for _, required := range []string{"ip", "port", "net_type"} {
		if _, exists := columns[required]; !exists {
			return fmt.Errorf("OTC ProxyIP CSV 缺少 %s 列", required)
		}
	}
	rows := 0
	for {
		_, readErr := csvReader.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return fmt.Errorf("OTC ProxyIP CSV 数据格式无效: %w", readErr)
		}
		rows++
	}
	if rows == 0 {
		return errors.New("OTC ProxyIP CSV 没有数据行")
	}
	return nil
}

type proxyIPNetTypeJSONRecord struct {
	Proxy   string          `json:"proxy"`
	IP      string          `json:"ip"`
	Port    json.RawMessage `json:"port"`
	NetType string          `json:"net_type"`
}

func jsonScalarString(raw json.RawMessage) string {
	text := strings.TrimSpace(string(raw))
	if text == "" || text == "null" {
		return ""
	}
	var value string
	if json.Unmarshal(raw, &value) == nil {
		return strings.TrimSpace(value)
	}
	return strings.Trim(text, `"`)
}

func proxyIPRecordEndpoint(record proxyIPNetTypeJSONRecord) (string, bool) {
	if endpoint := strings.TrimSpace(record.Proxy); endpoint != "" {
		if host, portText, err := net.SplitHostPort(endpoint); err == nil {
			address, addrErr := netip.ParseAddr(strings.Trim(host, "[]"))
			port, portErr := strconv.Atoi(portText)
			if addrErr == nil && address.IsValid() && portErr == nil && port > 0 && port <= 65535 {
				return net.JoinHostPort(address.Unmap().String(), strconv.Itoa(port)), true
			}
		}
	}
	address, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(record.IP), "[]"))
	if err != nil || !address.IsValid() {
		return "", false
	}
	port, err := strconv.Atoi(jsonScalarString(record.Port))
	if err != nil || port < 1 || port > 65535 {
		return "", false
	}
	return net.JoinHostPort(address.Unmap().String(), strconv.Itoa(port)), true
}

func parseProxyIPJSONByNetType(body []byte, wantedType string, candidateLimit int) ([]string, int, int, error) {
	wantedType = normalizeProxyIPNetType(wantedType)
	var records []proxyIPNetTypeJSONRecord
	if err := json.Unmarshal(body, &records); err != nil {
		return nil, 0, 0, fmt.Errorf("解析 OTC ProxyIP JSON 失败: %w", err)
	}
	seen := make(map[string]struct{}, len(records))
	candidates := make([]string, 0, len(records))
	matched := 0
	for _, record := range records {
		netType := normalizeProxyIPNetType(record.NetType)
		// Category-specific ISP/BIZ/GOV/EDU JSON attachments are already
		// separated by the upstream filename. If a record has net_type, still
		// enforce the structured value; only omit it for older static snapshots.
		if netType != "" && netType != wantedType {
			continue
		}
		matched++
		endpoint, ok := proxyIPRecordEndpoint(record)
		if !ok {
			continue
		}
		if _, exists := seen[endpoint]; exists {
			continue
		}
		if candidateLimit > 0 && len(candidates) >= candidateLimit {
			continue
		}
		seen[endpoint] = struct{}{}
		candidates = append(candidates, endpoint)
	}
	return candidates, len(records), matched, nil
}

func parseProxyIPTXTByNetType(body []byte, candidateLimit int) ([]string, int, int, error) {
	targets, err := parseIPTargetsWithPortsLimited(bytes.NewReader(body), defaultPorts(config), candidateLimit)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("解析 OTC ProxyIP 分类 TXT 失败: %w", err)
	}
	candidates := make([]string, 0, len(targets))
	for _, target := range targets {
		candidates = append(candidates, net.JoinHostPort(target.IP, strconv.Itoa(target.Port)))
	}
	return candidates, len(targets), len(targets), nil
}

func parseProxyIPNetTypePayload(body []byte, wantedType string, candidateLimit int) ([]string, int, int, string, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(body, []byte{0xef, 0xbb, 0xbf}))
	if len(trimmed) == 0 {
		return nil, 0, 0, "", errors.New("OTC ProxyIP 分类来源为空")
	}
	if json.Valid(trimmed) && (trimmed[0] == '[' || trimmed[0] == '{') {
		candidates, rows, matched, err := parseProxyIPJSONByNetType(trimmed, wantedType, candidateLimit)
		if err != nil {
			return nil, rows, matched, "JSON", err
		}
		return candidates, rows, matched, "JSON", nil
	}
	firstLine := strings.ToLower(strings.SplitN(string(trimmed), "\n", 2)[0])
	if strings.Contains(firstLine, "net_type") && strings.Contains(firstLine, "ip") && strings.Contains(firstLine, "port") {
		candidates, rows, matched, err := parseProxyIPCSVByNetType(bytes.NewReader(trimmed), wantedType, candidateLimit)
		if err != nil {
			return nil, rows, matched, "CSV", err
		}
		return candidates, rows, matched, "CSV", nil
	}
	candidates, rows, matched, err := parseProxyIPTXTByNetType(trimmed, candidateLimit)
	if err != nil {
		return nil, rows, matched, "TXT", err
	}
	return candidates, rows, matched, "TXT", nil
}

func downloadProxyIPNetTypeLibrary(downloadURL, fileName, wantedType string) error {
	body, err := downloadWithIEProxyValidated(downloadURL, func(content []byte) error {
		candidates, _, _, format, parseErr := parseProxyIPNetTypePayload(content, wantedType, 1)
		if parseErr != nil {
			return parseErr
		}
		if len(candidates) == 0 {
			return fmt.Errorf("OTC ProxyIP %s 来源没有有效候选", format)
		}
		return nil
	})
	if err != nil {
		return err
	}
	candidates, rows, matchedRows, format, err := parseProxyIPNetTypePayload(body, wantedType, config.MaxCandidates)
	if err != nil {
		return err
	}
	if len(candidates) == 0 {
		return fmt.Errorf("OTC ProxyIP %s 读取 %d 条记录，分类 %s 匹配 %d 条有效 IP:端口；继续尝试后备地址", format, rows, wantedType, matchedRows)
	}
	if err := writeIPLibraryCandidates(fileName, ".proxyip-net-type-*", candidates); err != nil {
		return fmt.Errorf("保存 ProxyIP net_type=%s 候选失败: %w", wantedType, err)
	}
	printf("OTC ProxyIP 分类筛选完成：格式 %s，读取 %d 条记录，类别 %s 匹配 %d 条，去重后纳入 %d 个 IP:端口\n", format, rows, wantedType, matchedRows, len(candidates))
	return nil
}

func downloadProxyIPExitASNLibrary(downloadURL, fileName, wantedASN string) error {
	body, err := downloadWithIEProxyValidated(downloadURL, func(content []byte) error {
		return validateProxyIPCSVFormat(bytes.NewReader(content))
	})
	if err != nil {
		return err
	}
	candidates, err := parseProxyIPCSVByExitASN(bytes.NewReader(body), wantedASN, config.MaxCandidates)
	if err != nil {
		return err
	}
	if err := writeIPLibraryCandidates(fileName, ".proxyip-exit-asn-*", candidates); err != nil {
		return fmt.Errorf("保存 ProxyIP 出口 ASN 候选失败: %w", err)
	}
	printf("OTC ProxyIP 出口 %s 筛选完成：%d 个 IP:端口\n", wantedASN, len(candidates))
	return nil
}

func downloadCFMetaIPCSVLibrary(downloadURL, fileName string) error {
	body, err := downloadWithIEProxyValidated(downloadURL, func(content []byte) error {
		return validateCFMetaIPCSVFormat(bytes.NewReader(content))
	})
	if err != nil {
		return err
	}
	candidates, err := parseCFMetaIPCSV(bytes.NewReader(body), config.MaxCandidates)
	if err != nil {
		return err
	}
	if err := writeIPLibraryCandidates(fileName, ".cfmeta-proxyip-*", candidates); err != nil {
		return fmt.Errorf("保存社区 ProxyIP 候选失败: %w", err)
	}
	printf("社区 cf-meta-ip 数据转换完成：%d 个 IP:端口（使用 cf-meta-ip 列）\n", len(candidates))
	return nil
}

func csvFieldHasToken(value, wanted string) bool {
	for _, token := range strings.FieldsFunc(strings.ToUpper(value), func(r rune) bool {
		return !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'))
	}) {
		if token == wanted {
			return true
		}
	}
	return false
}

var sharedArtifactCacheLocks sync.Map

// sourceArtifactID returns a stable, human-readable identity for one upstream
// file. For raw GitHub URLs it excludes the branch/ref component and identifies
// the artifact by owner/repository/path. Other hosts retain host and path, with
// query parameters included when they may select different content.
func sourceArtifactID(downloadURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(downloadURL))
	if err != nil || parsed.Host == "" {
		return strings.TrimSpace(downloadURL)
	}
	host := strings.ToLower(parsed.Hostname())
	parts := strings.Split(strings.Trim(parsed.EscapedPath(), "/"), "/")
	if host == "raw.githubusercontent.com" && len(parts) >= 5 {
		// raw.githubusercontent.com/{owner}/{repo}/{ref}/{path...}
		identityParts := make([]string, 0, len(parts)-1)
		identityParts = append(identityParts, parts[:2]...)
		identityParts = append(identityParts, parts[3:]...)
		return strings.Join(identityParts, "/")
	}
	identity := strings.ToLower(parsed.Host) + parsed.EscapedPath()
	if parsed.RawQuery != "" {
		identity += "?" + parsed.RawQuery
	}
	return identity
}

func lockSharedArtifactCache(cachePath string) func() {
	value, _ := sharedArtifactCacheLocks.LoadOrStore(cachePath, &sync.Mutex{})
	lock := value.(*sync.Mutex)
	lock.Lock()
	return lock.Unlock
}

func sharedArtifactCachePath(downloadURL, sharedSourceID string) string {
	artifactID := sourceArtifactID(downloadURL)
	identity := strings.TrimSpace(sharedSourceID)
	if identity == "" {
		identity = artifactID
	} else {
		// Include the canonical artifact path as a guard: reusing an ID
		// accidentally for another file/repository must not share a cache.
		identity += "\n" + artifactID
	}
	hash := sha256.Sum256([]byte(identity))
	base := "source.bin"
	if parsed, err := url.Parse(downloadURL); err == nil {
		if name := filepath.Base(parsed.Path); name != "." && name != "/" && name != "" {
			base = name
		}
	}
	return dataPath(filepath.Join("source-cache", hex.EncodeToString(hash[:8])+"-"+base))
}

// loadSharedCSVSource downloads a structured upstream file once and reuses it
// across all line variants derived from that file. Cache locking is per artifact
// so independent GitHub files can be downloaded concurrently.
func loadSharedCSVSource(downloadURL, sharedSourceID string, maxAge time.Duration) ([]byte, error) {
	cachePath := sharedArtifactCachePath(downloadURL, sharedSourceID)
	unlock := lockSharedArtifactCache(cachePath)
	defer unlock()

	readValidCache := func() ([]byte, bool) {
		info, err := os.Stat(cachePath)
		if err != nil || info.IsDir() || info.Size() == 0 {
			return nil, false
		}
		body, err := os.ReadFile(cachePath)
		if err != nil || validateCFIPCSVFormat(bytes.NewReader(body)) != nil {
			return nil, false
		}
		return body, true
	}

	if body, ok := readValidCache(); ok {
		info, _ := os.Stat(cachePath)
		if maxAge <= 0 || (time.Since(info.ModTime()) >= 0 && time.Since(info.ModTime()) < maxAge) {
			printf("共享结构化表缓存命中：%s\n", filepath.Base(cachePath))
			return body, nil
		}
	}

	body, downloadErr := downloadWithIEProxyValidated(downloadURL, func(content []byte) error {
		return validateCFIPCSVFormat(bytes.NewReader(content))
	})
	if downloadErr != nil {
		if cached, ok := readValidCache(); ok {
			printf("共享结构化表更新失败，继续使用上次有效缓存：%s\n", filepath.Base(cachePath))
			return cached, nil
		}
		return nil, downloadErr
	}
	if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err != nil {
		return nil, fmt.Errorf("创建共享数据源缓存目录失败: %w", err)
	}
	if err := writeFileAtomic(cachePath, body, 0o600); err != nil {
		return nil, fmt.Errorf("保存共享 CSV 缓存失败: %w", err)
	}
	printf("共享结构化 CSV 已更新：%s（%d 字节）\n", filepath.Base(cachePath), len(body))
	return body, nil
}

func loadSharedTextSource(downloadURL, sharedSourceID string, maxAge time.Duration) ([]byte, error) {
	cachePath := sharedArtifactCachePath(downloadURL, sharedSourceID)
	unlock := lockSharedArtifactCache(cachePath)
	defer unlock()
	readValidCache := func() ([]byte, bool) {
		info, err := os.Stat(cachePath)
		if err != nil || info.IsDir() || info.Size() == 0 {
			return nil, false
		}
		body, err := os.ReadFile(cachePath)
		if err != nil || validateIPPortText(bytes.NewReader(body)) != nil {
			return nil, false
		}
		return body, true
	}
	if body, ok := readValidCache(); ok {
		info, _ := os.Stat(cachePath)
		if maxAge <= 0 || (time.Since(info.ModTime()) >= 0 && time.Since(info.ModTime()) < maxAge) {
			printf("可选分组 TXT 缓存命中：%s\n", filepath.Base(cachePath))
			return body, nil
		}
	}
	body, downloadErr := downloadWithIEProxyValidated(downloadURL, func(content []byte) error {
		return validateIPPortText(bytes.NewReader(content))
	})
	if downloadErr != nil {
		if cached, ok := readValidCache(); ok {
			printf("可选分组 TXT 更新失败，继续使用上次有效缓存：%s\n", filepath.Base(cachePath))
			return cached, nil
		}
		return nil, downloadErr
	}
	if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err != nil {
		return nil, fmt.Errorf("创建共享 TXT 缓存目录失败: %w", err)
	}
	if err := writeFileAtomic(cachePath, body, 0o600); err != nil {
		return nil, fmt.Errorf("保存共享 TXT 缓存失败: %w", err)
	}
	printf("共享可选 TXT 已更新：%s（%d 字节）\n", filepath.Base(cachePath), len(body))
	return body, nil
}

type tgASNDirectoryEntry struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Type        string `json:"type"`
	DownloadURL string `json:"download_url"`
}

type tgASNGroupCandidateSource struct {
	FileName   string
	Candidates []string
	IPs        []string
}

const maxTGASNGroupFiles = 12

func loadSharedJSONSource(downloadURL, sharedSourceID string, maxAge time.Duration, validate func([]byte) error) ([]byte, error) {
	cachePath := sharedArtifactCachePath(downloadURL, sharedSourceID)
	unlock := lockSharedArtifactCache(cachePath)
	defer unlock()
	readValidCache := func() ([]byte, bool) {
		info, err := os.Stat(cachePath)
		if err != nil || info.IsDir() || info.Size() == 0 {
			return nil, false
		}
		body, err := os.ReadFile(cachePath)
		if err != nil || validate(body) != nil {
			return nil, false
		}
		return body, true
	}
	if body, ok := readValidCache(); ok {
		info, _ := os.Stat(cachePath)
		if maxAge <= 0 || (time.Since(info.ModTime()) >= 0 && time.Since(info.ModTime()) < maxAge) {
			printf("GitHub ASN 附件目录缓存命中：%s\n", filepath.Base(cachePath))
			return body, nil
		}
	}
	body, downloadErr := downloadWithIEProxyValidated(downloadURL, validate)
	if downloadErr != nil {
		if cached, ok := readValidCache(); ok {
			printf("GitHub ASN 附件目录更新失败，继续使用上次有效目录缓存：%s\n", filepath.Base(cachePath))
			return cached, nil
		}
		return nil, downloadErr
	}
	if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err != nil {
		return nil, fmt.Errorf("创建 ASN 附件目录缓存失败: %w", err)
	}
	if err := writeFileAtomic(cachePath, body, 0o600); err != nil {
		return nil, fmt.Errorf("保存 ASN 附件目录缓存失败: %w", err)
	}
	printf("GitHub ASN 附件目录已更新：%s（%d 字节）\n", filepath.Base(cachePath), len(body))
	return body, nil
}

func parseTGASNDirectoryEntries(body []byte, wantedASN string) ([]tgASNDirectoryEntry, error) {
	wantedASN = strings.ToUpper(strings.TrimSpace(wantedASN))
	if !strings.HasPrefix(wantedASN, "AS") || len(wantedASN) < 3 {
		return nil, fmt.Errorf("ASN 分组目录筛选值无效: %q", wantedASN)
	}
	var entries []tgASNDirectoryEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("解析 GitHub ASN 附件目录失败: %w", err)
	}
	prefix := wantedASN + "_"
	const rawPrefix = "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips/"
	filtered := make([]tgASNDirectoryEntry, 0)
	for _, entry := range entries {
		name := strings.TrimSpace(entry.Name)
		if !strings.EqualFold(strings.TrimSpace(entry.Type), "file") || !strings.HasPrefix(strings.ToUpper(name), prefix) || !strings.EqualFold(filepath.Ext(name), ".txt") {
			continue
		}
		repoPath := strings.Trim(strings.TrimSpace(entry.Path), "/")
		if repoPath != "" && repoPath != "data/scan_ips/"+name {
			continue
		}
		downloadURL := strings.TrimSpace(entry.DownloadURL)
		parsedURL, urlErr := url.Parse(downloadURL)
		if urlErr != nil || parsedURL.Scheme != "https" || parsedURL.Host != "raw.githubusercontent.com" || !strings.HasPrefix(parsedURL.Path, "/sinspired/tg-proxy-fetcher/main/data/scan_ips/") || path.Base(parsedURL.Path) != name || !strings.HasPrefix(downloadURL, rawPrefix) {
			continue
		}
		filtered = append(filtered, tgASNDirectoryEntry{Name: name, Path: "data/scan_ips/" + name, Type: "file", DownloadURL: downloadURL})
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].Name < filtered[j].Name })
	return filtered, nil
}

func loadTGASNGroupCandidateSources(directoryURL, wantedASN string, maxAge time.Duration, fallbackPorts []int, candidateLimit int) ([]tgASNGroupCandidateSource, error) {
	if strings.TrimSpace(directoryURL) == "" {
		return nil, errors.New("未配置 TG ASN 分组目录 API")
	}
	indexURL := strings.TrimSpace(directoryURL)
	printf("正在查询 TG ASN 专属扫描附件目录（%s），筛选 %s_*.txt。\n", indexURL, strings.ToUpper(strings.TrimSpace(wantedASN)))
	indexBody, err := loadSharedJSONSource(indexURL, "tg-proxy-fetcher/data/scan_ips-directory", maxAge, func(body []byte) error {
		_, parseErr := parseTGASNDirectoryEntries(body, wantedASN)
		return parseErr
	})
	if err != nil {
		return nil, fmt.Errorf("读取 TG ASN 分组目录失败: %w", err)
	}
	entries, err := parseTGASNDirectoryEntries(indexBody, wantedASN)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("上游目录当前没有 %s_*.txt 专属扫描附件；TG README 说明此类附件需要上游官方 API/MTProto 模式生成", strings.ToUpper(strings.TrimSpace(wantedASN)))
	}
	if len(entries) > maxTGASNGroupFiles {
		printf("TG ASN 分组目录发现 %d 个 %s 附件；为控制下载量，本次最多读取前 %d 个。\n", len(entries), wantedASN, maxTGASNGroupFiles)
		entries = entries[:maxTGASNGroupFiles]
	}
	printf("TG ASN 分组目录发现 %d 个 %s 专属文件：%s\n", len(entries), wantedASN, strings.Join(func() []string {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name)
		}
		return names
	}(), ", "))

	type result struct {
		entry      tgASNDirectoryEntry
		candidates []string
		ips        []string
		err        error
	}
	results := make([]result, len(entries))
	var wg sync.WaitGroup
	for i, entry := range entries {
		i, entry := i, entry
		wg.Add(1)
		go func() {
			defer wg.Done()
			printf("并发下载 TG ASN 专属扫描附件：%s（%s）\n", entry.Name, entry.DownloadURL)
			body, fetchErr := loadSharedTextSource(entry.DownloadURL, "tg-proxy-fetcher/"+entry.Path, maxAge)
			if fetchErr != nil {
				results[i] = result{entry: entry, err: fetchErr}
				return
			}
			targets, parseErr := parseIPTargetsWithPortsLimited(bytes.NewReader(body), fallbackPorts, candidateLimit)
			if parseErr != nil {
				results[i] = result{entry: entry, err: parseErr}
				return
			}
			candidates := make([]string, 0, len(targets))
			ips := make([]string, 0, len(targets))
			seen := make(map[string]struct{}, len(targets))
			for _, target := range targets {
				ip := netip.MustParseAddr(target.IP).Unmap().String()
				if _, exists := seen[ip]; exists {
					continue
				}
				seen[ip] = struct{}{}
				ips = append(ips, ip)
				candidates = append(candidates, net.JoinHostPort(ip, strconv.Itoa(target.Port)))
			}
			results[i] = result{entry: entry, candidates: candidates, ips: ips}
		}()
	}
	wg.Wait()

	sources := make([]tgASNGroupCandidateSource, 0, len(results))
	var failures []error
	for _, item := range results {
		if item.err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", item.entry.Name, item.err))
			printf("TG ASN 专属附件下载/解析失败 %s：%v\n", item.entry.Name, item.err)
			continue
		}
		sources = append(sources, tgASNGroupCandidateSource{FileName: item.entry.Name, Candidates: item.candidates, IPs: item.ips})
	}
	if len(sources) == 0 {
		if len(failures) > 0 {
			return nil, errors.Join(failures...)
		}
		return nil, errors.New("已发现 ASN 专属附件，但没有解析出有效 IP:端口")
	}
	return sources, nil
}

func validateIPPortText(reader io.Reader) error {
	targets, err := parseIPTargetsWithPortsLimited(reader, defaultPorts(config), 2)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return errors.New("TXT 中没有有效 IP:端口候选")
	}
	return nil
}

func validateIPLibraryForSource(lib ipLibrary, fileName string) error {
	if strings.TrimSpace(lib.CSVASN) != "" || strings.TrimSpace(lib.ProxyIPExitASN) != "" || strings.TrimSpace(lib.ProxyIPNetType) != "" || strings.TrimSpace(lib.ProxyIPCSVFormat) != "" {
		file, err := os.Open(fileName)
		if err != nil {
			return err
		}
		defer file.Close()
		if err := validateIPPortText(file); err != nil {
			return fmt.Errorf("来源要求 IP:端口 候选，但文件格式不匹配: %w", err)
		}
		return nil
	}
	return validateIPLibraryFile(fileName, fileName)
}

func isCIDRPrefixListFile(fileName string) bool {
	file, err := os.Open(fileName)
	if err != nil {
		return false
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	found := false
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if _, err := netip.ParsePrefix(line); err != nil {
			return false
		}
		found = true
	}
	return found && scanner.Err() == nil
}

// Before CDN sources were separated, updated5 stored a successful CMIN2 BGP
// fallback under ip_TG-CMIN2.txt. Move that old CIDR cache to its dedicated
// carrier-CIDR filename so it is not mistaken for a TG-Proxy-Fetcher IP:port
// cache. This preserves useful local data while restoring strict source types.
func migrateLegacyCIDRFallbackCache(lib ipLibrary, oldPath string) (bool, error) {
	legacyTargetByName := map[string]string{
		"ip_TG-CMIN2.txt": "ip_AS58807_CMIN2_CIDR.txt",
	}
	targetName, ok := legacyTargetByName[filepath.Base(lib.Name)]
	if !ok || strings.TrimSpace(lib.CSVASN) == "" || !isCIDRPrefixListFile(oldPath) {
		return false, nil
	}
	targetPath := dataPath(targetName)
	if info, err := os.Stat(targetPath); err == nil && !info.IsDir() && info.Size() > 0 && isCIDRPrefixListFile(targetPath) {
		if err := os.Remove(oldPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		printf("发现旧版本 CMIN2 CIDR 缓存；专用 CIDR 缓存已存在，清理旧路径。\n")
		return true, nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	body, err := os.ReadFile(oldPath)
	if err != nil {
		return false, err
	}
	if err := writeFileAtomic(targetPath, body, 0o600); err != nil {
		return false, fmt.Errorf("迁移旧版 CIDR 缓存失败: %w", err)
	}
	if err := os.Remove(oldPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	printf("已将旧版 CMIN2 CIDR 缓存迁移到独立地址库：%s。\n", targetName)
	return true, nil
}

func appendUniqueIPPortStrings(destination *[]string, seenEndpoints, seenIPs map[string]struct{}, candidates []string, limit int) {
	for _, candidate := range candidates {
		addrPort, err := netip.ParseAddrPort(strings.TrimSpace(candidate))
		if err != nil {
			continue
		}
		ip := addrPort.Addr().Unmap().String()
		endpoint := net.JoinHostPort(ip, strconv.Itoa(int(addrPort.Port())))
		if _, exists := seenIPs[ip]; !exists {
			if limit > 0 && len(seenIPs) >= limit {
				continue
			}
			seenIPs[ip] = struct{}{}
		}
		if _, exists := seenEndpoints[endpoint]; exists {
			continue
		}
		seenEndpoints[endpoint] = struct{}{}
		*destination = append(*destination, endpoint)
	}
}

// downloadOptimizedLineLibrary combines the shared scan and daily-best CSVs
// with any specifically configured per-ASN scan attachment. CSV and TXT
// artifacts have independent shared caches; per-ASN TXT files remain optional.
func downloadOptimizedLineLibrary(lib ipLibrary, fileName string) error {
	type fetchKind int
	const (
		fetchStructuredCSV fetchKind = iota
		fetchSupplementalText
	)
	type fetchResult struct {
		label          string
		body           []byte
		err            error
		kind           fetchKind
		activeScanPool bool
	}
	if len(lib.URLs) == 0 {
		return errors.New("优化线路未配置 scan_ips.csv 地址")
	}
	type fetchSource struct {
		url            string
		label          string
		kind           fetchKind
		artifactID     string
		activeScanPool bool
	}
	urls := make([]fetchSource, 0, len(lib.URLs)+len(lib.AdditionalCSVURLs)+len(lib.SupplementalURLs))
	for index, sourceURL := range lib.URLs {
		artifactID := sourceArtifactID(sourceURL)
		if index == 0 && strings.TrimSpace(lib.SharedSourceID) != "" {
			artifactID = lib.SharedSourceID
		}
		label := "TG-Proxy-Fetcher scan_ips.csv"
		if index > 0 {
			label = "结构化 CSV"
		}
		urls = append(urls, fetchSource{url: sourceURL, label: label, kind: fetchStructuredCSV, artifactID: artifactID})
	}
	for _, sourceURL := range lib.AdditionalCSVURLs {
		urls = append(urls, fetchSource{url: sourceURL, label: "TG-Proxy-Fetcher cf_ips.csv", kind: fetchStructuredCSV, artifactID: sourceArtifactID(sourceURL)})
	}
	for _, sourceURL := range lib.SupplementalURLs {
		label := strings.TrimSpace(lib.SupplementalSourceName)
		if label == "" {
			label = "可选补充 TXT"
		}
		urls = append(urls, fetchSource{url: sourceURL, label: label, kind: fetchSupplementalText, artifactID: sourceArtifactID(sourceURL), activeScanPool: lib.SupplementalActiveScanPool})
	}

	results := make([]fetchResult, len(urls))
	var wg sync.WaitGroup
	for index, source := range urls {
		index, source := index, source
		wg.Add(1)
		go func() {
			defer wg.Done()
			printf("并发获取优化线路来源：%s（%s）\n", source.label, source.url)
			var body []byte
			var err error
			if source.kind == fetchStructuredCSV {
				body, err = loadSharedCSVSource(source.url, source.artifactID, lib.MaxAge)
			} else {
				body, err = loadSharedTextSource(source.url, source.artifactID, lib.MaxAge)
			}
			results[index] = fetchResult{
				label: source.label, body: body, err: err, kind: source.kind,
				activeScanPool: source.activeScanPool,
			}
		}()
	}
	wg.Wait()

	candidates := make([]string, 0)
	seenEndpoints := make(map[string]struct{})
	seenIPs := make(map[string]struct{})
	var sourceErrors []error
	csvHadNoMatch := false
	csvMatchedSources := 0
	textMatchedSources := 0
	csvEvidenceIPs := make(map[string]struct{})
	processResult := func(result fetchResult) {
		if result.err != nil {
			if result.kind == fetchStructuredCSV && isDefinitiveNoContent(result.err) {
				csvHadNoMatch = true
				printf("结构化表 %s 当前为空；这通常表示上游未生成附件扫描池，继续检查其他来源。\n", result.label)
				sourceErrors = append(sourceErrors, fmt.Errorf("%s 暂无数据: %w", result.label, result.err))
				return
			}
			if result.kind == fetchStructuredCSV {
				sourceErrors = append(sourceErrors, fmt.Errorf("%s: %w", result.label, result.err))
			} else {
				printf("可选线路附件 %s 当前不可用，继续使用其他来源：%v\n", result.label, result.err)
				sourceErrors = append(sourceErrors, fmt.Errorf("可选附件 %s: %w", result.label, result.err))
			}
			return
		}

		var parsed []string
		var parseErr error
		if result.kind == fetchStructuredCSV {
			parsed, parseErr = parseCFIPCSVByASNLimit(bytes.NewReader(result.body), lib.CSVASN, config.MaxCandidates)
			if errors.Is(parseErr, errNoMatchingIngressCandidates) {
				csvHadNoMatch = true
				printf("结构化表 %s 没有 %s 入口记录；继续检查其他候选文件。\n", result.label, lib.CSVASN)
				return
			}
			if parseErr == nil {
				csvMatchedSources++
			}
		} else if result.activeScanPool {
			var rawRecords, liveRecords int
			parsed, rawRecords, liveRecords, parseErr = parseTGScanPoolActiveCandidates(bytes.NewReader(result.body), defaultPorts(config), config.MaxCandidates)
			if parseErr == nil {
				textMatchedSources++
				lineName := strings.TrimSpace(lib.Label)
				if lineName == "" {
					lineName = "当前线路"
				}
				printf("%s 兜底源 %s：扫描池共 %d 条地址记录，其中‘存活节点’分组 %d 条；按剩余上限纳入 %d 个 IP:端口。该池为混合网络候选，不继承入口 ASN=%s。\n", lineName, result.label, rawRecords, liveRecords, len(parsed), lib.CSVASN)
			}
		} else {
			carrierTag := strings.TrimSpace(lib.SupplementalCarrierTag)
			if carrierTag != "" {
				var rawRecords, matchingRecords int
				parsed, rawRecords, matchingRecords, parseErr = parseIPPortCandidatesByCommentTag(bytes.NewReader(result.body), defaultPorts(config), config.MaxCandidates, carrierTag)
				if parseErr == nil {
					textMatchedSources++
					lineName := strings.TrimSpace(lib.Label)
					if lineName == "" {
						lineName = "当前线路"
					}
					printf("%s 补充源 %s：读取 %d 条记录，命中上游‘%s’分组 %d 条，解析并纳入 %d 个 IP:端口。该标签仅代表上游测试分组，不证明入口 ASN=%s。\n", lineName, result.label, rawRecords, carrierTag, matchingRecords, len(parsed), lib.CSVASN)
				}
			} else {
				var targets []IPPort
				targets, parseErr = parseIPTargetsWithPortsLimited(bytes.NewReader(result.body), defaultPorts(config), config.MaxCandidates)
				for _, target := range targets {
					parsed = append(parsed, net.JoinHostPort(target.IP, strconv.Itoa(target.Port)))
				}
				if parseErr == nil {
					textMatchedSources++
				}
			}
		}
		if parseErr != nil {
			sourceErrors = append(sourceErrors, fmt.Errorf("解析 %s: %w", result.label, parseErr))
			return
		}
		if result.kind == fetchStructuredCSV {
			for _, endpoint := range parsed {
				host, _, splitErr := net.SplitHostPort(endpoint)
				if splitErr != nil {
					continue
				}
				if address, addressErr := netip.ParseAddr(host); addressErr == nil && address.IsValid() {
					csvEvidenceIPs[address.Unmap().String()] = struct{}{}
				}
			}
		}
		appendUniqueIPPortStrings(&candidates, seenEndpoints, seenIPs, parsed, config.MaxCandidates)
	}

	// Process exact CSV claims first, then upstream ASN-split scan attachments,
	// and only then the mixed live scan pool. This prevents a large generic pool
	// from filling MaxCandidates before the line-specific source is considered.
	for _, result := range results {
		if result.kind == fetchStructuredCSV {
			processResult(result)
		}
	}

	var groupedASNFiles []optimizedLineGroupEvidence
	if strings.TrimSpace(lib.SupplementalASNDirectoryURL) != "" {
		groupSources, groupErr := loadTGASNGroupCandidateSources(
			lib.SupplementalASNDirectoryURL, lib.CSVASN, lib.MaxAge,
			defaultPorts(config), config.MaxCandidates,
		)
		if groupErr != nil {
			printf("未能发现/读取 %s 专属扫描附件：%v\n", lib.CSVASN, groupErr)
			sourceErrors = append(sourceErrors, fmt.Errorf("%s ASN 分组附件: %w", lib.CSVASN, groupErr))
		} else {
			for _, source := range groupSources {
				groupedASNFiles = append(groupedASNFiles, optimizedLineGroupEvidence{
					ASN: strings.ToUpper(strings.TrimSpace(lib.CSVASN)), FileName: source.FileName,
					IPs: append([]string(nil), source.IPs...),
				})
				textMatchedSources++
			}
			addedBySource := appendTGASNGroupCandidatesRoundRobin(&candidates, seenEndpoints, seenIPs, groupSources, config.MaxCandidates)
			for index, source := range groupSources {
				added := 0
				if index < len(addedBySource) {
					added = addedBySource[index]
				}
				printf("TG ASN 专属附件 %s（%s）：解析 %d 个 IP:端口，本轮公平合并新增 %d 个；该标签来自上游 AS 文件名分组，不等同于本机 BGP/Traceroute 实测。\n", source.FileName, lib.CSVASN, len(source.Candidates), added)
			}
		}
	}

	for _, result := range results {
		if result.kind == fetchSupplementalText {
			processResult(result)
		}
	}

	if len(candidates) == 0 {
		if csvHadNoMatch {
			noMatchErr := fmt.Errorf("%w：当前结构化 CSV 中没有 %s 入口候选，也未获得可用的同 ASN 专属分组 TXT。", errNoMatchingIngressCandidates, lib.CSVASN)
			if len(sourceErrors) > 0 {
				return errors.Join(noMatchErr, errors.Join(sourceErrors...))
			}
			return noMatchErr
		}
		if len(sourceErrors) > 0 {
			return errors.Join(sourceErrors...)
		}
		return errors.New("优化线路数据源没有产生有效 IP:端口候选")
	}
	if err := writeIPLibraryCandidates(fileName, ".optimized-line-merged-*", candidates); err != nil {
		return fmt.Errorf("保存优化线路候选失败: %w", err)
	}
	// Evidence sidecars are restricted to IPs that actually made it into the
	// final deduplicated/capped candidate file.
	candidateIPs := make(map[string]struct{}, len(candidates))
	for _, endpoint := range candidates {
		if addressPort, parseErr := netip.ParseAddrPort(endpoint); parseErr == nil {
			candidateIPs[addressPort.Addr().Unmap().String()] = struct{}{}
		}
	}
	for index := range groupedASNFiles {
		filtered := groupedASNFiles[index].IPs[:0]
		for _, ip := range groupedASNFiles[index].IPs {
			if _, exists := candidateIPs[ip]; exists {
				filtered = append(filtered, ip)
			}
		}
		groupedASNFiles[index].IPs = filtered
	}
	if err := writeOptimizedLineEvidenceWithGroups(fileName, lib, csvEvidenceIPs, groupedASNFiles); err != nil {
		// Candidate availability is more important than optional metadata. A
		// missing/mismatched sidecar safely disables exact ASN attribution.
		_ = os.Remove(optimizedLineEvidencePath(fileName))
		printf("保存入口 ASN 证据失败；候选仍可测速，但本次不对其作精确 ASN 标注：%v\n", err)
	}
	printf("优化线路 %s 汇总完成：%d 个结构化 CSV、%d 个 ASN 专属/混合补充来源，合并去重 %d 个 IP:端口；其中 %d 个 IP 来自 CSV 入口 ASN 字段，%d 个 IP 来自按 ASN 命名的上游分组附件；混合扫描池候选不继承目标 ASN 标签。\n", lib.Label, csvMatchedSources, textMatchedSources, len(candidates), len(csvEvidenceIPs), countGroupedASNIPs(groupedASNFiles))
	if len(sourceErrors) > 0 {
		printf("%s 的部分可选数据文件不可用，已保留其他成功来源的候选。\n", lib.Label)
	}
	return nil
}

// appendTGASNGroupCandidatesRoundRobin merges multiple same-ASN attachment
// files fairly. A large first ISP file must not consume the entire global
// candidate budget before sibling files get a chance to contribute.
func appendTGASNGroupCandidatesRoundRobin(destination *[]string, seenEndpoints, seenIPs map[string]struct{}, sources []tgASNGroupCandidateSource, limit int) []int {
	addedBySource := make([]int, len(sources))
	positions := make([]int, len(sources))
	for {
		if limit > 0 && len(seenIPs) >= limit {
			break
		}
		advanced := false
		for index, source := range sources {
			if positions[index] >= len(source.Candidates) {
				continue
			}
			candidate := source.Candidates[positions[index]]
			positions[index]++
			advanced = true
			before := len(*destination)
			appendUniqueIPPortStrings(destination, seenEndpoints, seenIPs, []string{candidate}, limit)
			if len(*destination) > before {
				addedBySource[index]++
			}
			if limit > 0 && len(seenIPs) >= limit {
				break
			}
		}
		if !advanced {
			break
		}
	}
	return addedBySource
}

// parseTGScanPoolActiveCandidates extracts only the upstream section explicitly
// marked as live/healthy. Buffer or unverified sections are never treated as
// live candidates. Older unsectioned files remain supported as a compatibility
// fallback, but a sectioned file without a live section fails closed.
func parseTGScanPoolActiveCandidates(reader io.Reader, fallbackPorts []int, limit int) ([]string, int, int, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	var activeLines []string
	rawRecords := 0
	liveRecords := 0
	hasKnownSections := false
	inLiveSection := false
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			heading := strings.TrimSpace(strings.TrimLeft(line, "# 	"))
			lower := strings.ToLower(heading)
			if strings.Contains(heading, "存活节点") || strings.Contains(lower, "alive nodes") || strings.Contains(lower, "live nodes") {
				if !hasKnownSections {
					activeLines = activeLines[:0]
				}
				hasKnownSections = true
				inLiveSection = true
				continue
			}
			if strings.Contains(heading, "缓冲节点") || strings.Contains(heading, "待验证") || strings.Contains(heading, "失败节点") || strings.Contains(lower, "buffer nodes") || strings.Contains(lower, "pending nodes") || strings.Contains(lower, "failed nodes") {
				if !hasKnownSections {
					activeLines = activeLines[:0]
				}
				hasKnownSections = true
				inLiveSection = false
				continue
			}
			// A new top-level section after the live group ends the live section.
			if inLiveSection && (strings.Contains(heading, "节点") || strings.Contains(lower, "nodes")) {
				inLiveSection = false
			}
			continue
		}
		rawRecords++
		if !hasKnownSections || inLiveSection {
			activeLines = append(activeLines, line)
			if hasKnownSections {
				liveRecords++
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, rawRecords, liveRecords, err
	}
	if hasKnownSections && liveRecords == 0 {
		return nil, rawRecords, 0, errors.New("TG 全网扫描池存在分组标记，但没有可读取的‘存活节点’分组；为避免把缓冲节点误当成存活候选，已停止导入")
	}
	targets, err := parseIPTargetsWithPortsLimited(strings.NewReader(strings.Join(activeLines, "\n")), fallbackPorts, limit)
	if err != nil {
		return nil, rawRecords, liveRecords, err
	}
	candidates := make([]string, 0, len(targets))
	for _, target := range targets {
		candidates = append(candidates, net.JoinHostPort(target.IP, strconv.Itoa(target.Port)))
	}
	if len(candidates) == 0 {
		return nil, rawRecords, liveRecords, errors.New("TG 全网扫描池的存活节点分组没有解析出有效 IP:端口")
	}
	return candidates, rawRecords, liveRecords, nil
}

// parseIPPortCandidatesByCommentTag reads a tagged text feed such as CleanIP's
// "IP:port#source | carrier | upstream-delay" format. It intentionally uses
// the upstream carrier label only as a candidate-generation hint; it does not
// convert that label into an ASN or a route-path claim.
func parseIPPortCandidatesByCommentTag(reader io.Reader, fallbackPorts []int, limit int, wantedTag string) ([]string, int, int, error) {
	wantedTag = strings.TrimSpace(wantedTag)
	if wantedTag == "" {
		return nil, 0, 0, errors.New("补充候选分组标签为空")
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	seenIPs := make(map[string]struct{})
	seenEndpoints := make(map[string]struct{})
	candidates := make([]string, 0)
	rawRecords, matchingRecords := 0, 0
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rawRecords++
		addressText, annotation, hasAnnotation := strings.Cut(line, "#")
		if !hasAnnotation {
			continue
		}
		annotationParts := strings.Split(annotation, "|")
		if len(annotationParts) < 2 || !strings.Contains(strings.TrimSpace(annotationParts[1]), wantedTag) {
			continue
		}
		matchingRecords++
		remaining := 0
		if limit > 0 {
			remaining = limit - len(seenIPs)
			if remaining <= 0 {
				continue
			}
		}
		targets, err := parseIPTargetsWithPortsLimited(strings.NewReader(strings.TrimSpace(addressText)), fallbackPorts, remaining)
		if err != nil {
			continue
		}
		for _, target := range targets {
			ip := netip.MustParseAddr(target.IP).Unmap().String()
			endpoint := net.JoinHostPort(ip, strconv.Itoa(target.Port))
			if _, exists := seenIPs[ip]; !exists {
				if limit > 0 && len(seenIPs) >= limit {
					continue
				}
				seenIPs[ip] = struct{}{}
			}
			if _, exists := seenEndpoints[endpoint]; exists {
				continue
			}
			seenEndpoints[endpoint] = struct{}{}
			candidates = append(candidates, endpoint)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, rawRecords, matchingRecords, err
	}
	return candidates, rawRecords, matchingRecords, nil
}

func downloadCSVASNLibrary(downloadURL, fileName, asn, sharedSourceID string, maxAge time.Duration) error {
	return downloadOptimizedLineLibrary(ipLibrary{
		Name: fileName, CSVASN: asn, SharedSourceID: sharedSourceID, URLs: []string{downloadURL}, MaxAge: maxAge,
	}, fileName)
}

var nonPublicAnnouncedPrefixes = func() []netip.Prefix {
	raw := []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"224.0.0.0/4", "240.0.0.0/4",
		"::/96", "64:ff9b:1::/48", "100::/64", "2001:db8::/32", "2001::/23", "2002::/16",
	}
	prefixes := make([]netip.Prefix, 0, len(raw))
	for _, item := range raw {
		prefixes = append(prefixes, netip.MustParsePrefix(item))
	}
	return prefixes
}()

func isScannableAnnouncedPrefix(prefix netip.Prefix) bool {
	if !prefix.IsValid() {
		return false
	}
	prefix = prefix.Masked()
	addr := prefix.Addr()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if (addr.Is4() && prefix.Bits() < 8) || (addr.Is6() && prefix.Bits() < 16) {
		return false
	}
	for _, special := range nonPublicAnnouncedPrefixes {
		if prefix.Overlaps(special) {
			return false
		}
	}
	return true
}

func parseRIPEstatAnnouncedPrefixes(body []byte, wantedASN string) ([]string, error) {
	var response struct {
		Status string `json:"status"`
		Data   struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, fmt.Errorf("解析 RIPEstat ASN 前缀响应失败: %w", err)
	}
	if response.Status != "ok" {
		return nil, fmt.Errorf("RIPEstat 返回状态异常: %q", response.Status)
	}
	wantedASN = strings.ToUpper(strings.TrimSpace(wantedASN))
	if !strings.HasPrefix(wantedASN, "AS") {
		return nil, fmt.Errorf("ASN 格式无效: %s", wantedASN)
	}
	seen := make(map[string]struct{}, len(response.Data.Prefixes))
	prefixes := make([]string, 0, len(response.Data.Prefixes))
	for _, item := range response.Data.Prefixes {
		prefix, parseErr := netip.ParsePrefix(strings.TrimSpace(item.Prefix))
		if parseErr != nil {
			continue
		}
		prefix = prefix.Masked()
		// Keep globally routable candidates only. A route can still be announced
		// accidentally for special-use space, so reject known documentation,
		// benchmarking, shared, transition, and reserved ranges explicitly.
		if !isScannableAnnouncedPrefix(prefix) {
			continue
		}
		value := prefix.String()
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		prefixes = append(prefixes, value)
	}
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("RIPEstat 当前没有返回 %s 的有效全球单播前缀", wantedASN)
	}
	if len(prefixes) > 10000 {
		return nil, fmt.Errorf("RIPEstat 返回前缀数量异常: %d", len(prefixes))
	}
	return prefixes, nil
}

func parseIPVersePrefixList(reader io.Reader, wantedASN string) ([]string, error) {
	wantedASN = strings.ToUpper(strings.TrimSpace(wantedASN))
	if !strings.HasPrefix(wantedASN, "AS") {
		return nil, fmt.Errorf("ASN 格式无效: %s", wantedASN)
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	seen := make(map[string]struct{})
	prefixes := make([]string, 0)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		prefix, err := netip.ParsePrefix(line)
		if err != nil {
			continue
		}
		prefix = prefix.Masked()
		if !isScannableAnnouncedPrefix(prefix) {
			continue
		}
		value := prefix.String()
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		prefixes = append(prefixes, value)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("读取 ipverse %s 前缀列表失败: %w", wantedASN, err)
	}
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("ipverse 当前没有返回 %s 的有效全球单播前缀", wantedASN)
	}
	return prefixes, nil
}

// supplementalASNCIDRSeeds are deliberately partial route hints from
// Raymond520888/ip-Batch-Track. They are never described as complete ASN space
// and are only merged alongside live IPVerse/RIPEstat/RouteViews announcements;
// a seed-only result is never written or treated as current BGP evidence.
var supplementalASNCIDRSeeds = map[string][]string{
	// This is only a narrow, currently observed AS58807 route hint. The
	// previous 223.120.0.0/16 seed was too broad: current BGP origin data
	// identifies 223.120.128.0/17 as AS58807, while the lower half is not
	// originated by AS58807. AS4809 is intentionally not seeded here; use
	// live IPVerse/RIPEstat/RouteViews announcements rather than an old IRR
	// route object as proof of a currently originated prefix.
	"AS4134":  {"202.97.0.0/16"},
	"AS4837":  {"219.158.0.0/16"},
	"AS9808":  {"221.183.0.0/16"},
	"AS9929":  {"218.105.0.0/16"},
	"AS58807": {"223.120.128.0/17"},
}

func normalizedASNCIDRSeeds(wantedASN string) []string {
	wantedASN = strings.ToUpper(strings.TrimSpace(wantedASN))
	seen := make(map[string]struct{})
	seeds := make([]string, 0, len(supplementalASNCIDRSeeds[wantedASN]))
	for _, raw := range supplementalASNCIDRSeeds[wantedASN] {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !isScannableAnnouncedPrefix(prefix) {
			continue
		}
		value := prefix.Masked().String()
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		seeds = append(seeds, value)
	}
	return seeds
}

func parseRouteViewsASNPrefixes(body []byte, wantedASN string) ([]string, error) {
	wantedASN = strings.ToUpper(strings.TrimSpace(wantedASN))
	if !strings.HasPrefix(wantedASN, "AS") || strings.TrimPrefix(wantedASN, "AS") == "" {
		return nil, fmt.Errorf("ASN 格式无效: %s", wantedASN)
	}
	var raw []string
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("解析 RouteViews %s 前缀响应失败: %w", wantedASN, err)
	}
	seen := make(map[string]struct{}, len(raw))
	prefixes := make([]string, 0, len(raw))
	for _, item := range raw {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil {
			continue
		}
		prefix = prefix.Masked()
		if !isScannableAnnouncedPrefix(prefix) {
			continue
		}
		value := prefix.String()
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		prefixes = append(prefixes, value)
	}
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("RouteViews 当前没有返回 %s 的有效全球单播前缀", wantedASN)
	}
	if len(prefixes) > 20000 {
		return nil, fmt.Errorf("RouteViews 返回前缀数量异常: %d", len(prefixes))
	}
	return prefixes, nil
}

func downloadRouteViewsASNCIDRs(asnNumber string) ([]string, error) {
	waitRouteViewsRateLimit()
	url := "https://api.routeviews.org/asn/" + strings.TrimSpace(asnNumber)
	body, err := downloadWithIEProxy(url)
	if err != nil {
		return nil, err
	}
	return parseRouteViewsASNPrefixes(body, "AS"+strings.TrimSpace(asnNumber))
}

func downloadBGPPrefixLibrary(downloadURL, fileName, wantedASN string) error {
	body, err := downloadWithIEProxy(downloadURL)
	if err != nil {
		return err
	}
	prefixes, err := parseRIPEstatAnnouncedPrefixes(body, wantedASN)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(fileName), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(fileName), ".bgp-prefix-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	writer := bufio.NewWriter(tmp)
	for _, prefix := range prefixes {
		if _, err := writer.WriteString(prefix + "\n"); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := validateIPLibraryFile(tmpName, fileName); err != nil {
		return fmt.Errorf("RIPEstat 前缀文件校验失败: %w", err)
	}
	if err := replaceFile(tmpName, fileName); err != nil {
		return fmt.Errorf("保存 RIPEstat 前缀文件失败: %w", err)
	}
	printf("RIPEstat %s 当前前缀更新完成：%d 条\n", wantedASN, len(prefixes))
	return nil
}

func downloadCombinedASNCIDRLibrary(fileName, wantedASN, ripeURL string) error {
	wantedASN = strings.ToUpper(strings.TrimSpace(wantedASN))
	asnNumber := strings.TrimPrefix(wantedASN, "AS")
	if asnNumber == "" || asnNumber == wantedASN {
		return errors.New("ASN 为空或格式无效，无法下载 BGP 前缀")
	}
	type sourceResult struct {
		name     string
		prefixes []string
		err      error
		kind     string
	}
	sources := []struct {
		name string
		url  string
		kind string
	}{
		{name: "IPVerse IPv4", url: "https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/as/" + asnNumber + "/ipv4-aggregated.txt", kind: "ipverse"},
		{name: "IPVerse IPv6", url: "https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/as/" + asnNumber + "/ipv6-aggregated.txt", kind: "ipverse"},
		{name: "RouteViews API", url: "https://api.routeviews.org/asn/" + asnNumber, kind: "routeviews"},
	}
	if strings.TrimSpace(ripeURL) != "" {
		sources = append(sources, struct {
			name string
			url  string
			kind string
		}{name: "RIPEstat", url: ripeURL, kind: "ripe"})
	}

	results := make([]sourceResult, len(sources))
	var wg sync.WaitGroup
	for index, source := range sources {
		index, source := index, source
		wg.Add(1)
		go func() {
			defer wg.Done()
			if source.kind == "routeviews" {
				prefixes, err := downloadRouteViewsASNCIDRs(asnNumber)
				results[index] = sourceResult{name: source.name, prefixes: prefixes, err: err, kind: source.kind}
				return
			}
			body, err := downloadWithIEProxy(source.url)
			if err != nil {
				results[index] = sourceResult{name: source.name, err: err, kind: source.kind}
				return
			}
			var prefixes []string
			if source.kind == "ipverse" {
				prefixes, err = parseIPVersePrefixList(bytes.NewReader(body), wantedASN)
			} else {
				prefixes, err = parseRIPEstatAnnouncedPrefixes(body, wantedASN)
			}
			results[index] = sourceResult{name: source.name, prefixes: prefixes, err: err, kind: source.kind}
		}()
	}
	wg.Wait()

	seen := make(map[string]struct{})
	merged := make([]string, 0)
	var sourceErrors []error
	ipverseCount, ripeCount, routeViewsCount := 0, 0, 0
	for _, result := range results {
		if result.err != nil {
			sourceErrors = append(sourceErrors, fmt.Errorf("%s: %w", result.name, result.err))
			continue
		}
		for _, prefix := range result.prefixes {
			if _, exists := seen[prefix]; exists {
				continue
			}
			seen[prefix] = struct{}{}
			merged = append(merged, prefix)
			switch result.kind {
			case "ipverse":
				ipverseCount++
			case "routeviews":
				routeViewsCount++
			default:
				ripeCount++
			}
		}
	}

	seeds := normalizedASNCIDRSeeds(wantedASN)
	seedCount := 0
	for _, prefix := range seeds {
		if _, exists := seen[prefix]; exists {
			continue
		}
		seen[prefix] = struct{}{}
		merged = append(merged, prefix)
		seedCount++
	}

	// A seed-only refresh is never BGP evidence. Do not write or version a
	// cache unless at least one live announcement feed returned usable prefixes.
	// If a validated recent cache already exists, the caller may keep using it
	// under the normal seven-day stale-cache policy.
	dynamicPrefixCount := ipverseCount + ripeCount + routeViewsCount
	if dynamicPrefixCount == 0 {
		return fmt.Errorf("%s 本轮没有动态 BGP 前缀数据；拒绝将仅含 %d 条人工种子的结果写成有效路由缓存", wantedASN, seedCount)
	}

	if len(merged) == 0 {
		if len(sourceErrors) == 0 {
			return fmt.Errorf("%s 没有可用 BGP 前缀，且没有配置补充种子", wantedASN)
		}
		return fmt.Errorf("IPVerse / RIPEstat / RouteViews 均未能取得 %s 的有效 CIDR：%w", wantedASN, errors.Join(sourceErrors...))
	}
	if len(merged) > 20000 {
		return fmt.Errorf("合并后的 %s 前缀数量异常: %d", wantedASN, len(merged))
	}
	if err := os.MkdirAll(filepath.Dir(fileName), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(fileName), ".asn-prefix-merged-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	writer := bufio.NewWriter(tmp)
	for _, prefix := range merged {
		if _, err := writer.WriteString(prefix + "\n"); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := replaceFile(tmpName, fileName); err != nil {
		return fmt.Errorf("替换 ASN CIDR 文件失败: %w", err)
	}
	printf("ASN %s 前缀合并完成：IPVerse %d，RIPEstat %d，RouteViews %d，补充种子 %d，总计 %d。\n", wantedASN, ipverseCount, ripeCount, routeViewsCount, seedCount, len(merged))
	if len(sourceErrors) > 0 {
		printf("ASN %s 的部分动态前缀来源不可用，已保留其他来源及补充种子。\n", wantedASN)
	}
	if seedCount > 0 {
		printf("注意：%s 含 %d 条人工补充的部分网段种子，不能视为该 ASN 的完整地址范围。\n", wantedASN, seedCount)
	}
	return nil
}

func replaceFile(tempName, fileName string) error {
	renameErr := os.Rename(tempName, fileName)
	if renameErr == nil {
		return nil
	}
	info, statErr := os.Stat(fileName)
	if statErr != nil {
		return errors.Join(renameErr, statErr)
	}
	if info.IsDir() {
		return fmt.Errorf("目标路径是目录: %s", fileName)
	}

	// Windows 不允许 Rename 覆盖已存在目标；先备份旧文件，失败时回滚。
	backup, err := os.CreateTemp(filepath.Dir(fileName), ".replace-backup-*")
	if err != nil {
		return fmt.Errorf("创建备份路径失败: %w", err)
	}
	backupName := backup.Name()
	if err := backup.Close(); err != nil {
		_ = os.Remove(backupName)
		return err
	}
	if err := os.Remove(backupName); err != nil {
		return err
	}
	if err := os.Rename(fileName, backupName); err != nil {
		return fmt.Errorf("备份旧文件失败: %w", err)
	}
	if err := os.Rename(tempName, fileName); err != nil {
		if restoreErr := os.Rename(backupName, fileName); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("恢复旧文件失败: %w", restoreErr))
		}
		return err
	}
	_ = os.Remove(backupName)
	return nil
}

func libraryCacheRevisionPath(fileName string) string {
	return fileName + ".cache-revision"
}

func libraryCacheRevisionMatches(lib ipLibrary, fileName string) bool {
	revision := strings.TrimSpace(lib.CacheRevision)
	if revision == "" {
		return true
	}
	body, err := os.ReadFile(libraryCacheRevisionPath(fileName))
	return err == nil && strings.TrimSpace(string(body)) == revision
}

func writeLibraryCacheRevision(lib ipLibrary, fileName string) error {
	revision := strings.TrimSpace(lib.CacheRevision)
	if revision == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(fileName), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(libraryCacheRevisionPath(fileName), []byte(revision+"\n"), 0o600)
}

func checkIPLib(lib ipLibrary) error {
	fileName := dataPath(lib.Name)
	if strings.TrimSpace(lib.CSVASN) != "" {
		if _, err := migrateLegacyCIDRFallbackCache(lib, fileName); err != nil {
			printf("迁移旧版 CIDR 缓存失败，将按当前优化线路规则重新获取：%v\n", err)
		}
	}
	if info, err := os.Stat(fileName); err == nil {
		if info.IsDir() {
			return fmt.Errorf("%s 是目录，不是 IP 库文件", fileName)
		}
		age := time.Since(info.ModTime())
		revisionOK := libraryCacheRevisionMatches(lib, fileName)
		if info.Size() > 0 && !revisionOK {
			printf("\033[33m本地候选缓存 %s 的规则版本与当前来源不一致，拒绝复用并重新筛选\033[0m\n", fileName)
		}
		if info.Size() > 0 && revisionOK && age >= 0 && age < lib.MaxAge {
			if err := validateIPLibraryForSource(lib, fileName); err == nil {
				printf("\033[90m%s 已存在且未过期，跳过下载\033[0m\n", fileName)
				return nil
			}
			printf("\033[33m本地 IP 库 %s 无效，尝试重新下载\033[0m\n", fileName)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("检查文件失败: %w", err)
	}

	info, statErr := os.Stat(fileName)
	hasFallback := statErr == nil && !info.IsDir() && info.Size() > 0 && libraryCacheRevisionMatches(lib, fileName) && validateIPLibraryForSource(lib, fileName) == nil
	if hasFallback && (strings.TrimSpace(lib.IPVerseASN) != "" || strings.TrimSpace(lib.BGPASN) != "") {
		age := time.Since(info.ModTime())
		hasFallback = age >= 0 && age <= supplementalASNCacheMaxStale
	}
	var errs []error
	if asn := strings.TrimSpace(lib.IPVerseASN); asn != "" {
		ripeURL := ""
		if len(lib.URLs) > 0 {
			ripeURL = lib.URLs[0]
		}
		asnPrefixCacheMu.Lock()
		downloadErr := downloadCombinedASNCIDRLibrary(fileName, asn, ripeURL)
		asnPrefixCacheMu.Unlock()
		if downloadErr == nil {
			if count, countErr := countScannableASNPrefixes(fileName); countErr != nil {
				return fmt.Errorf("更新后的 ASN CIDR 文件没有有效全球单播前缀: %w", countErr)
			} else {
				printf("ASN %s CIDR 文件校验通过：%d 条可扫描全球单播前缀。\n", asn, count)
			}
			if err := writeLibraryCacheRevision(lib, fileName); err != nil {
				return fmt.Errorf("写入 ASN CIDR 缓存版本标记失败: %w", err)
			}
			return nil
		} else {
			printf("\033[33mASN CIDR 多源获取失败（IPVerse + RIPEstat + RouteViews），不表示该 ASN 没有公告网段: %v\033[0m\n", downloadErr)
			errs = append(errs, downloadErr)
		}
		if hasFallback {
			printf("\033[33mBGP 数据源更新失败，继续使用缓存的 CIDR 文件: %s\033[0m\n", lib.Name)
			return nil
		}
		return fmt.Errorf("所有 ASN CIDR 数据源均不可用: %w", errors.Join(errs...))
	}
	if asn := strings.TrimSpace(lib.CSVASN); asn != "" {
		printf("\033[90m线路候选只接受共享结构化表中入口 ASN=%s 的逐行记录，以及上游实际存在的同 ASN 专属附件；不使用混合扫描池。来源：%s。\033[0m\n", asn, lib.SharedSourceID)
	}
	for _, source := range lib.URLs {
		printf("\033[90m正在下载 %s: %s\033[0m\n", lib.Name, source)
		var downloadErr error
		switch {
		case strings.TrimSpace(lib.CSVASN) != "":
			downloadErr = downloadOptimizedLineLibrary(lib, fileName)
		case strings.TrimSpace(lib.ProxyIPNetType) != "":
			downloadErr = downloadProxyIPNetTypeLibrary(source, fileName, lib.ProxyIPNetType)
		case strings.TrimSpace(lib.ProxyIPExitASN) != "":
			downloadErr = downloadProxyIPExitASNLibrary(source, fileName, lib.ProxyIPExitASN)
		case strings.EqualFold(strings.TrimSpace(lib.ProxyIPCSVFormat), "cf-meta-ip"):
			downloadErr = downloadCFMetaIPCSVLibrary(source, fileName)
		case strings.TrimSpace(lib.BGPASN) != "":
			downloadErr = downloadBGPPrefixLibrary(source, fileName, lib.BGPASN)
		default:
			downloadErr = downloadFile(source, fileName)
		}
		if downloadErr != nil {
			if errors.Is(downloadErr, errNoMatchingIngressCandidates) {
				if hasFallback {
					printf("\033[33m共享表已成功读取，但没有当前线路的新候选；继续使用上次有效的本地候选：%s\033[0m\n", lib.Name)
					return nil
				}
				return fmt.Errorf("共享表读取成功，但当前线路没有预筛候选：%w", downloadErr)
			}
			printf("\033[90m下载或解析失败: %v\033[0m\n", downloadErr)
			errs = append(errs, downloadErr)
			continue
		}
		if err := writeLibraryCacheRevision(lib, fileName); err != nil {
			return fmt.Errorf("写入 IP 库规则版本失败: %w", err)
		}
		return nil
	}

	if hasFallback {
		printf("\033[33m更新失败，继续使用已有 IP 库: %s\033[0m\n", lib.Name)
		return nil
	}
	return fmt.Errorf("所有下载地址均失败: %w", errors.Join(errs...))
}

func parseLocations(body []byte) (map[string]location, error) {
	var list []location
	if err := json.Unmarshal(body, &list); err == nil {
		result := make(map[string]location, len(list))
		for _, loc := range list {
			loc.Iata = strings.ToUpper(strings.TrimSpace(loc.Iata))
			if loc.Iata != "" {
				result[loc.Iata] = loc
			}
		}
		if len(result) > 0 {
			return result, nil
		}
	}

	var records map[string]struct {
		Place   string  `json:"place"`
		PlaceZH string  `json:"place_zh"`
		Lat     float64 `json:"lat"`
		Lng     float64 `json:"lng"`
		Cca2    string  `json:"cca2"`
		Region  string  `json:"region"`
		City    string  `json:"city"`
	}
	if err := json.Unmarshal(body, &records); err != nil {
		return nil, fmt.Errorf("不支持的位置数据格式: %w", err)
	}

	result := make(map[string]location, len(records))
	for code, item := range records {
		code = strings.ToUpper(strings.TrimSpace(code))
		if code == "" || (item.Cca2 == "" && item.Region == "" && item.Place == "" && item.City == "") {
			continue
		}
		city := strings.TrimSpace(item.City)
		if city == "" {
			city = strings.TrimSpace(item.Place)
			if city == "" {
				city = strings.TrimSpace(item.PlaceZH)
			}
			if index := strings.LastIndex(city, ","); index >= 0 {
				city = strings.TrimSpace(city[:index])
			}
		}
		result[code] = location{
			Iata: code, Lat: item.Lat, Lon: item.Lng,
			Cca2:   strings.ToUpper(strings.TrimSpace(item.Cca2)),
			Region: strings.TrimSpace(item.Region), City: city,
		}
	}
	if len(result) == 0 {
		return nil, errors.New("位置数据库为空")
	}
	return result, nil
}

func locationsJSONSources() []string {
	return []string{
		// This mirror has been confirmed by Android runtime logs to return the
		// complete location dataset. Prefer it over the Cloudflare endpoint,
		// which currently returns a WAF HTTP 403 for this application request.
		"https://iata.isteed.cc/cloudflare-iata-full.json",
		// GitHub Raw is the second source and can use the built-in GitHub proxy
		// group after the direct origin request fails.
		"https://raw.githubusercontent.com/LufsX/Cloudflare-Data-Center-IATA-Code-list/main/cloudflare-iata-full.json",
		// Keep the official endpoint as a final attempt; HTTP/2 cannot bypass
		// its access policy, so it should not block known-good mirrors.
		locationsJsonUrl,
	}
}

func locationsJsonDownload() error {
	const cacheAge = 7 * 24 * time.Hour
	fileName := dataPath("locations.json")
	locationMap = nil
	var cached map[string]location

	if info, err := os.Stat(fileName); err == nil && !info.IsDir() {
		if body, readErr := os.ReadFile(fileName); readErr == nil {
			if parsed, parseErr := parseLocations(body); parseErr == nil {
				cached = parsed
				age := time.Since(info.ModTime())
				if age >= 0 && age < cacheAge {
					locationMap = cached
					printf("\033[32m本地位置数据库加载成功，共 %d 条记录\033[0m\n", len(locationMap))
					return nil
				}
				println("\033[90m本地位置数据库超过 7 天，尝试更新...\033[0m")
			} else {
				printf("\033[90m本地位置数据库无效: %v\033[0m\n", parseErr)
			}
		} else {
			printf("\033[90m读取本地位置数据库失败: %v\033[0m\n", readErr)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		println("\033[90m本地 locations.json 不存在，准备下载...\033[0m")
	} else if err != nil {
		printf("\033[90m检查本地位置数据库失败: %v\033[0m\n", err)
	}

	for _, source := range locationsJSONSources() {
		printf("\033[90m正在尝试下载位置数据库: %s\033[0m\n", source)
		body, err := downloadWithIEProxyValidated(source, func(content []byte) error {
			_, parseErr := parseLocations(content)
			return parseErr
		})
		if err != nil {
			printf("\033[90m下载失败: %v\033[0m\n", err)
			continue
		}
		parsed, err := parseLocations(body)
		if err != nil {
			printf("\033[90m解析失败: %v\033[0m\n", err)
			continue
		}
		locationMap = parsed
		if err := writeFileAtomic(fileName, body, 0644); err != nil {
			printf("\033[90m保存位置数据库失败: %v\033[0m\n", err)
		}
		printf("\033[32m位置数据库加载成功，共 %d 条记录\033[0m\n", len(locationMap))
		printf("\033[32m数据来源: %s\033[0m\n", source)
		return nil
	}
	if len(cached) > 0 {
		locationMap = cached
		printf("\033[33m远程数据源均不可用，使用本地缓存，共 %d 条记录\033[0m\n", len(locationMap))
		return nil
	}
	if parsed, err := parseLocations(embeddedLocationsJSON); err == nil {
		locationMap = parsed
		printf("\033[33m远程数据源和本地缓存均不可用，使用内置位置数据库，共 %d 条记录\033[0m\n", len(locationMap))
		return nil
	}
	return errors.New("所有位置数据库数据源均不可用，且没有有效的本地缓存或内置数据库")
}

func writeFileAtomic(fileName string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(fileName), ".locations-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return replaceFile(tmpName, fileName)
}

func checkURLDirect(rawURL string, timeout time.Duration) bool {
	transport := &http.Transport{Proxy: nil, TLSHandshakeTimeout: timeout}
	client := &http.Client{Timeout: timeout, Transport: transport}
	defer transport.CloseIdleConnections()
	resp, err := client.Get(rawURL)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	return resp.StatusCode >= 200 && resp.StatusCode < 500
}

// 这里不判断系统代理是否开启，也不把 Google 可达等同于 TUN 已开启。
func autoNetworkDetection() bool {
	println("\033[90m正在检测直连网络环境（不使用系统代理）...\033[0m")
	googleOK := checkURLDirect("https://www.google.com", 3*time.Second)
	baiduOK := checkURLDirect("https://www.baidu.com", 4*time.Second)
	if !googleOK && !baiduOK {
		println("\033[31m直连网络不可用，请检查网络或路由设置。\033[0m")
		return false
	}
	printf("\033[32m直连网络检测正常（Google:%t，Baidu:%t）；IP 扫描不会主动使用系统代理。\033[0m\n", googleOK, baiduOK)
	return true
}

type progressDisplay struct {
	label   string
	total   int
	done    int
	success int
	step    int
}

func newProgressDisplay(label string, total int) *progressDisplay {
	p := &progressDisplay{label: label, total: total, step: max(1, total/100)}
	p.render()
	return p
}

func (p *progressDisplay) Update(success bool, detail string) {
	p.done++
	if success {
		p.success++
	}
	emitProgress(Progress{Phase: "latency", Done: p.done, Total: p.total, Alive: p.success})
	if detail != "" {
		// 成功结果单独占一行，进度始终固定在最后一行。
		printf("\r\033[2K%s\n", detail)
		p.render()
		return
	}
	if p.done%p.step == 0 || p.done == p.total {
		p.render()
	}
}

func (p *progressDisplay) render() {
	if p.total <= 0 {
		return
	}
	percent := float64(p.done) / float64(p.total) * 100
	filled := min(28, int(percent/100*28))
	bar := strings.Repeat("■", filled) + strings.Repeat("▣", 28-filled)
	printf("\r\033[2K%s %s %6.2f%% %d/%d 存活:%d", p.label, bar, percent, p.done, p.total, p.success)
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (p *progressDisplay) Finish() {
	p.render()
	println()
}

func (p *progressDisplay) FinishEarly(message string) {
	if p.done > 0 {
		// The remaining source candidates were intentionally not dispatched.
		// Report the completed probe batch as 100% instead of leaving the
		// progress indicator looking like a failed/incomplete scan.
		p.total = p.done
	}
	p.render()
	println()
	if message != "" {
		println(message)
	}
	emitProgress(Progress{Phase: "latency", Done: p.done, Total: p.total, Alive: p.success, Message: message})
}

func limitAvailableTargets(results []latencyTestResult, limit int) []latencyTestResult {
	if limit <= 0 || len(results) <= limit {
		return results
	}
	// Keep the best completed targets rather than whichever goroutines happened
	// to finish first. Further tie-breaking is shared with the speed-test stage.
	sort.SliceStable(results, func(i, j int) bool {
		return routeEvidencePreferred(results[i], results[j])
	})
	return results[:limit]
}

func runLatencyScan(ctx context.Context, jobs []probeJob) []latencyTestResult {
	if len(jobs) == 0 {
		return nil
	}
	workers := min(config.MaxThreads, len(jobs))
	if config.AvailableTargets > 0 {
		// Bound the in-flight overshoot when the requested number of usable
		// targets is much smaller than the configured latency concurrency.
		workers = min(workers, config.AvailableTargets)
	}
	jobCh := make(chan probeJob)
	resultCh := make(chan scanOutcome, workers)
	stopDispatch := make(chan struct{})
	var wg sync.WaitGroup

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case job, ok := <-jobCh:
					if !ok {
						return
					}
					result, alive := testTarget(ctx, job)
					// Preserve every probe that completed before cancellation. The
					// collector remains active until all workers have returned.
					resultCh <- scanOutcome{result: result, ok: alive}
				}
			}
		}()
	}
	go func() {
		defer close(jobCh)
		for _, job := range jobs {
			select {
			case jobCh <- job:
			case <-ctx.Done():
				return
			case <-stopDispatch:
				return
			}
			if ctx.Err() != nil {
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(resultCh)
	}()

	progress := newProgressDisplay("TCP/HTTP", len(jobs))
	results := make([]latencyTestResult, 0, len(jobs)/8)
	failureStages := make(map[string]int)
	partialTCPAttempts := 0
	httpRetryRecovered := 0
	targetReached := false
	dispatchStopped := false
	for outcome := range resultCh {
		var detail string
		if outcome.ok {
			results = append(results, outcome.result)
			if config.AvailableTargets > 0 && len(results) >= config.AvailableTargets {
				targetReached = true
				if !dispatchStopped {
					close(stopDispatch)
					dispatchStopped = true
				}
			}
			if outcome.result.tcpAttempts > 0 && outcome.result.tcpReceived < outcome.result.tcpAttempts {
				partialTCPAttempts++
			}
			if outcome.result.httpRetries > 0 {
				httpRetryRecovered++
			}
		} else if outcome.result.probeFailureStage != "" {
			failureStages[outcome.result.probeFailureStage]++
		}
		if outcome.ok {
			r := outcome.result
			if r.country != "" {
				detail = fmt.Sprintf("-IP %-15s 端口 %-5d 位置:%2s %3s TCP %3d ms [HTTP %3d ms]", r.ip, r.port, r.country, r.dataCenter, r.tcpDuration.Milliseconds(), r.latency.Milliseconds())
			} else {
				detail = fmt.Sprintf("-IP %-15s 端口 %-5d 位置信息未知 TCP %3d ms [HTTP %3d ms]", r.ip, r.port, r.tcpDuration.Milliseconds(), r.latency.Milliseconds())
			}
			if r.httpRetries > 0 {
				detail += fmt.Sprintf(" [HTTP 重试恢复 %d]", r.httpRetries)
			}
		}
		progress.Update(outcome.ok, detail)
	}
	if targetReached {
		beforeLimit := len(results)
		results = limitAvailableTargets(results, config.AvailableTargets)
		progress.FinishEarly(fmt.Sprintf("可用目标已达到上限 %d；停止派发后续候选，保留已完成任务中延迟较低的 %d 个目标（本批共完成 %d 个可用目标）。", config.AvailableTargets, len(results), beforeLimit))
	} else {
		progress.Finish()
	}
	if len(failureStages) > 0 || partialTCPAttempts > 0 || httpRetryRecovered > 0 {
		parts := make([]string, 0, len(failureStages)+2)
		for _, stage := range []string{"tcp_unreachable", "tcp_loss", "tcp_latency", "http_request", "http_transport", "http_body", "http_latency", "http_response", "location_filter", "context", "invalid_target"} {
			if count := failureStages[stage]; count > 0 {
				label := map[string]string{
					"tcp_unreachable": "TCP 全部连接失败", "tcp_loss": "TCP 丢包超过阈值", "tcp_latency": "TCP 延迟超限",
					"http_request": "HTTP 请求构造失败", "http_transport": "HTTP/TLS 建连或握手失败", "http_body": "HTTP 响应读取失败", "http_latency": "HTTP 响应超时/延迟超限",
					"http_response": "Cloudflare 响应校验未通过", "location_filter": "地区筛选未通过", "context": "任务取消/超时", "invalid_target": "目标参数无效",
				}[stage]
				parts = append(parts, fmt.Sprintf("%s %d", label, count))
			}
		}
		if partialTCPAttempts > 0 {
			parts = append(parts, fmt.Sprintf("TCP 部分探测成功仍通过 %d（允许不超过配置丢包阈值）", partialTCPAttempts))
		}
		if httpRetryRecovered > 0 {
			parts = append(parts, fmt.Sprintf("HTTP/TLS 首次失败、重试恢复 %d", httpRetryRecovered))
		}
		printf("[连通性诊断] %s。统计单位为 IP:端口任务；IP 情报接口失败不计入连通性失败。\n", strings.Join(parts, " · "))
	}
	printf("TCP/HTTP 延迟检测完成：存活 %d/%d\n\n", len(results), len(jobs))
	return results
}

type scanOutcome struct {
	result latencyTestResult
	ok     bool
}

func tcping(ctx context.Context, ip string, port int) (bool, time.Duration) {
	start := time.Now()
	dialCtx, cancel := context.WithTimeout(ctx, tcpTimeout)
	defer cancel()
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return false, 0
	}
	_ = conn.Close()
	return true, time.Since(start)
}

func tcpSamplesWithinLossLimit(attempts, received int, lossLimit float64) bool {
	if attempts <= 0 || received <= 0 || received > attempts {
		return false
	}
	if lossLimit < 0 {
		lossLimit = 0
	}
	if lossLimit > 1 {
		lossLimit = 1
	}
	loss := float64(attempts-received) / float64(attempts)
	// The configured loss limit is inclusive. With the default 4 attempts and
	// 50% limit, two successful TCP connects are exactly on the boundary and
	// must not be rejected as a failure.
	return loss <= lossLimit
}

func medianDuration(samples []time.Duration) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	ordered := append([]time.Duration(nil), samples...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	middle := len(ordered) / 2
	if len(ordered)%2 == 1 {
		return ordered[middle]
	}
	return ordered[middle-1] + (ordered[middle]-ordered[middle-1])/2
}

func testTarget(ctx context.Context, job probeJob) (latencyTestResult, bool) {
	ip, port := job.IP, job.Port
	result := latencyTestResult{ip: ip, port: port, tls: job.TLS}
	if net.ParseIP(ip) == nil || port < 1 || port > 65535 {
		result.probeFailureStage = "invalid_target"
		return result, false
	}
	pingTimes := config.TCPAttempts
	if pingTimes < 1 {
		pingTimes = 4
	}
	result.tcpAttempts = pingTimes
	tcpSamples := make([]time.Duration, 0, pingTimes)
	for range pingTimes {
		if ctx.Err() != nil {
			result.probeFailureStage = "context"
			result.tcpReceived = len(tcpSamples)
			return result, false
		}
		if ok, delay := tcping(ctx, ip, port); ok {
			tcpSamples = append(tcpSamples, delay)
		}
	}
	received := len(tcpSamples)
	result.tcpReceived = received
	if received == 0 {
		result.probeFailureStage = "tcp_unreachable"
		return result, false
	}
	if !tcpSamplesWithinLossLimit(pingTimes, received, config.LossLimit) {
		result.probeFailureStage = "tcp_loss"
		return result, false
	}
	tcpDuration := medianDuration(tcpSamples)
	result.tcpDuration = tcpDuration
	if tcpDuration > time.Duration(config.TCPLimit)*time.Millisecond {
		result.probeFailureStage = "tcp_latency"
		return result, false
	}

	protocol := "http://"
	if job.TLS {
		protocol = "https://"
	}
	targetURL := protocol + requestURL
	customDomainProbe := config.SNIDomain != ""
	if customDomainProbe {
		probePath := config.ProbePath
		if probePath == "" {
			probePath = "/"
		}
		targetURL = protocol + config.SNIDomain + probePath
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: tcpTimeout, KeepAlive: 30 * time.Second}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip, strconv.Itoa(port)))
		},
		TLSHandshakeTimeout:   httpTimeout,
		ResponseHeaderTimeout: httpTimeout,
		DisableKeepAlives:     true,
	}
	if job.TLS && customDomainProbe {
		// The request URL keeps the SNI host; req.Host may be overridden below.
		// This explicitly prevents an HTTP Host override from changing TLS SNI.
		transport.TLSClientConfig = customProbeTLSConfig(config)
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   httpTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	const maxHTTPProbeAttempts = 2
	for attempt := 1; attempt <= maxHTTPProbeAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			result.probeFailureStage = "context"
			return result, false
		}
		result.httpAttempts++
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if reqErr != nil {
			result.probeFailureStage = "http_request"
			return result, false
		}
		if customDomainProbe && config.HTTPHost != "" {
			req.Host = config.HTTPHost
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

		start := time.Now()
		resp, requestErr := client.Do(req)
		if requestErr != nil {
			result.probeFailureStage = "http_transport"
			if attempt < maxHTTPProbeAttempts {
				result.httpRetries++
				if !waitForHTTPProbeRetry(ctx) {
					result.probeFailureStage = "context"
					return result, false
				}
				continue
			}
			return result, false
		}

		body, bodyErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		statusCode := resp.StatusCode
		responseHeader := resp.Header.Clone()
		_ = resp.Body.Close()
		if bodyErr != nil {
			result.probeFailureStage = "http_body"
			if attempt < maxHTTPProbeAttempts {
				result.httpRetries++
				if !waitForHTTPProbeRetry(ctx) {
					result.probeFailureStage = "context"
					return result, false
				}
				continue
			}
			return result, false
		}

		latency := time.Since(start)
		if latency > maxDuration || latency > time.Duration(config.HTTPLimit)*time.Millisecond {
			result.probeFailureStage = "http_latency"
			if attempt < maxHTTPProbeAttempts {
				result.httpRetries++
				if !waitForHTTPProbeRetry(ctx) {
					result.probeFailureStage = "context"
					return result, false
				}
				continue
			}
			return result, false
		}

		colo := ""
		if customDomainProbe {
			probeResponse := &http.Response{StatusCode: statusCode, Header: responseHeader}
			if !isValidCustomDomainResponse(probeResponse, body) {
				result.probeFailureStage = "http_response"
				if attempt < maxHTTPProbeAttempts {
					result.httpRetries++
					if !waitForHTTPProbeRetry(ctx) {
						result.probeFailureStage = "context"
						return result, false
					}
					continue
				}
				return result, false
			}
			colo = extractColoFromCFRay(responseHeader.Get("CF-Ray"))
		} else if statusCode == http.StatusOK {
			colo = extractColo(body)
		} else if !job.TLS && statusCode >= http.StatusMultipleChoices && statusCode < http.StatusBadRequest {
			// A proxied HTTP hostname may redirect to HTTPS. The redirect still
			// confirms that the HTTP port reached Cloudflare when CF-Ray is present.
			colo = extractColoFromCFRay(responseHeader.Get("CF-Ray"))
		} else {
			result.probeFailureStage = "http_response"
			if attempt < maxHTTPProbeAttempts {
				result.httpRetries++
				if !waitForHTTPProbeRetry(ctx) {
					result.probeFailureStage = "context"
					return result, false
				}
				continue
			}
			return result, false
		}
		if colo == "" {
			result.probeFailureStage = "http_response"
			if attempt < maxHTTPProbeAttempts {
				result.httpRetries++
				if !waitForHTTPProbeRetry(ctx) {
					result.probeFailureStage = "context"
					return result, false
				}
				continue
			}
			return result, false
		}

		loc, found := locationMap[colo]
		known := found && loc.Cca2 != ""
		if !locationPassesFilters(colo, loc, known, countries, excludedCountries) {
			result.probeFailureStage = "location_filter"
			return result, false
		}

		result.dataCenter = colo
		result.region, result.country, result.city = loc.Region, loc.Cca2, loc.City
		result.latency = latency
		result.probeFailureStage = ""
		return result, true
	}
	return result, false
}

func waitForHTTPProbeRetry(ctx context.Context) bool {
	timer := time.NewTimer(120 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

func normalizeSNIDomain(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if strings.Contains(raw, "://") || strings.ContainsAny(raw, "/?#@\\") {
		return "", errors.New("域名只填写主机名，不要填写协议、路径或端口")
	}
	parsed, err := url.Parse("https://" + raw)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Port() != "" {
		return "", errors.New("域名格式无效")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil {
		return "", errors.New("必须填写有效域名，不能填写 IP 地址")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("域名格式无效")
		}
		for _, ch := range label {
			if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-') {
				return "", errors.New("仅支持 ASCII 域名；国际化域名请先转换为 Punycode")
			}
		}
	}
	return host, nil
}

func customProbeTLSConfig(opts Options) *tls.Config {
	if opts.SNIDomain == "" {
		return nil
	}
	return &tls.Config{
		ServerName: opts.SNIDomain,
		MinVersion: tls.VersionTLS12,
	}
}

func normalizeCustomProbeOptions(opts *Options) error {
	if opts == nil {
		return errors.New("自定义域名探测配置为空")
	}
	domain, err := normalizeSNIDomain(opts.SNIDomain)
	if err != nil {
		return fmt.Errorf("SNI 无效: %w", err)
	}
	opts.SNIDomain = domain
	if domain != "" && !opts.EnableTLS {
		return errors.New("填写自有域名 SNI 时必须启用 TLS 检测")
	}

	host := strings.TrimSpace(opts.HTTPHost)
	probePath := strings.TrimSpace(opts.ProbePath)
	if domain == "" {
		if host != "" || probePath != "" {
			return errors.New("HTTP Host 和探测路径覆盖需要先填写自有域名 SNI")
		}
		return nil
	}
	if host != "" {
		host, err = normalizeSNIDomain(host)
		if err != nil {
			return fmt.Errorf("HTTP Host 无效: %w", err)
		}
	}
	opts.HTTPHost = host
	if probePath == "" {
		opts.ProbePath = "/"
		return nil
	}
	path, err := normalizeProbePath(probePath)
	if err != nil {
		return err
	}
	opts.ProbePath = path
	return nil
}

func normalizeProbePath(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "/", nil
	}
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\\#\r\n\t ") {
		return "", errors.New("探测路径必须以单个 / 开头，不能包含主机名、空格、反斜杠或片段标记")
	}
	parsed, err := url.ParseRequestURI(raw)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.Fragment != "" || parsed.Path == "" || !strings.HasPrefix(parsed.Path, "/") {
		return "", errors.New("探测路径格式无效，请填写 /path 或 /path?key=value")
	}
	return parsed.RequestURI(), nil
}

func isValidCustomDomainResponse(resp *http.Response, body []byte) bool {
	if resp == nil || strings.TrimSpace(resp.Header.Get("CF-Ray")) == "" {
		return false
	}
	// A live Cloudflare edge may correctly return 404 at the origin root when
	// the tunnel only serves a configured transport path. CF-Ray confirms that
	// the request reached the Cloudflare proxy; 403 and 5xx remain failures.
	if resp.StatusCode < http.StatusOK || (resp.StatusCode >= http.StatusBadRequest && resp.StatusCode != http.StatusNotFound) {
		return false
	}
	lowerBody := strings.ToLower(string(body))
	for _, code := range []string{"1000", "1001", "1002", "1016", "1020", "1034", "1101", "1102"} {
		if strings.Contains(lowerBody, "error code: "+code) {
			return false
		}
	}
	return true
}

func extractColoFromCFRay(ray string) string {
	_, colo, ok := strings.Cut(strings.TrimSpace(ray), "-")
	if !ok {
		return ""
	}
	if index := strings.LastIndexByte(colo, '-'); index >= 0 {
		colo = colo[index+1:]
	}
	colo = strings.ToUpper(strings.TrimSpace(colo))
	if len(colo) != 3 {
		return ""
	}
	for _, ch := range colo {
		if ch < 'A' || ch > 'Z' {
			return ""
		}
	}
	return colo
}

func extractColo(body []byte) string {
	text := string(body)
	if !strings.Contains(text, "uag=Mozilla/5.0") {
		return ""
	}
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && key == "colo" && len(value) == 3 {
			return strings.ToUpper(value)
		}
	}
	return ""
}

func normalizeDownloadURL(rawURL string, tlsEnabled bool) (string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if !strings.Contains(rawURL, "://") {
		scheme := "http://"
		if tlsEnabled {
			scheme = "https://"
		}
		rawURL = scheme + rawURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", fmt.Errorf("测速 URL 无效: %q", rawURL)
	}
	expectedScheme := "http"
	if tlsEnabled {
		expectedScheme = "https"
	}
	if !strings.EqualFold(parsed.Scheme, expectedScheme) {
		return "", fmt.Errorf("测速 URL 协议与当前检测端口不匹配：该目标需要 %s", expectedScheme)
	}
	return parsed.String(), nil
}
