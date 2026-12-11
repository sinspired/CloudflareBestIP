package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mattn/go-ieproxy"
	"github.com/sinspired/CloudflareBestIP/internal/githubproxy"
)

func newIEProxyClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 ieproxy.GetProxyFunc(),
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

// 元数据下载允许使用系统代理；IP 探测和测速使用独立的 Proxy:nil Transport。
func downloadWithIEProxy(downloadURL string) ([]byte, error) {
	body, err := downloadWithIEProxyOnce(downloadURL)
	if err == nil || !githubproxy.IsGitHubURL(downloadURL) {
		return body, err
	}
	return retryGitHubProxy(downloadURL, err, downloadWithIEProxyOnce)
}

func downloadWithIEProxyOnce(downloadURL string) ([]byte, error) {
	const maxBodySize = 4 << 20
	client := newIEProxyClient(20 * time.Second)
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
	printf("\033[90m元数据下载协议: %s\033[0m\n", resp.Proto)

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize+1))
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}
	if len(body) == 0 || len(body) > maxBodySize {
		return nil, fmt.Errorf("响应体大小无效: %d bytes", len(body))
	}
	return body, nil
}

func downloadFile(downloadURL, fileName string) error {
	err := downloadFileOnce(downloadURL, fileName)
	if err == nil || !githubproxy.IsGitHubURL(downloadURL) {
		return err
	}
	_, retryErr := retryGitHubProxy(downloadURL, err, func(url string) ([]byte, error) {
		if err := downloadFileOnce(url, fileName); err != nil {
			return nil, err
		}
		return []byte("ok"), nil
	})
	return retryErr
}

func downloadFileOnce(downloadURL, fileName string) error {
	const maxFileSize = 128 << 20

	client := newIEProxyClient(2 * time.Minute)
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
	for attempt := 0; attempt < 2; attempt++ {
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
		printf("\033[90mGitHub 原地址不可用，代理组已选中 %s，开始重试: %s\033[0m\n", proxy, originURL)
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

func checkIPLib(lib ipLibrary) error {
	fileName := dataPath(lib.Name)
	if info, err := os.Stat(fileName); err == nil {
		if info.IsDir() {
			return fmt.Errorf("%s 是目录，不是 IP 库文件", fileName)
		}
		age := time.Since(info.ModTime())
		if info.Size() > 0 && age >= 0 && age < lib.MaxAge {
			if err := validateIPLibraryFile(fileName, fileName); err == nil {
				printf("\033[90m%s 已存在且未过期，跳过下载\033[0m\n", fileName)
				return nil
			}
			printf("\033[33m本地 IP 库 %s 无效，尝试重新下载\033[0m\n", fileName)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("检查文件失败: %w", err)
	}

	info, statErr := os.Stat(fileName)
	hasFallback := statErr == nil && !info.IsDir() && info.Size() > 0 && validateIPLibraryFile(fileName, fileName) == nil
	var errs []error
	for _, source := range lib.URLs {
		printf("\033[90m正在下载 %s: %s\033[0m\n", lib.Name, source)
		if err := downloadFile(source, fileName); err != nil {
			printf("\033[90m下载失败: %v\033[0m\n", err)
			errs = append(errs, err)
			continue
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
		body, err := downloadWithIEProxy(source)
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

func runLatencyScan(ctx context.Context, jobs []probeJob) []latencyTestResult {
	if len(jobs) == 0 {
		return nil
	}
	workers := min(config.MaxThreads, len(jobs))
	jobCh := make(chan probeJob)
	resultCh := make(chan scanOutcome, workers)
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
		for _, job := range jobs {
			select {
			case jobCh <- job:
			case <-ctx.Done():
				break
			}
			if ctx.Err() != nil {
				break
			}
		}
		close(jobCh)
		wg.Wait()
		close(resultCh)
	}()

	progress := newProgressDisplay("TCP/HTTP", len(jobs))
	results := make([]latencyTestResult, 0, len(jobs)/8)
	for outcome := range resultCh {
		var detail string
		if outcome.ok {
			results = append(results, outcome.result)
			r := outcome.result
			if r.country != "" {
				detail = fmt.Sprintf("-IP %-15s 端口 %-5d 位置:%2s %3s TCP %3d ms [HTTP %3d ms]", r.ip, r.port, r.country, r.dataCenter, r.tcpDuration.Milliseconds(), r.latency.Milliseconds())
			} else {
				detail = fmt.Sprintf("-IP %-15s 端口 %-5d 位置信息未知 TCP %3d ms [HTTP %3d ms]", r.ip, r.port, r.tcpDuration.Milliseconds(), r.latency.Milliseconds())
			}
		}
		progress.Update(outcome.ok, detail)
	}
	progress.Finish()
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

func testTarget(ctx context.Context, job probeJob) (latencyTestResult, bool) {
	ip, port := job.IP, job.Port
	if net.ParseIP(ip) == nil || port < 1 || port > 65535 {
		return latencyTestResult{}, false
	}
	pingTimes := config.TCPAttempts
	if pingTimes < 1 {
		pingTimes = 4
	}
	var received int
	var totalDelay time.Duration
	for range pingTimes {
		if ctx.Err() != nil {
			return latencyTestResult{}, false
		}
		if ok, delay := tcping(ctx, ip, port); ok {
			received++
			totalDelay += delay
		}
	}
	loss := float64(pingTimes-received) / float64(pingTimes)
	if received == 0 || loss >= config.LossLimit {
		return latencyTestResult{}, false
	}
	tcpDuration := totalDelay / time.Duration(received)
	if tcpDuration > time.Duration(config.TCPLimit)*time.Millisecond {
		return latencyTestResult{}, false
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return latencyTestResult{}, false
	}
	if customDomainProbe && config.HTTPHost != "" {
		req.Host = config.HTTPHost
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return latencyTestResult{}, false
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return latencyTestResult{}, false
	}

	latency := time.Since(start)
	if latency > maxDuration || latency > time.Duration(config.HTTPLimit)*time.Millisecond {
		return latencyTestResult{}, false
	}
	colo := ""
	if customDomainProbe {
		if !isValidCustomDomainResponse(resp, body) {
			return latencyTestResult{}, false
		}
		colo = extractColoFromCFRay(resp.Header.Get("CF-Ray"))
	} else if resp.StatusCode == http.StatusOK {
		colo = extractColo(body)
	} else if !job.TLS && resp.StatusCode >= http.StatusMultipleChoices && resp.StatusCode < http.StatusBadRequest {
		// A proxied HTTP hostname may redirect to HTTPS. The redirect still
		// confirms that the HTTP port reached Cloudflare when CF-Ray is present.
		colo = extractColoFromCFRay(resp.Header.Get("CF-Ray"))
	} else {
		return latencyTestResult{}, false
	}
	if colo == "" {
		return latencyTestResult{}, false
	}

	loc, found := locationMap[colo]
	known := found && loc.Cca2 != ""
	if (len(countries) > 0 || len(excludedCountries) > 0) && !known {
		return latencyTestResult{}, false
	}
	if known && containsIgnoreCase(excludedCountries, loc.Cca2) {
		return latencyTestResult{}, false
	}
	if len(countries) > 0 && !containsIgnoreCase(countries, loc.Cca2) {
		return latencyTestResult{}, false
	}

	return latencyTestResult{
		ip: ip, port: port, tls: job.TLS, dataCenter: colo,
		region: loc.Region, country: loc.Cca2, city: loc.City,
		latency: latency, tcpDuration: tcpDuration,
	}, true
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
