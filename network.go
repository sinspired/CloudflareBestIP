package main

import (
	"bufio"
	"context"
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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mattn/go-ieproxy"
)

func newIEProxyClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 ieproxy.GetProxyFunc(),
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       30 * time.Second,
		},
	}
}

func setBrowserHeaders(req *http.Request) {
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
}

// 元数据下载允许使用系统代理；IP 探测和测速使用独立的 Proxy:nil Transport。
func downloadWithIEProxy(downloadURL string) ([]byte, error) {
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
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("HTTP %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}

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
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("HTTP %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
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

	fmt.Printf("下载完成: %s (%d bytes)\n", fileName, n)
	return nil
}

func validateIPLibraryFile(tempName, fileName string) error {
	file, err := os.Open(tempName)
	if err != nil {
		return err
	}
	defer file.Close()

	if strings.EqualFold(filepath.Ext(fileName), ".zip") {
		header := make([]byte, 4)
		if _, err := io.ReadFull(file, header); err != nil || string(header[:2]) != "PK" {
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
	if info, err := os.Stat(lib.Name); err == nil {
		if info.IsDir() {
			return fmt.Errorf("%s 是目录，不是 IP 库文件", lib.Name)
		}
		age := time.Since(info.ModTime())
		if !info.IsDir() && info.Size() > 0 && age >= 0 && age < lib.MaxAge {
			if err := validateIPLibraryFile(lib.Name, lib.Name); err == nil {
				fmt.Printf("\033[90m%s 已存在且未过期，跳过下载\033[0m\n", lib.Name)
				return nil
			}
			fmt.Printf("\033[33m本地 IP 库 %s 无效，尝试重新下载\033[0m\n", lib.Name)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("检查文件失败: %w", err)
	}

	info, statErr := os.Stat(lib.Name)
	hasFallback := statErr == nil && !info.IsDir() && info.Size() > 0 && validateIPLibraryFile(lib.Name, lib.Name) == nil
	var errs []error
	for _, source := range lib.URLs {
		fmt.Printf("\033[90m正在下载 %s: %s\033[0m\n", lib.Name, source)
		if err := downloadFile(source, lib.Name); err != nil {
			fmt.Printf("\033[90m下载失败: %v\033[0m\n", err)
			errs = append(errs, err)
			continue
		}
		return nil
	}
	if hasFallback {
		fmt.Printf("\033[33m更新失败，继续使用已有 IP 库: %s\033[0m\n", lib.Name)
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
			Cca2: strings.ToUpper(strings.TrimSpace(item.Cca2)),
			Region: strings.TrimSpace(item.Region), City: city,
		}
	}
	if len(result) == 0 {
		return nil, errors.New("位置数据库为空")
	}
	return result, nil
}

func locationsJsonDownload() error {
	const (
		fileName = "locations.json"
		cacheAge = 7 * 24 * time.Hour
	)
	locationMap = nil
	var cached map[string]location

	if info, err := os.Stat(fileName); err == nil && !info.IsDir() {
		if body, readErr := os.ReadFile(fileName); readErr == nil {
			if parsed, parseErr := parseLocations(body); parseErr == nil {
				cached = parsed
				age := time.Since(info.ModTime())
				if age >= 0 && age < cacheAge {
					locationMap = cached
					fmt.Printf("\033[32m本地位置数据库加载成功，共 %d 条记录\033[0m\n", len(locationMap))
					return nil
				}
				fmt.Println("\033[90m本地位置数据库超过 7 天，尝试更新...\033[0m")
			} else {
				fmt.Printf("\033[90m本地位置数据库无效: %v\033[0m\n", parseErr)
			}
		} else {
			fmt.Printf("\033[90m读取本地位置数据库失败: %v\033[0m\n", readErr)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		fmt.Println("\033[90m本地 locations.json 不存在，准备下载...\033[0m")
	} else if err != nil {
		fmt.Printf("\033[90m检查本地位置数据库失败: %v\033[0m\n", err)
	}

	sources := []string{
		locationsJsonUrl,
		"https://cdn.jsdelivr.net/gh/LufsX/Cloudflare-Data-Center-IATA-Code-list/cloudflare-iata-full.json",
		"https://iata.isteed.cc/cloudflare-iata-full.json",
		"https://raw.githubusercontent.com/LufsX/Cloudflare-Data-Center-IATA-Code-list/main/cloudflare-iata-full.json",
	}
	for _, source := range sources {
		fmt.Printf("\033[90m正在尝试下载位置数据库: %s\033[0m\n", source)
		body, err := downloadWithIEProxy(source)
		if err != nil {
			fmt.Printf("\033[90m下载失败: %v\033[0m\n", err)
			continue
		}
		parsed, err := parseLocations(body)
		if err != nil {
			fmt.Printf("\033[90m解析失败: %v\033[0m\n", err)
			continue
		}
		locationMap = parsed
		if err := writeFileAtomic(fileName, body, 0644); err != nil {
			fmt.Printf("\033[90m保存位置数据库失败: %v\033[0m\n", err)
		}
		fmt.Printf("\033[32m位置数据库加载成功，共 %d 条记录\033[0m\n", len(locationMap))
		fmt.Printf("\033[32m数据来源: %s\033[0m\n", source)
		return nil
	}
	if len(cached) > 0 {
		locationMap = cached
		fmt.Printf("\033[33m远程数据源均不可用，使用本地缓存，共 %d 条记录\033[0m\n", len(locationMap))
		return nil
	}
	return errors.New("所有位置数据库数据源均不可用，且没有有效的本地缓存")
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
	fmt.Println("\033[90m正在检测直连网络环境（不使用系统代理）...\033[0m")
	googleOK := checkURLDirect("https://www.google.com", 3*time.Second)
	baiduOK := checkURLDirect("https://www.baidu.com", 4*time.Second)
	if !googleOK && !baiduOK {
		fmt.Println("\033[31m直连网络不可用，请检查网络或路由设置。\033[0m")
		return false
	}
	fmt.Printf("\033[32m直连网络检测正常（Google:%t，Baidu:%t）；IP 扫描不会主动使用系统代理。\033[0m\n", googleOK, baiduOK)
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
	if detail != "" {
		// 成功结果单独占一行，进度始终固定在最后一行。
		fmt.Printf("\r\033[2K%s\n", detail)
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
	fmt.Printf("\r\033[2K%s %s %6.2f%% %d/%d 存活:%d", p.label, bar, percent, p.done, p.total, p.success)
}

func (p *progressDisplay) Finish() {
	p.render()
	fmt.Println()
}

func runLatencyScan(jobs []probeJob) []latencyTestResult {
	if len(jobs) == 0 {
		return nil
	}
	workers := min(*maxThreads, len(jobs))
	jobCh := make(chan probeJob)
	resultCh := make(chan scanOutcome, workers)
	var wg sync.WaitGroup

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobCh {
				result, ok := testTarget(job)
				resultCh <- scanOutcome{result: result, ok: ok}
			}
		}()
	}
	go func() {
		for _, job := range jobs {
			jobCh <- job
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
	fmt.Printf("TCP/HTTP 延迟检测完成：存活 %d/%d\n\n", len(results), len(jobs))
	return results
}

type scanOutcome struct {
	result latencyTestResult
	ok     bool
}

func tcping(ip string, port int) (bool, time.Duration) {
	start := time.Now()
	dialer := net.Dialer{Timeout: tcpTimeout}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return false, 0
	}
	_ = conn.Close()
	return true, time.Since(start)
}

func testTarget(job probeJob) (latencyTestResult, bool) {
	ip, port := job.IP, job.Port
	if net.ParseIP(ip) == nil || port < 1 || port > 65535 {
		return latencyTestResult{}, false
	}
	const pingTimes = 4
	var received int
	var totalDelay time.Duration
	for range pingTimes {
		if ok, delay := tcping(ip, port); ok {
			received++
			totalDelay += delay
		}
	}
	loss := float64(pingTimes-received) / float64(pingTimes)
	if received == 0 || loss >= *lossLimit {
		return latencyTestResult{}, false
	}
	tcpDuration := totalDelay / time.Duration(received)
	if tcpDuration > time.Duration(*tcpLimit)*time.Millisecond {
		return latencyTestResult{}, false
	}

	protocol := "http://"
	if job.TLS {
		protocol = "https://"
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
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   httpTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest(http.MethodGet, protocol+requestURL, nil)
	if err != nil {
		return latencyTestResult{}, false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return latencyTestResult{}, false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return latencyTestResult{}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return latencyTestResult{}, false
	}

	latency := time.Since(start)
	if latency > maxDuration || latency > time.Duration(*httpLimit)*time.Millisecond {
		return latencyTestResult{}, false
	}
	colo := extractColo(body)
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
	return parsed.String(), nil
}