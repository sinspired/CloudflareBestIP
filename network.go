package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mattn/go-ieproxy"
)

func newIEProxyClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 ieproxy.GetProxyFunc(),
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			MaxIdleConns:          4,
			IdleConnTimeout:       30 * time.Second,
			DisableKeepAlives:     true,
		},
	}
}

// 下载元数据时可以使用系统代理；IP TCP/HTTP 检测和测速使用独立的直连 Transport。
func downloadWithIEProxy(downloadURL string) ([]byte, error) {
	const maxBodySize = 2 << 20
	client := newIEProxyClient(15 * time.Second)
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

func setBrowserHeaders(req *http.Request) {
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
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
		Place  string  `json:"place"`
		Lat    float64 `json:"lat"`
		Lng    float64 `json:"lng"`
		Cca2   string  `json:"cca2"`
		Region string  `json:"region"`
		City   string  `json:"city"`
	}
	if err := json.Unmarshal(body, &records); err != nil {
		return nil, fmt.Errorf("不支持的位置数据格式: %w", err)
	}

	result := make(map[string]location, len(records))
	for iata, item := range records {
		iata = strings.ToUpper(strings.TrimSpace(iata))
		if iata == "" || (item.Cca2 == "" && item.Region == "" && item.Place == "" && item.City == "") {
			continue
		}
		city := strings.TrimSpace(item.City)
		if city == "" {
			city = strings.TrimSpace(item.Place)
			if index := strings.LastIndex(city, ","); index >= 0 {
				city = strings.TrimSpace(city[:index])
			}
		}
		result[iata] = location{
			Iata: iata, Lat: item.Lat, Lon: item.Lng,
			Cca2:   strings.ToUpper(strings.TrimSpace(item.Cca2)),
			Region: strings.TrimSpace(item.Region), City: city,
		}
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("位置数据库为空")
	}
	return result, nil
}

func locationsJsonDownload() error {
	locationMap = nil
	const (
		fileName = "locations.json"
		cacheAge = 7 * 24 * time.Hour
	)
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
	} else if os.IsNotExist(err) {
		fmt.Println("\033[90m本地 locations.json 不存在，准备下载...\033[0m")
	} else if err != nil {
		fmt.Printf("\033[90m检查本地位置数据库失败: %v\033[0m\n", err)
	}

	// 官方接口优先；后两个地址是同一份备用数据的不同分发渠道。
	sources := []string{
		locationsJsonUrl,
		"https://cdn.jsdelivr.net/gh/LufsX/Cloudflare-Data-Center-IATA-Code-list/cloudflare-iata-full.json",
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
	locationMap = nil
	return fmt.Errorf("所有位置数据库数据源均不可用，且没有有效的本地缓存")
}

func checkIPLib(downloadURL, fileName string) error {
	info, err := os.Stat(fileName)
	if err == nil {
		if info.IsDir() {
			return fmt.Errorf("%s 是目录，不是 IP 库文件", fileName)
		}
		age := time.Since(info.ModTime())
		if info.Size() > 0 && age >= 0 && age < 12*time.Hour {
			return nil
		}
	}
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("检查文件失败: %w", err)
	}
	if os.IsNotExist(err) {
		fmt.Printf("\033[31mIP 库文件 %s 不存在，正在下载...\033[0m\n", fileName)
	} else {
		fmt.Printf("\033[31mIP 库文件 %s 超过 12 小时，正在更新...\033[0m\n", fileName)
	}
	return downloadFile(downloadURL, fileName)
}

func writeFileAtomic(fileName string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(fileName), ".cache-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Remove(fileName); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.Rename(tmpName, fileName)
}

func downloadFile(downloadURL, fileName string) error {
	client := newIEProxyClient(2 * time.Minute)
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

	tmp, err := os.CreateTemp(filepath.Dir(fileName), ".download-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, resp.Body); err != nil {
		tmp.Close()
		return fmt.Errorf("写入下载文件失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Remove(fileName); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(tmpName, fileName); err != nil {
		return fmt.Errorf("保存下载文件失败: %w", err)
	}
	fmt.Printf("下载完成: %s\n", fileName)
	return nil
}

// 此探测显式禁用 HTTP 代理；系统代理开启不会影响检测，透明 TUN 仍可能接管流量。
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
	return true
}

func autoNetworkDetection() bool {
	fmt.Println("\033[90m正在检测直连网络环境（不使用系统代理）...\033[0m")
	if checkURLDirect("https://www.google.com", 2*time.Second) {
		fmt.Println("\033[31m直连 Google 成功，可能启用了 TUN 或当前网络可直接访问外网，请确认网络环境。\033[0m")
		return false
	}
	if !checkURLDirect("https://www.baidu.com", 4*time.Second) {
		fmt.Println("\033[31m直连网络不可用，请检查网络连接。\033[0m")
		return false
	}
	fmt.Println("\033[32m直连网络检测正常；系统代理不会用于 IP 扫描。\033[0m")
	return true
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

func effectiveTLS(enabled bool) bool {
	stem := strings.TrimSuffix(filepath.Base(*File), filepath.Ext(*File))
	parts := strings.SplitN(stem, "-", 3)
	return !(len(parts) > 1 && parts[1] == "0") && enabled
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

func delayedDetectionIPs(targets []IPPort, useTLS bool) int {
	if len(targets) == 0 {
		return 0
	}
	useTLS = effectiveTLS(useTLS)
	workers := minInt(*maxThreads, len(targets))
	jobs := make(chan IPPort)
	results := make(chan latencyTestResult, len(targets))
	var wg sync.WaitGroup
	var alive atomic.Int64

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				result, ok := testTarget(target, useTLS)
				if ok {
					results <- result
					alive.Add(1)
				}

				done := int(countProcessed.Add(1))
				consoleMu.Lock()
				if ok {
					fmt.Print("\r\033[K")
					if result.country != "" {
						fmt.Printf("-IP %-15s 端口 %-5d 位置:%2s %3s 延迟 %3d ms [ \033[90m%-3d ms\033[0m ]\n",
							result.ip, result.port, result.country, result.dataCenter,
							result.tcpDuration.Milliseconds(), result.latency.Milliseconds())
					} else {
						fmt.Printf("-IP %-15s 端口 %-5d 位置信息未知 延迟 %-3d ms\n",
							result.ip, result.port, result.tcpDuration.Milliseconds())
					}
				}
				logWithProgressLocked(done, totalIPs)
				fmt.Printf(" 存活 IP: \033[1;32m%d\033[0m", countAlive.Load()+alive.Load())
				consoleMu.Unlock()
			}
		}()
	}
	for _, target := range targets {
		jobs <- target
	}
	close(jobs)
	wg.Wait()
	close(results)
	for result := range results {
		totalResultChan = append(totalResultChan, result)
	}
	countAlive.Add(alive.Load())

	if countProcessed.Load() == int64(totalIPs) {
		logWithProgress(totalIPs, totalIPs)
		consoleMu.Lock()
		fmt.Printf("\n存活 IP: \033[1;32m%d\033[0m\n\nTCP/HTTP 延迟检测完成！\n", countAlive.Load())
		consoleMu.Unlock()
	}
	return int(alive.Load())
}

func testTarget(target IPPort, useTLS bool) (latencyTestResult, bool) {
	if net.ParseIP(target.IP) == nil || target.Port < 1 || target.Port > 65535 {
		return latencyTestResult{}, false
	}
	const pingTimes = 4
	var received int
	var totalDelay time.Duration
	for range pingTimes {
		if ok, delay := tcping(target.IP, target.Port); ok {
			received++
			totalDelay += delay
		}
	}
	if received*2 <= pingTimes {
		return latencyTestResult{}, false
	}
	tcpDuration := totalDelay / time.Duration(received)
	if tcpDuration > time.Duration(*tcpLimit)*time.Millisecond {
		return latencyTestResult{}, false
	}

	protocol := "http://"
	if useTLS {
		protocol = "https://"
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: tcpTimeout, KeepAlive: 30 * time.Second}
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort(target.IP, strconv.Itoa(target.Port)))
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
	loc, known := locationMap[colo]
	if known && containsIgnoreCase(excludedCountries, loc.Cca2) {
		return latencyTestResult{}, false
	}
	if len(countries) > 0 && (!known || !containsIgnoreCase(countries, loc.Cca2)) {
		return latencyTestResult{}, false
	}
	return latencyTestResult{
		ip: target.IP, port: target.Port, tls: useTLS,
		dataCenter: colo, region: loc.Region, country: loc.Cca2, city: loc.City,
		latency: latency, tcpDuration: tcpDuration,
	}, true
}

func getDownloadSpeed(ctx context.Context, result latencyTestResult) float64 {
	rawURL := strings.TrimSpace(*speedTestURL)
	if !strings.Contains(rawURL, "://") {
		if result.tls {
			rawURL = "https://" + rawURL
		} else {
			rawURL = "http://" + rawURL
		}
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return 0
	}
	dialAddress := net.JoinHostPort(result.ip, strconv.Itoa(result.port))
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: tcpTimeout, KeepAlive: dlTimeout}
			return dialer.DialContext(ctx, "tcp", dialAddress)
		},
		TLSHandshakeTimeout:   dlTimeout,
		ResponseHeaderTimeout: dlTimeout,
		DisableKeepAlives:     true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	reqCtx, cancel := context.WithTimeout(ctx, dlTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_12_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0
	}

	buf := make([]byte, bufferSize)
	var total int64
	var firstByte time.Time
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if firstByte.IsZero() {
				firstByte = time.Now()
			}
			total += int64(n)
		}
		if readErr != nil {
			break
		}
	}
	if total == 0 || firstByte.IsZero() {
		return 0
	}
	elapsed := time.Since(firstByte).Seconds()
	if elapsed < 0.001 {
		elapsed = 0.001
	}
	speed := float64(total) / elapsed / (1024 * 1024)
	if *speedTestThreads >= 5 && *multipleNum != 1 {
		speed *= *multipleNum
		consoleMu.Lock()
		fmt.Printf("-IP %-15s 端口 %-5d 延迟 %3d ms 速度 %4.1f MB/s, %.1f×补偿\n", result.ip, result.port, result.tcpDuration.Milliseconds(), speed, *multipleNum)
		consoleMu.Unlock()
	} else if speed >= *speedLimit/2 {
		consoleMu.Lock()
		fmt.Printf("-IP %-15s 端口 %-5d 国家 %2s 延迟 %3d ms 速度 %4.1f MB/s\n", result.ip, result.port, result.country, result.tcpDuration.Milliseconds(), speed)
		consoleMu.Unlock()
	}
	return speed
}
