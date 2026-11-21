package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sinspired/CloudflareBestIP/task"
)

func parseIPTargets(reader io.Reader, fallbackPort int) ([]IPPort, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 4<<20)
	seen := make(map[IPPort]struct{})
	result := make([]IPPort, 0)
	add := func(target IPPort) {
		if _, exists := seen[target]; !exists {
			seen[target] = struct{}{}
			result = append(result, target)
		}
	}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.Count(line, "\t") == 1 {
			line = strings.Replace(line, "\t", ":", 1)
		}
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if strings.Contains(line, "/") {
			ip, ipNet, err := net.ParseCIDR(line)
			if err != nil {
				fmt.Printf("跳过无效 CIDR: %s (%v)\n", line, err)
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits-ones > 16 {
				fmt.Printf("跳过过大的 CIDR（超过 65,536 个地址）: %s\n", line)
				continue
			}
			for current := ip.Mask(ipNet.Mask); ipNet.Contains(current); inc(current) {
				add(IPPort{IP: current.String(), Port: fallbackPort})
			}
			continue
		}

		if fields := strings.Fields(line); len(fields) == 2 && !strings.Contains(fields[0], ":") {
			line = fields[0] + ":" + fields[1]
		}
		target, err := parseIPPort(line, fallbackPort)
		if err != nil {
			fmt.Printf("跳过无效 IP: %s (%v)\n", line, err)
			continue
		}
		add(target)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func parseIPPort(value string, fallbackPort int) (IPPort, error) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "[") {
		if host, portText, err := net.SplitHostPort(value); err == nil {
			return makeIPPort(host, portText)
		}
		if strings.HasSuffix(value, "]") {
			value = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
		}
	}
	if strings.Count(value, ":") == 1 {
		host, portText, _ := strings.Cut(value, ":")
		return makeIPPort(host, portText)
	}
	if net.ParseIP(value) == nil {
		return IPPort{}, fmt.Errorf("无法识别 IP 地址")
	}
	return IPPort{IP: value, Port: fallbackPort}, nil
}

func makeIPPort(ip, portText string) (IPPort, error) {
	ip = strings.TrimSpace(ip)
	if net.ParseIP(ip) == nil {
		return IPPort{}, fmt.Errorf("IP 地址无效")
	}
	port, err := strconv.Atoi(strings.TrimSpace(portText))
	if err != nil || port < 1 || port > 65535 {
		return IPPort{}, fmt.Errorf("端口必须在 1-65535 之间")
	}
	return IPPort{IP: ip, Port: port}, nil
}

func inc(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}

func processIPListFile(fileName string) error {
	file, err := os.Open(fileName)
	if err != nil {
		return fmt.Errorf("打开 IP 文件失败: %w", err)
	}
	defer file.Close()

	targets, err := parseIPTargets(file, *defaultPort)
	if err != nil {
		return fmt.Errorf("读取 IP 文件失败: %w", err)
	}
	if len(targets) == 0 {
		return fmt.Errorf("文件中没有有效的 IP")
	}
	totalIPs = len(targets)
	fmt.Printf("\n成功读取 %d 个去重 IP，开始 TCP/HTTP 延迟检测...\n\n", totalIPs)
	delayedDetectionIPs(targets, *enableTLS)
	return nil
}

func processASNZipedFiles(fileInfos []task.FileInfo) error {
	type fileTargets struct {
		targets []IPPort
		tls     bool
	}
	files := make([]fileTargets, 0, len(fileInfos))
	seen := make(map[struct {
		IPPort
		tls bool
	}]struct{})
	totalIPs = 0

	for _, info := range fileInfos {
		port := info.Port
		if port < 1 || port > 65535 {
			port = *defaultPort
		}
		targets, err := parseIPTargets(bytes.NewReader(info.Content), port)
		if err != nil {
			return fmt.Errorf("解析 ASN IP 列表失败: %w", err)
		}
		unique := make([]IPPort, 0, len(targets))
		for _, target := range targets {
			key := struct {
				IPPort
				tls bool
			}{target, info.TLS}
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			unique = append(unique, target)
		}
		if len(unique) > 0 {
			files = append(files, fileTargets{targets: unique, tls: info.TLS})
			totalIPs += len(unique)
		}
	}
	if totalIPs == 0 {
		return fmt.Errorf("压缩包中没有有效的 IP")
	}

	fmt.Printf("\n成功读取 %d 个去重 IP，开始 TCP/HTTP 延迟检测...\n\n", totalIPs)
	for _, file := range files {
		delayedDetectionIPs(file.targets, file.tls)
	}
	return nil
}

func checkGptProxy() {
	if len(totalResultChan) == 0 {
		return
	}
	fmt.Println("\n检测反代 IP 是否可用于 ChatGPT...")
	type job struct {
		index  int
		result latencyTestResult
	}
	jobs := make(chan job)
	alive := make([]bool, len(totalResultChan))
	workers := minInt(*maxThreads, len(totalResultChan))
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range jobs {
				alive[item.index] = task.CheckGptProxy(item.result.ip, strconv.Itoa(item.result.port))
			}
		}()
	}
	for i, result := range totalResultChan {
		jobs <- job{index: i, result: result}
	}
	close(jobs)
	wg.Wait()

	count := 0
	for i, ok := range alive {
		if ok {
			count++
			fmt.Printf("可以访问 ChatGPT 的 IP: %s:%d\n", totalResultChan[i].ip, totalResultChan[i].port)
		}
	}
	if count == 0 {
		fmt.Println("没有可以访问 ChatGPT 的 Proxy IP")
	} else {
		fmt.Printf("ChatGPT 可用 IP: %d\n", count)
	}
	pause()
}

func getNetworkSegment(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if ipv4 := parsed.To4(); ipv4 != nil {
		return ipv4.Mask(net.CIDRMask(24, 32)).String()
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String()
}

func downloadSpeedTest() {
	if len(totalResultChan) == 0 {
		return
	}
	candidates := append([]latencyTestResult(nil), totalResultChan...)
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].tcpDuration < candidates[j].tcpDuration
	})

	var results, badResults []speedTestResult
	if *speedTestThreads == 0 {
		for _, result := range candidates {
			results = append(results, speedTestResult{latencyTestResult: result})
		}
	} else {
		fmt.Println("\n开始下载测速")
		if *speedTestThreads > 1 && *multipleNum == 1 {
			reader := bufio.NewReader(os.Stdin)
			for {
				fmt.Print("请输入并发测速补偿系数（直接回车使用 1）：")
				input, err := reader.ReadString('\n')
				if err != nil {
					break
				}
				input = strings.TrimSpace(input)
				if input == "" {
					break
				}
				value, err := strconv.ParseFloat(input, 64)
				if err != nil || value <= 0 {
					fmt.Println("请输入大于 0 的数字")
					continue
				}
				*multipleNum = value
				break
			}
			fmt.Printf("测速补偿系数: %.2f\n", *multipleNum)
		}
		results, badResults = runSpeedTests(candidates)
		sort.Slice(results, func(i, j int) bool { return results[i].downloadSpeed > results[j].downloadSpeed })
		sort.Slice(badResults, func(i, j int) bool { return badResults[i].downloadSpeed > badResults[j].downloadSpeed })
	}
	writeResults(results, badResults)
}

func runSpeedTests(candidates []latencyTestResult) ([]speedTestResult, []speedTestResult) {
	if len(candidates) == 0 {
		return nil, nil
	}
	workers := minInt(*speedTestThreads, len(candidates))
	jobs := make(chan latencyTestResult)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	var mu sync.Mutex
	var completed atomic.Int64
	networks := make(map[string]struct{})
	results := make([]speedTestResult, 0, minInt(*RequestNum, len(candidates)))
	badResults := make([]speedTestResult, 0)

	markDone := func() {
		done := int(completed.Add(1))
		logWithProgress(done, len(candidates))
		mu.Lock()
		qualified := len(results)
		mu.Unlock()
		consoleMu.Lock()
		fmt.Printf(" 优选 IP：\033[1;32m%d\033[0m/%d", qualified, *RequestNum)
		consoleMu.Unlock()
	}
	filterBadResults := func() []speedTestResult {
		mu.Lock()
		defer mu.Unlock()
		filtered := badResults[:0]
		for _, result := range badResults {
			if _, qualified := networks[getNetworkSegment(result.ip)]; !qualified {
				filtered = append(filtered, result)
			}
		}
		return filtered
	}

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for result := range jobs {
				if ctx.Err() != nil {
					markDone()
					continue
				}
				network := getNetworkSegment(result.ip)
				mu.Lock()
				_, exists := networks[network]
				mu.Unlock()
				if exists {
					markDone()
					continue
				}

				speed := getDownloadSpeed(ctx, result)
				if ctx.Err() != nil {
					markDone()
					continue
				}

				mu.Lock()
				if speed >= *speedLimit {
					if _, exists := networks[network]; !exists {
						networks[network] = struct{}{}
						if *DownloadTestAll || len(results) < *RequestNum {
							results = append(results, speedTestResult{latencyTestResult: result, downloadSpeed: speed})
						}
					}
				} else if _, exists := networks[network]; !exists {
					badResults = append(badResults, speedTestResult{latencyTestResult: result, downloadSpeed: speed})
				}
				shouldStop := !*DownloadTestAll && len(results) >= *RequestNum
				mu.Unlock()
				markDone()
				if shouldStop {
					cancel()
				}
			}
		}()
	}

	for _, result := range candidates {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return results, filterBadResults()
		case jobs <- result:
		}
	}
	close(jobs)
	wg.Wait()
	return results, filterBadResults()
}

func writeResults(results, badResults []speedTestResult) {
	countQualified = len(results)
	if countQualified == 0 && len(badResults) == 0 {
		fmt.Println("没有可写入的测速结果")
		return
	}
	if countQualified > 0 {
		handleQualifiedResults(results)
	} else {
		fmt.Printf("\n未发现下载速度达到 %.1f MB/s 的 IP，但存在低速可用 IP\n", *speedLimit)
	}
	if len(badResults) > 0 {
		handleUnqualifiedResults(badResults)
	}
}

func handleQualifiedResults(results []speedTestResult) {
	file, err := os.Create(*outFile)
	if err != nil {
		fmt.Printf("创建文件失败: %v\n", err)
		return
	}
	defer file.Close()
	if _, err := file.WriteString("\xEF\xBB\xBF"); err != nil {
		fmt.Printf("写入 BOM 失败: %v\n", err)
		return
	}
	writer := csv.NewWriter(file)
	if *speedTestThreads > 0 {
		_ = writer.Write([]string{"IP地址", "端口", "TLS", "数据中心", "地区", "国家", "城市", "http延迟", "tcp延迟", "下载速度(MB/s)"})
	} else {
		_ = writer.Write([]string{"IP地址", "端口", "TLS", "数据中心", "地区", "国家", "城市", "延迟(ms)"})
	}

	tags := make([]string, len(results))
	if *speedTestThreads > 0 && len(results) > 0 {
		selectAPIKey()
		name := strings.TrimSuffix(filepath.Base(*outFile), filepath.Ext(*outFile))
		if _, suffix, ok := strings.Cut(name, "_"); ok {
			name = suffix
		}
		limit := minInt(*RequestNum, len(results))
		jobs := make(chan int)
		workers := minInt(*maxThreads, limit)
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for index := range jobs {
					result := results[index]
					tag := getIPTag(result.ip, result.country, name)
					if tag == "" {
						tag = result.country
					}
					tags[index] = tag
				}
			}()
		}
		for i := 0; i < limit; i++ {
			if results[i].downloadSpeed >= *speedLimit {
				jobs <- i
			}
		}
		close(jobs)
		wg.Wait()
	}

	fmt.Println("\n正在写入测速结果...")
	for i, result := range results {
		res := result.latencyTestResult
		if *speedTestThreads > 0 {
			country := res.country
			if tags[i] != "" {
				country = tags[i]
			}
			if err := writer.Write([]string{res.ip, strconv.Itoa(res.port), strconv.FormatBool(res.tls), res.dataCenter, res.region, country, res.city, formatDuration(res.latency), formatDuration(res.tcpDuration), fmt.Sprintf("%.1f", result.downloadSpeed)}); err != nil {
				fmt.Printf("写入 CSV 失败: %v\n", err)
				return
			}
		} else {
			if err := writer.Write([]string{res.ip, strconv.Itoa(res.port), strconv.FormatBool(res.tls), res.dataCenter, res.region, res.country, res.city, formatDuration(res.latency)}); err != nil {
				fmt.Printf("写入 CSV 失败: %v\n", err)
				return
			}
		}
		if i < *RequestNum && *speedTestThreads > 0 {
			fmt.Printf("%-15s:%-5d#%-2s-%-4.1f MB/s 平均延迟 %-3d ms\n", res.ip, res.port, res.country, result.downloadSpeed, res.tcpDuration.Milliseconds())
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		fmt.Printf("刷新 CSV 失败: %v\n", err)
		return
	}
	fmt.Printf("\n\033[32m> 优质 IP 写入 %s，耗时 %d 秒\033[0m\n", *outFile, int(time.Since(startTime).Seconds()))
}

func handleUnqualifiedResults(results []speedTestResult) {
	const fileName = "result_Unqualified.csv"
	file, err := os.Create(fileName)
	if err != nil {
		fmt.Printf("创建文件失败: %v\n", err)
		return
	}
	defer file.Close()
	if _, err := file.WriteString("\xEF\xBB\xBF"); err != nil {
		fmt.Printf("写入 BOM 失败: %v\n", err)
		return
	}
	writer := csv.NewWriter(file)
	if *speedTestThreads > 0 {
		_ = writer.Write([]string{"IP地址", "端口", "TLS", "数据中心", "地区", "国家", "城市", "http延迟", "tcp延迟", "下载速度(MB/s)"})
	} else {
		_ = writer.Write([]string{"IP地址", "端口", "TLS", "数据中心", "地区", "国家", "城市", "延迟(ms)"})
	}
	for _, result := range results {
		res := result.latencyTestResult
		var row []string
		if *speedTestThreads > 0 {
			row = []string{res.ip, strconv.Itoa(res.port), strconv.FormatBool(res.tls), res.dataCenter, res.region, res.country, res.city, formatDuration(res.latency), formatDuration(res.tcpDuration), fmt.Sprintf("%.1f", result.downloadSpeed)}
		} else {
			row = []string{res.ip, strconv.Itoa(res.port), strconv.FormatBool(res.tls), res.dataCenter, res.region, res.country, res.city, formatDuration(res.latency)}
		}
		if err := writer.Write(row); err != nil {
			fmt.Printf("写入 CSV 失败: %v\n", err)
			return
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		fmt.Printf("刷新 CSV 失败: %v\n", err)
		return
	}
	fmt.Printf("\033[31m> 低速 IP 写入 %s，耗时 %d 秒\033[0m\n", fileName, int(time.Since(startTime).Seconds()))
}

func selectAPIKey() {
	apiKey = ""
	for _, key := range strings.Split(*IPInfoApiKey, ",") {
		key = strings.TrimSpace(key)
		if key != "" && task.IsApiKeyNotExceed(key) {
			apiKey = key
			return
		}
	}
}

func getIPTag(ip, dataCenterCountry, tag string) string {
	info, err := task.GetIPInfo(ip, apiKey)
	if err != nil {
		fmt.Printf("查询 IP 信息失败 %s: %v\n", ip, err)
		return ""
	}
	uniIPStatus := "Bro"
	if info.IsUniIP() {
		uniIPStatus = "Uni"
	}
	ipType, err := info.GetIPType()
	if err != nil {
		fmt.Printf("查询 IP 类型失败 %s: %v\n", ip, err)
		return ""
	}
	ipCountry := info.Location.Country_code
	ipLocation := ipCountry
	cnProxy := ""
	if ipCountry != dataCenterCountry {
		ipLocation = ipCountry + "-" + dataCenterCountry
		if ipCountry == "CN" {
			cnProxy = "中转"
		}
	}
	return fmt.Sprintf("%s-%s%s%s-%s-%d丨%s", ipLocation, uniIPStatus, ipType, cnProxy, info.GetOrgNameAbbr(), info.ASN.ASN, tag)
}
