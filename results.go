package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sinspired/CloudflareBestIP/task"
)

func parseIPTargets(reader io.Reader, fallbackPort int) ([]IPPort, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)

	seen := make(map[IPPort]struct{})
	targets := make([]IPPort, 0)
	add := func(target IPPort) {
		if _, ok := seen[target]; !ok {
			seen[target] = struct{}{}
			targets = append(targets, target)
		}
	}

	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Count(line, "\t") == 1 {
			parts := strings.SplitN(line, "\t", 2)
			line = net.JoinHostPort(strings.Trim(parts[0], "[]"), strings.TrimSpace(parts[1]))
		}
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if prefix, err := netip.ParsePrefix(line); err == nil {
			for _, addr := range samplePrefix(prefix) {
				add(IPPort{IP: addr.String(), Port: fallbackPort})
			}
			continue
		}
		if fields := strings.Fields(line); len(fields) == 2 {
			line = net.JoinHostPort(strings.Trim(fields[0], "[]"), fields[1])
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
	return targets, nil
}

func parseIPPort(value string, fallbackPort int) (IPPort, error) {
	value = strings.TrimSpace(value)
	if addrPort, err := netip.ParseAddrPort(value); err == nil {
		addr := addrPort.Addr().Unmap()
		port := int(addrPort.Port())
		if port < 1 || port > 65535 {
			return IPPort{}, fmt.Errorf("端口必须在 1-65535 之间")
		}
		return IPPort{IP: addr.String(), Port: port}, nil
	}
	if addr, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
		return IPPort{IP: addr.Unmap().String(), Port: fallbackPort}, nil
	}
	return IPPort{}, fmt.Errorf("无法识别 IP 地址或端口")
}

func samplePrefix(prefix netip.Prefix) []netip.Addr {
	prefix = prefix.Masked()
	base := prefix.Addr().Unmap()
	hostBits := base.BitLen() - prefix.Bits()
	if hostBits <= 0 {
		return []netip.Addr{base}
	}

	count := *cidrSamples
	if hostBits <= 16 {
		count = min(count, 1<<uint(hostBits))
	}
	seen := make(map[netip.Addr]struct{}, count)
	result := make([]netip.Addr, 0, count)

	if hostBits <= 16 && (1<<uint(hostBits)) <= count {
		addr := base
		for range count {
			result = append(result, addr)
			addr = addr.Next()
		}
		return result
	}
	for len(result) < count {
		addr := randomAddrInPrefix(prefix)
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		result = append(result, addr)
	}
	return result
}

func randomAddrInPrefix(prefix netip.Prefix) netip.Addr {
	base := prefix.Masked().Addr().Unmap()
	bits := prefix.Bits()
	if base.Is4() {
		value := base.As4()
		for bit := bits; bit < 32; bit++ {
			if rand.Uint64()&1 != 0 {
				value[bit/8] |= 1 << (7 - uint(bit%8))
			}
		}
		return netip.AddrFrom4(value)
	}
	value := base.As16()
	for bit := bits; bit < 128; bit++ {
		if rand.Uint64()&1 != 0 {
			value[bit/8] |= 1 << (7 - uint(bit%8))
		}
	}
	return netip.AddrFrom16(value)
}

func getNetworkSegment(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	prefixBits := 64
	if addr.Is4() {
		prefixBits = 24
	}
	return netip.PrefixFrom(addr, prefixBits).Masked().String()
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
	workers := min(*maxThreads, len(totalResultChan))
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

func downloadSpeedTest() {
	if len(totalResultChan) == 0 {
		return
	}
	candidates := append([]latencyTestResult(nil), totalResultChan...)
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].tcpDuration < candidates[j].tcpDuration
	})

	if *speedTestThreads == 0 {
		results := make([]speedTestResult, 0, len(candidates))
		for _, result := range candidates {
			results = append(results, speedTestResult{latencyTestResult: result})
		}
		writeResults(results, nil)
		return
	}

	if *speedTestThreads >= 5 && *multipleNum == 1 {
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
	}
	fmt.Println("\n开始下载测速")
	results, badResults := runSpeedTests(candidates)
	sort.Slice(results, func(i, j int) bool { return results[i].downloadSpeed > results[j].downloadSpeed })
	sort.Slice(badResults, func(i, j int) bool { return badResults[i].downloadSpeed > badResults[j].downloadSpeed })
	writeResults(results, badResults)
}

type speedJob struct {
	network string
	result  latencyTestResult
}

type speedOutcome struct {
	job   speedJob
	speed float64
}

func runSpeedTests(candidates []latencyTestResult) ([]speedTestResult, []speedTestResult) {
	groups := make(map[string][]latencyTestResult)
	order := make([]string, 0)
	for _, result := range candidates {
		network := getNetworkSegment(result.ip)
		if _, exists := groups[network]; !exists {
			order = append(order, network)
		}
		groups[network] = append(groups[network], result)
	}
	if len(order) == 0 {
		return nil, nil
	}

	workers := min(*speedTestThreads, len(order))
	jobs := make(chan speedJob, workers)
	completed := make(chan speedOutcome, workers)
	var wg sync.WaitGroup

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				completed <- speedOutcome{job: job, speed: measureDownloadSpeed(job.result)}
			}
		}()
	}

	nextIndex := make(map[string]int, len(groups))
	qualifiedNetworks := make(map[string]struct{}, len(groups))
	results := make([]speedTestResult, 0, min(*RequestNum, len(groups)))
	badResults := make([]speedTestResult, 0)
	active, nextGroup, tested, finishedGroups := 0, 0, 0, 0
	stopped := false
	step := max(1, len(groups)/100)

	dispatch := func(network string) {
		items := groups[network]
		index := nextIndex[network]
		jobs <- speedJob{network: network, result: items[index]}
		nextIndex[network]++
		active++
	}

	for active < workers && nextGroup < len(order) {
		dispatch(order[nextGroup])
		nextGroup++
	}

	for active > 0 {
		outcome := <-completed
		active--
		tested++
		network := outcome.job.network
		speed := outcome.speed
		if *speedTestThreads >= 5 && *multipleNum != 1 {
			speed *= *multipleNum
		}
		passed := speed > 0 && speed >= *speedLimit
		groupDone := false

		if passed {
			if _, exists := qualifiedNetworks[network]; !exists {
				qualifiedNetworks[network] = struct{}{}
				if *DownloadTestAll || len(results) < *RequestNum {
					results = append(results, speedTestResult{latencyTestResult: outcome.job.result, downloadSpeed: speed})
				}
			}
			groupDone = true
		} else {
			badResults = append(badResults, speedTestResult{latencyTestResult: outcome.job.result, downloadSpeed: speed})
			if !stopped && nextIndex[network] < len(groups[network]) {
				dispatch(network)
			} else {
				groupDone = true
			}
		}

		if passed && len(results) >= *RequestNum && !*DownloadTestAll {
			stopped = true
		}
		if groupDone {
			finishedGroups++
		}

		detailPrinted := speed >= *speedLimit/2
		if detailPrinted {
			fmt.Printf("\r\033[K-IP %-15s 端口 %-5d 国家 %2s 延迟 %3d ms 速度 %4.1f MB/s", outcome.job.result.ip, outcome.job.result.port, outcome.job.result.country, outcome.job.result.tcpDuration.Milliseconds(), speed)
			if passed {
				fmt.Print(" [合格]")
			}
			fmt.Println()
		}
		if detailPrinted || tested%step == 0 || tested == len(candidates) || groupDone {
			renderSpeedProgress(finishedGroups, len(order), tested, len(candidates), len(results))
		}

		for !stopped && active < workers && nextGroup < len(order) {
			dispatch(order[nextGroup])
			nextGroup++
		}
	}
	close(jobs)
	wg.Wait()
	renderSpeedProgress(finishedGroups, len(order), tested, len(candidates), len(results))
	fmt.Println()
	if stopped {
		fmt.Printf("\033[32m已达到目标数量 %d，停止派发后续网段；已完成的并发任务均已收尾，剩余网段未扫描。\033[0m\n", *RequestNum)
	}
	return results, badResults
}

func renderSpeedProgress(doneGroups, totalGroups, tested, totalCandidates, qualified int) {
	if totalGroups == 0 {
		return
	}
	percent := float64(doneGroups) / float64(totalGroups) * 100
	filled := min(28, int(percent/100*28))
	bar := strings.Repeat("■", filled) + strings.Repeat("▣", 28-filled)
	fmt.Printf("\r\033[2K测速 %s %6.2f%% 网段 %d/%d IP测试 %d/%d 优选 %d/%d", bar, percent, doneGroups, totalGroups, tested, totalCandidates, qualified, *RequestNum)
}

func measureDownloadSpeed(result latencyTestResult) float64 {
	rawURL, err := normalizeDownloadURL(*speedTestURL, result.tls)
	if err != nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), dlTimeout)
	defer cancel()

	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: tcpTimeout, KeepAlive: dlTimeout}
			return dialer.DialContext(ctx, network, net.JoinHostPort(result.ip, strconv.Itoa(result.port)))
		},
		TLSHandshakeTimeout:   dlTimeout,
		ResponseHeaderTimeout: dlTimeout,
		DisableKeepAlives:     true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || (len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host)) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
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

	started := time.Now()
	n, readErr := io.CopyBuffer(io.Discard, resp.Body, make([]byte, bufferSize))
	elapsed := time.Since(started).Seconds()
	if n <= 0 || elapsed <= 0 || (readErr != nil && ctx.Err() == nil) {
		return 0
	}
	return float64(n) / elapsed / (1024 * 1024)
}

func writeResults(results, badResults []speedTestResult) {
	countQualified = len(results)
	if len(results) == 0 && len(badResults) == 0 {
		fmt.Println("没有可写入的测速结果")
		return
	}
	if len(results) == 0 && len(badResults) > 0 {
		fmt.Printf("\n未发现下载速度达到 %.1f MB/s 的 IP，但存在低速或测速失败的 IP\n", *speedLimit)
	}
	if len(results) > 0 {
		handleQualifiedResults(results)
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
	tagCount := 0
	if *speedTestThreads > 0 {
		tagCount = min(*RequestNum, len(results))
		selectAPIKey()
		base := strings.TrimSuffix(filepath.Base(*outFile), filepath.Ext(*outFile))
		if _, suffix, ok := strings.Cut(base, "_"); ok {
			base = suffix
		}
		jobs := make(chan int)
		workers := min(4, tagCount)
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for index := range jobs {
					r := results[index].latencyTestResult
					tags[index] = getIPTag(r.ip, r.country, base)
				}
			}()
		}
		for index := 0; index < tagCount; index++ {
			jobs <- index
		}
		close(jobs)
		wg.Wait()
	}

	fmt.Println("\n正在写入测速结果...")
	for i, result := range results {
		r := result.latencyTestResult
		country := r.country
		if i < tagCount && tags[i] != "" {
			country = tags[i]
		}
		var row []string
		if *speedTestThreads > 0 {
			row = []string{r.ip, strconv.Itoa(r.port), strconv.FormatBool(r.tls), r.dataCenter, r.region, country, r.city, formatDuration(r.latency), formatDuration(r.tcpDuration), fmt.Sprintf("%.1f", result.downloadSpeed)}
		} else {
			row = []string{r.ip, strconv.Itoa(r.port), strconv.FormatBool(r.tls), r.dataCenter, r.region, country, r.city, formatDuration(r.latency)}
		}
		if err := writer.Write(row); err != nil {
			fmt.Printf("写入 CSV 失败: %v\n", err)
			return
		}
		if i < *RequestNum && *speedTestThreads > 0 {
			fmt.Printf("%-15s:%-5d#%-2s-%-4.1f MB/s 平均延迟 %-3d ms\n", r.ip, r.port, r.country, result.downloadSpeed, r.tcpDuration.Milliseconds())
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
		r := result.latencyTestResult
		var row []string
		if *speedTestThreads > 0 {
			row = []string{r.ip, strconv.Itoa(r.port), strconv.FormatBool(r.tls), r.dataCenter, r.region, r.country, r.city, formatDuration(r.latency), formatDuration(r.tcpDuration), fmt.Sprintf("%.1f", result.downloadSpeed)}
		} else {
			row = []string{r.ip, strconv.Itoa(r.port), strconv.FormatBool(r.tls), r.dataCenter, r.region, r.country, r.city, formatDuration(r.latency)}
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
	fmt.Printf("\033[31m> 低速或失败 IP 写入 %s，耗时 %d 秒\033[0m\n", fileName, int(time.Since(startTime).Seconds()))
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
	if dataCenterCountry != "" && ipCountry != dataCenterCountry {
		ipLocation = ipCountry + "-" + dataCenterCountry
		if ipCountry == "CN" {
			cnProxy = "中转"
		}
	}
	return fmt.Sprintf("%s-%s%s%s-%s-%d丨%s", ipLocation, uniIPStatus, ipType, cnProxy, info.GetOrgNameAbbr(), info.ASN.ASN, tag)
}