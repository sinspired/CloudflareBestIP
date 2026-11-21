
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"

	"github.com/sinspired/CloudflareBestIP/task"
)

var (
	DirectIP         = flag.String("ip", "", "直接检测 IP 地址，多个地址用逗号分隔")
	File             = flag.String("file", "txt.zip", "IP 地址文件（*.txt 或 *.zip）")
	outFile          = flag.String("outfile", "result.csv", "输出文件名称")
	defaultPort      = flag.Int("port", 443, "默认端口")
	maxThreads       = flag.Int("max", 200, "延迟检测最大并发数")
	speedTestThreads = flag.Int("speedtest", 1, "下载测速并发数，0 表示禁用测速")
	speedLimit       = flag.Float64("speedlimit", 5, "最低下载速度（MB/s）")
	speedTestURL     = flag.String("url", "speed.cloudflare.com/__down?bytes=200000000", "测速文件地址")
	enableTLS        = flag.Bool("tls", true, "是否启用 TLS")
	multipleNum      = flag.Float64("mulnum", 1, "多协程测速补偿系数")
	tcpLimit         = flag.Int("tcplimit", 2000, "TCP 平均延迟上限（ms）")
	httpLimit        = flag.Int("httplimit", 9999, "HTTP 延迟上限（ms）")
	lossLimit        = flag.Float64("losslimit", 0.5, "TCP 丢包率上限（0-1）")
	cidrSamples      = flag.Int("cidr-samples", 64, "每个 CIDR 随机抽样的 IP 数量")
	countryCodes     = flag.String("country", "", "国家代码，逗号分隔；留空表示全部")
	ExcludedCounties = flag.String("not", "", "排除的国家代码，逗号分隔")
	DownloadipLib    = flag.Bool("iplib", false, "检查并下载所有 IP 库")
	Domain           = flag.String("domain", "", "数据上传地址")
	Token            = flag.String("token", "", "数据上传 Token")
	RequestNum       = flag.Int("num", 6, "优选测速结果数量")
	DownloadTestAll  = flag.Bool("dlall", false, "对所有延迟合格 IP 测速")
	IPInfoApiKey     = flag.String("api", "", "ipapi.is API Key，支持逗号分隔多个 Key")
	CheckGPT         = flag.Bool("gpt", false, "检测 IP 是否可用于 ChatGPT")
)

var (
	requestURL       = "speed.cloudflare.com/cdn-cgi/trace"
	locationsJsonUrl = "https://speed.cloudflare.com/locations"

	countries         map[string]struct{}
	excludedCountries map[string]struct{}
	locationMap       map[string]location
	totalResultChan   []latencyTestResult
	countAlive        int
	countQualified    int
	baseLens          int
	apiKey            string
	startTime         time.Time

	ipLibs = []ipLibrary{
		{Name: "txt.zip", URLs: []string{"https://zip.cm.edu.kg/"}, MaxAge: 12 * time.Hour},
		{Name: "cm.txt", URLs: []string{"https://zip.cm.edu.kg/all.txt"}, MaxAge: 12 * time.Hour},
		{Name: "ip_ProxyIPDB.txt", URLs: []string{
			"https://ipdb.api.030101.xyz/?type=proxy&down=true",
			"https://raw.githubusercontent.com/ymyuuu/IPDB/main/proxy.txt",
		}, MaxAge: 30 * time.Minute},
		{Name: "ip_BestProxy.txt", URLs: []string{
			"https://ipdb.api.030101.xyz/?type=bestproxy&down=true",
			"https://raw.githubusercontent.com/ymyuuu/IPDB/main/bestproxy.txt",
		}, MaxAge: time.Hour},
		{Name: "ip_BestCF.txt", URLs: []string{
			"https://ipdb.api.030101.xyz/?type=bestcf&down=true",
			"https://raw.githubusercontent.com/ymyuuu/IPDB/main/bestcf.txt",
		}, MaxAge: time.Hour},
		{Name: "ip_CFv4IPDB.txt", URLs: []string{
			"https://ipdb.api.030101.xyz/?type=cfv4&down=true",
			"https://www.cloudflare.com/ips-v4",
		}, MaxAge: 30 * time.Minute},
		{Name: "ip_CFv6IPDB.txt", URLs: []string{
			"https://ipdb.api.030101.xyz/?type=cfv6&down=true",
			"https://www.cloudflare.com/ips-v6",
		}, MaxAge: 30 * time.Minute},
		{Name: "ip_CFV4_CIDR.txt", URLs: []string{"https://www.cloudflare.com/ips-v4"}, MaxAge: 7 * 24 * time.Hour},
		{Name: "ip_CFV6_CIDR.txt", URLs: []string{"https://www.cloudflare.com/ips-v6"}, MaxAge: 7 * 24 * time.Hour},
	}
)

const (
	tcpTimeout  = 2 * time.Second
	httpTimeout = 4 * time.Second
	maxDuration = 6 * time.Second
	dlTimeout   = 10 * time.Second
	bufferSize  = 32 * 1024
)

type ipLibrary struct {
	Name   string
	URLs   []string
	MaxAge time.Duration
}

type IPPort struct {
	IP   string
	Port int
}

type probeJob struct {
	IPPort
	TLS bool
}

type latencyTestResult struct {
	ip          string
	port        int
	tls         bool
	dataCenter  string
	region      string
	country     string
	city        string
	latency     time.Duration
	tcpDuration time.Duration
}

type speedTestResult struct {
	latencyTestResult
	downloadSpeed float64
}

type location struct {
	Iata   string  `json:"iata"`
	Lat    float64 `json:"lat"`
	Lon    float64 `json:"lon"`
	Cca2   string  `json:"cca2"`
	Region string  `json:"region"`
	City   string  `json:"city"`
}

func main() {
	flag.Parse()
	startTime = time.Now()
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		os.Exit(1)
	}
}

func run() error {
	if err := validateFlags(); err != nil {
		return err
	}
	if *DownloadipLib {
		return updateIPLibs()
	}
	countries = parseCountryCodes(*countryCodes)
	excludedCountries = parseCountryCodes(*ExcludedCounties)
	if !*CheckGPT && !autoNetworkDetection() {
		return nil
	}
	if strings.TrimSpace(*DirectIP) == "" {
		if err := resolveInputFile(); err != nil {
			return err
		}
	}
	if err := locationsJsonDownload(); err != nil {
		if len(countries)+len(excludedCountries) > 0 {
			return err
		}
		fmt.Printf("\033[33m位置数据库不可用，继续检测；国家和城市信息将显示未知: %v\033[0m\n", err)
	}
	if len(locationMap) == 0 && (len(countries) > 0 || len(excludedCountries) > 0) {
		return errors.New("位置数据库不可用，无法执行国家筛选")
	}

	baseLens = len(fmt.Sprintf("-IP %-15s 端口 %-5d 位置:%2s %3s 延迟 %3d ms [ %-3d ms ]\n", "255.255.255.255", 65001, "US", "SJX", 999, 999))
	var jobs []probeJob
	if direct := strings.TrimSpace(*DirectIP); direct != "" {
		*outFile = "result_TestIP.csv"
		targets, err := parseIPTargets(strings.NewReader(strings.ReplaceAll(direct, ",", "\n")), *defaultPort)
		if err != nil {
			return fmt.Errorf("解析直接检测 IP 失败: %w", err)
		}
		jobs = makeProbeJobs(targets, *enableTLS)
	} else {
		resetOutFileName(*File)
		if strings.EqualFold(filepath.Ext(*File), ".zip") {
			zipName := strings.TrimSuffix(filepath.Base(*File), filepath.Ext(*File))
			unzipName := "ip_" + cases.Title(language.English).String(zipName) + "_unZiped.txt"
			fileInfos, err := task.UnZip2txtFile(*File, unzipName)
			if err != nil {
				return fmt.Errorf("解压文件失败: %w", err)
			}
			if len(fileInfos) > 0 {
				jobs, err = parseASNFiles(fileInfos)
				if err != nil {
					return err
				}
			} else {
				jobs, err = loadProbeJobs(unzipName, effectiveTLS(*File, *enableTLS))
				if err != nil {
					return err
				}
			}
		} else {
			var err error
			jobs, err = loadProbeJobs(*File, effectiveTLS(*File, *enableTLS))
			if err != nil {
				return err
			}
		}
	}
	if len(jobs) == 0 {
		return errors.New("没有读取到有效的 IP 地址")
	}

	fmt.Printf("\n成功获取 %d 个去重 IP，开始 TCP/HTTP 延迟检测...\n\n", len(jobs))
	totalResultChan = runLatencyScan(jobs)
	countAlive = len(totalResultChan)
	if countAlive == 0 {
		fmt.Println("\033[31m没有发现有效的 IP\033[0m")
		return nil
	}
	if *CheckGPT {
		checkGptProxy()
	}
	downloadSpeedTest()
	if strings.TrimSpace(*DirectIP) == "" {
		uploadResults()
	}
	return nil
}

func validateFlags() error {
	if *defaultPort < 1 || *defaultPort > 65535 {
		return errors.New("端口必须在 1-65535 之间")
	}
	if *maxThreads < 1 {
		*maxThreads = 1
	}
	if *speedTestThreads < 0 {
		return errors.New("-speedtest 不能小于 0")
	}
	if *RequestNum < 1 {
		return errors.New("-num 必须大于 0")
	}
	if *speedLimit < 0 || *multipleNum <= 0 {
		return errors.New("测速速度和补偿系数参数无效")
	}
	if *tcpLimit < 0 || *httpLimit < 0 {
		return errors.New("延迟限制不能小于 0")
	}
	if *lossLimit < 0 || *lossLimit > 1 {
		return errors.New("-losslimit 必须在 0-1 之间")
	}
	if *cidrSamples < 1 || *cidrSamples > 100000 {
		return errors.New("-cidr-samples 必须在 1-100000 之间")
	}
	return nil
}

func parseCountryCodes(value string) map[string]struct{} {
	result := make(map[string]struct{})
	for _, code := range strings.Split(value, ",") {
		if code = strings.ToUpper(strings.TrimSpace(code)); code != "" {
			result[code] = struct{}{}
		}
	}
	return result
}

func resolveInputFile() error {
	base := filepath.Base(*File)
	for _, lib := range ipLibs {
		if strings.EqualFold(base, lib.Name) {
			lib.Name = *File
			return checkIPLib(lib)
		}
	}
	if strings.EqualFold(base, "ip.txt") {
		if _, err := os.Stat(*File); os.IsNotExist(err) {
			fmt.Printf("%s 不存在，切换默认 IP 库 >>>\n", *File)
			*File = "txt.zip"
			return checkIPLib(ipLibs[0])
		}
	}
	if _, err := os.Stat(*File); err != nil {
		return fmt.Errorf("文件 %q 不存在或无法访问: %w", *File, err)
	}
	return nil
}

func updateIPLibs() error {
	var errs []error
	for _, lib := range ipLibs {
		fmt.Printf("\033[90m检查 %s\033[0m\n", lib.Name)
		if err := checkIPLib(lib); err != nil {
			fmt.Printf("\033[31m%s 更新失败: %v\033[0m\n", lib.Name, err)
			errs = append(errs, fmt.Errorf("%s: %w", lib.Name, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("部分 IP 库更新失败: %w", errors.Join(errs...))
	}
	fmt.Println("\033[32m所有 IP 库均已检查完成\033[0m")
	return nil
}

func resetOutFileName(fileName string) {
	if *outFile != "result.csv" {
		return
	}
	base := filepath.Base(fileName)
	switch strings.ToLower(base) {
	case "txt.zip":
		*outFile = "result_CM.csv"
	case "ip_cfv4ipdb.txt":
		*outFile = "result_Cfv4ipdb.csv"
	case "ip.txt":
		*outFile = "result_Test.csv"
	default:
		name := strings.TrimSuffix(base, filepath.Ext(base))
		if _, suffix, ok := strings.Cut(name, "_"); ok {
			name = suffix
		}
		*outFile = "result_" + cases.Title(language.English).String(name) + ".csv"
	}
}

func effectiveTLS(fileName string, enabled bool) bool {
	stem := strings.TrimSuffix(filepath.Base(fileName), filepath.Ext(fileName))
	parts := strings.SplitN(stem, "-", 3)
	return enabled && !(len(parts) > 1 && parts[1] == "0")
}

func makeProbeJobs(targets []IPPort, tls bool) []probeJob {
	jobs := make([]probeJob, 0, len(targets))
	for _, target := range targets {
		jobs = append(jobs, probeJob{IPPort: target, TLS: tls})
	}
	return jobs
}

func loadProbeJobs(fileName string, tls bool) ([]probeJob, error) {
	file, err := os.Open(fileName)
	if err != nil {
		return nil, fmt.Errorf("打开 IP 文件失败: %w", err)
	}
	defer file.Close()
	targets, err := parseIPTargets(file, *defaultPort)
	if err != nil {
		return nil, fmt.Errorf("读取 IP 文件失败: %w", err)
	}
	return makeProbeJobs(targets, tls), nil
}

func parseASNFiles(fileInfos []task.FileInfo) ([]probeJob, error) {
	jobs := make([]probeJob, 0)
	seen := make(map[probeJob]struct{})
	for _, info := range fileInfos {
		port := info.Port
		if port < 1 || port > 65535 {
			port = *defaultPort
		}
		targets, err := parseIPTargets(bytes.NewReader(info.Content), port)
		if err != nil {
			return nil, fmt.Errorf("解析 ASN IP 列表失败: %w", err)
		}
		for _, target := range targets {
			job := probeJob{IPPort: target, TLS: info.TLS}
			if _, ok := seen[job]; ok {
				continue
			}
			seen[job] = struct{}{}
			jobs = append(jobs, job)
		}
	}
	return jobs, nil
}

func containsIgnoreCase(values map[string]struct{}, value string) bool {
	_, ok := values[strings.ToUpper(strings.TrimSpace(value))]
	return ok
}

func pause() {
	fmt.Println("按回车键继续...")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func uploadResults() {
	if countQualified == 0 {
		return
	}
	reader := bufio.NewReader(os.Stdin)
	fmt.Printf("\n> 优质 IP 数量：\033[32m%d\033[0m，是否上传数据？(y/n): ", countQualified)
	if strings.TrimSpace(*Domain) != "" && strings.TrimSpace(*Token) != "" && isAutoUploadFile(*outFile) {
		inputChan := make(chan string, 1)
		go func() {
			input, _ := reader.ReadString('\n')
			inputChan <- strings.TrimSpace(input)
		}()
		select {
		case input := <-inputChan:
			if strings.EqualFold(input, "y") {
				task.DataUpdate(*outFile, *Domain, *Token, baseLens, countQualified)
			} else {
				fmt.Println("退出程序")
			}
		case <-time.After(5 * time.Second):
			task.DataUpdate(*outFile, *Domain, *Token, baseLens, countQualified)
		}
		return
	}
	input, _ := reader.ReadString('\n')
	if !strings.EqualFold(strings.TrimSpace(input), "y") {
		fmt.Println("退出程序")
		return
	}
	if strings.TrimSpace(*Domain) == "" {
		fmt.Print("请输入 Domain（网址）: ")
		value, _ := reader.ReadString('\n')
		*Domain = strings.TrimSpace(value)
	}
	if strings.TrimSpace(*Token) == "" {
		fmt.Print("请输入 Token: ")
		value, _ := reader.ReadString('\n')
		*Token = strings.TrimSpace(value)
	}
	if *Domain == "" || *Token == "" {
		fmt.Println("\033[31m主机名或 Token 缺失，本次更新取消\033[0m")
		return
	}
	task.DataUpdate(*outFile, *Domain, *Token, baseLens, countQualified)
}

func isAutoUploadFile(fileName string) bool {
	switch strings.ToLower(filepath.Base(fileName)) {
	case "result_cm.csv", "result_proxyipdb.csv", "result_cfv4ipdb.csv", "result_scanner.csv", "result_selected.csv", "result_fofa.csv", "result_fofas.csv", "result_bihaicfip.csv", "result_bihaicloudcfip.csv":
		return true
	default:
		return false
	}
}

func formatDuration(d time.Duration) string {
	return strconv.FormatInt(d.Milliseconds(), 10)
}
