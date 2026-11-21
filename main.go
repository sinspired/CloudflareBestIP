package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	tcpLimit         = flag.Int("tcplimit", 2000, "TCP 最大延迟（ms）")
	httpLimit        = flag.Int("httplimit", 9999, "HTTP 最大延迟（ms）")
	countryCodes     = flag.String("country", "", "国家代码，逗号分隔；留空表示全部")
	ExcludedCounties = flag.String("not", "", "排除的国家代码，逗号分隔")
	DownloadipLib    = flag.Bool("iplib", false, "检查并下载 IP 库")
	Domain           = flag.String("domain", "", "数据上传地址")
	Token            = flag.String("token", "", "数据上传 Token")
	RequestNum       = flag.Int("num", 6, "优选测速结果数量")
	DownloadTestAll  = flag.Bool("dlall", false, "对所有延迟合格 IP 测速")
	IPInfoApiKey     = flag.String("api", "", "ipapi.is API Key，支持逗号分隔多个 Key")
	CheckGPT         = flag.Bool("gpt", false, "检测 IP 是否可用于 ChatGPT")
)

var (
	ipLibs = []struct{ name, url string }{
		{"txt.zip", "https://zip.cm.edu.kg/"},
		{"cm.txt", "https://zip.cm.edu.kg/all.txt"},
		{"ip_ProxyIPDB.txt", "https://ipdb.api.030101.xyz/?type=proxy"},
		{"ip_CFv4IPDB.txt", "https://ipdb.api.030101.xyz/?type=cfv4"},
	}

	requestURL       = "speed.cloudflare.com/cdn-cgi/trace"
	locationsJsonUrl = "https://speed.cloudflare.com/locations"

	startTime         time.Time
	countries         map[string]struct{}
	excludedCountries map[string]struct{}
	locationMap       map[string]location
	totalIPs          int
	countProcessed    atomic.Int64
	countAlive        atomic.Int64
	totalResultChan   []latencyTestResult
	countQualified    int
	baseLens          int
	apiKey            string
	consoleMu         sync.Mutex
)

const (
	tcpTimeout  = 2 * time.Second
	httpTimeout = 4 * time.Second
	maxDuration = 6 * time.Second
	dlTimeout   = 10 * time.Second
	bufferSize  = 32 * 1024
)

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

type IPPort struct {
	IP   string
	Port int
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

	if !*CheckGPT && !autoNetworkDetection() {
		return nil
	}

	if *DownloadipLib {
		return updateIPLibs()
	}
	if err := locationsJsonDownload(); err != nil {
		return err
	}
	countries = parseCountryCodes(*countryCodes)
	excludedCountries = parseCountryCodes(*ExcludedCounties)
	if strings.TrimSpace(*DirectIP) == "" {
		if err := resolveInputFile(); err != nil {
			return err
		}
	}

	countProcessed.Store(0)
	countAlive.Store(0)
	totalResultChan = nil

	if strings.TrimSpace(*DirectIP) != "" {
		*outFile = "result_TestIP.csv"
		targets, err := parseIPTargets(strings.NewReader(strings.ReplaceAll(*DirectIP, ",", "\n")), *defaultPort)
		if err != nil {
			return fmt.Errorf("解析直接检测 IP 失败: %w", err)
		}
		if len(targets) == 0 {
			return fmt.Errorf("没有有效的 IP 地址")
		}
		totalIPs = len(targets)
		delayedDetectionIPs(targets, *enableTLS)
		if len(totalResultChan) == 0 {
			fmt.Println("\033[31m没有发现有效的 IP\033[0m")
			return nil
		}
		pause()
		if *CheckGPT {
			checkGptProxy()
		}
		downloadSpeedTest()
		return nil
	}

	resetOutFileName(*File)
	if strings.EqualFold(filepath.Ext(*File), ".zip") {
		zipName := strings.TrimSuffix(filepath.Base(*File), filepath.Ext(*File))
		unzipName := "ip_" + cases.Title(language.English).String(zipName) + "_unZiped.txt"
		fileInfos, err := task.UnZip2txtFile(*File, unzipName)
		if err != nil {
			return fmt.Errorf("解压文件失败: %w", err)
		}
		if len(fileInfos) > 0 {
			if err := processASNZipedFiles(fileInfos); err != nil {
				return err
			}
		} else if err := processIPListFile(unzipName); err != nil {
			return err
		}
	} else {
		if err := normalizeCIDRFile(); err != nil {
			return err
		}
		if err := processIPListFile(*File); err != nil {
			return err
		}
	}

	if len(totalResultChan) == 0 {
		fmt.Println("\033[31m没有发现有效的 IP\033[0m")
		return nil
	}
	if *CheckGPT {
		checkGptProxy()
	}
	downloadSpeedTest()
	uploadResults()
	return nil
}

func validateFlags() error {
	if *defaultPort < 1 || *defaultPort > 65535 {
		return fmt.Errorf("端口必须在 1-65535 之间")
	}
	if *maxThreads < 1 {
		*maxThreads = 1
	}
	if *speedTestThreads < 0 {
		return fmt.Errorf("-speedtest 不能小于 0")
	}
	if *RequestNum < 1 {
		return fmt.Errorf("-num 必须大于 0")
	}
	if *speedLimit < 0 || *multipleNum <= 0 {
		return fmt.Errorf("测速速度和补偿系数参数无效")
	}
	if *tcpLimit < 0 || *httpLimit < 0 {
		return fmt.Errorf("延迟限制不能小于 0")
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
	if name, url, ok := findIPLib(*File); ok {
		*File = name
		return checkIPLib(url, name)
	}
	if strings.EqualFold(*File, "ip.txt") {
		if _, err := os.Stat(*File); os.IsNotExist(err) {
			fmt.Printf("%s 不存在，切换网络 IP 库 >>>\n", *File)
			*File = "txt.zip"
			return checkIPLib(ipLibs[0].url, *File)
		}
		return nil
	}
	if _, err := os.Stat(*File); err != nil {
		return fmt.Errorf("文件 %q 不存在或无法访问: %w", *File, err)
	}
	return nil
}

func findIPLib(name string) (string, string, bool) {
	for _, item := range ipLibs {
		if strings.EqualFold(item.name, filepath.Base(name)) {
			return item.name, item.url, true
		}
	}
	return "", "", false
}

func updateIPLibs() error {
	for _, item := range ipLibs {
		fmt.Printf("\033[90m检查 %s\033[0m\n", item.name)
		if err := checkIPLib(item.url, item.name); err != nil {
			fmt.Printf("\033[31m%s 更新失败: %v\033[0m\n", item.name, err)
		}
	}
	fmt.Println("\033[32mIP 库检查完成，请使用 -iplib=false 重新运行程序\033[0m")
	return nil
}

func normalizeCIDRFile() error {
	base := strings.ToLower(filepath.Base(*File))
	if base == "ip_cfv4ipdb.txt" {
		parsedFile := "ip_CFv4IPDB_Parsed.txt"
		task.RandomParseCIDR(*File, parsedFile)
		*File = parsedFile
		*outFile = "result_Cfv4ipdb.csv"
		return nil
	}
	if strings.Contains(base, "cidr") {
		stem := strings.TrimSuffix(filepath.Base(*File), filepath.Ext(*File))
		parsedFile := stem + "_Parsed.txt"
		task.RandomParseCIDR(*File, parsedFile)
		*File = parsedFile
		parts := strings.SplitN(stem, "_", 2)
		if len(parts) == 2 {
			*outFile = "result_" + parts[1] + ".csv"
		} else {
			*outFile = "result_" + cases.Title(language.English).String(stem) + ".csv"
		}
	}
	return nil
}

func resetOutFileName(fileName string) {
	if *outFile != "result.csv" {
		return
	}
	base := strings.TrimSuffix(filepath.Base(fileName), filepath.Ext(fileName))
	switch strings.ToLower(filepath.Base(fileName)) {
	case "txt.zip":
		*outFile = "result_CM.csv"
	case "ip.txt":
		*outFile = "result_Test.csv"
	default:
		parts := strings.SplitN(base, "_", 2)
		if len(parts) == 2 {
			base = parts[1]
		}
		*outFile = "result_" + cases.Title(language.English).String(base) + ".csv"
	}
}

func uploadResults() {
	if countQualified == 0 {
		return
	}
	reader := bufio.NewReader(os.Stdin)
	upload := func() {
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

	fmt.Printf("\n> 优质 IP 数量：\033[32m%d\033[0m，是否上传数据？(y/n): ", countQualified)
	if *Domain != "" && *Token != "" && isAutoUploadFile(*outFile) {
		inputChan := make(chan string, 1)
		go func() {
			value, _ := reader.ReadString('\n')
			inputChan <- strings.TrimSpace(value)
		}()
		select {
		case input := <-inputChan:
			if strings.EqualFold(input, "y") {
				upload()
			} else {
				fmt.Println("退出程序")
			}
		case <-time.After(5 * time.Second):
			upload()
		}
		return
	}
	input, _ := reader.ReadString('\n')
	if strings.EqualFold(strings.TrimSpace(input), "y") {
		upload()
	} else {
		fmt.Println("退出程序")
	}
}

func isAutoUploadFile(fileName string) bool {
	switch strings.ToLower(filepath.Base(fileName)) {
	case "result_cm.csv", "result_proxyipdb.csv", "result_cfv4ipdb.csv", "result_scanner.csv", "result_selected.csv", "result_fofa.csv", "result_fofas.csv", "result_bihaicfip.csv", "result_bihaicloudcfip.csv":
		return true
	default:
		return false
	}
}

func containsIgnoreCase(values map[string]struct{}, value string) bool {
	_, ok := values[strings.ToUpper(strings.TrimSpace(value))]
	return ok
}

func pause() {
	fmt.Println("按回车键继续...")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func logWithProgress(done, total int) {
	consoleMu.Lock()
	defer consoleMu.Unlock()
	logWithProgressLocked(done, total)
}

func logWithProgressLocked(done, total int) {
	if total <= 0 {
		return
	}
	done = minInt(maxInt(done, 0), total)
	percent := float64(done) / float64(total) * 100
	const width = 28
	filled := int(percent / 100 * width)
	bar := strings.Repeat("■", filled) + strings.Repeat("▣", width-filled)
	fmt.Printf("\r进度\033[32m%s\033[0m %6.2f%% %d/%d", bar, percent, done, total)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func formatDuration(d time.Duration) string {
	return strconv.FormatInt(d.Milliseconds(), 10)
}
