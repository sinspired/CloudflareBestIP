package engine

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"

	"github.com/sinspired/CloudflareBestIP/internal/cloudflareip"
	"github.com/sinspired/CloudflareBestIP/task"
)

type Options struct {
	// DataDir is the writable application data directory. Empty keeps the CLI/desktop working-directory behavior.
	DataDir                     string
	DirectIP                    string
	File                        string
	OutputFile                  string
	DefaultPort                 int
	DefaultPorts                []int
	MaxThreads                  int
	SpeedTestThreads            int
	SpeedLimit                  float64
	SpeedTestURL                string
	SNIDomain                   string
	HTTPHost                    string
	ProbePath                   string
	TCPAttempts                 int
	SpeedTestRounds             int
	EnableTLS                   bool
	MultipleNum                 float64
	TCPLimit                    int
	HTTPLimit                   int
	LossLimit                   float64
	CIDRSamples                 int
	MaxCandidates               int
	Countries                   string
	ExcludedCountries           string
	DownloadIPLib               bool
	Domain                      string
	Token                       string
	RequestNum                  int
	DownloadTestAll             bool
	IPInfoAPIKey                string
	IPInfoAPIKeyProxyCheck      string
	IPInfoAPIKeyIPLocate        string
	IPInfoAPIKeyIPData          string
	CheckGPT                    bool
	Interactive                 bool
	PromptSpeedTestCompensation bool
	SkipNetworkCheck            bool
}

func dataPath(name string) string {
	if config.DataDir == "" || name == "" || filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(config.DataDir, name)
}

// tempRootDir keeps temporary downloads inside the app sandbox on mobile.
func tempRootDir() string {
	if config.DataDir != "" {
		return filepath.Join(config.DataDir, "tmp")
	}
	return os.TempDir()
}

func DefaultOptions() Options {
	return Options{
		File: "all", OutputFile: "result.csv", DefaultPort: 443,
		MaxThreads: 500, SpeedTestThreads: 10, SpeedLimit: 1,
		SpeedTestURL: "speed.cloudflare.com/__down?bytes=200000000", EnableTLS: true,
		TCPAttempts: 4, SpeedTestRounds: 1,
		MultipleNum: 1, TCPLimit: 2000, HTTPLimit: 9999, LossLimit: 0.5,
		CIDRSamples: 64, MaxCandidates: 5000, RequestNum: 100,
	}
}

type Progress struct {
	Phase     string `json:"phase"`
	Done      int    `json:"done"`
	Total     int    `json:"total"`
	Alive     int    `json:"alive"`
	Qualified int    `json:"qualified"`
	Message   string `json:"message,omitempty"`
}

type Result struct {
	IP                 string  `json:"ip"`
	Port               int     `json:"port"`
	TLS                bool    `json:"tls"`
	DataCenter         string  `json:"dataCenter"`
	Region             string  `json:"region"`
	Country            string  `json:"country"`
	City               string  `json:"city"`
	LatencyMS          int64   `json:"latencyMs"`
	TCPLatencyMS       int64   `json:"tcpLatencyMs"`
	DownloadSpeed      float64 `json:"downloadSpeed"`
	ISPType            string  `json:"ispType,omitempty"`
	ISPOrg             string  `json:"ispOrg,omitempty"`
	ISPASN             string  `json:"ispAsn,omitempty"`
	ISPSource          string  `json:"ispSource,omitempty"`
	IPNative           bool    `json:"ipNative"`
	IPNativeKnown      bool    `json:"ipNativeKnown"`
	CloudflareIPKnown  bool    `json:"cloudflareIPKnown"`
	CloudflareOfficial bool    `json:"cloudflareOfficial"`
	SpeedTested        bool    `json:"speedTested"`
	SpeedPartial       bool    `json:"speedPartial"`
	SpeedError         string  `json:"speedError,omitempty"`
	Qualified          bool    `json:"qualified"`
}

type Summary struct {
	Stopped        bool     `json:"stopped"`
	Total          int      `json:"total"`
	Alive          int      `json:"alive"`
	Qualified      int      `json:"qualified"`
	OutputFile     string   `json:"outputFile"`
	ElapsedSeconds float64  `json:"elapsedSeconds"`
	Results        []Result `json:"results"`
}

var (
	config                   Options
	output                   io.Writer = os.Stdout
	progressHandler          func(Progress)
	runCtx                   context.Context
	completedQualified       []speedTestResult
	completedSpeedResults    []speedTestResult
	outputCreated            bool
	unqualifiedOutputCreated bool
	totalCandidates          int
)

func Run(ctx context.Context, opts Options, writer io.Writer, onProgress func(Progress)) (Summary, error) {
	runMu.Lock()
	defer runMu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	config = opts
	if config.DataDir != "" {
		absDataDir, err := filepath.Abs(config.DataDir)
		if err != nil {
			return Summary{}, fmt.Errorf("解析应用数据目录失败: %w", err)
		}
		config.DataDir = absDataDir
		if err := os.MkdirAll(config.DataDir, 0o700); err != nil {
			return Summary{}, fmt.Errorf("创建应用数据目录失败: %w", err)
		}
	}
	if config.File == "" {
		config.File = "all"
	}
	if config.OutputFile == "" {
		config.OutputFile = "result.csv"
	}
	if config.SpeedTestURL == "" {
		config.SpeedTestURL = "speed.cloudflare.com/__down?bytes=200000000"
	}
	if config.TCPAttempts == 0 {
		config.TCPAttempts = DefaultOptions().TCPAttempts
	}
	if config.SpeedTestRounds == 0 {
		config.SpeedTestRounds = DefaultOptions().SpeedTestRounds
	}
	if err := normalizeCustomProbeOptions(&config); err != nil {
		return Summary{}, err
	}
	if writer == nil {
		writer = io.Discard
	}
	output, progressHandler = writer, onProgress
	startTime = time.Now()
	runCtx = ctx
	countries, excludedCountries, locationMap = nil, nil, nil
	totalResultChan = nil
	countAlive, countQualified, baseLens, totalCandidates = 0, 0, 0, 0
	ispInfoCache.Clear()
	ispInfoAttempted.Clear()
	completedQualified = nil
	completedSpeedResults = nil
	outputCreated = false
	unqualifiedOutputCreated = false
	emitProgress(Progress{Phase: "prepare", Message: "正在准备测速任务"})
	err := run()
	stopped := errors.Is(err, context.Canceled)
	outputFile := ""
	if outputCreated {
		outputFile = config.OutputFile
	} else if unqualifiedOutputCreated {
		outputFile = dataPath("result_Unqualified.csv")
	}
	summary := Summary{Stopped: stopped, Total: totalCandidates, Alive: countAlive, Qualified: len(completedQualified), OutputFile: outputFile, ElapsedSeconds: time.Since(startTime).Seconds()}
	measured := make(map[string]speedTestResult, len(completedSpeedResults))
	for _, item := range completedSpeedResults {
		measured[item.ip+":"+strconv.Itoa(item.port)] = item
	}
	qualified := make(map[string]struct{}, len(completedQualified))
	for _, item := range completedQualified {
		qualified[item.ip+":"+strconv.Itoa(item.port)] = struct{}{}
	}

	appendResult := func(r latencyTestResult) {
		key := r.ip + ":" + strconv.Itoa(r.port)
		item, tested := measured[key]
		result := Result{
			IP: r.ip, Port: r.port, TLS: r.tls, DataCenter: r.dataCenter,
			Region: r.region, Country: r.country, City: r.city,
			LatencyMS: r.latency.Milliseconds(), TCPLatencyMS: r.tcpDuration.Milliseconds(),
			SpeedTested: tested,
		}
		result.CloudflareIPKnown, result.CloudflareOfficial = cloudflareip.Check(r.ip)
		if cached, ok := ispInfoCache.Load(r.ip); ok {
			if info, ok := cached.(*task.ISPInfo); ok && info != nil {
				result.ISPType = info.Details
				result.ISPOrg = info.Org
				result.ISPASN = info.ASN
				result.ISPSource = info.Source
				result.IPNative = info.IsNative
				result.IPNativeKnown = info.NativeKnown
			}
		}
		if tested {
			result.DownloadSpeed = item.downloadSpeed
			result.SpeedPartial = item.speedPartial
			result.SpeedError = item.speedError
			_, result.Qualified = qualified[key]
		}
		summary.Results = append(summary.Results, result)
	}

	// Include every IP that passed the latency checks, even when the speed-test
	// dispatcher stopped early after reaching the requested number of qualified
	// nodes. Entries without a completed speed sample remain visible as "未测速".
	summary.Results = make([]Result, 0, len(totalResultChan))
	for _, r := range totalResultChan {
		appendResult(r)
	}
	sort.SliceStable(summary.Results, func(i, j int) bool {
		a, b := summary.Results[i], summary.Results[j]
		if a.Qualified != b.Qualified {
			return a.Qualified
		}
		if a.SpeedTested != b.SpeedTested {
			return a.SpeedTested
		}
		if a.DownloadSpeed != b.DownloadSpeed {
			return a.DownloadSpeed > b.DownloadSpeed
		}
		if a.LatencyMS != b.LatencyMS {
			return a.LatencyMS < b.LatencyMS
		}
		return a.IP < b.IP
	})
	if err != nil {
		return summary, err
	}
	emitProgress(Progress{Phase: "complete", Done: 1, Total: 1, Alive: countAlive, Qualified: len(completedQualified), Message: "测速完成"})
	return summary, nil
}

func emitProgress(p Progress) {
	if progressHandler != nil {
		progressHandler(p)
	}
}

var runMu sync.Mutex

func printf(format string, args ...any) { _, _ = fmt.Fprintf(output, format, args...) }
func print(args ...any)                 { _, _ = fmt.Fprint(output, args...) }
func println(args ...any)               { _, _ = fmt.Fprintln(output, args...) }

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
	startTime         time.Time

	ipLibs = []ipLibrary{
		{Name: "txt.zip", Label: "CMliu 中转 IP 总包", Description: "按端口和地区分类的 ZIP 候选库，适合大范围扫描；每日更新。", Format: "ZIP", URLs: []string{"https://zip.cm.edu.kg/"}, MaxAge: 12 * time.Hour},
		{Name: "cm.txt", Label: "CMliu 全部 IP 列表", Description: "CMliu 中转 IP 汇总 TXT，包含端口标记，适合自行二次测速。", Format: "TXT", URLs: []string{"https://zip.cm.edu.kg/all.txt"}, MaxAge: 12 * time.Hour},
		{Name: "ip_ProxyIPDB.txt", Label: "IPDB · Proxy IP", Description: "IPDB 代理候选地址，非全部都是 Cloudflare 节点。", Format: "TXT", URLs: []string{
			"https://ipdb.api.030101.xyz/?type=proxy&down=true",
			"https://raw.githubusercontent.com/ymyuuu/IPDB/main/proxy.txt",
		}, MaxAge: 30 * time.Minute},
		{Name: "ip_BestProxy.txt", Label: "IPDB · Best Proxy", Description: "第三方筛选的代理候选 IP，实际质量取决于当前网络。", Format: "TXT", URLs: []string{
			"https://ipdb.api.030101.xyz/?type=bestproxy&down=true",
			"https://raw.githubusercontent.com/ymyuuu/IPDB/main/bestproxy.txt",
		}, MaxAge: time.Hour},
		{Name: "ip_BestCF.txt", Label: "IPDB · Best CF", Description: "第三方 Cloudflare 优选 IP，适合作为本地二次测速的起点。", Format: "TXT", URLs: []string{
			"https://ipdb.api.030101.xyz/?type=bestcf&down=true",
			"https://raw.githubusercontent.com/ymyuuu/IPDB/main/bestcf.txt",
		}, MaxAge: time.Hour},
		{Name: "ip_CFv4IPDB.txt", Label: "IPDB · Cloudflare IPv4", Description: "Cloudflare IPv4 地址候选列表。", Format: "TXT", URLs: []string{
			"https://ipdb.api.030101.xyz/?type=cfv4&down=true",
		}, MaxAge: 30 * time.Minute},
		{Name: "ip_CFv6IPDB.txt", Label: "IPDB · Cloudflare IPv6", Description: "Cloudflare IPv6 地址候选列表；需要本机网络支持 IPv6。", Format: "TXT", URLs: []string{
			"https://ipdb.api.030101.xyz/?type=cfv6&down=true",
		}, MaxAge: 30 * time.Minute},
		{Name: "ip_CFV4_CIDR.txt", Label: "Cloudflare 官方 IPv4 网段", Description: "Cloudflare 官方公布的 IPv4 CIDR，范围较大，不是测速优选结果。", Format: "CIDR", URLs: []string{"https://www.cloudflare.com/ips-v4"}, MaxAge: 7 * 24 * time.Hour},
		{Name: "ip_CFV6_CIDR.txt", Label: "Cloudflare 官方 IPv6 网段", Description: "Cloudflare 官方公布的 IPv6 CIDR，范围较大，不是测速优选结果。", Format: "CIDR", URLs: []string{"https://www.cloudflare.com/ips-v6"}, MaxAge: 7 * 24 * time.Hour},
		{Name: "ip_SVIPBest.txt", Label: "社区优选 · SVIP 高速", Description: "SVIP-S 社区按中国陕西移动网络测速筛选；线路差异较大，建议本地复测。", Format: "TXT", URLs: []string{"https://ips.gaoji.uk/best_ips.txt"}, MaxAge: 12 * time.Hour},
		{Name: "ip_SVIPFull.txt", Label: "社区优选 · SVIP 全部可用", Description: "SVIP-S 社区各地区延迟候选，适合导入后自行二次测速；测试环境为陕西移动。", Format: "TXT", URLs: []string{"https://ips.gaoji.uk/full_ips.txt"}, MaxAge: 12 * time.Hour},
		{Name: "ip_LancelotTop100.txt", Label: "社区优选 · Lancelot 电信 Top 100", Description: "IPv4 电信线路独立扫描列表；其他运营商和地区表现可能不同，建议本地复测。", Format: "TXT", URLs: []string{"https://raw.githubusercontent.com/LancelotRar/best-cf-ips/main/best-cf-ip-scanned-top100.txt"}, MaxAge: 12 * time.Hour},
		{Name: "ip_CleanIP.txt", Label: "社区聚合 · CleanIP 三网候选", Description: "第三方电信、联通、移动候选；若程序请求被 Cloudflare 拦截，可在浏览器下载后选择本地文件导入。", Format: "TXT", URLs: []string{"https://cleanip.io/api/cf-best-ip?format=txt"}, MaxAge: time.Hour},
	}
)

const (
	tcpTimeout  = 2 * time.Second
	httpTimeout = 4 * time.Second
	maxDuration = 6 * time.Second
	dlTimeout   = 10 * time.Second
	bufferSize  = 32 * 1024
)

type IPLibraryInfo struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Format      string `json:"format"`
}

type ipLibrary struct {
	Name        string
	Label       string
	Description string
	Format      string
	URLs        []string
	MaxAge      time.Duration
}

func AvailableIPLibraries() []IPLibraryInfo {
	result := make([]IPLibraryInfo, 0, len(ipLibs))
	for _, lib := range ipLibs {
		result = append(result, IPLibraryInfo{ID: lib.Name, Label: lib.Label, Description: lib.Description, Format: lib.Format})
	}
	return result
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
	speedPartial  bool
	speedError    string
}

type location struct {
	Iata   string  `json:"iata"`
	Lat    float64 `json:"lat"`
	Lon    float64 `json:"lon"`
	Cca2   string  `json:"cca2"`
	Region string  `json:"region"`
	City   string  `json:"city"`
}

func run() error {
	if err := runCtx.Err(); err != nil {
		return err
	}
	if err := validateFlags(); err != nil {
		return err
	}
	if config.DownloadIPLib {
		return updateIPLibs()
	}
	countries = parseCountryCodes(config.Countries)
	excludedCountries = parseCountryCodes(config.ExcludedCountries)
	if !config.CheckGPT && !config.SkipNetworkCheck && !autoNetworkDetection() {
		return nil
	}
	if strings.TrimSpace(config.DirectIP) == "" {
		if err := resolveInputFile(); err != nil {
			return err
		}
	}
	if err := locationsJsonDownload(); err != nil {
		if len(countries)+len(excludedCountries) > 0 {
			return err
		}
		printf("\033[33m位置数据库不可用，继续检测；国家和城市信息将显示未知: %v\033[0m\n", err)
	}
	if len(locationMap) == 0 && (len(countries) > 0 || len(excludedCountries) > 0) {
		return errors.New("位置数据库不可用，无法执行国家筛选")
	}

	baseLens = len(fmt.Sprintf("-IP %-15s 端口 %-5d 位置:%2s %3s 延迟 %3d ms [ %-3d ms ]\n", "255.255.255.255", 65001, "US", "SJX", 999, 999))
	var jobs []probeJob
	if direct := strings.TrimSpace(config.DirectIP); direct != "" {
		config.OutputFile = dataPath("result_TestIP.csv")
		targets, err := parseIPTargetsWithPortsLimited(strings.NewReader(strings.ReplaceAll(direct, ",", "\n")), defaultPorts(config), config.MaxCandidates)
		if err != nil {
			return fmt.Errorf("解析直接检测 IP 失败: %w", err)
		}
		jobs = makeProbeJobs(targets, config.EnableTLS)
	} else {
		resetOutFileName(config.File)
		config.OutputFile = dataPath(config.OutputFile)
		if strings.EqualFold(strings.TrimSpace(config.File), "all") {
			var err error
			jobs, err = loadAllIPLibraries()
			if err != nil {
				return fmt.Errorf("加载全部内置 IP 库失败: %w", err)
			}
		} else if strings.EqualFold(filepath.Ext(config.File), ".zip") {
			zipName := strings.TrimSuffix(filepath.Base(config.File), filepath.Ext(config.File))
			unzipName := dataPath("ip_" + cases.Title(language.English).String(zipName) + "_unZiped.txt")
			fileInfos, err := task.UnZip2txtFile(config.File, unzipName)
			if err != nil {
				return fmt.Errorf("解压文件失败: %w", err)
			}
			if len(fileInfos) > 0 {
				jobs, err = parseASNFiles(fileInfos)
				if err != nil {
					return err
				}
			} else {
				jobs, err = loadProbeJobs(unzipName, effectiveTLS(config.File, config.EnableTLS))
				if err != nil {
					return err
				}
			}
		} else {
			var err error
			jobs, err = loadProbeJobs(config.File, effectiveTLS(config.File, config.EnableTLS))
			if err != nil {
				return err
			}
		}
	}
	if len(jobs) == 0 {
		return errors.New("没有读取到有效的 IP 地址")
	}
	if config.MaxCandidates > 0 {
		limited := limitProbeJobsByIP(jobs, config.MaxCandidates)
		if len(limited) < len(jobs) {
			printf("候选 IP 超过上限，按 %d 个唯一 IP 截取；保留这些 IP 的全部端口任务\n", config.MaxCandidates)
			jobs = limited
		}
	}
	totalCandidates = len(jobs)
	uniqueIPs := uniqueProbeIPCount(jobs)

	printf("\n成功获取 %d 个去重 IP，展开为 %d 个 IP:端口检测目标，开始 TCP/HTTP 延迟检测...\n\n", uniqueIPs, len(jobs))
	totalResultChan = runLatencyScan(runCtx, jobs)
	countAlive = len(totalResultChan)
	if err := runCtx.Err(); err != nil {
		return err
	}
	if countAlive == 0 {
		println("\033[31m没有发现有效的 IP\033[0m")
		return nil
	}
	if config.CheckGPT {
		checkGptProxy()
	}
	if err := downloadSpeedTest(runCtx); err != nil {
		return err
	}
	if config.Interactive && strings.TrimSpace(config.DirectIP) == "" {
		uploadResults()
	}
	return nil
}

func validateFlags() error {
	if len(config.DefaultPorts) == 0 {
		if config.DefaultPort < 1 || config.DefaultPort > 65535 {
			return errors.New("端口必须在 1-65535 之间")
		}
	} else if len(NormalizeCloudflarePorts(config.DefaultPorts)) != len(config.DefaultPorts) {
		return errors.New("默认端口只能选择 Cloudflare 支持的端口，且不能重复")
	}
	if config.MaxThreads < 1 {
		config.MaxThreads = 1
	}
	if config.SpeedTestThreads < 0 {
		return errors.New("-speedtest 不能小于 0")
	}
	if config.RequestNum < 1 {
		return errors.New("-num 必须大于 0")
	}
	if config.SpeedLimit < 0 || config.MultipleNum <= 0 {
		return errors.New("测速速度和补偿系数参数无效")
	}
	if config.TCPLimit < 0 || config.HTTPLimit < 0 {
		return errors.New("延迟限制不能小于 0")
	}
	if config.LossLimit < 0 || config.LossLimit > 1 {
		return errors.New("-losslimit 必须在 0-1 之间")
	}
	if config.CIDRSamples < 1 || config.CIDRSamples > 100000 {
		return errors.New("-cidr-samples 必须在 1-100000 之间")
	}
	if config.MaxCandidates < 0 {
		return errors.New("-max-candidates 不能小于 0；0 表示不限制候选数量")
	}
	if config.TCPAttempts < 1 || config.TCPAttempts > 10 {
		return errors.New("-tcp-attempts 必须在 1-10 之间")
	}
	if config.SpeedTestRounds < 1 || config.SpeedTestRounds > 5 {
		return errors.New("-speed-rounds 必须在 1-5 之间")
	}
	if err := normalizeCustomProbeOptions(&config); err != nil {
		return err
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
	// "all" is a virtual source that is expanded by run() into every built-in library.
	if strings.EqualFold(strings.TrimSpace(config.File), "all") {
		return nil
	}
	// 自定义 HTTP(S) 地址下载到临时目录，不覆盖用户本地文件。
	if sourceURL, err := url.Parse(strings.TrimSpace(config.File)); err == nil && sourceURL.IsAbs() && (strings.EqualFold(sourceURL.Scheme, "http") || strings.EqualFold(sourceURL.Scheme, "https")) {
		ext := strings.ToLower(filepath.Ext(sourceURL.Path))
		if ext != ".zip" {
			ext = ".txt"
		}
		dir := filepath.Join(tempRootDir(), "CloudflareBestIP", "ip-lists")
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("创建自定义 IP 库缓存目录失败: %w", err)
		}
		fileName := filepath.Join(dir, fmt.Sprintf("custom-%d%s", time.Now().UnixNano(), ext))
		if err := downloadFile(sourceURL.String(), fileName); err != nil {
			return fmt.Errorf("下载自定义 IP 库失败: %w", err)
		}
		if isZipFile(fileName) && !strings.EqualFold(filepath.Ext(fileName), ".zip") {
			zipName := strings.TrimSuffix(fileName, filepath.Ext(fileName)) + ".zip"
			if err := os.Rename(fileName, zipName); err != nil {
				return fmt.Errorf("识别自定义 ZIP 地址库失败: %w", err)
			}
			fileName = zipName
		}
		config.File = fileName
		return nil
	}

	// 只有 UI/CLI 显式选择的内置库 ID 才触发远程更新；用户选择的本地文件
	// 即使恰好同名，也绝不能被当成内置库覆盖。
	for _, lib := range ipLibs {
		if strings.EqualFold(filepath.Clean(config.File), lib.Name) {
			if err := checkIPLib(lib); err != nil {
				return err
			}
			config.File = dataPath(lib.Name)
			return nil
		}
	}
	// Resolve relative user files inside the app sandbox before checking the
	// legacy ip.txt fallback. Android/iOS must never probe the read-only CWD.
	if !filepath.IsAbs(config.File) && config.DataDir != "" {
		privatePath := dataPath(config.File)
		if _, err := os.Stat(privatePath); err == nil {
			config.File = privatePath
		}
	}
	if strings.EqualFold(filepath.Base(config.File), "ip.txt") {
		if _, err := os.Stat(config.File); os.IsNotExist(err) {
			printf("%s 不存在，切换默认 IP 库 >>>\n", config.File)
			config.File = dataPath(ipLibs[0].Name)
			return checkIPLib(ipLibs[0])
		}
	}
	if _, err := os.Stat(config.File); err != nil {
		return fmt.Errorf("文件 %q 不存在或无法访问: %w", config.File, err)
	}
	return nil
}

func loadAllIPLibraries() ([]probeJob, error) {
	buckets := make([][]probeJob, 0, len(ipLibs))
	var failures []error
	for _, lib := range ipLibs {
		if err := checkIPLib(lib); err != nil {
			printf("跳过无法获取的地址库 %s: %v\n", lib.Name, err)
			failures = append(failures, fmt.Errorf("%s: %w", lib.Name, err))
			continue
		}
		var current []probeJob
		var err error
		path := dataPath(lib.Name)
		if strings.EqualFold(filepath.Ext(path), ".zip") {
			name := "ip_all_" + strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)) + "_unZiped.txt"
			infos, unzipErr := task.UnZip2txtFile(path, dataPath(name))
			if unzipErr != nil {
				err = unzipErr
			} else if len(infos) > 0 {
				current, err = parseASNFiles(infos)
			} else {
				current, err = loadProbeJobs(dataPath(name), config.EnableTLS)
			}
		} else if isOfficialCloudflareCIDRLibrary(lib.Name) {
			// "all" includes better IP sources; keep official address-space
			// expansion deliberately small so it cannot dominate the candidate pool.
			perPrefix := min(config.CIDRSamples, 4)
			current, err = loadOfficialCloudflareCIDRJobs(path, perPrefix)
		} else {
			current, err = loadProbeJobs(path, effectiveTLS(lib.Name, config.EnableTLS))
		}
		if err != nil {
			printf("跳过无法解析的地址库 %s: %v\n", lib.Name, err)
			failures = append(failures, fmt.Errorf("%s: %w", lib.Name, err))
			continue
		}
		if len(current) > 0 {
			buckets = append(buckets, current)
		}
	}

	// Round-robin across sources so the first large library cannot consume the
	// entire candidate budget before later built-in sources are represented.
	jobs := make([]probeJob, 0)
	seen := make(map[IPPort]struct{})
	selectedIPs := make(map[string]struct{})
	maxLen := 0
	for _, bucket := range buckets {
		if len(bucket) > maxLen {
			maxLen = len(bucket)
		}
	}
	for index := 0; index < maxLen; index++ {
		for _, bucket := range buckets {
			if index >= len(bucket) {
				continue
			}
			job := bucket[index]
			if _, selected := selectedIPs[job.IP]; !selected {
				if config.MaxCandidates > 0 && len(selectedIPs) >= config.MaxCandidates {
					continue
				}
				selectedIPs[job.IP] = struct{}{}
			}
			appendUniqueProbeJob(&jobs, seen, job)
		}
	}
	if len(jobs) == 0 {
		if len(failures) > 0 {
			return nil, fmt.Errorf("所有内置地址库均不可用: %w", errors.Join(failures...))
		}
		return nil, errors.New("全部内置地址库没有有效 IP")
	}
	printf("全部内置地址库合并完成：%d 个唯一 IP，%d 个 IP:端口检测目标", len(selectedIPs), len(jobs))
	if len(failures) > 0 {
		printf("；%d 个来源获取失败", len(failures))
	}
	println()
	return jobs, nil
}

func updateIPLibs() error {
	var errs []error
	for _, lib := range ipLibs {
		printf("\033[90m检查 %s\033[0m\n", lib.Name)
		if err := checkIPLib(lib); err != nil {
			printf("\033[31m%s 更新失败: %v\033[0m\n", lib.Name, err)
			errs = append(errs, fmt.Errorf("%s: %w", lib.Name, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("部分 IP 库更新失败: %w", errors.Join(errs...))
	}
	println("\033[32m所有 IP 库均已检查完成\033[0m")
	return nil
}

func resetOutFileName(fileName string) {
	if config.OutputFile != "result.csv" {
		return
	}
	base := filepath.Base(fileName)
	switch strings.ToLower(base) {
	case "txt.zip":
		config.OutputFile = "result_CM.csv"
	case "ip_cfv4ipdb.txt":
		config.OutputFile = "result_Cfv4ipdb.csv"
	case "ip.txt":
		config.OutputFile = "result_Test.csv"
	default:
		name := strings.TrimSuffix(base, filepath.Ext(base))
		if _, suffix, ok := strings.Cut(name, "_"); ok {
			name = suffix
		}
		config.OutputFile = "result_" + cases.Title(language.English).String(name) + ".csv"
	}
}

func effectiveTLS(fileName string, enabled bool) bool {
	stem := strings.TrimSuffix(filepath.Base(fileName), filepath.Ext(fileName))
	parts := strings.SplitN(stem, "-", 3)
	return enabled && !(len(parts) > 1 && parts[1] == "0")
}

func uniqueProbeIPCount(jobs []probeJob) int {
	seen := make(map[string]struct{}, len(jobs))
	for _, job := range jobs {
		seen[job.IP] = struct{}{}
	}
	return len(seen)
}

func limitProbeJobsByIP(jobs []probeJob, limit int) []probeJob {
	if limit <= 0 {
		return jobs
	}
	selected := make(map[string]struct{}, limit)
	result := make([]probeJob, 0, min(len(jobs), limit))
	for _, job := range jobs {
		if _, ok := selected[job.IP]; !ok {
			if len(selected) >= limit {
				continue
			}
			selected[job.IP] = struct{}{}
		}
		result = append(result, job)
	}
	return result
}

// appendUniqueProbeJob deduplicates by endpoint, not by protocol metadata.
// A single IP:port must never be probed twice just because two sources carry
// different TLS flags for the same endpoint.
func appendUniqueProbeJob(jobs *[]probeJob, seen map[IPPort]struct{}, job probeJob) {
	if _, exists := seen[job.IPPort]; exists {
		return
	}
	seen[job.IPPort] = struct{}{}
	*jobs = append(*jobs, job)
}

func makeProbeJobs(targets []IPPort, tls bool) []probeJob {
	jobs := make([]probeJob, 0, len(targets))
	for _, target := range targets {
		jobs = append(jobs, probeJob{IPPort: target, TLS: useTLSForPort(tls, target.Port)})
	}
	return jobs
}

func isOfficialCloudflareCIDRLibrary(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	return base == "ip_cfv4_cidr.txt" || base == "ip_cfv6_cidr.txt"
}

func loadOfficialCloudflareCIDRJobs(fileName string, perPrefixLimit int) ([]probeJob, error) {
	file, err := os.Open(fileName)
	if err != nil {
		return nil, fmt.Errorf("打开 Cloudflare 官方 CIDR 文件失败: %w", err)
	}
	defer file.Close()
	targets, err := parseOfficialCloudflareCIDRWithPorts(file, defaultPorts(config), 0, perPrefixLimit)
	if err != nil {
		return nil, fmt.Errorf("解析 Cloudflare 官方 CIDR 失败: %w", err)
	}
	return makeProbeJobs(targets, config.EnableTLS), nil
}

func loadProbeJobs(fileName string, tls bool) ([]probeJob, error) {
	file, err := os.Open(fileName)
	if err != nil {
		return nil, fmt.Errorf("打开 IP 文件失败: %w", err)
	}
	defer file.Close()
	var targets []IPPort
	if isOfficialCloudflareCIDRLibrary(fileName) {
		targets, err = parseOfficialCloudflareCIDRWithPorts(file, defaultPorts(config), config.MaxCandidates, config.CIDRSamples)
	} else {
		targets, err = parseIPTargetsWithPortsLimited(file, defaultPorts(config), config.MaxCandidates)
	}
	if err != nil {
		return nil, fmt.Errorf("读取 IP 文件失败: %w", err)
	}
	return makeProbeJobs(targets, tls), nil
}

func parseASNFiles(fileInfos []task.FileInfo) ([]probeJob, error) {
	jobs := make([]probeJob, 0)
	seen := make(map[IPPort]struct{})
	selectedIPs := make(map[string]struct{})
	for _, info := range fileInfos {
		ports := defaultPorts(config)
		if info.Port >= 1 && info.Port <= 65535 {
			// ZIP entry metadata carries an explicit source port; preserve it.
			ports = []int{info.Port}
		}
		targets, err := parseIPTargetsWithPortsLimited(bytes.NewReader(info.Content), ports, 0)
		if err != nil {
			return nil, fmt.Errorf("解析 ASN IP 列表失败: %w", err)
		}
		for _, target := range targets {
			if _, selected := selectedIPs[target.IP]; !selected {
				if config.MaxCandidates > 0 && len(selectedIPs) >= config.MaxCandidates {
					continue
				}
				selectedIPs[target.IP] = struct{}{}
			}
			job := probeJob{IPPort: target, TLS: useTLSForPort(info.TLS, target.Port)}
			appendUniqueProbeJob(&jobs, seen, job)
		}
	}
	return jobs, nil
}

func containsIgnoreCase(values map[string]struct{}, value string) bool {
	_, ok := values[strings.ToUpper(strings.TrimSpace(value))]
	return ok
}

func pause() {
	if !config.Interactive {
		return
	}
	println("按回车键继续...")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func uploadResults() {
	if countQualified == 0 {
		return
	}
	reader := bufio.NewReader(os.Stdin)
	printf("\n> 优质 IP 数量：\033[32m%d\033[0m，是否上传数据？(y/n): ", countQualified)
	if strings.TrimSpace(config.Domain) != "" && strings.TrimSpace(config.Token) != "" && isAutoUploadFile(config.OutputFile) {
		inputChan := make(chan string, 1)
		go func() {
			input, _ := reader.ReadString('\n')
			inputChan <- strings.TrimSpace(input)
		}()
		select {
		case input := <-inputChan:
			if strings.EqualFold(input, "y") {
				task.DataUpdate(config.OutputFile, config.Domain, config.Token, baseLens, countQualified)
			} else {
				println("退出程序")
			}
		case <-time.After(5 * time.Second):
			task.DataUpdate(config.OutputFile, config.Domain, config.Token, baseLens, countQualified)
		}
		return
	}
	input, _ := reader.ReadString('\n')
	if !strings.EqualFold(strings.TrimSpace(input), "y") {
		println("退出程序")
		return
	}
	if strings.TrimSpace(config.Domain) == "" {
		print("请输入 Domain（网址）: ")
		value, _ := reader.ReadString('\n')
		config.Domain = strings.TrimSpace(value)
	}
	if strings.TrimSpace(config.Token) == "" {
		print("请输入 Token: ")
		value, _ := reader.ReadString('\n')
		config.Token = strings.TrimSpace(value)
	}
	if config.Domain == "" || config.Token == "" {
		println("\033[31m主机名或 Token 缺失，本次更新取消\033[0m")
		return
	}
	task.DataUpdate(config.OutputFile, config.Domain, config.Token, baseLens, countQualified)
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

// ReadProxyIPCandidates reads the currently selected IP library using the same
// parser as the scanner. It is intentionally independent from the scan run so
// users can reuse any compatible library as a ProxyIP candidate source.
func ReadProxyIPCandidates(fileName string, fallbackPort, limit int) ([]IPPort, error) {
	return readProxyIPCandidates(fileName, fallbackPort, limit)
}

// ReadProxyIPCandidatesWithDataDir reads a library using an explicit writable
// cache directory. The engine has package-level scan state, so serialize this
// short operation with Run and restore the previous configuration afterwards.
func ReadProxyIPCandidatesWithDataDir(fileName string, fallbackPort, limit int, dataDir string) ([]IPPort, error) {
	runMu.Lock()
	defer runMu.Unlock()
	previous := config
	config.DataDir = strings.TrimSpace(dataDir)
	defer func() { config = previous }()
	return readProxyIPCandidates(fileName, fallbackPort, limit)
}

func readProxyIPCandidates(fileName string, fallbackPort, limit int) ([]IPPort, error) {
	fileName = strings.TrimSpace(fileName)
	if fileName == "" {
		return nil, errors.New("未指定 IP 地址库")
	}
	if strings.EqualFold(fileName, "last") {
		fileName = strings.TrimSpace(config.File)
		if fileName == "" || strings.EqualFold(fileName, "all") {
			return nil, errors.New("没有已解析的自定义 IP 库；请先运行一次该地址库的测速")
		}
	}
	if fallbackPort < 1 || fallbackPort > 65535 {
		fallbackPort = 443
	}
	if strings.EqualFold(fileName, "all") {
		all := make([]IPPort, 0)
		for _, library := range ipLibs {
			if err := checkIPLib(library); err != nil {
				continue
			}
			remaining := 0
			if limit > 0 {
				remaining = limit - len(all)
				if remaining <= 0 {
					break
				}
			}
			items, err := readProxyIPCandidates(library.Name, fallbackPort, remaining)
			if err == nil {
				all = append(all, items...)
			}
		}
		return dedupeIPPorts(all, limit), nil
	}
	// Built-in library IDs are downloaded/refreshed through the same validated
	// cache path as the scanner when they have not been materialized yet.
	for _, library := range ipLibs {
		if strings.EqualFold(fileName, library.Name) {
			path := dataPath(library.Name)
			if info, err := os.Stat(path); err != nil || info.IsDir() || info.Size() == 0 {
				if err := checkIPLib(library); err != nil {
					return nil, err
				}
			}
			break
		}
	}
	resolved := fileName
	if !filepath.IsAbs(resolved) {
		if config.DataDir != "" {
			candidate := filepath.Join(config.DataDir, resolved)
			if _, err := os.Stat(candidate); err == nil {
				resolved = candidate
			}
		}
	}
	if info, err := os.Stat(resolved); err != nil || info.IsDir() {
		if err != nil {
			return nil, fmt.Errorf("IP 地址库尚未下载或文件不存在：%s: %w", resolved, err)
		}
		return nil, fmt.Errorf("IP 地址库路径是目录：%s", resolved)
	}

	if strings.EqualFold(filepath.Ext(resolved), ".zip") || isZipFile(resolved) {
		tmpDir := tempRootDir()
		if err := os.MkdirAll(tmpDir, 0o700); err != nil {
			return nil, err
		}
		merged, err := os.CreateTemp(tmpDir, "proxyip-library-*.txt")
		if err != nil {
			return nil, err
		}
		mergedPath := merged.Name()
		_ = merged.Close()
		defer os.Remove(mergedPath)
		infos, err := task.UnZip2txtFile(resolved, mergedPath)
		if err != nil {
			return nil, fmt.Errorf("解析 ZIP IP 库失败: %w", err)
		}
		if len(infos) > 0 {
			all := make([]IPPort, 0)
			for _, info := range infos {
				port := info.Port
				if port < 1 || port > 65535 {
					port = fallbackPort
				}
				remaining := 0
				if limit > 0 {
					remaining = limit - len(all)
					if remaining <= 0 {
						break
					}
				}
				items, parseErr := parseIPTargetsLimited(bytes.NewReader(info.Content), port, remaining)
				if parseErr != nil {
					return nil, parseErr
				}
				all = append(all, items...)
			}
			return dedupeIPPorts(all, limit), nil
		}
		file, err := os.Open(mergedPath)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		return parseIPTargetsLimited(file, fallbackPort, limit)
	}

	file, err := os.Open(resolved)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	base := strings.ToLower(filepath.Base(resolved))
	if base == "ip_cfv4_cidr.txt" || base == "ip_cfv6_cidr.txt" {
		return parseOfficialCloudflareCIDR(file, fallbackPort, limit, 4)
	}
	return parseIPTargetsLimited(file, fallbackPort, limit)
}

func dedupeIPPorts(items []IPPort, limit int) []IPPort {
	seen := make(map[IPPort]struct{}, len(items))
	out := make([]IPPort, 0, len(items))
	for _, item := range items {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}
