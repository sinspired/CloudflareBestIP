package engine

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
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
	"github.com/sinspired/CloudflareBestIP/internal/routeinfo"
	"github.com/sinspired/CloudflareBestIP/task"
)

const (
	// DefaultPremiumRouteConcurrency is the default number of IP route traces
	// allowed to run concurrently during automatic result enrichment.
	DefaultPremiumRouteConcurrency = 64
	// MaxPremiumRouteConcurrency bounds automatic and manual route trace workers.
	MaxPremiumRouteConcurrency = 256
	// DefaultIPInfoConcurrency is the default number of concurrent IP metadata lookups.
	DefaultIPInfoConcurrency = 12
	// MaxIPInfoConcurrency bounds concurrent lookups to avoid overwhelming public metadata APIs.
	MaxIPInfoConcurrency = 64
)

type Options struct {
	// DataDir is the writable application data directory. Empty keeps the CLI/desktop working-directory behavior.
	DataDir                       string
	DirectIP                      string
	File                          string
	InputFiles                    []string
	InputSources                  []string
	OutputFile                    string
	DefaultPort                   int
	DefaultPorts                  []int
	CustomHTTPSPorts              []int
	MaxThreads                    int
	SpeedTestThreads              int
	PremiumRouteConcurrency       int
	IPInfoConcurrency             int
	SpeedLimit                    float64
	SpeedTestURL                  string
	SNIDomain                     string
	HTTPHost                      string
	ProbePath                     string
	TCPAttempts                   int
	SpeedTestRounds               int
	EnableTLS                     bool
	MultipleNum                   float64
	TCPLimit                      int
	HTTPLimit                     int
	LossLimit                     float64
	CIDRSamples                   int
	MaxCandidates                 int
	UseIPv6                       bool
	Countries                     string
	ExcludedCountries             string
	DownloadIPLib                 bool
	Domain                        string
	Token                         string
	RequestNum                    int
	DownloadTestAll               bool
	IPInfoAPIKey                  string
	IPInfoAPIKeyProxyCheck        string
	IPInfoAPIKeyIPLocate          string
	IPInfoAPIKeyIPData            string
	CheckGPT                      bool
	Interactive                   bool
	PromptSpeedTestCompensation   bool
	SkipNetworkCheck              bool
	PremiumRouteTraceEnabled      bool
	DeferPremiumRouteUntilProxyIP bool
}

// dataPath routes generated libraries, caches, temporary files, and scan
// results into stable subdirectories under the application data directory.
// Explicit absolute/custom input paths are intentionally left untouched.
func dataPath(name string) string {
	return dataPathUnder(config.DataDir, name)
}

func dataPathUnder(dataDir, name string) string {
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(name) == "" || filepath.IsAbs(name) {
		return name
	}
	clean := filepath.Clean(name)
	if clean == "." || clean == string(filepath.Separator) {
		return filepath.Join(dataDir, clean)
	}
	// Keep explicit parent-relative paths untouched; never let a logical data
	// filename escape the application data root through filepath.Join.
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return name
	}
	lower := strings.ToLower(clean)
	sep := string(filepath.Separator)
	if strings.HasPrefix(lower, "source-cache"+sep) {
		return filepath.Join(dataDir, "cache", "sources", strings.TrimPrefix(clean, "source-cache"+sep))
	}
	if strings.Contains(clean, sep) {
		return filepath.Join(dataDir, clean)
	}
	base := filepath.Base(clean)
	ext := strings.ToLower(filepath.Ext(base))
	switch {
	case strings.EqualFold(base, "locations.json"):
		return filepath.Join(dataDir, "cache", base)
	case strings.HasPrefix(strings.ToLower(base), "ip_") && (ext == ".txt" || ext == ".csv" || ext == ".zip" || ext == ".list" || ext == ".dat" || strings.HasSuffix(strings.ToLower(base), ".cache-revision") || strings.HasSuffix(strings.ToLower(base), ".evidence.json")):
		return filepath.Join(dataDir, "ip-lists", base)
	case strings.EqualFold(base, "txt.zip"), strings.EqualFold(base, "cm.txt"):
		return filepath.Join(dataDir, "ip-lists", base)
	case (strings.HasPrefix(strings.ToLower(base), "result_") || strings.EqualFold(base, "result.csv")) && ext == ".csv":
		folder := "cdn"
		lowerBase := strings.ToLower(base)
		switch {
		case strings.Contains(lowerBase, "unqualified"):
			folder = "unqualified"
		case strings.Contains(lowerBase, "proxyip"):
			folder = "proxyip"
		case strings.Contains(lowerBase, "mihomo"):
			folder = "mihomo"
		}
		return filepath.Join(dataDir, "results", folder, base)
	default:
		return filepath.Join(dataDir, clean)
	}
}

// EnsureDataLayout creates the public application data folders before an
// engine or ProxyIP-library operation writes any files.
func EnsureDataLayout(dataDir string) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	for _, folder := range []string{
		"ip-lists", "cache/sources", "results/cdn", "results/unqualified",
		"results/proxyip", "results/mihomo", "results/exports", "tmp",
	} {
		if err := os.MkdirAll(filepath.Join(dataDir, folder), 0o700); err != nil {
			return fmt.Errorf("创建数据目录 %s 失败: %w", folder, err)
		}
	}
	return nil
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
		File: cidrBlindScanBundleID, OutputFile: "result.csv", DefaultPort: 443,
		MaxThreads: 1000, SpeedTestThreads: 10, PremiumRouteConcurrency: DefaultPremiumRouteConcurrency, IPInfoConcurrency: DefaultIPInfoConcurrency, SpeedLimit: 1,
		SpeedTestURL: "speed.cloudflare.com/__down?bytes=200000000", EnableTLS: true,
		// Two TCP preflight samples are enough to avoid one-off connection
		// failures while keeping the stricter TLS/HTTP Cloudflare response check
		// as the actual availability gate. More samples are still configurable.
		TCPAttempts: 2, SpeedTestRounds: 1,
		MultipleNum: 1, TCPLimit: 2000, HTTPLimit: 9999, LossLimit: 0.5,
		CIDRSamples: 64, MaxCandidates: 5000, RequestNum: 100, UseIPv6: true,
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
	IP                            string                          `json:"ip"`
	Port                          int                             `json:"port"`
	TLS                           bool                            `json:"tls"`
	DataCenter                    string                          `json:"dataCenter"`
	Region                        string                          `json:"region"`
	Country                       string                          `json:"country"`
	City                          string                          `json:"city"`
	LatencyMS                     int64                           `json:"latencyMs"`
	TCPLatencyMS                  int64                           `json:"tcpLatencyMs"`
	DownloadSpeed                 float64                         `json:"downloadSpeed"`
	ISPType                       string                          `json:"ispType,omitempty"`
	ISPOrg                        string                          `json:"ispOrg,omitempty"`
	ISPASN                        string                          `json:"ispAsn,omitempty"`
	ISPLine                       string                          `json:"ispLine,omitempty"`
	ISPSource                     string                          `json:"ispSource,omitempty"`
	IPNative                      bool                            `json:"ipNative"`
	IPNativeKnown                 bool                            `json:"ipNativeKnown"`
	CloudflareIPKnown             bool                            `json:"cloudflareIPKnown"`
	CloudflareOfficial            bool                            `json:"cloudflareOfficial"`
	SpeedTested                   bool                            `json:"speedTested"`
	SpeedPartial                  bool                            `json:"speedPartial"`
	SpeedError                    string                          `json:"speedError,omitempty"`
	RouteTraceStatus              string                          `json:"routeTraceStatus,omitempty"`
	RouteTraceError               string                          `json:"routeTraceError,omitempty"`
	RoutePathASNs                 []string                        `json:"routePathAsns,omitempty"`
	RouteMatchedASNs              []string                        `json:"routeMatchedAsns,omitempty"`
	RouteTraceHops                int                             `json:"routeTraceHops,omitempty"`
	RouteTraceReached             bool                            `json:"routeTraceReached,omitempty"`
	PremiumRouteASNDataReady      bool                            `json:"premiumRouteASNDataReady"`
	RouteTargetHit                bool                            `json:"routeTargetHit"`
	PremiumRouteEvidenceLevel     string                          `json:"premiumRouteEvidenceLevel,omitempty"`
	PremiumRouteVerification      string                          `json:"premiumRouteVerification,omitempty"`
	PremiumRoutePosition          string                          `json:"premiumRoutePosition,omitempty"`
	PremiumRouteDestinationTTL    int                             `json:"premiumRouteDestinationTtl,omitempty"`
	PremiumRouteMatchedTTLCount   int                             `json:"premiumRouteMatchedTTLCount,omitempty"`
	PremiumRouteMatchedResponders int                             `json:"premiumRouteMatchedResponders,omitempty"`
	PremiumRouteRIPEConfirmedTTLs int                             `json:"premiumRouteRipeConfirmedTtls,omitempty"`
	PremiumRouteSegments          []routeinfo.PremiumRouteSegment `json:"premiumRouteSegments,omitempty"`
	PremiumRouteHopDetails        []routeinfo.PremiumRouteHop     `json:"premiumRouteHopDetails,omitempty"`
	PremiumRouteMaxHops           int                             `json:"premiumRouteMaxHops,omitempty"`
	Qualified                     bool                            `json:"qualified"`
}

// usesDefaultCloudflareTraceProbe reports whether CDN scan results can be
// reused as ProxyIP Trace evidence. A custom SNI changes the HTTP target and
// therefore cannot stand in for a Cloudflare Trace result.
func usesDefaultCloudflareTraceProbe(options Options) bool {
	return options.EnableTLS && strings.TrimSpace(options.SNIDomain) == ""
}

type Summary struct {
	Stopped                bool     `json:"stopped"`
	Total                  int      `json:"total"`
	Alive                  int      `json:"alive"`
	Qualified              int      `json:"qualified"`
	SpeedTestEnabled       bool     `json:"speedTestEnabled"`
	ProxyIPTraceCompatible bool     `json:"proxyIPTraceCompatible,omitempty"`
	OutputFile             string   `json:"outputFile"`
	ElapsedSeconds         float64  `json:"elapsedSeconds"`
	Results                []Result `json:"results"`
}

var (
	config                   Options
	output                   io.Writer = os.Stdout
	progressHandler          func(Progress)
	runCtx                   context.Context
	completedQualified       []speedTestResult
	completedSpeedResults    []speedTestResult
	candidateASNByIP         map[string]candidateASNInfo
	candidateASNPrefixIndex  map[netip.Prefix]candidateASNInfo
	asnPrefixCacheMu         sync.RWMutex
	outputCreated            bool
	unqualifiedOutputCreated bool
	totalCandidates          int
)

var ErrPreProbeDeclined = errors.New("pre-probe confirmation declined")

// Run executes a scan without a UI pre-probe gate. CLI callers keep this
// behavior; GUI callers can use RunWithPreProbeGate to pause after all source
// files and optional route evidence have been prepared, but before probing.
func Run(ctx context.Context, opts Options, writer io.Writer, onProgress func(Progress)) (Summary, error) {
	return RunWithPreProbeGate(ctx, opts, writer, onProgress, nil)
}

// RunWithPreProbeGate prepares and loads all selected scan inputs first, then
// invokes gate immediately before the first candidate network probe. A gate
// may return ErrPreProbeDeclined to end the scan without probing candidates.
func RunWithPreProbeGate(ctx context.Context, opts Options, writer io.Writer, onProgress func(Progress), gate func(context.Context) error) (Summary, error) {
	runMu.Lock()
	defer runMu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	config = opts
	if config.IPInfoConcurrency <= 0 {
		config.IPInfoConcurrency = DefaultIPInfoConcurrency
	}
	if config.IPInfoConcurrency > MaxIPInfoConcurrency {
		config.IPInfoConcurrency = MaxIPInfoConcurrency
	}
	if config.DataDir != "" {
		absDataDir, err := filepath.Abs(config.DataDir)
		if err != nil {
			return Summary{}, fmt.Errorf("解析应用数据目录失败: %w", err)
		}
		config.DataDir = absDataDir
		if err := os.MkdirAll(config.DataDir, 0o700); err != nil {
			return Summary{}, fmt.Errorf("创建应用数据目录失败: %w", err)
		}
		if err := EnsureDataLayout(config.DataDir); err != nil {
			return Summary{}, err
		}
	}
	if config.File == "" {
		config.File = cidrBlindScanBundleID
	}
	// The old cross-category "all" option could expand to every CDN source.
	// Keep legacy settings safe by migrating it to the official IPv4 + IPv6
	// blind-scan bundle; other sources are selected explicitly by category.
	if strings.EqualFold(strings.TrimSpace(config.File), "all") || strings.EqualFold(strings.TrimSpace(config.File), carrierCIDRBundleID) {
		config.File = cidrBlindScanBundleID
	}
	if strings.TrimSpace(config.DirectIP) == "" && len(config.InputFiles) == 0 && len(config.InputSources) == 0 && len(ipLibraryBundleMembers(config.File)) > 0 {
		config.InputFiles = []string{config.File}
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
	candidateASNByIP = make(map[string]candidateASNInfo)
	candidateASNPrefixIndex = make(map[netip.Prefix]candidateASNInfo)
	completedQualified = nil
	completedSpeedResults = nil
	outputCreated = false
	unqualifiedOutputCreated = false
	emitProgress(Progress{Phase: "prepare", Message: "正在准备测速任务"})
	err := run(gate)
	stopped := errors.Is(err, context.Canceled) || errors.Is(err, ErrPreProbeDeclined)
	outputFile := ""
	if outputCreated {
		outputFile = config.OutputFile
	} else if unqualifiedOutputCreated {
		outputFile = dataPath("result_Unqualified.csv")
	}
	summary := Summary{
		Stopped: stopped, Total: totalCandidates, Alive: countAlive, Qualified: len(completedQualified),
		SpeedTestEnabled:       config.SpeedTestThreads > 0,
		ProxyIPTraceCompatible: usesDefaultCloudflareTraceProbe(config),
		OutputFile:             outputFile, ElapsedSeconds: time.Since(startTime).Seconds(),
	}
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
		if strings.TrimSpace(r.routeTraceStatus) == "" {
			r.routeTraceStatus = "未探测"
		}
		result := Result{
			IP: r.ip, Port: r.port, TLS: r.tls, DataCenter: r.dataCenter,
			Region: r.region, Country: r.country, City: r.city,
			LatencyMS: r.latency.Milliseconds(), TCPLatencyMS: r.tcpDuration.Milliseconds(),
			SpeedTested: config.SpeedTestThreads > 0 && tested, RouteTraceStatus: r.routeTraceStatus, RouteTraceError: r.routeTraceError,
			RoutePathASNs:    append([]string(nil), r.routePathASNs...),
			RouteMatchedASNs: append([]string(nil), r.routeMatchedASNs...),
			RouteTraceHops:   r.routeTraceHops, RouteTraceReached: r.routeTraceReached,
			PremiumRouteASNDataReady:      r.premiumRouteASNDataReady,
			RouteTargetHit:                r.routeTargetHit,
			PremiumRouteEvidenceLevel:     r.premiumRouteEvidenceLevel,
			PremiumRouteVerification:      r.premiumRouteVerification,
			PremiumRoutePosition:          r.premiumRoutePosition,
			PremiumRouteDestinationTTL:    r.premiumRouteDestinationTTL,
			PremiumRouteMatchedTTLCount:   r.premiumRouteMatchedTTLCount,
			PremiumRouteMatchedResponders: r.premiumRouteMatchedResponders,
			PremiumRouteRIPEConfirmedTTLs: r.premiumRouteRIPEConfirmedTTLs,
			PremiumRouteSegments:          append([]routeinfo.PremiumRouteSegment(nil), r.premiumRouteSegments...),
			PremiumRouteHopDetails:        append([]routeinfo.PremiumRouteHop(nil), r.premiumRouteHopDetails...),
			PremiumRouteMaxHops:           r.premiumRouteMaxHops,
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
		providerInfo := candidateASNByIP[r.ip]
		bgpInfo, _ := matchCandidateASNPrefix(r.ip)
		currentInfo := candidateASNInfo{ASN: result.ISPASN, Org: result.ISPOrg, Source: result.ISPSource}
		if reconciled, ok, conflict := reconcileCandidateASN(currentInfo, providerInfo, bgpInfo); conflict {
			result.ISPASN = ""
			result.ISPOrg = reconciled.Org
			result.ISPSource = reconciled.Source
		} else if ok {
			result.ISPASN = reconciled.ASN
			if strings.TrimSpace(result.ISPOrg) == "" {
				result.ISPOrg = reconciled.Org
			}
			result.ISPSource = reconciled.Source
		}
		result.ISPLine = featureLineForASN(result.ISPASN)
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
		if a.RouteTargetHit != b.RouteTargetHit {
			return a.RouteTargetHit
		}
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

var (
	runMu    sync.Mutex
	outputMu sync.Mutex
)

func printf(format string, args ...any) {
	outputMu.Lock()
	defer outputMu.Unlock()
	_, _ = fmt.Fprintf(output, format, args...)
}
func print(args ...any) {
	outputMu.Lock()
	defer outputMu.Unlock()
	_, _ = fmt.Fprint(output, args...)
}
func println(args ...any) {
	outputMu.Lock()
	defer outputMu.Unlock()
	_, _ = fmt.Fprintln(output, args...)
}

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
		{Name: "txt.zip", Label: "CMliu 中转 IP 总包", Description: "按端口和地区分类的 ZIP 候选库；每日更新。", Format: "ZIP", Category: "community-cdn", Tags: []string{"CMliu", "中转", "社区"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "CMliu", URLs: []string{"https://zip.cm.edu.kg/"}, MaxAge: 12 * time.Hour},
		{Name: "cm.txt", Label: "CMliu 全部 IP 列表", Description: "CMliu 中转 IP 汇总 TXT，包含端口标记。", Format: "TXT", Category: "community-cdn", Tags: []string{"CMliu", "中转", "社区"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "CMliu", URLs: []string{"https://zip.cm.edu.kg/all.txt"}, MaxAge: 12 * time.Hour},

		{Name: "ip_ProxyIPDB.txt", Label: "IPDB · Proxy IP", Description: "Mingyu IPDB 库，ProxyIP候选池。", Format: "TXT", Category: "proxyip-community", Tags: []string{"IPDB", "ProxyIP"}, Modes: []string{"proxyip", "mihomo"}, Provider: "IPDB", URLs: []string{
			"https://ipdb.api.030101.xyz/?type=proxy&down=true",
			"https://raw.githubusercontent.com/ymyuuu/IPDB/main/proxy.txt",
		}, MaxAge: 30 * time.Minute},
		{Name: "ip_BestProxy.txt", Label: "IPDB · Best Proxy", Description: "Mingyu IPDB 库，最佳 ProxyIP。", Format: "TXT", Category: "proxyip-community", Tags: []string{"IPDB", "BestProxy"}, Modes: []string{"proxyip", "mihomo"}, Provider: "IPDB", URLs: []string{
			"https://ipdb.api.030101.xyz/?type=bestproxy&down=true",
			"https://raw.githubusercontent.com/ymyuuu/IPDB/main/bestproxy.txt",
		}, MaxAge: time.Hour},
		{Name: "ip_BestCF.txt", Label: "IPDB · Best CF", Description: "Mingyu IPDB 库，Cloudflare 优选 IP。", Format: "TXT", Category: "community-cdn", Tags: []string{"IPDB", "BestCF", "Cloudflare"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "IPDB", URLs: []string{
			"https://ipdb.api.030101.xyz/?type=bestcf&down=true",
			"https://raw.githubusercontent.com/ymyuuu/IPDB/main/bestcf.txt",
		}, MaxAge: time.Hour},
		{Name: "ip_HubbyleiBestCF.txt", Label: "Hubbylei 优选", Description: "Hubbylei 维护的 Cloudflare 优选 IP 清单；纯 IP 候选，使用默认端口或在高级参数设置端口。", Format: "TXT", Category: "community-cdn", Tags: []string{"Hubbylei", "BestCF", "Cloudflare", "社区优选"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "hubbylei/bestcf", SourceURL: "https://github.com/hubbylei/bestcf", URLs: []string{"https://raw.githubusercontent.com/hubbylei/bestcf/main/bestcf.txt"}, MaxAge: time.Hour},
		{Name: "ip_AhangBestCF.txt", Label: "Ahang 优选", Description: "Ahang39 发布的 Cloudflare 优选列表。", Format: "IP:端口 / TXT", Category: "community-cdn", Tags: []string{"Ahang39", "Cloudflare", "社区优选", "测速注释"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "ahang39/router", SourceURL: "https://github.com/ahang39/router", URLs: []string{"https://raw.githubusercontent.com/ahang39/router/main/all.txt"}, MaxAge: 12 * time.Hour},
		{Name: "ip_CFv4IPDB.txt", Label: "IPDB · Cloudflare IPv4", Description: "Mingyu IPDB 库，Cloudflare IPv4 地址候选列表。", Format: "TXT", Category: "community-cdn", Tags: []string{"IPDB", "IPv4", "Cloudflare"}, Modes: []string{"cdn"}, Provider: "IPDB", URLs: []string{
			"https://ipdb.api.030101.xyz/?type=cfv4&down=true",
		}, MaxAge: 30 * time.Minute},
		{Name: "ip_CFv6IPDB.txt", Label: "IPDB · Cloudflare IPv6", Description: "Mingyu IPDB 库，Cloudflare IPv6 地址候选列表。", Format: "TXT", Category: "community-cdn", Tags: []string{"IPDB", "IPv6", "Cloudflare"}, Modes: []string{"cdn"}, Provider: "IPDB", URLs: []string{
			"https://ipdb.api.030101.xyz/?type=cfv6&down=true",
		}, MaxAge: 30 * time.Minute},
		{Name: "ip_CFV4_CIDR.txt", Label: "Cloudflare 官方 IPv4 网段", Description: "Cloudflare 官方 IPv4 地址段，按设置抽样。", Format: "CIDR", Category: "official-cidr", Tags: []string{"Cloudflare 官方", "IPv4", "CIDR", "盲扫"}, Modes: []string{"cdn"}, Provider: "Cloudflare", SourceURL: "https://www.cloudflare.com/ips-v4", URLs: []string{"https://www.cloudflare.com/ips-v4"}, MaxAge: 7 * 24 * time.Hour},
		{Name: "ip_CFV6_CIDR.txt", Label: "Cloudflare 官方 IPv6 网段", Description: "Cloudflare 官方 IPv6 地址段，按设置抽样。", Format: "CIDR", Category: "official-cidr", Tags: []string{"Cloudflare 官方", "IPv6", "CIDR", "盲扫"}, Modes: []string{"cdn"}, Provider: "Cloudflare", SourceURL: "https://www.cloudflare.com/ips-v6", URLs: []string{"https://www.cloudflare.com/ips-v6"}, MaxAge: 7 * 24 * time.Hour},

		{Name: "ip_AS58807_CMIN2_CIDR.txt", Label: "CMIN2 网段", Description: "移动国际 CMIN2（AS58807）网络，按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"CMIN2", "移动", "AS58807", "BGP", "CIDR", "盲扫", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "China Mobile International", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS58807&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS58807", IPVerseASN: "AS58807", EnsureBGPASN: "AS58807", CacheRevision: "bgp-origin-v2"},
		{Name: "ip_AS58453_CMI_CIDR.txt", Label: "CMI 网段", Description: "移动国际 CMI（AS58453）网络，按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"CMI", "移动国际", "AS58453", "BGP", "CIDR", "盲扫", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "China Mobile International", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS58453&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS58453", IPVerseASN: "AS58453", EnsureBGPASN: "AS58453", CacheRevision: "bgp-origin-v2"},
		{Name: "ip_AS4809_CN2_CIDR.txt", Label: "CN2 网段", Description: "中国电信 CN2（AS4809）网络，按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"CN2", "电信", "AS4809", "BGP", "CIDR", "盲扫", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "China Telecom CN2", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS4809&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS4809", IPVerseASN: "AS4809", EnsureBGPASN: "AS4809", CacheRevision: "bgp-origin-v2"},
		{Name: "ip_AS9929_9929_CIDR.txt", Label: "联通 9929 网段", Description: "中国联通 CUII（AS9929）网络，按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"9929", "CUII", "联通", "AS9929", "BGP", "CIDR", "盲扫", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "China Unicom CUII", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS9929&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS9929", IPVerseASN: "AS9929", EnsureBGPASN: "AS9929", CacheRevision: "bgp-origin-v2"},
		{Name: "ip_AS10099_CUG_CIDR.txt", Label: "联通 10099 网段", Description: "中国联通 CUG（AS10099）网络，按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"10099", "CUG", "联通国际", "AS10099", "BGP", "CIDR", "盲扫", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "China Unicom Global", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS10099&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS10099", IPVerseASN: "AS10099", EnsureBGPASN: "AS10099", CacheRevision: "bgp-origin-v2"},
		{Name: "ip_AS23764_CTGNet_CIDR.txt", Label: "CTGNet 网段", Description: "AS23764（China Telecom Global）公告前缀；仅作为电信国际承载的辅助路由标记，不等同于 CN2 或特定商业等级。", Format: "CIDR", Category: "line-cidr", Tags: []string{"CTGNet", "China Telecom Global", "AS23764", "BGP", "CIDR"}, Modes: []string{"route"}, Provider: "China Telecom Global", SourceURL: "https://www.chinatelecomglobal.com/", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS23764&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS23764", IPVerseASN: "AS23764", EnsureBGPASN: "AS23764", CacheRevision: "bgp-origin-v2"},
		{Name: "ip_AS906_DMIT_CIDR.txt", Label: "DMIT · AS906", Description: "DMIT（AS906）托管网络，按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"DMIT", "AS906", "VPS", "机房", "BGP", "CIDR", "盲扫", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "DMIT", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS906&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS906", IPVerseASN: "AS906"},
		{Name: "ip_AS25820_IT7_CIDR.txt", Label: "搬瓦工 / IT7 · AS25820", Description: "搬瓦工相关 IT7 网络（AS25820），按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"IT7", "搬瓦工", "BandwagonHost", "AS25820", "VPS", "机房", "BGP", "CIDR", "盲扫", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "IT7 Networks", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS25820&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS25820", IPVerseASN: "AS25820"},
		{Name: "ip_AS4229_Zenlayer_CIDR.txt", Label: "Zenlayer · AS4229", Description: "Zenlayer（AS4229）多地区内容网络，按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"Zenlayer", "AS4229", "Premium Content", "VPS", "机房", "BGP", "CIDR", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "Zenlayer", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS4229&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS4229", IPVerseASN: "AS4229"},
		{Name: "ip_AS20473_Vultr_CIDR.txt", Label: "Vultr · AS20473", Description: "Vultr（AS20473）云主机网络，按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"Vultr", "AS20473", "VPS", "机房", "BGP", "CIDR", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "The Constant Company / Vultr", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS20473&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS20473", IPVerseASN: "AS20473"},
		{Name: "ip_AS16276_OVH_CIDR.txt", Label: "OVHcloud · AS16276", Description: "OVHcloud（AS16276）多地区托管网络，按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"OVH", "OVHcloud", "AS16276", "VPS", "机房", "BGP", "CIDR", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "OVH SAS", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS16276&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS16276", IPVerseASN: "AS16276"},
		{Name: "ip_AS24940_Hetzner_CIDR.txt", Label: "Hetzner · AS24940", Description: "Hetzner（AS24940）欧洲托管网络，按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"Hetzner", "AS24940", "VPS", "机房", "BGP", "CIDR", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "Hetzner Online GmbH", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS24940&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS24940", IPVerseASN: "AS24940"},
		{Name: "ip_AS14061_DigitalOcean_CIDR.txt", Label: "DigitalOcean · AS14061", Description: "DigitalOcean（AS14061）多地区云主机网络，按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"DigitalOcean", "AS14061", "VPS", "机房", "BGP", "CIDR", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "DigitalOcean, LLC", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS14061&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS14061", IPVerseASN: "AS14061"},
		{Name: "ip_AS63473_HostHatch_CIDR.txt", Label: "HostHatch · AS63473", Description: "HostHatch（AS63473）托管网络，按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"HostHatch", "AS63473", "VPS", "机房", "BGP", "CIDR", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "HostHatch, LLC", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS63473&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS63473", IPVerseASN: "AS63473"},
		{Name: "ip_AS4812_CN2_CIDR.txt", Label: "上海电信网段", Description: "中国电信上海网络（AS4812），按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"电信", "上海电信", "AS4812", "BGP", "CIDR", "盲扫", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "China Telecom Shanghai", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS4812&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS4812", IPVerseASN: "AS4812"},
		{Name: "ip_AS4134_163_CIDR.txt", Label: "电信 163 骨干网", Description: "中国电信 163 骨干网络（AS4134），按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"电信", "163", "AS4134", "骨干网", "BGP", "CIDR", "盲扫", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "China Telecom", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS4134&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS4134", IPVerseASN: "AS4134", EnsureBGPASN: "AS4134", CacheRevision: "bgp-origin-v2"},
		{Name: "ip_AS4837_Unicom169_CIDR.txt", Label: "联通 169 骨干网", Description: "中国联通 169 骨干网络（AS4837），按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"联通", "169", "AS4837", "骨干网", "BGP", "CIDR", "盲扫", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "China Unicom", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS4837&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS4837", IPVerseASN: "AS4837", EnsureBGPASN: "AS4837", CacheRevision: "bgp-origin-v2"},
		{Name: "ip_AS9808_MobileBackbone_CIDR.txt", Label: "移动骨干网", Description: "中国移动骨干网络（AS9808），按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"移动", "AS9808", "骨干网", "BGP", "CIDR", "盲扫", "IPVerse"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "China Mobile", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS9808&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS9808", IPVerseASN: "AS9808"},
		{Name: "ip_AS4538_CERNET_CIDR.txt", Label: "教育网 CERNET", Description: "中国教育网 CERNET（AS4538），按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"教育网", "CERNET", "AS4538", "BGP", "CIDR", "盲扫"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "CERNET", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS4538&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS4538", IPVerseASN: "AS4538", EnsureBGPASN: "AS4538", CacheRevision: "bgp-origin-v2"},
		{Name: "ip_AS7497_CSTNET_CIDR.txt", Label: "科技网 CSTNET", Description: "中国科技网 CSTNET（AS7497），按设置抽样。", Format: "CIDR", Category: "line-cidr", Tags: []string{"科技网", "CSTNET", "AS7497", "BGP", "CIDR", "盲扫"}, Modes: []string{"cdn"}, ProxyIPExcludeFromDefault: true, Provider: "CSTNET", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS7497&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS7497", IPVerseASN: "AS7497", EnsureBGPASN: "AS7497", CacheRevision: "bgp-origin-v2"},
		{Name: "ip_AS23910_CERNET2_CIDR.txt", Label: "教育网 CERNET2 · AS23910", Description: "AS23910 中国教育和科研计算机网二期公告前缀；用于 traceroute 普通出口识别，不代表精品线路。", Format: "CIDR", Category: "line-cidr", Tags: []string{"教育网", "CERNET2", "AS23910", "BGP", "CIDR"}, Modes: []string{"route"}, Provider: "CERNET2", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS23910&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS23910", IPVerseASN: "AS23910", EnsureBGPASN: "AS23910", CacheRevision: "bgp-origin-v2"},
		{Name: "ip_AS23911_CERNET2_CIDR.txt", Label: "教育网 CERNET2 · AS23911", Description: "AS23911 中国教育和科研计算机网二期公告前缀；用于 traceroute 普通出口识别，不代表精品线路。", Format: "CIDR", Category: "line-cidr", Tags: []string{"教育网", "CERNET2", "AS23911", "BGP", "CIDR"}, Modes: []string{"route"}, Provider: "CERNET2", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS23911&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS23911", IPVerseASN: "AS23911", EnsureBGPASN: "AS23911", CacheRevision: "bgp-origin-v2"},
		{Name: "ip_AS24348_CERNET2_CIDR.txt", Label: "教育网 CERNET2 · AS24348", Description: "AS24348 中国教育和科研计算机网二期公告前缀；用于 traceroute 普通出口识别，不代表精品线路。", Format: "CIDR", Category: "line-cidr", Tags: []string{"教育网", "CERNET2", "AS24348", "BGP", "CIDR"}, Modes: []string{"route"}, Provider: "CERNET2", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS24348&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS24348", IPVerseASN: "AS24348", EnsureBGPASN: "AS24348", CacheRevision: "bgp-origin-v2"},
		{Name: "ip_AS7641_CBNET_CIDR.txt", Label: "中国广电 CBNET · AS7641", Description: "AS7641 中国广电网络公告前缀；用于 traceroute 普通出口识别，不代表精品线路。", Format: "CIDR", Category: "line-cidr", Tags: []string{"广电", "CBNET", "AS7641", "BGP", "CIDR"}, Modes: []string{"route"}, Provider: "中国广电 / CBNET", SourceURL: "https://github.com/ipverse/as-ip-blocks", URLs: []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS7641&min_peers_seeing=1"}, MaxAge: 24 * time.Hour, BGPASN: "AS7641", IPVerseASN: "AS7641", EnsureBGPASN: "AS7641", CacheRevision: "bgp-origin-v2"},

		{Name: "ip_SVIPBest.txt", Label: "SVIP · 陕西移动优选", Description: "SVIP-S 社区按中国陕西移动网络测速筛选。", Format: "TXT", Category: "tri-network-cdn", Tags: []string{"SVIP-S", "移动", "高速"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "SVIP-S", Region: "中国陕西移动测试环境", URLs: []string{"https://ips.gaoji.uk/best_ips.txt"}, MaxAge: 12 * time.Hour},
		{Name: "ip_SVIPFull.txt", Label: "SVIP · 陕西移动全量", Description: "SVIP-S 社区各地区延迟候选；测试环境为陕西移动。", Format: "TXT", Category: "tri-network-cdn", Tags: []string{"SVIP-S", "移动", "全量候选"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "SVIP-S", Region: "中国陕西移动测试环境", URLs: []string{"https://ips.gaoji.uk/full_ips.txt"}, MaxAge: 12 * time.Hour},
		{Name: "ip_WeTestBest.txt", Label: "WeTest · 三网实测", Description: "WeTest 微测网按电信、联通、移动分组的 Cloudflare 官方 IPv4 优选结果。", Format: "TXT", Category: "tri-network-cdn", Tags: []string{"WeTest", "微测网", "电信", "联通", "移动", "Cloudflare 官方", "三网实测"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "WeTest.vip（BestCF TXT 镜像）", SourceURL: "https://www.wetest.vip/page/cloudflare/address_v4.html", URLs: []string{"https://bestcf.pages.dev/wetest/ipv4.txt"}, MaxAge: 30 * time.Minute},
		{Name: "ip_UOUINBest.txt", Label: "UOUIN 麒麟 · 三网实测", Description: "UOUIN 麒麟优选按电信、联通、移动和多线分组的 Cloudflare 官方 IPv4 候选，包含上游延迟与速度标签；BestCF 提供公开 TXT 镜像。", Format: "TXT", Category: "tri-network-cdn", Tags: []string{"UOUIN", "麒麟优选", "电信", "联通", "移动", "Cloudflare 官方", "三网实测"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "UOUIN（BestCF TXT 镜像）", SourceURL: "https://api.uouin.com/cloudflare.html", URLs: []string{"https://bestcf.pages.dev/uouin/all.txt"}, MaxAge: 30 * time.Minute},
		{Name: "ip_LancelotTop100.txt", Label: "Lancelot · 电信 Top 100", Description: "IPv4 电信线路独立扫描列表。", Format: "TXT", Category: "tri-network-cdn", Tags: []string{"Lancelot", "电信", "Top 100"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "LancelotRar", Region: "中国电信测试环境", URLs: []string{"https://raw.githubusercontent.com/LancelotRar/best-cf-ips/main/best-cf-ip-scanned-top100.txt"}, MaxAge: 12 * time.Hour},
		{Name: "ip_CleanIP.txt", Label: "CleanIP · 三网测速候选", Description: "CleanIP 聚合的电信、联通、移动及全网候选；同一缓存同时用于 CDN 与 ProxyIP / Mihomo 候选。", Format: "TXT", Category: "tri-network-cdn", Tags: []string{"CleanIP", "电信", "联通", "移动", "三网", "ProxyIP"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "CleanIP", SourceURL: "https://cleanip.io/cf-best-ip", URLs: []string{"https://cleanip.io/api/cf-best-ip?format=txt"}, MaxAge: time.Hour},
		{Name: "ip_TG-CFBest.txt", Label: "OTC 优选", Description: "汇总 OTC / DanFeng 频道的 Cloudflare 访问优选节点；上游已剔除 Cloudflare 自身入口，可能包含第三方 VPS / WARP 出站。", Format: "TXT", Category: "community-cdn", Tags: []string{"OTC", "DanFeng", "Telegram", "社区优选", "VPS", "WARP"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/cf_ips.txt"}, MaxAge: 6 * time.Hour},
		{Name: "ip_TG-ProxyIP.txt", Label: "OTC ProxyIP", Description: "汇总 OTC / DanFeng 频道的 ProxyIP 候选，含存活/缓冲节点。", Format: "TXT", Category: "proxyip-community", Tags: []string{"OTC", "DanFeng", "Telegram", "ProxyIP", "ASN"}, Modes: []string{"proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip.txt"}, MaxAge: 6 * time.Hour},
		{Name: "ip_TG-ProxyIP-Exit-CMIN2.txt", Label: "OTC ProxyIP · CMIN2 出口", Description: "AS58807；目标候选使用 ip:port，按出口 ASN 分组。", Format: "IP:端口", Category: "proxyip-community", Tags: []string{"OTC", "DanFeng", "ProxyIP", "出口 ASN", "CMIN2", "AS58807", "移动"}, Modes: []string{"proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip.csv"}, MaxAge: 6 * time.Hour, ProxyIPExitASN: "AS58807"},
		{Name: "ip_TG-ProxyIP-Exit-CMI.txt", Label: "OTC ProxyIP · CMI 出口", Description: "AS58453；CMI 与 CMIN2 分开显示，候选按出口 ASN 归类。", Format: "IP:端口", Category: "proxyip-community", Tags: []string{"OTC", "DanFeng", "ProxyIP", "出口 ASN", "CMI", "AS58453", "移动国际"}, Modes: []string{"proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip.csv"}, MaxAge: 6 * time.Hour, ProxyIPExitASN: "AS58453"},
		{Name: "ip_TG-ProxyIP-Exit-CN2.txt", Label: "OTC ProxyIP · CN2 出口", Description: "AS4809", Format: "IP:端口", Category: "proxyip-community", Tags: []string{"OTC", "DanFeng", "ProxyIP", "出口 ASN", "CN2", "AS4809", "电信"}, Modes: []string{"proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip.csv"}, MaxAge: 6 * time.Hour, ProxyIPExitASN: "AS4809"},
		{Name: "ip_TG-ProxyIP-Exit-9929.txt", Label: "OTC ProxyIP · 9929 出口", Description: "AS9929。", Format: "IP:端口", Category: "proxyip-community", Tags: []string{"OTC", "DanFeng", "ProxyIP", "出口 ASN", "9929", "AS9929", "CUII", "联通"}, Modes: []string{"proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip.csv"}, MaxAge: 6 * time.Hour, ProxyIPExitASN: "AS9929"},
		{Name: "ip_TG-ProxyIP-Exit-DMIT.txt", Label: "OTC ProxyIP · DMIT 出口", Description: "AS906；按出口 ASN 归类。", Format: "IP:端口", Category: "proxyip-community", Tags: []string{"OTC", "DanFeng", "ProxyIP", "出口 ASN", "DMIT", "AS906", "VPS"}, Modes: []string{"proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip.csv"}, MaxAge: 6 * time.Hour, ProxyIPExitASN: "AS906"},
		{Name: "ip_TG-ProxyIP-Exit-Bandwagon.txt", Label: "OTC ProxyIP · 搬瓦工 / IT7 出口", Description: "AS25820；AS 归属与 IT7 / BandwagonHost 有关联，但不能代表特定套餐或路由产品。", Format: "IP:端口", Category: "proxyip-community", Tags: []string{"OTC", "DanFeng", "ProxyIP", "出口 ASN", "搬瓦工", "BandwagonHost", "IT7", "AS25820"}, Modes: []string{"proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip.csv"}, MaxAge: 6 * time.Hour, ProxyIPExitASN: "AS25820"},
		{Name: "ip_TG-Scan.txt", Label: "OTC 扫描", Description: "纯 IP:端口；需上游官方 API / MTProto 模式生成。可手动选作 ProxyIP 目标池，扫描量较大；不加入默认 ProxyIP 聚合。", Format: "IP:端口", Category: "community-cdn", Tags: []string{"OTC", "DanFeng", "ASN", "VPS", "扫描池", "IP:端口"}, Modes: []string{"cdn", "proxyip"}, ProxyIPExcludeFromDefault: true, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips.txt"}, MaxAge: 6 * time.Hour},
		{Name: "ip_TG-CMIN2.txt", Label: "CMIN2", Description: "ASN=AS58807。", Format: "IP:端口", Category: "optimized-line", Tags: []string{"OTC", "DanFeng", "CMIN2", "AS58807", "入口 ASN 精确证据"}, Modes: []string{"cdn"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips.csv"}, MaxAge: 6 * time.Hour, CSVASN: "AS58807", EnsureBGPASN: "AS58807", CacheRevision: "tg-asn-origin-v2", SharedSourceID: "tg-proxy-fetcher/scan_ips.csv", AdditionalCSVURLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/cf_ips.csv"}, SupplementalASNDirectoryURL: "https://api.github.com/repos/sinspired/tg-proxy-fetcher/contents/data/scan_ips?ref=main&per_page=100"},
		{Name: "ip_TG-CN2.txt", Label: "CN2", Description: "ASN=AS4809 的候选。", Format: "IP:端口", Category: "optimized-line", Tags: []string{"OTC", "DanFeng", "CN2", "AS4809", "入口 ASN 精确证据"}, Modes: []string{"cdn"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips.csv"}, MaxAge: 6 * time.Hour, CSVASN: "AS4809", EnsureBGPASN: "AS4809", CacheRevision: "tg-asn-origin-v2", SharedSourceID: "tg-proxy-fetcher/scan_ips.csv", AdditionalCSVURLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/cf_ips.csv"}, SupplementalASNDirectoryURL: "https://api.github.com/repos/sinspired/tg-proxy-fetcher/contents/data/scan_ips?ref=main&per_page=100"},
		{Name: "ip_TG-9929.txt", Label: "联通 9929", Description: "按 9929 入口筛选 IP:端口；扫描附件需上游 API 模式。", Format: "IP:端口", Category: "optimized-line", Tags: []string{"OTC", "DanFeng", "9929", "CUII", "联通", "线路候选"}, Modes: []string{"cdn"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips.csv"}, MaxAge: 6 * time.Hour, CSVASN: "AS9929", SharedSourceID: "tg-proxy-fetcher/scan_ips.csv", AdditionalCSVURLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/cf_ips.csv"}},
		{Name: "ip_TG-CMI.txt", Label: "CMI", Description: "按 CMI 入口筛选 IP:端口；扫描附件需上游 API 模式。", Format: "IP:端口", Category: "optimized-line", Tags: []string{"OTC", "DanFeng", "CMI", "移动国际", "线路候选"}, Modes: []string{"cdn"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips.csv"}, MaxAge: 6 * time.Hour, CSVASN: "AS58453", SharedSourceID: "tg-proxy-fetcher/scan_ips.csv", AdditionalCSVURLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/cf_ips.csv"}},
		{Name: "ip_TG-10099.txt", Label: "联通 10099", Description: "10099 入口筛选 IP:端口；扫描附件需上游 API 模式。", Format: "IP:端口", Category: "optimized-line", Tags: []string{"OTC", "DanFeng", "10099", "CUG", "联通", "线路候选"}, Modes: []string{"cdn"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips.csv"}, MaxAge: 6 * time.Hour, CSVASN: "AS10099", SharedSourceID: "tg-proxy-fetcher/scan_ips.csv", AdditionalCSVURLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/cf_ips.csv"}},
		{Name: "ip_TG-Bandwagon-CF.txt", Label: "搬瓦工", Description: "搬瓦工分组 TXT · IP:端口；附件需上游 API 模式。", Format: "IP:端口", Category: "optimized-line", Tags: []string{"OTC", "DanFeng", "搬瓦工", "BandwagonHost", "VPS"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips.csv"}, MaxAge: 6 * time.Hour, CSVASN: "AS25820", SharedSourceID: "tg-proxy-fetcher/scan_ips.csv", AdditionalCSVURLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/cf_ips.csv"}, SupplementalURLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips/AS25820_BandwagonHost.txt"}},
		{Name: "ip_TG-DMIT-CF.txt", Label: "DMIT", Description: "DMIT 分组 TXT · IP:端口；附件需上游 API 模式。", Format: "IP:端口", Category: "optimized-line", Tags: []string{"OTC", "DanFeng", "DMIT", "VPS"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips.csv"}, MaxAge: 6 * time.Hour, CSVASN: "AS906", SharedSourceID: "tg-proxy-fetcher/scan_ips.csv", AdditionalCSVURLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/cf_ips.csv"}, SupplementalURLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips/AS906_DMIT.txt"}},
		{Name: "ip_TG-Aeza-CF.txt", Label: "Aeza", Description: "AS210644 Aeza 扫描附件；上游启用官方 API 模式时才可能生成，非固定可用源。", Format: "IP:端口", Category: "optimized-line", Tags: []string{"OTC", "Aeza", "AS210644", "VPS"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips.csv"}, MaxAge: 6 * time.Hour, CSVASN: "AS210644", SharedSourceID: "tg-proxy-fetcher/scan_ips.csv", AdditionalCSVURLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/cf_ips.csv"}, SupplementalURLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips/AS210644_Aeza.txt"}},
		{Name: "ip_TG-ByteVirt-CF.txt", Label: "ByteVirt", Description: "AS212336 ByteVirt 扫描附件；上游启用官方 API 模式时才可能生成，非固定可用源。", Format: "IP:端口", Category: "optimized-line", Tags: []string{"OTC", "ByteVirt", "AS212336", "VPS"}, Modes: []string{"cdn", "proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips.csv"}, MaxAge: 6 * time.Hour, CSVASN: "AS212336", SharedSourceID: "tg-proxy-fetcher/scan_ips.csv", AdditionalCSVURLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/cf_ips.csv"}, SupplementalURLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips/AS212336_ByteVirt.txt"}},
		{Name: "ip_TG-ProxyIP-Carrier.txt", Label: "OTC ISP · 运营商原生网络", Description: "按上游 net_type=isp 提取运营商原生网络候选，可能包含家宽/住宅，也可能是其他 ISP 接入；不保证每条都是纯住宅线路。", Format: "IP:端口", Category: "proxyip-community", Tags: []string{"OTC", "ISP", "运营商原生网络", "运营商原生宽带", "家宽候选", "住宅候选", "ProxyIP", "net_type=isp"}, Modes: []string{"proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip.csv", "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip/%E3%80%90ISP_%E8%BF%90%E8%90%A5%E5%95%86%E5%8E%9F%E7%94%9F%E5%AE%BD%E5%B8%A6%E3%80%91.txt", "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip/%E3%80%90ISP_%E8%BF%90%E8%90%A5%E5%95%86%E5%8E%9F%E7%94%9F%E5%AE%BD%E5%B8%A6%E3%80%91.json"}, MaxAge: 6 * time.Hour, ProxyIPNetType: "isp", CacheRevision: "otc-proxyip-category-v2"},
		{Name: "ip_TG-ProxyIP-BIZ.txt", Label: "OTC BIZ · 商业企业专线", Description: "按上游 net_type=business 提取企业专线候选；不等同于住宅 ISP，也不代表 CN2/CMIN2。", Format: "IP:端口", Category: "proxyip-community", Tags: []string{"OTC", "商业专线", "企业网络", "ProxyIP", "net_type=business"}, Modes: []string{"proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip.csv", "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip/%E3%80%90BIZ_%E5%95%86%E4%B8%9A%E4%BC%81%E4%B8%9A%E4%B8%93%E7%BA%BF%E3%80%91.txt", "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip/%E3%80%90BIZ_%E5%95%86%E4%B8%9A%E4%BC%81%E4%B8%9A%E4%B8%93%E7%BA%BF%E3%80%91.json"}, MaxAge: 6 * time.Hour, ProxyIPNetType: "business", CacheRevision: "otc-proxyip-category-v2"},
		{Name: "ip_TG-ProxyIP-GOV.txt", Label: "OTC GOV · 政务公共网络", Description: "按上游 net_type=government 提取政务公共网络候选；不等同于普通家宽或商业专线。", Format: "IP:端口", Category: "proxyip-community", Tags: []string{"OTC", "政务网络", "公共网络", "ProxyIP", "net_type=government"}, Modes: []string{"proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip.csv", "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip/%E3%80%90GOV_%E6%94%BF%E5%8A%A1%E5%85%AC%E5%85%B1%E7%BD%91%E7%BB%9C%E3%80%91.txt", "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip/%E3%80%90GOV_%E6%94%BF%E5%8A%A1%E5%85%AC%E5%85%B1%E7%BD%91%E7%BB%9C%E3%80%91.json"}, MaxAge: 6 * time.Hour, ProxyIPNetType: "government", CacheRevision: "otc-proxyip-category-v2"},
		{Name: "ip_TG-ProxyIP-EDU.txt", Label: "OTC EDU · 高校教育科研", Description: "按上游 net_type=education 提取高校教育科研网络候选；不等同于商业专线或精品线路 ASN。", Format: "IP:端口", Category: "proxyip-community", Tags: []string{"OTC", "高校教育", "科研网络", "ProxyIP", "net_type=education"}, Modes: []string{"proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip.csv", "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip/%E3%80%90EDU_%E9%AB%98%E6%A0%A1%E6%95%99%E8%82%B2%E7%A7%91%E7%A0%94%E3%80%91.txt", "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip/%E3%80%90EDU_%E9%AB%98%E6%A0%A1%E6%95%99%E8%82%B2%E7%A7%91%E7%A0%94%E3%80%91.json"}, MaxAge: 6 * time.Hour, ProxyIPNetType: "education", CacheRevision: "otc-proxyip-category-v2"},
		{Name: "ip_TG-ProxyIP-CF.txt", Label: "OTC CF", Description: "OTC / DanFeng 质检后的 ProxyIP 子集；适合在 ProxyIP / Mihomo 中复测，实际结果以当前 Worker 检测为准。", Format: "TXT", Category: "proxyip-community", Tags: []string{"OTC", "DanFeng", "ProxyIP", "CF 优选", "IP:端口"}, Modes: []string{"proxyip", "mihomo"}, Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher", URLs: []string{"https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip_cf.txt"}, MaxAge: 6 * time.Hour},
		{Name: "ip_XGonce-Cloudflare-IP.txt", Label: "社区 ProxyIP · CF Meta IP", Description: "独立社区 ProxyIP CSV；从 result.csv 的 cf-meta-ip 与 端口 列提取候选。", Format: "IP:端口", Category: "proxyip-community", Tags: []string{"xgonce", "Cloudflare_IP", "社区 ProxyIP", "cf-meta-ip", "全球", "独立来源"}, Modes: []string{"proxyip", "mihomo"}, Provider: "xgonce/Cloudflare_IP", SourceURL: "https://github.com/xgonce/Cloudflare_IP", URLs: []string{"https://raw.githubusercontent.com/xgonce/Cloudflare_IP/main/result.csv"}, MaxAge: 6 * time.Hour, ProxyIPCSVFormat: "cf-meta-ip"},
		{Name: "ip_CFnewProxyIP-JP.txt", Label: "CFnew ProxyIP · 日本", Description: "Cloudflare 官方网段 ProxyIP 社区实测列表；按日本地区预分组。", Format: "TXT", Category: "proxyip-community", Tags: []string{"CFnew", "byJoey", "ProxyIP", "日本", "Cloudflare 官方网段"}, Modes: []string{"proxyip", "mihomo"}, Provider: "byJoey/cfnew-ipdb", Region: "日本", SourceURL: "https://github.com/byJoey/cfnew-ipdb", URLs: []string{"https://raw.githubusercontent.com/byJoey/cfnew-ipdb/main/country/JP.txt"}, MaxAge: 24 * time.Hour},
		{Name: "ip_CFnewProxyIP-HK.txt", Label: "CFnew ProxyIP · 香港", Description: "Cloudflare 官方网段 ProxyIP 社区实测列表；按香港地区预分组。", Format: "TXT", Category: "proxyip-community", Tags: []string{"CFnew", "byJoey", "ProxyIP", "香港", "Cloudflare 官方网段"}, Modes: []string{"proxyip", "mihomo"}, Provider: "byJoey/cfnew-ipdb", Region: "中国香港", SourceURL: "https://github.com/byJoey/cfnew-ipdb", URLs: []string{"https://raw.githubusercontent.com/byJoey/cfnew-ipdb/main/country/HK.txt"}, MaxAge: 24 * time.Hour},
		{Name: "ip_CFnewProxyIP-SG.txt", Label: "CFnew ProxyIP · 新加坡", Description: "Cloudflare 官方网段 ProxyIP 社区实测列表；按新加坡地区预分组。", Format: "TXT", Category: "proxyip-community", Tags: []string{"CFnew", "byJoey", "ProxyIP", "新加坡", "Cloudflare 官方网段"}, Modes: []string{"proxyip", "mihomo"}, Provider: "byJoey/cfnew-ipdb", Region: "新加坡", SourceURL: "https://github.com/byJoey/cfnew-ipdb", URLs: []string{"https://raw.githubusercontent.com/byJoey/cfnew-ipdb/main/country/SG.txt"}, MaxAge: 24 * time.Hour},
	}
)

const tgProxyFetcherRawBase = "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips"
const tgProxyFetcherCSV = "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/scan_ips.csv"
const tgProxyFetcherCFCSV = "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/cf_ips.csv"

func tgVPSScanLibrary(id, label, asn, attachment string, extraTags ...string) ipLibrary {
	tags := []string{"OTC", "VPS", "机房", label, strings.ToUpper(asn)}
	tags = append(tags, extraTags...)
	return ipLibrary{
		Name: id, Label: label,
		Description: label + " · " + strings.ToUpper(asn) + " IP 地址。",
		Format:      "IP:端口", Category: "optimized-line", Tags: tags, Modes: []string{"cdn", "proxyip", "mihomo"},
		Provider: "sinspired/tg-proxy-fetcher", SourceURL: "https://github.com/sinspired/tg-proxy-fetcher",
		URLs: []string{tgProxyFetcherCSV}, AdditionalCSVURLs: []string{tgProxyFetcherCFCSV},
		MaxAge: 6 * time.Hour, CSVASN: strings.ToUpper(asn), SharedSourceID: "tg-proxy-fetcher/scan_ips.csv",
		SupplementalURLs: []string{tgProxyFetcherRawBase + "/" + attachment},
	}
}

func init() {
	// These names and paths were confirmed from the user's local
	// tg-proxy-fetcher/data/scan_ips directory listing. Each file remains an
	// optional supplement: the structured CSV is also checked and 404 does not
	// turn an unavailable attachment into fabricated candidates.
	vpsLibraries := []ipLibrary{
		tgVPSScanLibrary("ip_TG-DigitalOcean-CF.txt", "DigitalOcean", "AS14061", "AS14061_DigitalOcean.txt"),
		tgVPSScanLibrary("ip_TG-AWS-14618-CF.txt", "Amazon AWS · AS14618", "AS14618", "AS14618_AmazonAWS.txt", "AWS"),
		tgVPSScanLibrary("ip_TG-AWS-16509-CF.txt", "Amazon AWS · AS16509", "AS16509", "AS16509_AmazonAWS.txt", "AWS"),
		tgVPSScanLibrary("ip_TG-OVH-CF.txt", "OVH", "AS16276", "AS16276_OVH.txt"),
		tgVPSScanLibrary("ip_TG-Hetzner-CF.txt", "Hetzner", "AS24940", "AS24940_Hetzner.txt"),
		tgVPSScanLibrary("ip_TG-Vultr-CF.txt", "Vultr", "AS20473", "AS20473_Vultr.txt"),
		tgVPSScanLibrary("ip_TG-Contabo-141995-CF.txt", "Contabo · AS141995", "AS141995", "AS141995_Contabo.txt", "Contabo"),
		tgVPSScanLibrary("ip_TG-Contabo-51167-CF.txt", "Contabo · AS51167", "AS51167", "AS51167_Contabo.txt", "Contabo"),
		tgVPSScanLibrary("ip_TG-HostHatch-CF.txt", "HostHatch", "AS63473", "AS63473_HostHatchLLC.txt"),
		tgVPSScanLibrary("ip_TG-Linode-CF.txt", "Linode / Akamai", "AS63949", "AS63949_LinodeAkamai.txt"),
		tgVPSScanLibrary("ip_TG-TencentCloud-CF.txt", "Tencent Cloud", "AS132203", "AS132203_TencentCloud.txt"),
		tgVPSScanLibrary("ip_TG-OracleCloud-CF.txt", "Oracle Cloud", "AS31898", "AS31898_OracleCloud.txt"),
		tgVPSScanLibrary("ip_TG-Netcup-CF.txt", "netcup", "AS197540", "AS197540_Netcup.txt"),
		tgVPSScanLibrary("ip_TG-UpCloud-CF.txt", "UpCloud", "AS202053", "AS202053_UpCloudLtd.txt"),
		tgVPSScanLibrary("ip_TG-xTomJapan-CF.txt", "xTom Japan", "AS3258", "AS3258_xTomJapan.txt"),
		tgVPSScanLibrary("ip_TG-Sakura-CF.txt", "Sakura Internet", "AS9370", "AS9370_SAKURAInternetInc.txt"),
		tgVPSScanLibrary("ip_TG-Hostkey-CF.txt", "Hostkey", "AS57043", "AS57043_HostkeyBV.txt"),
		tgVPSScanLibrary("ip_TG-M247-CF.txt", "M247", "AS9009", "AS9009_M247.txt"),
	}
	ipLibs = append(ipLibs, vpsLibraries...)
}

const (
	tcpTimeout  = 2 * time.Second
	httpTimeout = 4 * time.Second
	maxDuration = 6 * time.Second
	dlTimeout   = 10 * time.Second
	bufferSize  = 32 * 1024
)

type IPLibraryInfo struct {
	ID            string   `json:"id"`
	Label         string   `json:"label"`
	Description   string   `json:"description"`
	Format        string   `json:"format"`
	Category      string   `json:"category"`
	Tags          []string `json:"tags"`
	Modes         []string `json:"modes"`
	Provider      string   `json:"provider,omitempty"`
	Region        string   `json:"region,omitempty"`
	SourceURL     string   `json:"sourceUrl,omitempty"`
	MaxAgeMinutes int      `json:"maxAgeMinutes"`
}

type ipLibrary struct {
	Name                        string
	Label                       string
	Description                 string
	Format                      string
	Category                    string
	Tags                        []string
	Modes                       []string
	Provider                    string
	Region                      string
	SourceURL                   string
	URLs                        []string
	MaxAge                      time.Duration
	CSVASN                      string   // Filter a shared structured scan CSV by ingress ASN and write IP:port candidates.
	SharedSourceID              string   // Stable cache identity shared by line variants derived from the same upstream file.
	BGPASN                      string   // Fetch announced CIDR prefixes for this ASN from RIPEstat.
	ProxyIPExitASN              string   // Filter OTC ProxyIP candidates by exit_asn, never by ingress asn.
	ProxyIPNetType              string   // Filter OTC ProxyIP CSV/JSON/TXT category data by net_type (isp/business/government/education).
	ProxyIPCSVFormat            string   // Structured ProxyIP CSV parser (for example cf-meta-ip).
	IPVerseASN                  string   // Fetch an independent daily BGP-prefix snapshot from ipverse.
	AdditionalCSVURLs           []string // Other shared structured CSV candidates, each cached independently.
	SupplementalURLs            []string // Optional line-specific candidate files merged with the structured sources.
	EnsureBGPASN                string   // Explicitly refresh route-evidence cache when a feature genuinely requires it.
	CacheRevision               string   // Optional semantic cache version; stale candidate files are rejected when the revision changes.
	SupplementalCarrierTag      string   // Optional upstream carrier-test label required for supplemental community candidates (for example 电信/移动).
	SupplementalSourceName      string   // Human-readable supplemental source name used in logs and result summaries.
	SupplementalActiveScanPool  bool     // Parse only the upstream healthy/active section in a mixed scan_ips.txt feed.
	SupplementalASNDirectoryURL string   // Optional GitHub Contents API directory used to discover real AS{ASN}_*.txt scan attachments.
	ProxyIPExcludeFromDefault   bool     // Keep expensive/manual-only ProxyIP pools selectable without adding them to the default aggregate.
}

const (
	legacyPremiumLineBundleID = "premium-line-bundle"
	optimizedLineBundleID     = "optimized-line-bundle"
	carrierCIDRBundleID       = "carrier-cidr-bundle"
	cidrBlindScanBundleID     = "cidr-blind-scan-bundle"
)

var optimizedLineLibraryIDs = []string{
	"ip_TG-CMIN2.txt", "ip_TG-CMI.txt", "ip_TG-CN2.txt", "ip_TG-9929.txt", "ip_TG-10099.txt", "ip_TG-DMIT-CF.txt", "ip_TG-Bandwagon-CF.txt", "ip_TG-Aeza-CF.txt", "ip_TG-ByteVirt-CF.txt",
	"ip_TG-DigitalOcean-CF.txt", "ip_TG-AWS-14618-CF.txt", "ip_TG-AWS-16509-CF.txt", "ip_TG-OVH-CF.txt", "ip_TG-Hetzner-CF.txt", "ip_TG-Vultr-CF.txt",
	"ip_TG-Contabo-141995-CF.txt", "ip_TG-Contabo-51167-CF.txt", "ip_TG-HostHatch-CF.txt", "ip_TG-Linode-CF.txt", "ip_TG-TencentCloud-CF.txt",
	"ip_TG-OracleCloud-CF.txt", "ip_TG-Netcup-CF.txt", "ip_TG-UpCloud-CF.txt", "ip_TG-xTomJapan-CF.txt", "ip_TG-Sakura-CF.txt", "ip_TG-Hostkey-CF.txt", "ip_TG-M247-CF.txt",
}

var carrierCIDRLibraryIDs = []string{
	"ip_AS58807_CMIN2_CIDR.txt", "ip_AS58453_CMI_CIDR.txt", "ip_AS4809_CN2_CIDR.txt",
	"ip_AS9929_9929_CIDR.txt", "ip_AS10099_CUG_CIDR.txt",
	"ip_AS4812_CN2_CIDR.txt", "ip_AS4134_163_CIDR.txt", "ip_AS4837_Unicom169_CIDR.txt", "ip_AS9808_MobileBackbone_CIDR.txt",
	"ip_AS4538_CERNET_CIDR.txt", "ip_AS7497_CSTNET_CIDR.txt",
}

var vpsCIDRLibraryIDs = []string{
	"ip_AS906_DMIT_CIDR.txt", "ip_AS25820_IT7_CIDR.txt", "ip_AS4229_Zenlayer_CIDR.txt",
	"ip_AS20473_Vultr_CIDR.txt", "ip_AS16276_OVH_CIDR.txt", "ip_AS24940_Hetzner_CIDR.txt",
	"ip_AS14061_DigitalOcean_CIDR.txt", "ip_AS63473_HostHatch_CIDR.txt",
}

func allIndependentCIDRLibraryIDs() []string {
	ids := make([]string, 0, len(carrierCIDRLibraryIDs)+len(vpsCIDRLibraryIDs))
	ids = append(ids, carrierCIDRLibraryIDs...)
	ids = append(ids, vpsCIDRLibraryIDs...)
	return ids
}

type ipLibraryBundle struct {
	ID          string
	Label       string
	Description string
	Category    string
	Tags        []string
	Members     []string
}

var cidrBlindScanLibraryIDs = []string{"ip_CFV4_CIDR.txt", "ip_CFV6_CIDR.txt"}

var carrierLineBundles = []ipLibraryBundle{
	{
		ID: cidrBlindScanBundleID, Label: "Cloudflare 官方网段盲扫（IPv4 + IPv6）", Category: "cidr-blind-scan-bundle",
		Description: "仅合并 Cloudflare 官方公布的 IPv4 / IPv6 CIDR，按网段抽样生成候选并在本机复测；不包含运营商 BGP 网段。",
		Tags:        []string{"CIDR", "盲扫", "Cloudflare 官方", "IPv4", "IPv6"}, Members: cidrBlindScanLibraryIDs,
	},
	{
		ID: optimizedLineBundleID, Label: "精品线路综合", Category: "optimized-line-bundle",
		Description: "汇总有明确入口 ASN 证据的 CMIN2 / CMI / CN2 / 联通线路候选，以及 DMIT、搬瓦工、Aeza、ByteVirt、DigitalOcean、AWS、OVH、Hetzner、Vultr 等 VPS 扫描附件；VPS 仅代表机房来源，不自动等同精品线路。",
		Tags:        []string{"OTC", "CMIN2", "CMI", "CN2", "联通", "DMIT", "搬瓦工", "Aeza", "ByteVirt", "DigitalOcean", "AWS", "OVH", "Hetzner", "Vultr", "VPS", "IP:端口"}, Members: optimizedLineLibraryIDs,
	},
}

func legacyIPLibraryID(id string) string {
	switch strings.TrimSpace(id) {
	case legacyPremiumLineBundleID, "vps-line-bundle":
		return optimizedLineBundleID
	case carrierCIDRBundleID:
		return cidrBlindScanBundleID
	case "mobile-line-bundle":
		return "ip_TG-CMIN2.txt"
	case "telecom-line-bundle":
		return "ip_TG-CN2.txt"
	case "unicom-line-bundle":
		return "ip_TG-9929.txt"
	case "dmit-line-bundle":
		return "ip_TG-DMIT-CF.txt"
	case "bandwagon-line-bundle":
		return "ip_TG-Bandwagon-CF.txt"
	default:
		return strings.TrimSpace(id)
	}
}

func ipLibraryBundleMembers(id string) []string {
	id = legacyIPLibraryID(id)
	for _, bundle := range carrierLineBundles {
		if strings.EqualFold(bundle.ID, id) {
			return append([]string(nil), bundle.Members...)
		}
	}
	return nil
}

func AvailableIPLibraries() []IPLibraryInfo {
	result := make([]IPLibraryInfo, 0, len(ipLibs)+len(carrierLineBundles))
	for _, lib := range ipLibs {
		if len(lib.Modes) == 0 {
			continue
		}
		sourceURL := lib.SourceURL
		if sourceURL == "" && len(lib.URLs) > 0 {
			sourceURL = lib.URLs[0]
		}
		result = append(result, IPLibraryInfo{
			ID: lib.Name, Label: lib.Label, Description: lib.Description, Format: lib.Format,
			Category: lib.Category, Tags: append([]string(nil), lib.Tags...), Modes: append([]string(nil), lib.Modes...),
			Provider: lib.Provider, Region: lib.Region, SourceURL: sourceURL,
			MaxAgeMinutes: int(lib.MaxAge / time.Minute),
		})
	}
	for _, bundle := range carrierLineBundles {
		provider := "OTC/DANFENG"
		sourceURL := "https://github.com/sinspired/tg-proxy-fetcher"
		if bundle.ID == cidrBlindScanBundleID {
			provider = "Cloudflare 官方"
			sourceURL = "https://www.cloudflare.com/ips/"
		}
		modes := []string{"cdn"}
		result = append(result, IPLibraryInfo{
			ID: bundle.ID, Label: bundle.Label, Description: bundle.Description,
			Format: "组合来源", Category: bundle.Category,
			Tags: append([]string(nil), bundle.Tags...), Modes: modes,
			Provider: provider, SourceURL: sourceURL, MaxAgeMinutes: 360,
		})
	}
	return result
}

func librarySupportsMode(lib ipLibrary, mode string) bool {
	for _, supported := range lib.Modes {
		if strings.EqualFold(strings.TrimSpace(supported), strings.TrimSpace(mode)) {
			return true
		}
	}
	return false
}

func libraryInDefaultProxyIPAggregate(lib ipLibrary) bool {
	return librarySupportsMode(lib, "proxyip") && !lib.ProxyIPExcludeFromDefault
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
	ip                            string
	port                          int
	tls                           bool
	dataCenter                    string
	region                        string
	country                       string
	city                          string
	latency                       time.Duration
	tcpDuration                   time.Duration
	tcpAttempts                   int
	tcpReceived                   int
	httpAttempts                  int
	httpRetries                   int
	probeFailureStage             string
	routeTraceStatus              string
	routeTraceError               string
	routePathASNs                 []string
	routeMatchedASNs              []string
	routeTraceHops                int
	routeTraceReached             bool
	premiumRouteASNDataReady      bool
	routeTargetHit                bool
	premiumRouteEvidenceLevel     string
	premiumRouteVerification      string
	premiumRoutePosition          string
	premiumRouteDestinationTTL    int
	premiumRouteMatchedTTLCount   int
	premiumRouteMatchedResponders int
	premiumRouteRIPEConfirmedTTLs int
	premiumRouteSegments          []routeinfo.PremiumRouteSegment
	premiumRouteHopDetails        []routeinfo.PremiumRouteHop
	premiumRouteMaxHops           int
}

type speedTestResult struct {
	latencyTestResult
	downloadSpeed float64
	speedPartial  bool
	speedError    string
}

type featureLine struct {
	ISP  string
	Line string
}

// featureLines align ASN labels with the NTrace / ip-Batch-Track route taxonomy.
// They classify network ownership only; an ASN label is not proof of end-to-end
// route quality or a specific carrier product.
var featureLines = map[string]featureLine{
	"AS4134":   {ISP: "中国电信", Line: "163 骨干"},
	"AS4812":   {ISP: "中国电信", Line: "上海电信网络"},
	"AS4809":   {ISP: "中国电信", Line: "CN2"},
	"AS4837":   {ISP: "中国联通", Line: "169 骨干"},
	"AS9929":   {ISP: "中国联通", Line: "CUII（A 网）"},
	"AS10099":  {ISP: "中国联通", Line: "CUG"},
	"AS9808":   {ISP: "中国移动", Line: "CMNET"},
	"AS58453":  {ISP: "中国移动", Line: "CMI"},
	"AS58807":  {ISP: "中国移动", Line: "CMIN2"},
	"AS23764":  {ISP: "中国电信国际", Line: "CTGNet"},
	"AS4538":   {ISP: "中国教育网", Line: "CERNET"},
	"AS7497":   {ISP: "中国科技网", Line: "CSTNET"},
	"AS906":    {ISP: "DMIT", Line: "DMIT"},
	"AS25820":  {ISP: "IT7 Networks", Line: "搬瓦工"},
	"AS210644": {ISP: "Aeza", Line: "Aeza VPS"},
	"AS212336": {ISP: "ByteVirt", Line: "ByteVirt VPS"},
}

func featureLineForASN(rawASN string) string {
	for _, token := range strings.Fields(strings.ToUpper(strings.TrimSpace(rawASN))) {
		token = strings.Trim(token, "\"',;:()[]{}<>")
		if !strings.HasPrefix(token, "AS") || len(token) <= 2 {
			continue
		}
		if _, err := strconv.ParseUint(strings.TrimPrefix(token, "AS"), 10, 32); err != nil {
			continue
		}
		if line, ok := featureLines[token]; ok {
			return line.Line
		}
	}
	return ""
}

type candidateASNInfo struct {
	ASN    string
	Org    string
	Source string
}

func rememberCandidateASN(jobs []probeJob, asn, org, source string) {
	asn = strings.ToUpper(strings.TrimSpace(asn))
	if asn == "" {
		return
	}
	if candidateASNByIP == nil {
		candidateASNByIP = make(map[string]candidateASNInfo)
	}
	info := candidateASNInfo{ASN: asn, Org: strings.TrimSpace(org), Source: strings.TrimSpace(source)}
	for _, job := range jobs {
		if existing, exists := candidateASNByIP[job.IP]; exists {
			if existing.ASN != "" && existing.ASN != info.ASN {
				candidateASNByIP[job.IP] = candidateASNInfo{
					Org: "多 ASN 来源候选", Source: "多个来源 ASN 不一致；不自动标注",
				}
			}
			continue
		}
		// Do not re-label an address that was already found ambiguous in another source.
		candidateASNByIP[job.IP] = info
	}
}

// rememberCandidateASNFromEvidence keeps structured CSV evidence and upstream
// ASN-named attachment claims distinct. Mixed live-pool candidates remain
// unclassified; attachment claims are explicitly marked as upstream grouping.
func rememberCandidateASNFromEvidence(fileName string, jobs []probeJob, lib ipLibrary) {
	evidence, err := loadOptimizedLineEvidence(fileName)
	if err != nil || !strings.EqualFold(strings.TrimSpace(evidence.ASN), strings.TrimSpace(lib.CSVASN)) {
		return
	}
	if len(evidence.IPs) == 0 && len(evidence.ASNGroupFiles) == 0 {
		return
	}
	evidenceIPs := make(map[string]struct{}, len(evidence.IPs))
	for _, rawIP := range evidence.IPs {
		if address, parseErr := netip.ParseAddr(strings.TrimSpace(rawIP)); parseErr == nil && address.IsValid() {
			evidenceIPs[address.Unmap().String()] = struct{}{}
		}
	}
	verifiedJobs := make([]probeJob, 0, len(jobs))
	for _, job := range jobs {
		if _, exists := evidenceIPs[job.IP]; exists {
			verifiedJobs = append(verifiedJobs, job)
		}
	}
	if len(verifiedJobs) > 0 {
		rememberCandidateASN(verifiedJobs, evidence.ASN, "", evidence.Source)
	}
	for _, group := range evidence.ASNGroupFiles {
		if !strings.EqualFold(strings.TrimSpace(group.ASN), strings.TrimSpace(lib.CSVASN)) {
			continue
		}
		groupIPs := make(map[string]struct{}, len(group.IPs))
		for _, rawIP := range group.IPs {
			if address, parseErr := netip.ParseAddr(strings.TrimSpace(rawIP)); parseErr == nil && address.IsValid() {
				groupIPs[address.Unmap().String()] = struct{}{}
			}
		}
		groupJobs := make([]probeJob, 0, len(jobs))
		for _, job := range jobs {
			if _, exists := groupIPs[job.IP]; exists {
				groupJobs = append(groupJobs, job)
			}
		}
		if len(groupJobs) > 0 {
			source := fmt.Sprintf("按 ASN 分组附件 %s 的文件名声明入口 %s", filepath.Base(group.FileName), evidence.ASN)
			rememberCandidateASN(groupJobs, evidence.ASN, "", source)
		}
	}
}

// reconcileCandidateASN requires independent ASN evidence to agree before a
// result is assigned one ASN. A provider CSV field is an upstream claim; a
// local BGP longest-prefix match is a separate network-registration source.
func reconcileCandidateASN(primary candidateASNInfo, provider, bgp candidateASNInfo) (candidateASNInfo, bool, bool) {
	evidence := []candidateASNInfo{primary, provider, bgp}
	unique := make(map[string][]string)
	orgByASN := make(map[string]string)
	ambiguousSources := make([]string, 0)
	for _, item := range evidence {
		asn := strings.ToUpper(strings.TrimSpace(item.ASN))
		if asn == "" {
			org := strings.TrimSpace(item.Org)
			source := strings.TrimSpace(item.Source)
			if strings.Contains(org, "多 ASN") || strings.Contains(org, "多起源") || strings.Contains(source, "不自动标注") {
				detail := source
				if detail == "" {
					detail = org
				}
				if detail != "" && !containsString(ambiguousSources, detail) {
					ambiguousSources = append(ambiguousSources, detail)
				}
			}
			continue
		}
		if _, ok := unique[asn]; !ok {
			unique[asn] = nil
		}
		source := strings.TrimSpace(item.Source)
		if source != "" && !containsString(unique[asn], source) {
			unique[asn] = append(unique[asn], source)
		}
		if orgByASN[asn] == "" && strings.TrimSpace(item.Org) != "" {
			orgByASN[asn] = strings.TrimSpace(item.Org)
		}
	}
	if len(unique) == 0 && len(ambiguousSources) == 0 {
		return candidateASNInfo{}, false, false
	}
	if len(unique) > 1 || len(ambiguousSources) > 0 {
		asns := make([]string, 0, len(unique))
		for asn := range unique {
			asns = append(asns, asn)
		}
		sort.Strings(asns)
		parts := make([]string, 0, len(asns))
		for _, asn := range asns {
			source := strings.Join(unique[asn], ", ")
			if source == "" {
				source = "来源未注明"
			}
			parts = append(parts, asn+"（"+source+"）")
		}
		for _, source := range ambiguousSources {
			parts = append(parts, "已歧义标记（"+source+"）")
		}
		return candidateASNInfo{Org: "多源 ASN 冲突", Source: "ASN 证据不一致或存在多起源歧义，不自动标注：" + strings.Join(parts, "；")}, false, true
	}
	for _, item := range evidence {
		asn := strings.ToUpper(strings.TrimSpace(item.ASN))
		if asn != "" {
			item.ASN = asn
			item.Org = orgByASN[asn]
			item.Source = strings.Join(unique[asn], "；")
			return item, true, false
		}
	}
	return candidateASNInfo{}, false, false
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func loadCachedCandidateASNPrefixes() {
	asnPrefixCacheMu.Lock()
	defer asnPrefixCacheMu.Unlock()
	premiumCachesReady := premiumBGPOriginCachesReady(config.DataDir)
	for _, lib := range ipLibs {
		if lib.BGPASN == "" {
			continue
		}
		fileName := dataPath(lib.Name)
		info, err := os.Stat(fileName)
		if err != nil || info.IsDir() || info.Size() == 0 || time.Since(info.ModTime()) < 0 || time.Since(info.ModTime()) > 7*24*time.Hour {
			continue
		}
		asn := strings.ToUpper(strings.TrimSpace(lib.BGPASN))
		if !libraryCacheRevisionMatches(lib, fileName) {
			// Never load legacy/unversioned carrier CIDR files into the shared
			// candidate ASN index. Otherwise an old broad /16 could bypass the
			// stricter cache gate used by the local community prefilter.
			continue
		}
		if (asn == "AS4809" || asn == "AS58807") && !premiumCachesReady {
			// The two premium origins are loaded as a pair to detect MOAS. If one
			// is missing/stale, do not label prefixes from only the other cache.
			continue
		}
		if err := rememberCandidateASNPrefixes(fileName, lib.BGPASN, lib.Provider); err != nil {
			printf("读取本地 ASN 前缀标注缓存失败 %s: %v\n", lib.Name, err)
		}
	}
}

const (
	supplementalASNCacheFreshFor = 24 * time.Hour
	supplementalASNCacheMaxStale = 7 * 24 * time.Hour
)

// ensureASNPrefixCaches refreshes the registered BGP CIDR files
// used by local candidate-origin classification and optional explicit
// traceroute evidence. It deliberately writes to the same files used by the
// standalone CIDR libraries, so the prefix cache has one owner and freshness
// policy. It identifies the candidate IP's BGP origin ASN, not the path ASN.
func ensureASNPrefixCaches(libraries []ipLibrary, dataDir string) {
	asnPrefixCacheMu.Lock()
	defer asnPrefixCacheMu.Unlock()
	wanted := make(map[string]struct{})
	for _, lib := range libraries {
		asn := strings.ToUpper(strings.TrimSpace(lib.EnsureBGPASN))
		if asn != "" {
			wanted[asn] = struct{}{}
		}
	}
	if len(wanted) == 0 {
		return
	}
	// CN2 and CMIN2 must be loaded together so an identical prefix announced
	// by both networks is marked ambiguous even when the user selected only one.
	if _, needsCN2 := wanted["AS4809"]; needsCN2 {
		wanted["AS58807"] = struct{}{}
	}
	if _, needsCMIN2 := wanted["AS58807"]; needsCMIN2 {
		wanted["AS4809"] = struct{}{}
	}

	orderedASNs := make([]string, 0, len(wanted))
	for asn := range wanted {
		orderedASNs = append(orderedASNs, asn)
	}
	sort.Strings(orderedASNs)
	type cacheJob struct {
		asn  string
		lib  ipLibrary
		path string
	}
	jobs := make([]cacheJob, 0, len(orderedASNs))
	for _, asn := range orderedASNs {
		lib, ok := findBGPASNLibrary(asn)
		if !ok {
			printf("未找到 %s 对应的 BGP CIDR 地址库，跳过该 ASN 的补充证据更新。\n", asn)
			continue
		}
		jobs = append(jobs, cacheJob{asn: asn, lib: lib, path: dataPathUnder(dataDir, lib.Name)})
	}
	// Each ASN writes to a different cache file. Refresh a small number in
	// parallel; the shared metadata semaphore and RouteViews rate limiter still
	// cap upstream load across all source requests.
	const maxConcurrentASNRefreshes = 4
	sem := make(chan struct{}, maxConcurrentASNRefreshes)
	var wg sync.WaitGroup
	for _, job := range jobs {
		job := job
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if err := ensureASNPrefixCacheFile(job.path, job.lib); err != nil {
				printf("%s 独立 BGP 前缀缓存暂不可用：%v；旧版本/未验证缓存不会参与 ASN 判定，本次社区候选 ASN 本地预筛可能不完整，仍会保留结构化 CSV 候选。\n", job.asn, err)
			}
		}()
	}
	wg.Wait()
}

func premiumBGPOriginCachesReady(dataDir string) bool {
	for _, asn := range []string{"AS4809", "AS58807"} {
		lib, ok := findBGPASNLibrary(asn)
		if !ok || strings.TrimSpace(lib.CacheRevision) == "" {
			return false
		}
		fileName := dataPathUnder(dataDir, lib.Name)
		info, err := os.Stat(fileName)
		if err != nil || info.IsDir() || info.Size() == 0 {
			return false
		}
		age := time.Since(info.ModTime())
		if age < 0 || age > supplementalASNCacheMaxStale || !libraryCacheRevisionMatches(lib, fileName) {
			return false
		}
		if _, err := countScannableASNPrefixes(fileName); err != nil {
			return false
		}
	}
	return true
}

func routeEvidenceBGPOriginCachesReady(dataDir string) bool {
	for _, asn := range routeEvidenceASNs {
		lib, ok := findBGPASNLibrary(asn)
		if !ok || strings.TrimSpace(lib.CacheRevision) == "" {
			return false
		}
		fileName := dataPathUnder(dataDir, lib.Name)
		info, err := os.Stat(fileName)
		if err != nil || info.IsDir() || info.Size() == 0 {
			return false
		}
		age := time.Since(info.ModTime())
		if age < 0 || age > supplementalASNCacheMaxStale || !libraryCacheRevisionMatches(lib, fileName) {
			return false
		}
		if _, err := countScannableASNPrefixes(fileName); err != nil {
			return false
		}
	}
	return true
}

func findBGPASNLibrary(asn string) (ipLibrary, bool) {
	asn = strings.ToUpper(strings.TrimSpace(asn))
	for _, lib := range ipLibs {
		if strings.EqualFold(strings.TrimSpace(lib.BGPASN), asn) && strings.EqualFold(strings.TrimSpace(lib.Format), "CIDR") {
			return lib, true
		}
	}
	return ipLibrary{}, false
}

func ensureASNPrefixCacheFile(fileName string, lib ipLibrary) error {
	asn := strings.ToUpper(strings.TrimSpace(lib.BGPASN))
	if asn == "" {
		return errors.New("BGP ASN 未配置")
	}
	validCache := false
	cacheAge := time.Duration(-1)
	if info, err := os.Stat(fileName); err == nil && !info.IsDir() && info.Size() > 0 {
		cacheAge = time.Since(info.ModTime())
		revisionOK := libraryCacheRevisionMatches(lib, fileName)
		if !revisionOK && strings.TrimSpace(lib.CacheRevision) != "" {
			printf("%s 本地 BGP 前缀缓存缺少当前版本标记，旧网段不参与 ASN 判断，将重新获取权威前缀。\n", asn)
		}
		if revisionOK && cacheAge >= 0 && cacheAge <= supplementalASNCacheMaxStale {
			if _, readErr := countScannableASNPrefixes(fileName); readErr == nil {
				validCache = true
			}
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("检查缓存失败: %w", err)
	}

	if validCache && cacheAge < supplementalASNCacheFreshFor {
		printf("%s BGP 证据缓存仍在 24 小时有效期内。\n", asn)
		return nil
	}

	ripeURL := ""
	if len(lib.URLs) > 0 {
		ripeURL = lib.URLs[0]
	}
	printf("独立更新 %s BGP 前缀证据（IPVerse IPv4/IPv6 + RIPEstat + RouteViews）...\n", asn)
	if err := downloadCombinedASNCIDRLibrary(fileName, asn, ripeURL); err != nil {
		if validCache {
			printf("%s BGP 更新失败，回退到最近 7 天内且版本已验证的缓存（可能未包含最新路由变化）。\n", asn)
			return nil
		}
		return fmt.Errorf("更新失败且没有 7 天内版本有效的缓存: %w", err)
	}
	if err := writeLibraryCacheRevision(lib, fileName); err != nil {
		return fmt.Errorf("写入 %s BGP 缓存版本标记失败: %w", asn, err)
	}
	if count, err := countScannableASNPrefixes(fileName); err != nil {
		return fmt.Errorf("更新后的 %s BGP 缓存校验失败: %w", asn, err)
	} else {
		printf("%s 独立 BGP 证据缓存已就绪：%d 条有效前缀。\n", asn, count)
	}
	return nil
}

func countScannableASNPrefixes(fileName string) (int, error) {
	file, err := os.Open(fileName)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	count := 0
	for scanner.Scan() {
		prefix, parseErr := netip.ParsePrefix(strings.TrimSpace(scanner.Text()))
		if parseErr == nil && isScannableAnnouncedPrefix(prefix.Masked()) {
			count++
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	if count == 0 {
		return 0, errors.New("没有可扫描的有效 BGP CIDR 前缀")
	}
	return count, nil
}

func rememberCandidateASNPrefixes(fileName, asn, org string) error {
	file, err := os.Open(fileName)
	if err != nil {
		return err
	}
	defer file.Close()
	info := candidateASNInfo{ASN: strings.ToUpper(strings.TrimSpace(asn)), Org: strings.TrimSpace(org), Source: "IPVerse / RIPEstat / RouteViews / 补充 BGP 种子前缀匹配"}
	if candidateASNPrefixIndex == nil {
		candidateASNPrefixIndex = make(map[netip.Prefix]candidateASNInfo)
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	valid := 0
	for scanner.Scan() {
		prefix, parseErr := netip.ParsePrefix(strings.TrimSpace(scanner.Text()))
		if parseErr != nil {
			continue
		}
		prefix = prefix.Masked()
		if !isScannableAnnouncedPrefix(prefix) {
			continue
		}
		// A valid prefix remains useful even when it is already indexed. In
		// particular, a second ASN may make it ambiguous; that is not an empty
		// or invalid cache and must not be reported as a load failure.
		valid++
		if existing, exists := candidateASNPrefixIndex[prefix]; exists {
			if existing.ASN != info.ASN {
				existing.ASN = ""
				existing.Org = "多起源前缀"
				existing.Source = "RIPEstat 多 ASN 重叠；不自动标注"
				candidateASNPrefixIndex[prefix] = existing
			}
			continue
		}
		candidateASNPrefixIndex[prefix] = info
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if valid == 0 {
		return errors.New("ASN 前缀缓存中没有有效 CIDR")
	}
	return nil
}

func matchCandidateASNPrefix(rawIP string) (candidateASNInfo, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return candidateASNInfo{}, false
	}
	addr = addr.Unmap()
	// Longest-prefix lookup is O(32) for IPv4 / O(128) for IPv6 instead of
	// scanning every cached BGP prefix for every result row.
	for bits := addr.BitLen(); bits >= 0; bits-- {
		prefix := netip.PrefixFrom(addr, bits).Masked()
		if info, ok := candidateASNPrefixIndex[prefix]; ok {
			// A prefix originated by multiple selected ASNs is ambiguous. Do not
			// make a false positive ASN assertion; let external ISP lookup fill it.
			return info, info.ASN != ""
		}
	}
	return candidateASNInfo{}, false
}

type location struct {
	Iata   string  `json:"iata"`
	Lat    float64 `json:"lat"`
	Lon    float64 `json:"lon"`
	Cca2   string  `json:"cca2"`
	Region string  `json:"region"`
	City   string  `json:"city"`
}

func run(preProbeGate func(context.Context) error) error {
	routeEvidencePrepared := false
	if err := runCtx.Err(); err != nil {
		return err
	}
	if err := validateFlags(); err != nil {
		return err
	}
	if config.DownloadIPLib {
		return updateIPLibs()
	}
	countries = parseLocationFilterCodes(config.Countries)
	excludedCountries = parseLocationFilterCodes(config.ExcludedCountries)
	if !config.CheckGPT && !config.SkipNetworkCheck && !autoNetworkDetection() {
		return nil
	}
	if strings.TrimSpace(config.DirectIP) == "" && len(config.InputFiles) == 0 && len(config.InputSources) == 0 {
		if err := resolveInputFile(); err != nil {
			return err
		}
	}
	needsCountryMetadata := hasCountryLocationFilter(countries) || hasCountryLocationFilter(excludedCountries)
	if err := locationsJsonDownload(); err != nil {
		if needsCountryMetadata {
			return err
		}
		printf("\033[33m位置数据库不可用，继续检测；国家和城市信息将显示未知: %v\033[0m\n", err)
	}
	if len(locationMap) == 0 && needsCountryMetadata {
		return errors.New("位置数据库不可用，无法执行国家筛选")
	}

	baseLens = len(fmt.Sprintf("-IP %-15s 端口 %-5d 位置:%2s %3s 延迟 %3d ms [ %-3d ms ]\n", "255.255.255.255", 65001, "US", "SJX", 999, 999))
	var jobs []probeJob
	direct := strings.TrimSpace(config.DirectIP)
	var sourceFailures []error
	if direct != "" {
		targets, err := parseIPTargetsWithPortsLimited(strings.NewReader(strings.ReplaceAll(direct, ",", "\n")), defaultPorts(config), config.MaxCandidates)
		if err != nil {
			return fmt.Errorf("解析直接检测 IP 失败: %w", err)
		}
		jobs = makeProbeJobs(targets, config.EnableTLS)
		if len(config.InputFiles) == 0 && len(config.InputSources) == 0 {
			config.OutputFile = dataPath("result_TestIP.csv")
		} else {
			config.OutputFile = "result_MultiSource.csv"
		}
	}
	// Direct IP is a source of its own, not an exclusive scan mode. When
	// custom files/URLs or built-in sources are also selected, merge them
	// with the manually entered targets and deduplicate by IP:port.
	if direct == "" || len(config.InputFiles) > 0 || len(config.InputSources) > 0 {
		if direct != "" {
			config.OutputFile = "result_MultiSource.csv"
		} else if len(config.InputFiles) > 0 {
			if len(config.InputFiles) == 1 && len(config.InputSources) == 0 {
				resetOutFileName(config.InputFiles[0])
			} else {
				config.OutputFile = "result_MultiSource.csv"
			}
		} else if len(config.InputSources) == 0 {
			resetOutFileName(config.File)
		}

		if len(config.InputFiles) > 0 {
			selectedJobs, err := loadSelectedIPLibraries(config.InputFiles)
			if err != nil {
				if len(config.InputSources) == 0 && len(jobs) == 0 {
					return fmt.Errorf("加载所选 IP 库失败: %w", err)
				}
				printf("所选内置来源暂时不可用，继续使用其他已选来源：%v\n", err)
				sourceFailures = append(sourceFailures, fmt.Errorf("内置来源: %w", err))
			} else {
				seen := make(map[IPPort]struct{}, len(jobs))
				for _, job := range jobs {
					seen[job.IPPort] = struct{}{}
				}
				for _, job := range selectedJobs {
					appendUniqueProbeJob(&jobs, seen, job)
				}
			}
		} else if len(config.InputSources) == 0 && strings.EqualFold(filepath.Ext(config.File), ".zip") {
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
		} else if len(config.InputSources) == 0 {
			var err error
			jobs, err = loadProbeJobs(config.File, effectiveTLS(config.File, config.EnableTLS))
			if err != nil {
				return err
			}
		}

		if len(config.InputSources) > 0 {
			seen := make(map[IPPort]struct{}, len(jobs))
			for _, job := range jobs {
				seen[job.IPPort] = struct{}{}
			}
			for _, source := range config.InputSources {
				if err := runCtx.Err(); err != nil {
					return err
				}
				sourceJobs, sourceErr := loadCustomInputSourceJobs(source)
				if sourceErr != nil {
					printf("跳过自定义来源 %q：%v\n", source, sourceErr)
					sourceFailures = append(sourceFailures, fmt.Errorf("%s: %w", source, sourceErr))
					continue
				}
				before := len(jobs)
				for _, job := range sourceJobs {
					appendUniqueProbeJob(&jobs, seen, job)
				}
				printf("自定义来源 %s：读取 %d 个 IP:端口任务，新增 %d 个\n", filepath.Base(source), len(sourceJobs), len(jobs)-before)
			}
			if direct != "" || len(config.InputFiles) > 0 || len(config.InputSources) > 1 {
				config.OutputFile = "result_MultiSource.csv"
			} else if len(config.InputFiles) == 0 && len(config.InputSources) == 1 && config.OutputFile == "result.csv" {
				resetOutFileName(config.InputSources[0])
			}
			if len(jobs) == 0 && len(sourceFailures) > 0 {
				return fmt.Errorf("所选文件 / HTTP(S) / 内置来源均加载失败: %w", errors.Join(sourceFailures...))
			}
		}
		config.OutputFile = dataPath(config.OutputFile)
	}
	if !config.UseIPv6 {
		before := len(jobs)
		jobs = filterProbeJobsIPv6(jobs, false)
		if skipped := before - len(jobs); skipped > 0 {
			printf("IPv6 开关已关闭：从 IP 地址库过滤 %d 个 IPv6 IP:端口任务。\n", skipped)
		}
	}
	if len(jobs) == 0 {
		if !config.UseIPv6 {
			return errors.New("所选 IP 地址库没有可用的 IPv4 候选；如需扫描 IPv6，请开启 IPv6 开关")
		}
		return errors.New("没有读取到有效的 IP 地址")
	}
	if config.MaxCandidates > 0 {
		limited := limitProbeJobsByIP(jobs, config.MaxCandidates)
		if len(limited) < len(jobs) {
			printf("候选 IP 超过上限，按 %d 个唯一 IP 截取；保留这些 IP 的全部端口任务\n", config.MaxCandidates)
			jobs = limited
		}
	}
	// Load optional route-evidence datasets while the user's current network
	// proxy/VPN is still available. The UI confirmation is deliberately placed
	// after all source preparation and immediately before direct candidate probes.
	if config.PremiumRouteTraceEnabled && preProbeGate != nil {
		ensureASNPrefixCaches(routeEvidenceASNCacheLibraries(), config.DataDir)
		routeEvidencePrepared = true
	}
	if preProbeGate != nil {
		if err := preProbeGate(runCtx); err != nil {
			return err
		}
	}
	totalCandidates = len(jobs)
	uniqueIPs := uniqueProbeIPCount(jobs)

	candidateLimitLabel := "不限"
	if config.MaxCandidates > 0 {
		candidateLimitLabel = strconv.Itoa(config.MaxCandidates)
	}
	printf("\n候选解析完成：%d 个唯一 IP，生成 %d 个 IP:端口检测任务（以上是实际候选数量，不是并发数）。自定义手动列表/文件/链接中的 CIDR 已按地址顺序展开，不受每前缀随机抽样数影响；内置 CIDR 地址库仍按每前缀最多 %d 个 IP 随机抽样。全局候选上限 %s；超出时按上限截取。开始 TCP/HTTP 延迟检测...\n\n", uniqueIPs, len(jobs), config.CIDRSamples, candidateLimitLabel)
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
	deferPremiumRoute := shouldDeferPremiumRouteTrace(config.PremiumRouteTraceEnabled, config.DeferPremiumRouteUntilProxyIP, totalResultChan)
	if config.PremiumRouteTraceEnabled && runCtx.Err() == nil {
		if deferPremiumRoute {
			printf("已启用 ProxyIP 检测：线路检测延后至 ProxyIP 检测完成后执行，避免重复追踪。\n")
		} else {
			totalResultChan = tracePremiumRouteResults(runCtx, totalResultChan, config.DataDir, routeEvidencePrepared, config.PremiumRouteConcurrency)
		}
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
	} else if len(NormalizeDefaultPorts(config.DefaultPorts)) != len(config.DefaultPorts) {
		return errors.New("默认端口必须在 1–65535 之间，且不能重复")
	}
	if len(NormalizeCustomHTTPSPorts(config.CustomHTTPSPorts)) != len(config.CustomHTTPSPorts) {
		return errors.New("自定义 HTTPS 端口必须为 1–65535 之间的唯一端口，且不能重复 Cloudflare 内置端口")
	}
	if config.MaxThreads < 1 {
		config.MaxThreads = 1
	}
	if config.MaxThreads > 1000 {
		config.MaxThreads = 1000
		printf("并发线程数超过安全上限，已限制为 1000\n")
	}
	if config.SpeedTestThreads < 0 {
		return errors.New("-speedtest 不能小于 0")
	}
	if config.PremiumRouteConcurrency <= 0 {
		config.PremiumRouteConcurrency = DefaultPremiumRouteConcurrency
	}
	if config.PremiumRouteConcurrency > MaxPremiumRouteConcurrency {
		config.PremiumRouteConcurrency = MaxPremiumRouteConcurrency
		printf("线路检测并发超过安全上限，已限制为 %d\n", MaxPremiumRouteConcurrency)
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

// parseLocationFilterCodes accepts a mixture of ISO 3166-1 alpha-2 country
// codes and Cloudflare three-letter POP codes. Matching is case-insensitive.
func parseLocationFilterCodes(value string) map[string]struct{} {
	result := make(map[string]struct{})
	for _, code := range strings.Split(value, ",") {
		if code = strings.ToUpper(strings.TrimSpace(code)); code != "" {
			result[code] = struct{}{}
		}
	}
	return result
}

func hasCountryLocationFilter(values map[string]struct{}) bool {
	for code := range values {
		if len(code) == 2 {
			return true
		}
	}
	return false
}

// locationMatchesFilters treats country and POP selections as alternatives:
// matching either the location's country code or its Cloudflare colo code is
// sufficient. Any matching exclusion takes precedence over an inclusion.
func locationMatchesFilters(colo string, loc location, include, exclude map[string]struct{}) bool {
	if containsIgnoreCase(exclude, colo) || containsIgnoreCase(exclude, loc.Cca2) {
		return false
	}
	if len(include) == 0 {
		return true
	}
	return containsIgnoreCase(include, colo) || containsIgnoreCase(include, loc.Cca2)
}

// locationPassesFilters preserves the previous fail-closed behavior when
// country metadata is unavailable, while allowing an explicit POP-only filter
// to work directly from the colo code returned by Cloudflare.
func locationPassesFilters(colo string, loc location, known bool, include, exclude map[string]struct{}) bool {
	if len(include)+len(exclude) == 0 {
		return true
	}
	if containsIgnoreCase(exclude, colo) {
		return false
	}
	if !known {
		// Without a country mapping, country exclusions cannot be evaluated
		// safely. An exact POP inclusion/exclusion remains directly verifiable.
		if hasCountryLocationFilter(exclude) {
			return false
		}
		if containsIgnoreCase(include, colo) {
			return true
		}
		if hasCountryLocationFilter(include) {
			return false
		}
		return len(include) == 0
	}
	return locationMatchesFilters(colo, loc, include, exclude)
}

// loadCustomInputSourceJobs loads one manually-added local path or HTTP(S) URL.
// Multiple sources are merged by run(); endpoint deduplication is applied there.
func loadCustomInputSourceJobs(source string) ([]probeJob, error) {
	fileName, err := resolveCustomInputSource(source)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(filepath.Ext(fileName), ".zip") || isZipFile(fileName) {
		base := strings.TrimSuffix(filepath.Base(fileName), filepath.Ext(fileName))
		if base == "" || base == "." {
			base = "Custom"
		}
		unzipName := dataPath("ip_custom_" + cases.Title(language.English).String(base) + "_" + strconv.FormatInt(time.Now().UnixNano(), 10) + "_unZiped.txt")
		fileInfos, unzipErr := task.UnZip2txtFile(fileName, unzipName)
		if unzipErr != nil {
			return nil, fmt.Errorf("解压 ZIP 文件失败: %w", unzipErr)
		}
		if len(fileInfos) > 0 {
			jobs, parseErr := parseASNFiles(fileInfos)
			if parseErr != nil {
				return nil, fmt.Errorf("解析 ZIP 内 ASN 文件失败: %w", parseErr)
			}
			return jobs, nil
		}
		jobs, loadErr := loadProbeJobs(unzipName, effectiveTLS(source, config.EnableTLS))
		if loadErr != nil {
			return nil, loadErr
		}
		return jobs, nil
	}
	jobs, err := loadProbeJobs(fileName, effectiveTLS(source, config.EnableTLS))
	if err != nil {
		return nil, err
	}
	return jobs, nil
}

// resolveCustomInputSource validates and resolves a local file or downloads an
// HTTP(S) source into the application temp area without mutating config.File.
func resolveCustomInputSource(source string) (string, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		return "", errors.New("来源地址为空")
	}
	isWindowsDrivePath := len(source) >= 3 && ((source[0] >= 'A' && source[0] <= 'Z') || (source[0] >= 'a' && source[0] <= 'z')) && source[1] == ':' && (source[2] == '\\' || source[2] == '/')
	if parsed, err := url.Parse(source); err == nil && parsed.IsAbs() && !isWindowsDrivePath {
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", fmt.Errorf("不支持的 URL 协议 %q", parsed.Scheme)
		}
		if parsed.Host == "" {
			return "", errors.New("HTTP(S) 地址缺少主机名")
		}
		ext := strings.ToLower(filepath.Ext(parsed.Path))
		if ext != ".zip" {
			ext = ".txt"
		}
		dir := filepath.Join(tempRootDir(), "CloudflareBestIP", "ip-lists")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", fmt.Errorf("创建自定义 IP 库缓存目录失败: %w", err)
		}
		fileName := filepath.Join(dir, "custom-"+strconv.FormatInt(time.Now().UnixNano(), 10)+ext)
		if err := downloadFile(parsed.String(), fileName); err != nil {
			return "", fmt.Errorf("下载 HTTP(S) 来源失败: %w", err)
		}
		if isZipFile(fileName) && !strings.EqualFold(filepath.Ext(fileName), ".zip") {
			zipName := strings.TrimSuffix(fileName, filepath.Ext(fileName)) + ".zip"
			if err := os.Rename(fileName, zipName); err != nil {
				return "", fmt.Errorf("识别 ZIP 文件失败: %w", err)
			}
			fileName = zipName
		}
		return fileName, nil
	}

	fileName := source
	if !filepath.IsAbs(fileName) && strings.TrimSpace(config.DataDir) != "" {
		privatePath := dataPath(fileName)
		if _, statErr := os.Stat(privatePath); statErr == nil {
			fileName = privatePath
		}
	}
	if _, err := os.Stat(fileName); err != nil {
		return "", fmt.Errorf("文件不存在或无法访问: %w", err)
	}
	return fileName, nil
}

func resolveInputFile() error {
	// Legacy "all" values are migrated to the official Cloudflare IPv4 + IPv6
	// bundle in Run before input resolution; this function never expands a
	// cross-category source collection.
	if strings.EqualFold(strings.TrimSpace(config.File), "all") {
		config.File = cidrBlindScanBundleID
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

func ipLibrarySelectionCategory(id string) (string, bool) {
	id = legacyIPLibraryID(id)
	switch strings.ToLower(id) {
	case cidrBlindScanBundleID:
		return "cidr", true
	case optimizedLineBundleID:
		return "optimized", true
	}
	for _, library := range ipLibs {
		if !strings.EqualFold(library.Name, id) {
			continue
		}
		switch library.Category {
		case "official-cidr", "line-cidr":
			return "cidr", true
		case "optimized-line":
			return "optimized", true
		case "tri-network-cdn":
			return "tri-network", true
		case "community-cdn":
			return "community", true
		default:
			return library.Category, true
		}
	}
	return "", false
}

func validateSelectedIPLibraryCategory(ids []string) error {
	category := ""
	for _, id := range ids {
		current, exists := ipLibrarySelectionCategory(id)
		if !exists {
			continue // loadSelectedIPLibraries reports unknown IDs with their original name.
		}
		if category == "" {
			category = current
			continue
		}
		if current != category {
			return errors.New("不能跨分类合并 IP 来源；请只选择当前分类中的来源")
		}
	}
	return nil
}

func normalizeSelectedIPLibraryIDs(ids []string) []string {
	unique := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, rawID := range ids {
		id := legacyIPLibraryID(rawID)
		if id == "" {
			continue
		}
		// Older versions exposed a cross-category "all" action that fetched a
		// very large collection of sources. Migrate it to the bounded official
		// Cloudflare IPv4 + IPv6 scan instead of retaining that expensive behavior.
		if strings.EqualFold(id, "all") {
			id = cidrBlindScanBundleID
		}
		folded := strings.ToLower(id)
		if _, exists := seen[folded]; exists {
			continue
		}
		seen[folded] = struct{}{}
		unique = append(unique, id)
	}
	if len(unique) <= 1 {
		return unique
	}

	// The bundled official blind scan is a deliberate, exclusive choice. The
	// separately listed IPv4 and IPv6 official ranges remain independently
	// selectable and may be selected together when the user wants both feeds
	// without the bundle action.
	for _, id := range unique {
		if strings.EqualFold(id, cidrBlindScanBundleID) {
			return []string{cidrBlindScanBundleID}
		}
	}
	return unique
}

func selectedRouteEvidenceASNs() []string {
	if strings.TrimSpace(config.DirectIP) != "" {
		return nil
	}
	ids := append([]string(nil), config.InputFiles...)
	if len(ids) == 0 && strings.TrimSpace(config.File) != "" {
		ids = []string{config.File}
	}
	ids = normalizeSelectedIPLibraryIDs(ids)
	if len(ids) == 0 || strings.EqualFold(ids[0], "all") {
		return nil
	}
	selectedIDs := make([]string, 0, len(ids))
	for _, id := range ids {
		if members := ipLibraryBundleMembers(id); len(members) > 0 {
			selectedIDs = append(selectedIDs, members...)
		} else {
			selectedIDs = append(selectedIDs, legacyIPLibraryID(id))
		}
	}
	seen := make(map[string]struct{})
	var targets []string
	for _, lib := range ipLibs {
		selected := false
		for _, id := range selectedIDs {
			if strings.EqualFold(lib.Name, id) {
				selected = true
				break
			}
		}
		if !selected {
			continue
		}
		asn := strings.ToUpper(strings.TrimSpace(lib.CSVASN))
		if asn == "" {
			asn = strings.ToUpper(strings.TrimSpace(lib.BGPASN))
		}
		if asn != "AS4809" && asn != "AS58807" {
			continue
		}
		if _, exists := seen[asn]; exists {
			continue
		}
		seen[asn] = struct{}{}
		targets = append(targets, asn)
	}
	sort.Strings(targets)
	return targets
}

func loadSelectedIPLibraries(ids []string) ([]probeJob, error) {
	ids = normalizeSelectedIPLibraryIDs(ids)
	if len(ids) == 0 {
		return nil, errors.New("没有选择 CDN IP 库；请选择来源或导入本地文件")
	}
	if err := validateSelectedIPLibraryCategory(ids); err != nil {
		return nil, err
	}

	selected := make([]ipLibrary, 0, len(ids))
	selectedNames := make(map[string]struct{}, len(ids))
	appendLibrary := func(id string) error {
		for index := range ipLibs {
			if !strings.EqualFold(ipLibs[index].Name, id) {
				continue
			}
			if !librarySupportsMode(ipLibs[index], "cdn") {
				return fmt.Errorf("%s 不是 CDN 扫描来源", ipLibs[index].Label)
			}
			folded := strings.ToLower(ipLibs[index].Name)
			if _, exists := selectedNames[folded]; !exists {
				selectedNames[folded] = struct{}{}
				selected = append(selected, ipLibs[index])
			}
			return nil
		}
		return fmt.Errorf("未知的内置 IP 库: %s", id)
	}

	for _, id := range ids {
		members := ipLibraryBundleMembers(id)
		if len(members) == 0 {
			members = []string{legacyIPLibraryID(id)}
		}
		for _, memberID := range members {
			if err := appendLibrary(memberID); err != nil {
				return nil, err
			}
		}
	}
	if len(selected) == 0 {
		return nil, errors.New("所选来源没有可用的 CDN 地址库")
	}
	return loadIPLibrarySetJobs(selected)
}

func filterProbeJobsIPv6(jobs []probeJob, useIPv6 bool) []probeJob {
	if useIPv6 {
		return jobs
	}
	filtered := jobs[:0]
	for _, job := range jobs {
		addr, err := netip.ParseAddr(strings.TrimSpace(job.IP))
		if err == nil && addr.Unmap().Is6() {
			continue
		}
		filtered = append(filtered, job)
	}
	return filtered
}

func loadIPLibrarySetJobs(libraries []ipLibrary) ([]probeJob, error) {
	ensureASNPrefixCaches(libraries, config.DataDir)
	loadCachedCandidateASNPrefixes()
	buckets := make([][]probeJob, 0, len(libraries))
	var failures []error
	sourceCandidateLimit := config.MaxCandidates
	if sourceCandidateLimit > 0 && len(libraries) > 1 {
		sourceCandidateLimit = (sourceCandidateLimit + len(libraries) - 1) / len(libraries)
	}
	type libraryCheckResult struct{ err error }
	checkResults := make([]libraryCheckResult, len(libraries))
	semaphore := make(chan struct{}, 4)
	var checkWG sync.WaitGroup
	for index, lib := range libraries {
		index, lib := index, lib
		checkWG.Add(1)
		go func() {
			defer checkWG.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()
			checkResults[index].err = checkIPLib(lib)
		}()
	}
	checkWG.Wait()

	for index, lib := range libraries {
		if err := checkResults[index].err; err != nil {
			printf("跳过无法获取的地址库 %s: %v\n", lib.Name, err)
			failures = append(failures, fmt.Errorf("%s: %w", lib.Name, err))
			continue
		}
		path := dataPath(lib.Name)
		isCIDRSource := strings.EqualFold(lib.Format, "CIDR")
		prefixASN := lib.BGPASN
		if prefixASN != "" {
			// Keep cache reads consistent with on-demand BGP refreshes from
			// the line-trace service.
			asnPrefixCacheMu.Lock()
			rememberErr := rememberCandidateASNPrefixes(path, prefixASN, lib.Provider)
			asnPrefixCacheMu.Unlock()
			if err := rememberErr; err != nil {
				printf("ASN 前缀标注暂不可用 %s: %v\n", lib.Name, err)
			}
		}
		var current []probeJob
		var err error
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
		} else if isCIDRSource {
			perPrefix := config.CIDRSamples
			if estimate, estimateErr := estimateCIDRAddressSpace(path); estimateErr == nil {
				printf("CIDR 地址空间估算 %s：%d 个前缀，IPv4 %s 个地址，IPv6 %s 个地址；本来源候选上限 %d，每前缀抽样上限 %d。网段地址总量不等于本次抽样量。\n",
					lib.Label, estimate.PrefixCount, formatAddressCount(estimate.IPv4), formatAddressCount(estimate.IPv6), sourceCandidateLimit, perPrefix)
			}
			current, err = loadCIDRProbeJobs(path, perPrefix, sourceCandidateLimit)
		} else {
			current, err = loadProbeJobsWithLimit(path, effectiveTLS(lib.Name, config.EnableTLS), sourceCandidateLimit)
		}
		if err != nil {
			printf("跳过无法解析的地址库 %s: %v\n", lib.Name, err)
			failures = append(failures, fmt.Errorf("%s: %w", lib.Name, err))
			continue
		}
		if len(current) > 0 {
			printf("来源 %s：生成 %d 个候选 IP（%d 个 IP:端口任务）\n", lib.Label, uniqueProbeIPCount(current), len(current))
			if lib.CSVASN != "" {
				rememberCandidateASNFromEvidence(path, current, lib)
			}
			buckets = append(buckets, current)
		}
	}

	// Make every built-in community CDN list available first. checkIPLib only
	// downloads missing/expired files; fresh files are reused from data/ip-lists.
	// The following ASN pass itself is local-only and does not probe the network.
	needsCommunityASNFilter := false
	for _, lib := range libraries {
		targetASN := strings.ToUpper(strings.TrimSpace(lib.CSVASN))
		if targetASN == "AS4809" || targetASN == "AS58807" {
			needsCommunityASNFilter = true
			break
		}
	}
	if needsCommunityASNFilter {
		prepareCommunityCandidateCaches()
	}

	// Local-only origin-ASN prefilter: reuse the community files now cached in
	// data/ip-lists and the local BGP longest-prefix index. It performs no DNS,
	// HTTP, socket, ping, or traceroute operations. Only exact origin-ASN
	// matches are admitted; Cloudflare official Anycast (normally AS13335) is
	// counted but explicitly excluded from CN2/CMIN2 origin pools.
	for _, lib := range libraries {
		targetASN := strings.ToUpper(strings.TrimSpace(lib.CSVASN))
		if targetASN != "AS4809" && targetASN != "AS58807" {
			continue
		}
		communityJobs, stats := loadCommunityCandidatesByOriginASN(targetASN, config.DataDir)
		printf("社区优选 IP 本地 ASN 快速预筛（无网络）：缓存来源 %d 个、读取 %d 个唯一 IP；Cloudflare 官方网段 %d 个；%s 精确起源 ASN 命中 %d 个；其他/未知 ASN %d 个。追加 %d 个候选。\n",
			stats.Sources, stats.UniqueIPs, stats.CloudflareOfficial, targetASN, stats.TargetMatches, stats.OtherOrUnknown, len(communityJobs))
		if len(communityJobs) > 0 {
			buckets = append(buckets, communityJobs)
		}
	}

	// Round-robin across selected sources so a large BGP range cannot consume
	// the entire candidate budget before curated community sources are represented.
	jobs := make([]probeJob, 0)
	seen := make(map[IPPort]struct{})
	selectedIPs := make(map[string]struct{})
	maxLen := 0
	for _, bucket := range buckets {
		maxLen = max(maxLen, len(bucket))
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
			return nil, fmt.Errorf("所选来源均没有可用候选: %w", errors.Join(failures...))
		}
		return nil, errors.New("所选 IP 库没有有效 IP")
	}
	printf("IP 库合并完成：%d 个唯一 IP，%d 个 IP:端口检测目标", len(selectedIPs), len(jobs))
	if len(failures) > 0 {
		printf("；%d 个来源获取失败（其余来源继续扫描）", len(failures))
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

func isCIDRLibrary(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	for _, lib := range ipLibs {
		if !strings.EqualFold(filepath.Base(lib.Name), base) {
			continue
		}
		if strings.EqualFold(lib.Format, "CIDR") {
			return true
		}
	}
	return isOfficialCloudflareCIDRLibrary(name)
}

func loadCIDRProbeJobs(fileName string, perPrefixLimit, candidateLimit int) ([]probeJob, error) {
	file, err := os.Open(fileName)
	if err != nil {
		return nil, fmt.Errorf("打开 CIDR 地址库失败: %w", err)
	}
	defer file.Close()
	targets, err := parseCIDRWithPorts(file, defaultPorts(config), candidateLimit, perPrefixLimit)
	if err != nil {
		return nil, fmt.Errorf("解析 ASN / CIDR 地址库失败: %w", err)
	}
	return makeProbeJobs(targets, config.EnableTLS), nil
}

func loadOfficialCloudflareCIDRJobs(fileName string, perPrefixLimit int) ([]probeJob, error) {
	return loadCIDRProbeJobs(fileName, perPrefixLimit, config.MaxCandidates)
}

func loadProbeJobs(fileName string, tls bool) ([]probeJob, error) {
	return loadProbeJobsWithLimit(fileName, tls, config.MaxCandidates)
}

func loadProbeJobsWithLimit(fileName string, tls bool, candidateLimit int) ([]probeJob, error) {
	file, err := os.Open(fileName)
	if err != nil {
		return nil, fmt.Errorf("打开 IP 文件失败: %w", err)
	}
	defer file.Close()
	var targets []IPPort
	if isCIDRLibrary(fileName) {
		targets, err = parseCIDRWithPorts(file, defaultPorts(config), candidateLimit, config.CIDRSamples)
	} else {
		targets, err = parseIPTargetsWithPortsLimited(file, defaultPorts(config), candidateLimit)
	}
	if err != nil {
		return nil, fmt.Errorf("读取 IP 文件失败: %w", err)
	}
	return makeProbeJobs(targets, tls), nil
}

func parseASNFiles(fileInfos []task.FileInfo) ([]probeJob, error) {
	return parseASNFilesWithLimit(fileInfos, config.MaxCandidates)
}

func parseASNFilesWithLimit(fileInfos []task.FileInfo, candidateLimit int) ([]probeJob, error) {
	jobs := make([]probeJob, 0)
	seen := make(map[IPPort]struct{})
	selectedIPs := make(map[string]struct{})
	for _, info := range fileInfos {
		ports := defaultPorts(config)
		if info.Port >= 1 && info.Port <= 65535 {
			// ZIP entry metadata carries an explicit source port; preserve it.
			ports = []int{info.Port}
		}
		remaining := 0
		if candidateLimit > 0 {
			remaining = candidateLimit - len(selectedIPs)
			if remaining <= 0 {
				return jobs, nil
			}
		}
		targets, err := parseIPTargetsWithPortsLimited(bytes.NewReader(info.Content), ports, remaining)
		if err != nil {
			return nil, fmt.Errorf("解析 ASN IP 列表失败: %w", err)
		}
		for _, target := range targets {
			if _, selected := selectedIPs[target.IP]; !selected {
				if candidateLimit > 0 && len(selectedIPs) >= candidateLimit {
					return jobs, nil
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
	if config.CIDRSamples < 1 {
		config.CIDRSamples = DefaultOptions().CIDRSamples
	}
	if config.MaxCandidates < 1 {
		config.MaxCandidates = DefaultOptions().MaxCandidates
	}
	config.DataDir = strings.TrimSpace(dataDir)
	defer func() { config = previous }()
	if err := EnsureDataLayout(config.DataDir); err != nil {
		return nil, err
	}
	return readProxyIPCandidates(fileName, fallbackPort, limit)
}

// ReadCustomProxyIPCandidatesWithDataDir parses one persisted custom file or
// HTTP(S) source with the same parser used by the CDN scanner. It deliberately
// returns IP:port targets only; TLS and other CDN probe metadata are irrelevant
// to ProxyIP/Mihomo candidate selection.
func ReadCustomProxyIPCandidatesWithDataDir(source string, fallbackPort int, dataDir string) ([]IPPort, error) {
	runMu.Lock()
	defer runMu.Unlock()
	previous := config
	defer func() { config = previous }()
	config.DataDir = strings.TrimSpace(dataDir)
	if fallbackPort < 1 || fallbackPort > 65535 {
		fallbackPort = 443
	}
	config.DefaultPort = fallbackPort
	config.DefaultPorts = []int{fallbackPort}
	if config.CIDRSamples < 1 {
		config.CIDRSamples = DefaultOptions().CIDRSamples
	}
	if config.MaxCandidates < 1 {
		config.MaxCandidates = DefaultOptions().MaxCandidates
	}
	if err := EnsureDataLayout(config.DataDir); err != nil {
		return nil, err
	}
	jobs, err := loadCustomInputSourceJobs(source)
	if err != nil {
		return nil, err
	}
	items := make([]IPPort, 0, len(jobs))
	seen := make(map[IPPort]struct{}, len(jobs))
	for _, job := range jobs {
		if job.IP == "" || job.Port < 1 || job.Port > 65535 {
			continue
		}
		if _, exists := seen[job.IPPort]; exists {
			continue
		}
		seen[job.IPPort] = struct{}{}
		items = append(items, job.IPPort)
	}
	if len(items) == 0 {
		return nil, errors.New("自定义来源中没有可用的 IP:端口候选")
	}
	return items, nil
}

// ProxyIPCandidateSource groups candidates by their registered source for the
// ProxyIP tab. Errors are kept per-source so one stale upstream does not block
// the other configured community libraries.
type ProxyIPCandidateSource struct {
	LibraryID  string
	Label      string
	Candidates []IPPort
	Error      string
}

// proxyIPLibraryPriority keeps known productive categories near the front of
// the ProxyIP source picker and the fair default merge. Missing premium-exit
// groups remain selectable but are visually/operationally secondary.
func proxyIPLibraryPriority(library ipLibrary) int {
	id := strings.ToLower(strings.TrimSpace(library.Name))
	switch {
	case strings.Contains(id, "proxyip-carrier"),
		strings.Contains(id, "proxyip-exit-dmit"),
		strings.Contains(id, "proxyip-exit-bandwagon"):
		return 0
	case strings.Contains(id, "proxyip-biz"),
		strings.Contains(id, "proxyip-gov"),
		strings.Contains(id, "proxyip-edu"),
		id == "ip_tg-proxyip.txt",
		strings.Contains(id, "proxyip-cf"):
		return 1
	case strings.Contains(id, "proxyip-exit-cmin2"),
		strings.Contains(id, "proxyip-exit-cmi"),
		strings.Contains(id, "proxyip-exit-cn2"),
		strings.Contains(id, "proxyip-exit-9929"),
		strings.Contains(id, "proxyip-exit-10099"):
		return 3
	default:
		return 2
	}
}

// ReadProxyIPCandidateSourcesWithDataDir refreshes/reads sources included in
// the default ProxyIP aggregate using the scanner's own cache and parser.
// Manual-only sources remain available through AvailableIPLibraries and
// ReadProxyIPCandidatesWithDataDir when the user explicitly selects them.
func ReadProxyIPCandidateSourcesWithDataDir(fallbackPort, perSourceLimit int, dataDir string) ([]ProxyIPCandidateSource, error) {
	runMu.Lock()
	defer runMu.Unlock()
	previous := config
	config.DataDir = strings.TrimSpace(dataDir)
	defer func() { config = previous }()
	if err := EnsureDataLayout(config.DataDir); err != nil {
		return nil, err
	}
	if fallbackPort < 1 || fallbackPort > 65535 {
		fallbackPort = 443
	}
	if perSourceLimit <= 0 {
		perSourceLimit = 250
	}
	libraries := make([]ipLibrary, 0)
	for _, library := range ipLibs {
		if libraryInDefaultProxyIPAggregate(library) {
			libraries = append(libraries, library)
		}
	}
	// Put sources that have produced practical candidates first. Empty or
	// sparse premium-exit groups stay available, but do not dominate the
	// default ProxyIP aggregate.
	sort.SliceStable(libraries, func(i, j int) bool {
		return proxyIPLibraryPriority(libraries[i]) < proxyIPLibraryPriority(libraries[j])
	})
	sources := make([]ProxyIPCandidateSource, len(libraries))
	semaphore := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for index, library := range libraries {
		index, library := index, library
		wg.Add(1)
		go func() {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()
			source := ProxyIPCandidateSource{LibraryID: library.Name, Label: library.Label}
			if err := checkIPLib(library); err != nil {
				source.Error = err.Error()
				sources[index] = source
				return
			}
			items, err := readProxyIPFile(dataPath(library.Name), fallbackPort, perSourceLimit)
			if err != nil {
				source.Error = err.Error()
			} else {
				source.Candidates = items
			}
			sources[index] = source
		}()
	}
	wg.Wait()
	for _, source := range sources {
		if source.Error != "" {
			printf("ProxyIP 候选来源 %s 获取/解析失败：%s\n", source.Label, source.Error)
			continue
		}
		printf("ProxyIP 候选来源 %s：读取 %d 个候选。\n", source.Label, len(source.Candidates))
	}
	return sources, nil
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
	if strings.EqualFold(fileName, carrierCIDRBundleID) {
		return nil, errors.New("运营商 CIDR 综合池已停用；请在网段盲扫分类中单独选择需要的运营商网段")
	}
	if strings.EqualFold(fileName, cidrBlindScanBundleID) {
		return nil, errors.New("Cloudflare 官方 IPv4 + IPv6 网段仅用于 CDN 盲扫，不能作为 ProxyIP 候选")
	}
	if fallbackPort < 1 || fallbackPort > 65535 {
		fallbackPort = 443
	}
	if strings.EqualFold(fileName, "all") {
		perSource := 250
		if limit > 0 {
			proxySources := 0
			for _, library := range ipLibs {
				if libraryInDefaultProxyIPAggregate(library) {
					proxySources++
				}
			}
			if proxySources > 0 {
				perSource = max(50, (limit+proxySources-1)/proxySources)
			}
		}
		var buckets [][]IPPort
		for _, library := range ipLibs {
			if !libraryInDefaultProxyIPAggregate(library) {
				continue
			}
			if err := checkIPLib(library); err != nil {
				printf("ProxyIP 候选来源 %s 跳过：%v\n", library.Label, err)
				continue
			}
			items, err := readProxyIPFile(dataPath(library.Name), fallbackPort, perSource)
			if err != nil {
				printf("ProxyIP 候选来源 %s 解析失败：%v\n", library.Label, err)
				continue
			}
			printf("ProxyIP 候选来源 %s：读取 %d 个候选。\n", library.Label, len(items))
			if len(items) > 0 {
				buckets = append(buckets, items)
			}
		}
		all := make([]IPPort, 0)
		seen := make(map[IPPort]struct{})
		maxLen := 0
		for _, bucket := range buckets {
			maxLen = max(maxLen, len(bucket))
		}
		for i := 0; i < maxLen; i++ {
			for _, bucket := range buckets {
				if i >= len(bucket) {
					continue
				}
				item := bucket[i]
				if _, exists := seen[item]; exists {
					continue
				}
				if limit > 0 && len(all) >= limit {
					return all, nil
				}
				seen[item] = struct{}{}
				all = append(all, item)
			}
		}
		if len(all) == 0 {
			return nil, errors.New("所有内置 ProxyIP 来源均未提供可解析候选")
		}
		return all, nil
	}
	// Retain compatibility for other legacy grouped source IDs. The retired
	// carrier-CIDR aggregate is rejected above and is never expanded here.
	if members := ipLibraryBundleMembers(fileName); len(members) > 0 {
		var combined []IPPort
		var failures []error
		for _, memberID := range members {
			var member *ipLibrary
			for index := range ipLibs {
				if strings.EqualFold(ipLibs[index].Name, memberID) {
					member = &ipLibs[index]
					break
				}
			}
			if member == nil || !librarySupportsMode(*member, "proxyip") {
				continue
			}
			if err := checkIPLib(*member); err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", member.Label, err))
				continue
			}
			items, err := readProxyIPFile(dataPath(member.Name), fallbackPort, limit)
			if err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", member.Label, err))
				continue
			}
			combined = append(combined, items...)
		}
		combined = dedupeIPPorts(combined, limit)
		if len(combined) > 0 {
			return combined, nil
		}
		if len(failures) > 0 {
			return nil, fmt.Errorf("所选组合来源没有可用候选：%w", errors.Join(failures...))
		}
		return nil, errors.New("所选组合来源没有可用于 ProxyIP 的网段候选")
	}

	// Built-in IDs resolve to the same categorized cache file as CDN scans.
	resolved := fileName
	builtIn := false
	for _, library := range ipLibs {
		if strings.EqualFold(fileName, library.Name) {
			builtIn = true
			if !librarySupportsMode(library, "proxyip") {
				return nil, fmt.Errorf("%s 不是 ProxyIP 候选来源；Cloudflare 官方 CDN 网段不能用作 ProxyIP", library.Label)
			}
			if err := checkIPLib(library); err != nil {
				return nil, err
			}
			resolved = dataPath(library.Name)
			break
		}
	}
	if !builtIn && !filepath.IsAbs(resolved) && config.DataDir != "" {
		candidate := filepath.Join(config.DataDir, resolved)
		if _, err := os.Stat(candidate); err == nil {
			resolved = candidate
		}
	}
	return readProxyIPFile(resolved, fallbackPort, limit)
}

func readProxyIPFile(resolved string, fallbackPort, limit int) ([]IPPort, error) {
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
