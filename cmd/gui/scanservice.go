package main

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/engine"
	"github.com/sinspired/CloudflareBestIP/internal/routeinfo"
	"github.com/wailsapp/wails/v3/pkg/application"
)

type ScanOptions struct {
	InputFile                string   `json:"inputFile"`
	InputFiles               []string `json:"inputFiles,omitempty"`
	InputSources             []string `json:"inputSources,omitempty"`
	DirectIP                 string   `json:"directIP"`
	ManualIPSelected         bool     `json:"manualIPSelected"`
	Port                     int      `json:"port"`
	DefaultPorts             []int    `json:"defaultPorts"`
	CustomHTTPSPorts         []int    `json:"customHttpsPorts"`
	MaxThreads               int      `json:"maxThreads"`
	SpeedTestThreads         int      `json:"speedTestThreads"`
	SpeedLimit               float64  `json:"speedLimit"`
	RequestNum               int      `json:"requestNum"`
	EnableTLS                bool     `json:"enableTLS"`
	TCPLimit                 int      `json:"tcpLimit"`
	HTTPLimit                int      `json:"httpLimit"`
	LossLimit                float64  `json:"lossLimit"`
	SpeedTestURL             string   `json:"speedTestURL"`
	SNIDomain                string   `json:"sniDomain"`
	HTTPHost                 string   `json:"httpHost"`
	ProbePath                string   `json:"probePath"`
	TCPAttempts              int      `json:"tcpAttempts"`
	SpeedTestRounds          int      `json:"speedTestRounds"`
	MultipleNum              float64  `json:"multipleNum"`
	Countries                string   `json:"countries"`
	ExcludedCountries        string   `json:"excludedCountries"`
	CIDRSamples              int      `json:"cidrSamples"`
	MaxCandidates            int      `json:"maxCandidates"`
	DownloadTestAll          bool     `json:"downloadTestAll"`
	DownloadTestEnabled      bool     `json:"downloadTestEnabled"`
	PremiumRouteTraceEnabled bool     `json:"premiumRouteTraceEnabled"`
	IPInfoAPIKey             string   `json:"ipInfoAPIKey"`
	IPInfoAPIKeyProxyCheck   string   `json:"ipInfoAPIKeyProxyCheck"`
	IPInfoAPIKeyIPLocate     string   `json:"ipInfoAPIKeyIPLocate"`
	IPInfoAPIKeyIPData       string   `json:"ipInfoAPIKeyIPData"`
}

type ScanProgress struct {
	Phase     string `json:"phase"`
	Done      int    `json:"done"`
	Total     int    `json:"total"`
	Alive     int    `json:"alive"`
	Qualified int    `json:"qualified"`
	Message   string `json:"message,omitempty"`
}

type ScanResult struct {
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
	SpeedTested                   bool                            `json:"speedTested"`
	SpeedPartial                  bool                            `json:"speedPartial"`
	SpeedError                    string                          `json:"speedError,omitempty"`
	Qualified                     bool                            `json:"qualified"`
	PremiumRouteStatus            string                          `json:"premiumRouteStatus,omitempty"`
	PremiumRouteError             string                          `json:"premiumRouteError,omitempty"`
	PremiumRouteASNDataReady      bool                            `json:"premiumRouteASNDataReady"`
	PremiumRouteSegments          []routeinfo.PremiumRouteSegment `json:"premiumRouteSegments,omitempty"`
	PremiumRouteHopDetails        []routeinfo.PremiumRouteHop     `json:"premiumRouteHopDetails,omitempty"`
	PremiumRouteMaxHops           int                             `json:"premiumRouteMaxHops,omitempty"`
	PremiumRouteDestinationTTL    int                             `json:"premiumRouteDestinationTtl,omitempty"`
	PremiumRouteReached           bool                            `json:"premiumRouteReached"`
	PremiumRouteMatchedTTLCount   int                             `json:"premiumRouteMatchedTTLCount,omitempty"`
	PremiumRouteMatchedResponders int                             `json:"premiumRouteMatchedResponders,omitempty"`
	PremiumRouteRIPEConfirmedTTLs int                             `json:"premiumRouteRipeConfirmedTtls,omitempty"`
}

type ScanSummary struct {
	Total            int          `json:"total"`
	Alive            int          `json:"alive"`
	Qualified        int          `json:"qualified"`
	SpeedTestEnabled bool         `json:"speedTestEnabled"`
	OutputFile       string       `json:"outputFile"`
	ElapsedSeconds   float64      `json:"elapsedSeconds"`
	Results          []ScanResult `json:"results"`
}

type ScanState struct {
	Running bool `json:"running"`
}

type ScanLog struct {
	Message string `json:"message"`
}

type ScanError struct {
	Message string `json:"message"`
}

type ScanService struct {
	app    *application.App
	mu     sync.Mutex
	cancel context.CancelFunc
}

func (s *ScanService) GetDefaults() ScanOptions {
	o := engine.DefaultOptions()
	return ScanOptions{
		InputFile: o.File, Port: o.DefaultPort, DefaultPorts: engine.DefaultCloudflarePorts(), CustomHTTPSPorts: nil, MaxThreads: o.MaxThreads,
		SpeedTestThreads: o.SpeedTestThreads, SpeedLimit: o.SpeedLimit,
		RequestNum: o.RequestNum, EnableTLS: o.EnableTLS, TCPLimit: o.TCPLimit,
		HTTPLimit: o.HTTPLimit, LossLimit: o.LossLimit, SpeedTestURL: o.SpeedTestURL,
		SNIDomain: o.SNIDomain, HTTPHost: o.HTTPHost, ProbePath: o.ProbePath, TCPAttempts: o.TCPAttempts, SpeedTestRounds: o.SpeedTestRounds,
		MultipleNum: o.MultipleNum, CIDRSamples: o.CIDRSamples, MaxCandidates: o.MaxCandidates,
		DownloadTestEnabled: true,
	}
}

func (s *ScanService) Start(options ScanOptions) error {
	defaults := s.GetDefaults()
	if options.InputFile == "" && len(options.InputFiles) == 0 && len(options.InputSources) == 0 && strings.TrimSpace(options.DirectIP) == "" {
		options.InputFile = defaults.InputFile
	}
	if options.Port == 0 {
		options.Port = defaults.Port
	}
	options.DefaultPorts = engine.NormalizeDefaultPorts(options.DefaultPorts)
	options.CustomHTTPSPorts = engine.NormalizeCustomHTTPSPorts(options.CustomHTTPSPorts)
	options.DefaultPorts = engine.IncludeCustomHTTPSPorts(options.DefaultPorts, options.CustomHTTPSPorts)
	if len(options.DefaultPorts) == 0 {
		options.DefaultPorts = append([]int(nil), defaults.DefaultPorts...)
	}
	if len(options.DefaultPorts) == 0 {
		options.DefaultPorts = engine.DefaultCloudflarePorts()
	}
	if options.MaxThreads == 0 {
		options.MaxThreads = defaults.MaxThreads
	}
	if options.RequestNum == 0 {
		options.RequestNum = defaults.RequestNum
	}
	if options.MultipleNum == 0 {
		options.MultipleNum = defaults.MultipleNum
	}
	if options.CIDRSamples == 0 {
		options.CIDRSamples = defaults.CIDRSamples
	}
	if options.MaxCandidates == 0 {
		options.MaxCandidates = defaults.MaxCandidates
	}
	if options.SpeedTestURL == "" {
		options.SpeedTestURL = defaults.SpeedTestURL
	}
	if options.TCPAttempts == 0 {
		options.TCPAttempts = defaults.TCPAttempts
	}
	if options.SpeedTestRounds == 0 {
		options.SpeedTestRounds = defaults.SpeedTestRounds
	}
	s.mu.Lock()
	if s.cancel != nil {
		s.mu.Unlock()
		return errors.New("测速任务正在运行")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.mu.Unlock()

	// 检测任务从这里开始进入运行态。Android 前台服务必须在 Activity
	// 仍处于前台时启动，之后即使 WebView/Activity 进入后台也可继续运行。
	startScanForegroundService()
	s.app.Event.Emit("scan:state", ScanState{Running: true})
	go s.run(ctx, options)
	return nil
}

func (s *ScanService) Stop() {
	s.mu.Lock()
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *ScanService) run(ctx context.Context, options ScanOptions) {
	defer func() {
		// engine.Run 返回意味着 VPN/TUN 环境探测、连通性检测及流量测速
		// 等本次检测流程均已结束（包括错误或 context.Canceled）。
		// 在清除运行状态前关闭前台服务，避免通知残留。
		stopScanForegroundService()
		s.mu.Lock()
		s.cancel = nil
		s.mu.Unlock()
		s.app.Event.Emit("scan:state", ScanState{Running: false})
	}()

	o := engine.DefaultOptions()
	o.DirectIP = options.DirectIP
	if options.InputFile != "" {
		o.File = options.InputFile
	}
	o.InputFiles = append([]string(nil), options.InputFiles...)
	o.InputSources = append([]string(nil), options.InputSources...)
	o.DefaultPort = options.Port
	o.DefaultPorts = append([]int(nil), options.DefaultPorts...)
	o.CustomHTTPSPorts = append([]int(nil), options.CustomHTTPSPorts...)
	o.MaxThreads = options.MaxThreads
	o.SpeedTestThreads = options.SpeedTestThreads
	o.SpeedLimit = options.SpeedLimit
	o.RequestNum = options.RequestNum
	o.EnableTLS = options.EnableTLS
	o.TCPLimit = options.TCPLimit
	o.HTTPLimit = options.HTTPLimit
	o.LossLimit = options.LossLimit
	o.SpeedTestURL = options.SpeedTestURL
	o.SNIDomain = options.SNIDomain
	o.HTTPHost = options.HTTPHost
	o.ProbePath = options.ProbePath
	o.TCPAttempts = options.TCPAttempts
	o.SpeedTestRounds = options.SpeedTestRounds
	o.MultipleNum = options.MultipleNum
	o.Countries = options.Countries
	o.ExcludedCountries = options.ExcludedCountries
	o.CIDRSamples = options.CIDRSamples
	o.MaxCandidates = options.MaxCandidates
	o.DownloadTestAll = options.DownloadTestAll
	o.PremiumRouteTraceEnabled = options.PremiumRouteTraceEnabled
	if !options.DownloadTestEnabled {
		o.SpeedTestThreads = 0
	}
	o.IPInfoAPIKey = options.IPInfoAPIKey
	o.IPInfoAPIKeyProxyCheck = options.IPInfoAPIKeyProxyCheck
	o.IPInfoAPIKeyIPLocate = options.IPInfoAPIKeyIPLocate
	o.IPInfoAPIKeyIPData = options.IPInfoAPIKeyIPData
	o.Interactive = false
	o.SkipNetworkCheck = true

	writer := &scanOutputWriter{emit: func(message string) {
		s.app.Event.Emit("scan:log", ScanLog{Message: message})
	}}
	lastProgressAt := time.Time{}
	lastPhase := ""
	summary, err := engine.Run(ctx, o, writer, func(progress engine.Progress) {
		now := time.Now()
		if progress.Phase != lastPhase || progress.Done == progress.Total || now.Sub(lastProgressAt) >= 100*time.Millisecond {
			lastPhase = progress.Phase
			lastProgressAt = now
			s.app.Event.Emit("scan:progress", ScanProgress{Phase: progress.Phase, Done: progress.Done, Total: progress.Total, Alive: progress.Alive, Qualified: progress.Qualified, Message: progress.Message})
		}
	})
	writer.Flush()
	if err != nil {
		if errors.Is(err, context.Canceled) {
			s.app.Event.Emit("scan:log", ScanLog{Message: "测速已停止"})
		} else {
			s.app.Event.Emit("scan:error", ScanError{Message: err.Error()})
		}
		return
	}
	s.app.Event.Emit("scan:complete", toScanSummary(summary))
}

var ansiEscape = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)

type scanOutputWriter struct {
	mu   sync.Mutex
	buf  strings.Builder
	emit func(string)
}

func (w *scanOutputWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, ch := range p {
		switch ch {
		case '\n':
			w.flushLocked()
		case '\r':
			w.flushProgressLocked()
		default:
			w.buf.WriteByte(ch)
		}
	}
	return len(p), nil
}

func (w *scanOutputWriter) flushProgressLocked() {
	line := strings.TrimSpace(ansiEscape.ReplaceAllString(w.buf.String(), ""))
	w.buf.Reset()
	if line != "" && !strings.HasPrefix(line, "-IP ") && !strings.HasPrefix(line, "TCP/HTTP ") && !strings.HasPrefix(line, "测速 ") {
		w.emit(line)
	}
}

func (w *scanOutputWriter) flushLocked() {
	line := strings.TrimSpace(ansiEscape.ReplaceAllString(w.buf.String(), ""))
	w.buf.Reset()
	if line != "" && !strings.HasPrefix(line, "-IP ") && !strings.HasPrefix(line, "TCP/HTTP ") && !strings.HasPrefix(line, "测速 ") {
		w.emit(line)
	}
}

func (w *scanOutputWriter) Flush() {
	w.mu.Lock()
	w.flushLocked()
	w.mu.Unlock()
}

func toScanSummary(summary engine.Summary) ScanSummary {
	result := ScanSummary{Total: summary.Total, Alive: summary.Alive, Qualified: summary.Qualified, SpeedTestEnabled: summary.SpeedTestEnabled, OutputFile: summary.OutputFile, ElapsedSeconds: summary.ElapsedSeconds, Results: make([]ScanResult, 0, len(summary.Results))}
	for _, item := range summary.Results {
		result.Results = append(result.Results, ScanResult{IP: item.IP, Port: item.Port, TLS: item.TLS, DataCenter: item.DataCenter, Region: item.Region, Country: item.Country, City: item.City, LatencyMS: item.LatencyMS, TCPLatencyMS: item.TCPLatencyMS, DownloadSpeed: item.DownloadSpeed, ISPType: item.ISPType, ISPOrg: item.ISPOrg, ISPASN: item.ISPASN, ISPLine: item.ISPLine, ISPSource: item.ISPSource, IPNative: item.IPNative, IPNativeKnown: item.IPNativeKnown, SpeedTested: item.SpeedTested, SpeedPartial: item.SpeedPartial, SpeedError: item.SpeedError, Qualified: item.Qualified, PremiumRouteStatus: item.RouteTraceStatus, PremiumRouteError: item.RouteTraceError, PremiumRouteASNDataReady: item.PremiumRouteASNDataReady, PremiumRouteSegments: append([]routeinfo.PremiumRouteSegment(nil), item.PremiumRouteSegments...), PremiumRouteHopDetails: append([]routeinfo.PremiumRouteHop(nil), item.PremiumRouteHopDetails...), PremiumRouteMaxHops: item.PremiumRouteMaxHops, PremiumRouteDestinationTTL: item.PremiumRouteDestinationTTL, PremiumRouteReached: item.RouteTraceReached, PremiumRouteMatchedTTLCount: item.PremiumRouteMatchedTTLCount, PremiumRouteMatchedResponders: item.PremiumRouteMatchedResponders, PremiumRouteRIPEConfirmedTTLs: item.PremiumRouteRIPEConfirmedTTLs})
	}
	return result
}
