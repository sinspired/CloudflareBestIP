package scanservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/engine"
	"github.com/wailsapp/wails/v3/pkg/application"
)

type IPLibraryInfo struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Format      string `json:"format"`
}

type ScanOptions struct {
	InputFile              string  `json:"inputFile"`
	DirectIP               string  `json:"directIP"`
	Port                   int     `json:"port"`
	MaxThreads             int     `json:"maxThreads"`
	SpeedTestThreads       int     `json:"speedTestThreads"`
	SpeedLimit             float64 `json:"speedLimit"`
	RequestNum             int     `json:"requestNum"`
	EnableTLS              bool    `json:"enableTLS"`
	TCPLimit               int     `json:"tcpLimit"`
	HTTPLimit              int     `json:"httpLimit"`
	LossLimit              float64 `json:"lossLimit"`
	SpeedTestURL           string  `json:"speedTestURL"`
	SNIDomain              string  `json:"sniDomain"`
	TCPAttempts            int     `json:"tcpAttempts"`
	SpeedTestRounds        int     `json:"speedTestRounds"`
	MultipleNum            float64 `json:"multipleNum"`
	Countries              string  `json:"countries"`
	ExcludedCountries      string  `json:"excludedCountries"`
	CIDRSamples            int     `json:"cidrSamples"`
	MaxCandidates          int     `json:"maxCandidates"`
	DownloadTestAll        bool    `json:"downloadTestAll"`
	IPInfoAPIKey           string  `json:"ipInfoAPIKey"`
	IPInfoAPIKeyProxyCheck string  `json:"ipInfoAPIKeyProxyCheck"`
	IPInfoAPIKeyIPLocate   string  `json:"ipInfoAPIKeyIPLocate"`
	IPInfoAPIKeyIPData     string  `json:"ipInfoAPIKeyIPData"`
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
	IP            string  `json:"ip"`
	Port          int     `json:"port"`
	TLS           bool    `json:"tls"`
	DataCenter    string  `json:"dataCenter"`
	Region        string  `json:"region"`
	Country       string  `json:"country"`
	City          string  `json:"city"`
	LatencyMS     int64   `json:"latencyMs"`
	TCPLatencyMS  int64   `json:"tcpLatencyMs"`
	DownloadSpeed float64 `json:"downloadSpeed"`
	ISPType       string  `json:"ispType,omitempty"`
	ISPSource     string  `json:"ispSource,omitempty"`
	IPCountryCode string  `json:"ipCountryCode,omitempty"`
	IPNative      bool    `json:"ipNative"`
	IPNativeKnown bool    `json:"ipNativeKnown"`
	SpeedTested   bool    `json:"speedTested"`
	SpeedPartial  bool    `json:"speedPartial"`
	SpeedError    string  `json:"speedError,omitempty"`
	Qualified     bool    `json:"qualified"`
}

type ScanSummary struct {
	Stopped        bool         `json:"stopped"`
	Total          int          `json:"total"`
	Alive          int          `json:"alive"`
	Qualified      int          `json:"qualified"`
	OutputFile     string       `json:"outputFile"`
	ElapsedSeconds float64      `json:"elapsedSeconds"`
	Results        []ScanResult `json:"results"`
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
	appProvider func() *application.App
	mu          sync.Mutex
	cancel      context.CancelFunc
}

func New(appProvider func() *application.App) *ScanService {
	return &ScanService{appProvider: appProvider}
}

func (s *ScanService) emit(event string, data any) {
	if app := s.appProvider(); app != nil {
		app.Event.Emit(event, data)
	}
}

func (s *ScanService) GetIPLibraries() []IPLibraryInfo {
	libraries := engine.AvailableIPLibraries()
	result := make([]IPLibraryInfo, 0, len(libraries))
	for _, library := range libraries {
		result = append(result, IPLibraryInfo{
			ID: library.ID, Label: library.Label,
			Description: library.Description, Format: library.Format,
		})
	}
	return result
}

func (s *ScanService) ChooseInputFile() (string, error) {
	app := s.appProvider()
	if app == nil {
		return "", errors.New("应用窗口尚未初始化")
	}
	return app.Dialog.OpenFile().
		SetTitle("选择 IP 地址文件").
		AddFilter("IP 地址文件", "*.txt;*.zip;*.list;*.dat").
		AddFilter("所有文件", "*.*").
		PromptForSingleSelection()
}

// SaveResults opens the native save dialog and writes an exported result file.
func (s *ScanService) SaveResults(content, filename, format string) (string, error) {
	app := s.appProvider()
	if app == nil {
		return "", errors.New("应用窗口尚未初始化")
	}
	switch format {
	case "txt", "csv":
	default:
		return "", errors.New("不支持的导出格式")
	}

	if application.System.IsMobile() {
		storageDir := application.Mobile.StoragePath()
		if storageDir == "" {
			return "", errors.New("移动端应用存储目录不可用")
		}
		exportDir := filepath.Join(storageDir, "exports")
		if err := os.MkdirAll(exportDir, 0o700); err != nil {
			return "", fmt.Errorf("创建导出目录失败: %w", err)
		}
		path := filepath.Join(exportDir, filepath.Base(filename))
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return "", fmt.Errorf("保存导出文件失败: %w", err)
		}
		payload, err := json.Marshal(struct {
			Text string `json:"text"`
		}{Text: content})
		if err != nil {
			return "", fmt.Errorf("生成分享内容失败: %w", err)
		}
		// Mobile.Share shares text content; it does not attach the private file itself.
		application.Mobile.Share(string(payload))
		return path, nil
	}

	dialog := app.Dialog.SaveFile().SetMessage("选择保存检测结果的位置").SetFilename(filename)
	if format == "txt" {
		dialog.AddFilter("Edgetunnel 节点文本", "*.txt")
	} else {
		dialog.AddFilter("CSV 表格文件", "*.csv")
	}
	dialog.AddFilter("所有文件", "*.*")
	path, err := dialog.PromptForSingleSelection()
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", nil
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

func (s *ScanService) GetDefaults() ScanOptions {
	o := engine.DefaultOptions()
	return ScanOptions{
		InputFile: o.File, Port: o.DefaultPort, MaxThreads: o.MaxThreads,
		SpeedTestThreads: o.SpeedTestThreads, SpeedLimit: o.SpeedLimit,
		RequestNum: o.RequestNum, EnableTLS: o.EnableTLS, TCPLimit: o.TCPLimit,
		HTTPLimit: o.HTTPLimit, LossLimit: o.LossLimit, SpeedTestURL: o.SpeedTestURL,
		SNIDomain: o.SNIDomain, TCPAttempts: o.TCPAttempts, SpeedTestRounds: o.SpeedTestRounds,
		MultipleNum: o.MultipleNum, CIDRSamples: o.CIDRSamples, MaxCandidates: o.MaxCandidates,
	}
}

func (s *ScanService) Start(options ScanOptions) error {
	defaults := s.GetDefaults()
	if options.InputFile == "" {
		options.InputFile = defaults.InputFile
	}
	if options.Port == 0 {
		options.Port = defaults.Port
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

	s.emit("scan:state", ScanState{Running: true})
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
		s.mu.Lock()
		s.cancel = nil
		s.mu.Unlock()
		s.emit("scan:state", ScanState{Running: false})
	}()

	o := engine.DefaultOptions()
	// StoragePath is empty on desktop and points to the app-private writable
	// directory on Android/iOS. The engine keeps CLI/desktop relative paths intact.
	o.DataDir = application.Mobile.StoragePath()
	o.DirectIP = options.DirectIP
	if options.InputFile != "" {
		o.File = options.InputFile
	}
	o.DefaultPort = options.Port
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
	o.TCPAttempts = options.TCPAttempts
	o.SpeedTestRounds = options.SpeedTestRounds
	o.MultipleNum = options.MultipleNum
	o.Countries = options.Countries
	o.ExcludedCountries = options.ExcludedCountries
	o.CIDRSamples = options.CIDRSamples
	o.MaxCandidates = options.MaxCandidates
	o.DownloadTestAll = options.DownloadTestAll
	o.IPInfoAPIKey = options.IPInfoAPIKey
	o.IPInfoAPIKeyProxyCheck = options.IPInfoAPIKeyProxyCheck
	o.IPInfoAPIKeyIPLocate = options.IPInfoAPIKeyIPLocate
	o.IPInfoAPIKeyIPData = options.IPInfoAPIKeyIPData
	o.Interactive = false
	o.SkipNetworkCheck = true

	writer := &scanOutputWriter{emit: func(message string) {
		s.emit("scan:log", ScanLog{Message: message})
	}}
	lastProgressAt := time.Time{}
	lastPhase := ""
	summary, err := engine.Run(ctx, o, writer, func(progress engine.Progress) {
		now := time.Now()
		if progress.Phase != lastPhase || progress.Done == progress.Total || now.Sub(lastProgressAt) >= 100*time.Millisecond {
			lastPhase = progress.Phase
			lastProgressAt = now
			s.emit("scan:progress", ScanProgress{Phase: progress.Phase, Done: progress.Done, Total: progress.Total, Alive: progress.Alive, Qualified: progress.Qualified, Message: progress.Message})
		}
	})
	writer.Flush()
	if err != nil && !errors.Is(err, context.Canceled) {
		s.emit("scan:error", ScanError{Message: err.Error()})
		return
	}
	if summary.Stopped {
		s.emit("scan:log", ScanLog{Message: "测速已停止，已整理此前完成的检测结果"})
	}
	s.emit("scan:complete", toScanSummary(summary))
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
	result := ScanSummary{Stopped: summary.Stopped, Total: summary.Total, Alive: summary.Alive, Qualified: summary.Qualified, OutputFile: summary.OutputFile, ElapsedSeconds: summary.ElapsedSeconds, Results: make([]ScanResult, 0, len(summary.Results))}
	for _, item := range summary.Results {
		result.Results = append(result.Results, ScanResult{IP: item.IP, Port: item.Port, TLS: item.TLS, DataCenter: item.DataCenter, Region: item.Region, Country: item.Country, City: item.City, LatencyMS: item.LatencyMS, TCPLatencyMS: item.TCPLatencyMS, DownloadSpeed: item.DownloadSpeed, ISPType: item.ISPType, ISPSource: item.ISPSource, IPCountryCode: item.IPCountryCode, IPNative: item.IPNative, IPNativeKnown: item.IPNativeKnown, SpeedTested: item.SpeedTested, SpeedPartial: item.SpeedPartial, SpeedError: item.SpeedError, Qualified: item.Qualified})
	}
	return result
}
