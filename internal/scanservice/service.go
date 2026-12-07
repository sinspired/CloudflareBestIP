// internal/scanservice/service.go
package scanservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/edgetunnel"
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
	HTTPHost               string  `json:"httpHost"`
	ProbePath              string  `json:"probePath"`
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
	WorkerEndpoint         string  `json:"workerEndpoint"`
	WorkerToken            string  `json:"workerToken"`
	WorkerProvider         string  `json:"workerProvider"`
	ProxyIPCandidates      string  `json:"proxyIPCandidates"`
	SubscriptionInput      string  `json:"subscriptionInput"`
	ProxyIPLibrary         string  `json:"proxyIPLibrary"`
	TaskMode               string  `json:"taskMode"`
	MihomoMediaCheck       bool    `json:"mihomoMediaCheck"`
	MihomoSpeedTest        bool    `json:"mihomoSpeedTest"`
	MihomoSpeedTestURL     string  `json:"mihomoSpeedTestURL"`
	MihomoSpeedConcurrency int     `json:"mihomoSpeedConcurrency"`
	MihomoMode             string  `json:"mihomoMode"`
	MihomoConcurrency      int     `json:"mihomoConcurrency"`
	StatusBarTheme         string  `json:"statusBarTheme"`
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
	settingsMu  sync.Mutex
	cancel      context.CancelFunc
}

func New(appProvider func() *application.App) *ScanService {
	return &ScanService{appProvider: appProvider}
}

func (s *ScanService) OpenInBrowser(rawURL string) error {
	parsed, err := url.ParseRequestURI(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host != "github.com" {
		return errors.New("仅允许打开 GitHub HTTPS 链接")
	}
	application.Mobile.OpenURL(rawURL)
	return nil
}

func (s *ScanService) emit(event string, data any) {
	if s == nil || s.appProvider == nil {
		return
	}
	if app := s.appProvider(); app != nil && app.Event != nil {
		app.Event.Emit(event, data)
	}
}

func (s *ScanService) CopyToClipboard(text string) bool {
	if text == "" {
		s.emit("scan:log", ScanLog{Message: "[复制调试] 拒绝复制空内容。"})
		return false
	}

	var current *application.App
	if s != nil && s.appProvider != nil {
		current = s.appProvider()
	}
	if current == nil {
		s.emit("scan:log", ScanLog{Message: "[复制调试] appProvider 未返回 Wails App。"})
	} else if current.Clipboard == nil {
		s.emit("scan:log", ScanLog{Message: "[复制调试] 当前 Wails App 的 Clipboard 管理器为空。"})
	} else {
		ok := current.Clipboard.SetText(text)
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[复制调试] 当前 Wails Clipboard.SetText：%d 字符，返回 %t。", len([]rune(text)), ok)})
		if ok {
			return true
		}
	}

	fallback := application.Get()
	if fallback != nil && fallback != current {
		if fallback.Clipboard == nil {
			s.emit("scan:log", ScanLog{Message: "[复制调试] 全局 Wails App 的 Clipboard 管理器为空。"})
		} else {
			ok := fallback.Clipboard.SetText(text)
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[复制调试] 全局 Wails Clipboard.SetText：%d 字符，返回 %t。", len([]rune(text)), ok)})
			if ok {
				return true
			}
		}
	} else if fallback == nil {
		s.emit("scan:log", ScanLog{Message: "[复制调试] application.Get() 未返回全局 Wails App。"})
	}

	s.emit("scan:log", ScanLog{Message: "[复制调试] Wails 原生剪贴板不可用或写入失败。"})
	return false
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

func (s *ScanService) SaveResults(content, filename, format string) (string, error) {
	if format == "settings" {
		var settings ScanOptions
		if err := json.Unmarshal([]byte(content), &settings); err != nil {
			return "", fmt.Errorf("配置内容格式错误: %w", err)
		}
		if err := s.saveSettings(settings); err != nil {
			return "", err
		}
		return "", nil
	}
	app := s.appProvider()
	if app == nil {
		return "", errors.New("应用窗口尚未初始化")
	}
	switch format {
	case "txt", "csv", "yaml":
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
		application.Mobile.Share(string(payload))
		return path, nil
	}

	dialog := app.Dialog.SaveFile().SetMessage("选择保存检测结果的位置").SetFilename(filename)
	switch format {
	case "txt":
		dialog.AddFilter("Edgetunnel 节点文本", "*.txt")
	case "yaml":
		dialog.AddFilter("Mihomo 节点配置", "*.yaml;*.yml")
	case "csv":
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

const defaultProxyIPWorkerEndpoint = edgetunnel.FallbackProxyCheckEndpoint

func (s *ScanService) settingsFilePath() (string, error) {
	base := ""
	if application.System.IsMobile() {
		base = application.Mobile.StoragePath()
		if strings.TrimSpace(base) == "" {
			return "", errors.New("应用私有存储目录不可用")
		}
	} else {
		var err error
		base, err = os.UserConfigDir()
		if err != nil {
			return "", fmt.Errorf("获取用户配置目录失败: %w", err)
		}
		base = filepath.Join(base, "CloudflareBestIP")
	}
	return filepath.Join(base, "settings.json"), nil
}

func (s *ScanService) loadSettings() (ScanOptions, error) {
	defaults := s.defaultScanOptions()
	path, err := s.settingsFilePath()
	if err != nil {
		return defaults, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return defaults, nil
	}
	if err != nil {
		return defaults, fmt.Errorf("读取配置失败: %w", err)
	}
	if len(data) == 0 || len(data) > 8<<20 {
		return defaults, errors.New("配置文件为空或超过 8 MiB")
	}
	var saved ScanOptions
	if err := json.Unmarshal(data, &saved); err != nil {
		return defaults, fmt.Errorf("配置文件格式错误: %w", err)
	}
	var savedFields map[string]json.RawMessage
	_ = json.Unmarshal(data, &savedFields)
	mergeScanOptions(&defaults, saved)
	if _, exists := savedFields["mihomoMediaCheck"]; !exists {
		defaults.MihomoMediaCheck = true
	}
	if strings.TrimSpace(defaults.WorkerEndpoint) == "" {
		defaults.WorkerEndpoint = defaultProxyIPWorkerEndpoint
	}
	if defaults.ProxyIPLibrary == "" {
		defaults.ProxyIPLibrary = "default"
	}
	if defaults.StatusBarTheme != "dark" && defaults.StatusBarTheme != "light" {
		defaults.StatusBarTheme = "light"
	}
	if defaults.MihomoMode != "proxyip" && defaults.MihomoMode != "server" {
		defaults.MihomoMode = "original"
	}
	if strings.TrimSpace(defaults.MihomoSpeedTestURL) == "" {
		defaults.MihomoSpeedTestURL = defaultMihomoSpeedTestURL
	}
	if defaults.MihomoSpeedConcurrency <= 0 {
		defaults.MihomoSpeedConcurrency = defaultMihomoSpeedConcurrency
	}
	if defaults.MihomoSpeedConcurrency > maxMihomoSpeedConcurrency {
		defaults.MihomoSpeedConcurrency = maxMihomoSpeedConcurrency
	}
	if defaults.MihomoConcurrency <= 0 {
		defaults.MihomoConcurrency = defaultMihomoConcurrency
	}
	if defaults.MihomoConcurrency > maxMihomoConcurrency {
		defaults.MihomoConcurrency = maxMihomoConcurrency
	}
	return defaults, nil
}

func (s *ScanService) saveSettings(settings ScanOptions) error {
	if len(settings.ProxyIPCandidates) > 2<<20 || len(settings.SubscriptionInput) > 4<<20 {
		return errors.New("ProxyIP 候选超过 2 MiB 或订阅内容超过 4 MiB")
	}
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	path, err := s.settingsFilePath()
	if err != nil {
		return err
	}
	if strings.TrimSpace(settings.WorkerEndpoint) == "" {
		settings.WorkerEndpoint = defaultProxyIPWorkerEndpoint
	}
	settings.WorkerProvider = strings.ToLower(strings.TrimSpace(settings.WorkerProvider))
	if settings.WorkerProvider != "cmliu" && settings.WorkerProvider != "toicf" {
		settings.WorkerProvider = "auto"
	}
	if settings.ProxyIPLibrary == "" {
		settings.ProxyIPLibrary = "default"
	}
	if settings.StatusBarTheme != "dark" && settings.StatusBarTheme != "light" {
		settings.StatusBarTheme = "light"
	}
	if settings.TaskMode != "proxyip" && settings.TaskMode != "mihomo" {
		settings.TaskMode = "cdn"
	}
	if settings.MihomoMode != "proxyip" && settings.MihomoMode != "server" {
		settings.MihomoMode = "original"
	}
	if strings.TrimSpace(settings.MihomoSpeedTestURL) == "" {
		settings.MihomoSpeedTestURL = defaultMihomoSpeedTestURL
	}
	if settings.MihomoSpeedConcurrency <= 0 {
		settings.MihomoSpeedConcurrency = defaultMihomoSpeedConcurrency
	}
	if settings.MihomoSpeedConcurrency > maxMihomoSpeedConcurrency {
		settings.MihomoSpeedConcurrency = maxMihomoSpeedConcurrency
	}
	if settings.MihomoConcurrency <= 0 {
		settings.MihomoConcurrency = defaultMihomoConcurrency
	}
	if settings.MihomoConcurrency > maxMihomoConcurrency {
		settings.MihomoConcurrency = maxMihomoConcurrency
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return fmt.Errorf("编码配置失败: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("创建配置目录失败: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".settings-*.tmp")
	if err != nil {
		return fmt.Errorf("创建配置临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("写入配置失败: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("同步配置文件失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		backupPath := path + ".bak"
		_ = os.Remove(backupPath)
		if err := os.Rename(path, backupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("备份旧配置失败: %w", err)
		}
		if err := os.Rename(tmpName, path); err != nil {
			if _, statErr := os.Stat(backupPath); statErr == nil {
				_ = os.Rename(backupPath, path)
			}
			return fmt.Errorf("保存配置失败: %w", err)
		}
		_ = os.Remove(backupPath)
		applyMobileStatusBar(settings.StatusBarTheme)
		return nil
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("保存配置失败: %w", err)
	}
	applyMobileStatusBar(settings.StatusBarTheme)
	return nil
}

func mobileStatusBarPayload(theme string) string {
	style := "dark"
	color := "#f4f6f8"
	if theme == "dark" {
		style = "light"
		color = "#14171b"
	}
	payload, _ := json.Marshal(struct {
		Style  string `json:"style"`
		Hidden bool   `json:"hidden"`
		Color  string `json:"color"`
	}{Style: style, Hidden: false, Color: color})
	return string(payload)
}

func applyMobileStatusBar(theme string) {
	if theme != "dark" {
		theme = "light"
	}
	application.Mobile.SetStatusBar(mobileStatusBarPayload(theme))
}

func mergeScanOptions(dst *ScanOptions, src ScanOptions) {
	if src.InputFile == "" && src.DirectIP == "" && src.Port == 0 {
		return
	}
	*dst = src
}

func (s *ScanService) proxyIPDataDir() string {
	if application.System.IsMobile() {
		return application.Mobile.StoragePath()
	}
	return ""
}

func (s *ScanService) defaultScanOptions() ScanOptions {
	o := engine.DefaultOptions()
	return ScanOptions{
		InputFile: o.File, Port: o.DefaultPort, MaxThreads: o.MaxThreads,
		SpeedTestThreads: o.SpeedTestThreads, SpeedLimit: o.SpeedLimit,
		RequestNum: o.RequestNum, EnableTLS: o.EnableTLS, TCPLimit: o.TCPLimit,
		HTTPLimit: o.HTTPLimit, LossLimit: o.LossLimit, SpeedTestURL: o.SpeedTestURL,
		SNIDomain: o.SNIDomain, HTTPHost: o.HTTPHost, ProbePath: o.ProbePath, TCPAttempts: o.TCPAttempts, SpeedTestRounds: o.SpeedTestRounds,
		MultipleNum: o.MultipleNum, CIDRSamples: o.CIDRSamples, MaxCandidates: o.MaxCandidates,
		WorkerEndpoint: defaultProxyIPWorkerEndpoint, WorkerProvider: "auto", ProxyIPLibrary: "default", TaskMode: "cdn",
		MihomoMediaCheck: true, MihomoMode: "original", MihomoConcurrency: defaultMihomoConcurrency,
		MihomoSpeedTestURL: defaultMihomoSpeedTestURL, MihomoSpeedConcurrency: defaultMihomoSpeedConcurrency, StatusBarTheme: "light",
	}
}

func (s *ScanService) GetDefaults() ScanOptions {
	settings, err := s.loadSettings()
	if err != nil {
		return s.defaultScanOptions()
	}
	return settings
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

	if options.TaskMode == "mihomo" {
		s.runMihomoCheck(ctx, options)
		return
	}

	o := engine.DefaultOptions()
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
		result.Results = append(result.Results, ScanResult{IP: item.IP, Port: item.Port, TLS: item.TLS, DataCenter: item.DataCenter, Region: item.Region, Country: item.Country, City: item.City, LatencyMS: item.LatencyMS, TCPLatencyMS: item.TCPLatencyMS, DownloadSpeed: item.DownloadSpeed, ISPType: item.ISPType, ISPOrg: item.ISPOrg, ISPASN: item.ISPASN, ISPSource: item.ISPSource, IPNative: item.IPNative, IPNativeKnown: item.IPNativeKnown, CloudflareIPKnown: item.CloudflareIPKnown, CloudflareOfficial: item.CloudflareOfficial, SpeedTested: item.SpeedTested, SpeedPartial: item.SpeedPartial, SpeedError: item.SpeedError, Qualified: item.Qualified})
	}
	return result
}

type SubscriptionNodeInfo struct {
	Name        string `json:"name"`
	Scheme      string `json:"scheme"`
	Server      string `json:"server"`
	Port        int    `json:"port"`
	ProxyIP     string `json:"proxyIP,omitempty"`
	HasUUID     bool   `json:"hasUUID"`
	SNI         string `json:"sni,omitempty"`
	Host        string `json:"host,omitempty"`
	Network     string `json:"network,omitempty"`
	HasPath     bool   `json:"hasPath"`
	TLS         bool   `json:"tls"`
	Reality     bool   `json:"reality"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Flow        string `json:"flow,omitempty"`
	Cipher      string `json:"cipher,omitempty"`
	ALPN        string `json:"alpn,omitempty"`
	ServiceName string `json:"serviceName,omitempty"`
	Path        string `json:"path,omitempty"`
	ConfigYAML  string `json:"configYAML"`
	Source      string `json:"source,omitempty"`
}

type SubscriptionInfo struct {
	NodeCount int                    `json:"nodeCount"`
	Nodes     []SubscriptionNodeInfo `json:"nodes"`
}

func (s *ScanService) InspectSubscription(input string) (SubscriptionInfo, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return SubscriptionInfo{}, errors.New("请先填写订阅链接或节点配置")
	}
	const maxSources = 32
	var combined SubscriptionInfo
	var inlineLines []string
	var totalBytes int64
	seen := make(map[string]struct{})
	appendInfo := func(info SubscriptionInfo, source string) {
		for _, node := range info.Nodes {
			key := node.ConfigYAML
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			node.Source = source
			combined.Nodes = append(combined.Nodes, node)
		}
	}
	lines := strings.Split(input, "\n")
	urlCount := 0
	for _, line := range lines {
		candidate := strings.TrimSpace(line)
		if candidate == "" {
			continue
		}
		u, err := url.Parse(candidate)
		if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			urlCount++
			if urlCount > maxSources {
				return SubscriptionInfo{}, fmt.Errorf("订阅来源超过 %d 个限制", maxSources)
			}
			data, source, _, fetchErr := fetchMihomoSubscription(context.Background(), candidate)
			if fetchErr != nil {
				return SubscriptionInfo{}, fmt.Errorf("订阅 %s：%w", u.Host, fetchErr)
			}
			totalBytes += int64(len(data))
			if totalBytes > 32<<20 {
				return SubscriptionInfo{}, errors.New("多个订阅合计超过 32 MiB 限制")
			}
			info, parseErr := inspectMihomoSubscription(data, source)
			if parseErr != nil {
				return SubscriptionInfo{}, fmt.Errorf("订阅 %s：%w", u.Host, parseErr)
			}
			appendInfo(info, candidate)
			if len(combined.Nodes) > mihomoMaxTasks {
				return SubscriptionInfo{}, fmt.Errorf("解析节点超过 %d 个限制", mihomoMaxTasks)
			}
			continue
		}
		inlineLines = append(inlineLines, line)
	}
	if strings.TrimSpace(strings.Join(inlineLines, "\n")) != "" {
		inline := strings.Join(inlineLines, "\n")
		totalBytes += int64(len(inline))
		if totalBytes > 32<<20 {
			return SubscriptionInfo{}, errors.New("多个订阅合计超过 32 MiB 限制")
		}
		info, err := inspectMihomoSubscription([]byte(inline), "inline")
		if err != nil {
			return SubscriptionInfo{}, err
		}
		appendInfo(info, "本地配置")
		if len(combined.Nodes) > mihomoMaxTasks {
			return SubscriptionInfo{}, fmt.Errorf("解析节点超过 %d 个限制", mihomoMaxTasks)
		}
	}
	if len(combined.Nodes) == 0 {
		return SubscriptionInfo{}, errors.New("没有解析到任何代理节点")
	}
	combined.NodeCount = len(combined.Nodes)
	return combined, nil
}

type ProxyIPCandidateInfo struct {
	Source    string `json:"source"`
	Candidate string `json:"candidate"`
}

type ProxyIPTaskSummary struct {
	Provider       string                        `json:"provider"`
	Stopped        bool                          `json:"stopped"`
	Total          int                           `json:"total"`
	Success        int                           `json:"success"`
	RuntimeErrors  int                           `json:"runtimeErrors"`
	ResolveErrors  int                           `json:"resolveErrors"`
	ElapsedSeconds float64                       `json:"elapsedSeconds"`
	Results        []edgetunnel.ProxyCheckResult `json:"results"`
	ServiceError   string                        `json:"serviceError,omitempty"`
}

func (s *ScanService) getProxyIPCandidates(input string) ([]ProxyIPCandidateInfo, error) {
	if !strings.HasPrefix(input, "@library|") {
		return nil, errors.New("候选库导入参数无效")
	}
	parts := strings.SplitN(strings.TrimPrefix(input, "@library|"), "|", 2)
	if len(parts) != 2 {
		return nil, errors.New("IP 库导入参数无效")
	}
	port := 443
	if parsed, parseErr := strconv.Atoi(parts[0]); parseErr == nil && parsed > 0 && parsed <= 65535 {
		port = parsed
	}
	candidates, err := engine.ReadProxyIPCandidatesWithDataDir(parts[1], port, 0, s.proxyIPDataDir())
	if err != nil {
		return nil, err
	}
	items := make([]ProxyIPCandidateInfo, 0, len(candidates))
	for _, candidate := range candidates {
		host := candidate.IP
		if strings.Contains(host, ":") {
			host = "[" + strings.Trim(host, "[]") + "]"
		}
		items = append(items, ProxyIPCandidateInfo{Source: "IP 地址库", Candidate: fmt.Sprintf("%s:%d", host, candidate.Port)})
	}
	return items, nil
}

func (s *ScanService) getDefaultProxyIPCandidates() ([]ProxyIPCandidateInfo, error) {
	libraries := []string{"ip_ProxyIPDB.txt", "ip_BestProxy.txt"}
	seen := make(map[string]struct{})
	items := make([]ProxyIPCandidateInfo, 0, 201)
	const edgeTunnelExample = "proxyip.cmliussss.net:443"
	seen[edgeTunnelExample] = struct{}{}
	items = append(items, ProxyIPCandidateInfo{Source: "EdgeTunnel 文档示例", Candidate: edgeTunnelExample})
	var failures []string
	for _, library := range libraries {
		candidates, err := engine.ReadProxyIPCandidatesWithDataDir(library, 443, 100, s.proxyIPDataDir())
		if err != nil {
			failures = append(failures, library+": "+err.Error())
			continue
		}
		for _, candidate := range candidates {
			host := candidate.IP
			if strings.Contains(host, ":") {
				host = "[" + strings.Trim(host, "[]") + "]"
			}
			value := fmt.Sprintf("%s:%d", host, candidate.Port)
			if _, ok := seen[value]; ok {
				continue
			}
			seen[value] = struct{}{}
			items = append(items, ProxyIPCandidateInfo{Source: library, Candidate: value})
		}
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("默认候选库均不可用（%s）", strings.Join(failures, "；"))
	}
	return items, nil
}

func (s *ScanService) startProxyIPCheck(endpoint, token, provider, input string) error {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		endpoint = defaultProxyIPWorkerEndpoint
	}
	if strings.TrimSpace(input) == "" {
		input = "@default"
	}
	var inputs []string
	if input == "@default" || strings.HasPrefix(strings.TrimSpace(input), "@library|") {
		inputs = []string{strings.TrimSpace(input)}
	} else {
		inputs = splitProxyIPInputs(input)
	}
	if len(inputs) == 0 {
		return errors.New("没有可检测的候选输入")
	}

	s.mu.Lock()
	if s.cancel != nil {
		s.mu.Unlock()
		return errors.New("已有检测任务正在运行")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.mu.Unlock()

	s.emit("scan:state", ScanState{Running: true})
	go s.runProxyIPCheck(ctx, edgetunnel.ProxyIPChecker{Endpoint: endpoint, Token: token, Provider: provider}, inputs)
	return nil
}

func (s *ScanService) CheckProxyIPInput(input string) ([]ProxyIPCheckItem, error) {
	if strings.HasPrefix(input, "@settings|") {
		var settings ScanOptions
		if err := json.Unmarshal([]byte(strings.TrimPrefix(input, "@settings|")), &settings); err != nil {
			return nil, fmt.Errorf("配置数据无效: %w", err)
		}
		if err := s.saveSettings(settings); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if strings.TrimSpace(input) == "@default" {
		items, err := s.getDefaultProxyIPCandidates()
		if err != nil {
			return nil, err
		}
		out := make([]ProxyIPCheckItem, 0, len(items))
		for _, item := range items {
			out = append(out, ProxyIPCheckItem{Source: item.Source, Candidate: item.Candidate})
		}
		return out, nil
	}
	if strings.HasPrefix(input, "@start|") {
		var request struct {
			Endpoint string `json:"endpoint"`
			Token    string `json:"token"`
			Provider string `json:"provider"`
			Input    string `json:"input"`
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(input, "@start|")), &request); err != nil {
			return nil, fmt.Errorf("ProxyIP 任务参数无效: %w", err)
		}
		if err := s.startProxyIPCheck(request.Endpoint, request.Token, request.Provider, request.Input); err != nil {
			return nil, err
		}
		return nil, nil
	}
	items, err := s.getProxyIPCandidates(input)
	if err != nil {
		return nil, err
	}
	out := make([]ProxyIPCheckItem, 0, len(items))
	for _, item := range items {
		out = append(out, ProxyIPCheckItem{Source: item.Source, Candidate: item.Candidate})
	}
	return out, nil
}

type ProxyIPProbeInfo struct {
	Family string `json:"family"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
}
type ProxyIPResultInfo struct {
	InferredStack string                      `json:"inferred_stack"`
	SupportsIPv4  bool                        `json:"supports_ipv4"`
	SupportsIPv6  bool                        `json:"supports_ipv6"`
	DualStack     bool                        `json:"dual_stack"`
	ResponseTime  float64                     `json:"response_time"`
	ProbeResults  map[string]ProxyIPProbeInfo `json:"probe_results"`
}
type ProxyIPCheckItem struct {
	Source    string            `json:"source"`
	Candidate string            `json:"candidate"`
	Success   bool              `json:"success"`
	Result    ProxyIPResultInfo `json:"result"`
	Error     string            `json:"error,omitempty"`
}

func splitProxyIPInputs(input string) []string {
	fields := strings.FieldsFunc(input, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';' || r == ' ' || r == '\t'
	})
	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		if _, ok := seen[field]; ok {
			continue
		}
		seen[field] = struct{}{}
		out = append(out, field)
	}
	return out
}

func (s *ScanService) runProxyIPCheck(ctx context.Context, checker edgetunnel.ProxyIPChecker, inputs []string) {
	started := time.Now()
	summary := ProxyIPTaskSummary{Provider: string(checker.APIProvider()), Results: make([]edgetunnel.ProxyCheckResult, 0)}
	summary.Total = len(inputs)
	defer func() {
		summary.Stopped = errors.Is(ctx.Err(), context.Canceled)
		summary.ElapsedSeconds = time.Since(started).Seconds()
		s.mu.Lock()
		s.cancel = nil
		s.mu.Unlock()
		s.emit("proxyip:complete", summary)
		s.emit("scan:state", ScanState{Running: false})
	}()

	s.emit("scan:progress", ScanProgress{Phase: "prepare", Total: len(inputs), Message: "正在准备候选地址"})
	if len(inputs) == 1 && inputs[0] == "@default" {
		s.emit("scan:log", ScanLog{Message: "正在读取默认候选库：ProxyIPDB、BestProxy、EdgeTunnel 文档示例"})
		items, err := s.getDefaultProxyIPCandidates()
		if err != nil {
			summary.ServiceError = "默认候选库读取失败：" + err.Error()
			return
		}
		inputs = make([]string, 0, len(items))
		for _, item := range items {
			inputs = append(inputs, item.Candidate)
		}
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("默认候选库已准备：%d 个地址", len(inputs))})
	} else if len(inputs) == 1 && strings.HasPrefix(inputs[0], "@library|") {
		items, err := s.getProxyIPCandidates(inputs[0])
		if err != nil {
			summary.ServiceError = "候选库读取失败：" + err.Error()
			return
		}
		inputs = make([]string, 0, len(items))
		for _, item := range items {
			inputs = append(inputs, item.Candidate)
		}
	}
	if ctx.Err() != nil {
		return
	}
	if len(inputs) == 0 {
		summary.ServiceError = "没有可检测的候选地址"
		return
	}
	s.emit("scan:progress", ScanProgress{Phase: "prepare", Total: len(inputs), Message: fmt.Sprintf("已准备 %d 个候选", len(inputs))})
	providerName := "CMLiu API（/resolve-batch + /check；每批最多 15 个解析目标、12 个检测候选）"
	if checker.APIProvider() == edgetunnel.ProxyCheckProviderToiCF {
		providerName = "ToiCF API（POST /probe；每批 3 个候选，最多 3 批并发），域名由本机 DNS 展开"
	}
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("ProxyIP 任务开始：%d 个输入，协议：%s；真实 TCP/TLS 探测由 Cloudflare Worker 执行", len(inputs), providerName)})
	resolved, resolveErr := checker.ResolveMany(ctx, inputs)
	candidateSet := make(map[string]struct{})
	candidates := make([]string, 0)
	resolveLabel := "Worker DNS"
	if checker.APIProvider() == edgetunnel.ProxyCheckProviderToiCF {
		resolveLabel = "本机 DNS"
	}
	for _, item := range resolved {
		if item.Error != "" {
			summary.ResolveErrors++
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[%s 解析失败] %s | %s", resolveLabel, item.Input, item.Error)})
		}
		for _, target := range item.Targets {
			target = strings.TrimSpace(target)
			if target == "" {
				continue
			}
			if _, exists := candidateSet[target]; exists {
				continue
			}
			candidateSet[target] = struct{}{}
			candidates = append(candidates, target)
		}
	}
	if resolveErr != nil && ctx.Err() == nil {
		missing := max(0, len(inputs)-len(resolved))
		summary.ResolveErrors += missing
		summary.ServiceError = resolveErr.Error()
		s.emit("scan:error", ScanError{Message: resolveErr.Error()})
	}
	summary.Total = len(candidates)
	if summary.Total == 0 {
		summary.Total = len(inputs)
	}
	s.emit("scan:progress", ScanProgress{Phase: "resolve", Done: len(resolved), Total: len(inputs), Message: fmt.Sprintf("%s 已处理 %d/%d 个输入，解析出 %d 个候选", resolveLabel, len(resolved), len(inputs), len(candidates))})
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("%s 已处理 %d/%d 个输入，解析为 %d 个唯一候选", resolveLabel, len(resolved), len(inputs), len(candidates))})
	if resolveErr != nil || ctx.Err() != nil {
		return
	}
	if len(candidates) == 0 {
		if summary.ServiceError == "" {
			if checker.APIProvider() == edgetunnel.ProxyCheckProviderToiCF {
				summary.ServiceError = "ToiCF /probe 没有可检测的 IP:PORT 候选；域名只通过本机 DNS 查询 A / AAAA，不支持 TXT 展开。可切换 CMLiu API 使用 Worker DoH / TXT 解析。"
			} else {
				summary.ServiceError = "CMLiu Worker 没有解析出任何 ProxyIP 候选"
			}
		}
		return
	}

	batchSize := 12
	if checker.APIProvider() == edgetunnel.ProxyCheckProviderToiCF {
		batchSize = 9
	}
	for start := 0; start < len(candidates); start += batchSize {
		if ctx.Err() != nil {
			return
		}
		end := min(start+batchSize, len(candidates))
		batch := candidates[start:end]
		results, checkErr := checker.CheckBatch(ctx, batch)
		for index := range results {
			edgetunnel.ClassifyProxyIPResult(&results[index])
		}
		summary.Results = append(summary.Results, results...)
		for _, result := range results {
			if result.RuntimeError != "" {
				summary.RuntimeErrors++
				s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[Worker 运行环境错误] %s | %s", result.Candidate, result.RuntimeError)})
				continue
			}
			if result.Success {
				summary.Success++
				s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[Worker 可用] %s | %s | %s | %s", result.Candidate, result.InferredStack, result.Colo, formatWorkerResponseTime(result.ResponseTime))})
			} else {
				detail := strings.TrimSpace(result.Message)
				if detail == "" {
					detail = "Worker 探针未确认可用"
				}
				s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[Worker 不可用] %s | %s", result.Candidate, detail)})
			}
		}
		done := len(summary.Results)
		s.emit("scan:progress", ScanProgress{Phase: "proxyip", Done: done, Total: len(candidates), Alive: summary.Success, Qualified: summary.Success, Message: fmt.Sprintf("Worker 已返回 %d/%d 个结果", done, len(candidates))})
		if checkErr != nil {
			if ctx.Err() != nil {
				return
			}
			summary.ServiceError = checkErr.Error()
			s.emit("scan:error", ScanError{Message: checkErr.Error()})
			return
		}
	}
	if ctx.Err() != nil {
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("ProxyIP 检测已停止：已收到 %d/%d 个候选结果，保留已完成结果", len(summary.Results), summary.Total)})
	} else if summary.RuntimeErrors > 0 || summary.ResolveErrors > 0 {
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("Worker 检测完成：已收到 %d/%d 个候选结果，可用 %d 个；%d 个候选探测异常，%d 个输入解析失败（均未计为 IP 不可用）", len(summary.Results), summary.Total, summary.Success, summary.RuntimeErrors, summary.ResolveErrors)})
	} else {
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("Worker 检测完成：%d/%d 个候选可用", summary.Success, summary.Total)})
	}
}

func formatWorkerResponseTime(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return "耗时未知"
	}
	var number float64
	if err := json.Unmarshal(raw, &number); err == nil {
		return fmt.Sprintf("%.1f ms", number)
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil && text != "" {
		return text
	}
	return string(raw)
}
