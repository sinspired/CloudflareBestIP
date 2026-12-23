// internal/scanservice/service.go
package scanservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/edgetunnel"
	"github.com/sinspired/CloudflareBestIP/internal/engine"
	"github.com/sinspired/CloudflareBestIP/internal/routeinfo"
	"github.com/sinspired/CloudflareBestIP/task"
	"github.com/wailsapp/wails/v3/pkg/application"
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

const maxPortRangeProbeTargets int64 = 1_000_000

// MobileNetworkDiagnostics is collected by the native Go service so older
// WebViews do not depend on a JavaScript-to-Go event round-trip.
type networkInterfaceDetails struct {
	Description string
	IsTunnel    bool
}

type MobileNetworkDiagnostics struct {
	Mobile     bool     `json:"mobile"`
	Available  bool     `json:"available"`
	Connected  bool     `json:"connected"`
	Type       string   `json:"type"`
	VPNLikely  bool     `json:"vpnLikely"`
	Interfaces []string `json:"interfaces,omitempty"`
}

// NetworkPreflightRequest is emitted after task resources are prepared and
// before local candidate probes begin. The frontend presents the mobile-only
// confirmation and replies on one of the paired decision events.
type NetworkPreflightRequest struct {
	Task           string                   `json:"task"`
	SpeedTest      bool                     `json:"speedTest"`
	WarnOnCellular bool                     `json:"warnOnCellular"`
	Diagnostics    MobileNetworkDiagnostics `json:"diagnostics"`
}

type ScanOptions struct {
	NetworkDiagnostics                 *MobileNetworkDiagnostics `json:"networkDiagnostics,omitempty"` // Runtime-only; stripped before settings are persisted.
	Locale                             string                    `json:"locale,omitempty"`             // Runtime-only; used for native task notifications.
	InputFile                          string                    `json:"inputFile"`
	InputFiles                         []string                  `json:"inputFiles,omitempty"`
	InputSources                       []string                  `json:"inputSources,omitempty"`
	CustomSources                      []CustomInputSource       `json:"customSources,omitempty"`
	CustomSourceFileStatus             map[string]bool           `json:"customSourceFileStatus,omitempty"` // Runtime-only file availability, omitted when persisting settings.
	SelectedCustomSourceIDs            []string                  `json:"selectedCustomSourceIDs"`
	LibraryCategory                    string                    `json:"libraryCategory,omitempty"`
	DirectIP                           string                    `json:"directIP"`
	ManualIPSelected                   bool                      `json:"manualIPSelected"`
	Port                               int                       `json:"port"` // Legacy single-port fallback for older settings and library import paths.
	DefaultPorts                       []int                     `json:"defaultPorts"`
	CustomHTTPSPorts                   []int                     `json:"customHttpsPorts"`
	CustomHTTPSPortStart               int                       `json:"customHttpsPortStart"`
	CustomHTTPSPortEnd                 int                       `json:"customHttpsPortEnd"`
	MaxThreads                         int                       `json:"maxThreads"`
	SpeedTestThreads                   int                       `json:"speedTestThreads"`
	PremiumRouteConcurrency            int                       `json:"premiumRouteConcurrency"`
	IPInfoConcurrency                  int                       `json:"ipInfoConcurrency"`
	SpeedLimit                         float64                   `json:"speedLimit"`
	RequestNum                         int                       `json:"requestNum"`
	EnableTLS                          bool                      `json:"enableTLS"`
	TCPLimit                           int                       `json:"tcpLimit"`
	HTTPLimit                          int                       `json:"httpLimit"`
	LossLimit                          float64                   `json:"lossLimit"`
	SpeedTestURL                       string                    `json:"speedTestURL"`
	SNIDomain                          string                    `json:"sniDomain"`
	HTTPHost                           string                    `json:"httpHost"`
	ProbePath                          string                    `json:"probePath"`
	TCPAttempts                        int                       `json:"tcpAttempts"`
	SpeedTestRounds                    int                       `json:"speedTestRounds"`
	MultipleNum                        float64                   `json:"multipleNum"`
	Countries                          string                    `json:"countries"`
	ExcludedCountries                  string                    `json:"excludedCountries"`
	CIDRSamples                        int                       `json:"cidrSamples"`
	MaxCandidates                      int                       `json:"maxCandidates"`
	DownloadTestAll                    bool                      `json:"downloadTestAll"`
	DownloadTestEnabled                bool                      `json:"downloadTestEnabled"`
	PremiumRouteTraceEnabled           bool                      `json:"premiumRouteTraceEnabled"`
	ProxyIPPremiumRouteTraceEnabled    bool                      `json:"proxyIPPremiumRouteTraceEnabled"`
	MihomoPremiumRouteTraceEnabled     bool                      `json:"mihomoPremiumRouteTraceEnabled"`
	AutoProxyIPCheck                   bool                      `json:"autoProxyIPCheck"`
	UseIPv6                            bool                      `json:"useIPv6"`
	IPInfoAPIKey                       string                    `json:"ipInfoAPIKey"`
	IPInfoAPIKeyProxyCheck             string                    `json:"ipInfoAPIKeyProxyCheck"`
	IPInfoAPIKeyIPLocate               string                    `json:"ipInfoAPIKeyIPLocate"`
	IPInfoAPIKeyIPData                 string                    `json:"ipInfoAPIKeyIPData"`
	WorkerEndpoint                     string                    `json:"workerEndpoint"`
	WorkerToken                        string                    `json:"workerToken"`
	WorkerProvider                     string                    `json:"workerProvider"`
	WorkerAPIChoice                    string                    `json:"workerAPIChoice"`
	ProxyIPCandidates                  string                    `json:"proxyIPCandidates"`
	MihomoServerFallbackCandidates     string                    `json:"mihomoServerFallbackCandidates,omitempty"`
	SubscriptionInput                  string                    `json:"subscriptionInput"`
	MihomoSubscriptionState            string                    `json:"mihomoSubscriptionState,omitempty"`
	MihomoSubscriptionGroups           string                    `json:"mihomoSubscriptionGroups,omitempty"`
	ProxyIPLibrary                     string                    `json:"proxyIPLibrary"`
	ProxyIPLibraryIDs                  []string                  `json:"proxyIPLibraryIDs,omitempty"`
	ProxyIPCustomSourceIDs             []string                  `json:"proxyIPCustomSourceIDs,omitempty"`
	ProxyIPLibraryTag                  string                    `json:"proxyIPLibraryTag,omitempty"`
	ProxyIPUseOptimizedCandidates      bool                      `json:"proxyIPUseOptimizedCandidates"`
	MihomoUseOptimizedCandidates       bool                      `json:"mihomoUseOptimizedCandidates"`
	MihomoUsePreviousProxyIPCandidates bool                      `json:"mihomoUsePreviousProxyIPCandidates"`
	TaskMode                           string                    `json:"taskMode"`
	MihomoMediaCheck                   bool                      `json:"mihomoMediaCheck"`
	MihomoSpeedTest                    bool                      `json:"mihomoSpeedTest"`
	MihomoSpeedTestURL                 string                    `json:"mihomoSpeedTestURL"`
	MihomoSpeedConcurrency             int                       `json:"mihomoSpeedConcurrency"`
	MihomoLivenessTimeoutMS            int                       `json:"mihomoLivenessTimeoutMs"`
	MihomoSpeedTimeoutMS               int                       `json:"mihomoSpeedTimeoutMs"`
	MihomoSpeedMaxBytesMB              int                       `json:"mihomoSpeedMaxBytesMB"`
	MihomoMode                         string                    `json:"mihomoMode"`
	MihomoConcurrency                  int                       `json:"mihomoConcurrency"`
	StatusBarTheme                     string                    `json:"statusBarTheme"`
}

// CustomInputSource is a persisted user-managed scan source. InputSources
// remains the effective list for the current scan; CustomSources stores the
// complete library so unchecked entries are not lost between launches.
type CustomInputSource struct {
	ID     string `json:"id"`
	Source string `json:"source"`
	Kind   string `json:"kind"`
	Name   string `json:"name,omitempty"`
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
	CloudflareIPKnown             bool                            `json:"cloudflareIPKnown"`
	CloudflareOfficial            bool                            `json:"cloudflareOfficial"`
	SpeedTested                   bool                            `json:"speedTested"`
	SpeedPartial                  bool                            `json:"speedPartial"`
	SpeedError                    string                          `json:"speedError,omitempty"`
	Qualified                     bool                            `json:"qualified"`
	PremiumRouteStatus            string                          `json:"premiumRouteStatus,omitempty"`
	PremiumRouteReached           bool                            `json:"premiumRouteReached,omitempty"`
	PremiumRouteError             string                          `json:"premiumRouteError,omitempty"`
	PremiumRouteASNDataReady      bool                            `json:"premiumRouteASNDataReady"`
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
}

type ScanSummary struct {
	Stopped          bool         `json:"stopped"`
	Total            int          `json:"total"`
	Alive            int          `json:"alive"`
	Qualified        int          `json:"qualified"`
	SpeedTestEnabled bool         `json:"speedTestEnabled"`
	OutputFile       string       `json:"outputFile"`
	ElapsedSeconds   float64      `json:"elapsedSeconds"`
	Results          []ScanResult `json:"results"`
	ServiceError     string       `json:"serviceError,omitempty"`
}

type ScanState struct {
	Running bool `json:"running"`
}

type ScanLog struct {
	Message string `json:"message"`
	Level   string `json:"level,omitempty"`
}

type ScanError struct {
	Message string `json:"message"`
}

type ScanService struct {
	appProvider          func() *application.App
	notify               func(title, body string)
	mu                   sync.Mutex
	settingsMu           sync.Mutex
	cancel               context.CancelFunc
	routeMu              sync.Mutex
	routeCancel          context.CancelFunc
	preflightEventsOnce  sync.Once
	preflightEventsReady bool
	preflightMu          sync.Mutex
	preflightDecision    chan bool
}

func New(appProvider func() *application.App, notifier ...func(title, body string)) *ScanService {
	service := &ScanService{appProvider: appProvider}
	if len(notifier) > 0 {
		service.notify = notifier[0]
	}
	return service
}

func (s *ScanService) notifyOS(title, body string) {
	if s == nil || s.notify == nil || strings.TrimSpace(title) == "" || strings.TrimSpace(body) == "" {
		return
	}
	defer func() { _ = recover() }()
	s.notify(title, body)
}

// GetLineTestTargets returns the pinned and dynamically refreshed vpslog
// Looking Glass target catalog. These targets are not CDN or ProxyIP candidates.
func (s *ScanService) GetLineTestTargets() ([]engine.LineTestTargetInfo, error) {
	return engine.BuildLineTestTargetCatalog(context.Background())
}

// RunLineTrace runs selected route probes. The call is cancellable through
// StopLineTrace and does not touch CDN/ProxyIP scan state or settings.
func (s *ScanService) RunLineTrace(ids []string, options engine.LineTraceOptions) ([]engine.LineTraceResult, error) {
	s.routeMu.Lock()
	if s.routeCancel != nil {
		s.routeMu.Unlock()
		return nil, errors.New("线路测试正在运行")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.routeCancel = cancel
	s.routeMu.Unlock()
	releaseBackground := acquireBackgroundExecution(options.Locale)
	defer func() {
		releaseBackground()
		cancel()
		s.routeMu.Lock()
		s.routeCancel = nil
		s.routeMu.Unlock()
	}()
	dataDir, err := s.applicationDataDir()
	if err != nil {
		return nil, err
	}
	results, err := engine.RunLineTracesWithDataDir(ctx, ids, options, dataDir)
	if err == nil && ctx.Err() == nil && len(results) > 0 {
		title, body := lineTraceCompletionNotification(options.Locale, len(results), engine.CountPremiumRouteTargets(results))
		s.notifyOS(title, body)
	}
	return results, err
}

// StopLineTrace cancels active Go-native UDP/ICMP route probes.
func (s *ScanService) StopLineTrace() {
	s.routeMu.Lock()
	cancel := s.routeCancel
	s.routeMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// SetMobileAppearance synchronizes the native system bars with the active UI theme.
// The status bar matches the mobile brand header; the navigation bar and native
// window background use the page surface so the two edges can follow their UI.
func (s *ScanService) SetMobileAppearance(isDark bool, statusBarColor, navigationBarColor string) {
	if !application.System.IsMobile() {
		return
	}

	parseColor := func(value string) (uint32, error) {
		hex := strings.TrimPrefix(strings.TrimSpace(value), "#")
		if len(hex) != 6 {
			return 0, fmt.Errorf("invalid color %q", value)
		}
		rgb, err := strconv.ParseUint(hex, 16, 24)
		return uint32(rgb), err
	}

	statusRGB, err := parseColor(statusBarColor)
	if err != nil {
		return
	}
	navigationRGB, err := parseColor(navigationBarColor)
	if err != nil {
		return
	}

	style := "dark" // Light surface: dark system icons.
	if isDark {
		style = "light"
	}
	payload, _ := json.Marshal(map[string]any{
		"style":              style,
		"hidden":             false,
		"color":              fmt.Sprintf("#%06X", statusRGB),
		"navigationBarColor": fmt.Sprintf("#%06X", navigationRGB),
	})
	application.Mobile.SetStatusBar(string(payload))

	if s == nil || s.appProvider == nil {
		return
	}
	app := s.appProvider()
	if app == nil || app.Window == nil {
		return
	}
	window, ok := app.Window.Get("main")
	if !ok {
		return
	}
	if setter, ok := window.(interface {
		SetBackgroundColour(application.RGBA) application.Window
	}); ok {
		setter.SetBackgroundColour(application.NewRGB(
			uint8(navigationRGB>>16), uint8(navigationRGB>>8), uint8(navigationRGB),
		))
	}
}

func (s *ScanService) OpenInBrowser(rawURL string) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("打开系统浏览器失败: %v", recovered)
		}
	}()

	parsed, err := url.ParseRequestURI(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Port() != "" {
		return errors.New("仅允许打开 HTTPS 链接")
	}
	if application.System.IsMobile() {
		application.Mobile.OpenURL(rawURL)
		return nil
	}
	if s == nil || s.appProvider == nil {
		return errors.New("系统浏览器不可用")
	}
	app := s.appProvider()
	if app == nil || app.Browser == nil {
		return errors.New("系统浏览器不可用")
	}
	return app.Browser.OpenURL(rawURL)
}

func (s *ScanService) emit(event string, data any) {
	if s == nil || s.appProvider == nil {
		return
	}
	if app := s.appProvider(); app != nil && app.Event != nil {
		app.Event.Emit(event, data)
	}
}

func (s *ScanService) ensureNetworkPreflightEvents() bool {
	s.preflightEventsOnce.Do(func() {
		if s == nil || s.appProvider == nil {
			return
		}
		app := s.appProvider()
		if app == nil || app.Event == nil {
			return
		}
		app.Event.On("scan:network-preflight-continue", func(_ *application.CustomEvent) {
			s.resolveNetworkPreflight(true)
		})
		app.Event.On("scan:network-preflight-cancel", func(_ *application.CustomEvent) {
			s.resolveNetworkPreflight(false)
		})
		s.preflightEventsReady = true
	})
	return s.preflightEventsReady
}

func (s *ScanService) resolveNetworkPreflight(accepted bool) {
	s.preflightMu.Lock()
	decision := s.preflightDecision
	if decision != nil {
		s.preflightDecision = nil
	}
	s.preflightMu.Unlock()
	if decision != nil {
		select {
		case decision <- accepted:
		default:
		}
	}
}

// waitForMobileNetworkPreflight pauses local direct probes until the user
// accepts the VPN/TUN or mobile-data warning. It is called only after all
// required downloads and task preparation have completed.
func (s *ScanService) waitForMobileNetworkPreflight(ctx context.Context, task string, speedTest, warnOnCellular bool) error {
	diagnostics := collectMobileNetworkDiagnostics()
	cellular := diagnostics.Mobile && warnOnCellular && diagnostics.Type == "cellular"
	vpn := diagnostics.VPNLikely || diagnostics.Type == "vpn"
	if !diagnostics.Mobile && !vpn {
		return nil
	}
	if diagnostics.Available && !cellular && !vpn {
		return nil
	}
	if !s.ensureNetworkPreflightEvents() {
		return errors.New("无法打开网络环境确认窗口")
	}
	decision := make(chan bool, 1)
	s.preflightMu.Lock()
	if s.preflightDecision != nil {
		s.preflightMu.Unlock()
		return errors.New("已有网络确认窗口正在等待响应")
	}
	s.preflightDecision = decision
	s.preflightMu.Unlock()
	defer func() {
		s.preflightMu.Lock()
		if s.preflightDecision == decision {
			s.preflightDecision = nil
		}
		s.preflightMu.Unlock()
	}()
	s.emit("scan:network-preflight", NetworkPreflightRequest{
		Task: task, SpeedTest: speedTest, WarnOnCellular: warnOnCellular, Diagnostics: diagnostics,
	})
	timer := time.NewTimer(120 * time.Second)
	defer timer.Stop()
	select {
	case accepted := <-decision:
		if accepted {
			return nil
		}
		return engine.ErrPreProbeDeclined
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return engine.ErrPreProbeDeclined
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
			Category: library.Category, Tags: append([]string(nil), library.Tags...), Modes: append([]string(nil), library.Modes...),
			Provider: library.Provider, Region: library.Region, SourceURL: library.SourceURL, MaxAgeMinutes: library.MaxAgeMinutes,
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
		AddFilter("IP 地址文件", "*.txt;*.csv;*.zip;*.list;*.dat;*.json;*.yaml;*.yml;*.gz").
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
		dataDir, err := s.applicationDataDir()
		if err != nil {
			return "", err
		}
		exportDir := filepath.Join(dataDir, "results", "exports")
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

func isValidProxyIPAPIChoice(choice string) bool {
	switch strings.ToLower(strings.TrimSpace(choice)) {
	case "wasmer", "otc-loc", "otc-xyz", "otc-kz", "otc-pvf", "otc-cfproxy":
		return true
	default:
		return false
	}
}

func isRetiredProxyCheckEndpoint(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Hostname()) {
	case "check.proxyip.cmliussss.net", "cfproxy.hstn.me", "proxyip.thsite.top", "cfproxy.cu.ma":
		return true
	default:
		return false
	}
}

func (s *ScanService) applicationBaseDir() (string, error) {
	if application.System.IsMobile() {
		base := strings.TrimSpace(application.Mobile.StoragePath())
		if base == "" {
			return "", errors.New("应用私有存储目录不可用")
		}
		return base, nil
	}
	if cwd, err := os.Getwd(); err == nil {
		if _, statErr := os.Stat(filepath.Join(cwd, "go.mod")); statErr == nil {
			return filepath.Abs(cwd)
		}
	}
	executable, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("定位应用目录失败: %w", err)
	}
	base := filepath.Dir(executable)
	if strings.EqualFold(filepath.Base(base), "bin") {
		base = filepath.Dir(base)
	}
	return filepath.Abs(base)
}

// applicationDataDir keeps all generated downloads, caches, scan outputs and
// temporary files under one data/ folder beside the desktop application (or
// inside mobile private storage). It also migrates legacy root-level files.
func (s *ScanService) applicationDataDir() (string, error) {
	base, err := s.applicationBaseDir()
	if err != nil {
		return "", err
	}
	dataDir := filepath.Join(base, "data")
	if err := engine.EnsureDataLayout(dataDir); err != nil {
		return "", err
	}
	if err := migrateLegacyAppData(base, dataDir); err != nil {
		return "", err
	}
	return dataDir, nil
}

func moveLegacyFile(source, destination string) error {
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return err
	}
	sourceInfo, err := os.Stat(source)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if destinationInfo, statErr := os.Stat(destination); statErr == nil {
		if !sourceInfo.ModTime().After(destinationInfo.ModTime()) {
			return os.Remove(source)
		}
		if err := os.Remove(destination); err != nil {
			return err
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	if err := os.Rename(source, destination); err == nil {
		return nil
	}
	// Fall back to copy/remove when old data lives on a different volume.
	body, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	if err := os.WriteFile(destination, body, sourceInfo.Mode().Perm()); err != nil {
		return err
	}
	return os.Remove(source)
}

func migrateLegacyDirectory(sourceDir, destinationDir string) error {
	entries, err := os.ReadDir(sourceDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		source := filepath.Join(sourceDir, entry.Name())
		destination := filepath.Join(destinationDir, entry.Name())
		if entry.IsDir() {
			if err := migrateLegacyDirectory(source, destination); err != nil {
				return err
			}
			if err := os.Remove(source); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		if err := moveLegacyFile(source, destination); err != nil {
			return fmt.Errorf("迁移旧文件 %s 失败: %w", source, err)
		}
	}
	return nil
}

func legacyResultFolder(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "unqualified"):
		return "unqualified"
	case strings.Contains(lower, "proxyip"):
		return "proxyip"
	case strings.Contains(lower, "mihomo"):
		return "mihomo"
	default:
		return "cdn"
	}
}

func migrateLegacyAppData(baseDir, dataDir string) error {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		lower := strings.ToLower(name)
		source := filepath.Join(baseDir, name)
		if entry.IsDir() {
			switch lower {
			case "source-cache":
				if err := migrateLegacyDirectory(source, filepath.Join(dataDir, "cache", "sources")); err != nil {
					return err
				}
				_ = os.Remove(source)
			case "tmp":
				if err := migrateLegacyDirectory(source, filepath.Join(dataDir, "tmp")); err != nil {
					return err
				}
				_ = os.Remove(source)
			}
			continue
		}
		var destination string
		switch {
		case lower == "locations.json":
			destination = filepath.Join(dataDir, "cache", name)
		case strings.HasPrefix(lower, "ip_") && (strings.HasSuffix(lower, ".txt") || strings.HasSuffix(lower, ".csv") || strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".list") || strings.HasSuffix(lower, ".dat") || strings.HasSuffix(lower, ".cache-revision") || strings.HasSuffix(lower, ".evidence.json")):
			destination = filepath.Join(dataDir, "ip-lists", name)
		case lower == "ip.txt" || lower == "txt.zip" || lower == "cm.txt":
			destination = filepath.Join(dataDir, "ip-lists", name)
		case lower == "scan_ips.txt" || lower == "scan_ips.csv" || lower == "cf_ips.csv" || lower == "proxyip.csv":
			destination = filepath.Join(dataDir, "cache", "sources", name)
		case (strings.HasPrefix(lower, "result_") || lower == "result.csv") && strings.HasSuffix(lower, ".csv"):
			destination = filepath.Join(dataDir, "results", legacyResultFolder(name), name)
		}
		if destination != "" {
			if err := moveLegacyFile(source, destination); err != nil {
				return fmt.Errorf("迁移旧文件 %s 失败: %w", source, err)
			}
		}
	}
	return engine.EnsureDataLayout(dataDir)
}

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
	// The previous release saved user-defined ports as customHTTPPorts and
	// probed them without TLS. Preserve those selections while migrating the
	// setting to customHttpsPorts, whose default probe mode is now HTTPS.
	if _, hasHTTPSField := savedFields["customHttpsPorts"]; !hasHTTPSField {
		if legacyPorts, ok := savedFields["customHTTPPorts"]; ok {
			if err := json.Unmarshal(legacyPorts, &saved.CustomHTTPSPorts); err != nil {
				return defaults, fmt.Errorf("迁移旧版自定义端口配置失败: %w", err)
			}
		}
	}
	fallbacks := defaults
	mergeScanOptions(&defaults, saved)
	if _, exists := savedFields["proxyIPUseOptimizedCandidates"]; !exists {
		defaults.ProxyIPUseOptimizedCandidates = fallbacks.ProxyIPUseOptimizedCandidates
	}
	if _, exists := savedFields["mihomoUseOptimizedCandidates"]; !exists {
		defaults.MihomoUseOptimizedCandidates = fallbacks.MihomoUseOptimizedCandidates
	}
	if _, exists := savedFields["mihomoUsePreviousProxyIPCandidates"]; !exists {
		defaults.MihomoUsePreviousProxyIPCandidates = fallbacks.MihomoUsePreviousProxyIPCandidates
	}
	// Before manualIPSelected existed, a non-empty directIP field implicitly
	// enabled direct probing. Preserve that behavior for existing settings.
	if _, exists := savedFields["manualIPSelected"]; !exists {
		defaults.ManualIPSelected = strings.TrimSpace(saved.DirectIP) != ""
	}
	// Explicitly saved concurrency values always belong to the user.
	// Do not infer that 200/1 are defaults: users may have intentionally
	// selected those values. Apply 1000/10 only when the corresponding field
	// is genuinely absent from the saved settings file.
	if _, exists := savedFields["maxThreads"]; !exists {
		defaults.MaxThreads = fallbacks.MaxThreads
	}
	if _, exists := savedFields["speedTestThreads"]; !exists {
		defaults.SpeedTestThreads = fallbacks.SpeedTestThreads
	}
	if _, exists := savedFields["premiumRouteConcurrency"]; !exists {
		defaults.PremiumRouteConcurrency = fallbacks.PremiumRouteConcurrency
	}
	if _, exists := savedFields["ipInfoConcurrency"]; !exists {
		defaults.IPInfoConcurrency = fallbacks.IPInfoConcurrency
	}
	if _, exists := savedFields["downloadTestEnabled"]; !exists {
		defaults.DownloadTestEnabled = true
	}
	if _, exists := savedFields["autoProxyIPCheck"]; !exists {
		defaults.AutoProxyIPCheck = true
	}
	if _, exists := savedFields["mihomoMediaCheck"]; !exists {
		defaults.MihomoMediaCheck = true
	}
	if _, exists := savedFields["defaultPorts"]; !exists {
		if saved.Port > 0 && saved.Port != 443 {
			legacyPorts := engine.NormalizeDefaultPorts([]int{saved.Port})
			if len(legacyPorts) > 0 {
				defaults.DefaultPorts = legacyPorts
				// Older settings stored only one fallback port. Non-Cloudflare
				// ports migrate to custom HTTPS and are probed with TLS by default.
				if !engine.IsCloudflareHTTPPort(saved.Port) && !engine.IsCloudflareHTTPSPort(saved.Port) {
					defaults.CustomHTTPSPorts = []int{saved.Port}
				}
			}
		}
		if len(defaults.DefaultPorts) == 0 {
			defaults.DefaultPorts = engine.DefaultCloudflarePorts()
		}
	} else {
		defaults.DefaultPorts = engine.NormalizeDefaultPorts(saved.DefaultPorts)
		// The previous release selected 443, 8443 and 2096 by default.
		// Migrate that untouched preset to the new single-port default while
		// preserving other saved selections.
		if len(defaults.DefaultPorts) == 3 && defaults.DefaultPorts[0] == 443 && defaults.DefaultPorts[1] == 8443 && defaults.DefaultPorts[2] == 2096 {
			defaults.DefaultPorts = engine.DefaultCloudflarePorts()
		}
		if len(defaults.DefaultPorts) == 0 {
			defaults.DefaultPorts = engine.DefaultCloudflarePorts()
		}
	}
	defaults.CustomHTTPSPorts = engine.NormalizeCustomHTTPSPorts(defaults.CustomHTTPSPorts)
	defaults.DefaultPorts = engine.IncludeCustomHTTPSPorts(defaults.DefaultPorts, defaults.CustomHTTPSPorts)
	if defaults.PremiumRouteConcurrency <= 0 {
		defaults.PremiumRouteConcurrency = engine.DefaultPremiumRouteConcurrency
	}
	defaults.PremiumRouteConcurrency = min(engine.MaxPremiumRouteConcurrency, defaults.PremiumRouteConcurrency)
	if defaults.IPInfoConcurrency <= 0 {
		defaults.IPInfoConcurrency = engine.DefaultIPInfoConcurrency
	}
	defaults.IPInfoConcurrency = min(engine.MaxIPInfoConcurrency, defaults.IPInfoConcurrency)
	if strings.TrimSpace(defaults.WorkerEndpoint) == "" && strings.ToLower(strings.TrimSpace(defaults.WorkerProvider)) != "manual" {
		defaults.WorkerEndpoint = defaultProxyIPWorkerEndpoint
	}
	endpoint := strings.TrimRight(strings.TrimSpace(defaults.WorkerEndpoint), "/")
	wasmerEndpoint := strings.TrimRight(defaultProxyIPWorkerEndpoint, "/")
	if isRetiredProxyCheckEndpoint(endpoint) {
		defaults.WorkerEndpoint = defaultProxyIPWorkerEndpoint
		defaults.WorkerProvider = "auto"
		endpoint = wasmerEndpoint
	}
	switch strings.ToLower(strings.TrimSpace(defaults.WorkerProvider)) {
	case "auto":
		// Auto means automatic protocol recognition. A custom endpoint is
		// still valid in this mode and must not be silently changed to manual.
		defaults.WorkerProvider = "auto"
	case "manual":
		defaults.WorkerProvider = "manual"
	case "":
		// Older settings did not persist the mode. Infer it from the endpoint.
		if endpoint == wasmerEndpoint {
			defaults.WorkerProvider = "auto"
		} else {
			defaults.WorkerProvider = "manual"
		}
	default:
		// Migrate older per-provider values. A Wasmer endpoint remains auto;
		// other saved URLs are treated as custom manual inputs.
		if endpoint == wasmerEndpoint {
			defaults.WorkerProvider = "auto"
		} else {
			defaults.WorkerProvider = "manual"
		}
	}
	if !isValidProxyIPAPIChoice(defaults.WorkerAPIChoice) {
		defaults.WorkerAPIChoice = "wasmer"
	}
	if defaults.ProxyIPLibrary == "" {
		defaults.ProxyIPLibrary = "__scan_current__"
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
	if defaults.MihomoLivenessTimeoutMS <= 0 || defaults.MihomoLivenessTimeoutMS == legacyDefaultMihomoLivenessTimeoutMS {
		// 15000 ms was the previous full-request default. Migrate that specific
		// value to the new 6000 ms proxy-dial timeout; custom values are kept.
		defaults.MihomoLivenessTimeoutMS = defaultMihomoLivenessTimeoutMS
	}
	defaults.MihomoLivenessTimeoutMS = min(maxMihomoLivenessTimeoutMS, max(minMihomoLivenessTimeoutMS, defaults.MihomoLivenessTimeoutMS))
	if defaults.MihomoSpeedTimeoutMS <= 0 {
		defaults.MihomoSpeedTimeoutMS = defaultMihomoSpeedTimeoutMS
	}
	defaults.MihomoSpeedTimeoutMS = min(maxMihomoSpeedTimeoutMS, max(minMihomoSpeedTimeoutMS, defaults.MihomoSpeedTimeoutMS))
	if defaults.MihomoSpeedMaxBytesMB <= 0 {
		defaults.MihomoSpeedMaxBytesMB = defaultMihomoSpeedMaxBytesMB
	}
	defaults.MihomoSpeedMaxBytesMB = min(maxMihomoSpeedMaxBytesMB, max(minMihomoSpeedMaxBytesMB, defaults.MihomoSpeedMaxBytesMB))
	if defaults.MihomoConcurrency <= 0 || defaults.MihomoConcurrency == 24 {
		// Version before the staged Mihomo pipeline used 24 as its default.
		// Migrate that old default to the new higher liveness preset while
		// preserving other explicitly selected concurrency values.
		defaults.MihomoConcurrency = defaultMihomoConcurrency
	}
	if defaults.MihomoConcurrency > maxMihomoConcurrency {
		defaults.MihomoConcurrency = maxMihomoConcurrency
	}
	return defaults, nil
}

func (s *ScanService) saveSettings(settings ScanOptions) error {
	if len(settings.ProxyIPCandidates) > 2<<20 || len(settings.SubscriptionInput) > 4<<20 || len(settings.MihomoSubscriptionState) > 6<<20 || len(settings.MihomoServerFallbackCandidates) > maxMihomoServerFallbackInputBytes {
		return errors.New("ProxyIP 候选超过 2 MiB、订阅内容超过 4 MiB、节点状态超过 6 MiB 或 Server 兜底候选超过 16 KiB")
	}
	// Subscription groups, local-file availability and mobile network diagnostics
	// are runtime-only data. Do not persist expanded payloads or stale checks.
	settings.MihomoSubscriptionGroups = ""
	settings.CustomSourceFileStatus = nil
	settings.NetworkDiagnostics = nil
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	path, err := s.settingsFilePath()
	if err != nil {
		return err
	}
	settings.WorkerProvider = strings.ToLower(strings.TrimSpace(settings.WorkerProvider))
	if settings.WorkerProvider != "manual" {
		settings.WorkerProvider = "auto"
	}
	if !isValidProxyIPAPIChoice(settings.WorkerAPIChoice) {
		settings.WorkerAPIChoice = "wasmer"
	}
	if settings.ProxyIPLibrary == "" {
		settings.ProxyIPLibrary = "__scan_current__"
	}
	if settings.PremiumRouteConcurrency <= 0 {
		settings.PremiumRouteConcurrency = engine.DefaultPremiumRouteConcurrency
	}
	settings.PremiumRouteConcurrency = min(engine.MaxPremiumRouteConcurrency, settings.PremiumRouteConcurrency)
	if settings.IPInfoConcurrency <= 0 {
		settings.IPInfoConcurrency = engine.DefaultIPInfoConcurrency
	}
	settings.IPInfoConcurrency = min(engine.MaxIPInfoConcurrency, settings.IPInfoConcurrency)
	if settings.StatusBarTheme != "dark" && settings.StatusBarTheme != "light" {
		settings.StatusBarTheme = "light"
	}
	if settings.TaskMode != "proxyip" && settings.TaskMode != "mihomo" {
		settings.TaskMode = "cdn"
	}
	if settings.MihomoMode != "proxyip" && settings.MihomoMode != "server" {
		settings.MihomoMode = "original"
	}
	if strings.TrimSpace(settings.MihomoSpeedTestURL) == "" ||
		strings.TrimSpace(settings.MihomoSpeedTestURL) == "https://cachefly.cachefly.net/50mb.test" {
		// Upgrade the previous built-in default while preserving user-defined URLs.
		settings.MihomoSpeedTestURL = defaultMihomoSpeedTestURL
	}
	if settings.MihomoSpeedConcurrency <= 0 {
		settings.MihomoSpeedConcurrency = defaultMihomoSpeedConcurrency
	}
	if settings.MihomoSpeedConcurrency > maxMihomoSpeedConcurrency {
		settings.MihomoSpeedConcurrency = maxMihomoSpeedConcurrency
	}
	if settings.MihomoLivenessTimeoutMS <= 0 || settings.MihomoLivenessTimeoutMS == legacyDefaultMihomoLivenessTimeoutMS {
		settings.MihomoLivenessTimeoutMS = defaultMihomoLivenessTimeoutMS
	}
	settings.MihomoLivenessTimeoutMS = min(maxMihomoLivenessTimeoutMS, max(minMihomoLivenessTimeoutMS, settings.MihomoLivenessTimeoutMS))
	if settings.MihomoSpeedTimeoutMS <= 0 {
		settings.MihomoSpeedTimeoutMS = defaultMihomoSpeedTimeoutMS
	}
	settings.MihomoSpeedTimeoutMS = min(maxMihomoSpeedTimeoutMS, max(minMihomoSpeedTimeoutMS, settings.MihomoSpeedTimeoutMS))
	if settings.MihomoSpeedMaxBytesMB <= 0 {
		settings.MihomoSpeedMaxBytesMB = defaultMihomoSpeedMaxBytesMB
	}
	settings.MihomoSpeedMaxBytesMB = min(maxMihomoSpeedMaxBytesMB, max(minMihomoSpeedMaxBytesMB, settings.MihomoSpeedMaxBytesMB))
	if settings.MihomoConcurrency <= 0 {
		settings.MihomoConcurrency = defaultMihomoConcurrency
	}
	if settings.MihomoConcurrency > maxMihomoConcurrency {
		settings.MihomoConcurrency = maxMihomoConcurrency
	}
	settings.DefaultPorts = engine.NormalizeDefaultPorts(settings.DefaultPorts)
	settings.CustomHTTPSPorts = engine.NormalizeCustomHTTPSPorts(settings.CustomHTTPSPorts)
	settings.DefaultPorts = engine.IncludeCustomHTTPSPorts(settings.DefaultPorts, settings.CustomHTTPSPorts)
	if len(settings.DefaultPorts) == 0 {
		settings.DefaultPorts = engine.DefaultCloudflarePorts()
	}
	if settings.Port <= 0 {
		settings.Port = settings.DefaultPorts[0]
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
		return nil
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("保存配置失败: %w", err)
	}
	return nil
}

func mergeScanOptions(dst *ScanOptions, src ScanOptions) {
	if src.InputFile == "" && len(src.InputFiles) == 0 && len(src.InputSources) == 0 && src.DirectIP == "" && src.Port == 0 {
		return
	}
	*dst = src
}

func (s *ScanService) proxyIPDataDir() (string, error) {
	return s.applicationDataDir()
}

func (s *ScanService) defaultScanOptions() ScanOptions {
	o := engine.DefaultOptions()
	return ScanOptions{
		InputFile: "cidr-blind-scan-bundle", Port: o.DefaultPort, DefaultPorts: engine.DefaultCloudflarePorts(), CustomHTTPSPorts: nil, MaxThreads: o.MaxThreads,
		SpeedTestThreads: o.SpeedTestThreads, PremiumRouteConcurrency: engine.DefaultPremiumRouteConcurrency, IPInfoConcurrency: engine.DefaultIPInfoConcurrency, SpeedLimit: o.SpeedLimit,
		RequestNum: o.RequestNum, EnableTLS: o.EnableTLS, TCPLimit: o.TCPLimit,
		HTTPLimit: o.HTTPLimit, LossLimit: o.LossLimit, SpeedTestURL: o.SpeedTestURL,
		SNIDomain: o.SNIDomain, HTTPHost: o.HTTPHost, ProbePath: o.ProbePath, TCPAttempts: o.TCPAttempts, SpeedTestRounds: o.SpeedTestRounds,
		MultipleNum: o.MultipleNum, CIDRSamples: o.CIDRSamples, MaxCandidates: o.MaxCandidates,
		WorkerEndpoint: defaultProxyIPWorkerEndpoint, WorkerProvider: "auto", WorkerAPIChoice: "wasmer", ProxyIPLibrary: "__scan_current__", TaskMode: "cdn",
		ProxyIPUseOptimizedCandidates: true, MihomoUseOptimizedCandidates: true, MihomoUsePreviousProxyIPCandidates: true,
		DownloadTestEnabled: true, AutoProxyIPCheck: true, UseIPv6: true,
		MihomoMediaCheck: true, MihomoMode: "original", MihomoConcurrency: defaultMihomoConcurrency,
		MihomoSpeedTestURL: defaultMihomoSpeedTestURL, MihomoSpeedConcurrency: defaultMihomoSpeedConcurrency,
		MihomoLivenessTimeoutMS: defaultMihomoLivenessTimeoutMS, MihomoSpeedTimeoutMS: defaultMihomoSpeedTimeoutMS,
		MihomoSpeedMaxBytesMB: defaultMihomoSpeedMaxBytesMB, StatusBarTheme: "light",
	}
}

func (s *ScanService) GetDefaults() ScanOptions {
	settings, err := s.loadSettings()
	if err != nil {
		defaults := s.defaultScanOptions()
		diagnostics := collectMobileNetworkDiagnostics()
		defaults.NetworkDiagnostics = &diagnostics
		return defaults
	}
	// Return live local-file availability alongside persisted custom sources.
	// This field is stripped by saveSettings and is never stored as stale state.
	fileStatus := make(map[string]bool)
	for _, source := range settings.CustomSources {
		if source.Kind != "file" || strings.TrimSpace(source.Source) == "" {
			continue
		}
		info, statErr := os.Stat(source.Source)
		fileStatus[source.ID] = statErr == nil && info.Mode().IsRegular()
	}
	settings.CustomSourceFileStatus = fileStatus
	diagnostics := collectMobileNetworkDiagnostics()
	settings.NetworkDiagnostics = &diagnostics
	return settings
}

func isLikelyVPNInterface(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, prefix := range []string{"tun", "tap", "wg", "utun", "ppp", "ipsec", "vpn"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	// Windows adapter FriendlyName and driver Description are both checked.
	// VPN clients often expose names such as "sing-tun Tunnel", "Wintun",
	// or "WireGuard Tunnel" instead of tun0/tunX.
	for _, marker := range []string{"vpn", "tun", "wireguard", "wintun", "tailscale", "zerotier"} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

// isLikelyVPNAdapter also considers native interface metadata. On Windows,
// net.Interfaces maps IF_TYPE_TUNNEL and IF_TYPE_PPP to FlagPointToPoint, so
// this remains a useful TUN/VPN signal even if adapter names are localized or
// the optional driver-description lookup is unavailable.
func isLikelyVPNAdapter(name, description string, isTunnel, pointToPoint bool) bool {
	return isTunnel || pointToPoint || isLikelyVPNInterface(name) || isLikelyVPNInterface(description)
}

func applyMobileNetworkStatus(raw string, result *MobileNetworkDiagnostics) {
	if result == nil || strings.TrimSpace(raw) == "" {
		return
	}
	var status struct {
		Available       *bool  `json:"available"`
		Connected       bool   `json:"connected"`
		Type            string `json:"type"`
		VPN             bool   `json:"vpn"`
		IsVPN           bool   `json:"isVpn"`
		VPNLikely       bool   `json:"vpnLikely"`
		HasVPNTransport bool   `json:"hasVpnTransport"`
	}
	if json.Unmarshal([]byte(raw), &status) != nil {
		return
	}
	// Older native bridges omit "available"; treat their non-empty valid JSON
	// as available. Newer bridge code explicitly reports failures as false.
	if status.Available != nil && !*status.Available {
		return
	}
	result.Available = true
	result.Connected = status.Connected
	result.Type = strings.ToLower(strings.TrimSpace(status.Type))
	result.VPNLikely = status.VPN || status.IsVPN || status.VPNLikely || status.HasVPNTransport || strings.Contains(result.Type, "vpn")
}

func collectMobileNetworkDiagnostics() (result MobileNetworkDiagnostics) {
	result.Mobile = application.System.IsMobile()

	// Android's native bridge reports NetworkCapabilities.TRANSPORT_VPN.
	// Desktop platforms use active adapter names as a best-effort VPN/TUN
	// signal; this deliberately does not claim that every VPN adapter routes
	// the scan targets.
	if result.Mobile {
		func() {
			defer func() { _ = recover() }()
			applyMobileNetworkStatus(application.Mobile.NetworkJSON(), &result)
		}()
	}

	seen := make(map[string]bool)
	interfaceDetails := platformNetworkInterfaceDetails()
	addInterface := func(name string, up, pointToPoint bool) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] || !up {
			return
		}
		seen[name] = true
		details := interfaceDetails[name]
		description := strings.TrimSpace(details.Description)
		if isLikelyVPNAdapter(name, description, details.IsTunnel, pointToPoint) {
			result.VPNLikely = true
			display := name
			if description != "" && !strings.EqualFold(description, name) {
				display += "（" + description + "）"
			}
			result.Interfaces = append(result.Interfaces, display+"（已启用）")
		}
	}
	if interfaces, err := net.Interfaces(); err == nil {
		if !result.Mobile {
			result.Available = true
		}
		for _, iface := range interfaces {
			up := iface.Flags&net.FlagUp != 0
			if !result.Mobile && up && iface.Flags&net.FlagLoopback == 0 {
				result.Connected = true
			}
			addInterface(iface.Name, up, iface.Flags&net.FlagPointToPoint != 0)
		}
	}
	if result.Mobile {
		if entries, err := os.ReadDir("/sys/class/net"); err == nil {
			for _, entry := range entries {
				addInterface(entry.Name(), true, false)
			}
		}
	}
	if !result.Mobile && result.VPNLikely {
		result.Type = "vpn"
	} else if !result.Mobile && result.Connected {
		result.Type = "ethernet"
	}
	sort.Strings(result.Interfaces)
	return result
}

// normalizeCDNSourceSelection makes the active CDN library category the
// sole authority for scan inputs. Custom files/URLs and the manual-IP field
// are persisted independently, but they must never be merged into a built-in
// category scan (or vice versa).
func normalizeCDNSourceSelection(options ScanOptions) ScanOptions {
	// Mihomo checks subscription nodes and replacement candidates; its input
	// set is unrelated to the CDN library picker.
	if options.TaskMode == "mihomo" || options.LibraryCategory == "" {
		return options
	}

	switch options.LibraryCategory {
	case "custom":
		options.InputFile = ""
		options.InputFiles = nil
		if !options.ManualIPSelected {
			options.DirectIP = ""
		}
	case "cidr", "optimized", "tri-network", "community":
		options.InputSources = nil
		options.DirectIP = ""
		options.InputFile = ""
	}
	return options
}

// validateCDNSourceSelection validates the IP-library selection used by the
// CDN scanner. Mihomo scans subscription nodes and its own replacement
// candidates; the active CDN library category is unrelated and must never
// prevent a Mihomo task from starting.
func validateCDNSourceSelection(options ScanOptions) error {
	if options.TaskMode == "mihomo" || options.LibraryCategory != "custom" {
		return nil
	}
	effectiveDirectIP := strings.TrimSpace(options.DirectIP)
	if !options.ManualIPSelected {
		effectiveDirectIP = ""
	}
	if len(options.InputSources) == 0 && effectiveDirectIP == "" {
		return errors.New("自定义分类没有勾选任何来源")
	}
	return nil
}

func (s *ScanService) Start(options ScanOptions) error {
	options = normalizeCDNSourceSelection(options)
	if err := validateCDNSourceSelection(options); err != nil {
		return err
	}
	defaults := s.GetDefaults()
	// The selected CDN IP library is not an input to Mihomo subscription
	// checks. Avoid injecting the CDN default library into unrelated tasks.
	if options.TaskMode != "mihomo" && options.LibraryCategory != "custom" && options.InputFile == "" && len(options.InputFiles) == 0 && len(options.InputSources) == 0 && strings.TrimSpace(options.DirectIP) == "" {
		options.InputFile = defaults.InputFile
	}
	if options.Port == 0 {
		options.Port = defaults.Port
	}
	for _, selected := range append(append([]string(nil), options.InputFiles...), options.InputFile) {
		if strings.EqualFold(filepath.Base(strings.TrimSpace(selected)), "ip_CFV6_CIDR.txt") || strings.EqualFold(strings.TrimSpace(selected), "cidr-blind-scan-bundle") {
			options.UseIPv6 = true
			break
		}
	}
	if options.TaskMode != "mihomo" && options.TaskMode != "proxyip" {
		rangePorts, rangeErr := engine.ExpandPortRange(options.CustomHTTPSPortStart, options.CustomHTTPSPortEnd)
		if rangeErr != nil {
			return rangeErr
		}
		// Include the inclusive range in fallback ports. The custom list marks
		// non-Cloudflare ports as HTTPS; built-in ports retain their preset
		// protocol behavior.
		options.DefaultPorts = append(options.DefaultPorts, rangePorts...)
		options.CustomHTTPSPorts = append(options.CustomHTTPSPorts, rangePorts...)
	}
	options.DefaultPorts = engine.NormalizeDefaultPorts(options.DefaultPorts)
	options.CustomHTTPSPorts = engine.NormalizeCustomHTTPSPorts(options.CustomHTTPSPorts)
	options.DefaultPorts = engine.IncludeCustomHTTPSPorts(options.DefaultPorts, options.CustomHTTPSPorts)
	if len(options.DefaultPorts) == 0 {
		if len(options.CustomHTTPSPorts) == 0 {
			options.CustomHTTPSPorts = append([]int(nil), defaults.CustomHTTPSPorts...)
		}
		options.DefaultPorts = append([]int(nil), defaults.DefaultPorts...)
	}
	if len(options.DefaultPorts) == 0 {
		options.DefaultPorts = engine.DefaultCloudflarePorts()
	}
	if options.TaskMode != "mihomo" && options.TaskMode != "proxyip" && (options.CustomHTTPSPortStart != 0 || options.CustomHTTPSPortEnd != 0) {
		candidateLimit := options.MaxCandidates
		if candidateLimit <= 0 {
			candidateLimit = defaults.MaxCandidates
		}
		if candidateLimit <= 0 {
			candidateLimit = engine.DefaultOptions().MaxCandidates
		}
		estimated := int64(candidateLimit) * int64(len(options.DefaultPorts))
		if estimated > maxPortRangeProbeTargets {
			return fmt.Errorf("当前 IP 候选上限与端口数量组合约产生 %d 次探测，超过单次任务安全上限 %d；请缩小端口范围或降低 CIDR 候选数", estimated, maxPortRangeProbeTargets)
		}
	}
	if options.MaxThreads == 0 {
		options.MaxThreads = defaults.MaxThreads
	}
	if options.PremiumRouteConcurrency <= 0 {
		options.PremiumRouteConcurrency = defaults.PremiumRouteConcurrency
	}
	options.PremiumRouteConcurrency = min(engine.MaxPremiumRouteConcurrency, options.PremiumRouteConcurrency)
	if options.IPInfoConcurrency <= 0 {
		options.IPInfoConcurrency = defaults.IPInfoConcurrency
	}
	options.IPInfoConcurrency = min(engine.MaxIPInfoConcurrency, options.IPInfoConcurrency)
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

	releaseBackground := acquireBackgroundExecution(options.Locale)
	s.emit("scan:state", ScanState{Running: true})
	go s.run(ctx, options, releaseBackground)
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

func (s *ScanService) run(ctx context.Context, options ScanOptions, releaseBackground func()) {
	// Keep the native window through the full engine pipeline: ISP enrichment,
	// result writing and optional route tracing all finish before Run returns.
	defer releaseBackground()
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
	dataDir, dataDirErr := s.applicationDataDir()
	if dataDirErr != nil {
		s.emit("scan:error", ScanError{Message: dataDirErr.Error()})
		s.emit("scan:complete", ScanSummary{ServiceError: dataDirErr.Error(), Results: []ScanResult{}})
		return
	}
	o.DataDir = dataDir
	o.DirectIP = options.DirectIP
	if options.LibraryCategory == "custom" && !options.ManualIPSelected {
		o.DirectIP = ""
	}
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
	o.PremiumRouteConcurrency = options.PremiumRouteConcurrency
	o.IPInfoConcurrency = options.IPInfoConcurrency
	if !options.DownloadTestEnabled {
		o.SpeedTestThreads = 0
	}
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
	o.UseIPv6 = options.UseIPv6
	o.DownloadTestAll = options.DownloadTestAll
	o.PremiumRouteTraceEnabled = options.PremiumRouteTraceEnabled
	o.DeferPremiumRouteUntilProxyIP = options.PremiumRouteTraceEnabled && options.AutoProxyIPCheck
	o.IPInfoAPIKey = options.IPInfoAPIKey
	o.IPInfoAPIKeyProxyCheck = options.IPInfoAPIKeyProxyCheck
	o.IPInfoAPIKeyIPLocate = options.IPInfoAPIKeyIPLocate
	o.IPInfoAPIKeyIPData = options.IPInfoAPIKeyIPData
	o.Interactive = false
	o.SkipNetworkCheck = true
	if !options.DownloadTestEnabled {
		s.emit("scan:log", ScanLog{Message: "[下载测速已关闭] 本次仅执行 TCP / TLS / HTTP 连通性检测，保留可用结果且不进行文件下载。"})
	}

	writer := &scanOutputWriter{emit: func(message string) {
		s.emit("scan:log", ScanLog{Message: message})
	}}
	lastProgressAt := time.Time{}
	lastPhase := ""
	// Run the preflight on every platform. Active Windows TUN adapters can
	// capture the same local probe traffic as mobile VPN transports. The
	// preflight only pauses when a VPN/TUN signal or a mobile-data warning is
	// present; ordinary desktop network connections pass through immediately.
	preProbeGate := func(preflightCtx context.Context) error {
		return s.waitForMobileNetworkPreflight(preflightCtx, "cdn", options.DownloadTestEnabled, true)
	}
	summary, err := engine.RunWithPreProbeGate(ctx, o, writer, func(progress engine.Progress) {
		now := time.Now()
		if progress.Phase != lastPhase || progress.Done == progress.Total || now.Sub(lastProgressAt) >= 100*time.Millisecond {
			lastPhase = progress.Phase
			lastProgressAt = now
			s.emit("scan:progress", ScanProgress{Phase: progress.Phase, Done: progress.Done, Total: progress.Total, Alive: progress.Alive, Qualified: progress.Qualified, Message: progress.Message})
		}
	}, preProbeGate)
	writer.Flush()
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, engine.ErrPreProbeDeclined) {
		s.emit("scan:error", ScanError{Message: err.Error()})
		failedSummary := toScanSummary(summary)
		failedSummary.ServiceError = err.Error()
		s.emit("scan:complete", failedSummary)
		return
	}
	if summary.Stopped {
		message := "测速已停止，已整理此前完成的检测结果"
		if errors.Is(err, engine.ErrPreProbeDeclined) && summary.Total == 0 {
			message = "已取消检测，尚未开始候选探测。"
		}
		s.emit("scan:log", ScanLog{Message: message})
	}
	finalSummary := toScanSummary(summary)
	// CDN, optional ProxyIP, and deferred route tracing form one user-visible
	// workflow. The frontend emits a single consolidated app/system notice
	// after it knows which optional stages actually ran.
	s.emit("scan:complete", finalSummary)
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
	result := ScanSummary{Stopped: summary.Stopped, Total: summary.Total, Alive: summary.Alive, Qualified: summary.Qualified, SpeedTestEnabled: summary.SpeedTestEnabled, OutputFile: summary.OutputFile, ElapsedSeconds: summary.ElapsedSeconds, Results: make([]ScanResult, 0, len(summary.Results))}
	for _, item := range summary.Results {
		result.Results = append(result.Results, ScanResult{IP: item.IP, Port: item.Port, TLS: item.TLS, DataCenter: item.DataCenter, Region: item.Region, Country: item.Country, City: item.City, LatencyMS: item.LatencyMS, TCPLatencyMS: item.TCPLatencyMS, DownloadSpeed: item.DownloadSpeed, ISPType: item.ISPType, ISPOrg: item.ISPOrg, ISPASN: item.ISPASN, ISPLine: item.ISPLine, ISPSource: item.ISPSource, IPNative: item.IPNative, IPNativeKnown: item.IPNativeKnown, CloudflareIPKnown: item.CloudflareIPKnown, CloudflareOfficial: item.CloudflareOfficial, SpeedTested: item.SpeedTested, SpeedPartial: item.SpeedPartial, SpeedError: item.SpeedError, Qualified: item.Qualified, PremiumRouteStatus: item.RouteTraceStatus, PremiumRouteReached: item.RouteTraceReached, PremiumRouteError: item.RouteTraceError, PremiumRouteASNDataReady: item.PremiumRouteASNDataReady, PremiumRouteEvidenceLevel: item.PremiumRouteEvidenceLevel, PremiumRouteVerification: item.PremiumRouteVerification, PremiumRoutePosition: item.PremiumRoutePosition, PremiumRouteDestinationTTL: item.PremiumRouteDestinationTTL, PremiumRouteMatchedTTLCount: item.PremiumRouteMatchedTTLCount, PremiumRouteMatchedResponders: item.PremiumRouteMatchedResponders, PremiumRouteRIPEConfirmedTTLs: item.PremiumRouteRIPEConfirmedTTLs, PremiumRouteSegments: append([]routeinfo.PremiumRouteSegment(nil), item.PremiumRouteSegments...), PremiumRouteHopDetails: append([]routeinfo.PremiumRouteHop(nil), item.PremiumRouteHopDetails...), PremiumRouteMaxHops: item.PremiumRouteMaxHops})
	}
	return result
}

type SubscriptionNodeInfo struct {
	Name             string `json:"name"`
	Scheme           string `json:"scheme"`
	Server           string `json:"server"`
	Port             int    `json:"port"`
	ProxyIP          string `json:"proxyIP,omitempty"`
	HasUUID          bool   `json:"hasUUID"`
	HasCredential    bool   `json:"hasCredential"`
	CredentialID     string `json:"credentialID,omitempty"`
	UUID             string `json:"uuid,omitempty"`
	CloudflareServer bool   `json:"cloudflareServer,omitempty"`
	SNI              string `json:"sni,omitempty"`
	Host             string `json:"host,omitempty"`
	Network          string `json:"network,omitempty"`
	HasPath          bool   `json:"hasPath"`
	TLS              bool   `json:"tls"`
	Reality          bool   `json:"reality"`
	Fingerprint      string `json:"fingerprint,omitempty"`
	Flow             string `json:"flow,omitempty"`
	Cipher           string `json:"cipher,omitempty"`
	ALPN             string `json:"alpn,omitempty"`
	ServiceName      string `json:"serviceName,omitempty"`
	Path             string `json:"path,omitempty"`
	Mode             string `json:"mode,omitempty"`
	ConfigYAML       string `json:"configYAML"`
	RawURI           string `json:"rawURI,omitempty"`
	ShareURI         string `json:"shareURI,omitempty"`
	Source           string `json:"source,omitempty"`
}

type SubscriptionProfile struct {
	Source                      string   `json:"source,omitempty"`
	Kind                        string   `json:"kind"`
	IsEdgeTunnel                bool     `json:"isEdgeTunnel"`
	NodeCount                   int      `json:"nodeCount"`
	Protocols                   []string `json:"protocols,omitempty"`
	SharedUUID                  string   `json:"sharedUUID,omitempty"`
	SharedHost                  string   `json:"sharedHost,omitempty"`
	SharedSNI                   string   `json:"sharedSNI,omitempty"`
	SharedNetwork               string   `json:"sharedNetwork,omitempty"`
	SharedPath                  string   `json:"sharedPath,omitempty"`
	SharedMode                  string   `json:"sharedMode,omitempty"`
	SharedServiceName           string   `json:"sharedServiceName,omitempty"`
	SharedALPN                  string   `json:"sharedALPN,omitempty"`
	SharedCredentialLabel       string   `json:"sharedCredentialLabel,omitempty"`
	CloudflareServerTargetCount int      `json:"cloudflareServerTargetCount"`
}

type SubscriptionInfo struct {
	NodeCount int                    `json:"nodeCount"`
	Nodes     []SubscriptionNodeInfo `json:"nodes"`
	Profiles  []SubscriptionProfile  `json:"profiles,omitempty"`
}

func (s *ScanService) InspectSubscription(input string) (SubscriptionInfo, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return SubscriptionInfo{}, errors.New("请先填写订阅链接或节点配置")
	}
	const maxSources = 32
	type remoteSource struct {
		input  string
		source string
		data   []byte
		host   string
	}
	lines := strings.Split(input, "\n")
	remoteInputs := make([]string, 0)
	inlineLines := make([]string, 0, len(lines))
	for _, line := range lines {
		candidate := strings.TrimSpace(line)
		if candidate == "" {
			continue
		}
		u, err := url.Parse(candidate)
		if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && !isHTTPProxyURI(u) {
			remoteInputs = append(remoteInputs, candidate)
			if len(remoteInputs) > maxSources {
				return SubscriptionInfo{}, fmt.Errorf("订阅来源超过 %d 个限制", maxSources)
			}
			continue
		}
		inlineLines = append(inlineLines, line)
	}
	inline := strings.TrimSpace(strings.Join(inlineLines, "\n"))
	parseTotal := len(remoteInputs)
	if inline != "" {
		parseTotal++
	}

	var totalBytes int64
	remote := make([]remoteSource, 0, len(remoteInputs))
	for index, candidate := range remoteInputs {
		u, _ := url.Parse(candidate)
		host := u.Host
		s.emit("scan:progress", ScanProgress{Phase: "mihomo-inspect-fetch", Done: index, Total: len(remoteInputs), Message: fmt.Sprintf("正在获取订阅 %d/%d · %s", index+1, len(remoteInputs), host)})
		data, source, _, fetchErr := fetchMihomoSubscriptionWithProgress(context.Background(), candidate, func(read, total int64, route string) {
			message := fmt.Sprintf("订阅 %d/%d · %s · 已接收 %.1f KB", index+1, len(remoteInputs), route, float64(read)/1024)
			if total > 0 {
				message = fmt.Sprintf("订阅 %d/%d · %s · %.1f / %.1f KB", index+1, len(remoteInputs), route, float64(read)/1024, float64(total)/1024)
			}
			s.emit("scan:progress", ScanProgress{Phase: "mihomo-inspect-fetch", Done: int(read), Total: int(max(int64(0), total)), Message: message})
		})
		if fetchErr != nil {
			return SubscriptionInfo{}, fmt.Errorf("订阅 %s：%w", host, fetchErr)
		}
		totalBytes += int64(len(data))
		if totalBytes > 32<<20 {
			return SubscriptionInfo{}, errors.New("多个订阅合计超过 32 MiB 限制")
		}
		remote = append(remote, remoteSource{input: candidate, source: source, data: data, host: host})
		s.emit("scan:progress", ScanProgress{Phase: "mihomo-inspect-fetch", Done: index + 1, Total: len(remoteInputs), Message: fmt.Sprintf("订阅 %d/%d 获取完成 · %s", index+1, len(remoteInputs), host)})
	}
	if len(remoteInputs) == 0 {
		s.emit("scan:progress", ScanProgress{Phase: "mihomo-inspect-fetch", Done: 1, Total: 1, Message: "没有远程订阅链接，直接解析本地节点配置"})
	}

	var combined SubscriptionInfo
	seen := make(map[string]struct{})
	appendInfo := func(info SubscriptionInfo, source string) {
		for _, profile := range info.Profiles {
			profile.Source = source
			combined.Profiles = append(combined.Profiles, profile)
		}
		for _, node := range info.Nodes {
			// Identical proxy configs from different subscription URLs must
			// remain separate: replacement eligibility is evaluated per source.
			key := source + "\x00" + node.ConfigYAML
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			node.Source = source
			combined.Nodes = append(combined.Nodes, node)
		}
	}
	parsed := 0
	s.emit("scan:progress", ScanProgress{Phase: "mihomo-inspect-parse", Done: 0, Total: max(1, parseTotal), Message: fmt.Sprintf("开始解析 %d 个订阅来源", parseTotal)})
	for _, item := range remote {
		s.emit("scan:progress", ScanProgress{Phase: "mihomo-inspect-parse", Done: parsed, Total: max(1, parseTotal), Message: fmt.Sprintf("正在解析订阅 · %s", item.host)})
		info, parseErr := inspectMihomoSubscription(item.data, item.source)
		if parseErr != nil {
			return SubscriptionInfo{}, fmt.Errorf("订阅 %s：%w", item.host, parseErr)
		}
		appendInfo(info, item.input)
		parsed++
		s.emit("scan:progress", ScanProgress{Phase: "mihomo-inspect-parse", Done: parsed, Total: max(1, parseTotal), Message: fmt.Sprintf("订阅解析完成 · %s · %d 个节点", item.host, info.NodeCount)})
		if len(combined.Nodes) > mihomoMaxTasks {
			return SubscriptionInfo{}, fmt.Errorf("解析节点超过 %d 个限制", mihomoMaxTasks)
		}
	}
	if inline != "" {
		s.emit("scan:progress", ScanProgress{Phase: "mihomo-inspect-parse", Done: parsed, Total: max(1, parseTotal), Message: "正在解析手动输入的 URI / YAML 节点"})
		totalBytes += int64(len(inline))
		if totalBytes > 32<<20 {
			return SubscriptionInfo{}, errors.New("多个订阅合计超过 32 MiB 限制")
		}
		info, err := inspectMihomoSubscription([]byte(inline), "inline")
		if err != nil {
			return SubscriptionInfo{}, err
		}
		appendInfo(info, "本地配置")
		parsed++
		s.emit("scan:progress", ScanProgress{Phase: "mihomo-inspect-parse", Done: parsed, Total: max(1, parseTotal), Message: fmt.Sprintf("本地节点解析完成 · %d 个节点", info.NodeCount)})
		if len(combined.Nodes) > mihomoMaxTasks {
			return SubscriptionInfo{}, fmt.Errorf("解析节点超过 %d 个限制", mihomoMaxTasks)
		}
	}
	if len(combined.Nodes) == 0 {
		return SubscriptionInfo{}, errors.New("没有解析到任何代理节点")
	}
	combined.NodeCount = len(combined.Nodes)
	sourceCount := len(remote)
	if inline != "" {
		sourceCount++
	}
	s.emit("scan:progress", ScanProgress{Phase: "mihomo-inspect-complete", Done: 1, Total: 1, Message: fmt.Sprintf("订阅解析完成 · %d 个节点 · %d 个来源", combined.NodeCount, sourceCount)})
	return combined, nil
}

type ProxyIPCandidateInfo struct {
	Source    string `json:"source"`
	Candidate string `json:"candidate"`
}

type ProxyIPTaskSummary struct {
	Mode                 string                                    `json:"mode,omitempty"`
	Provider             string                                    `json:"provider"`
	APIResponseFormat    string                                    `json:"apiResponseFormat,omitempty"`
	APIPreflightPassed   bool                                      `json:"apiPreflightPassed"`
	Stopped              bool                                      `json:"stopped"`
	Total                int                                       `json:"total"`
	Success              int                                       `json:"success"`
	Invalid              int                                       `json:"invalid"`
	Skipped              int                                       `json:"skipped"`
	RuntimeErrors        int                                       `json:"runtimeErrors"`
	ResolveErrors        int                                       `json:"resolveErrors"`
	CDNChecked           int                                       `json:"cdnChecked"`
	CDNReachable         int                                       `json:"cdnReachable"`
	ElapsedSeconds       float64                                   `json:"elapsedSeconds"`
	Results              []edgetunnel.ProxyCheckResult             `json:"results"`
	PremiumRouteEvidence map[string]routeinfo.PremiumRouteEvidence `json:"premiumRouteEvidence,omitempty"`
	ServiceError         string                                    `json:"serviceError,omitempty"`
}

func (s *ScanService) proxyAPINetworkRouteLogger() func(string) {
	var once sync.Once
	return func(route string) {
		route = strings.TrimSpace(route)
		if route == "" || route == "直连" {
			return
		}
		once.Do(func() {
			s.emit("scan:log", ScanLog{Message: "[检测服务网络] 本次通过" + route + "连接 API；候选探测仍由远程服务执行。"})
		})
	}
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
	dataDir, err := s.proxyIPDataDir()
	if err != nil {
		return nil, err
	}
	candidates, err := engine.ReadProxyIPCandidatesWithDataDir(parts[1], port, 0, dataDir)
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

func mergeDefaultProxyIPCandidates(sources []engine.ProxyIPCandidateSource, totalLimit int) []ProxyIPCandidateInfo {
	if totalLimit <= 0 {
		totalLimit = 1500
	}
	buckets := make([][]ProxyIPCandidateInfo, 0, len(sources))
	for _, source := range sources {
		if source.Error != "" || len(source.Candidates) == 0 {
			continue
		}
		bucket := make([]ProxyIPCandidateInfo, 0, len(source.Candidates))
		for _, candidate := range source.Candidates {
			host := candidate.IP
			if strings.Contains(host, ":") {
				host = "[" + strings.Trim(host, "[]") + "]"
			}
			bucket = append(bucket, ProxyIPCandidateInfo{
				Source: source.Label, Candidate: fmt.Sprintf("%s:%d", host, candidate.Port),
			})
		}
		if len(bucket) > 0 {
			buckets = append(buckets, bucket)
		}
	}
	items := make([]ProxyIPCandidateInfo, 0, min(totalLimit, 1500))
	seen := make(map[string]struct{}, totalLimit)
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
			item := bucket[index]
			if _, exists := seen[item.Candidate]; exists {
				continue
			}
			seen[item.Candidate] = struct{}{}
			items = append(items, item)
			if len(items) >= totalLimit {
				return items
			}
		}
	}
	return items
}

func (s *ScanService) getDefaultProxyIPCandidates() ([]ProxyIPCandidateInfo, error) {
	dataDir, err := s.proxyIPDataDir()
	if err != nil {
		return nil, err
	}
	sources, err := engine.ReadProxyIPCandidateSourcesWithDataDir(443, 250, dataDir)
	if err != nil {
		return nil, err
	}
	items := mergeDefaultProxyIPCandidates(sources, 1500)
	availableSources := 0
	for _, source := range sources {
		if source.Error == "" && len(source.Candidates) > 0 {
			availableSources++
		}
	}
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("ProxyIP 默认组合：%d/%d 个内置来源可用，轮询合并去重 %d 个候选（上限 1500）。", availableSources, len(sources), len(items))})
	if len(items) == 0 {
		var failures []string
		for _, source := range sources {
			if source.Error != "" {
				failures = append(failures, source.Label+": "+source.Error)
			}
		}
		return nil, fmt.Errorf("全部内置 ProxyIP 来源均没有可用候选（%s）", strings.Join(failures, "；"))
	}
	return items, nil
}

func (s *ScanService) startProxyIPCheck(endpoint, token, provider, input, mode string, routeTraceIPs []string, routeTraceEnabled bool, locale string) error {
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

	releaseBackground := acquireBackgroundExecution(locale)
	s.emit("scan:state", ScanState{Running: true})
	checker := edgetunnel.ProxyIPChecker{Endpoint: endpoint, Token: token, Provider: provider}
	checker.OnNetworkRoute = s.proxyAPINetworkRouteLogger()
	settings := s.GetDefaults()
	routeConcurrency := settings.PremiumRouteConcurrency
	if routeConcurrency <= 0 {
		routeConcurrency = engine.DefaultPremiumRouteConcurrency
	}
	ipInfoConcurrency := settings.IPInfoConcurrency
	if ipInfoConcurrency <= 0 {
		ipInfoConcurrency = engine.DefaultIPInfoConcurrency
	}
	go s.runProxyIPCheck(ctx, checker, inputs, mode, routeTraceIPs, routeTraceEnabled, routeConcurrency, ipInfoConcurrency, locale, releaseBackground)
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
	if strings.HasPrefix(input, "@custom|") {
		var sources []string
		if err := json.Unmarshal([]byte(strings.TrimPrefix(input, "@custom|")), &sources); err != nil {
			return nil, fmt.Errorf("自定义来源参数无效: %w", err)
		}
		if len(sources) == 0 || len(sources) > 64 {
			return nil, errors.New("自定义来源数量无效（最多 64 个）")
		}
		dataDir, err := s.proxyIPDataDir()
		if err != nil {
			return nil, err
		}
		out := make([]ProxyIPCheckItem, 0)
		var failures []string
		for _, source := range sources {
			source = strings.TrimSpace(source)
			if source == "" {
				continue
			}
			candidates, readErr := engine.ReadCustomProxyIPCandidatesWithDataDir(source, 443, dataDir)
			if readErr != nil {
				failures = append(failures, fmt.Sprintf("%s：%v", source, readErr))
				continue
			}
			for _, candidate := range candidates {
				host := candidate.IP
				if strings.Contains(host, ":") {
					host = "[" + strings.Trim(host, "[]") + "]"
				}
				out = append(out, ProxyIPCheckItem{Source: source, Candidate: net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(candidate.Port))})
			}
		}
		if len(out) == 0 {
			if len(failures) > 0 {
				return nil, errors.New("自定义来源读取失败：" + strings.Join(failures, "；"))
			}
			return nil, errors.New("自定义来源中没有可用候选")
		}
		if len(failures) > 0 {
			s.emit("scan:log", ScanLog{Message: "部分自定义 ProxyIP 来源读取失败：" + strings.Join(failures, "；")})
		}
		return out, nil
	}
	if strings.HasPrefix(input, "@start|") {
		var request struct {
			Endpoint          string   `json:"endpoint"`
			Token             string   `json:"token"`
			Provider          string   `json:"provider"`
			Input             string   `json:"input"`
			Mode              string   `json:"mode"`
			RouteTraceIPs     []string `json:"routeTraceIPs"`
			RouteTraceEnabled bool     `json:"routeTraceEnabled"`
			Locale            string   `json:"locale"`
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(input, "@start|")), &request); err != nil {
			return nil, fmt.Errorf("ProxyIP 任务参数无效: %w", err)
		}
		if err := s.startProxyIPCheck(request.Endpoint, request.Token, request.Provider, request.Input, request.Mode, request.RouteTraceIPs, request.RouteTraceEnabled, request.Locale); err != nil {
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

func proxyIPExitLogSummary(raw json.RawMessage) string {
	var probes map[string]struct {
		Exit struct {
			IP string `json:"ip"`
		} `json:"exit"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &probes) != nil {
		return ""
	}
	parts := make([]string, 0, 2)
	for _, family := range []string{"ipv4", "ipv6"} {
		if ip := strings.TrimSpace(probes[family].Exit.IP); ip != "" {
			parts = append(parts, strings.ToUpper(family)+" 出口 "+ip)
		}
	}
	return strings.Join(parts, " · ")
}

func (s *ScanService) runProxyIPCheck(ctx context.Context, checker edgetunnel.ProxyIPChecker, inputs []string, mode string, routeTraceIPs []string, routeTraceEnabled bool, routeConcurrency, ipInfoConcurrency int, locale string, releaseBackground func()) {
	// The deferred local CDN and route checks are part of this task as well.
	defer releaseBackground()
	started := time.Now()
	if mode != "cdn" {
		mode = "proxyip"
	}
	s.emit("scan:log", ScanLog{Message: "正在连接 ProxyIP 检测服务…"})
	checker = checker.DetectAPI(ctx)
	summary := ProxyIPTaskSummary{Mode: mode, Provider: string(checker.APIProvider()), Results: make([]edgetunnel.ProxyCheckResult, 0)}
	summary.Total = len(inputs)
	defer func() {
		localProbesAllowed := true
		routeEvidencePrepared := false
		var traceIPs []string
		if ctx.Err() == nil && routeTraceEnabled {
			traceIPs = collectProxyIPRouteTargets(mode, routeTraceIPs, summary.Results)
		}
		// ProxyIP API checks use the configured HTTP proxy and must finish before
		// asking the user to change VPN/TUN routing. Only the subsequent local
		// CDN helper and native route probes are gated.
		needsLocalProbe := (mode == "proxyip" && len(summary.Results) > 0) || len(traceIPs) > 0
		if ctx.Err() == nil && needsLocalProbe {
			if len(traceIPs) > 0 && application.System.IsMobile() {
				routeEvidencePrepared = true
				dataDir, dataErr := s.applicationDataDir()
				if dataErr != nil {
					s.emit("scan:log", ScanLog{Message: "线路识别数据准备跳过：" + dataErr.Error()})
				} else {
					cacheWriter := &scanOutputWriter{emit: func(message string) {
						s.emit("scan:log", ScanLog{Message: message})
					}}
					if prepareErr := engine.PreparePremiumRouteEvidenceData(ctx, dataDir, cacheWriter); prepareErr != nil && !errors.Is(prepareErr, context.Canceled) {
						s.emit("scan:log", ScanLog{Message: "线路识别数据准备未完成：" + prepareErr.Error()})
					}
					cacheWriter.Flush()
				}
			}
			preflightTask := "cdn"
			if len(traceIPs) > 0 {
				preflightTask = "proxyip-route"
			}
			if preflightErr := s.waitForMobileNetworkPreflight(ctx, preflightTask, false, false); preflightErr != nil {
				localProbesAllowed = false
				if errors.Is(preflightErr, engine.ErrPreProbeDeclined) {
					s.emit("scan:log", ScanLog{Message: "已跳过本机 CDN 辅助检测和线路检测；远程 ProxyIP 检测结果仍会保留。"})
				} else if !errors.Is(preflightErr, context.Canceled) {
					s.emit("scan:log", ScanLog{Message: "本机线路检测未启动：" + preflightErr.Error()})
				}
			}
		}
		if localProbesAllowed && mode == "proxyip" && ctx.Err() == nil && len(summary.Results) > 0 {
			summary.CDNChecked, summary.CDNReachable = s.checkProxyIPCDN(ctx, summary.Results)
		}
		// Automatic CDN follow-up traces the union of the CDN result set and
		// successful API-resolved ProxyIP candidates here, once, after ProxyIP
		// detection. Literal IPs are deduplicated before workers are started.
		// Standalone ProxyIP mode traces only valid API results.
		if localProbesAllowed && ctx.Err() == nil && len(traceIPs) > 0 {
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf("开始线路检测：%d 个唯一结果 IP（Go 原生逐跳探测）。", len(traceIPs))})
			dataDir, dataErr := s.applicationDataDir()
			if dataErr != nil {
				s.emit("scan:log", ScanLog{Message: "线路检测跳过：" + dataErr.Error()})
			} else {
				traceRouteIPs := engine.TracePremiumRouteIPsWithConcurrency
				if routeEvidencePrepared {
					traceRouteIPs = engine.TracePremiumRouteIPsWithPreparedDataAndConcurrency
				}
				evidence := traceRouteIPs(ctx, traceIPs, dataDir, routeConcurrency, func(done, total int) {
					message := "正在执行 Go 原生逐跳检测"
					if done > 0 {
						message = fmt.Sprintf("线路检测 %d/%d", done, total)
					}
					s.emit("scan:progress", ScanProgress{Phase: "premium-route", Done: done, Total: total, Alive: summary.Success, Qualified: summary.Success, Message: message})
				})
				summary.PremiumRouteEvidence = evidence
				if diagnostic := engine.PremiumRouteEvidenceDiagnostic(evidence); diagnostic != "" {
					s.emit("scan:log", ScanLog{Message: diagnostic})
				}
				matchedIPs := make(map[string]struct{})
				for i := range summary.Results {
					if ip := proxyIPRouteTarget(summary.Results[i]); ip != "" {
						if route, ok := evidence[ip]; ok {
							summary.Results[i].PremiumRouteStatus = route.Status
							summary.Results[i].PremiumRouteReached = route.Reached
							summary.Results[i].PremiumRouteError = route.Error
							summary.Results[i].PremiumRouteASNDataReady = route.ASNDataReady
							summary.Results[i].PremiumRouteEvidenceLevel = route.EvidenceLevel
							summary.Results[i].PremiumRouteVerification = route.Verification
							summary.Results[i].PremiumRoutePosition = route.Position
							summary.Results[i].PremiumRouteDestinationTTL = route.DestinationTTL
							summary.Results[i].PremiumRouteMatchedTTLCount = route.MatchedTTLCount
							summary.Results[i].PremiumRouteMatchedResponders = route.MatchedResponderCount
							summary.Results[i].PremiumRouteRIPEConfirmedTTLs = route.RIPEConfirmedTTLCount
							summary.Results[i].PremiumRouteSegments = append([]routeinfo.PremiumRouteSegment(nil), route.Segments...)
							summary.Results[i].PremiumRouteHopDetails = append([]routeinfo.PremiumRouteHop(nil), route.HopDetails...)
							summary.Results[i].PremiumRouteMaxHops = route.MaxHops
							if len(route.Segments) > 0 {
								matchedIPs[ip] = struct{}{}
							}
						}
					}
				}
				s.emit("scan:log", ScanLog{Message: fmt.Sprintf("线路识别完成：%d/%d 个唯一结果 IP 发现支持的线路 ASN。", len(matchedIPs), len(evidence))})
			}
		}
		summary.Stopped = errors.Is(ctx.Err(), context.Canceled)
		if !summary.Stopped {
			total := summary.Total
			if total == 0 {
				total = len(inputs)
			}
			s.emit("scan:progress", ScanProgress{Phase: "complete", Done: total, Total: total, Alive: summary.Success, Qualified: summary.Success, Message: "ProxyIP 检测已结束"})
		}
		summary.ElapsedSeconds = time.Since(started).Seconds()
		// Do not notify per stage here. In CDN mode this is the optional
		// continuation of the parent scan, so its result is aggregated by the UI.
		s.mu.Lock()
		s.cancel = nil
		s.mu.Unlock()
		s.emit("proxyip:complete", summary)
		s.emit("scan:state", ScanState{Running: false})
	}()

	s.emit("scan:progress", ScanProgress{Phase: "prepare", Total: len(inputs), Message: "正在准备候选地址"})
	if len(inputs) == 1 && inputs[0] == "@default" {
		s.emit("scan:log", ScanLog{Message: "正在读取全部内置 ProxyIP 候选来源（复用本地 IP 库缓存，并发更新、轮询合并去重）"})
		items, err := s.getDefaultProxyIPCandidates()
		if err != nil {
			summary.ServiceError = "默认候选库读取失败：" + err.Error()
			return
		}
		inputs = make([]string, 0, len(items))
		for _, item := range items {
			inputs = append(inputs, item.Candidate)
		}
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("全部内置 ProxyIP 来源合并完成：%d 个去重地址", len(inputs))})
	} else if len(inputs) == 1 && strings.HasPrefix(inputs[0], "@library|") {
		parts := strings.SplitN(strings.TrimPrefix(inputs[0], "@library|"), "|", 2)
		sourceName := "所选地址库"
		if len(parts) == 2 {
			for _, library := range engine.AvailableIPLibraries() {
				if strings.EqualFold(library.ID, strings.TrimSpace(parts[1])) {
					sourceName = library.Label
					break
				}
			}
			if strings.EqualFold(strings.TrimSpace(parts[1]), "all") {
				sourceName = "全部内置 IP 库"
			} else if strings.EqualFold(strings.TrimSpace(parts[1]), "last") {
				sourceName = "最近一次自定义地址库"
			}
		}
		s.emit("scan:log", ScanLog{Message: "正在读取所选候选库：" + sourceName})
		items, err := s.getProxyIPCandidates(inputs[0])
		if err != nil {
			summary.ServiceError = "候选库读取失败（" + sourceName + "）：" + err.Error()
			return
		}
		inputs = make([]string, 0, len(items))
		for _, item := range items {
			inputs = append(inputs, item.Candidate)
		}
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("所选候选库已准备：%s · %d 个地址", sourceName, len(inputs))})
	}
	if ctx.Err() != nil {
		return
	}
	if len(inputs) == 0 {
		summary.ServiceError = "没有可检测的候选地址"
		return
	}
	// Candidate sources such as @default expand from one sentinel into many
	// addresses; update the task total before publishing progress.
	summary.Total = len(inputs)
	s.emit("scan:progress", ScanProgress{Phase: "prepare", Total: len(inputs), Message: fmt.Sprintf("已准备 %d 个候选", len(inputs))})
	providerName := checker.APIProvider().Label()
	resolveLabel := "本机 DNS"
	if checker.APIProvider() == edgetunnel.ProxyCheckProviderCloudflareBestIP {
		resolveLabel = "Worker DNS"
	} else if checker.APIProvider() == edgetunnel.ProxyCheckProviderOTCAPI {
		resolveLabel = "OTC API DNS"
	}
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("ProxyIP 任务开始：%d 个地址，使用 %s；候选连通性由远程检测服务判断", len(inputs), providerName)})
	if checker.APIProvider() == edgetunnel.ProxyCheckProviderCloudflareBestIP {
		s.emit("scan:log", ScanLog{Message: "[Worker 调度] 每个 /check 请求 3 个候选；最多 10 个请求并行；每个候选分别探测 IPv4、IPv6"})
	} else if checker.APIProvider() == edgetunnel.ProxyCheckProviderOTCAPI {
		s.emit("scan:log", ScanLog{Message: "[OTC 并发] 单目标检测最多 10 路、域名解析最多 8 路；复用 HTTP 长连接减少重复建连。"})
	}
	candidateSet := make(map[string]struct{})
	candidates := make([]string, 0)
	resolveErrorSamples := make([]string, 0, 3)
	processedInputs := 0
	resolveChunkSize := 15 // Keep the first API resolution probe small and fast.
	var resolveErr error
	addResolved := func(items []edgetunnel.ProxyIPResolveItem, requested int) {
		for _, item := range items {
			if item.Error != "" {
				summary.ResolveErrors++
				if len(resolveErrorSamples) < cap(resolveErrorSamples) {
					resolveErrorSamples = append(resolveErrorSamples, item.Input+"："+item.Error)
				}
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
		if missing := requested - len(items); missing > 0 {
			summary.ResolveErrors += missing
		}
	}

	// Resolve only a small first chunk, then perform a real one-candidate API
	// request and inspect its JSON before spending time on the full candidate set.
	hasCheckableCandidate := func() bool {
		for _, candidate := range candidates {
			if !edgetunnel.IsCloudflareOfficialCandidate(candidate) {
				return true
			}
		}
		return false
	}
	for processedInputs < len(inputs) && !hasCheckableCandidate() {
		if ctx.Err() != nil {
			return
		}
		end := min(processedInputs+resolveChunkSize, len(inputs))
		chunk := inputs[processedInputs:end]
		items, err := checker.ResolveMany(ctx, chunk)
		addResolved(items, len(chunk))
		processedInputs = end
		resolveErr = err
		s.emit("scan:progress", ScanProgress{Phase: "resolve", Done: processedInputs, Total: len(inputs), Message: fmt.Sprintf("%s 已处理 %d/%d 个输入，正在寻找首个可检测候选", resolveLabel, processedInputs, len(inputs))})
		if resolveErr != nil {
			break
		}
	}
	if resolveErr != nil && ctx.Err() == nil {
		summary.ServiceError = resolveErr.Error()
		s.emit("scan:error", ScanError{Message: resolveErr.Error()})
	}
	if resolveErr != nil || ctx.Err() != nil {
		summary.Total = len(candidates)
		return
	}
	if len(candidates) == 0 {
		if summary.ServiceError == "" {
			switch checker.APIProvider() {
			case edgetunnel.ProxyCheckProviderCloudflareBestIP:
				summary.ServiceError = "CloudflareBestIP Worker 没有解析出任何 ProxyIP 候选；检查输入、Worker DNS 和 /resolve-batch 响应。"
			case edgetunnel.ProxyCheckProviderToiCF:
				summary.ServiceError = "ToiCF /probe 没有可检测的 IP:PORT 候选；域名仅通过本机 DNS 查询 A / AAAA，不展开 TXT 记录。"
			case edgetunnel.ProxyCheckProviderWasmer, edgetunnel.ProxyCheckProviderOTC:
				summary.ServiceError = "旧版 OTC API 没有可检测的 IP:PORT 候选；域名仅通过本机 DNS 查询 A / AAAA，不展开 TXT 记录。"
			case edgetunnel.ProxyCheckProviderOTCAPI:
				summary.ServiceError = "OTC 共享 API 没有可检测的 IP:PORT 候选；请检查 /api/resolve 返回的 ips 和 txtTargets。"
			default:
				summary.ServiceError = "检测 API 没有解析出任何 ProxyIP 候选；检查 API 格式、输入内容和 DNS 解析。"
			}
		}
		summary.Total = len(inputs)
		return
	}

	// Official Cloudflare CDN/company ranges are not third-party ProxyIP relay
	// candidates. Skip them before preflight so they cannot become a false
	// positive and cannot make a valid API look unavailable.
	filterOfficialCandidates := func(values []string) []string {
		checkable := make([]string, 0, len(values))
		for _, candidate := range values {
			if edgetunnel.IsCloudflareOfficialCandidate(candidate) {
				result := edgetunnel.ProxyCheckResult{Candidate: candidate, Skipped: true, SkipReason: "Cloudflare 官方网段不是第三方 ProxyIP 中转地址，已跳过检测"}
				edgetunnel.ClassifyProxyIPResult(&result)
				summary.Results = append(summary.Results, result)
				summary.Skipped++
				continue
			}
			checkable = append(checkable, candidate)
		}
		return checkable
	}
	candidates = filterOfficialCandidates(candidates)
	if len(candidates) == 0 {
		summary.Total = len(summary.Results)
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("ProxyIP 检测已跳过：%d 个候选属于 Cloudflare 官方网段，不作为第三方中转地址。", summary.Skipped)})
		return
	}

	// Validate the live API response with one non-Cloudflare candidate before
	// resolving and submitting the remaining inputs. This result is reused.
	s.emit("scan:log", ScanLog{Message: "正在确认检测服务可用性…"})
	preflight, preflightErr := preflightProxyIPCandidate(ctx, checker, candidates[0])
	if preflightErr != nil {
		summary.Total = len(candidates) + len(summary.Results)
		summary.ServiceError = "检测服务不可用：" + preflightErr.Error()
		s.emit("scan:log", ScanLog{Message: "[检测服务不可用] " + preflightErr.Error()})
		s.emit("scan:error", ScanError{Message: summary.ServiceError})
		return
	}
	summary.APIResponseFormat = preflight.ResponseFormat
	summary.APIPreflightPassed = preflight.RuntimeError == ""
	summary.Results = append(summary.Results, preflight)
	if preflight.RuntimeError != "" {
		summary.RuntimeErrors++
	} else if preflight.Success {
		summary.Success++
		s.emit("scan:log", ScanLog{Message: formatProxyIPSuccessLog(preflight)})
	} else {
		summary.Invalid++
	}
	// The first real candidate response doubles as the API check and is
	// reused below. A transient candidate failure must not reject the whole API.
	if preflight.RuntimeError != "" {
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[预检候选异常] %s 未取得检测结果，已保留为未检测；继续检测其余候选。原因：%s", preflight.Candidate, preflight.RuntimeError)})
	} else {
		s.emit("scan:log", ScanLog{Message: "[检测服务已就绪] 已收到符合协议的检测结果，继续检测。"})
	}
	if isProxyIPAPICapabilityError(preflight.RuntimeError) {
		summary.Total = len(candidates) + len(summary.Results) - 1
		summary.ServiceError = "API 可访问且 JSON 格式正常，但服务端缺少必要的探测能力：" + preflight.RuntimeError
		s.emit("scan:error", ScanError{Message: summary.ServiceError})
		return
	}
	candidates = candidates[1:]

	if processedInputs < len(inputs) {
		remaining := inputs[processedInputs:]
		items, err := checker.ResolveMany(ctx, remaining)
		addResolved(items, len(remaining))
		processedInputs = len(inputs)
		if err != nil && ctx.Err() == nil {
			resolveErr = err
			summary.ServiceError = "剩余候选解析失败：" + err.Error()
			s.emit("scan:error", ScanError{Message: summary.ServiceError})
		}
	}
	if summary.ResolveErrors > 0 {
		message := fmt.Sprintf("[%s 解析汇总] %d 个输入解析失败", resolveLabel, summary.ResolveErrors)
		if len(resolveErrorSamples) > 0 {
			message += "；示例：" + strings.Join(resolveErrorSamples, "；")
		}
		s.emit("scan:log", ScanLog{Message: message})
	}
	candidates = filterOfficialCandidates(candidates)
	if summary.Skipped > 0 {
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[候选过滤] 跳过 %d 个 Cloudflare 官方网段地址；它们不是第三方 ProxyIP 中转节点。", summary.Skipped)})
	}
	summary.Total = len(candidates) + len(summary.Results)
	s.emit("scan:progress", ScanProgress{Phase: "resolve", Done: processedInputs, Total: len(inputs), Message: fmt.Sprintf("%s 已处理 %d/%d 个输入，解析为 %d 个唯一候选", resolveLabel, processedInputs, len(inputs), summary.Total)})
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("%s 已处理 %d/%d 个输入，解析为 %d 个唯一候选", resolveLabel, processedInputs, len(inputs), summary.Total)})
	if resolveErr != nil || ctx.Err() != nil {
		return
	}

	batchSize := 12
	switch checker.APIProvider() {
	case edgetunnel.ProxyCheckProviderToiCF,
		edgetunnel.ProxyCheckProviderWasmer, edgetunnel.ProxyCheckProviderOTC, edgetunnel.ProxyCheckProviderOTCAPI,
		edgetunnel.ProxyCheckProviderCloudflareBestIP:
		// These adapters split requests into bounded batches and run their own
		// bounded worker pools. Pass the full candidate set once.
		batchSize = len(candidates)
	}
	if batchSize < 1 {
		batchSize = 1
	}
	batchCount := (len(candidates) + batchSize - 1) / batchSize
	for start := 0; start < len(candidates); start += batchSize {
		if ctx.Err() != nil {
			return
		}
		end := min(start+batchSize, len(candidates))
		batch := candidates[start:end]
		progressBase := len(summary.Results)
		results, checkErr := checker.CheckBatchWithProgress(ctx, batch, func(done, total int) {
			progressDone := min(progressBase+done, summary.Total)
			s.emit("scan:progress", ScanProgress{
				Phase: "proxyip", Done: progressDone, Total: summary.Total, Alive: summary.Success, Qualified: summary.Success,
				Message: fmt.Sprintf("检测服务已完成 %d/%d 个候选", progressDone, summary.Total),
			})
			// The self-hosted Worker adapter internally submits groups of three
			// candidates through a bounded concurrent pool. Show that real
			// progress instead of a misleading outer 1/1 task batch.
			if checker.APIProvider() == edgetunnel.ProxyCheckProviderCloudflareBestIP && (done == total || done%15 == 0) {
				s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[Worker 探测进度] %d/%d 个候选已返回（每请求 3 个，最多 10 个请求并行）", done, total)})
			}
		})
		batchValid, batchInvalid, batchErrors := 0, 0, 0
		for index := range results {
			edgetunnel.NormalizeProxyCheckResult(&results[index])
			edgetunnel.ClassifyProxyIPResult(&results[index])
			edgetunnel.MarkCloudflareWorkerPlatformLimit(&results[index], checker.APIProvider())
		}
		summary.Results = append(summary.Results, results...)
		for _, result := range results {
			if result.Skipped {
				summary.Skipped++
				continue
			}
			if result.RuntimeError != "" {
				summary.RuntimeErrors++
				batchErrors++
				continue
			}
			if result.Success {
				summary.Success++
				batchValid++
				s.emit("scan:log", ScanLog{Message: formatProxyIPSuccessLog(result)})
			} else {
				summary.Invalid++
				batchInvalid++
			}
		}
		done := len(summary.Results)
		s.emit("scan:progress", ScanProgress{Phase: "proxyip", Done: done, Total: summary.Total, Alive: summary.Success, Qualified: summary.Success, Message: fmt.Sprintf("检测服务已返回 %d/%d 个结果", done, summary.Total)})
		batchNumber := start/batchSize + 1
		marker := "批次完成"
		if batchErrors > 0 {
			marker = "批次异常"
		} else if batchValid == 0 && batchInvalid > 0 {
			marker = "批次无有效结果"
		}
		if checker.APIProvider() != edgetunnel.ProxyCheckProviderWasmer && checker.APIProvider() != edgetunnel.ProxyCheckProviderOTC && checker.APIProvider() != edgetunnel.ProxyCheckProviderOTCAPI && checker.APIProvider() != edgetunnel.ProxyCheckProviderCloudflareBestIP {
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[%s] %d/%d · 有效 %d · 无效 %d · 异常 %d", marker, batchNumber, batchCount, batchValid, batchInvalid, batchErrors)})
		}
		if checker.APIProvider() == edgetunnel.ProxyCheckProviderCloudflareBestIP && (batchInvalid > 0 || batchErrors > 0) {
			if diagnostic := formatProxyIPWorkerFailureDiagnostics(results); diagnostic != "" {
				s.emit("scan:log", ScanLog{Message: "[自建 Worker 探测诊断] " + diagnostic})
			}
		}
		if checkErr != nil {
			if ctx.Err() != nil {
				return
			}
			// Missing results remain explicit runtime errors; they are not invalid.
			returned := make(map[string]struct{}, len(results))
			for _, result := range results {
				returned[strings.ToLower(strings.TrimSpace(result.Candidate))] = struct{}{}
			}
			for _, candidate := range candidates[start:] {
				key := strings.ToLower(strings.TrimSpace(candidate))
				if _, ok := returned[key]; ok {
					continue
				}
				message := "检测 API 未返回明确结论：" + checkErr.Error()
				placeholder := edgetunnel.ProxyCheckResult{Candidate: candidate, RuntimeError: message, Message: message}
				summary.Results = append(summary.Results, placeholder)
				summary.RuntimeErrors++
			}
			summary.ServiceError = checkErr.Error()
			s.emit("scan:error", ScanError{Message: checkErr.Error()})
			return
		}
	}

	settings := s.GetDefaults()
	if ctx.Err() == nil {
		s.enrichProxyIPMetadata(ctx, summary.Results, task.ISPAPIKeys{
			IPAPI: settings.IPInfoAPIKey, ProxyCheck: settings.IPInfoAPIKeyProxyCheck,
			IPLocate: settings.IPInfoAPIKeyIPLocate, IPData: settings.IPInfoAPIKeyIPData,
		}, ipInfoConcurrency)
	}

	if ctx.Err() != nil {
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("ProxyIP 检测已停止：已收到 %d/%d 个候选结果，保留已完成结果", len(summary.Results), summary.Total)})
	} else if summary.Success == 0 && summary.Invalid > 0 {
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[ProxyIP 无有效结果] 有效 %d · 明确无效 %d · 跳过 %d · 异常/未检测 %d · 解析失败 %d", summary.Success, summary.Invalid, summary.Skipped, summary.RuntimeErrors, summary.ResolveErrors)})
	} else if summary.Success == 0 && (summary.RuntimeErrors > 0 || summary.ResolveErrors > 0 || summary.Skipped > 0) {
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[ProxyIP 未获得有效结论] 有效 %d · 明确无效 %d · 跳过 %d · 异常/未检测 %d · 解析失败 %d", summary.Success, summary.Invalid, summary.Skipped, summary.RuntimeErrors, summary.ResolveErrors)})
	} else if summary.RuntimeErrors > 0 || summary.ResolveErrors > 0 || summary.Skipped > 0 {
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("ProxyIP 检测完成：有效 %d · 无效 %d · 跳过 %d · 异常/未检测 %d · 解析失败 %d", summary.Success, summary.Invalid, summary.Skipped, summary.RuntimeErrors, summary.ResolveErrors)})
	} else {
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("ProxyIP 检测完成：有效 %d · 无效 %d · 共 %d 个候选", summary.Success, summary.Invalid, summary.Total)})
	}
}

func collectProxyIPRouteTargets(mode string, cdnRouteIPs []string, results []edgetunnel.ProxyCheckResult) []string {
	values := make([]string, 0, len(cdnRouteIPs)+len(results))
	if mode == "cdn" {
		// Automatic follow-up traces the union of the original CDN result set
		// and successful API-resolved candidates in one pass. Duplicate IPs are
		// removed below, so the same CDN address is never traced twice.
		values = append(values, cdnRouteIPs...)
	}
	for _, result := range results {
		if result.Success && !result.Skipped && result.RuntimeError == "" {
			if ip := proxyIPRouteTarget(result); ip != "" {
				values = append(values, ip)
			}
		}
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if host, _, err := net.SplitHostPort(value); err == nil {
			value = host
		} else {
			value = strings.Trim(value, "[]")
		}
		addr, err := netip.ParseAddr(value)
		if err != nil {
			continue
		}
		key := addr.Unmap().String()
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	return out
}

func proxyIPRouteTarget(result edgetunnel.ProxyCheckResult) string {
	for _, raw := range []string{result.Candidate, result.ProxyIP} {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if host, _, err := net.SplitHostPort(value); err == nil {
			value = host
		} else {
			value = strings.Trim(value, "[]")
		}
		addr, err := netip.ParseAddr(value)
		if err == nil {
			return addr.Unmap().String()
		}
	}
	return ""
}

func countUniqueRouteTargets(values []string) int {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			seen[value] = struct{}{}
		}
	}
	return len(seen)
}

func formatProxyIPWorkerFailureDiagnostics(results []edgetunnel.ProxyCheckResult) string {
	type failure struct {
		count      int
		totalMS    float64
		timedCount int
		sample     string
	}
	failures := make(map[string]*failure)
	var runtimeCount int
	runtimeSample := ""
	var fallbackCount int
	fallbackSample := ""

	type probeFailure struct {
		Stage     string  `json:"stage"`
		Error     string  `json:"error"`
		OK        bool    `json:"ok"`
		ConnectMS float64 `json:"connect_ms"`
		TLSMS     float64 `json:"tls_ms"`
		HTTPMS    float64 `json:"http_ms"`
	}
	stageLabels := map[string]string{
		"tcp_connect":   "TCP 连接",
		"tls_handshake": "TLS 握手",
		"http_write":    "HTTP 发送",
		"http_read":     "HTTP 读取",
		"http_parse":    "HTTP 解析",
	}

	for _, result := range results {
		if result.Success {
			continue
		}
		var probes map[string]probeFailure
		if len(result.ProbeResults) > 0 && json.Unmarshal(result.ProbeResults, &probes) == nil {
			for family, probe := range probes {
				if probe.OK || strings.TrimSpace(probe.Error) == "" {
					continue
				}
				label := stageLabels[probe.Stage]
				if label == "" {
					label = "未知阶段"
				}
				entry := failures[label]
				if entry == nil {
					entry = &failure{}
					failures[label] = entry
				}
				entry.count++
				duration := 0.0
				switch probe.Stage {
				case "tcp_connect":
					duration = probe.ConnectMS
				case "tls_handshake":
					duration = probe.TLSMS
				case "http_write", "http_read", "http_parse":
					duration = probe.HTTPMS
				}
				if duration > 0 {
					entry.totalMS += duration
					entry.timedCount++
				}
				if entry.sample == "" {
					entry.sample = fmt.Sprintf("%s (%s)：%s", result.Candidate, family, strings.TrimSpace(probe.Error))
				}
			}
		}
		if result.RuntimeError != "" {
			runtimeCount++
			if runtimeSample == "" {
				runtimeSample = result.Candidate + "：" + result.RuntimeError
			}
			continue
		}
		if len(failures) == 0 && fallbackSample == "" && strings.TrimSpace(result.Message) != "" {
			fallbackSample = result.Candidate + "：" + strings.TrimSpace(result.Message)
		}
		fallbackCount++
	}

	type namedFailure struct {
		name string
		item *failure
	}
	ordered := make([]namedFailure, 0, len(failures))
	for name, item := range failures {
		ordered = append(ordered, namedFailure{name: name, item: item})
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].item.count == ordered[j].item.count {
			return ordered[i].name < ordered[j].name
		}
		return ordered[i].item.count > ordered[j].item.count
	})
	parts := make([]string, 0, 4)
	for _, item := range ordered {
		timing := ""
		if item.item.timedCount > 0 {
			averageMS := item.item.totalMS / float64(item.item.timedCount)
			timing = fmt.Sprintf("，平均 %.0fms", averageMS)
		}
		parts = append(parts, fmt.Sprintf("%s失败 %d 次%s（例：%s）", item.name, item.item.count, timing, truncateDiagnostic(item.item.sample, 150)))
		if len(parts) == 3 {
			break
		}
	}
	if runtimeCount > 0 {
		parts = append(parts, fmt.Sprintf("运行时/平台异常 %d 个（例：%s）", runtimeCount, truncateDiagnostic(runtimeSample, 150)))
	}
	if len(parts) == 0 && fallbackSample != "" {
		parts = append(parts, fmt.Sprintf("失败结果 %d 个（例：%s）", fallbackCount, truncateDiagnostic(fallbackSample, 150)))
	}
	return strings.Join(parts, "；")
}

func truncateDiagnostic(value string, maxRunes int) string {
	runes := []rune(strings.TrimSpace(value))
	if len(runes) <= maxRunes {
		return string(runes)
	}
	return string(runes[:maxRunes]) + "…"
}

func formatProxyIPSuccessLog(result edgetunnel.ProxyCheckResult) string {
	parts := []string{result.Candidate}
	switch result.InferredStack {
	case "dual_stack":
		parts = append(parts, "双栈")
	case "ipv4_only":
		parts = append(parts, "仅 IPv4")
	case "ipv6_only":
		parts = append(parts, "仅 IPv6")
	}
	if result.Colo != "" {
		parts = append(parts, result.Colo)
	}
	if responseTime := formatProxyCheckResponseTime(result.ResponseTime); responseTime != "耗时未知" {
		parts = append(parts, responseTime)
	}
	return "[ProxyIP 有效] " + strings.Join(parts, " · ")
}

func formatProxyCheckResponseTime(raw json.RawMessage) string {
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
