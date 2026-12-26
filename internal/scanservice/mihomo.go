// internal/scanservice/mihomo.go
package scanservice

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/sinspired/CloudflareBestIP/internal/cloudflareip"
	"github.com/sinspired/CloudflareBestIP/internal/edgetunnel"
	"github.com/sinspired/CloudflareBestIP/internal/engine"
	"github.com/sinspired/CloudflareBestIP/internal/githubproxy"
	"github.com/sinspired/CloudflareBestIP/internal/mihomocheck"
	"github.com/sinspired/CloudflareBestIP/internal/platform"
	"github.com/sinspired/CloudflareBestIP/internal/routeinfo"
	"github.com/sinspired/CloudflareBestIP/task"
	"github.com/wailsapp/wails/v3/pkg/application"
)

const (
	mihomoMaxSubscriptionBytes           = 8 << 20
	mihomoMaxTasks                       = 1000
	defaultMihomoConcurrency             = 100
	maxMihomoConcurrency                 = 1000
	defaultMihomoSpeedConcurrency        = 2
	maxMihomoSpeedConcurrency            = 1000
	mihomoTargetConcurrency              = 80
	maxMihomoProxyIPCandidates           = 50
	maxMihomoServerFallbackCandidates    = 12
	maxMihomoServerFallbackInputBytes    = 16 << 10
	defaultMihomoSpeedTestURL            = "random"
	defaultMihomoLivenessTimeoutMS       = 6000
	legacyDefaultMihomoLivenessTimeoutMS = 15000
	minMihomoLivenessTimeoutMS           = 1000
	maxMihomoLivenessTimeoutMS           = 15000
	defaultMihomoSpeedTimeoutMS          = 10000
	minMihomoSpeedTimeoutMS              = 1000
	maxMihomoSpeedTimeoutMS              = 15000
	defaultMihomoSpeedMaxBytesMB         = 20
	minMihomoSpeedMaxBytesMB             = 1
	maxMihomoSpeedMaxBytesMB             = 100
)

type mihomoRuntimeLimits struct {
	livenessTimeout time.Duration
	speedTimeout    time.Duration
	speedMaxBytes   int64
}

func normalizeMihomoRuntimeLimits(options ScanOptions) mihomoRuntimeLimits {
	livenessMS := options.MihomoLivenessTimeoutMS
	if livenessMS <= 0 {
		livenessMS = defaultMihomoLivenessTimeoutMS
	}
	livenessMS = min(maxMihomoLivenessTimeoutMS, max(minMihomoLivenessTimeoutMS, livenessMS))
	speedMS := options.MihomoSpeedTimeoutMS
	if speedMS <= 0 {
		speedMS = defaultMihomoSpeedTimeoutMS
	}
	speedMS = min(maxMihomoSpeedTimeoutMS, max(minMihomoSpeedTimeoutMS, speedMS))
	sizeMB := options.MihomoSpeedMaxBytesMB
	if sizeMB <= 0 {
		sizeMB = defaultMihomoSpeedMaxBytesMB
	}
	sizeMB = min(maxMihomoSpeedMaxBytesMB, max(minMihomoSpeedMaxBytesMB, sizeMB))
	return mihomoRuntimeLimits{
		livenessTimeout: time.Duration(livenessMS) * time.Millisecond,
		speedTimeout:    time.Duration(speedMS) * time.Millisecond,
		speedMaxBytes:   int64(sizeMB) * 1_000_000,
	}
}

type MihomoTargetCheck struct {
	Status string `json:"status"`
	Value  string `json:"value,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type MihomoResult struct {
	Name                          string                          `json:"name"`
	Protocol                      string                          `json:"protocol"`
	UUID                          string                          `json:"uuid,omitempty"`
	Network                       string                          `json:"network,omitempty"`
	Path                          string                          `json:"path,omitempty"`
	Mode                          string                          `json:"mode,omitempty"`
	ServiceName                   string                          `json:"serviceName,omitempty"`
	TLS                           bool                            `json:"tls,omitempty"`
	Reality                       bool                            `json:"reality,omitempty"`
	SNI                           string                          `json:"sni,omitempty"`
	Host                          string                          `json:"host,omitempty"`
	Flow                          string                          `json:"flow,omitempty"`
	Cipher                        string                          `json:"cipher,omitempty"`
	Fingerprint                   string                          `json:"fingerprint,omitempty"`
	ALPN                          string                          `json:"alpn,omitempty"`
	Server                        string                          `json:"server"`
	Port                          int                             `json:"port"`
	ProxyIP                       string                          `json:"proxyIP,omitempty"`
	ProxyIPOverride               bool                            `json:"proxyIPOverride,omitempty"`
	ServerNetworkType             string                          `json:"serverNetworkType,omitempty"`
	ProxyIPNetworkType            string                          `json:"proxyIPNetworkType,omitempty"`
	ProxyIPCountry                string                          `json:"proxyIPCountry,omitempty"`
	ProxyIPCountryCode            string                          `json:"proxyIPCountryCode,omitempty"`
	ServerIPInfoSource            string                          `json:"serverIPInfoSource,omitempty"`
	ProxyIPInfoSource             string                          `json:"proxyIPInfoSource,omitempty"`
	ServerCandidate               string                          `json:"serverCandidate,omitempty"`
	ServerOverride                bool                            `json:"serverOverride,omitempty"`
	Baseline                      bool                            `json:"baseline,omitempty"`
	SourceID                      string                          `json:"sourceID,omitempty"`
	ProxyIPExitComparison         string                          `json:"proxyIPExitComparison,omitempty"`
	TransportStatus               string                          `json:"transportStatus,omitempty"`
	Checks                        map[string]MihomoTargetCheck    `json:"checks,omitempty"`
	Cloudflare                    bool                            `json:"cloudflare"`
	CloudflareChecked             bool                            `json:"cloudflareChecked"`
	CloudflareStatusCode          int                             `json:"cloudflareStatusCode,omitempty"`
	Google                        bool                            `json:"google"`
	GoogleLatencyMS               int64                           `json:"googleLatencyMs,omitempty"`
	CFLocation                    string                          `json:"cfLocation,omitempty"`
	CFColo                        string                          `json:"cfColo,omitempty"`
	CFExitIP                      string                          `json:"cfExitIP,omitempty"`
	CFExitIPKnown                 bool                            `json:"cfExitIPKnown"`
	CFExitIPOfficial              bool                            `json:"cfExitIPOfficial"`
	CFExitCountry                 string                          `json:"cfExitCountry,omitempty"`
	CFExitCountryCode             string                          `json:"cfExitCountryCode,omitempty"`
	CFExitOrg                     string                          `json:"cfExitOrg,omitempty"`
	CFExitASN                     string                          `json:"cfExitASN,omitempty"`
	CFExitNetworkType             string                          `json:"cfExitNetworkType,omitempty"`
	CFExitIPInfoSource            string                          `json:"cfExitIPInfoSource,omitempty"`
	NonCFExitIP                   string                          `json:"nonCFExitIP,omitempty"`
	NonCFExitIPCloudflareKnown    bool                            `json:"nonCFExitIPCloudflareKnown"`
	NonCFExitIPCloudflareOfficial bool                            `json:"nonCFExitIPCloudflareOfficial"`
	NonCFExitCountry              string                          `json:"nonCFExitCountry,omitempty"`
	NonCFExitCountryCode          string                          `json:"nonCFExitCountryCode,omitempty"`
	NonCFExitOrg                  string                          `json:"nonCFExitOrg,omitempty"`
	NonCFExitASN                  string                          `json:"nonCFExitASN,omitempty"`
	NonCFExitNetworkType          string                          `json:"nonCFExitNetworkType,omitempty"`
	NonCFExitIPInfoSource         string                          `json:"nonCFExitIPInfoSource,omitempty"`
	NonCFExitProbeSource          string                          `json:"nonCFExitProbeSource,omitempty"`
	ChatGPT                       bool                            `json:"chatGPT"`
	ChatGPTSession                bool                            `json:"chatGPTSession"`
	OpenAIWeb                     bool                            `json:"openAIWeb"`
	OpenAIAPI                     bool                            `json:"openAIAPI"`
	OpenAIClient                  bool                            `json:"openAIClient"`
	YouTube                       string                          `json:"youtube,omitempty"`
	YouTubeFallback               bool                            `json:"youtubeFallback,omitempty"`
	GoogleCountry                 string                          `json:"googleCountry,omitempty"`
	Netflix                       bool                            `json:"netflix"`
	NetflixRegion                 string                          `json:"netflixRegion,omitempty"`
	NetflixStatus                 int                             `json:"netflixStatus,omitempty"`
	Disney                        bool                            `json:"disney"`
	DisneyKnown                   bool                            `json:"disneyKnown"`
	DisneySoon                    bool                            `json:"disneySoon,omitempty"`
	DisneyBanned                  bool                            `json:"disneyBanned,omitempty"`
	DisneyRegion                  string                          `json:"disneyRegion,omitempty"`
	DisneyStage                   string                          `json:"disneyStage,omitempty"`
	DisneyReason                  string                          `json:"disneyReason,omitempty"`
	ProxyConfigYAML               string                          `json:"proxyConfigYAML,omitempty"`
	ShareURI                      string                          `json:"shareURI,omitempty"`
	Gemini                        string                          `json:"gemini,omitempty"`
	GeminiFallback                bool                            `json:"geminiFallback,omitempty"`
	TikTok                        string                          `json:"tiktok,omitempty"`
	Muse                          string                          `json:"muse,omitempty"`
	X                             bool                            `json:"x"`
	SpeedMBps                     float64                         `json:"speedMBps,omitempty"`
	SpeedTested                   bool                            `json:"speedTested"`
	LatencyMS                     int64                           `json:"latencyMs"`
	Success                       bool                            `json:"success"`
	Error                         string                          `json:"error,omitempty"`
	ServerRouteEvidence           *routeinfo.PremiumRouteEvidence `json:"serverRouteEvidence,omitempty"`
	ProxyIPRouteEvidence          *routeinfo.PremiumRouteEvidence `json:"proxyIPRouteEvidence,omitempty"`
	ProxyIPRouteFallback          bool                            `json:"proxyIPRouteFallback,omitempty"`

	// Internal references used to fan out shared measurements after all tasks finish.
	sharedServerSpeedMeasurement *mihomoSharedSpeedMeasurement
	sharedNonCFExitIPMeasurement *mihomoSharedNonCFExitIPMeasurement
}

type MihomoSummary struct {
	Mode                       string         `json:"mode"`
	Stopped                    bool           `json:"stopped"`
	Total                      int            `json:"total"`
	Success                    int            `json:"success"`
	CandidateTotal             int            `json:"candidateTotal"`
	CandidateSuccess           int            `json:"candidateSuccess"`
	CandidateRejected          int            `json:"candidateRejected"`
	CandidateUntested          int            `json:"candidateUntested"`
	CandidateTransportFailures int            `json:"candidateTransportFailures"`
	BaselineTotal              int            `json:"baselineTotal"`
	BaselineSuccess            int            `json:"baselineSuccess"`
	TransportFailures          int            `json:"transportFailures"`
	ElapsedSeconds             float64        `json:"elapsedSeconds"`
	PremiumRouteChecked        int            `json:"premiumRouteChecked,omitempty"`
	PremiumRouteMatches        int            `json:"premiumRouteMatches,omitempty"`
	Results                    []MihomoResult `json:"results"`
	ServiceError               string         `json:"serviceError,omitempty"`
}

type mihomoSubscriptionInputGroup struct {
	Source string `json:"source"`
	Data   string `json:"data"`
}

// A Server route is sampled through up to three distinct, liveness-passing
// Mihomo task transports. Successful samples are averaged; failed samples do
// not drag the average down or masquerade as zero-speed results.
const mihomoMaxSpeedSamplesPerServer = 3

type mihomoSpeedSourceAggregate struct {
	samples  int
	speedSum float64
}

type mihomoSharedSpeedMeasurement struct {
	mu        sync.Mutex
	reserved  int
	attempted int
	sources   map[string]*mihomoSpeedSourceAggregate
	failures  []error

	// Task-order gate: liveness checks run concurrently, but the first three
	// eligible routes are sampled in the original result order, not whichever
	// goroutine happens to finish first.
	orderMu         sync.Mutex
	orderRegistered int
	nextOrder       int
	completedOrders map[int]struct{}
	orderChanged    chan struct{}
}

func (m *mihomoSharedSpeedMeasurement) registerOrder() int {
	if m == nil {
		return -1
	}
	m.orderMu.Lock()
	defer m.orderMu.Unlock()
	order := m.orderRegistered
	m.orderRegistered++
	if m.orderChanged == nil {
		m.orderChanged = make(chan struct{})
	}
	return order
}

func (m *mihomoSharedSpeedMeasurement) waitTurn(ctx context.Context, order int) error {
	if m == nil || order < 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		m.orderMu.Lock()
		if order <= m.nextOrder {
			m.orderMu.Unlock()
			return nil
		}
		if m.orderChanged == nil {
			m.orderChanged = make(chan struct{})
		}
		changed := m.orderChanged
		m.orderMu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

func (m *mihomoSharedSpeedMeasurement) completeOrder(order int) {
	if m == nil || order < 0 {
		return
	}
	m.orderMu.Lock()
	defer m.orderMu.Unlock()
	if order < m.nextOrder {
		return
	}
	if m.completedOrders == nil {
		m.completedOrders = make(map[int]struct{})
	}
	m.completedOrders[order] = struct{}{}
	for {
		if _, ok := m.completedOrders[m.nextOrder]; !ok {
			break
		}
		delete(m.completedOrders, m.nextOrder)
		m.nextOrder++
	}
	if m.orderChanged == nil {
		m.orderChanged = make(chan struct{})
	} else {
		close(m.orderChanged)
	}
	m.orderChanged = make(chan struct{})
}

func (m *mihomoSharedSpeedMeasurement) reserveSample() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.reserved >= mihomoMaxSpeedSamplesPerServer {
		return false
	}
	m.reserved++
	return true
}

func (m *mihomoSharedSpeedMeasurement) releaseSample() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if m.reserved > m.attempted {
		m.reserved--
	}
	m.mu.Unlock()
}

func (m *mihomoSharedSpeedMeasurement) recordSample(speedURL string, speedMBps float64, err error) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.attempted++
	if err == nil && speedMBps > 0 && strings.TrimSpace(speedURL) != "" {
		if m.sources == nil {
			m.sources = make(map[string]*mihomoSpeedSourceAggregate)
		}
		aggregate := m.sources[speedURL]
		if aggregate == nil {
			aggregate = &mihomoSpeedSourceAggregate{}
			m.sources[speedURL] = aggregate
		}
		aggregate.samples++
		aggregate.speedSum += speedMBps
		return
	}
	if err == nil {
		err = errors.New("测速未返回有效下载数据")
	}
	m.failures = append(m.failures, err)
}

// snapshot selects the source that produced the most successful samples and
// averages only samples from that same source. This avoids mixing throughput
// measurements from unrelated CDNs when different proxy routes need fallback.
func (m *mihomoSharedSpeedMeasurement) snapshot() (speedMBps float64, err error, attempted bool, sampleCount int, successCount int) {
	if m == nil {
		return 0, nil, false, 0, 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	bestURL := ""
	var best *mihomoSpeedSourceAggregate
	for candidateURL, aggregate := range m.sources {
		if aggregate == nil || aggregate.samples == 0 {
			continue
		}
		if best == nil || aggregate.samples > best.samples ||
			(aggregate.samples == best.samples && candidateURL < bestURL) {
			bestURL = candidateURL
			best = aggregate
		}
	}
	if best != nil {
		return best.speedSum / float64(best.samples), nil, m.attempted > 0, m.attempted, best.samples
	}
	if m.attempted > 0 {
		parts := make([]string, 0, len(m.failures))
		for _, failure := range m.failures {
			if failure != nil {
				parts = append(parts, failure.Error())
			}
		}
		return 0, fmt.Errorf("%d 个测速样本均失败：%s", m.attempted, strings.Join(parts, "；")), true, m.attempted, 0
	}
	return 0, nil, false, m.reserved, 0
}

func (m *mihomoSharedSpeedMeasurement) selectedSource() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	bestURL := ""
	bestSamples := 0
	for candidateURL, aggregate := range m.sources {
		if aggregate == nil || aggregate.samples == 0 {
			continue
		}
		if aggregate.samples > bestSamples || (aggregate.samples == bestSamples && (bestURL == "" || candidateURL < bestURL)) {
			bestURL = candidateURL
			bestSamples = aggregate.samples
		}
	}
	return bestURL
}

func (m *mihomoSharedSpeedMeasurement) measure(ctx context.Context, transport http.RoundTripper, speedURLs []string, limits mihomoRuntimeLimits, speedLimit chan struct{}) (float64, error, bool) {
	if m == nil {
		return 0, nil, false
	}
	if !m.reserveSample() {
		speed, err, attempted, _, _ := m.snapshot()
		return speed, err, attempted
	}
	if speedLimit != nil {
		select {
		case speedLimit <- struct{}{}:
			defer func() { <-speedLimit }()
		case <-ctx.Done():
			m.releaseSample()
			return m.snapshotShort()
		}
	}
	// Once a source succeeds for this Server identity, prefer it for the
	// remaining samples in the same group. This avoids repeatedly hitting a
	// source already known to fail on this route while keeping all successful
	// samples comparable whenever possible.
	preferredURL := m.selectedSource()
	orderedURLs := prioritizeMihomoSpeedTestURLs(speedURLs, preferredURL)
	speed, usedURL, err := measureMihomoSpeedWithFallback(ctx, transport, orderedURLs, limits.speedMaxBytes, limits.speedTimeout)
	m.recordSample(usedURL, speed, err)
	speed, err, attempted, _, _ := m.snapshot()
	return speed, err, attempted
}

func (m *mihomoSharedSpeedMeasurement) snapshotShort() (float64, error, bool) {
	speed, err, attempted, _, _ := m.snapshot()
	return speed, err, attempted
}

// Server downloads are grouped by (source, protocol, Host, UUID, Server, port).
type mihomoSpeedMeasurementRegistry struct {
	mu     sync.Mutex
	server map[string]*mihomoSharedSpeedMeasurement
}

func newMihomoSpeedMeasurementRegistry() *mihomoSpeedMeasurementRegistry {
	return &mihomoSpeedMeasurementRegistry{server: make(map[string]*mihomoSharedSpeedMeasurement)}
}

func (r *mihomoSpeedMeasurementRegistry) serverMeasurement(key string) *mihomoSharedSpeedMeasurement {
	if r == nil || key == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.server[key]
	if m == nil {
		m = &mihomoSharedSpeedMeasurement{}
		r.server[key] = m
	}
	return m
}

func (r *mihomoSpeedMeasurementRegistry) registerServerTask(key string) (*mihomoSharedSpeedMeasurement, int) {
	m := r.serverMeasurement(key)
	if m == nil {
		return nil, -1
	}
	return m, m.registerOrder()
}

// mihomoTaskUsesProxyIPLiveness is true only for an explicitly injected
// ProxyIP candidate. A ProxyIP marker already present in an original XHTTP
// Path is metadata for supplementary checks, not a replacement task.
func mihomoTaskUsesProxyIPLiveness(task mihomoTask) bool {
	return task.proxyIPOverride
}

type mihomoTask struct {
	mapping                          map[string]any
	originalMapping                  map[string]any
	shareURI                         string
	originalURI                      string
	name                             string
	sourceName                       string
	sourceID                         string
	proxyIP                          string
	proxyIPOverride                  bool
	proxyIPServerFallbacks           []string
	proxyIPServerLastResortFallbacks []string
	serverCandidate                  string
	serverOverride                   bool
	baseline                         bool
	skipCloudflareCheck              bool
	serverConnectivity               bool
	sharedSpeedRegistry              *mihomoSpeedMeasurementRegistry
	sharedNonCFExitIPRegistry        *mihomoNonCFExitIPRegistry
	speedSampleOrder                 int
}

func isGitHubSubscriptionHost(host string) bool {
	if strings.Contains(host, "://") {
		return githubproxy.IsGitHubURL(strings.TrimSpace(host))
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return host == "github.com" || strings.HasSuffix(host, ".github.com") ||
		host == "raw.githubusercontent.com" || host == "githubusercontent.com" ||
		strings.HasSuffix(host, ".githubusercontent.com")
}

func mustSubscriptionHost(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

var builtInGitHubProxyGroup = append([]string(nil), githubproxy.BuiltInGroup...)

func githubProxyDownloadURL(originURL, proxyPrefix string) (string, bool) {
	return githubproxy.ProxyURL(originURL, proxyPrefix)
}

func isHTTPProxyURI(u *url.URL) bool {
	if u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.Port() == "" {
		return false
	}
	// Proxy URIs normally point directly at host:port with no resource path.
	// Keep authenticated subscription endpoints with an actual path classified
	// as URLs rather than confusing their Basic Auth userinfo for proxy auth.
	if u.EscapedPath() != "" && u.EscapedPath() != "/" {
		return false
	}
	if u.User != nil {
		return true
	}
	// Also accept the common unauthenticated form http(s)://host:port.
	return u.RawQuery == ""
}

func fetchMihomoSubscription(ctx context.Context, input string) ([]byte, string, bool, error) {
	return fetchMihomoSubscriptionWithProgress(ctx, input, nil)
}

type mihomoSubscriptionFetchReporter func(read, total int64, route string)

func fetchMihomoSubscriptionWithProgress(ctx context.Context, input string, report mihomoSubscriptionFetchReporter) ([]byte, string, bool, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, "", false, errors.New("请先填写订阅 URL、节点 URI 或订阅内容")
	}
	u, err := url.Parse(input)
	if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && !isHTTPProxyURI(u) {
		originURL := u.String()
		body, directErr := fetchSubscriptionURLWithProgress(ctx, originURL, "订阅直连", report)
		if directErr == nil {
			return body, originURL, false, nil
		}
		if !githubproxy.IsGitHubURL(originURL) {
			return nil, originURL, false, directErr
		}
		excluded := make([]string, 0, 2)
		for attempt := 0; attempt < 2; attempt++ {
			proxy, selectErr := githubproxy.BestExcluding(ctx, excluded...)
			if selectErr != nil {
				return nil, originURL, false, fmt.Errorf("GitHub 原地址下载失败: %v；内置代理组检测失败: %w", directErr, selectErr)
			}
			proxyURL, _ := githubProxyDownloadURL(originURL, proxy)
			body, proxyErr := fetchSubscriptionURLWithProgress(ctx, proxyURL, "GitHub 代理下载", report)
			if proxyErr == nil {
				return body, originURL, true, nil
			}
			githubproxy.Invalidate(proxy)
			excluded = append(excluded, proxy)
			directErr = fmt.Errorf("原地址失败: %v；代理 %s 失败: %w", directErr, proxy, proxyErr)
		}
		return nil, originURL, false, directErr
	}
	if len(input) > mihomoMaxSubscriptionBytes {
		return nil, "inline", false, errors.New("订阅内容超过 8 MiB 限制")
	}
	return []byte(input), "inline", false, nil
}

func fetchSubscriptionURL(ctx context.Context, rawURL string) ([]byte, error) {
	return fetchSubscriptionURLWithProgress(ctx, rawURL, "订阅下载", nil)
}

type mihomoFetchProgressReader struct {
	reader io.Reader
	total  int64
	read   int64
	route  string
	report mihomoSubscriptionFetchReporter
}

func (r *mihomoFetchProgressReader) Read(buffer []byte) (int, error) {
	n, err := r.reader.Read(buffer)
	if n > 0 {
		r.read += int64(n)
		if r.report != nil {
			r.report(r.read, r.total, r.route)
		}
	}
	return n, err
}

func fetchSubscriptionURLWithProgress(ctx context.Context, rawURL, route string, report mihomoSubscriptionFetchReporter) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "CloudflareBestIP/1.0")
	req.Header.Set("Accept", "text/plain,application/yaml,application/json,*/*")
	client := &http.Client{Timeout: 25 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("获取订阅失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("订阅服务器返回 HTTP %d", resp.StatusCode)
	}
	reader := &mihomoFetchProgressReader{
		reader: io.LimitReader(resp.Body, mihomoMaxSubscriptionBytes+1),
		total:  resp.ContentLength,
		route:  route,
		report: report,
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("读取订阅失败: %w", err)
	}
	if len(body) > mihomoMaxSubscriptionBytes {
		return nil, fmt.Errorf("订阅内容超过 %d MiB 限制", mihomoMaxSubscriptionBytes>>20)
	}
	if len(body) == 0 {
		return nil, errors.New("订阅响应为空")
	}
	return body, nil
}

func buildMihomoTasks(data []byte, source string, candidates []string, mode string) ([]mihomoTask, []string, error) {
	mappings, parseErr := mihomocheck.ParseSubscriptionData(data, source)
	if parseErr != nil {
		return nil, nil, fmt.Errorf("Mihomo 订阅解析失败: %w", parseErr)
	}
	return buildMihomoTasksFromMappings(mappings, mihomoRawURIByMapping(data), candidates, mode)
}

// buildMihomoTasksForGroups preserves each original subscription boundary.
// EdgeTunnel eligibility is determined independently per source; combining
// two unrelated links must not invalidate a valid EdgeTunnel source or grant
// replacement permission to an ordinary source.
func buildMihomoTasksForGroups(groups []mihomoSubscriptionInputGroup, candidates []string, mode string) ([]mihomoTask, []string, error) {
	return buildMihomoTasksForGroupsWithProgress(groups, candidates, mode, nil)
}

func buildMihomoTasksForGroupsWithProgress(groups []mihomoSubscriptionInputGroup, candidates []string, mode string, progress func(done, total int, source string)) ([]mihomoTask, []string, error) {
	var tasks []mihomoTask
	var notes []string
	if len(groups) == 0 {
		return nil, nil, errors.New("没有可执行的 Mihomo 订阅来源")
	}
	var totalBytes int
	for groupIndex, group := range groups {
		if progress != nil {
			progress(groupIndex, len(groups), group.Source)
		}
		data := []byte(strings.TrimSpace(group.Data))
		if len(data) == 0 {
			continue
		}
		totalBytes += len(data)
		if totalBytes > 32<<20 {
			return nil, notes, errors.New("多个 Mihomo 订阅来源合计超过 32 MiB")
		}
		mappings, err := mihomocheck.ParseSubscriptionData(data, group.Source)
		if err != nil {
			return nil, notes, fmt.Errorf("订阅来源 %q 解析失败: %w", group.Source, err)
		}
		groupTasks, groupNotes, err := buildMihomoTasksFromMappingsForSource(
			mappings, mihomoRawURIByMapping(data), candidates, mode, !isMihomoManualSource(group.Source),
		)
		for _, note := range groupNotes {
			if strings.TrimSpace(group.Source) != "" {
				notes = append(notes, fmt.Sprintf("[%s] %s", group.Source, note))
			} else {
				notes = append(notes, note)
			}
		}
		if err != nil {
			return nil, notes, err
		}
		for i := range groupTasks {
			if groupTasks[i].sourceID != "" {
				groupTasks[i].sourceID = fmt.Sprintf("%d:%s", groupIndex, groupTasks[i].sourceID)
			}
		}
		tasks = append(tasks, groupTasks...)
		if progress != nil {
			progress(groupIndex+1, len(groups), group.Source)
		}
		if len(tasks) >= mihomoMaxTasks {
			if len(groups) > groupIndex+1 {
				notes = append(notes, fmt.Sprintf("检测任务达到 %d 上限，后续订阅来源未加入", mihomoMaxTasks))
			}
			break
		}
	}
	if len(tasks) == 0 {
		return nil, notes, errors.New("订阅来源中没有可检测的有效节点")
	}
	return limitMihomoTasks(tasks, &notes), notes, nil
}

func buildMihomoTasksFromMappings(mappings []map[string]any, rawURIByMapping map[string]string, candidates []string, mode string) ([]mihomoTask, []string, error) {
	return buildMihomoTasksFromMappingsForSource(mappings, rawURIByMapping, candidates, mode, true)
}

func isMihomoManualSource(source string) bool {
	source = strings.TrimSpace(source)
	u, err := url.Parse(source)
	return err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == ""
}

func buildMihomoTasksFromMappingsForSource(mappings []map[string]any, rawURIByMapping map[string]string, candidates []string, mode string, subscriptionSource bool) ([]mihomoTask, []string, error) {
	var tasks []mihomoTask
	var notes []string
	if mode != "proxyip" && mode != "server" {
		mode = "original"
		candidates = nil
	}
	if mode != "original" && len(candidates) == 0 {
		return nil, notes, errors.New("当前替换模式需要先导入至少一个候选地址")
	}
	if len(mappings) == 0 {
		return nil, notes, errors.New("订阅中没有可检测的有效节点")
	}
	sharedEdgeGroups := mihomoSharedEdgeTunnelGroups(mappings)
	candidateRepresentatives := make(map[int]struct{})
	proxyIPServerFallbacks := make(map[int][]string)
	sharedEdgeTunnel := len(sharedEdgeGroups) == 1 && len(sharedEdgeGroups[0]) == len(mappings)
	cloudflareServerTargets := make(map[int]struct{})
	smallSubscription := subscriptionSource && len(mappings) < 10
	if !subscriptionSource && mode == "server" {
		// Server replacement changes the client-side ingress address. Explicitly
		// supplied nodes may all try it; this does not imply ProxyIP eligibility.
		for index := range mappings {
			candidateRepresentatives[index] = struct{}{}
		}
		notes = append(notes, "检测到手动输入节点：Server 替换可逐节点尝试，不要求原 Server 属于 Cloudflare CDN。")
	} else if smallSubscription {
		// Small subscription links are commonly curated for direct use, and a
		// one-node profile may not have enough siblings to prove a shared
		// EdgeTunnel identity. For fewer than ten parsed nodes, try every node
		// independently; ProxyIP still has to pass the transport-path rewrite.
		if mode == "server" {
			for index := range mappings {
				candidateRepresentatives[index] = struct{}{}
			}
			notes = append(notes, fmt.Sprintf("该订阅仅解析出 %d 个节点（少于 10 个），Server 替换将逐节点尝试，不要求原 Server 属于 Cloudflare CDN。", len(mappings)))
		} else if mode == "proxyip" {
			identityGroups := make(map[string][]int)
			for index, mapping := range mappings {
				probe := cloneMihomoMapping(mapping)
				if err := edgetunnel.OverrideProxyIPMapping(probe, "1.1.1.1:443"); err != nil {
					notes = append(notes, fmt.Sprintf("小型订阅节点「%s」无法注入 ProxyIP：%v", mihomoFirstNonEmpty(mihomoMapString(mapping, "name"), mihomoMapString(mapping, "server"), fmt.Sprintf("节点 %d", index+1)), err))
					continue
				}
				candidateRepresentatives[index] = struct{}{}
				if identity := mihomoEdgeTunnelIdentity(mapping); identity != "" {
					identityGroups[identity] = append(identityGroups[identity], index)
				}
			}
			for _, indexes := range identityGroups {
				for _, index := range indexes {
					proxyIPServerFallbacks[index] = mihomoCollectServerCandidates(mappings, indexes, index)
				}
			}
			notes = append(notes, fmt.Sprintf("该订阅仅解析出 %d 个节点（少于 10 个），已对所有支持路径注入的节点逐一尝试 ProxyIP；不再要求共享参数组或原 Server 命中 Cloudflare CDN。", len(mappings)))
		}
	} else if sharedEdgeTunnel {
		representative := sharedEdgeGroups[0][0]
		if mode == "proxyip" {
			representative = -1
			for _, index := range sharedEdgeGroups[0] {
				probe := cloneMihomoMapping(mappings[index])
				if err := edgetunnel.OverrideProxyIPMapping(probe, "1.1.1.1:443"); err == nil {
					representative = index
					break
				}
			}
		}
		if representative >= 0 {
			candidateRepresentatives[representative] = struct{}{}
			if mode == "proxyip" {
				proxyIPServerFallbacks[representative] = mihomoCollectServerCandidates(mappings, sharedEdgeGroups[0], representative)
			}
		} else {
			notes = append(notes, "已识别 EdgeTunnel 共享 UUID/Host，但该共享组没有可注入 ProxyIP 的传输路径")
		}
	} else if mode != "original" {
		if mode == "proxyip" {
			// Mixed subscriptions may contain only a subset of EdgeTunnel nodes.
			// Group those by their Host + credential identity and use one
			// representative per identity for all independent ProxyIP candidates.
			identityGroups := make(map[string][]int)
			for index, mapping := range mappings {
				if identity := mihomoEdgeTunnelIdentity(mapping); identity != "" {
					identityGroups[identity] = append(identityGroups[identity], index)
				}
			}
			for _, indexes := range identityGroups {
				// A shared Host/SNI + credential identity is strong evidence.
				// In mixed subscriptions, also allow a singleton XHTTP node with
				// TLS/REALITY as a likely EdgeTunnel candidate; ordinary WS/TCP
				// nodes still need a shared identity or an official CF Server.
				if subscriptionSource && len(indexes) < 2 && !mihomoLikelyEdgeTunnelSingleton(mappings[indexes[0]]) {
					continue
				}
				representative := indexes[0]
				probe := cloneMihomoMapping(mappings[representative])
				if err := edgetunnel.OverrideProxyIPMapping(probe, "1.1.1.1:443"); err != nil {
					continue
				}
				candidateRepresentatives[representative] = struct{}{}
				proxyIPServerFallbacks[representative] = mihomoCollectServerCandidates(mappings, indexes, representative)
			}
		}
		for index, mapping := range mappings {
			if mihomoServerIsCloudflareCDN(mapping) {
				candidateRepresentatives[index] = struct{}{}
				cloudflareServerTargets[index] = struct{}{}
			}
		}
		if subscriptionSource {
			likelyCount := 0
			for index := range candidateRepresentatives {
				if _, isCF := cloudflareServerTargets[index]; !isCF {
					likelyCount++
				}
			}
			notes = append(notes, fmt.Sprintf("该订阅未满足全量共享参数条件：识别到 %d 个 EdgeTunnel 风格节点代表组；仅测试这些节点及 Server 命中 Cloudflare 官方 CDN 网段的节点，其他普通节点跳过 ProxyIP。", likelyCount))
		} else {
			notes = append(notes, "手动输入节点按 Host + UUID / 凭据、TLS 和传输参数识别 EdgeTunnel 风格；符合条件可尝试 ProxyIP，不再要求原 Server 必须属于 Cloudflare CDN。Server 替换仍可逐节点尝试。")
		}
		if len(cloudflareServerTargets) > 0 {
			notes = append(notes, fmt.Sprintf("另发现 %d 个 Server 位于 Cloudflare 官方 CDN 网段的节点，可单独尝试 ProxyIP 替换", len(cloudflareServerTargets)))
		}
	}
	if sharedEdgeTunnel {
		if mode == "original" {
			notes = append(notes, "已确认该来源全部节点共享 UUID/Host，识别为 EdgeTunnel 风格订阅")
		} else {
			notes = append(notes, "已确认该来源全部节点共享 UUID/Host；保留全部原节点基准，并为每个 ProxyIP 候选分别生成注入任务。共享参数组只使用一个代表节点，避免重复节点造成额外组合")
		}
	}

	// Keep all source baselines together before the replacement tasks. This
	// makes the run summary and result ordering deterministic when one source
	// node expands into many independent ProxyIP candidate tasks.
	if mode != "original" {
		for index, mapping := range mappings {
			name := mihomoFirstNonEmpty(mihomoMapString(mapping, "name"), mihomoMapString(mapping, "server"), fmt.Sprintf("节点 %d", index+1))
			original := cloneMihomoMapping(mapping)
			baselineName := name + " | 原节点基准"
			baseline := cloneMihomoMapping(original)
			baseline["name"] = baselineName
			rawURI := rawURIByMapping[mihomoMappingKey(mapping)]
			tasks = append(tasks, mihomoTask{
				mapping: baseline, originalMapping: cloneMihomoMapping(original), name: baselineName,
				sourceID: strconv.Itoa(index), proxyIP: mihomoTaskProxyIP(rawURI, original), baseline: true,
				skipCloudflareCheck: mode == "proxyip", serverConnectivity: mode == "server",
			})
		}
	}

	for index, mapping := range mappings {
		name := mihomoFirstNonEmpty(mihomoMapString(mapping, "name"), mihomoMapString(mapping, "server"), fmt.Sprintf("节点 %d", index+1))
		sourceID := strconv.Itoa(index)
		rawURI := rawURIByMapping[mihomoMappingKey(mapping)]
		original := cloneMihomoMapping(mapping)
		if mode == "original" {
			tasks = append(tasks, mihomoTask{
				mapping: original, originalMapping: cloneMihomoMapping(original), name: name,
				sourceID: sourceID, shareURI: rawURI, proxyIP: mihomoTaskProxyIP(rawURI, original),
			})
			continue
		}

		if _, isCandidateTarget := candidateRepresentatives[index]; !isCandidateTarget {
			// Replacement eligibility is source-scoped: Server can be attempted
			// manually, while ProxyIP requires an EdgeTunnel group or a Cloudflare
			// CDN Server target.
			continue
		}
		candidateTasks := 0
		for _, candidate := range candidates {
			if len(tasks) >= mihomoMaxTasks {
				notes = append(notes, fmt.Sprintf("检测任务达到 %d 上限，已截断剩余组合", mihomoMaxTasks))
				return tasks, notes, nil
			}

			variant := cloneMihomoMapping(original)
			shareURI := ""
			if mode == "proxyip" {
				if err := edgetunnel.OverrideProxyIPMapping(variant, candidate); err != nil {
					notes = append(notes, fmt.Sprintf("跳过 %s + %s：无法注入 ProxyIP：%v", name, candidate, err))
					continue
				}
				if rawURI != "" {
					if updated, err := edgetunnel.OverrideProxyIP(rawURI, candidate); err == nil {
						shareURI = updated
					}
				}
				if shareURI == "" {
					shareURI = mihomoShareURI(variant)
				}
				variantName := fmt.Sprintf("%s | ProxyIP %s", name, candidate)
				variant["name"] = variantName
				tasks = append(tasks, mihomoTask{
					mapping: variant, originalMapping: cloneMihomoMapping(original),
					name: variantName, sourceID: sourceID, shareURI: shareURI, originalURI: rawURI,
					sourceName: name, proxyIP: candidate, proxyIPOverride: true,
					proxyIPServerFallbacks: append([]string(nil), proxyIPServerFallbacks[index]...),
					skipCloudflareCheck:    true,
				})
			} else {
				host, port, hasPort, err := edgetunnel.ParseServerCandidate(candidate)
				if err != nil {
					notes = append(notes, fmt.Sprintf("跳过 %s + %s：%v", name, candidate, err))
					continue
				}
				variant["server"] = host
				if hasPort {
					portNumber, _ := strconv.Atoi(port)
					variant["port"] = portNumber
				}
				variantName := fmt.Sprintf("%s | Server %s", name, candidate)
				variant["name"] = variantName
				if rawURI != "" {
					if updated, err := edgetunnel.OverrideServer(rawURI, candidate); err == nil {
						shareURI = updated
					}
				}
				if shareURI == "" {
					shareURI = mihomoShareURI(variant)
				}
				tasks = append(tasks, mihomoTask{
					mapping: variant, originalMapping: cloneMihomoMapping(original), name: variantName,
					sourceID: sourceID, shareURI: shareURI, proxyIP: mihomoTaskProxyIP(rawURI, original), serverCandidate: candidate,
					serverOverride: true, serverConnectivity: true,
				})
			}
			candidateTasks++
		}
		if candidateTasks == 0 && mode == "proxyip" {
			notes = append(notes, fmt.Sprintf("节点 %s 没有可注入 ProxyIP 的传输路径", name))
		}
	}
	if len(tasks) == 0 {
		return nil, notes, errors.New("订阅中没有可检测的有效节点")
	}
	if mode == "proxyip" {
		candidateCount := 0
		for _, item := range tasks {
			if !item.baseline && item.proxyIP != "" {
				candidateCount++
			}
		}
		if candidateCount == 0 {
			if smallSubscription {
				notes = append(notes, "订阅节点少于 10 个，但这些节点均没有可修改的 Path / ServiceName 传输字段；ProxyIP 无法注入，本次仅保留原节点基准。")
			} else {
				notes = append(notes, "没有识别到 EdgeTunnel 风格节点、共享参数组或 Cloudflare CDN Server；本次仅检测原节点，不会对普通节点强行注入 ProxyIP。")
			}
		}
	}
	return limitMihomoTasks(tasks, &notes), notes, nil
}

// mihomoEdgeTunnelIdentity identifies an individually EdgeTunnel-like node.
// EdgeTunnel can use TLS or REALITY, and some XHTTP share links omit Host while
// carrying the same CDN hostname in SNI. Only transports that have a Path or
// serviceName field are eligible; TCP/REALITY nodes must never be rewritten.
func mihomoEdgeTunnelIdentity(mapping map[string]any) string {
	protocol := strings.ToLower(strings.TrimSpace(mihomoMapString(mapping, "type")))
	credential := ""
	switch protocol {
	case "vless":
		credential = strings.ToLower(strings.TrimSpace(mihomoMapString(mapping, "uuid")))
		if !mihomoLooksLikeUUID(credential) {
			return ""
		}
	case "trojan":
		credential = strings.TrimSpace(mihomoMapString(mapping, "password"))
		if credential == "" {
			return ""
		}
	default:
		return ""
	}
	network, tlsEnabled, _, sni, host, _, _, _, _ := mihomoProxyNodeDetails(mapping)
	if !mihomoProxyIPPathTransport(network) || !tlsEnabled {
		return ""
	}
	effectiveHost := mihomoFirstNonEmpty(host, sni)
	if effectiveHost == "" {
		return ""
	}
	return protocol + "|" + credential + "|" + strings.ToLower(strings.TrimSpace(effectiveHost))
}

func mihomoLikelyEdgeTunnelSingleton(mapping map[string]any) bool {
	network, tlsEnabled, _, sni, host, _, _, _, _ := mihomoProxyNodeDetails(mapping)
	if !tlsEnabled || strings.TrimSpace(mihomoFirstNonEmpty(host, sni)) == "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "xhttp", "splithttp":
		return true
	default:
		return false
	}
}

func mihomoProxyIPPathTransport(network string) bool {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "ws", "websocket", "http", "xhttp", "splithttp", "httpupgrade", "grpc":
		return true
	default:
		return false
	}
}

func normalizeMihomoServerFallbackCandidates(input string) ([]string, []string) {
	if len(input) > maxMihomoServerFallbackInputBytes {
		return nil, []string{fmt.Sprintf("Server 兜底候选输入超过 %d KiB", maxMihomoServerFallbackInputBytes>>10)}
	}
	seen := make(map[string]struct{})
	candidates := make([]string, 0)
	var rejected []string
	for _, raw := range splitProxyIPInputs(input) {
		host, port, hasPort, err := edgetunnel.ParseServerCandidate(raw)
		if err != nil {
			rejected = append(rejected, raw+": "+err.Error())
			continue
		}
		normalized := host
		if strings.Contains(host, ":") {
			normalized = "[" + host + "]"
		}
		if hasPort {
			normalized = net.JoinHostPort(host, port)
		}
		key := strings.ToLower(normalized)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		candidates = append(candidates, normalized)
		if len(candidates) >= maxMihomoServerFallbackCandidates {
			break
		}
	}
	return candidates, rejected
}

func appendMihomoServerFallbackCandidates(tasks []mihomoTask, input string) (int, []string) {
	candidates, rejected := normalizeMihomoServerFallbackCandidates(input)
	if len(candidates) == 0 {
		return 0, rejected
	}
	proxyTasks := 0
	addedCount := 0
	for index := range tasks {
		if tasks[index].proxyIP == "" {
			continue
		}
		// These candidates are a last resort. Keep subscription sibling Servers
		// in proxyIPServerFallbacks so they are exhausted first, and only then
		// try the previous CDN optimized IP list (or the user's explicit pool).
		seen := make(map[string]struct{}, len(candidates)+len(tasks[index].proxyIPServerLastResortFallbacks))
		for _, candidate := range tasks[index].proxyIPServerLastResortFallbacks {
			seen[strings.ToLower(candidate)] = struct{}{}
		}
		for _, candidate := range candidates {
			key := strings.ToLower(candidate)
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			tasks[index].proxyIPServerLastResortFallbacks = append(tasks[index].proxyIPServerLastResortFallbacks, candidate)
			addedCount++
		}
		proxyTasks++
	}
	if proxyTasks == 0 {
		return 0, rejected
	}
	return min(addedCount, len(candidates)), rejected
}

func mihomoCollectServerCandidates(mappings []map[string]any, indexes []int, representative int) []string {
	seen := make(map[string]struct{})
	var candidates []string
	for _, index := range indexes {
		if index == representative || index < 0 || index >= len(mappings) {
			continue
		}
		mapping := mappings[index]
		server := strings.TrimSpace(mihomoMapString(mapping, "server"))
		port := mihomoMapPort(mapping["port"])
		if server == "" || port <= 0 {
			continue
		}
		candidate := net.JoinHostPort(server, strconv.Itoa(port))
		if _, exists := seen[candidate]; exists {
			continue
		}
		seen[candidate] = struct{}{}
		candidates = append(candidates, candidate)
	}
	return candidates
}

// mihomoSharedEdgeTunnelGroups recognizes a whole-source EdgeTunnel profile
// only when every node is VLESS or Trojan, uses a Path-capable transport, has
// TLS/REALITY enabled, and shares the same effective Host (transport Host or
// SNI) plus protocol-specific credentials. Path, network subtype, XHTTP mode
// and gRPC service name may differ within the shared group.
func mihomoSharedEdgeTunnelGroups(mappings []map[string]any) [][]int {
	if len(mappings) < 2 {
		return nil
	}
	firstNetwork, firstTLS, _, firstSNI, firstTransportHost, _, _, _, _ := mihomoProxyNodeDetails(mappings[0])
	firstHost := strings.TrimSpace(mihomoFirstNonEmpty(firstTransportHost, firstSNI))
	if firstHost == "" || !mihomoProxyIPPathTransport(firstNetwork) || !firstTLS {
		return nil
	}
	sharedByProtocol := map[string]string{}
	indexes := make([]int, len(mappings))
	for index, mapping := range mappings {
		protocol := strings.ToLower(strings.TrimSpace(mihomoMapString(mapping, "type")))
		var credential string
		switch protocol {
		case "vless":
			credential = strings.TrimSpace(mihomoMapString(mapping, "uuid"))
			if !mihomoLooksLikeUUID(credential) {
				return nil
			}
		case "trojan":
			credential = strings.TrimSpace(mihomoMapString(mapping, "password"))
			if credential == "" {
				return nil
			}
		default:
			// EDtunnel's supported subscription endpoints include VLESS and
			// Trojan. Unrelated protocols in the same source invalidate the
			// whole-source heuristic rather than granting partial replacement.
			return nil
		}
		network, tlsEnabled, _, sni, host, _, _, _, _ := mihomoProxyNodeDetails(mapping)
		effectiveHost := mihomoFirstNonEmpty(host, sni)
		if !mihomoProxyIPPathTransport(network) || !tlsEnabled || !strings.EqualFold(strings.TrimSpace(effectiveHost), firstHost) {
			return nil
		}
		if previous, exists := sharedByProtocol[protocol]; exists {
			if protocol == "vless" {
				if !strings.EqualFold(previous, credential) {
					return nil
				}
			} else if previous != credential {
				return nil
			}
		}
		sharedByProtocol[protocol] = credential
		indexes[index] = index
	}
	return [][]int{indexes}
}

func mihomoLooksLikeUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for index, char := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			if char != '-' {
				return false
			}
			continue
		}
		if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'f') || (char >= 'A' && char <= 'F')) {
			return false
		}
	}
	return true
}

func hasSharedEdgeTunnelProfile(mappings []map[string]any) bool {
	groups := mihomoSharedEdgeTunnelGroups(mappings)
	return len(groups) == 1 && len(groups[0]) == len(mappings)
}

// mihomoServerIsCloudflareCDN reports whether a node's Server is a literal IP
// within Cloudflare's published CDN ranges. Hostnames are not resolved here:
// the replacement eligibility decision must be deterministic and must not
// turn DNS answers from arbitrary origins into EdgeTunnel evidence.
func mihomoServerIsCloudflareCDN(mapping map[string]any) bool {
	server := strings.TrimSpace(mihomoMapString(mapping, "server"))
	server = strings.TrimPrefix(strings.TrimSuffix(server, "]"), "[")
	addr, err := netip.ParseAddr(server)
	if err != nil || !addr.IsValid() {
		return false
	}
	known, official := cloudflareip.CheckAddr(addr)
	return known && official
}

func cloneMihomoMapping(source map[string]any) map[string]any {
	clone := make(map[string]any, len(source))
	for key, value := range source {
		clone[key] = cloneMihomoValue(value)
	}
	return clone
}

func cloneMihomoValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return cloneMihomoMapping(typed)
	case map[any]any:
		clone := make(map[string]any, len(typed))
		for key, item := range typed {
			clone[fmt.Sprint(key)] = cloneMihomoValue(item)
		}
		return clone
	case []any:
		clone := make([]any, len(typed))
		for index, item := range typed {
			clone[index] = cloneMihomoValue(item)
		}
		return clone
	case []string:
		return append([]string(nil), typed...)
	default:
		return value
	}
}

// extractMihomoRawURIs returns supported share links exactly as entered.
func extractMihomoRawURIs(data []byte) []string {
	text := strings.TrimSpace(strings.TrimPrefix(string(data), "\uFEFF"))
	if decoded, err := edgetunnel.DecodeSubscription(data); err == nil {
		text = decoded
	} else {
		// Decode generic Base64 subscriptions as well. EdgeTunnel's helper is
		// intentionally protocol-specific and does not recognize VMess-only
		// payloads, but ParseSubscriptionData accepts those subscriptions.
		compact := strings.Join(strings.Fields(text), "")
		for _, encoding := range []*base64.Encoding{
			base64.StdEncoding, base64.RawStdEncoding,
			base64.URLEncoding, base64.RawURLEncoding,
		} {
			decoded, decodeErr := encoding.DecodeString(compact)
			if decodeErr != nil {
				continue
			}
			candidate := strings.TrimSpace(string(decoded))
			if strings.Contains(candidate, "://") {
				text = candidate
				break
			}
		}
	}
	var uris []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), "\r"))
		if !strings.Contains(line, "://") {
			continue
		}
		scheme := strings.ToLower(strings.SplitN(line, "://", 2)[0])
		switch scheme {
		case "vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic", "socks", "socks5", "http", "https":
			if parsed, err := url.Parse(line); err == nil && parsed.Hostname() != "" {
				uris = append(uris, line)
			}
		}
	}
	return uris
}

// mihomoRawURIByMapping associates original share links with the mappings they
// actually parse into. Index-based pairing is unsafe when a subscription has
// malformed URI lines or duplicate links that are removed during de-duplication.
func mihomoRawURIByMapping(data []byte) map[string]string {
	result := make(map[string]string)
	for _, rawURI := range extractMihomoRawURIs(data) {
		mappings, err := mihomocheck.ParseSubscriptionData([]byte(rawURI), "")
		if err != nil {
			continue
		}
		for _, mapping := range mappings {
			key := mihomoMappingKey(mapping)
			if key == "" {
				continue
			}
			if _, exists := result[key]; !exists {
				result[key] = rawURI
			}
		}
	}
	return result
}

func mihomoMappingKey(mapping map[string]any) string {
	encoded, err := json.Marshal(mapping)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func limitMihomoTasks(tasks []mihomoTask, notes *[]string) []mihomoTask {
	if len(tasks) > mihomoMaxTasks {
		*notes = append(*notes, fmt.Sprintf("检测任务达到 %d 上限，已截断剩余节点", mihomoMaxTasks))
		return tasks[:mihomoMaxTasks]
	}
	return tasks
}

// normalizeMihomoProxyIPCandidate performs syntax-only normalization. Mihomo
// is the single source of truth for whether an injected ProxyIP can connect:
// do not pre-resolve, probe, or reject an address based on CDN ownership here.
func normalizeMihomoProxyIPCandidate(candidate string) (string, error) {
	return edgetunnel.NormalizeProxyEndpoint(candidate)
}

func marshalMihomoDiagnosticProxyConfig(mapping map[string]any) string {
	copy := cloneMihomoMapping(mapping)
	var redact func(map[string]any)
	redact = func(value map[string]any) {
		for key, item := range value {
			lower := strings.ToLower(strings.TrimSpace(key))
			switch lower {
			case "uuid":
				if text := strings.TrimSpace(fmt.Sprint(item)); len(text) > 10 {
					value[key] = text[:6] + "…" + text[len(text)-4:]
				} else if text != "" {
					value[key] = "<redacted>"
				}
			case "password", "username", "token", "secret", "private-key", "privatekey", "x-padding-key", "auth":
				value[key] = "<redacted>"
			default:
				switch child := item.(type) {
				case map[string]any:
					redact(child)
				case []any:
					for _, entry := range child {
						if nested, ok := entry.(map[string]any); ok {
							redact(nested)
						}
					}
				}
			}
		}
	}
	redact(copy)
	return marshalMihomoProxyConfig(copy)
}

func marshalMihomoProxyConfig(mapping map[string]any) string {
	if len(mapping) == 0 {
		return ""
	}
	proxy := make(map[string]any, len(mapping))
	for key, value := range mapping {
		switch strings.ToLower(key) {
		case "sub_url", "sub_tag", "history_score", "last_result", "source_url":
			continue
		default:
			proxy[key] = value
		}
	}
	if len(proxy) == 0 {
		return ""
	}
	payload := struct {
		Proxies []map[string]any `yaml:"proxies"`
	}{Proxies: []map[string]any{proxy}}
	data, err := yaml.Marshal(payload)
	if err != nil {
		return ""
	}
	return string(data)
}

func normalizeMihomoConcurrency(value int) int {
	if value <= 0 {
		return defaultMihomoConcurrency
	}
	return min(value, maxMihomoConcurrency)
}

func normalizeMihomoSpeedConcurrency(value int) int {
	if value <= 0 {
		return defaultMihomoSpeedConcurrency
	}
	return min(value, maxMihomoSpeedConcurrency)
}

func proxyCheckLatencyMS(raw json.RawMessage) (float64, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, false
	}
	var numeric float64
	if err := json.Unmarshal(raw, &numeric); err == nil && numeric >= 0 {
		return numeric, true
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return 0, false
	}
	text = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(strings.ToLower(text)), "ms"))
	numeric, err := strconv.ParseFloat(text, 64)
	return numeric, err == nil && numeric >= 0
}

func (s *ScanService) runMihomoCheck(ctx context.Context, options ScanOptions) {
	started := time.Now()
	preflightDeclined := false
	routeEvidencePrepared := false
	premiumRouteChecked, premiumRouteMatches := 0, 0
	summary := MihomoSummary{Mode: options.MihomoMode, Results: make([]MihomoResult, 0)}
	defer func() {
		summary.Stopped = preflightDeclined || errors.Is(ctx.Err(), context.Canceled)
		summary.ElapsedSeconds = time.Since(started).Seconds()
		summary.PremiumRouteChecked = premiumRouteChecked
		summary.PremiumRouteMatches = premiumRouteMatches
		// The frontend owns the single completion notification for this whole
		// task, including optional route tracing. Do not notify per backend stage.
		s.emit("mihomo:complete", summary)
	}()

	s.emit("scan:progress", ScanProgress{Phase: "prepare", Message: "正在获取并解析订阅"})
	var inputGroups []mihomoSubscriptionInputGroup
	if strings.TrimSpace(options.MihomoSubscriptionGroups) != "" {
		if err := json.Unmarshal([]byte(options.MihomoSubscriptionGroups), &inputGroups); err != nil {
			summary.ServiceError = fmt.Sprintf("Mihomo 订阅分组无效: %v", err)
			s.emit("scan:error", ScanError{Message: summary.ServiceError})
			return
		}
		if len(inputGroups) == 0 || len(inputGroups) > 32 {
			summary.ServiceError = "Mihomo 订阅来源数量无效（最多 32 个）"
			s.emit("scan:error", ScanError{Message: summary.ServiceError})
			return
		}
		for _, group := range inputGroups {
			if strings.TrimSpace(group.Data) == "" || len(group.Data) > mihomoMaxSubscriptionBytes {
				summary.ServiceError = fmt.Sprintf("订阅来源 %q 内容为空或超过 8 MiB", group.Source)
				s.emit("scan:error", ScanError{Message: summary.ServiceError})
				return
			}
		}
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("已读取前端解析结果：按 %d 个原始来源分别检查 EdgeTunnel 替换资格。", len(inputGroups))})
	} else {
		s.emit("scan:progress", ScanProgress{Phase: "mihomo-fetch", Done: 0, Total: 0, Message: "正在连接订阅服务器"})
		data, source, usedGitHubProxy, err := fetchMihomoSubscriptionWithProgress(ctx, options.SubscriptionInput, func(read, total int64, route string) {
			message := fmt.Sprintf("%s · 已接收 %.1f KB", route, float64(read)/1024)
			if total > 0 {
				message = fmt.Sprintf("%s · 已接收 %.1f / %.1f KB", route, float64(read)/1024, float64(total)/1024)
			}
			s.emit("scan:progress", ScanProgress{Phase: "mihomo-fetch", Done: int(read), Total: int(total), Message: message})
		})
		if isGitHubSubscriptionHost(mustSubscriptionHost(options.SubscriptionInput)) {
			if usedGitHubProxy {
				s.emit("scan:log", ScanLog{Message: "GitHub 订阅已使用当前可用的 GitHub Proxy 加速下载。"})
			} else {
				s.emit("scan:log", ScanLog{Message: "内置 GitHub 代理组暂无可用代理，改用原始订阅地址。"})
			}
		}
		if err != nil {
			summary.ServiceError = err.Error()
			s.emit("scan:error", ScanError{Message: err.Error()})
			return
		}
		inputGroups = []mihomoSubscriptionInputGroup{{Source: source, Data: string(data)}}
	}
	mihomoMode := options.MihomoMode
	if mihomoMode != "proxyip" && mihomoMode != "server" {
		mihomoMode = "original"
	}
	summary.Mode = mihomoMode
	var candidates []string
	if mihomoMode != "original" {
		rawCandidates := splitProxyIPInputs(options.ProxyIPCandidates)
		if mihomoMode == "proxyip" {
			seen := make(map[string]struct{}, len(rawCandidates))
			rejectedCount := 0
			rejectedSamples := make([]string, 0, 3)
			for _, candidate := range rawCandidates {
				validated, validationErr := normalizeMihomoProxyIPCandidate(candidate)
				if validationErr != nil {
					rejectedCount++
					if len(rejectedSamples) < cap(rejectedSamples) {
						rejectedSamples = append(rejectedSamples, candidate+"："+validationErr.Error())
					}
					continue
				}
				if _, exists := seen[validated]; exists {
					continue
				}
				seen[validated] = struct{}{}
				candidates = append(candidates, validated)
			}
			if rejectedCount > 0 {
				message := fmt.Sprintf("[ProxyIP 候选格式过滤] 跳过 %d 个格式不正确的地址", rejectedCount)
				if len(rejectedSamples) > 0 {
					message += "；示例：" + strings.Join(rejectedSamples, "；")
				}
				s.emit("scan:log", ScanLog{Message: message})
			}
		} else {
			seen := make(map[string]struct{}, len(rawCandidates))
			for _, candidate := range rawCandidates {
				host, port, hasPort, parseErr := edgetunnel.ParseServerCandidate(candidate)
				if parseErr != nil {
					s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[跳过 Server 候选] %s | %v", candidate, parseErr)})
					continue
				}
				normalized := host
				if strings.Contains(host, ":") {
					normalized = "[" + host + "]"
				}
				if hasPort {
					normalized = net.JoinHostPort(host, port)
				}
				if _, exists := seen[normalized]; exists {
					continue
				}
				seen[normalized] = struct{}{}
				candidates = append(candidates, normalized)
			}
		}
		if len(candidates) == 0 {
			message := "没有有效的候选地址可供 Server 替换"
			if mihomoMode == "proxyip" {
				message = "没有格式有效的 ProxyIP 候选；请检查 IP、域名或端口格式"
			}
			summary.ServiceError = message
			s.emit("scan:error", ScanError{Message: message})
			return
		}
	}

	// Mihomo itself is the only availability verdict for ProxyIP injection.
	// Candidate syntax/public-address validation above is not a connectivity
	// probe; no Worker API, external ProxyIP checker or separate CDN preflight
	// is called here. Manual candidates remain first, followed by selected-list
	// fallbacks, so a user-supplied address always has the highest priority.
	if mihomoMode == "proxyip" {
		if len(candidates) > maxMihomoProxyIPCandidates {
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf("ProxyIP 候选按输入优先级最多实测 %d 个；手动填写的地址优先于所选地址库。", maxMihomoProxyIPCandidates)})
			candidates = candidates[:maxMihomoProxyIPCandidates]
		}
		s.emit("scan:progress", ScanProgress{Phase: "mihomo-resolve", Done: len(candidates), Total: len(candidates), Message: fmt.Sprintf("已准备 %d 个 ProxyIP 候选，连接验证由 Mihomo 实测完成", len(candidates))})
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("ProxyIP 候选池共 %d 个地址；每个候选都会独立注入原节点并执行 Cloudflare Trace + Google 204 测活，不因其他候选成功而提前停止。", len(candidates))})
		s.emit("scan:log", ScanLog{Message: "ProxyIP 不进行独立 CDN / Worker API 预检；注入后的节点通过 chatgpt.com/cdn-cgi/trace 检查 Cloudflare 链路，响应包含有效 loc 即通过，不再依赖 gstatic / Google DNS。"})
	}

	concurrency := normalizeMihomoConcurrency(options.MihomoConcurrency)
	speedConcurrency := normalizeMihomoSpeedConcurrency(options.MihomoSpeedConcurrency)
	runtimeLimits := normalizeMihomoRuntimeLimits(options)
	speedLimit := make(chan struct{}, speedConcurrency)
	exitIPLimit := make(chan struct{}, mihomoExitIPProbeConcurrency)
	s.emit("scan:progress", ScanProgress{Phase: "mihomo-parse", Done: 0, Total: len(inputGroups), Message: fmt.Sprintf("正在解析 %d 个订阅来源", len(inputGroups))})
	tasks, notes, err := buildMihomoTasksForGroupsWithProgress(inputGroups, candidates, mihomoMode, func(done, total int, source string) {
		message := fmt.Sprintf("正在解析并识别节点 %d/%d", done, total)
		if strings.TrimSpace(source) != "" {
			message += " · " + source
		}
		s.emit("scan:progress", ScanProgress{Phase: "mihomo-parse", Done: done, Total: total, Message: message})
	})
	for _, note := range notes {
		s.emit("scan:log", ScanLog{Message: note})
	}
	if err != nil {
		summary.ServiceError = err.Error()
		s.emit("scan:error", ScanError{Message: err.Error()})
		return
	}
	if mihomoMode == "proxyip" && strings.TrimSpace(options.MihomoServerFallbackCandidates) != "" {
		count, rejected := appendMihomoServerFallbackCandidates(tasks, options.MihomoServerFallbackCandidates)
		if len(rejected) > 0 {
			samples := rejected[:min(3, len(rejected))]
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[Server 兜底候选过滤] 跳过 %d 个无效地址：%s", len(rejected), strings.Join(samples, "；"))})
		}
		if count > 0 {
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf("已为 ProxyIP 注入任务加入 %d 个最后一层 Server 兜底候选；仅在当前 Server 与订阅同组 Server 均未通过 Google 204 后才会测试。", count)})
		}
	}
	s.emit("scan:progress", ScanProgress{Phase: "mihomo-build", Done: 1, Total: 1, Message: fmt.Sprintf("已生成 %d 个节点检测任务", len(tasks))})
	summary.Total = len(tasks)
	if mihomoMode == "original" {
		uriCount := 0
		for _, task := range tasks {
			if strings.TrimSpace(task.shareURI) != "" {
				uriCount++
			}
		}
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("URI 导出数据：已保留 %d/%d 个原始分享链接", uriCount, len(tasks))})
	}
	for _, task := range tasks {
		if task.baseline {
			summary.BaselineTotal++
		} else {
			summary.CandidateTotal++
		}
	}
	// Share by the concrete measurement route, not merely by the node's
	// protocol/Host/UUID. Different ProxyIP candidates must each be measured;
	// different Server replacements must each be measured as well.
	if options.MihomoSpeedTest {
		registry := newMihomoSpeedMeasurementRegistry()
		for i := range tasks {
			tasks[i].sharedSpeedRegistry = registry
			_, tasks[i].speedSampleOrder = registry.registerServerTask(mihomoServerSpeedIdentityKey(tasks[i]))
		}
	}
	exitIPRegistry := newMihomoNonCFExitIPRegistry()
	for i := range tasks {
		tasks[i].sharedNonCFExitIPRegistry = exitIPRegistry
	}
	if len(tasks) > 0 {
		if options.MihomoPremiumRouteTraceEnabled && application.System.IsMobile() {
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
		if preflightErr := s.waitForMobileNetworkPreflight(ctx, "mihomo", options.MihomoSpeedTest, true); preflightErr != nil {
			if errors.Is(preflightErr, engine.ErrPreProbeDeclined) {
				preflightDeclined = true
				summary.Total = 0
				summary.CandidateTotal = 0
				summary.BaselineTotal = 0
				s.emit("scan:log", ScanLog{Message: "已取消 Mihomo 检测，尚未开始节点探测。"})
				return
			}
			if !errors.Is(preflightErr, context.Canceled) {
				summary.ServiceError = preflightErr.Error()
				s.emit("scan:error", ScanError{Message: summary.ServiceError})
			}
			return
		}
	}
	speedURLInput := mihomoFirstNonEmpty(options.MihomoSpeedTestURL, options.SpeedTestURL)
	speedTestURLs, replacedLegacyCloudflareURL := buildMihomoSpeedTestURLs(speedURLInput, options.MihomoSpeedTest)
	if replacedLegacyCloudflareURL {
		s.emit("scan:log", ScanLog{Level: "warning", Message: "检测到旧版或不适合自动测速的测速地址，已自动切换到内置多源测速库。"})
	}
	summary.Results = make([]MihomoResult, len(tasks))
	modeLabel := "原订阅节点"
	candidateLabel := "候选替换"
	if mihomoMode == "proxyip" {
		modeLabel, candidateLabel = "ProxyIP 全量注入组合 + 原节点基准", "ProxyIP 候选"
	} else if mihomoMode == "server" {
		modeLabel, candidateLabel = "Server 替换组合 + 原节点基准", "Server 候选"
	}
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("Mihomo：%s；解析 %d 个任务（%s %d 个，原节点基准 %d 个）；节点测活并发 %d，解锁目标并发 %d，测速并发 %d", modeLabel, len(tasks), candidateLabel, summary.CandidateTotal, summary.BaselineTotal, concurrency, mihomoTargetConcurrency, speedConcurrency)})
	if options.MihomoSpeedTest && len(speedTestURLs) > 0 {
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("Mihomo Server 下载测速：按订阅来源、协议、Host、UUID、Server + 端口分组；每组最多选取 3 条通过测活的路径测速，取同一测速源的有效样本平均值。")})
		if speedURLInputIsRandom(speedURLInput) {
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf("本轮测速库包含 %d 个备用源；单次测速失败后最多尝试 %d 个地址。", len(speedTestURLs), min(mihomoMaxSpeedSourceAttempts, len(speedTestURLs)))})
		} else {
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf("优先使用自定义测速源；失败时从内置测速库最多回退尝试 %d 个地址。", min(mihomoMaxSpeedSourceAttempts, len(speedTestURLs)))})
		}
	}
	s.emit("scan:progress", ScanProgress{Phase: "mihomo", Done: 0, Total: len(tasks), Message: "节点已就绪，开始测活、平台检测与测速"})
	if mihomoMode == "proxyip" {
		s.emit("scan:log", ScanLog{Message: "ProxyIP 候选仅做格式规范化，不做额外 Worker API 预检。地址写入当前传输对应的 Path / gRPC Service 参数；节点 Server、端口、UUID、SNI、Host 和传输方式保持不变，以 chatgpt.com/cdn-cgi/trace 返回 loc 作为 Cloudflare 链路测活依据。"})
	} else if mihomoMode == "server" {
		s.emit("scan:log", ScanLog{Message: "正在替换客户端连接 EdgeTunnel 的 Server 地址；候选带端口时使用候选端口，不带端口时保留节点原端口。TLS SNI、WebSocket Host、Path、UUID 和传输参数保持不变。"})
	}

	targetLimit := make(chan struct{}, mihomoTargetConcurrency)
	jobs := make(chan int)
	var wg sync.WaitGroup
	var resultMu sync.Mutex
	done := 0
	workerCount := min(concurrency, len(tasks))
	var nodeNameMu sync.Mutex
	nodeNameCounters := make(map[string]int)
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if ctx.Err() != nil {
					return
				}
				task := tasks[index]
				downloadSpeedTest := mihomoTaskSpeedTestEnabled(mihomoMode, options, task)
				result := runMihomoTask(ctx, task, options.MihomoMediaCheck, downloadSpeedTest, speedTestURLs, runtimeLimits, targetLimit, speedLimit, exitIPLimit, func(level, message string) {
					s.emit("scan:log", ScanLog{Level: level, Message: message})
				})
				// Apply one deterministic, URI/YAML-safe name after all test tags are known.
				finalizeMihomoResultName(&result, nodeNameCounters, &nodeNameMu)
				summary.Results[index] = result
				passed := result.Success
				resultMu.Lock()
				if tasks[index].baseline {
					if passed {
						summary.BaselineSuccess++
					}
				} else {
					if passed {
						summary.Success++
						summary.CandidateSuccess++
					} else if mihomoMode == "proxyip" {
						summary.CandidateRejected++
					}
					if result.TransportStatus == "failed" || result.TransportStatus == "error" {
						if mihomoMode == "proxyip" {
							summary.CandidateTransportFailures++
						}
					}
				}
				if result.TransportStatus == "failed" {
					summary.TransportFailures++
				}
				done++
				current := done
				alive := summary.Success
				resultMu.Unlock()
				label := result.Name
				if label == "" {
					label = result.Server
				}
				if mihomoMode == "proxyip" && result.ProxyIP != "" && result.ServerOverride {
					s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[ProxyIP Server 兜底通过] %s | ProxyIP=%s | 已切换到最快可用 Server=%s | Google 204 %d ms", label, result.ProxyIP, result.ServerCandidate, result.GoogleLatencyMS)})
				}
				isXHTTP := strings.EqualFold(result.Network, "xhttp") || strings.EqualFold(result.Network, "splithttp")
				if result.TransportStatus == "error" {
					s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[节点配置错误] %s | %s", label, mihomoFirstNonEmpty(result.Error, "无法创建代理客户端"))})
				} else if result.TransportStatus == "failed" {
					if isXHTTP {
						s.emit("scan:log", ScanLog{Level: "warning", Message: fmt.Sprintf("[测活失败] %s | XHTTP / Google 204：%s", label, compactMihomoError(mihomoFirstNonEmpty(result.Checks["google"].Detail, result.Error, result.Checks["transport"].Detail, "请求未通过")))})
					} else {
						s.emit("scan:log", ScanLog{Level: "warning", Message: fmt.Sprintf("[测活失败] %s | %s；已跳过测速和解锁检测", label, compactMihomoError(mihomoFirstNonEmpty(result.Checks["transport"].Detail, "未能取得 HTTP 204")))})
					}
				} else if result.Success {
					s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[测活通过] %s | OpenAI=%s | Google=%s | YouTube=%s | Netflix=%s | Disney+=%s | Gemini=%s | TikTok=%s | X=%s | Muse=%s | %d ms", label, mihomoLogStatus(result.Checks["openai_web"]), mihomoLogStatus(result.Checks["google"]), mihomoLogStatus(result.Checks["youtube"]), mihomoLogStatus(result.Checks["netflix"]), mihomoLogStatusWithDetail(result.Checks["disney"]), mihomoLogStatus(result.Checks["gemini"]), mihomoLogStatus(result.Checks["tiktok"]), mihomoLogStatus(result.Checks["x"]), mihomoLogStatus(result.Checks["muse"]), result.LatencyMS)})
					if result.Checks["chatgpt"].Status != "available" {
						if detail := mihomoFirstNonEmpty(result.Checks["chatgpt"].Detail, result.Checks["chatgpt"].Value); detail != "" {
							s.emit("scan:log", ScanLog{Level: "warning", Message: fmt.Sprintf("[ChatGPT 检测] %s | %s", label, compactMihomoError(detail))})
						}
					}
				} else {
					s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[测活失败] %s | %s", label, mihomoFirstNonEmpty(result.Error, "代理连接未建立"))})
				}
				s.emit("scan:progress", ScanProgress{Phase: "mihomo", Done: current, Total: len(tasks), Alive: alive, Qualified: alive, Message: fmt.Sprintf("Mihomo 实测 %d/%d", current, len(tasks))})
			}
		}()
	}
feedLoop:
	for i := range tasks {
		select {
		case <-ctx.Done():
			break feedLoop
		case jobs <- i:
		}
	}
	close(jobs)
	wg.Wait()
	if options.MihomoPremiumRouteTraceEnabled && ctx.Err() == nil {
		premiumRouteChecked, premiumRouteMatches = s.traceMihomoRoutes(ctx, mihomoMode, tasks, summary.Results, routeEvidencePrepared, options.PremiumRouteConcurrency)
	}
	applyMihomoSharedSpeedResults(summary.Results, options.MihomoSpeedTest)
	if options.MihomoSpeedTest {
		seen := make(map[*mihomoSharedSpeedMeasurement]struct{})
		for i := range summary.Results {
			measurement := summary.Results[i].sharedServerSpeedMeasurement
			if measurement == nil {
				continue
			}
			if _, exists := seen[measurement]; exists {
				continue
			}
			seen[measurement] = struct{}{}
			result := summary.Results[i]
			label := result.Name
			if label == "" {
				label = result.Server
			}
			speed, err, attempted, sampleCount, successCount := measurement.snapshot()
			switch {
			case !attempted:
				s.emit("scan:log", ScanLog{Level: "warning", Message: fmt.Sprintf("[Server 下载测速未执行] %s | 没有测活通过的 Server 路径", label)})
			case err != nil:
				s.emit("scan:log", ScanLog{Level: "warning", Message: fmt.Sprintf("[Server 下载测速失败] %s | %s", label, err.Error())})
			default:
				s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[Server 下载测速完成] %s | 平均 %.2f MB/s（%d 个样本，%d 个有效）", label, speed, sampleCount, successCount)})
			}
		}
	}
	if ctx.Err() == nil {
		s.emit("scan:progress", ScanProgress{Phase: "mihomo-enrich", Done: 0, Total: 1, Alive: summary.Success, Qualified: summary.Success, Message: "节点检测结束，正在补充 Server / ProxyIP / 出口 IP 情报"})
		s.enrichMihomoExitMetadataWithProgress(ctx, summary.Results, task.ISPAPIKeys{
			IPAPI: options.IPInfoAPIKey, ProxyCheck: options.IPInfoAPIKeyProxyCheck,
			IPLocate: options.IPInfoAPIKeyIPLocate, IPData: options.IPInfoAPIKeyIPData,
		}, options.IPInfoConcurrency, func(done, total int) {
			s.emit("scan:progress", ScanProgress{Phase: "mihomo-enrich", Done: done, Total: max(1, total), Alive: summary.Success, Qualified: summary.Success, Message: fmt.Sprintf("正在补充 Server / ProxyIP / 出口 IP 情报 %d/%d", done, total)})
		})
		s.emit("scan:progress", ScanProgress{Phase: "mihomo-enrich", Done: 1, Total: 1, Alive: summary.Success, Qualified: summary.Success, Message: "IP 情报处理完成"})
	}
	if ctx.Err() == nil {
		s.emit("scan:progress", ScanProgress{Phase: "mihomo-finalize", Done: 0, Total: 1, Alive: summary.Success, Qualified: summary.Success, Message: "正在整理检测结果"})
		// Rebuild names in source order after metadata enrichment so numbering is
		// deterministic and country fallback information is reflected in YAML/URI.
		nameCounters := make(map[string]int)
		for i := range summary.Results {
			if summary.Results[i].Name == "" && summary.Results[i].Server == "" {
				continue
			}
			finalizeMihomoResultName(&summary.Results[i], nameCounters, nil)
		}
	}
	if mihomoMode == "proxyip" {
		compareProxyIPExitIPs(summary.Results)
	}
	if ctx.Err() == nil {
		s.emit("scan:progress", ScanProgress{Phase: "mihomo-finalize", Done: 1, Total: 1, Alive: summary.Success, Qualified: summary.Success, Message: "结果整理完成"})
		if summary.BaselineTotal > 0 {
			if mihomoMode == "proxyip" {
				sameExit, changedExit := 0, 0
				for _, item := range summary.Results {
					if item.Baseline {
						continue
					}
					if item.ProxyIPExitComparison == "same" {
						sameExit++
					}
					if item.ProxyIPExitComparison == "changed" {
						changedExit++
					}
				}
				s.emit("scan:log", ScanLog{Message: fmt.Sprintf("Mihomo ProxyIP 实测完成：注入候选测活通过 %d/%d；原节点基准测活通过 %d/%d；测活失败 %d；出口 IP 相同 %d、不同 %d（仅作辅助对照）。", summary.CandidateSuccess, summary.CandidateTotal, summary.BaselineSuccess, summary.BaselineTotal, summary.CandidateRejected, sameExit, changedExit)})
			} else {
				variantLabel := "Server 替换组合"
				if mihomoMode != "server" {
					variantLabel = "替换组合"
				}
				s.emit("scan:log", ScanLog{Message: fmt.Sprintf("Mihomo 检测完成：%s测活通过 %d/%d；原节点基准测活通过 %d/%d；测活失败 %d 个", variantLabel, summary.CandidateSuccess, summary.CandidateTotal, summary.BaselineSuccess, summary.BaselineTotal, summary.TransportFailures)})
				if summary.BaselineSuccess > 0 && summary.CandidateSuccess == 0 {
					s.emit("scan:log", ScanLog{Message: "诊断：原节点基准可用，但所有 Server 替换组合均未建立连接。检查候选地址和端口是否开放，并确认原节点 SNI、Host 与该入口匹配。"})
				} else if summary.BaselineSuccess == 0 && summary.CandidateSuccess == 0 {
					s.emit("scan:log", ScanLog{Message: "诊断：原节点基准和 Server 替换组合均未建立代理连接；先检查原节点 Server、DNS、TLS / SNI、Host 和传输配置。"})
				}
			}
		} else {
			s.emit("scan:log", ScanLog{Message: fmt.Sprintf("Mihomo 检测完成：%d/%d 个节点测活通过；测活失败 %d 个", summary.Success, summary.Total, summary.TransportFailures)})
		}
	} else {
		s.emit("scan:log", ScanLog{Message: "Mihomo 实测已停止，保留已完成结果"})
	}
	// Remove zero-value entries for tasks that were never dispatched after cancellation.
	if ctx.Err() != nil {
		filtered := summary.Results[:0]
		for _, result := range summary.Results {
			if result.Name != "" || result.Server != "" || result.Error != "" {
				filtered = append(filtered, result)
			}
		}
		summary.Results = filtered
	} else {
		// 100% is emitted only after final naming, result accounting and log summaries finish.
		s.emit("scan:progress", ScanProgress{Phase: "complete", Done: len(tasks), Total: len(tasks), Alive: summary.Success, Qualified: summary.Success, Message: "Mihomo 实测完成"})
	}
	// In ProxyIP mode the original nodes are diagnostic baselines only. Keep
	// their aggregate counters and exit-IP comparison above, but never return
	// them in `results`; the UI list must contain injected replacement results.
	summary.Results = filterMihomoSummaryResultsForDisplay(mihomoMode, summary.Results)
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// mihomoShareURI serializes the effective Mihomo proxy mapping into a
// client-importable share URI. It deliberately uses the post-rewrite mapping,
// so Server/ProxyIP variants export their effective endpoint rather than the
// original subscription endpoint.
//
// The serializer only emits protocols with a defined/common share-link form.
// Unsupported protocols return an empty string instead of producing a
// misleading or incomplete link.
func mihomoXHTTPExtraURI(options map[string]any) string {
	if len(options) == 0 {
		return ""
	}
	extra := make(map[string]any)
	fields := []struct{ source, target string }{
		{"no-grpc-header", "noGRPCHeader"},
		{"x-padding-bytes", "xPaddingBytes"},
		{"x-padding-obfs-mode", "xPaddingObfsMode"},
		{"x-padding-key", "xPaddingKey"},
		{"x-padding-header", "xPaddingHeader"},
		{"x-padding-placement", "xPaddingPlacement"},
		{"x-padding-method", "xPaddingMethod"},
		{"uplink-http-method", "uplinkHTTPMethod"},
		{"session-placement", "sessionPlacement"},
		{"session-key", "sessionKey"},
		{"session-table", "sessionTable"},
		{"session-length", "sessionLength"},
		{"seq-placement", "seqPlacement"},
		{"seq-key", "seqKey"},
		{"uplink-data-placement", "uplinkDataPlacement"},
		{"uplink-data-key", "uplinkDataKey"},
		{"uplink-chunk-size", "uplinkChunkSize"},
		{"sc-max-each-post-bytes", "scMaxEachPostBytes"},
		{"sc-min-posts-interval-ms", "scMinPostsIntervalMs"},
		{"max-receive-buffer-per-stream", "maxReceiveBufferPerStream"},
	}
	for _, field := range fields {
		if value, exists := options[field.source]; exists && value != nil {
			if text, ok := value.(string); ok && strings.TrimSpace(text) == "" {
				continue
			}
			extra[field.target] = value
		}
	}
	if reuse := mihomoNestedMap(options, "reuse-settings"); len(reuse) > 0 {
		xmux := make(map[string]any)
		for source, target := range map[string]string{
			"max-connections": "maxConnections", "max-concurrency": "maxConcurrency",
			"c-max-reuse-times": "cMaxReuseTimes", "h-max-request-times": "hMaxRequestTimes",
			"h-max-reusable-secs": "hMaxReusableSecs", "h-keep-alive-period": "hKeepAlivePeriod",
		} {
			if value, exists := reuse[source]; exists && value != nil {
				xmux[target] = value
			}
		}
		if len(xmux) > 0 {
			extra["xmux"] = xmux
		}
	}
	if len(extra) == 0 {
		return ""
	}
	encoded, err := json.Marshal(extra)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func mihomoShareURI(m map[string]any) string {
	get := func(key string) string { return mihomoMapString(m, key) }
	proto := strings.ToLower(get("type"))
	switch proto {
	case "shadowsocks":
		proto = "ss"
	case "socks":
		proto = "socks5"
	}
	server := strings.TrimSpace(get("server"))
	port := mihomoMapPort(m["port"])
	if server == "" || port < 1 || port > 65535 {
		return ""
	}
	address := net.JoinHostPort(server, strconv.Itoa(port))
	name := get("name")

	q := url.Values{}
	add := func(key, value string) {
		if value = strings.TrimSpace(value); value != "" && value != "<nil>" {
			q.Set(key, value)
		}
	}
	addBool := func(key string, value any) {
		if enabled, ok := value.(bool); ok && enabled {
			q.Set(key, "1")
		}
	}
	addALPN := func() {
		alpn := mihomoStringList(m["alpn"])
		if alpn == "" {
			alpn = mihomoStringList(mihomoNestedMap(m, "tls")["alpn"])
		}
		add("alpn", strings.ReplaceAll(alpn, ", ", ","))
	}

	tlsMap := mihomoNestedMap(m, "tls")
	tlsEnabled := false
	switch value := m["tls"].(type) {
	case bool:
		tlsEnabled = value
	case map[string]any:
		tlsEnabled = value["enabled"] != false
	}
	reality := mihomoNestedMap(m, "reality-opts")
	if nested := mihomoNestedMap(tlsMap, "reality-opts"); len(nested) > 0 {
		reality = nested
	}
	addTLS := func() {
		if len(reality) > 0 {
			add("security", "reality")
			add("pbk", mihomoFirstNonEmpty(mihomoMapString(reality, "public-key"), mihomoMapString(reality, "public_key")))
			add("sid", mihomoFirstNonEmpty(mihomoMapString(reality, "short-id"), mihomoMapString(reality, "short_id")))
		} else if tlsEnabled {
			add("security", "tls")
		}
		add("sni", mihomoFirstNonEmpty(get("servername"), get("sni"), mihomoMapString(tlsMap, "servername"), mihomoMapString(tlsMap, "server-name")))
		add("fp", mihomoFirstNonEmpty(get("client-fingerprint"), mihomoMapString(tlsMap, "client-fingerprint"), mihomoMapString(tlsMap, "fingerprint")))
		addALPN()
		addBool("allowInsecure", m["skip-cert-verify"])
		if len(tlsMap) > 0 {
			addBool("allowInsecure", tlsMap["insecure"])
		}
	}
	addName := func(uri string) string {
		if name == "" {
			return uri
		}
		return uri + "#" + url.PathEscape(name)
	}

	switch proto {
	case "vless", "trojan":
		user := get("uuid")
		if proto == "trojan" {
			user = get("password")
		}
		if user == "" {
			return ""
		}
		network := strings.ToLower(get("network"))
		if network != "" && network != "tcp" {
			add("type", network)
		}
		switch network {
		case "ws":
			ws := mihomoNestedMap(m, "ws-opts")
			add("path", mihomoAnyString(ws["path"]))
			add("host", mihomoFirstNonEmpty(mihomoMapString(mihomoNestedMap(ws, "headers"), "Host"), mihomoMapString(mihomoNestedMap(ws, "headers"), "host")))
		case "http":
			httpOpts := mihomoNestedMap(m, "http-opts")
			add("path", mihomoAnyString(httpOpts["path"]))
			add("host", mihomoFirstNonEmpty(mihomoMapString(mihomoNestedMap(httpOpts, "headers"), "Host"), mihomoMapString(mihomoNestedMap(httpOpts, "headers"), "host")))
		case "grpc":
			grpc := mihomoNestedMap(m, "grpc-opts")
			add("serviceName", mihomoMapString(grpc, "grpc-service-name"))
		case "xhttp", "splithttp":
			xhttp := mihomoNestedMap(m, "xhttp-opts")
			add("path", mihomoAnyString(xhttp["path"]))
			add("host", mihomoMapString(xhttp, "host"))
			add("mode", mihomoMapString(xhttp, "mode"))
			add("extra", mihomoXHTTPExtraURI(xhttp))
		case "httpupgrade":
			h := mihomoNestedMap(m, "http-upgrade-opts")
			add("path", mihomoAnyString(h["path"]))
			add("host", mihomoFirstNonEmpty(mihomoMapString(mihomoNestedMap(h, "headers"), "Host"), mihomoMapString(mihomoNestedMap(h, "headers"), "host")))
		}
		addTLS()
		add("flow", get("flow"))
		if proto == "vless" {
			add("encryption", mihomoFirstNonEmpty(get("encryption"), "none"))
		}
		return addName(proto + "://" + url.User(user).String() + "@" + address + querySuffix(q))

	case "ss":
		method, password := get("cipher"), get("password")
		if method == "" || password == "" {
			return ""
		}
		userinfo := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + password))
		if plugin := get("plugin"); plugin != "" {
			options := mihomoNestedMap(m, "plugin-opts")
			parts := []string{plugin}
			for _, key := range []string{"mode", "tls", "host", "path", "mux", "skip-cert-verify"} {
				value, exists := options[key]
				if !exists || value == nil {
					continue
				}
				switch typed := value.(type) {
				case bool:
					if typed {
						parts = append(parts, key)
					}
				case string:
					if typed != "" {
						parts = append(parts, key+"="+typed)
					}
				default:
					parts = append(parts, key+"="+fmt.Sprint(value))
				}
			}
			add("plugin", strings.Join(parts, ";"))
		}
		return addName("ss://" + userinfo + "@" + address + querySuffix(q))

	case "vmess":
		payload := map[string]string{
			"v": "2", "ps": name, "add": server, "port": strconv.Itoa(port),
			"id": get("uuid"), "aid": get("alterId"), "scy": get("cipher"),
			"net": mihomoFirstNonEmpty(get("network"), "tcp"), "tls": "",
		}
		if payload["aid"] == "" || payload["aid"] == "<nil>" {
			payload["aid"] = "0"
		}
		if payload["scy"] == "" || payload["scy"] == "<nil>" {
			payload["scy"] = "auto"
		}
		if payload["id"] == "" {
			return ""
		}
		switch payload["net"] {
		case "ws":
			ws := mihomoNestedMap(m, "ws-opts")
			payload["path"] = mihomoAnyString(ws["path"])
			payload["host"] = mihomoFirstNonEmpty(mihomoMapString(mihomoNestedMap(ws, "headers"), "Host"), mihomoMapString(mihomoNestedMap(ws, "headers"), "host"))
		case "http":
			httpOpts := mihomoNestedMap(m, "http-opts")
			payload["path"] = mihomoAnyString(httpOpts["path"])
			payload["host"] = mihomoFirstNonEmpty(mihomoMapString(mihomoNestedMap(httpOpts, "headers"), "Host"), mihomoMapString(mihomoNestedMap(httpOpts, "headers"), "host"))
		case "httpupgrade":
			httpUpgrade := mihomoNestedMap(m, "http-upgrade-opts")
			payload["path"] = mihomoAnyString(httpUpgrade["path"])
			payload["host"] = mihomoFirstNonEmpty(mihomoMapString(mihomoNestedMap(httpUpgrade, "headers"), "Host"), mihomoMapString(mihomoNestedMap(httpUpgrade, "headers"), "host"))
		case "xhttp", "splithttp":
			xhttp := mihomoNestedMap(m, "xhttp-opts")
			payload["net"] = "xhttp"
			payload["path"] = mihomoAnyString(xhttp["path"])
			payload["host"] = mihomoMapString(xhttp, "host")
			payload["mode"] = mihomoMapString(xhttp, "mode")
		case "grpc":
			payload["path"] = mihomoMapString(mihomoNestedMap(m, "grpc-opts"), "grpc-service-name")
		}
		if tlsEnabled || len(reality) > 0 {
			payload["tls"] = "tls"
			payload["sni"] = mihomoFirstNonEmpty(get("servername"), get("sni"), mihomoMapString(tlsMap, "servername"))
		}
		if fp := mihomoFirstNonEmpty(get("client-fingerprint"), mihomoMapString(tlsMap, "client-fingerprint")); fp != "" {
			payload["fp"] = fp
		}
		if alpn := mihomoStringList(m["alpn"]); alpn != "" {
			payload["alpn"] = strings.ReplaceAll(alpn, ", ", ",")
		}
		encoded, err := json.Marshal(payload)
		if err != nil {
			return ""
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(encoded)

	case "hysteria2", "hy2":
		password := get("password")
		if password == "" {
			return ""
		}
		add("sni", mihomoFirstNonEmpty(get("sni"), get("servername")))
		add("obfs", get("obfs"))
		add("obfs-password", get("obfs-password"))
		add("alpn", strings.ReplaceAll(mihomoStringList(m["alpn"]), ", ", ","))
		addBool("insecure", m["skip-cert-verify"])
		add("upmbps", get("up"))
		add("downmbps", get("down"))
		return addName("hysteria2://" + url.User(password).String() + "@" + address + querySuffix(q))

	case "tuic":
		uuid, password := get("uuid"), get("password")
		if uuid == "" || password == "" {
			return ""
		}
		add("congestion_control", get("congestion-controller"))
		add("udp_relay_mode", get("udp-relay-mode"))
		add("sni", mihomoFirstNonEmpty(get("sni"), get("servername")))
		add("alpn", strings.ReplaceAll(mihomoStringList(m["alpn"]), ", ", ","))
		addBool("allowInsecure", m["skip-cert-verify"])
		return addName("tuic://" + url.UserPassword(uuid, password).String() + "@" + address + querySuffix(q))

	case "anytls":
		password := get("password")
		if password == "" {
			return ""
		}
		add("sni", mihomoFirstNonEmpty(get("sni"), get("servername")))
		add("alpn", strings.ReplaceAll(mihomoStringList(m["alpn"]), ", ", ","))
		addBool("insecure", m["skip-cert-verify"])
		return addName("anytls://" + url.User(password).String() + "@" + address + querySuffix(q))

	case "socks5", "http":
		scheme := proto
		if proto == "http" && tlsEnabled {
			scheme = "https"
		}
		var user *url.Userinfo
		username, password := get("username"), get("password")
		if username != "" || password != "" {
			user = url.UserPassword(username, password)
		}
		prefix := scheme + "://"
		if user != nil {
			prefix += user.String() + "@"
		}
		return addName(prefix + address)
	}
	return ""
}

func querySuffix(values url.Values) string {
	if len(values) == 0 {
		return ""
	}
	return "?" + values.Encode()
}

func runMihomoTask(ctx context.Context, task mihomoTask, mediaCheck, speedTest bool, speedURLs []string, limits mihomoRuntimeLimits, targetLimit, speedLimit, exitIPLimit chan struct{}, emitLog func(level, message string)) (result MihomoResult) {
	result.Name = task.name
	result.ProxyIP = task.proxyIP
	result.ProxyIPOverride = task.proxyIPOverride
	result.ServerCandidate = task.serverCandidate
	result.ServerOverride = task.serverOverride
	result.Baseline = task.baseline
	result.SourceID = task.sourceID
	result.Protocol = strings.ToUpper(mihomoMapString(task.mapping, "type"))
	result.UUID = maskMihomoCredential(mihomoMapString(task.mapping, "uuid"))
	result.Network, result.TLS, result.Reality, result.SNI, result.Host, result.Flow, result.Cipher, result.ALPN, result.Fingerprint = mihomoProxyNodeDetails(task.mapping)
	result.Path, result.Mode, result.ServiceName = mihomoProxyNodeTransportDetails(task.mapping)
	result.Server = mihomoMapString(task.mapping, "server")
	result.Port = mihomoMapPort(task.mapping["port"])
	result.Checks = make(map[string]MihomoTargetCheck)
	if task.sharedSpeedRegistry != nil {
		result.sharedServerSpeedMeasurement = task.sharedSpeedRegistry.serverMeasurement(mihomoServerSpeedIdentityKey(task))
	}
	speedOrderMeasurement := result.sharedServerSpeedMeasurement
	speedOrder := task.speedSampleOrder
	speedOrderResolved := false
	defer func() {
		if speedOrderMeasurement != nil && speedOrder >= 0 && !speedOrderResolved {
			speedOrderMeasurement.completeOrder(speedOrder)
		}
	}()
	result.ProxyConfigYAML = marshalMihomoProxyConfig(task.mapping)
	result.ShareURI = task.shareURI
	if result.ShareURI == "" {
		result.ShareURI = mihomoShareURI(task.mapping)
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			result.Success = false
			result.TransportStatus = "unknown"
			result.Error = fmt.Sprintf("Mihomo 检测异常: %v", recovered)
		}
	}()

	client, createErr := mihomocheck.CreateClientWithDialTimeout(ctx, task.mapping, limits.livenessTimeout)
	if createErr != nil || client == nil || client.Client == nil {
		result.TransportStatus = "error"
		result.Error = "节点配置无法创建代理客户端"
		if createErr != nil {
			result.Error += ": " + createErr.Error()
		}
		result.Checks["transport"] = MihomoTargetCheck{Status: "error", Value: "代理客户端创建失败", Detail: result.Error}
		return result
	}
	chatGPTHTTPClient := client.ChatGPTHTTPClient()
	var activeClientMu sync.Mutex
	activeClient := client
	closeClient := func() {
		activeClientMu.Lock()
		current := activeClient
		activeClient = nil
		activeClientMu.Unlock()
		if current != nil {
			current.Close()
		}
	}
	stopCancel := context.AfterFunc(ctx, closeClient)
	defer stopCancel()
	defer closeClient()

	if targetLimit == nil {
		targetLimit = make(chan struct{}, 8)
	}
	// Original nodes (including nodes whose transport Path already contains a
	// ProxyIP marker) are gated by Google 204. Only an explicitly injected
	// ProxyIP candidate uses the dedicated Cloudflare Trace gate.
	livenessPassed := false
	if mihomoTaskUsesProxyIPLiveness(task) {
		livenessPassed = applyMihomoProxyIPLivenessWithTimeout(ctx, client.Client, &result, limits.livenessTimeout)
	} else {
		livenessPassed = applyMihomoLivenessWithTimeout(ctx, client.Client, &result, limits.livenessTimeout)
	}
	if !livenessPassed {
		// For an original node whose Path contains a ProxyIP marker, still probe
		// both Cloudflare hosts for diagnosis. These checks are supplementary:
		// they never promote/demote the node and never replace the Google 204 gate.
		if task.proxyIP != "" && !task.proxyIPOverride && ctx.Err() == nil {
			appendMihomoOriginalProxyIPTraceDiagnostics(ctx, client.Client, &result)
		}
		return result
	}
	if task.proxyIPOverride {
		// Injected ProxyIP must reach Cloudflare; the node Server must still provide
		// ordinary Internet egress. Trace success is retained even if Google
		// fails, and sibling Servers with the same EdgeTunnel identity are tried.
		googleLatency, googleErr := mihomocheck.CheckGoogleGenerate204WithLatency(ctx, client.Client)
		if googleErr == nil {
			result.GoogleLatencyMS = googleLatency.Milliseconds()
		}
		if googleErr != nil && ctx.Err() == nil {
			tryServerFallback := func(candidates []string, sourceLabel string) bool {
				if len(candidates) == 0 || ctx.Err() != nil {
					return false
				}
				bestClient, bestMapping, bestCandidate, bestLatency, fallbackErr := findFastestProxyIPServer(ctx, task.mapping, candidates, limits.livenessTimeout)
				if fallbackErr == nil && bestClient == nil {
					fallbackErr = errors.New("没有找到 Google 204 通过的 Server")
				}
				if fallbackErr != nil {
					googleErr = fmt.Errorf("%v；%s未通过：%v", googleErr, sourceLabel, fallbackErr)
					return false
				}
				closeClient()
				activeClientMu.Lock()
				if ctx.Err() != nil {
					activeClientMu.Unlock()
					bestClient.Close()
					result.Success = false
					result.TransportStatus = "unknown"
					result.Error = appendError(result.Error, ctx.Err().Error())
					return false
				}
				activeClient = bestClient
				activeClientMu.Unlock()
				client = bestClient
				task.mapping = bestMapping
				if task.sharedSpeedRegistry != nil {
					if speedOrderMeasurement != nil && speedOrder >= 0 && !speedOrderResolved {
						speedOrderMeasurement.completeOrder(speedOrder)
						speedOrderResolved = true
					}
					result.sharedServerSpeedMeasurement, speedOrder = task.sharedSpeedRegistry.registerServerTask(mihomoServerSpeedIdentityKey(task))
					speedOrderMeasurement = result.sharedServerSpeedMeasurement
					speedOrderResolved = false
				}
				result.Server = mihomoMapString(bestMapping, "server")
				result.Port = mihomoMapPort(bestMapping["port"])
				result.ServerCandidate = bestCandidate
				result.ServerOverride = true
				result.ProxyConfigYAML = marshalMihomoProxyConfig(bestMapping)
				if updated, err := edgetunnel.OverrideServer(task.shareURI, bestCandidate); err == nil {
					result.ShareURI = updated
				} else {
					result.ShareURI = mihomoShareURI(bestMapping)
				}
				result.GoogleLatencyMS = bestLatency
				googleErr = nil
				result.Checks["server_fallback"] = MihomoTargetCheck{Status: "available", Value: "已切换至可用 Server", Detail: sourceLabel + " · " + bestCandidate + " · Google 204 " + strconv.FormatInt(bestLatency, 10) + " ms"}
				return true
			}

			// First exhaust Servers that belong to the same subscription identity.
			// Only after those fail do we use the previous CDN optimized IPs (or
			// the explicit last-resort pool supplied by the user).
			if googleErr != nil && len(task.proxyIPServerFallbacks) > 0 {
				tryServerFallback(task.proxyIPServerFallbacks, "订阅同组 Server 回退")
			}
			if googleErr != nil && len(task.proxyIPServerLastResortFallbacks) > 0 && ctx.Err() == nil {
				tryServerFallback(task.proxyIPServerLastResortFallbacks, "上次 CDN 优选 IP 最后兜底")
			}
		}
		if googleErr != nil {
			result.Google = false
			result.Success = false
			result.TransportStatus = "failed"
			result.Error = appendError(result.Error, "ProxyIP Trace 已通过，但 Server 的 Google 204 测活失败："+googleErr.Error())
			result.Checks["google"] = MihomoTargetCheck{Status: "failed", Value: "Cloudflare Trace 可达，但 Google 204 不通", Detail: mihomoBriefLivenessError(googleErr)}
			result.Checks["transport"] = MihomoTargetCheck{Status: "failed", Value: "ProxyIP 可访问 Cloudflare，但节点 Server 无法访问 Google", Detail: googleErr.Error()}
			for _, key := range []string{"chatgpt", "chatgpt_session", "openai_cookies", "openai_ios", "openai_web", "openai_client", "openai_api", "google_country", "youtube", "netflix", "disney", "gemini", "tiktok", "muse", "x", "speed"} {
				result.Checks[key] = MihomoTargetCheck{Status: "not_tested", Value: "未检测", Detail: "Google 204 未通过，已跳过解锁和测速"}
			}
			return result
		}
		result.Google = true
		result.Checks["google"] = MihomoTargetCheck{Status: "available", Value: "Google 204 测活通过", Detail: "ProxyIP Trace 与节点 Server 出口分别验证通过"}
	}
	// The mode-specific liveness gate is confirmed. Run unlock and speed checks in parallel.
	targetErrors := make([]string, 17)
	var cloudflareOK, cloudflareReceived bool
	var cloudflareStatus int
	var cloudflareLocation, cloudflareIP string
	var cloudflareErr error
	var chatGPTExitIP, chatGPTLoc, chatGPTColo string
	var chatGPTCheck mihomoChatGPTHomeCheck
	var cookieDetail, clientDetail, sessionDetail, apiDetail string
	var proxyIPTraceLocation, proxyIPTraceExitIP, proxyIPTraceColo string
	var proxyIPTraceErr error
	var chatGPTOK, chatGPTSessionOK, openAIAPIOK, netflixOK bool
	var netflixRegion string
	var netflixStatusCode int
	var tikTokRegion string
	var museStatus, museRegion string
	var xStatus mihomocheck.XResult
	var xErr error
	var chatGPTErr, cookieErr, clientErr, sessionErr, apiErr error
	var googleCountryErr, youtubeErr, netflixErr, disneyErr, geminiErr, tikTokErr, museErr error
	var openAICookiesOK, openAIClientOK bool
	var googleCountry string
	var youtubeStatus mihomocheck.YouTubeResult
	var speedMBps float64
	var speedErr error
	var disneyStatus mihomocheck.DisneyStatus
	var geminiStatus mihomocheck.GeminiStatus
	var wg sync.WaitGroup
	launchWithLimit := func(index int, limit chan struct{}, check func() string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			targetErrors[index] = runMihomoTarget(ctx, limit, check)
		}()
	}
	launch := func(index int, check func() string) { launchWithLimit(index, targetLimit, check) }

	var nonCFExitIP string
	var nonCFExitIPProbeSource string
	var nonCFExitIPErr error
	if task.sharedNonCFExitIPRegistry != nil {
		measurement := task.sharedNonCFExitIPRegistry.measurement(mihomoServerSpeedIdentityKey(task))
		result.sharedNonCFExitIPMeasurement = measurement
		if measurement != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				nonCFExitIP, nonCFExitIPErr = measurement.lookup(ctx, client.Client, exitIPLimit)
				nonCFExitIPProbeSource = measurement.probeSource()
			}()
		}
	}

	if !task.skipCloudflareCheck {
		launch(13, func() string {
			cloudflareOK, cloudflareReceived, cloudflareStatus, cloudflareLocation, cloudflareIP, cloudflareErr = mihomocheck.CheckCloudflareDetailed(client.Client)
			if cloudflareErr != nil {
				return "Cloudflare CDN: " + cloudflareErr.Error()
			}
			return ""
		})
	} else if task.proxyIPOverride {
		result.Checks["cloudflare"] = MihomoTargetCheck{Status: "available", Value: "ChatGPT Cloudflare Trace 可达", Detail: "注入的 ProxyIP 已通过 Cloudflare 边缘链路测活"}
	} else {
		result.Checks["cloudflare"] = MihomoTargetCheck{Status: "not_tested", Value: "ProxyIP 模式不单独执行 CDN 探测"}
	}
	launch(0, func() string {
		chatGPTCheck = checkChatGPTHome(ctx, chatGPTHTTPClient)
		chatGPTOK = chatGPTCheck.OK
		chatGPTExitIP, chatGPTLoc, chatGPTColo = chatGPTCheck.ExitIP, chatGPTCheck.Location, chatGPTCheck.Colo
		chatGPTErr = chatGPTCheck.Error
		if chatGPTCheck.Error != nil {
			return "ChatGPT 网页: " + chatGPTCheck.Error.Error()
		}
		return ""
	})
	launch(1, func() string {
		openAICookiesOK, cookieDetail, cookieErr = mihomocheck.CheckOpenAICookiesWithDiagnostics(client.Client)
		if cookieErr != nil {
			return "OpenAI Cookie: " + cookieErr.Error()
		}
		return ""
	})
	launch(2, func() string {
		openAIClientOK, clientDetail, clientErr = mihomocheck.CheckOpenAIClientWithDiagnostics(chatGPTHTTPClient)
		if clientErr != nil {
			return "OpenAI 客户端地区信号: " + clientErr.Error()
		}
		return ""
	})
	launch(3, func() string {
		chatGPTSessionOK, sessionDetail, sessionErr = mihomocheck.CheckChatGPTSessionWithDiagnostics(chatGPTHTTPClient)
		if sessionErr != nil {
			return "ChatGPT 登录态: " + sessionErr.Error()
		}
		return ""
	})
	launch(4, func() string {
		openAIAPIOK, apiDetail, apiErr = mihomocheck.CheckOpenAIAPIWithDiagnostics(client.Client)
		if apiErr != nil {
			return "OpenAI API: " + apiErr.Error()
		}
		return ""
	})
	if task.proxyIP != "" && !task.proxyIPOverride {
		launch(15, func() string {
			proxyIPTraceLocation, proxyIPTraceExitIP, proxyIPTraceColo, _, proxyIPTraceErr = mihomocheck.CheckCloudflareTraceWithDiagnostics(ctx, client.Client, "https://www.cloudflare.com/cdn-cgi/trace")
			if proxyIPTraceErr != nil {
				return "原节点 ProxyIP 辅助 Trace: " + proxyIPTraceErr.Error()
			}
			return ""
		})
	}
	if mediaCheck {
		launch(7, func() string {
			youtubeStatus, youtubeErr = mihomocheck.CheckYoutubeDetailed(client.Client)
			if youtubeErr != nil {
				return "YouTube: " + youtubeErr.Error()
			}
			return ""
		})
		launch(8, func() string {
			netflixOK, netflixRegion, netflixStatusCode, netflixErr = mihomocheck.CheckNetflixDetailed(client.Client)
			if netflixErr != nil {
				return "Netflix: " + netflixErr.Error()
			}
			return ""
		})
		launch(9, func() string {
			disneyStatus, disneyErr = mihomocheck.CheckDisneyDetailed(client.Client)
			if disneyErr != nil {
				return "Disney+: " + disneyErr.Error()
			}
			return ""
		})
		launch(10, func() string {
			geminiStatus, geminiErr = mihomocheck.CheckGemini(client.Client)
			if geminiErr != nil && !errors.Is(geminiErr, mihomocheck.ErrGeminiBotDetected) {
				return "Gemini: " + geminiErr.Error()
			}
			return ""
		})
		launch(11, func() string {
			tikTokRegion, tikTokErr = mihomocheck.CheckTikTok(client.Client)
			if tikTokErr != nil {
				return "TikTok: " + tikTokErr.Error()
			}
			return ""
		})
		launch(14, func() string {
			museStatus, museRegion, museErr = platform.CheckMuseAI(client.Client)
			if museErr != nil {
				return "Muse AI: " + museErr.Error()
			}
			return ""
		})
		launch(16, func() string {
			xStatus, xErr = mihomocheck.CheckX(client.Client)
			if xErr != nil {
				return "X: " + xErr.Error()
			}
			return ""
		})
	}
	if speedTest {
		if result.sharedServerSpeedMeasurement != nil && speedOrder >= 0 {
			if waitErr := result.sharedServerSpeedMeasurement.waitTurn(ctx, speedOrder); waitErr != nil {
				speedErr = waitErr
			} else {
				speedOrderResolved = true
				measurement := result.sharedServerSpeedMeasurement
				measurementOrder := speedOrder
				launchWithLimit(12, speedLimit, func() string {
					defer measurement.completeOrder(measurementOrder)
					var attempted bool
					speedMBps, speedErr, attempted = measurement.measure(ctx, client.Client.Transport, speedURLs, limits, nil)
					if speedErr != nil {
						return "下载测速: " + speedErr.Error()
					}
					if !attempted {
						return ""
					}
					return ""
				})
			}
		} else {
			launchWithLimit(12, speedLimit, func() string {
				var attempted bool
				speedMBps, _, speedErr = measureMihomoSpeedWithFallback(ctx, client.Client.Transport, speedURLs, limits.speedMaxBytes, limits.speedTimeout)
				attempted = true
				if speedErr != nil {
					return "下载测速: " + speedErr.Error()
				}
				if attempted {
					return ""
				}
				return ""
			})
		}
	}

	wg.Wait()
	if chatGPTCheck.TraceError != nil {
		result.Checks["chatgpt_trace"] = makeMihomoTargetCheck(false, "ChatGPT Trace 未通过", chatGPTCheck.TraceError)
	} else {
		result.Checks["chatgpt_trace"] = MihomoTargetCheck{Status: "available", Value: "ChatGPT Trace 可访问"}
	}
	if task.proxyIP != "" && !task.proxyIPOverride {
		if proxyIPTraceErr != nil {
			result.Checks["proxyip_trace"] = makeMihomoTargetCheck(false, "ProxyIP 辅助 Trace 未通过", proxyIPTraceErr)
		} else {
			result.Checks["proxyip_trace"] = MihomoTargetCheck{Status: "available", Value: "www.cloudflare.com Trace 可访问", Detail: "loc=" + proxyIPTraceLocation + " · colo=" + proxyIPTraceColo}
			if result.CFExitIP == "" {
				result.CFExitIP = proxyIPTraceExitIP
			}
			if result.CFLocation == "" {
				result.CFLocation = proxyIPTraceLocation
			}
			if result.CFColo == "" {
				result.CFColo = proxyIPTraceColo
			}
		}
	}
	if nonCFExitIP != "" {
		result.NonCFExitIP = nonCFExitIP
		applyMihomoNonCFExitCloudflareClassification(&result)
		result.NonCFExitProbeSource = nonCFExitIPProbeSource
		if probe := result.sharedNonCFExitIPMeasurement.probeMetadata(); sameMihomoIP(nonCFExitIP, probe.IP) {
			if result.NonCFExitCountry == "" {
				result.NonCFExitCountry = probe.Country
			}
			if result.NonCFExitCountryCode == "" {
				result.NonCFExitCountryCode = probe.CountryCode
			}
			if result.NonCFExitASN == "" {
				result.NonCFExitASN = probe.ASN
			}
			if result.NonCFExitOrg == "" {
				result.NonCFExitOrg = probe.Org
			}
		}
		result.Checks["non_cf_exit_ip"] = MihomoTargetCheck{Status: "available", Value: "非 Cloudflare 出口 IP 已获取", Detail: strings.TrimSpace(nonCFExitIPProbeSource + " · " + nonCFExitIP)}
	} else if nonCFExitIPErr != nil {
		result.Checks["non_cf_exit_ip"] = MihomoTargetCheck{Status: "unknown", Value: "非 Cloudflare 出口 IP 未获取", Detail: nonCFExitIPErr.Error()}
	} else {
		result.Checks["non_cf_exit_ip"] = MihomoTargetCheck{Status: "not_tested", Value: "非 Cloudflare 出口 IP 未检测"}
	}
	// A passed liveness gate plus an enabled speed-test option means a speed
	// check was attempted. Record that state explicitly, including failures;
	// nodes failing the Google 204 / ProxyIP Trace gate have already returned
	// above and remain marked as not_tested.
	if speedTest && speedErr == nil && speedMBps <= 0 && ctx.Err() != nil {
		speedErr = ctx.Err()
	}
	applyMihomoSpeedResult(&result, speedTest, speedMBps, speedErr)
	if mediaCheck {
		// Google 政策页属于 YouTube/Gemini 共用的匿名地区信号，只在必要时请求。
		policyNeeded := youtubeStatus.NeedPolicyLookup || errors.Is(geminiErr, mihomocheck.ErrGeminiBotDetected) ||
			(!youtubeStatus.CNMarked && isMihomoRegionCode(youtubeStatus.Region) && isMihomoRegionCode(geminiStatus.Region) && !strings.EqualFold(youtubeStatus.Region, geminiStatus.Region))
		if policyNeeded {
			policyErr := runMihomoTarget(ctx, targetLimit, func() string {
				googleCountry, googleCountryErr = mihomocheck.GetGoogleCountry(client.Client)
				if googleCountryErr != nil {
					return "Google 政策地区: " + googleCountryErr.Error()
				}
				return ""
			})
			if policyErr != "" {
				targetErrors[5] = policyErr
			}
		}
	}
	result.ChatGPT = chatGPTOK
	result.ChatGPTSession = chatGPTSessionOK
	result.OpenAIAPI = openAIAPIOK
	result.Netflix, result.NetflixRegion, result.NetflixStatus = netflixOK, netflixRegion, netflixStatusCode
	result.TikTok = tikTokRegion
	result.Muse = museStatus
	result.X = xStatus.Accessible
	if googleCountry != "" {
		result.GoogleCountry = googleCountry
	}
	// Direct ChatGPT homepage access is a separate positive web signal. The
	// Cookie/iOS signals remain stricter region/client checks, and GPT+ still
	// requires both of them to pass.
	result.OpenAIWeb, result.OpenAIClient = mihomoOpenAIAvailability(openAICookiesOK, openAIClientOK, chatGPTOK)
	if mediaCheck {
		switch {
		case youtubeStatus.CNMarked:
			result.YouTube = "CNˣ"
		case youtubeStatus.Region == "CN":
			result.YouTube = "CN"
			if youtubeStatus.Unsupported {
				result.YouTube += "ˣ"
			}
		case youtubeStatus.Premium && isMihomoRegionCode(youtubeStatus.Region):
			result.YouTube = strings.ToUpper(youtubeStatus.Region)
		case youtubeStatus.Unsupported && isMihomoRegionCode(youtubeStatus.Region):
			result.YouTube = strings.ToUpper(youtubeStatus.Region) + "ˣ"
		case youtubeStatus.NeedPolicyLookup && youtubeStatus.Unsupported:
			result.YouTube = "ˣ"
		}
		if googleCountry != "" {
			result.GoogleCountry = googleCountry
			if youtubeStatus.NeedPolicyLookup && !youtubeStatus.CNMarked {
				result.YouTube = strings.ToUpper(googleCountry)
				if youtubeStatus.Unsupported {
					result.YouTube += "ˣ"
				}
				result.YouTubeFallback = true
			}
		}
		if errors.Is(geminiErr, mihomocheck.ErrGeminiBotDetected) && googleCountry != "" {
			geminiStatus = mihomocheck.CheckGeminiByCountry(googleCountry)
			geminiErr = nil
			result.GeminiFallback = true
		}
		result.Gemini = geminiStatus.Label()
		result.Disney, result.DisneyKnown = disneyStatus.Supported, disneyStatus.Determined
		result.DisneySoon, result.DisneyBanned = disneyStatus.Soon, disneyStatus.Banned
		result.DisneyRegion = disneyStatus.Region
		result.DisneyStage, result.DisneyReason = disneyStatus.Stage, disneyStatus.Reason
	}

	result.CFExitIP = mihomoFirstNonEmpty(chatGPTExitIP, cloudflareIP, result.CFExitIP)
	result.CFLocation = mihomoFirstNonEmpty(chatGPTLoc, cloudflareLocation, result.CFLocation)
	result.CFColo = mihomoFirstNonEmpty(chatGPTColo, result.CFColo)
	result.CFExitIPKnown, result.CFExitIPOfficial = cloudflareip.Check(result.CFExitIP)
	if task.skipCloudflareCheck && task.proxyIPOverride {
		result.Cloudflare = true
		result.CloudflareChecked = true
		result.CloudflareStatusCode = http.StatusOK
		result.Checks["cloudflare"] = MihomoTargetCheck{Status: "available", Value: "ChatGPT Cloudflare Trace 可达", Detail: "ProxyIP 注入后已通过 loc 测活"}
	} else if task.skipCloudflareCheck {
		result.Cloudflare = false
		result.CloudflareChecked = false
		result.CloudflareStatusCode = 0
		result.Checks["cloudflare"] = MihomoTargetCheck{Status: "not_tested", Value: "未单独检测 CDN"}
	} else {
		result.Cloudflare = cloudflareOK
		result.CloudflareChecked = cloudflareReceived
		result.CloudflareStatusCode = cloudflareStatus
		if net.ParseIP(chatGPTExitIP) != nil {
			result.Cloudflare = true
			result.CloudflareChecked = true
			if !cloudflareOK {
				result.CloudflareStatusCode = http.StatusOK
			}
			result.Checks["cloudflare"] = MihomoTargetCheck{Status: "available", Value: "ChatGPT Cloudflare Trace 返回有效出口 IP"}
		} else if cloudflareOK {
			value := "Cloudflare CDN 可访问"
			if cloudflareStatus == http.StatusNoContent {
				value = "Cloudflare generate_204 返回 HTTP 204"
			}
			result.Checks["cloudflare"] = MihomoTargetCheck{Status: "available", Value: value}
		} else if cloudflareReceived {
			result.Checks["cloudflare"] = makeMihomoTargetCheck(false, "Cloudflare 有 HTTP 响应，但 CDN / Trace 检查未通过", cloudflareErr)
		} else {
			result.Checks["cloudflare"] = MihomoTargetCheck{Status: "not_tested", Value: "未收到 Cloudflare HTTP 响应", Detail: cloudflareErrString(cloudflareErr)}
		}
	}
	for index, targetErr := range targetErrors {
		if task.skipCloudflareCheck && index == 13 {
			continue
		}
		// The original-node ProxyIP trace is supplementary diagnostics only.
		// Its failure must never change the Google 204 liveness result or
		// contaminate the node's general error summary.
		if index == 15 && task.proxyIP != "" && !task.proxyIPOverride {
			continue
		}
		if targetErr == "" {
			continue
		}
		if index == 13 && result.Cloudflare {
			targetErr = "Cloudflare 204 / 备用 Trace 预检未通过，但 ChatGPT Cloudflare Trace 已通过：" + strings.TrimPrefix(targetErr, "Cloudflare CDN: ")
		}
		result.Error = appendError(result.Error, targetErr)
	}
	if ctx.Err() != nil {
		result.Error = appendError(result.Error, ctx.Err().Error())
		return result
	}

	result.Checks["chatgpt"] = makeMihomoTargetCheck(result.ChatGPT, "ChatGPT 首页 HTTP 可访问（不代表地区解锁或已登录）", chatGPTErr)
	result.Checks["chatgpt_session"] = makeMihomoTargetCheck(result.ChatGPTSession, "已检测到登录态", sessionErr)
	if !result.ChatGPTSession && sessionErr == nil {
		result.Checks["chatgpt_session"] = MihomoTargetCheck{Status: "not_logged_in", Value: "未登录或无会话 Cookie"}
	}
	if cookieErr != nil {
		result.Checks["openai_cookies"] = makeMihomoTargetCheck(false, "", cookieErr)
	} else if openAICookiesOK {
		result.Checks["openai_cookies"] = MihomoTargetCheck{Status: "available", Value: "cookie_requirements 未标记 unsupported_country"}
	} else {
		result.Checks["openai_cookies"] = MihomoTargetCheck{Status: "restricted", Value: "cookie_requirements 标记 unsupported_country"}
	}
	if clientErr != nil {
		result.Checks["openai_ios"] = makeMihomoTargetCheck(false, "", clientErr)
	} else if openAIClientOK {
		result.Checks["openai_ios"] = MihomoTargetCheck{Status: "available", Value: "客户端地区信号未发现地区 / VPN 限制标记"}
	} else {
		result.Checks["openai_ios"] = MihomoTargetCheck{Status: "restricted", Value: "客户端地区信号发现 unsupported_country / vpn 标记"}
	}
	if openAICookiesOK || openAIClientOK {
		result.Checks["openai_web"] = MihomoTargetCheck{Status: "available", Value: "Web 检测通过（Cookie / 客户端地区信号至少一项通过）"}
	} else if chatGPTOK {
		result.Checks["openai_web"] = MihomoTargetCheck{Status: "partial", Value: "ChatGPT 首页可访问；地区 / 客户端信号未确认"}
	} else if cookieErr != nil || clientErr != nil {
		checkErr := cookieErr
		if checkErr == nil {
			checkErr = clientErr
		}
		result.Checks["openai_web"] = makeMihomoTargetCheck(false, "", checkErr)
	} else {
		result.Checks["openai_web"] = MihomoTargetCheck{Status: "restricted", Value: "Cookie 与客户端地区信号均标记地区 / VPN 不支持"}
	}
	if result.OpenAIClient {
		result.Checks["openai_client"] = MihomoTargetCheck{Status: "available", Value: "客户端检测通过（Cookie 与客户端地区信号均通过）"}
	} else if result.OpenAIWeb {
		result.Checks["openai_client"] = MihomoTargetCheck{Status: "partial", Value: "仅部分地区检测通过；客户端可用性未确认"}
	} else {
		result.Checks["openai_client"] = MihomoTargetCheck{Status: "restricted", Value: "客户端地区检测未通过"}
	}
	if result.OpenAIAPI {
		result.Checks["openai_api"] = MihomoTargetCheck{Status: "reachable", Value: "API 服务端有响应（未验证 API Key）"}
	} else {
		result.Checks["openai_api"] = makeMihomoTargetCheck(false, "", apiErr)
	}

	// Temporary ChatGPT-only diagnostics: expose each independent signal and
	// the final tag decision without recording cookies, tokens or response bodies.
	chatGPTOutcome := "未通过"
	if result.OpenAIClient {
		chatGPTOutcome = "GPT+"
	} else if result.OpenAIWeb {
		chatGPTOutcome = "GPT"
	}
	chatGPTTraceDetail := mihomoChatGPTTraceDiagnostic(chatGPTCheck.TraceDiagnostic, chatGPTCheck.TraceError)
	chatGPTLog := fmt.Sprintf(
		"[ChatGPT 诊断] %s | 判定=%s | 首页=%s（%s） | Trace=%s | Cookie=%s（%s） | iOS=%s（%s） | 会话=%s（%s） | API=%s（%s）",
		result.Name, chatGPTOutcome,
		mihomoBoolLabel(chatGPTOK), mihomoDiagnosticBrief(chatGPTCheck.HomepageDetail, chatGPTCheck.Error),
		chatGPTTraceDetail,
		mihomoBoolLabel(openAICookiesOK), mihomoDiagnosticBrief(cookieDetail, cookieErr),
		mihomoBoolLabel(openAIClientOK), mihomoDiagnosticBrief(clientDetail, clientErr),
		mihomoBoolLabel(chatGPTSessionOK), mihomoDiagnosticBrief(sessionDetail, sessionErr),
		mihomoBoolLabel(openAIAPIOK), mihomoDiagnosticBrief(apiDetail, apiErr),
	)
	if emitLog != nil {
		emitLog("info", chatGPTLog)
		emitLog("info", fmt.Sprintf(
			"[ChatGPT 判定] %s | GPT=%t（Cookie=%t || iOS=%t || 首页=%t） | GPT+=%t（Cookie=%t && iOS=%t） | TLS回退：%s",
			result.Name, result.OpenAIWeb, openAICookiesOK, openAIClientOK, chatGPTOK,
			result.OpenAIClient, openAICookiesOK, openAIClientOK, client.ChatGPTTLSFallbackSummary(),
		))
	}
	if task.proxyIPOverride {
		if result.Google {
			result.Checks["google"] = MihomoTargetCheck{Status: "available", Value: "Google 204 测活通过", Detail: "ProxyIP Trace 与节点 Server 出口分别验证通过"}
		} else {
			result.Checks["google"] = MihomoTargetCheck{Status: "not_tested", Value: "Google 204 未验证"}
		}
	} else {
		result.Google = true
		result.Checks["google"] = MihomoTargetCheck{Status: "available", Value: "节点测活通过"}
	}
	if mediaCheck {
		if result.GoogleCountry != "" {
			result.Checks["google_country"] = MihomoTargetCheck{Status: "available", Value: result.GoogleCountry}
		} else if googleCountryErr != nil {
			result.Checks["google_country"] = makeMihomoTargetCheck(false, "未取得地区", googleCountryErr)
		} else {
			result.Checks["google_country"] = MihomoTargetCheck{Status: "not_tested", Value: "未查询（无需地区兜底）"}
		}
		switch {
		case youtubeErr != nil:
			result.Checks["youtube"] = makeMihomoTargetCheck(false, "待确认", youtubeErr)
		case youtubeStatus.CNMarked:
			result.Checks["youtube"] = MihomoTargetCheck{Status: "restricted", Value: "CN · 不支持"}
		case result.YouTube == "CN":
			result.Checks["youtube"] = MihomoTargetCheck{Status: "partial", Value: "CN · 地区标记"}
		case result.YouTubeFallback && result.YouTube != "":
			value := strings.TrimSuffix(result.YouTube, "ˣ") + " · 地区兜底"
			if strings.HasSuffix(result.YouTube, "ˣ") {
				value += " · Premium 不支持"
			}
			result.Checks["youtube"] = MihomoTargetCheck{Status: "partial", Value: value, Detail: "YouTube 页面地区 / Premium 信号不足，使用匿名 Google 政策页确认地区"}
		case strings.HasSuffix(result.YouTube, "ˣ"):
			result.Checks["youtube"] = MihomoTargetCheck{Status: "available", Value: strings.TrimSuffix(result.YouTube, "ˣ") + " · Premium 不支持"}
		case result.YouTube != "":
			result.Checks["youtube"] = MihomoTargetCheck{Status: "available", Value: result.YouTube + " · Premium 可用"}
		default:
			result.Checks["youtube"] = MihomoTargetCheck{Status: "unknown", Value: "未确认"}
		}
		if netflixErr != nil {
			result.Checks["netflix"] = makeMihomoTargetCheck(false, "", netflixErr)
		} else if result.Netflix {
			value := "标题可访问"
			if result.NetflixRegion != "" {
				value = result.NetflixRegion + " · 标题可访问"
			}
			result.Checks["netflix"] = MihomoTargetCheck{Status: "available", Value: value, Detail: "LEGO Ninjago 标题页验证通过"}
		} else {
			result.Checks["netflix"] = MihomoTargetCheck{Status: "restricted", Value: "标题不可访问", Detail: fmt.Sprintf("Netflix 返回地区不可用提示（HTTP %d）", result.NetflixStatus)}
		}
		if disneyErr != nil {
			result.Checks["disney"] = makeMihomoTargetCheck(false, "", disneyErr)
		} else if result.DisneyKnown && result.Disney {
			result.Checks["disney"] = MihomoTargetCheck{Status: "available", Value: "地区支持", Detail: fmt.Sprintf("%s · %s", result.DisneyStage, result.DisneyReason)}
		} else if result.DisneyBanned {
			result.Checks["disney"] = MihomoTargetCheck{Status: "restricted", Value: "IP 被拒绝", Detail: fmt.Sprintf("%s · %s", result.DisneyStage, result.DisneyReason)}
		} else if result.DisneySoon {
			result.Checks["disney"] = MihomoTargetCheck{Status: "restricted", Value: "即将开放", Detail: fmt.Sprintf("%s · %s", result.DisneyStage, result.DisneyReason)}
		} else if result.DisneyKnown {
			result.Checks["disney"] = MihomoTargetCheck{Status: "restricted", Value: "地区不支持", Detail: fmt.Sprintf("%s · %s", result.DisneyStage, result.DisneyReason)}
		} else {
			result.Checks["disney"] = MihomoTargetCheck{Status: "unknown", Value: "无法判定", Detail: result.DisneyReason}
		}
		if geminiErr != nil {
			result.Checks["gemini"] = makeMihomoTargetCheck(false, "", geminiErr)
		} else if geminiStatus.Region == "" {
			result.Checks["gemini"] = MihomoTargetCheck{Status: "unknown", Value: geminiStatus.Label()}
		} else if result.GeminiFallback {
			result.Checks["gemini"] = MihomoTargetCheck{Status: "partial", Value: result.Gemini, Detail: "Gemini 页面触发验证，使用匿名 Google 政策地区确认出口地区"}
		} else {
			switch geminiStatus.Access {
			case mihomocheck.GeminiAccessBlocked:
				result.Checks["gemini"] = MihomoTargetCheck{Status: "restricted", Value: result.Gemini}
			case mihomocheck.GeminiAccessSuspect:
				result.Checks["gemini"] = MihomoTargetCheck{Status: "suspect", Value: result.Gemini}
			default:
				if geminiStatus.Region == "" {
					result.Checks["gemini"] = MihomoTargetCheck{Status: "unknown", Value: "Gemini 页面未提供 viewer session 地区标记，无法判定"}
				} else {
					result.Checks["gemini"] = MihomoTargetCheck{Status: "available", Value: result.Gemini}
				}
			}
		}
		if tikTokErr != nil {
			result.Checks["tiktok"] = makeMihomoTargetCheck(false, "", tikTokErr)
		} else if result.TikTok != "" {
			result.Checks["tiktok"] = MihomoTargetCheck{Status: "available", Value: "页面返回 region = " + result.TikTok}
		} else {
			result.Checks["tiktok"] = MihomoTargetCheck{Status: "unknown", Value: "TikTok 未返回 region 国家码，无法判定"}
		}
		switch museStatus {
		case "Yes":
			value := "Muse AI 可访问"
			if museRegion != "" {
				value += " · " + museRegion
			}
			result.Checks["muse"] = MihomoTargetCheck{Status: "available", Value: value, Detail: "HTTP 页面可访问；浏览器 AYM 验证未模拟"}
		case "No":
			result.Checks["muse"] = MihomoTargetCheck{Status: "restricted", Value: "Muse AI 地区不可用"}
		case "Risky":
			result.Checks["muse"] = MihomoTargetCheck{Status: "suspect", Value: "Muse AI 触发验证或反机器人页面"}
		default:
			if museErr != nil {
				result.Checks["muse"] = makeMihomoTargetCheck(false, "Muse AI 待确认", museErr)
			} else {
				result.Checks["muse"] = MihomoTargetCheck{Status: "unknown", Value: "Muse AI 未能判定"}
			}
		}
		switch {
		case xErr != nil:
			result.Checks["x"] = makeMihomoTargetCheck(false, "X 待确认", xErr)
		case xStatus.Accessible:
			result.Checks["x"] = MihomoTargetCheck{Status: "available", Value: "X 首页可访问", Detail: "X Web 应用页面特征验证通过"}
		case xStatus.IPv6Unsupported:
			result.Checks["x"] = MihomoTargetCheck{Status: "unavailable", Value: "IPv6 出口暂不支持", Detail: "X 首页只返回纯文本 IPv6，没有返回 X Web 应用页面；该出口当前无法正常访问 X"}
		default:
			result.Checks["x"] = MihomoTargetCheck{Status: "unknown", Value: "X 首页未确认", Detail: "未取得可识别的 X Web 页面；不据此判断为地区封锁"}
		}
	} else {
		for _, key := range []string{"google_country", "youtube", "netflix", "disney", "gemini", "tiktok", "muse", "x"} {
			result.Checks[key] = MihomoTargetCheck{Status: "not_tested", Value: "未检测", Detail: "已关闭媒体平台检测"}
		}
	}

	// Service-region restrictions do not change the already-passed liveness gate.
	result.Success = result.TransportStatus == "connected"
	return result
}

type mihomoServerProbe struct {
	client    *mihomocheck.Client
	mapping   map[string]any
	candidate string
	latency   int64
}

// findFastestProxyIPServer tries sibling Server addresses after ProxyIP Trace
// has proved the Cloudflare leg. Only Google-204-passing servers are eligible.
func findFastestProxyIPServer(ctx context.Context, injectedMapping map[string]any, candidates []string, dialTimeout time.Duration) (*mihomocheck.Client, map[string]any, string, int64, error) {
	if len(candidates) == 0 {
		return nil, nil, "", 0, errors.New("同组没有其他 Server 候选")
	}
	candidates = candidates[:min(len(candidates), 12)]
	results := make(chan mihomoServerProbe, len(candidates))
	var wg sync.WaitGroup
	workers := min(4, len(candidates))
	jobs := make(chan string)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for candidate := range jobs {
				if ctx.Err() != nil {
					continue
				}
				host, port, hasPort, parseErr := edgetunnel.ParseServerCandidate(candidate)
				if parseErr != nil {
					continue
				}
				mapping := cloneMihomoMapping(injectedMapping)
				mapping["server"] = host
				if hasPort {
					portNumber, _ := strconv.Atoi(port)
					mapping["port"] = portNumber
				}
				probeClient, createErr := mihomocheck.CreateClientWithDialTimeout(ctx, mapping, dialTimeout)
				if createErr != nil || probeClient == nil || probeClient.Client == nil {
					if probeClient != nil {
						probeClient.Close()
					}
					continue
				}
				latency, checkErr := mihomocheck.CheckGoogleGenerate204WithLatency(ctx, probeClient.Client)
				if checkErr != nil {
					probeClient.Close()
					continue
				}
				results <- mihomoServerProbe{client: probeClient, mapping: mapping, candidate: candidate, latency: latency.Milliseconds()}
			}
		}()
	}
sendCandidates:
	for _, candidate := range candidates {
		select {
		case jobs <- candidate:
		case <-ctx.Done():
			break sendCandidates
		}
	}
	close(jobs)
	wg.Wait()
	close(results)
	var best *mihomoServerProbe
	for probe := range results {
		if best == nil || probe.latency < best.latency {
			if best != nil {
				best.client.Close()
			}
			copy := probe
			best = &copy
		} else {
			probe.client.Close()
		}
	}
	if best == nil {
		if ctx.Err() != nil {
			return nil, nil, "", 0, ctx.Err()
		}
		return nil, nil, "", 0, errors.New("同组其他 Server 均未通过 Google 204")
	}
	return best.client, best.mapping, best.candidate, best.latency, nil
}

func isMihomoRegionCode(region string) bool {
	region = strings.TrimSpace(region)
	return len(region) == 2 && region[0] >= 'A' && region[0] <= 'Z' && region[1] >= 'A' && region[1] <= 'Z'
}

func cloudflareErrString(err error) string {
	if err == nil {
		return ""
	}
	return "Cloudflare Trace: " + err.Error()
}

func mihomoLogStatusWithDetail(check MihomoTargetCheck) string {
	value := mihomoLogStatus(check)
	if check.Detail == "" {
		return value
	}
	detail := strings.Join(strings.Fields(check.Detail), " ")
	if len(detail) > 160 {
		detail = detail[:157] + "..."
	}
	return value + "（" + detail + "）"
}

func filterMihomoSummaryResultsForDisplay(mode string, results []MihomoResult) []MihomoResult {
	if mode != "proxyip" {
		return results
	}
	filtered := results[:0]
	for _, result := range results {
		if result.Baseline {
			continue
		}
		filtered = append(filtered, result)
	}
	return filtered
}

func compareProxyIPExitIPs(results []MihomoResult) {
	baseline := make(map[string]string)
	for _, result := range results {
		if result.Baseline && result.SourceID != "" && net.ParseIP(result.CFExitIP) != nil {
			baseline[result.SourceID] = net.ParseIP(result.CFExitIP).String()
		}
	}
	for i := range results {
		if results[i].Baseline || results[i].SourceID == "" {
			continue
		}
		baseIP := baseline[results[i].SourceID]
		candidateIP := net.ParseIP(results[i].CFExitIP)
		if baseIP == "" || candidateIP == nil {
			results[i].ProxyIPExitComparison = "unknown"
		} else if baseIP == candidateIP.String() {
			results[i].ProxyIPExitComparison = "same"
		} else {
			results[i].ProxyIPExitComparison = "changed"
		}
	}
}

func mihomoOpenAITagLabel(result MihomoResult) string {
	if result.OpenAIClient {
		return "OpenAI=GPT⁺"
	}
	if result.OpenAIWeb {
		return "OpenAI=GPT"
	}
	if result.Checks["openai_web"].Status == "not_tested" {
		return "OpenAI=未检测"
	}
	return "OpenAI=未通过"
}

// mihomoOpenAIAvailability treats a positively verified ChatGPT homepage as a
// web-access signal, while retaining the stricter two-signal requirement for
// the full client-ready GPT+ status.
func mihomoOpenAIAvailability(cookiesOK, clientOK, chatGPTHomeOK bool) (webOK, clientReady bool) {
	return cookiesOK || clientOK || chatGPTHomeOK, cookiesOK && clientOK
}

func mihomoChatGPTTraceDiagnostic(diagnostic *mihomocheck.HTTPProbeDiagnostic, err error) string {
	parts := make([]string, 0, 5)
	if diagnostic != nil {
		snapshot := diagnostic.Snapshot()
		if snapshot.DialTarget != "" {
			dial := "拨号=" + snapshot.DialTarget + " " + snapshot.DialDuration.Round(time.Millisecond).String()
			if snapshot.DialError != "" {
				dial += "失败"
			} else {
				dial += "成功"
			}
			parts = append(parts, dial)
		}
		if snapshot.TLSStarted || snapshot.TLSError != "" {
			tls := "TLS=" + snapshot.TLSVersion
			if snapshot.TLSServerName != "" {
				tls += "/SNI=" + snapshot.TLSServerName
			}
			if snapshot.ALPN != "" {
				tls += "/ALPN=" + snapshot.ALPN
			}
			if snapshot.TLSError != "" {
				tls += "/失败=" + snapshot.TLSError
			}
			parts = append(parts, tls)
		}
		if snapshot.HTTPStatus > 0 {
			parts = append(parts, fmt.Sprintf("HTTP=%d %s", snapshot.HTTPStatus, snapshot.HTTPProtocol))
		}
	}
	if err != nil {
		parts = append(parts, "错误="+err.Error())
	}
	if len(parts) == 0 {
		return "无诊断数据"
	}
	return mihomoDiagnosticBrief(strings.Join(parts, "；"), nil)
}

func mihomoBoolLabel(ok bool) string {
	if ok {
		return "通过"
	}
	return "未通过"
}

func mihomoDiagnosticBrief(detail string, err error) string {
	value := strings.TrimSpace(detail)
	if err != nil {
		if value == "" {
			value = err.Error()
		} else {
			value += "；" + err.Error()
		}
	}
	value = strings.Join(strings.Fields(value), " ")
	if value == "" {
		return "无详细信息"
	}
	runes := []rune(value)
	if len(runes) > 460 {
		value = string(runes[:457]) + "..."
	}
	return value
}

func mihomoLogStatus(check MihomoTargetCheck) string {
	if check.Value != "" {
		return check.Value
	}
	if check.Status != "" {
		return check.Status
	}
	return "未检测"
}

func makeMihomoTargetCheck(ok bool, value string, err error) MihomoTargetCheck {
	if ok {
		return MihomoTargetCheck{Status: "available", Value: value}
	}
	if err == nil {
		return MihomoTargetCheck{Status: "unavailable", Value: "目标未通过检测"}
	}
	message := strings.ToLower(err.Error())
	status := "error"
	switch {
	case isMihomoTransportFailure(err):
		status = "transport_error"
	case strings.Contains(message, "challenge"), strings.Contains(message, "captcha"), strings.Contains(message, "人机验证"), strings.Contains(message, "http 429"):
		status = "challenge"
	case strings.Contains(message, "forbidden-location"), strings.Contains(message, "unsupported_country"),
		strings.Contains(message, "地区不支持"), strings.Contains(message, "地区或网络限制"):
		// A bare HTTP 403/451 is not a reliable regional verdict. Platform
		// checkers must explicitly identify a region marker before we label it restricted.
		status = "restricted"
	}
	return MihomoTargetCheck{Status: status, Value: mihomoStatusLabel(status), Detail: err.Error()}
}

func mihomoStatusLabel(status string) string {
	switch status {
	case "transport_error":
		return "代理连接失败"
	case "challenge":
		return "触发人机验证"
	case "restricted":
		return "地区或网络受限"
	case "error":
		return "检测异常"
	default:
		return "未通过检测"
	}
}

func isMihomoProxyHandshakeFailure(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "failed to dial websocket") ||
		strings.Contains(message, "websocket: bad handshake") ||
		strings.Contains(message, "websocket handshake") ||
		(strings.Contains(message, "unexpected status: 502") && strings.Contains(message, "websocket"))
}

func isMihomoTransportFailure(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "unexpected status: 502") && strings.Contains(message, "websocket") {
		return true
	}
	for _, marker := range []string{
		"failed to dial websocket", "websocket: bad handshake", "websocket handshake",
		"failed to dial", "connection refused", "connection reset", "network is unreachable",
		"no such host", "i/o timeout", "context deadline exceeded", "context canceled", "tls handshake timeout",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func formatMihomoTransportError(err error) string {
	if err == nil {
		return "代理连接未建立；目标服务未检测"
	}
	message := err.Error()
	lower := strings.ToLower(message)
	if strings.Contains(lower, "502") && strings.Contains(lower, "websocket") {
		return "代理 WebSocket 握手失败：上游返回 HTTP 502；已跳过其他目标检测"
	}
	if len(message) > 180 {
		message = message[:180] + "…"
	}
	return "代理连接未建立：" + message + "；已跳过其他目标检测"
}

func applyMihomoSpeedResult(result *MihomoResult, enabled bool, speedMBps float64, err error) {
	if result.Checks == nil {
		result.Checks = make(map[string]MihomoTargetCheck)
	}
	if !enabled {
		result.SpeedTested = false
		result.SpeedMBps = 0
		result.Checks["speed"] = MihomoTargetCheck{Status: "not_tested", Value: "未测速", Detail: "已关闭下载测速"}
		return
	}
	result.SpeedTested = true
	if err != nil {
		result.SpeedMBps = 0
		value := "下载测速失败"
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			value = "下载测速已取消或超时"
		}
		result.Checks["speed"] = MihomoTargetCheck{Status: "failed", Value: value, Detail: err.Error()}
		return
	}
	if speedMBps <= 0 {
		result.SpeedMBps = 0
		result.Checks["speed"] = MihomoTargetCheck{Status: "failed", Value: "下载测速失败", Detail: "测速请求未返回有效下载数据"}
		return
	}
	result.SpeedMBps = speedMBps
	result.Checks["speed"] = MihomoTargetCheck{
		Status: "available",
		Value:  fmt.Sprintf("%.2f MB/s", speedMBps),
	}
}

func runMihomoTarget(ctx context.Context, limit chan struct{}, check func() string) string {
	var lastError string
	for attempt := range 3 {
		select {
		case limit <- struct{}{}:
			if ctx.Err() != nil {
				<-limit
				return ""
			}
			lastError = check()
			<-limit
		case <-ctx.Done():
			return ""
		}
		if lastError == "" || !isMihomoTransportFailure(errors.New(lastError)) || attempt == 2 {
			return lastError
		}
		delay := time.Duration(200*(attempt+1)+rand.IntN(150)) * time.Millisecond
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ""
		case <-timer.C:
		}
	}
	return lastError
}

func appendError(current, next string) string {
	if next == "" {
		return current
	}
	if current == "" {
		return next
	}
	return current + "; " + next
}

func mihomoFirstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

// compactMihomoError keeps the common failure class readable in scan logs;
// the full error remains available in the per-check result details.
func compactMihomoError(message string) string {
	message = strings.TrimSpace(message)
	lower := strings.ToLower(message)
	switch {
	case strings.Contains(lower, "x509: certificate is valid for"):
		return "TLS 证书域名不匹配"
	case strings.Contains(lower, "certificate signed by unknown authority"):
		return "TLS 证书不受信任"
	case strings.Contains(lower, "tls handshake timeout"), strings.Contains(lower, "handshake timeout"):
		return "TLS 握手超时"
	case strings.Contains(lower, "context deadline exceeded"), strings.Contains(lower, "i/o timeout"):
		return "请求超时"
	case strings.Contains(lower, "connection refused"):
		return "目标拒绝连接"
	case strings.Contains(lower, "no such host"), strings.Contains(lower, "dns") && strings.Contains(lower, "resolve"):
		return "域名解析失败"
	case strings.Contains(lower, "proxy authentication required"):
		return "代理认证失败"
	}
	const maxLogError = 180
	if len([]rune(message)) > maxLogError {
		runes := []rune(message)
		message = string(runes[:maxLogError]) + "…"
	}
	return message
}

func mihomoMapString(mapping map[string]any, key string) string {
	value, ok := mapping[key]
	if !ok || value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

func speedSourceHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return strings.TrimSpace(raw)
	}
	return strings.ToLower(u.Hostname())
}

// Historical results from the supplied project's 20 CSV rounds. These are
// confidence hints from one environment, not global availability guarantees.
// Prefer the consistently successful cross-provider sources for the first
// attempt; keep lower-ranked sources as deterministic fallbacks.
type mihomoSpeedTestSourceHistory struct {
	url       string
	successes int
	attempts  int
}

var mihomoSpeedTestSourceHistoryList = []mihomoSpeedTestSourceHistory{
	{"https://sgp.download.datapacket.com/1000mb.bin", 20, 20},
	{"https://dl.google.com/chrome/install/ChromeStandaloneSetup64.exe", 19, 20},
	{"https://updates.cdn-apple.com/2025FallFCS/fullrestores/089-12066/4F86CB11-E6FA-47CB-96A8-527A4CBD9273/iPhone18,3_26.1_23B85_Restore.ipsw", 19, 20},
	{"https://ash.download.datapacket.com/1000mb.bin", 18, 20},
	{"https://builds.coreos.fedoraproject.org/prod/streams/stable/builds/43.20251024.3.0/x86_64/fedora-coreos-43.20251024.3.0-live-iso.x86_64.iso", 18, 20},
	{"https://nodejs.org/dist/v22.13.1/node-v22.13.1-x64.msi", 17, 20},
	{"https://cachefly.cachefly.net/300mb.test", 15, 18},
	{"https://artifacts.elastic.co/downloads/elasticsearch/elasticsearch-8.15.0-linux-x86_64.tar.gz", 16, 20},
	{"https://awscli.amazonaws.com/AWSCLIV2.msi", 15, 20},
}

var mihomoRandomSpeedTestURLs = func() []string {
	urls := make([]string, 0, len(mihomoSpeedTestSourceHistoryList))
	for _, source := range mihomoSpeedTestSourceHistoryList {
		urls = append(urls, source.url)
	}
	return urls
}()

const mihomoMaxSpeedSourceAttempts = 3

// Reliability weights are based on success rates from the supplied 20-round
// benchmark. Sampling is weighted without replacement: dependable sources are
// more likely to be tried first, while every accepted source can still appear
// in the fallback positions over repeated scans.
func mihomoSpeedSourceWeight(source mihomoSpeedTestSourceHistory) int {
	if source.attempts <= 0 || source.successes <= 0 {
		return 1
	}
	ratePermille := source.successes * 1000 / source.attempts
	return ratePermille * ratePermille
}

// Randomize once per scan, not once per node. The weighted order is shared by
// all Server groups; each group can then prefer a source that already worked
// for one of its earlier samples.
func shuffledMihomoSpeedTestURLs() []string {
	remaining := append([]mihomoSpeedTestSourceHistory(nil), mihomoSpeedTestSourceHistoryList...)
	urls := make([]string, 0, len(remaining))
	for len(remaining) > 0 {
		totalWeight := 0
		for _, source := range remaining {
			totalWeight += mihomoSpeedSourceWeight(source)
		}
		ticket := rand.IntN(totalWeight)
		selected := 0
		for i, source := range remaining {
			weight := mihomoSpeedSourceWeight(source)
			if ticket < weight {
				selected = i
				break
			}
			ticket -= weight
		}
		urls = append(urls, remaining[selected].url)
		remaining = append(remaining[:selected], remaining[selected+1:]...)
	}
	return urls
}

func buildMihomoSpeedTestURLs(raw string, enabled bool) ([]string, bool) {
	primary, replacedLegacy := configureMihomoOrdinarySpeedURL(raw, enabled)
	if primary == "" {
		return nil, replacedLegacy
	}
	fallbacks := shuffledMihomoSpeedTestURLs()
	if primary == "random" {
		return fallbacks, replacedLegacy
	}
	urls := []string{primary}
	for _, fallback := range fallbacks {
		if !strings.EqualFold(strings.TrimSpace(fallback), strings.TrimSpace(primary)) {
			urls = append(urls, fallback)
		}
	}
	return urls, replacedLegacy
}

func prioritizeMihomoSpeedTestURLs(speedURLs []string, preferredURL string) []string {
	preferredURL = strings.TrimSpace(preferredURL)
	if preferredURL == "" || len(speedURLs) < 2 || strings.TrimSpace(speedURLs[0]) == preferredURL {
		return speedURLs
	}
	for i, candidate := range speedURLs {
		if strings.TrimSpace(candidate) != preferredURL {
			continue
		}
		ordered := make([]string, 0, len(speedURLs))
		ordered = append(ordered, speedURLs[i])
		ordered = append(ordered, speedURLs[:i]...)
		ordered = append(ordered, speedURLs[i+1:]...)
		return ordered
	}
	return speedURLs
}

func measureMihomoSpeedWithFallback(ctx context.Context, transport http.RoundTripper, speedURLs []string, maxBytes int64, timeout time.Duration) (speedMBps float64, usedURL string, err error) {
	if len(speedURLs) == 0 {
		return 0, "", errors.New("测速库没有可用地址")
	}
	limit := min(mihomoMaxSpeedSourceAttempts, len(speedURLs))
	failures := make([]string, 0, limit)
	for _, speedURL := range speedURLs[:limit] {
		if ctx != nil && ctx.Err() != nil {
			return 0, "", ctx.Err()
		}
		speed, measureErr := measureMihomoSpeed(ctx, transport, speedURL, maxBytes, timeout)
		if measureErr == nil && speed > 0 {
			return speed, speedURL, nil
		}
		if measureErr == nil {
			measureErr = errors.New("测速未返回有效下载数据")
		}
		failures = append(failures, fmt.Sprintf("%s：%v", speedURL, measureErr))
	}
	return 0, "", fmt.Errorf("已尝试 %d 个测速源，均失败：%s", limit, strings.Join(failures, "；"))
}

func mihomoTaskSpeedTestEnabled(mode string, options ScanOptions, task mihomoTask) bool {
	if !options.MihomoSpeedTest {
		return false
	}
	if mode == "proxyip" {
		// The original Server baseline and liveness-passing ProxyIP routes share
		// a Server measurement group. Up to three distinct task transports sample it.
		return task.baseline || strings.TrimSpace(task.proxyIP) != ""
	}
	// Original and Server-replacement modes sample each distinct Server route.
	return true
}

func mihomoTaskProxyIP(rawURI string, mapping map[string]any) string {
	if proxyIP := strings.TrimSpace(edgetunnel.ExtractProxyIP(rawURI)); proxyIP != "" {
		return proxyIP
	}
	// YAML input may not retain its source URI. Re-serialize the mapping so the
	// same Path / gRPC Service ProxyIP marker can still be recovered.
	return strings.TrimSpace(edgetunnel.ExtractProxyIP(mihomoShareURI(mapping)))
}

func mihomoSpeedIdentityPrefix(task mihomoTask) string {
	sourceGroup, sourceNode := "default", strings.TrimSpace(task.sourceID)
	if index := strings.IndexByte(sourceNode, ':'); index >= 0 {
		sourceGroup, sourceNode = sourceNode[:index], sourceNode[index+1:]
	}
	protocol := strings.ToLower(strings.TrimSpace(mihomoMapString(task.mapping, "type")))
	uuid := strings.ToLower(strings.TrimSpace(mihomoMapString(task.mapping, "uuid")))
	_, _, _, _, host, _, _, _, _ := mihomoProxyNodeDetails(task.mapping)
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	// If a base identity field is absent, scope the measurement to this source
	// node. Never merge unrelated rows based on incomplete credentials.
	if sourceGroup == "" || protocol == "" || host == "" || uuid == "" {
		return strings.Join([]string{sourceGroup, "node", sourceNode, protocol, host, uuid}, "\x00")
	}
	return strings.Join([]string{sourceGroup, protocol, host, uuid}, "\x00")
}

func mihomoServerSpeedIdentityKey(task mihomoTask) string {
	server := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(mihomoMapString(task.mapping, "server")), "."))
	port := mihomoMapPort(task.mapping["port"])
	if server == "" {
		return ""
	}
	return mihomoSpeedIdentityPrefix(task) + "\x00server\x00" + server + ":" + strconv.Itoa(port)
}

func applyMihomoSharedSpeedResults(results []MihomoResult, downloadEnabled bool) {
	for i := range results {
		if !downloadEnabled {
			applyMihomoSpeedResult(&results[i], false, 0, nil)
			continue
		}
		measurement := results[i].sharedServerSpeedMeasurement
		if measurement == nil {
			applyMihomoSpeedResult(&results[i], false, 0, nil)
			results[i].Checks["speed"] = MihomoTargetCheck{Status: "not_tested", Value: "未测速", Detail: "对应 Server 没有通过测活的测速路径，未执行下载测速"}
			continue
		}
		speed, err, attempted, sampleCount, successCount := measurement.snapshot()
		if !attempted {
			applyMihomoSpeedResult(&results[i], false, 0, nil)
			results[i].Checks["speed"] = MihomoTargetCheck{Status: "not_tested", Value: "未测速", Detail: "对应 Server 没有通过测活的测速路径，未执行下载测速"}
			continue
		}
		applyMihomoSpeedResult(&results[i], true, speed, err)
		if err == nil && successCount > 0 {
			results[i].Checks["speed"] = MihomoTargetCheck{
				Status: "available",
				Value:  fmt.Sprintf("%.2f MB/s", speed),
				Detail: fmt.Sprintf("%d/%d 个同测速源有效样本；测速源：%s", successCount, sampleCount, speedSourceHost(measurement.selectedSource())),
			}
		}
	}
}

func speedURLInputIsRandom(value string) bool {
	return strings.EqualFold(strings.TrimSpace(value), "random")
}

func isMihomoDeprecatedSpeedTestURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	path := strings.ToLower(strings.TrimRight(u.EscapedPath(), "/"))
	if host == "speed.cloudflare.com" && strings.HasPrefix(path, "/__down") {
		// Cloudflare Network Quality is not a public unauthenticated test file.
		return true
	}
	if host == "proof.ovh.net" && path == "/files/10mb.dat" {
		// This old generic endpoint returned 404 in the supplied scan logs.
		return true
	}
	if (host == "cachefly.cachefly.net" && (path == "/50mb.test" || path == "/100mb.test")) ||
		(host == "fsn1-speed.hetzner.com" && path == "/100mb.bin") ||
		(host == "speedtest.tele2.net" && path == "/100mb.zip") ||
		(host == "hnd-jp-ping.vultr.com" && path == "/vultr.com.100mb.bin") {
		// Previous single-source presets are now migrated to the maintained fallback pool.
		return true
	}
	if host == "thinkbroadband.com" || strings.HasSuffix(host, ".thinkbroadband.com") {
		// thinkbroadband explicitly disallows scripted / automated downloads.
		return true
	}
	return false
}

func configureMihomoOrdinarySpeedURL(raw string, enabled bool) (string, bool) {
	speedURL := configureMihomoRuntime(raw, enabled)
	if enabled && isMihomoDeprecatedSpeedTestURL(speedURL) {
		return defaultMihomoSpeedTestURL, true
	}
	return speedURL, false
}

func configureMihomoRuntime(speedURL string, speedEnabled bool) string {
	if !speedEnabled {
		return ""
	}
	speedURL = strings.TrimSpace(speedURL)
	if strings.EqualFold(speedURL, "random") {
		return "random"
	}
	if speedURL == "" {
		speedURL = defaultMihomoSpeedTestURL
	} else if !strings.HasPrefix(speedURL, "http://") && !strings.HasPrefix(speedURL, "https://") {
		speedURL = "https://" + speedURL
	}
	return speedURL
}

func inspectMihomoSubscription(data []byte, source string) (SubscriptionInfo, error) {
	mappings, err := mihomocheck.ParseSubscriptionData(data, source)
	if err != nil {
		return SubscriptionInfo{}, fmt.Errorf("Mihomo 订阅解析失败: %w", err)
	}
	rawURIByMapping := mihomoRawURIByMapping(data)
	info := SubscriptionInfo{NodeCount: len(mappings), Nodes: make([]SubscriptionNodeInfo, 0, len(mappings))}
	for _, mapping := range mappings {
		tls := mihomoNestedMap(mapping, "tls")
		_, tlsEnabled, realityEnabled, sni, host, flow, cipher, alpn, fingerprint := mihomoProxyNodeDetails(mapping)
		path, mode, serviceName := mihomoProxyNodeTransportDetails(mapping)
		if alpn == "" {
			alpn = mihomoStringList(tls["alpn"])
		}
		config, marshalErr := yaml.Marshal(mapping)
		if marshalErr != nil {
			return SubscriptionInfo{}, fmt.Errorf("序列化节点 %q 失败: %w", mihomoMapString(mapping, "name"), marshalErr)
		}
		rawURI := rawURIByMapping[mihomoMappingKey(mapping)]
		shareURI := rawURI
		if shareURI == "" {
			shareURI = mihomoShareURI(mapping)
		}
		hasCredential, credentialID := mihomoCredentialID(mapping)
		info.Nodes = append(info.Nodes, SubscriptionNodeInfo{
			Name: mihomoMapString(mapping, "name"), Scheme: mihomoMapString(mapping, "type"),
			Server: mihomoMapString(mapping, "server"), Port: mihomoMapPort(mapping["port"]),
			ProxyIP: edgetunnel.ExtractProxyIP(rawURI), HasUUID: mihomoMapString(mapping, "uuid") != "",
			HasCredential: hasCredential, CredentialID: credentialID,
			UUID: maskMihomoCredential(mihomoMapString(mapping, "uuid")), CloudflareServer: mihomoServerIsCloudflareCDN(mapping),
			SNI: sni, Host: host, Network: strings.ToLower(mihomoMapString(mapping, "network")),
			HasPath: path != "" || serviceName != "", TLS: tlsEnabled, Reality: realityEnabled,
			Fingerprint: fingerprint, Flow: flow, Cipher: cipher, ALPN: alpn,
			ServiceName: serviceName, Path: path, Mode: mode, ConfigYAML: string(config),
			RawURI: rawURI, ShareURI: shareURI, Source: source,
		})
	}
	if profile := buildSubscriptionProfile(mappings, info.Nodes, source); profile != nil {
		info.Profiles = append(info.Profiles, *profile)
	}
	return info, nil
}

// mihomoCredentialID exposes only a short stable digest for front-end grouping;
// the underlying UUID or Trojan password is never sent as an identity field.
func mihomoCredentialID(mapping map[string]any) (bool, string) {
	protocol := strings.ToLower(strings.TrimSpace(mihomoMapString(mapping, "type")))
	credential := ""
	switch protocol {
	case "vless":
		credential = strings.TrimSpace(mihomoMapString(mapping, "uuid"))
		if !mihomoLooksLikeUUID(credential) {
			return false, ""
		}
	case "trojan":
		credential = strings.TrimSpace(mihomoMapString(mapping, "password"))
		if credential == "" {
			return false, ""
		}
	default:
		return false, ""
	}
	digest := sha256.Sum256([]byte(protocol + "\x00" + credential))
	return true, fmt.Sprintf("%x", digest[:8])
}

func maskMihomoCredential(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 12 {
		return value[:8] + "…" + value[len(value)-4:]
	}
	if value == "" {
		return ""
	}
	return value[:min(3, len(value))] + "…"
}

func buildSubscriptionProfile(mappings []map[string]any, nodes []SubscriptionNodeInfo, source string) *SubscriptionProfile {
	if len(nodes) == 0 || len(nodes) != len(mappings) {
		return nil
	}
	common := func(values []string) string {
		if len(values) == 0 || strings.TrimSpace(values[0]) == "" {
			return ""
		}
		first := strings.TrimSpace(values[0])
		for _, value := range values[1:] {
			if strings.TrimSpace(value) != first {
				return ""
			}
		}
		return first
	}
	collect := func(value func(int) string) []string {
		values := make([]string, len(nodes))
		for i := range nodes {
			values[i] = value(i)
		}
		return values
	}
	commonFold := func(values []string) string {
		if len(values) == 0 || strings.TrimSpace(values[0]) == "" {
			return ""
		}
		first := strings.TrimSpace(values[0])
		for _, value := range values[1:] {
			if !strings.EqualFold(strings.TrimSpace(value), first) {
				return ""
			}
		}
		return first
	}
	protocolSet := make(map[string]struct{})
	for _, mapping := range mappings {
		protocol := strings.ToLower(mihomoMapString(mapping, "type"))
		if protocol == "" {
			protocol = "unknown"
		}
		protocolSet[protocol] = struct{}{}
	}
	protocols := make([]string, 0, len(protocolSet))
	for protocol := range protocolSet {
		protocols = append(protocols, strings.ToUpper(protocol))
	}
	sort.Strings(protocols)

	sharedVLESSUUID := ""
	sharedTrojanPassword := ""
	vlessSeen, trojanSeen := false, false
	vlessConsistent, trojanConsistent := true, true
	for _, mapping := range mappings {
		switch strings.ToLower(strings.TrimSpace(mihomoMapString(mapping, "type"))) {
		case "vless":
			credential := strings.TrimSpace(mihomoMapString(mapping, "uuid"))
			if !vlessSeen {
				sharedVLESSUUID, vlessSeen = credential, true
			} else if !strings.EqualFold(sharedVLESSUUID, credential) {
				vlessConsistent = false
			}
		case "trojan":
			credential := strings.TrimSpace(mihomoMapString(mapping, "password"))
			if !trojanSeen {
				sharedTrojanPassword, trojanSeen = credential, true
			} else if sharedTrojanPassword != credential {
				trojanConsistent = false
			}
		}
	}
	credentialParts := make([]string, 0, 2)
	credentialLabels := make([]string, 0, 2)
	if vlessSeen && vlessConsistent && mihomoLooksLikeUUID(sharedVLESSUUID) {
		credentialParts = append(credentialParts, maskMihomoCredential(sharedVLESSUUID))
		credentialLabels = append(credentialLabels, "UUID")
	}
	if trojanSeen && trojanConsistent && sharedTrojanPassword != "" {
		maskedTrojan := maskMihomoCredential(sharedTrojanPassword)
		if len(credentialParts) == 0 || maskedTrojan != credentialParts[0] {
			credentialParts = append(credentialParts, maskedTrojan)
		}
		credentialLabels = append(credentialLabels, "Trojan 密码")
	}
	sharedCredential := strings.Join(credentialParts, " · ")
	credentialLabel := strings.Join(credentialLabels, " / ")
	sharedHost := commonFold(collect(func(i int) string { return mihomoFirstNonEmpty(nodes[i].Host, nodes[i].SNI) }))
	sharedSNI := commonFold(collect(func(i int) string { return nodes[i].SNI }))
	sharedNetwork := common(collect(func(i int) string { return nodes[i].Network }))
	sharedPath := common(collect(func(i int) string { return nodes[i].Path }))
	sharedMode := common(collect(func(i int) string { return nodes[i].Mode }))
	sharedServiceName := common(collect(func(i int) string { return nodes[i].ServiceName }))
	sharedALPN := common(collect(func(i int) string { return nodes[i].ALPN }))
	cloudflareTargets := 0
	for _, mapping := range mappings {
		if mihomoServerIsCloudflareCDN(mapping) {
			cloudflareTargets++
		}
	}

	sharedEdgeGroups := mihomoSharedEdgeTunnelGroups(mappings)
	isEdgeTunnel := len(sharedEdgeGroups) == 1 && len(sharedEdgeGroups[0]) == len(mappings)
	kind := "普通订阅 · 仅测试源节点"
	if cloudflareTargets > 0 {
		kind = "普通订阅 · 含 Cloudflare CDN Server 目标"
	}
	if isEdgeTunnel {
		kind = "EdgeTunnel 风格订阅"
	}

	maskedCredential := sharedCredential
	return &SubscriptionProfile{
		Source: source, Kind: kind, IsEdgeTunnel: isEdgeTunnel, NodeCount: len(nodes), Protocols: protocols,
		SharedUUID: maskedCredential, SharedHost: sharedHost, SharedSNI: sharedSNI,
		SharedNetwork: sharedNetwork, SharedPath: sharedPath, SharedMode: sharedMode,
		SharedServiceName: sharedServiceName, SharedALPN: sharedALPN,
		SharedCredentialLabel: credentialLabel, CloudflareServerTargetCount: cloudflareTargets,
	}
}

func mihomoStringList(value any) string {
	switch values := value.(type) {
	case []string:
		return strings.Join(values, ", ")
	case []any:
		parts := make([]string, 0, len(values))
		for _, item := range values {
			if text := strings.TrimSpace(fmt.Sprint(item)); text != "" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, ", ")
	case string:
		return strings.TrimSpace(values)
	default:
		return ""
	}
}

func mihomoNestedMap(mapping map[string]any, key string) map[string]any {
	value, _ := mapping[key].(map[string]any)
	return value
}

func mihomoMapPort(value any) int {
	switch port := value.(type) {
	case int:
		return port
	case int32:
		return int(port)
	case int64:
		return int(port)
	case uint16:
		return int(port)
	case uint32:
		return int(port)
	case float64:
		return int(port)
	case string:
		parsed, _ := strconv.Atoi(strings.TrimSpace(port))
		return parsed
	default:
		return 0
	}
}

// appendMihomoOriginalProxyIPTraceDiagnostics runs only after an original
// node fails its Google 204 gate. It compares the generic Cloudflare hostname
// with ChatGPT's hostname to isolate host-specific DNS/SNI/certificate issues.
// The checks update diagnostic fields only; they must not change Success,
// TransportStatus, Google, or the original liveness error.
func appendMihomoOriginalProxyIPTraceDiagnostics(ctx context.Context, client *http.Client, result *MihomoResult) {
	if ctx == nil || ctx.Err() != nil || client == nil || result == nil {
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	var chatGPTLocation, chatGPTColo string
	var chatGPTError error
	var cloudflareLocation, cloudflareExitIP, cloudflareColo string
	var cloudflareError error
	var wg sync.WaitGroup
	wg.Go(func() {
		chatGPTLocation, _, chatGPTColo, _, chatGPTError = mihomocheck.CheckChatGPTCloudflareTraceWithDiagnostics(probeCtx, client)
	})
	wg.Go(func() {
		cloudflareLocation, cloudflareExitIP, cloudflareColo, _, cloudflareError = mihomocheck.CheckCloudflareTraceWithDiagnostics(probeCtx, client, "https://www.cloudflare.com/cdn-cgi/trace")
	})
	wg.Wait()

	if chatGPTError != nil {
		result.Checks["chatgpt_trace"] = makeMihomoTargetCheck(false, "ChatGPT Trace 未通过（不影响节点测活）", chatGPTError)
	} else {
		result.Checks["chatgpt_trace"] = MihomoTargetCheck{Status: "available", Value: "ChatGPT Trace 可访问（不影响节点测活）", Detail: "loc=" + chatGPTLocation + " · colo=" + chatGPTColo}
	}

	if cloudflareError != nil {
		result.Checks["proxyip_trace"] = makeMihomoTargetCheck(false, "Cloudflare Trace 未通过（不影响节点测活）", cloudflareError)
	} else {
		result.Checks["proxyip_trace"] = MihomoTargetCheck{Status: "available", Value: "www.cloudflare.com Trace 可访问（不影响节点测活）", Detail: "ip=" + cloudflareExitIP + " · loc=" + cloudflareLocation + " · colo=" + cloudflareColo}
	}
}

type mihomoChatGPTHomeCheck struct {
	OK              bool
	ExitIP          string
	Location        string
	Colo            string
	TraceDiagnostic *mihomocheck.HTTPProbeDiagnostic
	TraceError      error
	HomepageDetail  string
	Error           error
}

func checkChatGPTHome(ctx context.Context, client *http.Client) mihomoChatGPTHomeCheck {
	var result mihomoChatGPTHomeCheck
	result.Location, result.ExitIP, result.Colo, result.TraceDiagnostic, result.TraceError = mihomocheck.CheckChatGPTCloudflareTraceWithDiagnostics(ctx, client)
	result.OK, result.HomepageDetail, result.Error = mihomocheck.CheckChatGPTHomepageWithDiagnostics(client)
	return result
}

func measureMihomoSpeed(ctx context.Context, transport http.RoundTripper, speedURL string, maxBytes int64, timeout time.Duration) (float64, error) {
	if transport == nil {
		return 0, errors.New("代理 Transport 不可用")
	}
	if maxBytes <= 0 {
		maxBytes = int64(defaultMihomoSpeedMaxBytesMB) * 1_000_000
	}
	absoluteMax := int64(maxMihomoSpeedMaxBytesMB) * 1_000_000
	if maxBytes > absoluteMax {
		maxBytes = absoluteMax
	}
	if timeout <= 0 {
		timeout = time.Duration(defaultMihomoSpeedTimeoutMS) * time.Millisecond
	}
	maxTimeout := time.Duration(maxMihomoSpeedTimeoutMS) * time.Millisecond
	if timeout > maxTimeout {
		timeout = maxTimeout
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Connection establishment and response headers have their own guard.
	// The configured speed timeout starts only after the response headers arrive,
	// so DNS/TCP/TLS/TTFB latency cannot reduce the measured download window.
	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var headerTimedOut atomic.Bool
	headerTimer := time.AfterFunc(5*time.Second, func() {
		headerTimedOut.Store(true)
		cancel()
	})
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, speedURL, nil)
	if err != nil {
		headerTimer.Stop()
		return 0, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "identity")
	// CacheFly's 100 MB test asset supports byte ranges. Request only the
	// configured sample window, matching its public speed-test provider, rather
	// than relying on a full-file GET that may be handled differently by edges.
	if parsedURL, parseErr := url.Parse(speedURL); parseErr == nil &&
		strings.EqualFold(parsedURL.Hostname(), "cachefly.cachefly.net") &&
		strings.EqualFold(strings.TrimRight(parsedURL.EscapedPath(), "/"), "/100mb.test") {
		req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", maxBytes-1))
	}
	speedClient := &http.Client{Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("测速地址重定向次数过多（最多 5 次）")
		}
		if !strings.EqualFold(req.URL.Scheme, "https") {
			return errors.New("测速地址重定向到非 HTTPS 地址，已阻止")
		}
		return nil
	}}
	resp, err := speedClient.Do(req)
	headerTimer.Stop()
	if headerTimedOut.Load() && err == nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return 0, errors.New("测速连接或等待响应头超时（5 秒）")
	}
	if err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if headerTimedOut.Load() {
			return 0, errors.New("测速连接或等待响应头超时（5 秒）")
		}
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		location := strings.TrimSpace(resp.Header.Get("Location"))
		if location != "" {
			return 0, fmt.Errorf("测速地址返回 HTTP %d（重定向目标：%s）", resp.StatusCode, location)
		}
		return 0, fmt.Errorf("测速地址返回 HTTP %d（Content-Type: %q，Content-Length: %q）",
			resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Content-Length"))
	}

	bodyStarted := time.Now()
	var bodyTimedOut atomic.Bool
	bodyTimer := time.AfterFunc(timeout, func() {
		bodyTimedOut.Store(true)
		cancel()
	})
	defer bodyTimer.Stop()

	buf := make([]byte, 32*1024)
	bodyPreview := make([]byte, 0, 128)
	var totalBytes int64
	for totalBytes < maxBytes {
		remaining := maxBytes - totalBytes
		readBuf := buf
		if int64(len(readBuf)) > remaining {
			readBuf = readBuf[:int(remaining)]
		}
		n, readErr := resp.Body.Read(readBuf)
		if n > 0 {
			totalBytes += int64(n)
			if len(bodyPreview) < cap(bodyPreview) {
				remainingPreview := cap(bodyPreview) - len(bodyPreview)
				if n > remainingPreview {
					n = remainingPreview
				}
				bodyPreview = append(bodyPreview, readBuf[:n]...)
			}
		}
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if bodyTimedOut.Load() {
			break
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			if ctx.Err() == nil && bodyTimedOut.Load() {
				break
			}
			if bodyTimedOut.Load() && totalBytes >= 64*1024 && time.Since(bodyStarted) >= 300*time.Millisecond {
				break
			}
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, readErr
		}
	}
	elapsed := time.Since(bodyStarted)
	if totalBytes < 64*1024 || elapsed <= 0 {
		preview := strings.TrimSpace(strings.ToValidUTF8(string(bodyPreview), "�"))
		if len(preview) > 80 {
			preview = preview[:80] + "…"
		}
		detail := fmt.Sprintf("HTTP %d，Content-Type=%q，Content-Length=%q",
			resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Content-Length"))
		if rangeHeader := req.Header.Get("Range"); rangeHeader != "" {
			detail += fmt.Sprintf("，Range=%q，Content-Range=%q", rangeHeader, resp.Header.Get("Content-Range"))
		}
		if preview != "" {
			detail += fmt.Sprintf("，响应片段=%q", preview)
		}
		if bodyTimedOut.Load() {
			return 0, fmt.Errorf("下载阶段超时，仅读取 %d 字节，未达到有效测速数据量（%s）", totalBytes, detail)
		}
		return 0, fmt.Errorf("有效测速数据不足（仅读取 %d 字节；%s）", totalBytes, detail)
	}
	return float64(totalBytes) / 1_000_000 / elapsed.Seconds(), nil
}
