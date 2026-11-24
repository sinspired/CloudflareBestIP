package scanservice

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/edgetunnel"
	"github.com/sinspired/CloudflareBestIP/internal/githubproxy"
	"github.com/sinspired/CloudflareBestIP/internal/mihomocheck"
)

const (
	mihomoMaxSubscriptionBytes = 8 << 20
	mihomoMaxTasks             = 1000
	mihomoConcurrency          = 4
)

type MihomoResult struct {
	Name         string  `json:"name"`
	Protocol     string  `json:"protocol"`
	Server       string  `json:"server"`
	Port         int     `json:"port"`
	ProxyIP      string  `json:"proxyIP,omitempty"`
	Cloudflare   bool    `json:"cloudflare"`
	CFLocation   string  `json:"cfLocation,omitempty"`
	CFColo       string  `json:"cfColo,omitempty"`
	CFExitIP     string  `json:"cfExitIP,omitempty"`
	ChatGPT      bool    `json:"chatGPT"`
	OpenAIWeb    bool    `json:"openAIWeb"`
	OpenAIClient bool    `json:"openAIClient"`
	YouTube      string  `json:"youtube,omitempty"`
	Netflix      bool    `json:"netflix"`
	Disney       bool    `json:"disney"`
	Gemini       string  `json:"gemini,omitempty"`
	TikTok       string  `json:"tiktok,omitempty"`
	SpeedMBps    float64 `json:"speedMBps,omitempty"`
	LatencyMS    int64   `json:"latencyMs"`
	Success      bool    `json:"success"`
	Error        string  `json:"error,omitempty"`
}

type MihomoSummary struct {
	Stopped        bool           `json:"stopped"`
	Total          int            `json:"total"`
	Success        int            `json:"success"`
	ElapsedSeconds float64        `json:"elapsedSeconds"`
	Results        []MihomoResult `json:"results"`
	ServiceError   string         `json:"serviceError,omitempty"`
}

type mihomoTask struct {
	mapping map[string]any
	name    string
	proxyIP string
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

// Keep the old helper name for unit tests and callers; URL validation and
// proxy prefixing are centralized in the local lightweight package.
var builtInGitHubProxyGroup = append([]string(nil), githubproxy.BuiltInGroup...)

func githubProxyDownloadURL(originURL, proxyPrefix string) (string, bool) {
	return githubproxy.ProxyURL(originURL, proxyPrefix)
}

func fetchMihomoSubscription(ctx context.Context, input string) ([]byte, string, bool, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, "", false, errors.New("请先填写订阅 URL、节点 URI 或订阅内容")
	}
	u, err := url.Parse(input)
	if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		originURL := u.String()
		body, directErr := fetchSubscriptionURL(ctx, originURL)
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
			body, proxyErr := fetchSubscriptionURL(ctx, proxyURL)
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
	body, err := io.ReadAll(io.LimitReader(resp.Body, mihomoMaxSubscriptionBytes+1))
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

func buildMihomoTasks(data []byte, source string, candidates []string) ([]mihomoTask, []string, error) {
	var tasks []mihomoTask
	var notes []string

	// EdgeTunnel/V2Ray URI lists can be rewritten without changing UUID, SNI,
	// Host, port or transport. This is the supported ProxyIP injection path.
	if decoded, err := edgetunnel.DecodeSubscription(data); err == nil {
		nodes, parseErr := edgetunnel.ParseSubscription(decoded)
		if parseErr != nil {
			return nil, notes, parseErr
		}
		if len(candidates) > 0 {
			for _, node := range nodes {
				for _, candidate := range candidates {
					updated, updateErr := edgetunnel.OverrideProxyIP(node.URI, candidate)
					if updateErr != nil {
						notes = append(notes, fmt.Sprintf("跳过 %s + %s：无法注入 ProxyIP：%v", node.Name, candidate, updateErr))
						if strings.Contains(updateErr.Error(), "neither path nor serviceName") {
							break
						}
						continue
					}
					maps, mapErr := mihomocheck.ParseSubscriptionData([]byte(updated), "")
					if mapErr != nil || len(maps) == 0 {
						notes = append(notes, fmt.Sprintf("跳过 %s + %s：Mihomo 解析失败", node.Name, candidate))
						continue
					}
					mapping := maps[0]
					name := node.Name
					if name == "" {
						name = node.Server
					}
					mapping["name"] = fmt.Sprintf("%s | ProxyIP %s", name, candidate)
					tasks = append(tasks, mihomoTask{mapping: mapping, name: mihomoMapString(mapping, "name"), proxyIP: candidate})
					if len(tasks) >= mihomoMaxTasks {
						notes = append(notes, fmt.Sprintf("组合数量达到 %d 上限，已截断剩余组合", mihomoMaxTasks))
						return tasks, notes, nil
					}
				}
			}
		} else {
			maps, mapErr := mihomocheck.ParseSubscriptionData(data, source)
			if mapErr != nil {
				maps, mapErr = mihomocheck.ParseSubscriptionData([]byte(decoded), source)
			}
			if mapErr != nil {
				return nil, notes, mapErr
			}
			for _, mapping := range maps {
				tasks = append(tasks, mihomoTask{mapping: mapping, name: mihomoMapString(mapping, "name")})
			}
		}
	} else {
		if len(candidates) > 0 {
			notes = append(notes, "当前订阅不是可重写的 VLESS/Trojan/SS URI 列表；将按订阅原始节点进行 Mihomo 实测，不会擅自改写 YAML 节点的传输参数")
		}
		maps, parseErr := mihomocheck.ParseSubscriptionData(data, source)
		if parseErr != nil {
			return nil, notes, fmt.Errorf("Mihomo 订阅解析失败: %w", parseErr)
		}
		for _, mapping := range maps {
			tasks = append(tasks, mihomoTask{mapping: mapping, name: mihomoMapString(mapping, "name")})
		}
	}
	if len(tasks) == 0 {
		return nil, notes, errors.New("订阅中没有可供 Mihomo 解析的节点")
	}
	if len(tasks) > mihomoMaxTasks {
		tasks = tasks[:mihomoMaxTasks]
		notes = append(notes, fmt.Sprintf("节点数量超过 %d，已截断", mihomoMaxTasks))
	}
	return tasks, notes, nil
}

func (s *ScanService) runMihomoCheck(ctx context.Context, options ScanOptions) {
	started := time.Now()
	summary := MihomoSummary{Results: make([]MihomoResult, 0)}
	defer func() {
		summary.Stopped = errors.Is(ctx.Err(), context.Canceled)
		summary.ElapsedSeconds = time.Since(started).Seconds()
		s.emit("mihomo:complete", summary)
	}()

	s.emit("scan:progress", ScanProgress{Phase: "prepare", Message: "正在获取并解析订阅"})
	data, source, usedGitHubProxy, err := fetchMihomoSubscription(ctx, options.SubscriptionInput)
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
	candidates := splitProxyIPInputs(options.ProxyIPCandidates)
	tasks, notes, err := buildMihomoTasks(data, source, candidates)
	for _, note := range notes {
		s.emit("scan:log", ScanLog{Message: note})
	}
	if err != nil {
		summary.ServiceError = err.Error()
		s.emit("scan:error", ScanError{Message: err.Error()})
		return
	}
	summary.Total = len(tasks)
	speedTestURL := configureMihomoRuntime(options.SpeedTestURL, options.MihomoSpeedTest)
	summary.Results = make([]MihomoResult, len(tasks))
	s.emit("scan:log", ScanLog{Message: fmt.Sprintf("Mihomo 已解析 %d 个检测任务，并发数 %d", len(tasks), mihomoConcurrency)})
	s.emit("scan:progress", ScanProgress{Phase: "mihomo", Done: 0, Total: len(tasks), Message: "已解析代理节点，准备逐个实测"})
	if len(candidates) > 0 {
		s.emit("scan:log", ScanLog{Message: "正在对支持的 EdgeTunnel URI 注入 ProxyIP Path；节点 Server、UUID、SNI、Host、端口和传输类型保持不变"})
	}

	jobs := make(chan int)
	var wg sync.WaitGroup
	var resultMu sync.Mutex
	done := 0
	workerCount := min(mihomoConcurrency, len(tasks))
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if ctx.Err() != nil {
					return
				}
				result := runMihomoTask(ctx, tasks[index], options.MihomoMediaCheck, options.MihomoSpeedTest, speedTestURL)
				summary.Results[index] = result
				if result.Success {
					resultMu.Lock()
					summary.Success++
					resultMu.Unlock()
				}
				resultMu.Lock()
				done++
				current := done
				alive := summary.Success
				resultMu.Unlock()
				label := result.Name
				if label == "" {
					label = result.Server
				}
				if result.Success {
					s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[Mihomo 可用] %s | CF=%t | OpenAI=%t | YouTube=%s | %d ms", label, result.Cloudflare, result.OpenAIWeb, mihomoFirstNonEmpty(result.YouTube, "未知"), result.LatencyMS)})
				} else {
					s.emit("scan:log", ScanLog{Message: fmt.Sprintf("[Mihomo 不可用] %s | %s", label, mihomoFirstNonEmpty(result.Error, "目标服务均未通过"))})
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
	if ctx.Err() == nil {
		s.emit("scan:progress", ScanProgress{Phase: "complete", Done: len(tasks), Total: len(tasks), Alive: summary.Success, Qualified: summary.Success, Message: "Mihomo 实测完成"})
		s.emit("scan:log", ScanLog{Message: fmt.Sprintf("Mihomo 实测完成：%d/%d 个节点至少通过一项目标检测", summary.Success, summary.Total)})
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
	}
}

func runMihomoTask(ctx context.Context, task mihomoTask, mediaCheck, speedTest bool, speedURL string) (result MihomoResult) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result.Success = false
			result.Error = fmt.Sprintf("Mihomo 检测异常: %v", recovered)
		}
	}()
	result.Name = task.name
	result.ProxyIP = task.proxyIP
	result.Protocol = strings.ToUpper(mihomoMapString(task.mapping, "type"))
	result.Server = mihomoMapString(task.mapping, "server")
	if port, ok := task.mapping["port"].(int); ok {
		result.Port = port
	} else if port, ok := task.mapping["port"].(int64); ok {
		result.Port = int(port)
	} else if port, ok := task.mapping["port"].(float64); ok {
		result.Port = int(port)
	} else if port, ok := task.mapping["port"].(uint16); ok {
		result.Port = int(port)
	} else if port, ok := task.mapping["port"].(uint32); ok {
		result.Port = int(port)
	}

	client, clientErr := mihomocheck.CreateClientWithContext(ctx, task.mapping)
	if clientErr != nil || client == nil || client.Client == nil {
		result.Error = "Mihomo 无法创建该节点的代理客户端"
		if clientErr != nil {
			result.Error += ": " + clientErr.Error()
		}
		return result
	}
	var closeOnce sync.Once
	closeClient := func() { closeOnce.Do(client.Close) }
	stopCancel := context.AfterFunc(ctx, closeClient)
	defer stopCancel()
	defer closeClient()

	started := time.Now()
	result.Cloudflare, result.CFLocation, result.CFExitIP = mihomocheck.CheckCloudflare(client.Client)
	result.LatencyMS = time.Since(started).Milliseconds()
	if ctx.Err() != nil {
		result.Error = ctx.Err().Error()
		return result
	}
	chatGPT, chatGPTExitIP, chatGPTLoc, chatGPTColo, chatGPTErr := checkChatGPTHome(client.Client)
	result.ChatGPT = chatGPT
	if chatGPTExitIP != "" {
		result.CFExitIP = chatGPTExitIP
	}
	if chatGPTLoc != "" {
		result.CFLocation = chatGPTLoc
	}
	result.CFColo = chatGPTColo
	if chatGPTErr != nil {
		result.Error = appendError(result.Error, "ChatGPT 网页: "+chatGPTErr.Error())
	}
	if ctx.Err() != nil {
		result.Error = appendError(result.Error, ctx.Err().Error())
		return result
	}
	cookiesOK, clientOK, openErr := mihomocheck.CheckOpenAI(client.Client)
	result.OpenAIClient = cookiesOK && clientOK
	result.OpenAIWeb = cookiesOK || clientOK
	if openErr != nil {
		result.Error = appendError(result.Error, "OpenAI API/客户端: "+openErr.Error())
	}
	if ctx.Err() != nil {
		result.Error = appendError(result.Error, ctx.Err().Error())
		return result
	}
	if mediaCheck && ctx.Err() == nil {
		if region, checkErr := mihomocheck.CheckYoutube(client.Client); checkErr == nil {
			result.YouTube = region
		} else {
			result.Error = appendError(result.Error, "YouTube: "+checkErr.Error())
		}
		if ctx.Err() != nil {
			result.Error = appendError(result.Error, ctx.Err().Error())
			return result
		}
		if netflix, checkErr := mihomocheck.CheckNetflix(client.Client); checkErr == nil {
			result.Netflix = netflix
		} else {
			result.Error = appendError(result.Error, "Netflix: "+checkErr.Error())
		}
		if ctx.Err() != nil {
			result.Error = appendError(result.Error, ctx.Err().Error())
			return result
		}
		if disney, checkErr := mihomocheck.CheckDisney(client.Client); checkErr == nil {
			result.Disney = disney
		} else {
			result.Error = appendError(result.Error, "Disney: "+checkErr.Error())
		}
		if ctx.Err() != nil {
			result.Error = appendError(result.Error, ctx.Err().Error())
			return result
		}
		if gemini, checkErr := mihomocheck.CheckGemini(client.Client); checkErr == nil {
			result.Gemini = gemini.Region
		} else if errors.Is(checkErr, mihomocheck.ErrGeminiBotDetected) {
			if country, countryErr := mihomocheck.GetGoogleCountry(client.Client); countryErr == nil {
				result.Gemini = mihomocheck.CheckGeminiByCountry(country).Region + " (地区推断)"
			}
		} else {
			result.Error = appendError(result.Error, "Gemini: "+checkErr.Error())
		}
		if ctx.Err() != nil {
			result.Error = appendError(result.Error, ctx.Err().Error())
			return result
		}
		if region, checkErr := mihomocheck.CheckTikTok(client.Client); checkErr == nil {
			result.TikTok = region
		} else {
			result.Error = appendError(result.Error, "TikTok: "+checkErr.Error())
		}
	}
	if speedTest && ctx.Err() == nil {
		if speed, speedErr := mihomocheck.CheckSpeed(client.Client, speedURL, 20<<20); speedErr == nil {
			// CheckSpeed returns KB/s.
			result.SpeedMBps = speed / 1024
		} else {
			result.Error = appendError(result.Error, "测速: "+speedErr.Error())
		}
	}
	result.Success = result.Cloudflare || result.ChatGPT || result.OpenAIWeb || result.YouTube != "" || result.Netflix || result.Disney || result.Gemini != "" || result.TikTok != ""
	if !result.Success && result.Error == "" {
		result.Error = "Cloudflare、ChatGPT、OpenAI 和媒体目标均未通过"
	}
	return result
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

func mihomoMapString(mapping map[string]any, key string) string {
	value, ok := mapping[key]
	if !ok || value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

func configureMihomoRuntime(speedURL string, speedEnabled bool) string {
	if !speedEnabled {
		return ""
	}
	speedURL = strings.TrimSpace(speedURL)
	if speedURL == "" {
		speedURL = "https://speed.cloudflare.com/__down?bytes=20000000"
	} else if !strings.HasPrefix(speedURL, "http://") && !strings.HasPrefix(speedURL, "https://") {
		speedURL = "https://" + speedURL
	}
	return speedURL
}

func inspectMihomoSubscription(data []byte, source string) (SubscriptionInfo, error) {
	if decoded, err := edgetunnel.DecodeSubscription(data); err == nil {
		nodes, parseErr := edgetunnel.ParseSubscription(decoded)
		if parseErr == nil {
			info := SubscriptionInfo{NodeCount: len(nodes), Nodes: make([]SubscriptionNodeInfo, 0, len(nodes))}
			for _, node := range nodes {
				info.Nodes = append(info.Nodes, SubscriptionNodeInfo{
					Name: node.Name, Scheme: node.Scheme, Server: node.Server, Port: node.Port,
					ProxyIP: node.ProxyIP, HasUUID: node.HasUUID, SNI: node.SNI, Host: node.Host,
					Network: node.Network, HasPath: node.Path != "",
				})
			}
			return info, nil
		}
	}

	mappings, err := mihomocheck.ParseSubscriptionData(data, source)
	if err != nil {
		return SubscriptionInfo{}, fmt.Errorf("Mihomo 订阅解析失败: %w", err)
	}
	info := SubscriptionInfo{NodeCount: len(mappings), Nodes: make([]SubscriptionNodeInfo, 0, len(mappings))}
	for _, mapping := range mappings {
		tls := mihomoNestedMap(mapping, "tls")
		ws := mihomoNestedMap(mapping, "ws-opts")
		grpc := mihomoNestedMap(mapping, "grpc-opts")
		headers := mihomoNestedMap(ws, "headers")
		host := mihomoMapString(headers, "Host")
		if host == "" {
			host = mihomoMapString(headers, "host")
		}
		path := mihomoMapString(ws, "path")
		if path == "" {
			path = mihomoMapString(grpc, "grpc-service-name")
		}
		uuid := mihomoMapString(mapping, "uuid")
		info.Nodes = append(info.Nodes, SubscriptionNodeInfo{
			Name: mihomoMapString(mapping, "name"), Scheme: mihomoMapString(mapping, "type"),
			Server: mihomoMapString(mapping, "server"), Port: mihomoMapPort(mapping["port"]),
			HasUUID: uuid != "", SNI: mihomoFirstNonEmpty(mihomoMapString(tls, "servername"), mihomoMapString(tls, "sni")),
			Host: host, Network: mihomoMapString(mapping, "network"), HasPath: path != "",
		})
	}
	return info, nil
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
	default:
		return 0
	}
}

func checkChatGPTHome(client *http.Client) (bool, string, string, string, error) {
	var exitIP, loc, colo string
	var traceErr error

	traceReq, err := http.NewRequest(http.MethodGet, "https://chatgpt.com/cdn-cgi/trace", nil)
	if err == nil {
		traceReq.Header.Set("User-Agent", "CloudflareBestIP/1.0 (+https://github.com/sinspired/CloudflareBestIP)")
		traceResp, requestErr := client.Do(traceReq)
		if requestErr != nil {
			traceErr = requestErr
		} else {
			traceBody, readErr := io.ReadAll(io.LimitReader(traceResp.Body, 16*1024))
			_ = traceResp.Body.Close()
			if readErr != nil {
				traceErr = readErr
			} else if traceResp.StatusCode >= http.StatusOK && traceResp.StatusCode < http.StatusMultipleChoices {
				for _, line := range strings.Split(string(traceBody), "\n") {
					key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
					if !ok {
						continue
					}
					switch key {
					case "ip":
						exitIP = value
					case "loc":
						loc = value
					case "colo":
						colo = value
					}
				}
			} else {
				traceErr = fmt.Errorf("trace HTTP %d", traceResp.StatusCode)
			}
		}
	} else {
		traceErr = err
	}

	req, err := http.NewRequest(http.MethodGet, "https://chatgpt.com/", nil)
	if err != nil {
		return false, exitIP, loc, colo, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := client.Do(req)
	if err != nil {
		if traceErr != nil {
			return false, exitIP, loc, colo, fmt.Errorf("首页请求失败: %v；Trace 请求失败: %w", err, traceErr)
		}
		return false, exitIP, loc, colo, err
	}
	defer resp.Body.Close()
	if strings.EqualFold(resp.Header.Get("Cf-Mitigated"), "challenge") {
		return false, exitIP, loc, colo, nil
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusBadRequest {
		return false, exitIP, loc, colo, fmt.Errorf("首页 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return false, exitIP, loc, colo, err
	}
	lower := strings.ToLower(string(body))
	if strings.Contains(lower, "cf-chl-") || strings.Contains(lower, "challenge-platform") || strings.Contains(lower, "just a moment") {
		return false, exitIP, loc, colo, nil
	}
	return true, exitIP, loc, colo, nil
}
