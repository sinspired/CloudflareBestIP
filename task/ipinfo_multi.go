package task

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mattn/go-ieproxy"
)

// ISPAPIKeys contains optional credentials for supported IP intelligence providers.
// IPAPI accepts multiple comma-separated keys for backwards compatibility.
type ISPAPIKeys struct {
	IPAPI      string
	ProxyCheck string
	IPLocate   string
	IPData     string
}

// ISPInfo is a provider-independent classification of an IP address.
type ISPInfo struct {
	IP             string `json:"ip"`
	Type           string `json:"type"`
	Details        string `json:"details"`
	IsNative       bool   `json:"isNative"`
	NativeKnown    bool   `json:"nativeKnown"`
	IsDualISP      bool   `json:"isDualISP"`
	Source         string `json:"source"`
	CountryCode    string `json:"countryCode"`
	Country        string `json:"country,omitempty"`
	Org            string `json:"org,omitempty"`
	ASN            string `json:"asn,omitempty"`
	ASNCountryCode string `json:"-"`
}

type ispSignals struct {
	IP           string
	CompanyType  string
	ASNType      string
	IsMobile     bool
	IsDatacenter bool
	IsProxy      bool
	IsVPN        bool
	IsTor        bool
	IsSatellite  bool
	IsAnycast    bool
	LocationCC   string
	Country      string
	ASNCC        string
	Org          string
	ASN          string
}

var ispProviderCounter atomic.Uint64

const (
	ispAPIRequestTimeout = 8 * time.Second
	ispAPITotalTimeout   = 25 * time.Second
	ispAPIMaxResponse    = 1 << 20
)

// IP metadata APIs may be reachable in desktop browsers but stall in Go when the
// browser and Go process select different proxy or HTTP protocol paths. Try the
// Windows system proxy over HTTP/2 and HTTP/1.1, then environment proxy settings,
// and finally a direct HTTP/1.1 connection. Each route is bounded by
// ispAPIRequestTimeout, and HTTP status errors are never retried.
var ispAPIHTTPClients = []*http.Client{
	// Prefer the same Windows system proxy that Edge / WebView normally use.
	newISPAPIHTTPClient(ieproxy.GetProxyFunc(), true),
	newISPAPIHTTPClient(ieproxy.GetProxyFunc(), false),
	// Some desktop setups expose their proxy only through HTTP_PROXY / HTTPS_PROXY.
	newISPAPIHTTPClient(http.ProxyFromEnvironment, false),
	// Last resort for networks where the browser is direct-connected.
	newISPAPIHTTPClient(nil, false),
}

func newISPAPIHTTPClient(proxy func(*http.Request) (*url.URL, error), enableHTTP2 bool) *http.Client {
	transport := &http.Transport{
		Proxy:                 proxy,
		ForceAttemptHTTP2:     enableHTTP2,
		TLSHandshakeTimeout:   ispAPIRequestTimeout,
		ResponseHeaderTimeout: ispAPIRequestTimeout,
		MaxIdleConns:          24,
		MaxIdleConnsPerHost:   6,
		IdleConnTimeout:       45 * time.Second,
	}
	if !enableHTTP2 {
		// An explicit empty map disables automatic HTTP/2 setup for this
		// transport. This gives the fallback a real HTTP/1.1 negotiation path.
		transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	return &http.Client{Timeout: ispAPIRequestTimeout, Transport: transport}
}

func ispAPIUserAgent() string {
	switch runtime.GOOS {
	case "windows":
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0"
	case "darwin":
		return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	default:
		return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	}
}

func classifyISP(source string, in ispSignals) *ISPInfo {
	info := &ISPInfo{IP: in.IP, Source: source}
	info.CountryCode = strings.ToUpper(strings.TrimSpace(in.LocationCC))
	info.ASNCountryCode = strings.ToUpper(strings.TrimSpace(in.ASNCC))
	info.Country = strings.TrimSpace(in.Country)
	info.Org = strings.TrimSpace(in.Org)
	info.ASN = normalizeASN(in.ASN)
	// Native/broadcast is a separate country-consistency signal. It remains
	// useful even when a provider omits company.type and asn.type, so calculate
	// it before the network-type fallback below.
	if strings.TrimSpace(in.LocationCC) != "" && strings.TrimSpace(in.ASNCC) != "" {
		info.NativeKnown = true
		info.IsNative = strings.EqualFold(strings.TrimSpace(in.LocationCC), strings.TrimSpace(in.ASNCC))
	}
	companyType := strings.ToLower(strings.TrimSpace(in.CompanyType))
	asnType := strings.ToLower(strings.TrimSpace(in.ASNType))
	if companyType == "" && asnType == "" && !in.IsMobile && !in.IsDatacenter && !in.IsProxy && !in.IsVPN && !in.IsTor && !in.IsSatellite && !in.IsAnycast {
		// The provider returned an IP record but did not classify its network.
		// Keep the record visible as unknown instead of leaving the UI blank;
		// never infer residential/hosting from missing fields.
		if strings.TrimSpace(in.IP) != "" {
			info.Type, info.Details = "unknown", "未知"
		}
		return info
	}
	info.IsDualISP = companyType == "isp" && asnType == "isp"
	switch {
	case in.IsTor:
		info.Type, info.Details = "tor", "Tor 出口"
	case in.IsVPN:
		info.Type, info.Details = "vpn", "VPN 出口"
	case in.IsProxy:
		info.Type, info.Details = "proxy", "公开代理"
	case in.IsMobile || companyType == "mobile" || asnType == "mobile":
		info.Type, info.Details = "mobile", "移动"
	case in.IsSatellite:
		info.Type, info.Details = "satellite", "卫星网络"
	case in.IsDatacenter:
		info.Type, info.Details = "hosting", "机房"
	case companyType == "government" || asnType == "government":
		info.Type, info.Details = "government", "政府"
	case companyType == "banking" || asnType == "banking":
		info.Type, info.Details = "banking", "银行"
	case companyType == "military" || asnType == "military":
		info.Type, info.Details = "military", "军事"
	case companyType == "education" || asnType == "education":
		info.Type, info.Details = "education", "教育"
	case companyType == "business" || asnType == "business":
		info.Type, info.Details = "business", "商宽"
	case companyType == "residential" || asnType == "residential":
		info.Type, info.Details = "residential", "住宅"
	case companyType == "hosting" && asnType == "isp":
		info.Type, info.Details = "residential", "住宅拨号"
	case info.IsDualISP:
		info.Type, info.Details = "residential", "住宅"
	case companyType == "hosting" || asnType == "hosting":
		info.Type, info.Details = "hosting", "机房"
	case in.IsAnycast:
		info.Type, info.Details = "anycast", "任播网络"
	default:
		info.Type, info.Details = "unknown", "未知"
	}
	return info
}

type ispAPIStatusError struct {
	status int
}

func (e ispAPIStatusError) Error() string { return fmt.Sprintf("API 返回 HTTP %d", e.status) }

// ispAPITransportError marks a request that did not receive an HTTP response
// from any configured network path. Retrying the same API with another key
// cannot repair a broken proxy or direct route.
type ispAPITransportError struct {
	err error
}

func (e *ispAPITransportError) Error() string {
	if e == nil || e.err == nil {
		return "ISP API 网络请求失败"
	}
	return e.err.Error()
}

func (e *ispAPITransportError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

func shouldStopIPAPIKeyRotation(err error) bool {
	if err == nil {
		return false
	}
	var transportErr *ispAPITransportError
	if errors.As(err, &transportErr) {
		return true
	}
	var statusErr ispAPIStatusError
	return errors.As(err, &statusErr) && (statusErr.status == http.StatusForbidden || statusErr.status == http.StatusTooManyRequests)
}

func apiGet(ctx context.Context, rawURL string) ([]byte, error) {
	return apiGetWithClients(ctx, rawURL, ispAPIHTTPClients)
}

func apiGetWithClients(ctx context.Context, rawURL string, clients []*http.Client) ([]byte, error) {
	return apiRequestWithClients(ctx, http.MethodGet, rawURL, nil, clients)
}

func apiPostJSONWithClients(ctx context.Context, rawURL string, payload []byte, clients []*http.Client) ([]byte, error) {
	return apiRequestWithClients(ctx, http.MethodPost, rawURL, payload, clients)
}

func apiRequestWithClients(ctx context.Context, method, rawURL string, payload []byte, clients []*http.Client) ([]byte, error) {
	routes := []string{"Windows 系统代理 HTTP/2", "Windows 系统代理 HTTP/1.1", "环境变量代理 HTTP/1.1", "直连 HTTP/1.1"}
	var failures []error
	for index, client := range clients {
		body, err := apiRequestWithClient(ctx, method, rawURL, payload, client)
		if err == nil {
			return body, nil
		}
		var statusErr ispAPIStatusError
		if errors.As(err, &statusErr) {
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		route := fmt.Sprintf("网络路径 %d", index+1)
		if index < len(routes) {
			route = routes[index]
		}
		failures = append(failures, fmt.Errorf("%s: %w", route, err))
	}
	if len(failures) == 0 {
		return nil, errors.New("没有可用的 ISP API HTTP 客户端")
	}
	return nil, &ispAPITransportError{err: fmt.Errorf("网络请求失败，Windows 系统代理、环境变量代理及直连路径均未成功：%w", errors.Join(failures...))}
}

func apiGetWithClient(ctx context.Context, rawURL string, client *http.Client) ([]byte, error) {
	return apiRequestWithClient(ctx, http.MethodGet, rawURL, nil, client)
}

func apiRequestWithClient(ctx context.Context, method, rawURL string, payload []byte, client *http.Client) ([]byte, error) {
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("User-Agent", ispAPIUserAgent())
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		// Do not include url.Error.Error(): it embeds the full query string and can leak API keys.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			if errors.Is(urlErr.Err, context.DeadlineExceeded) {
				return nil, fmt.Errorf("请求等待响应超时（%s）: %w", ispAPIRequestTimeout, urlErr.Err)
			}
			var netErr net.Error
			if errors.As(urlErr.Err, &netErr) && netErr.Timeout() {
				return nil, fmt.Errorf("网络连接超时: %w", urlErr.Err)
			}
			return nil, fmt.Errorf("网络请求失败: %w", urlErr.Err)
		}
		return nil, fmt.Errorf("网络请求失败: %w", err)
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, ispAPIMaxResponse+1))
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}
	if len(responseBody) > ispAPIMaxResponse {
		return nil, errors.New("API 响应超过 1 MiB 限制")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Do not echo response bodies; some APIs may include request details in errors.
		return nil, ispAPIStatusError{status: resp.StatusCode}
	}
	return responseBody, nil
}

type ipapiIsResponse struct {
	Error        string          `json:"error"`
	ErrorCode    string          `json:"error_code"`
	Message      string          `json:"message"`
	IP           string          `json:"ip"`
	IsMobile     bool            `json:"is_mobile"`
	IsDatacenter bool            `json:"is_datacenter"`
	IsProxy      bool            `json:"is_proxy"`
	IsVPN        bool            `json:"is_vpn"`
	IsTor        bool            `json:"is_tor"`
	IsSatellite  bool            `json:"is_satellite"`
	IsAnycast    bool            `json:"is_anycast"`
	Company      json.RawMessage `json:"company"`
	ASN          json.RawMessage `json:"asn"`
	Country      string          `json:"country"`
	Location     struct {
		CountryCode string `json:"country_code"`
	} `json:"location"`
}

type ipapiCompanyData struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type ipapiASNData struct {
	ASN         json.RawMessage `json:"asn"`
	Type        string          `json:"type"`
	Country     string          `json:"country"`
	CountryCode string          `json:"country_code"`
	Org         string          `json:"org"`
	Name        string          `json:"name"`
}

func decodeIPAPICompany(raw json.RawMessage) (name, companyType string) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", ""
	}
	if json.Unmarshal(raw, &name) == nil {
		return strings.TrimSpace(name), ""
	}
	var value ipapiCompanyData
	if json.Unmarshal(raw, &value) == nil {
		return strings.TrimSpace(value.Name), strings.TrimSpace(value.Type)
	}
	return "", ""
}

func decodeIPAPIASN(raw json.RawMessage) (asn, org, country, asnType string) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", "", "", ""
	}
	if json.Unmarshal(raw, &asn) == nil {
		parts := strings.Fields(asn)
		if len(parts) > 0 {
			if strings.HasPrefix(strings.ToUpper(parts[0]), "AS") {
				first := parts[0]
				if len(parts) > 1 {
					org = strings.Join(parts[1:], " ")
				}
				return first, org, "", ""
			}
		}
		return "", asn, "", ""
	}
	var value ipapiASNData
	if json.Unmarshal(raw, &value) != nil {
		return "", "", "", ""
	}
	return rawJSONNumber(value.ASN), firstNonEmpty(value.Org, value.Name), firstNonEmpty(value.CountryCode, value.Country), strings.TrimSpace(value.Type)
}

func parseIPAPIIsInfo(ip string, body []byte) (*ISPInfo, error) {
	var data ipapiIsResponse
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("ipapi.is: 解析响应失败: %w", err)
	}
	if message := firstNonEmpty(data.Error, data.Message); message != "" {
		if data.ErrorCode != "" {
			message += " (" + data.ErrorCode + ")"
		}
		return nil, fmt.Errorf("ipapi.is: API 返回错误: %s", message)
	}
	companyName, companyType := decodeIPAPICompany(data.Company)
	asn, asnOrg, asnCountry, asnType := decodeIPAPIASN(data.ASN)
	return classifyISP("ipapi.is", ispSignals{
		IP: firstNonEmpty(data.IP, ip), CompanyType: companyType, ASNType: asnType,
		IsMobile: data.IsMobile, IsDatacenter: data.IsDatacenter,
		IsProxy: data.IsProxy, IsVPN: data.IsVPN, IsTor: data.IsTor,
		IsSatellite: data.IsSatellite, IsAnycast: data.IsAnycast,
		LocationCC: data.Location.CountryCode, Country: data.Country,
		ASNCC: asnCountry, Org: firstNonEmpty(companyName, asnOrg), ASN: asn,
	}), nil
}

func fetchIPAPIIs(ctx context.Context, ip, key string) (*ISPInfo, error) {
	u, _ := url.Parse("https://api.ipapi.is/")
	q := u.Query()
	if ip != "" {
		q.Set("q", ip)
	}
	if key != "" {
		q.Set("key", key)
	}
	u.RawQuery = q.Encode()
	body, err := apiGet(ctx, u.String())
	if err != nil {
		return nil, fmt.Errorf("ipapi.is 请求失败: %w", err)
	}
	return parseIPAPIIsInfo(ip, body)
}

type seeIPGeoResponse struct {
	IP           string          `json:"ip"`
	CountryCode  string          `json:"country_code"`
	Country      string          `json:"country"`
	Organization string          `json:"organization"`
	ASN          json.RawMessage `json:"asn"`
}

func parseSeeIPInfo(ip string, body []byte) (*ISPInfo, error) {
	var data seeIPGeoResponse
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("seeip.org: 解析响应失败: %w", err)
	}
	responseIP, targetIP := net.ParseIP(data.IP), net.ParseIP(ip)
	if data.IP != "" && responseIP != nil && targetIP != nil && !responseIP.Equal(targetIP) {
		return nil, fmt.Errorf("seeip.org: 响应 IP 与查询目标不一致")
	}
	if data.IP == "" && data.CountryCode == "" && data.Country == "" && data.Organization == "" && (len(data.ASN) == 0 || string(data.ASN) == "null") {
		return nil, errors.New("seeip.org: 响应中没有可用的 IP 信息")
	}
	organizationASN, org := splitASNOrganization(data.Organization)
	asn := firstNonEmpty(rawJSONNumber(data.ASN), organizationASN)
	return classifyISP("seeip.org", ispSignals{
		IP: firstNonEmpty(data.IP, ip), LocationCC: data.CountryCode,
		Country: data.Country, Org: firstNonEmpty(org, data.Organization), ASN: asn,
	}), nil
}

func splitASNOrganization(value string) (asn, organization string) {
	value = strings.TrimSpace(value)
	parts := strings.Fields(value)
	if len(parts) > 0 {
		if asn = normalizeASN(parts[0]); asn != "" {
			return asn, strings.TrimSpace(strings.TrimPrefix(value, parts[0]))
		}
	}
	return "", value
}

func fetchSeeIPInfo(ctx context.Context, ip string) (*ISPInfo, error) {
	return fetchSeeIPInfoWithClients(ctx, ip, ispAPIHTTPClients)
}

func fetchSeeIPInfoWithClients(ctx context.Context, ip string, clients []*http.Client) (*ISPInfo, error) {
	u := &url.URL{Scheme: "https", Host: "api.seeip.org", Path: "/geoip/" + ip}
	body, err := apiGetWithClients(ctx, u.String(), clients)
	if err != nil {
		return nil, fmt.Errorf("seeip.org 请求失败: %w", err)
	}
	return parseSeeIPInfo(ip, body)
}

type noToolkitIPResponse struct {
	Query   string          `json:"query"`
	ASN     json.RawMessage `json:"asn"`
	ASNName string          `json:"asn_name"`
	OrgName string          `json:"org_name"`
	Country string          `json:"country"`
	Error   string          `json:"error"`
}

func parseNoToolkitIPInfo(ip string, body []byte) (*ISPInfo, error) {
	var data noToolkitIPResponse
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("NoToolkit: 解析响应失败: %w", err)
	}
	if data.Error != "" {
		return nil, fmt.Errorf("NoToolkit: %s", data.Error)
	}
	if data.Query != "" && data.Query != ip {
		responseIP, targetIP := net.ParseIP(data.Query), net.ParseIP(ip)
		if responseIP == nil || targetIP == nil || !responseIP.Equal(targetIP) {
			return nil, errors.New("NoToolkit: 响应 IP 与查询目标不一致")
		}
	}
	asn := rawJSONNumber(data.ASN)
	if asn == "" {
		return nil, errors.New("NoToolkit: 响应中没有 ASN 信息")
	}
	return classifyISP("NoToolkit", ispSignals{
		IP: firstNonEmpty(data.Query, ip), ASN: asn, ASNCC: data.Country,
		Org: firstNonEmpty(data.OrgName, data.ASNName),
	}), nil
}

func fetchNoToolkitIPInfo(ctx context.Context, ip string) (*ISPInfo, error) {
	return fetchNoToolkitIPInfoWithClients(ctx, ip, ispAPIHTTPClients)
}

func fetchNoToolkitIPInfoWithClients(ctx context.Context, ip string, clients []*http.Client) (*ISPInfo, error) {
	u := &url.URL{Scheme: "https", Host: "api.notoolkit.com", Path: "/v1/ip/" + ip}
	body, err := apiGetWithClients(ctx, u.String(), clients)
	if err != nil {
		return nil, fmt.Errorf("NoToolkit 请求失败: %w", err)
	}
	return parseNoToolkitIPInfo(ip, body)
}

type ipInfoResponse struct {
	IP             string          `json:"ip"`
	CountryCode    string          `json:"country"`
	Country        string          `json:"country_name"`
	ASN            json.RawMessage `json:"asn"`
	ASName         string          `json:"as_name"`
	ISP            string          `json:"isp"`
	Org            string          `json:"org"`
	ConnectionType string          `json:"connection_type"`
	UserType       string          `json:"user_type"`
	IsAnycast      bool            `json:"is_anycast"`
}

func parseIPInfoType(userType, connectionType string) (companyType, asnType string, mobile bool) {
	switch strings.ToLower(strings.TrimSpace(userType)) {
	case "residential":
		return "residential", "", false
	case "cellular", "mobile":
		return "", "", true
	case "business":
		return "business", "business", false
	case "hosting", "datacenter":
		return "hosting", "hosting", false
	case "education", "government", "banking", "military":
		typ := strings.ToLower(strings.TrimSpace(userType))
		return typ, typ, false
	}

	switch strings.ToLower(strings.TrimSpace(connectionType)) {
	case "cellular":
		return "", "", true
	case "corporate":
		return "business", "business", false
	case "cable/dsl", "dialup":
		return "residential", "", false
	default:
		return "", "", false
	}
}

func parseIPInfoResponse(ip string, body []byte) (*ISPInfo, error) {
	var data ipInfoResponse
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("ip-info.com: 解析响应失败: %w", err)
	}
	if data.IP != "" && data.IP != ip {
		responseIP, targetIP := net.ParseIP(data.IP), net.ParseIP(ip)
		if responseIP == nil || targetIP == nil || !responseIP.Equal(targetIP) {
			return nil, errors.New("ip-info.com: 响应 IP 与查询目标不一致")
		}
	}
	companyType, asnType, isMobile := parseIPInfoType(data.UserType, data.ConnectionType)
	if data.IP == "" && data.CountryCode == "" && data.Country == "" && (len(data.ASN) == 0 || string(data.ASN) == "null") && data.ISP == "" && data.ASName == "" && data.Org == "" {
		return nil, errors.New("ip-info.com: 响应中没有可用的 IP 信息")
	}
	return classifyISP("ip-info.com", ispSignals{
		IP: firstNonEmpty(data.IP, ip), CompanyType: companyType, ASNType: asnType,
		IsMobile: isMobile, IsAnycast: data.IsAnycast,
		LocationCC: data.CountryCode, Country: data.Country,
		Org: firstNonEmpty(data.ISP, data.ASName, data.Org), ASN: rawJSONNumber(data.ASN),
	}), nil
}

func fetchIPInfo(ctx context.Context, ip string) (*ISPInfo, error) {
	return fetchIPInfoWithClients(ctx, ip, ispAPIHTTPClients)
}

func fetchIPInfoWithClients(ctx context.Context, ip string, clients []*http.Client) (*ISPInfo, error) {
	u := &url.URL{Scheme: "https", Host: "ip-info.com", Path: "/json"}
	q := u.Query()
	q.Set("ip", ip)
	u.RawQuery = q.Encode()
	body, err := apiGetWithClients(ctx, u.String(), clients)
	if err != nil {
		return nil, fmt.Errorf("ip-info.com 请求失败: %w", err)
	}
	return parseIPInfoResponse(ip, body)
}

// GetIPAPIIsBatchContext uses ipapi.is's keyed bulk endpoint. The provider
// accepts up to 100 IP addresses per POST and returns an object keyed by IP.
// The function is deliberately separate from GetISPInfoContext so other
// providers and anonymous lookups keep their existing fallback semantics.
func GetIPAPIIsBatchContext(parent context.Context, ips []string, keyList string) (map[string]*ISPInfo, error) {
	return getIPAPIIsBatchWithClients(parent, ips, keyList, ispAPIHTTPClients)
}

func getIPAPIIsBatchWithClients(parent context.Context, ips []string, keyList string, clients []*http.Client) (map[string]*ISPInfo, error) {
	keys := splitAPIKeys(keyList)
	if len(keys) == 0 {
		return nil, errors.New("ipapi.is 批量查询需要配置 API Key")
	}
	clean := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		clean = append(clean, ip)
	}
	if len(clean) == 0 {
		return map[string]*ISPInfo{}, nil
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, ispAPITotalTimeout)
	defer cancel()

	var errs []error
	for _, key := range keys {
		all := make(map[string]*ISPInfo, len(clean))
		var keyErr error
		for start := 0; start < len(clean); start += 100 {
			end := min(start+100, len(clean))
			batch, err := fetchIPAPIIsBatchWithClients(ctx, clean[start:end], key, clients)
			for ip, info := range batch {
				all[ip] = info
			}
			if err != nil {
				keyErr = errors.Join(keyErr, err)
				if ctx.Err() != nil || shouldStopIPAPIKeyRotation(err) {
					break
				}
			}
		}
		if len(all) == len(clean) {
			return all, nil
		}
		if keyErr != nil {
			errs = append(errs, keyErr)
		}
		if len(all) > 0 {
			// Preserve records already returned by the API. A non-nil error tells
			// the caller that the batch itself failed and should not trigger a
			// second wave of per-IP requests.
			return all, errors.Join(errs...)
		}
		if ctx.Err() != nil || shouldStopIPAPIKeyRotation(keyErr) {
			return nil, errors.Join(errs...)
		}
	}
	if len(errs) == 0 {
		return nil, errors.New("ipapi.is 批量响应未包含请求的 IP")
	}
	return nil, errors.Join(errs...)
}

func fetchIPAPIIsBatchWithClients(ctx context.Context, ips []string, key string, clients []*http.Client) (map[string]*ISPInfo, error) {
	payload, err := json.Marshal(struct {
		IPs []string `json:"ips"`
		Key string   `json:"key"`
	}{IPs: ips, Key: key})
	if err != nil {
		return nil, fmt.Errorf("ipapi.is: 编码批量请求失败: %w", err)
	}
	body, err := apiPostJSONWithClients(ctx, "https://api.ipapi.is/", payload, clients)
	if err != nil {
		return nil, fmt.Errorf("ipapi.is 批量请求失败: %w", err)
	}
	var response map[string]json.RawMessage
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, fmt.Errorf("ipapi.is: 解析批量响应失败: %w", err)
	}
	if rawErr, ok := response["error"]; ok {
		var message string
		if json.Unmarshal(rawErr, &message) == nil && strings.TrimSpace(message) != "" {
			return nil, fmt.Errorf("ipapi.is: API 返回错误: %s", message)
		}
	}
	results := make(map[string]*ISPInfo, len(ips))
	for _, ip := range ips {
		raw, ok := response[ip]
		if !ok || len(raw) == 0 || string(raw) == "null" {
			continue
		}
		info, err := parseIPAPIIsInfo(ip, raw)
		if err != nil {
			return results, fmt.Errorf("ipapi.is: %s: %w", ip, err)
		}
		results[ip] = info
	}
	if len(results) == 0 {
		return nil, errors.New("ipapi.is: 批量响应未包含任何请求 IP")
	}
	return results, nil
}

type ipLocateResponse struct {
	IP          string `json:"ip"`
	CountryCode string `json:"country_code"`
	ASN         struct {
		ASN         string `json:"asn"`
		Name        string `json:"name"`
		CountryCode string `json:"country_code"`
		Type        string `json:"type"`
	} `json:"asn"`
	Company struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"company"`
}

func fetchIPLocate(ctx context.Context, ip, key string) (*ISPInfo, error) {
	u := &url.URL{Scheme: "https", Host: "iplocate.io", Path: "/api/lookup"}
	if ip != "" {
		u.Path += "/" + ip
	}
	q := u.Query()
	q.Set("apikey", key)
	u.RawQuery = q.Encode()
	body, err := apiGet(ctx, u.String())
	if err != nil {
		return nil, fmt.Errorf("iplocate.io: %w", err)
	}
	var data ipLocateResponse
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("iplocate.io: 解析响应失败: %w", err)
	}
	if data.Company.Type == "" && data.ASN.Type == "" && data.CountryCode == "" {
		return nil, errors.New("iplocate.io: 响应数据为空")
	}
	return classifyISP("iplocate.io", ispSignals{
		IP: data.IP, CompanyType: data.Company.Type, ASNType: data.ASN.Type,
		LocationCC: data.CountryCode, ASNCC: data.ASN.CountryCode,
		Org: firstNonEmpty(data.Company.Name, data.ASN.Name), ASN: data.ASN.ASN,
	}), nil
}

type ipDataResponse struct {
	IP          string `json:"ip"`
	CountryCode string `json:"country_code"`
	ASN         struct {
		ASN         json.RawMessage `json:"asn"`
		Name        string          `json:"name"`
		Org         string          `json:"org"`
		CountryCode string          `json:"country_code"`
		Type        string          `json:"type"`
	} `json:"asn"`
}

func fetchIPData(ctx context.Context, ip, key string) (*ISPInfo, error) {
	u := &url.URL{Scheme: "https", Host: "api.ipdata.co", Path: "/"}
	if ip != "" {
		u.Path += ip
	}
	q := u.Query()
	q.Set("api-key", key)
	u.RawQuery = q.Encode()
	body, err := apiGet(ctx, u.String())
	if err != nil {
		return nil, fmt.Errorf("ipdata.co: %w", err)
	}
	var data ipDataResponse
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("ipdata.co: 解析响应失败: %w", err)
	}
	normalized := normalizeIPDataType(data.ASN.Type)
	return classifyISP("ipdata.co", ispSignals{
		IP: data.IP, CompanyType: normalized, ASNType: normalized,
		LocationCC: data.CountryCode, ASNCC: data.ASN.CountryCode,
		Org: firstNonEmpty(data.ASN.Org, data.ASN.Name), ASN: rawJSONNumber(data.ASN.ASN),
	}), nil
}

func normalizeIPDataType(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "edu":
		return "education"
	case "gov":
		return "government"
	case "mil":
		return "military"
	case "unknown", "":
		return ""
	default:
		return strings.ToLower(strings.TrimSpace(value))
	}
}

type proxyCheckResponse struct {
	Location struct {
		CountryCode string `json:"country_code"`
	} `json:"location"`
	Network struct {
		ASN          string `json:"asn"`
		Provider     string `json:"provider"`
		Organisation string `json:"organisation"`
		Type         string `json:"type"`
	} `json:"network"`
}

func fetchProxyCheck(ctx context.Context, ip, key string) (*ISPInfo, error) {
	u := &url.URL{Scheme: "https", Host: "proxycheck.io", Path: "/v3/" + ip}
	q := u.Query()
	q.Set("key", key)
	q.Set("asn", "1")
	u.RawQuery = q.Encode()
	body, err := apiGet(ctx, u.String())
	if err != nil {
		return nil, fmt.Errorf("proxycheck.io: %w", err)
	}
	return parseProxyCheckResponse(ip, body)
}

func parseProxyCheckResponse(ip string, body []byte) (*ISPInfo, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("proxycheck.io: 解析响应失败: %w", err)
	}
	if statusData, ok := raw["status"]; ok {
		var status string
		_ = json.Unmarshal(statusData, &status)
		// ProxyCheck v3 treats "warning" as a successful response with a notice.
		if status != "ok" && status != "warning" {
			return nil, fmt.Errorf("proxycheck.io: status=%s", status)
		}
	}
	item, ok := raw[ip]
	if !ok {
		return nil, errors.New("proxycheck.io: 响应中未找到目标 IP")
	}
	var data proxyCheckResponse
	if err := json.Unmarshal(item, &data); err != nil {
		return nil, fmt.Errorf("proxycheck.io: 解析 IP 结果失败: %w", err)
	}
	var in ispSignals
	in.IP = ip
	in.LocationCC = data.Location.CountryCode
	in.ASN = data.Network.ASN
	in.Org = firstNonEmpty(data.Network.Provider, data.Network.Organisation)
	switch strings.ToLower(strings.TrimSpace(data.Network.Type)) {
	case "residential":
		in.CompanyType, in.ASNType = "isp", "isp"
	case "business":
		in.CompanyType, in.ASNType = "business", "business"
	case "wireless":
		in.IsMobile = true
	case "hosting":
		in.CompanyType, in.ASNType = "hosting", "hosting"
	}
	return classifyISP("proxycheck.io", in), nil
}

// GetISPInfo queries configured providers and falls back to free GeoIP APIs.
func GetISPInfo(ip string, keys ISPAPIKeys) (*ISPInfo, error) {
	return GetISPInfoContext(context.Background(), ip, keys)
}

// GetISPInfoContext tries configured providers first, then no-key GeoIP providers.
// It enriches the first concrete classification with matching ASN metadata when available.
func GetISPInfoContext(parent context.Context, ip string, keys ISPAPIKeys) (*ISPInfo, error) {
	type provider struct {
		name  string
		fetch func(context.Context) (*ISPInfo, error)
	}
	primary := make([]provider, 0, 4)
	fallback := make([]provider, 0, 4)
	for _, key := range splitAPIKeys(keys.IPAPI) {
		apiKey := key
		primary = append(primary, provider{name: "ipapi.is", fetch: func(ctx context.Context) (*ISPInfo, error) {
			return fetchIPAPIIs(ctx, ip, apiKey)
		}})
	}
	if key := strings.TrimSpace(keys.IPData); key != "" {
		primary = append(primary, provider{name: "ipdata.co", fetch: func(ctx context.Context) (*ISPInfo, error) { return fetchIPData(ctx, ip, key) }})
	}
	if key := strings.TrimSpace(keys.IPLocate); key != "" {
		primary = append(primary, provider{name: "iplocate.io", fetch: func(ctx context.Context) (*ISPInfo, error) { return fetchIPLocate(ctx, ip, key) }})
	}
	if key := strings.TrimSpace(keys.ProxyCheck); key != "" {
		primary = append(primary, provider{name: "proxycheck.io", fetch: func(ctx context.Context) (*ISPInfo, error) { return fetchProxyCheck(ctx, ip, key) }})
	}
	fallback = append(fallback,
		provider{name: "ip-info.com", fetch: func(ctx context.Context) (*ISPInfo, error) {
			return fetchIPInfo(ctx, ip)
		}},
		provider{name: "NoToolkit", fetch: func(ctx context.Context) (*ISPInfo, error) {
			return fetchNoToolkitIPInfo(ctx, ip)
		}},
		provider{name: "seeip.org", fetch: func(ctx context.Context) (*ISPInfo, error) {
			return fetchSeeIPInfo(ctx, ip)
		}},
		provider{name: "ipapi.is 匿名接口", fetch: func(ctx context.Context) (*ISPInfo, error) {
			return fetchIPAPIIs(ctx, ip, "")
		}},
	)
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, ispAPITotalTimeout)
	defer cancel()

	var bestPartial *ISPInfo
	var providerErrors []error
	try := func(p provider) *ISPInfo {
		if err := ctx.Err(); err != nil {
			providerErrors = append(providerErrors, err)
			return nil
		}
		info, err := p.fetch(ctx)
		if err != nil {
			providerErrors = append(providerErrors, fmt.Errorf("%s: %w", p.name, err))
			return nil
		}
		if info == nil {
			return nil
		}
		if info.Details != "" && info.Type != "unknown" {
			bestPartial = mergeISPInfo(bestPartial, info)
			return bestPartial
		}
		if hasISPMetadata(info) {
			bestPartial = mergeISPInfo(bestPartial, info)
		}
		return nil
	}

	if len(primary) > 0 {
		start := int(ispProviderCounter.Add(1)-1) % len(primary)
		for offset := 0; offset < len(primary); offset++ {
			if info := try(primary[(start+offset)%len(primary)]); info != nil {
				return info, nil
			}
		}
	}
	for _, p := range fallback {
		if info := try(p); info != nil && info.NativeKnown {
			return info, nil
		}
		// IP Info supplies the usable network classification first. Always give
		// NoToolkit one chance to add the ASN registrant country before stopping.
		if p.name == "NoToolkit" && bestPartial != nil && (bestPartial.NativeKnown ||
			(bestPartial.Type != "unknown" && bestPartial.CountryCode != "" && bestPartial.Org != "" && bestPartial.ASN != "")) {
			break
		}
	}
	if bestPartial != nil {
		return bestPartial, nil
	}
	if len(providerErrors) > 0 {
		return nil, errors.Join(providerErrors...)
	}
	return nil, nil
}

func hasISPMetadata(info *ISPInfo) bool {
	return info != nil && (info.CountryCode != "" || info.Country != "" || info.Org != "" || info.ASN != "" || info.ASNCountryCode != "")
}

func mergeISPInfo(current, next *ISPInfo) *ISPInfo {
	if current == nil {
		return next
	}
	if next == nil {
		return current
	}
	// Do not combine network classification and ASN registration data when
	// providers disagree about the announcing ASN.
	if current.ASN != "" && next.ASN != "" && normalizeASN(current.ASN) != normalizeASN(next.ASN) {
		if current.Type != "" && current.Type != "unknown" {
			return current
		}
		if next.Type != "" && next.Type != "unknown" {
			return next
		}
		if current.CountryCode != "" {
			return current
		}
		return next
	}
	merged := *current
	if merged.IP == "" {
		merged.IP = next.IP
	}
	if merged.CountryCode == "" {
		merged.CountryCode = next.CountryCode
	}
	if merged.Country == "" {
		merged.Country = next.Country
	}
	if merged.Org == "" {
		merged.Org = next.Org
	}
	if merged.ASN == "" {
		merged.ASN = next.ASN
	}
	if merged.Type == "" || merged.Type == "unknown" {
		if next.Type != "" && next.Type != "unknown" {
			merged.Type, merged.Details = next.Type, next.Details
		}
	}
	if merged.Source != "" && next.Source != "" && merged.Source != next.Source {
		merged.Source += " + " + next.Source
	} else if merged.Source == "" {
		merged.Source = next.Source
	}

	// The location country and ASN registrant country describe different
	// things; compare them only after the ASN match above.
	if merged.ASNCountryCode == "" {
		merged.ASNCountryCode = next.ASNCountryCode
	}
	if merged.CountryCode != "" && merged.ASNCountryCode != "" {
		merged.NativeKnown = true
		merged.IsNative = strings.EqualFold(merged.CountryCode, merged.ASNCountryCode)
	} else if !merged.NativeKnown && next.NativeKnown {
		merged.NativeKnown, merged.IsNative = true, next.IsNative
	}
	return &merged
}

func splitAPIKeys(value string) []string {
	parts := strings.Split(value, ",")
	keys := make([]string, 0, len(parts))
	for _, part := range parts {
		if key := strings.TrimSpace(part); key != "" {
			keys = append(keys, key)
		}
	}
	return keys
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func rawJSONNumber(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	var number json.Number
	if json.Unmarshal(raw, &number) == nil {
		return number.String()
	}
	return strings.Trim(string(raw), `"`)
}

func normalizeASN(value string) string {
	value = strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(value), "AS"))
	if number, err := strconv.ParseUint(value, 10, 32); err == nil {
		return "AS" + strconv.FormatUint(number, 10)
	}
	return ""
}

// AbbreviateISPOrg keeps the compact organization labels used by the legacy CSV output.
func AbbreviateISPOrg(org string) string {
	mappings := map[string]string{
		"sk broadband": "SKB", "cmb": "CMB", "taegu": "CMB", "spectrum": "CFS",
		"cloudflare": "CF", "bigcommerce": "BigC", "tcloudnet": "TCN", "amazon": "AWS",
		"linked": "Lin", "porsche": "Porsche", "tencent": "Tencent", "alibaba": "ALi",
		"oracle": "Oracle", "powercomm": "LG", "powervis": "LG", "zdm network": "ZDM",
		"cogent": "Cog", "kirino": "Kirino", "microsoft": "Microsoft", "it7": "IT7",
		"cluster": "Cluster", "m247": "M247", "multacom": "MUL", "dimt": "DMIT",
		"chunghwa": "CHT", "pittqiao": "PIQ",
	}
	lower := strings.ToLower(org)
	for key, value := range mappings {
		if strings.Contains(lower, key) {
			return value
		}
	}
	runes := []rune(strings.TrimSpace(org))
	if len(runes) > 5 {
		return strings.ToUpper(string(runes[:3]))
	}
	return strings.ToUpper(string(runes))
}
