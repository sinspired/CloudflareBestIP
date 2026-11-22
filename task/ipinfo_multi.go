package task

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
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
	IP          string `json:"ip"`
	Type        string `json:"type"`
	Details     string `json:"details"`
	IsNative    bool   `json:"isNative"`
	NativeKnown bool   `json:"nativeKnown"`
	IsDualISP   bool   `json:"isDualISP"`
	Source      string `json:"source"`
	CountryCode string `json:"countryCode"`
	Org         string `json:"org,omitempty"`
	ASN         string `json:"asn,omitempty"`
}

type ispSignals struct {
	IP          string
	CompanyType string
	ASNType     string
	IsMobile    bool
	LocationCC  string
	ASNCC       string
	Org         string
	ASN         string
}

var ispProviderCounter atomic.Uint64

const (
	ispAPIRequestTimeout = 3 * time.Second
	ispAPITotalTimeout   = 10 * time.Second
	ispAPIMaxResponse    = 1 << 20
)

func classifyISP(source string, in ispSignals) *ISPInfo {
	info := &ISPInfo{IP: in.IP, Source: source}
	info.CountryCode = strings.ToUpper(strings.TrimSpace(in.LocationCC))
	companyType := strings.ToLower(strings.TrimSpace(in.CompanyType))
	asnType := strings.ToLower(strings.TrimSpace(in.ASNType))
	if companyType == "" && asnType == "" && !in.IsMobile {
		return info
	}
	if in.LocationCC != "" && in.ASNCC != "" {
		info.NativeKnown = true
		info.IsNative = strings.EqualFold(strings.TrimSpace(in.LocationCC), strings.TrimSpace(in.ASNCC))
	}
	info.IsDualISP = companyType == "isp" && asnType == "isp"
	info.Org = strings.TrimSpace(in.Org)
	info.ASN = normalizeASN(in.ASN)
	switch {
	case in.IsMobile || companyType == "mobile" || asnType == "mobile":
		info.Type, info.Details = "mobile", "移动"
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
	case companyType == "hosting" && asnType == "isp":
		info.Type, info.Details = "residential", "住宅拨号"
	case info.IsDualISP:
		info.Type, info.Details = "residential", "住宅"
	case companyType == "hosting" || asnType == "hosting":
		info.Type, info.Details = "hosting", "机房"
	default:
		info.Type, info.Details = "unknown", "未知"
	}
	return info
}

func apiGet(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %w", err)
	}
	req.Header.Set("User-Agent", "CloudflareBestIP/ip-info")
	client := &http.Client{Timeout: ispAPIRequestTimeout}
	resp, err := client.Do(req)
	if err != nil {
		// Do not include url.Error.Error(): it embeds the full query string and can leak API keys.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return nil, fmt.Errorf("网络请求失败: %w", urlErr.Err)
		}
		return nil, fmt.Errorf("网络请求失败: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, ispAPIMaxResponse+1))
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}
	if len(body) > ispAPIMaxResponse {
		return nil, errors.New("API 响应超过 1 MiB 限制")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Do not echo response bodies; some APIs may include request details in errors.
		return nil, fmt.Errorf("API 返回 HTTP %d", resp.StatusCode)
	}
	return body, nil
}

type ipapiIsResponse struct {
	IP       string          `json:"ip"`
	IsMobile bool            `json:"is_mobile"`
	Company  json.RawMessage `json:"company"`
	ASN      json.RawMessage `json:"asn"`
	Location struct {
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
		return nil, fmt.Errorf("ipapi.is: %w", err)
	}
	var data ipapiIsResponse
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("ipapi.is: 解析响应失败: %w", err)
	}
	companyName, companyType := decodeIPAPICompany(data.Company)
	asn, asnOrg, asnCountry, asnType := decodeIPAPIASN(data.ASN)
	return classifyISP("ipapi.is", ispSignals{
		IP: data.IP, CompanyType: companyType, ASNType: asnType,
		IsMobile: data.IsMobile, LocationCC: data.Location.CountryCode,
		ASNCC: asnCountry, Org: firstNonEmpty(companyName, asnOrg), ASN: asn,
	}), nil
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

// GetISPInfo preserves the historical ipapi.is lookup when no API key is configured.
func GetISPInfo(ip string, keys ISPAPIKeys) (*ISPInfo, error) {
	return GetISPInfoContext(context.Background(), ip, keys)
}

// GetISPInfoContext queries enabled providers in a rotating order. It returns the
// first concrete classification and retains country-only data as a fallback.
func GetISPInfoContext(parent context.Context, ip string, keys ISPAPIKeys) (*ISPInfo, error) {
	type provider struct {
		name  string
		fetch func(context.Context) (*ISPInfo, error)
	}
	primary := make([]provider, 0, 4)
	fallback := make([]provider, 0, 1)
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
	if len(splitAPIKeys(keys.IPAPI)) == 0 {
		// Preserve the historical anonymous ipapi.is call as a last-resort provider.
		fallback = append(fallback, provider{name: "ipapi.is", fetch: func(ctx context.Context) (*ISPInfo, error) {
			return fetchIPAPIIs(ctx, ip, "")
		}})
	}
	if len(primary) == 0 && len(fallback) == 0 {
		return nil, nil
	}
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
			return info
		}
		if info.CountryCode != "" && bestPartial == nil {
			bestPartial = info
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
		if info := try(p); info != nil {
			return info, nil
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
