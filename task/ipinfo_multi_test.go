package task

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

type testRoundTripper func(*http.Request) (*http.Response, error)

func (fn testRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func TestAPIGetFallsBackFromSystemProxyToDirectRoute(t *testing.T) {
	var attempts int
	first := &http.Client{Transport: testRoundTripper(func(*http.Request) (*http.Response, error) {
		attempts++
		return nil, errors.New("system proxy unavailable")
	})}
	second := &http.Client{Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
		attempts++
		if req.Header.Get("Accept") != "application/json" {
			t.Errorf("Accept = %q", req.Header.Get("Accept"))
		}
		if !strings.Contains(req.Header.Get("User-Agent"), "Mozilla/5.0") {
			t.Errorf("unexpected User-Agent: %q", req.Header.Get("User-Agent"))
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"ip":"203.0.113.8"}`)),
			Request:    req,
		}, nil
	})}
	body, err := apiGetWithClients(context.Background(), "https://api.ipapi.is/?q=203.0.113.8", []*http.Client{first, second})
	if err != nil {
		t.Fatalf("apiGetWithClients() error = %v", err)
	}
	if string(body) != `{"ip":"203.0.113.8"}` || attempts != 2 {
		t.Fatalf("body=%s attempts=%d", body, attempts)
	}
}

func TestAPIGetDoesNotRetryHTTPStatusErrors(t *testing.T) {
	attempts := 0
	clients := []*http.Client{
		{Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
			attempts++
			return &http.Response{StatusCode: http.StatusTooManyRequests, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("limited")), Request: req}, nil
		})},
		{Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
			attempts++
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
		})},
	}
	_, err := apiGetWithClients(context.Background(), "https://api.ipapi.is/", clients)
	var statusErr ispAPIStatusError
	if !errors.As(err, &statusErr) || statusErr.status != http.StatusTooManyRequests {
		t.Fatalf("expected HTTP 429 without retry, got %v", err)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
}

func TestIPAPIIsBatchStopsKeyRotationWhenNetworkPathFails(t *testing.T) {
	attempts := 0
	client := &http.Client{Transport: testRoundTripper(func(*http.Request) (*http.Response, error) {
		attempts++
		return nil, errors.New("proxy forcibly closed the connection")
	})}

	got, err := getIPAPIIsBatchWithClients(
		context.Background(),
		[]string{"203.0.113.8"},
		"first-key,second-key",
		[]*http.Client{client},
	)
	if err == nil {
		t.Fatal("expected a network error")
	}
	var transportErr *ispAPITransportError
	if !errors.As(err, &transportErr) {
		t.Fatalf("expected ispAPITransportError, got %T: %v", err, err)
	}
	if len(got) != 0 || attempts != 1 {
		t.Fatalf("results=%d attempts=%d, want 0 results and one request", len(got), attempts)
	}
}

func TestIPAPIIsBatchStopsKeyRotationOnForbidden(t *testing.T) {
	attempts := 0
	client := &http.Client{Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
		attempts++
		return &http.Response{
			StatusCode: http.StatusForbidden,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"error":"forbidden"}`)),
			Request:    req,
		}, nil
	})}

	_, err := getIPAPIIsBatchWithClients(
		context.Background(),
		[]string{"203.0.113.8"},
		"first-key,second-key",
		[]*http.Client{client},
	)
	var statusErr ispAPIStatusError
	if !errors.As(err, &statusErr) || statusErr.status != http.StatusForbidden {
		t.Fatalf("expected HTTP 403, got %v", err)
	}
	if attempts != 1 {
		t.Fatalf("attempts=%d, want 1; key rotation must stop on HTTP 403", attempts)
	}
}

func TestIPAPIIsBatchRequestsAndMapsEntries(t *testing.T) {
	const apiKey = "batch-api-key"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/" {
			t.Fatalf("request = %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("Content-Type = %q", r.Header.Get("Content-Type"))
		}
		var request struct {
			IPs []string `json:"ips"`
			Key string   `json:"key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if request.Key != apiKey || !reflect.DeepEqual(request.IPs, []string{"203.0.113.8", "2001:db8::8"}) {
			t.Fatalf("batch body = %#v", request)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"203.0.113.8":{"ip":"203.0.113.8","company":{"name":"Example ISP","type":"isp"},"asn":{"asn":64500,"org":"Example ISP","country":"JP","type":"isp"},"location":{"country_code":"JP"}},
			"2001:db8::8":{"ip":"2001:db8::8","is_mobile":true,"company":{"name":"Mobile Example","type":"mobile"},"location":{"country_code":"US"}},
			"total_elapsed_ms":12
		}`)
	}))
	defer server.Close()

	client := &http.Client{Transport: http.DefaultTransport}
	got, err := fetchIPAPIIsBatchWithClients(context.Background(), []string{"203.0.113.8", "2001:db8::8"}, apiKey, []*http.Client{{Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
		req.URL.Host = strings.TrimPrefix(server.URL, "http://")
		req.URL.Scheme = "http"
		return client.Transport.RoundTrip(req)
	})}})
	if err != nil {
		t.Fatalf("fetchIPAPIIsBatchWithClients() error = %v", err)
	}
	if len(got) != 2 || got["203.0.113.8"].Type != "residential" || got["2001:db8::8"].Type != "mobile" {
		t.Fatalf("unexpected batch results: %#v", got)
	}
}

func TestIPAPIIsBatchHandlesPartialResults(t *testing.T) {
	client := &http.Client{Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodPost {
			t.Fatalf("method = %q", req.Method)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"203.0.113.8":{"ip":"203.0.113.8","location":{"country_code":"JP"}},"total_elapsed_ms":1}`)), Request: req}, nil
	})}
	got, err := fetchIPAPIIsBatchWithClients(context.Background(), []string{"203.0.113.8", "203.0.113.9"}, "key", []*http.Client{client})
	if err != nil {
		t.Fatalf("partial results should be usable: %v", err)
	}
	if len(got) != 1 || got["203.0.113.8"] == nil || got["203.0.113.9"] != nil {
		t.Fatalf("unexpected partial map: %#v", got)
	}
}

func TestClassifyISPPriorityAndResidentialSignals(t *testing.T) {
	tests := []struct {
		name        string
		input       ispSignals
		wantType    string
		wantDetails string
		wantNative  bool
		wantDual    bool
	}{
		{
			name:     "mobile outranks hosting",
			input:    ispSignals{CompanyType: "hosting", ASNType: "hosting", IsMobile: true, LocationCC: "JP", ASNCC: "JP"},
			wantType: "mobile", wantDetails: "移动", wantNative: true,
		},
		{
			name:     "dual isp is residential",
			input:    ispSignals{CompanyType: "isp", ASNType: "isp", LocationCC: "US", ASNCC: "US"},
			wantType: "residential", wantDetails: "住宅", wantNative: true, wantDual: true,
		},
		{
			name:     "hosting company on isp asn is residential dialing",
			input:    ispSignals{CompanyType: "hosting", ASNType: "isp", LocationCC: "JP", ASNCC: "US"},
			wantType: "residential", wantDetails: "住宅拨号", wantNative: false,
		},
		{
			name:     "business outranks hosting",
			input:    ispSignals{CompanyType: "business", ASNType: "hosting"},
			wantType: "business", wantDetails: "商宽",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyISP("test", tt.input)
			if got.Type != tt.wantType || got.Details != tt.wantDetails || got.IsNative != tt.wantNative || got.IsDualISP != tt.wantDual {
				t.Fatalf("classifyISP() = %#v; want type=%q details=%q native=%v dual=%v", got, tt.wantType, tt.wantDetails, tt.wantNative, tt.wantDual)
			}
			wantNativeKnown := tt.input.LocationCC != "" && tt.input.ASNCC != ""
			if got.NativeKnown != wantNativeKnown {
				t.Fatalf("classifyISP().NativeKnown = %v, want %v", got.NativeKnown, wantNativeKnown)
			}
		})
	}
}

func TestNormalizeIPDataType(t *testing.T) {
	for input, want := range map[string]string{
		"edu": "education", "GOV": "government", "mil": "military",
		"hosting": "hosting", "unknown": "", "": "",
	} {
		if got := normalizeIPDataType(input); got != want {
			t.Errorf("normalizeIPDataType(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestAPIGetDoesNotLeakCredentialOrResponseBody(t *testing.T) {
	const secret = "test-api-key-never-log"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, secret, http.StatusForbidden)
	}))
	defer server.Close()

	_, err := apiGet(context.Background(), server.URL+"/?key="+secret)
	if err == nil {
		t.Fatal("apiGet() expected non-2xx response error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("API error leaked credential or response body: %v", err)
	}
}

func TestAbbreviateISPOrg(t *testing.T) {
	if got := AbbreviateISPOrg("Amazon Technologies Inc."); got != "AWS" {
		t.Fatalf("AbbreviateISPOrg() = %q, want AWS", got)
	}
	if got := AbbreviateISPOrg("短名称"); got != "短名称" {
		t.Fatalf("AbbreviateISPOrg() corrupted UTF-8 string: %q", got)
	}
}

func TestDecodeIPAPIKeyedAndAnonymousShapes(t *testing.T) {
	var keyed struct {
		Company json.RawMessage `json:"company"`
		ASN     json.RawMessage `json:"asn"`
	}
	if err := json.Unmarshal([]byte(`{"company":{"name":"Example ISP","type":"isp"},"asn":{"asn":64500,"org":"Example ISP","country":"JP","type":"isp"}}`), &keyed); err != nil {
		t.Fatal(err)
	}
	companyName, companyType := decodeIPAPICompany(keyed.Company)
	asn, org, country, asnType := decodeIPAPIASN(keyed.ASN)
	if companyName != "Example ISP" || companyType != "isp" || asn != "64500" || org != "Example ISP" || country != "JP" || asnType != "isp" {
		t.Fatalf("unexpected keyed ipapi response: %q %q %q %q %q %q", companyName, companyType, asn, org, country, asnType)
	}

	var anonymous struct {
		Company json.RawMessage `json:"company"`
		ASN     json.RawMessage `json:"asn"`
	}
	if err := json.Unmarshal([]byte(`{"company":"Example ISP","asn":"AS64500 Example ISP"}`), &anonymous); err != nil {
		t.Fatal(err)
	}
	companyName, companyType = decodeIPAPICompany(anonymous.Company)
	asn, org, country, asnType = decodeIPAPIASN(anonymous.ASN)
	if companyName != "Example ISP" || companyType != "" || asn != "AS64500" || org != "Example ISP" || country != "" || asnType != "" {
		t.Fatalf("unexpected anonymous ipapi response: %q %q %q %q %q %q", companyName, companyType, asn, org, country, asnType)
	}
}

func TestParseProxyCheckV3NetworkSchema(t *testing.T) {
	body := []byte(`{"status":"warning","203.0.113.8":{"network":{"asn":"AS64500","provider":"Example Hosting","organisation":"Example Org","type":"Hosting"},"location":{"country_code":"JP"},"detections":{"hosting":true}}}`)
	info, err := parseProxyCheckResponse("203.0.113.8", body)
	if err != nil {
		t.Fatalf("parseProxyCheckResponse() error = %v", err)
	}
	if info.Type != "hosting" || info.CountryCode != "JP" || info.ASN != "AS64500" || info.Org != "Example Hosting" {
		t.Fatalf("unexpected proxycheck result: %#v", info)
	}
}

func TestClassifyISPReturnsUnknownWhenProviderOmitsNetworkType(t *testing.T) {
	got := classifyISP("ipapi.is", ispSignals{IP: "203.0.113.8", Org: "Example Network", ASN: "AS64500"})
	if got.Type != "unknown" || got.Details != "未知" || got.Org != "Example Network" || got.ASN != "AS64500" {
		t.Fatalf("classifyISP() = %#v, want explicit unknown with provider metadata", got)
	}
}

func TestClassifyISPUsesIPAPIAddressFlags(t *testing.T) {
	tests := []struct {
		name                  string
		in                    ispSignals
		wantType, wantDetails string
	}{
		{name: "datacenter", in: ispSignals{IP: "203.0.113.1", IsDatacenter: true}, wantType: "hosting", wantDetails: "机房"},
		{name: "vpn takes priority", in: ispSignals{IP: "203.0.113.2", IsDatacenter: true, IsVPN: true}, wantType: "vpn", wantDetails: "VPN 出口"},
		{name: "tor", in: ispSignals{IP: "203.0.113.3", IsTor: true}, wantType: "tor", wantDetails: "Tor 出口"},
		{name: "mobile", in: ispSignals{IP: "203.0.113.4", IsMobile: true}, wantType: "mobile", wantDetails: "移动"},
		{name: "anycast", in: ispSignals{IP: "203.0.113.5", IsAnycast: true}, wantType: "anycast", wantDetails: "任播网络"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyISP("ipapi.is", tt.in)
			if got.Type != tt.wantType || got.Details != tt.wantDetails {
				t.Fatalf("classifyISP() = %#v, want %s / %s", got, tt.wantType, tt.wantDetails)
			}
		})
	}
}

func TestParseIPAPIIsAnonymousCurrentShape(t *testing.T) {
	body := []byte(`{"ip":"8.8.8.8","hostname":"dns.google","is_bogon":false,"company":"Google LLC","asn":"AS15169 Google LLC","city":"Mountain View","region":"California","country":"United States","lat":37.38605,"lon":-122.08385,"timezone":"America/Los_Angeles","docs":"https://ipapi.is/free-tier.html?ref=api"}`)
	info, err := parseIPAPIIsInfo("8.8.8.8", body)
	if err != nil {
		t.Fatalf("parseIPAPIIsInfo() error = %v", err)
	}
	if info.Country != "United States" || info.Org != "Google LLC" || info.ASN != "AS15169" || info.Type != "unknown" {
		t.Fatalf("unexpected anonymous ipapi result: %#v", info)
	}
}

func TestParseSeeIPInfo(t *testing.T) {
	body := []byte(`{"ip":"8.8.8.8","country_code":"US","country":"United States","region":"California","city":"Mountain View","organization":"AS15169 Google LLC"}`)
	info, err := parseSeeIPInfo("8.8.8.8", body)
	if err != nil {
		t.Fatalf("parseSeeIPInfo() error = %v", err)
	}
	if info.IP != "8.8.8.8" || info.CountryCode != "US" || info.Country != "United States" || info.ASN != "AS15169" || info.Org != "Google LLC" || info.Type != "unknown" {
		t.Fatalf("unexpected SeeIP result: %#v", info)
	}
}

func TestParseSeeIPInfoRejectsMismatchedIP(t *testing.T) {
	body := []byte(`{"ip":"1.1.1.1","country_code":"AU","organization":"AS13335 Cloudflare"}`)
	if _, err := parseSeeIPInfo("8.8.8.8", body); err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatalf("expected mismatched IP error, got %v", err)
	}
}

func TestFetchSeeIPInfoUsesTargetIPPath(t *testing.T) {
	client := &http.Client{Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.seeip.org" || req.URL.Path != "/geoip/2001:db8::1" {
			t.Fatalf("request URL = %s, want https://api.seeip.org/geoip/2001:db8::1", req.URL)
		}
		body := `{"ip":"2001:db8::1","country_code":"JP","country":"Japan","organization":"AS64500 Example ISP"}`
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})}
	info, err := fetchSeeIPInfoWithClients(context.Background(), "2001:db8::1", []*http.Client{client})
	if err != nil {
		t.Fatalf("fetchSeeIPInfoWithClients() error = %v", err)
	}
	if info.CountryCode != "JP" || info.ASN != "AS64500" || info.Org != "Example ISP" {
		t.Fatalf("unexpected SeeIP lookup: %#v", info)
	}
}

func TestParseSeeIPInfoUsesNumericASNField(t *testing.T) {
	body := []byte(`{"ip":"208.67.222.222","continent_code":"NA","country":"United States","country_code":"US","region":"Missouri","city":"Wright City","timezone":"America/Chicago","asn":36692,"organization":"OPENDNS"}`)
	info, err := parseSeeIPInfo("208.67.222.222", body)
	if err != nil {
		t.Fatalf("parseSeeIPInfo() error = %v", err)
	}
	if info.CountryCode != "US" || info.Country != "United States" || info.ASN != "AS36692" || info.Org != "OPENDNS" {
		t.Fatalf("SeeIP numeric ASN data was not mapped: %#v", info)
	}
	if info.Type != "unknown" || info.NativeKnown {
		t.Fatalf("SeeIP must not invent network type or ASN country: %#v", info)
	}
}

func TestParseIPInfoResponseMapsFreeNetworkFields(t *testing.T) {
	body := []byte(`{"ip":"8.8.8.8","city":"Mountain View","region":"California","country":"US","country_name":"United States","asn":15169,"as_name":"Google LLC","isp":"Google LLC","org":"Level 3","connection_type":"Corporate","user_type":"hosting","is_anycast":true}`)
	info, err := parseIPInfoResponse("8.8.8.8", body)
	if err != nil {
		t.Fatalf("parseIPInfoResponse() error = %v", err)
	}
	if info.CountryCode != "US" || info.Country != "United States" || info.ASN != "AS15169" || info.Org != "Google LLC" {
		t.Fatalf("IP Info location/network metadata was not mapped: %#v", info)
	}
	if info.Type != "hosting" || info.Details != "机房" {
		t.Fatalf("user_type=hosting should win over is_anycast: %#v", info)
	}
	if info.IsDualISP {
		t.Fatalf("IP Info user_type must not be treated as two independent ISP signals: %#v", info)
	}
	if info.NativeKnown {
		t.Fatalf("IP Info has no ASN country field; native status must remain unknown: %#v", info)
	}
}

func TestParseIPInfoResponseUsesAnycastWhenNetworkTypeIsMissing(t *testing.T) {
	body := []byte(`{"ip":"8.8.8.8","country":"US","country_name":"United States","asn":15169,"as_name":"Google LLC","is_anycast":true}`)
	info, err := parseIPInfoResponse("8.8.8.8", body)
	if err != nil {
		t.Fatalf("parseIPInfoResponse() error = %v", err)
	}
	if info.Type != "anycast" || info.Details != "任播网络" {
		t.Fatalf("is_anycast should be retained when user_type is absent: %#v", info)
	}
	if info.NativeKnown {
		t.Fatalf("is_anycast must not be mistaken for native/broadcast status: %#v", info)
	}
}

func TestParseIPInfoType(t *testing.T) {
	tests := []struct {
		userType, connectionType string
		wantType, wantASNType    string
		wantMobile               bool
	}{
		{userType: "residential", wantType: "residential"},
		{userType: "cellular", wantMobile: true},
		{userType: "business", wantType: "business", wantASNType: "business"},
		{userType: "hosting", wantType: "hosting", wantASNType: "hosting"},
		{connectionType: "Corporate", wantType: "business", wantASNType: "business"},
		{connectionType: "Cable/DSL", wantType: "residential"},
		{connectionType: "Cellular", wantMobile: true},
		{userType: "unknown", connectionType: "unknown"},
	}
	for _, tt := range tests {
		companyType, asnType, mobile := parseIPInfoType(tt.userType, tt.connectionType)
		if companyType != tt.wantType || asnType != tt.wantASNType || mobile != tt.wantMobile {
			t.Errorf("parseIPInfoType(%q, %q) = (%q, %q, %v), want (%q, %q, %v)", tt.userType, tt.connectionType, companyType, asnType, mobile, tt.wantType, tt.wantASNType, tt.wantMobile)
		}
	}
}

func TestFetchIPInfoUsesTargetIPQuery(t *testing.T) {
	client := &http.Client{Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "ip-info.com" || req.URL.Path != "/json" || req.URL.Query().Get("ip") != "2001:4860:4860::8888" {
			t.Fatalf("request URL = %s, want IP Info query for target IPv6", req.URL)
		}
		if req.URL.Query().Has("key") || req.URL.Query().Has("api_key") {
			t.Fatalf("free IP Info request unexpectedly contains an API key: %s", req.URL)
		}
		body := `{"ip":"2001:4860:4860::8888","country":"US","country_name":"United States","asn":15169,"isp":"Google LLC","user_type":"hosting"}`
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})}
	info, err := fetchIPInfoWithClients(context.Background(), "2001:4860:4860::8888", []*http.Client{client})
	if err != nil {
		t.Fatalf("fetchIPInfoWithClients() error = %v", err)
	}
	if info.Type != "hosting" || info.ASN != "AS15169" {
		t.Fatalf("unexpected IP Info result: %#v", info)
	}
}

func TestParseNoToolkitIPInfo(t *testing.T) {
	body := []byte(`{"query":"8.8.8.8","prefix":"8.8.8.0/24","asn":15169,"asn_name":"GOOGLE","org_name":"Google LLC","country":"US","rir":"ARIN"}`)
	info, err := parseNoToolkitIPInfo("8.8.8.8", body)
	if err != nil {
		t.Fatalf("parseNoToolkitIPInfo() error = %v", err)
	}
	if info.IP != "8.8.8.8" || info.ASN != "AS15169" || info.Org != "Google LLC" || info.ASNCountryCode != "US" {
		t.Fatalf("unexpected NoToolkit result: %#v", info)
	}
	if info.CountryCode != "" || info.NativeKnown {
		t.Fatalf("ASN registrant country must not be treated as IP geolocation: %#v", info)
	}
}

func TestFetchNoToolkitIPInfoUsesTargetIPv6Path(t *testing.T) {
	client := &http.Client{Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.notoolkit.com" || req.URL.Path != "/v1/ip/2001:4860:4860::8888" {
			t.Fatalf("request URL = %s, want NoToolkit target IPv6 path", req.URL)
		}
		if req.URL.Query().Has("key") || req.URL.Query().Has("apikey") {
			t.Fatalf("NoToolkit request unexpectedly contains an API key: %s", req.URL)
		}
		body := `{"query":"2001:4860:4860::8888","asn":15169,"asn_name":"GOOGLE","org_name":"Google LLC","country":"US"}`
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})}
	info, err := fetchNoToolkitIPInfoWithClients(context.Background(), "2001:4860:4860::8888", []*http.Client{client})
	if err != nil {
		t.Fatalf("fetchNoToolkitIPInfoWithClients() error = %v", err)
	}
	if info.ASN != "AS15169" || info.ASNCountryCode != "US" {
		t.Fatalf("unexpected NoToolkit lookup: %#v", info)
	}
}

func TestMergeISPInfoCombinesLocationAndASNRegistrationCountry(t *testing.T) {
	asn := classifyISP("NoToolkit", ispSignals{
		IP: "8.8.8.8", ASN: "AS15169", ASNCC: "US", Org: "Google LLC",
	})
	geo, err := parseIPInfoResponse("8.8.8.8", []byte(`{"ip":"8.8.8.8","country":"US","country_name":"United States","asn":15169,"isp":"Google LLC","user_type":"hosting"}`))
	if err != nil {
		t.Fatal(err)
	}

	got := mergeISPInfo(geo, asn)
	if !got.NativeKnown || !got.IsNative {
		t.Fatalf("matching location and ASN countries should be native: %#v", got)
	}
	if got.Type != "hosting" || got.CountryCode != "US" || got.ASNCountryCode != "US" || got.Source != "ip-info.com + NoToolkit" {
		t.Fatalf("free provider data was not combined correctly: %#v", got)
	}
}

func TestMergeISPInfoDoesNotMixDifferentASNs(t *testing.T) {
	asn := classifyISP("NoToolkit", ispSignals{
		IP: "8.8.8.8", ASN: "AS15169", ASNCC: "US", Org: "Google LLC",
	})
	geo, err := parseIPInfoResponse("8.8.8.8", []byte(`{"ip":"8.8.8.8","country":"JP","country_name":"Japan","asn":64500,"isp":"Example ISP","user_type":"residential"}`))
	if err != nil {
		t.Fatal(err)
	}

	got := mergeISPInfo(asn, geo)
	if got.ASN != "AS64500" || got.Org != "Example ISP" || got.Type != "residential" {
		t.Fatalf("mismatched provider records should prefer the classified record: %#v", got)
	}
	if got.NativeKnown || got.ASNCountryCode != "" {
		t.Fatalf("different ASNs must not be used for native-country comparison: %#v", got)
	}
}

func TestMergeISPInfoKeepsClassifiedRecordWhenASNDisagrees(t *testing.T) {
	geo, err := parseIPInfoResponse("8.8.8.8", []byte(`{"ip":"8.8.8.8","country":"US","country_name":"United States","asn":15169,"isp":"Google LLC","user_type":"hosting"}`))
	if err != nil {
		t.Fatal(err)
	}
	asn := classifyISP("NoToolkit", ispSignals{
		IP: "8.8.8.8", ASN: "AS64500", ASNCC: "JP", Org: "Different Network",
	})

	got := mergeISPInfo(geo, asn)
	if got.Type != "hosting" || got.ASN != "AS15169" || got.CountryCode != "US" {
		t.Fatalf("ASN enrichment must not replace a concrete network classification: %#v", got)
	}
	if got.NativeKnown || got.ASNCountryCode != "" {
		t.Fatalf("mismatched ASN country must not be merged: %#v", got)
	}
}
