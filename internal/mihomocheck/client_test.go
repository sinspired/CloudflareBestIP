// SPDX-License-Identifier: GPL-3.0-only
package mihomocheck

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func testResponse(req *http.Request, status int, body string, headers http.Header) *http.Response {
	if headers == nil {
		headers = make(http.Header)
	}
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     headers,
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

func TestCheckCloudflareDetailedDistinguishesTraceFromTransport(t *testing.T) {
	t.Run("Cloudflare 204 succeeds without trace lookup", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method != http.MethodHead || req.URL.Host != "cp.cloudflare.com" || req.URL.Path != "/generate_204" {
				t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
			}
			return testResponse(req, http.StatusNoContent, "", nil), nil
		})}
		ok, received, status, location, exitIP, err := checkCloudflareDetailed(client, nil)
		if err != nil || !ok || !received || status != http.StatusNoContent || location != "" || exitIP != "" {
			t.Fatalf("checkCloudflareDetailed() = %t, %t, %d, %q, %q, %v", ok, received, status, location, exitIP, err)
		}
	})

	t.Run("fallback trace succeeds after 204 probe fails", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch {
			case req.URL.Host == "cp.cloudflare.com":
				return testResponse(req, http.StatusForbidden, "blocked", nil), nil
			case req.URL.Host == "trace.test" && req.URL.Path == "/cdn-cgi/trace":
				return testResponse(req, http.StatusOK, "ip=203.0.113.8\nloc=JP\n", nil), nil
			default:
				t.Fatalf("unexpected request URL: %s", req.URL)
				return nil, nil
			}
		})}
		ok, received, status, location, exitIP, err := checkCloudflareDetailed(client, []string{"https://trace.test"})
		if err != nil || !ok || !received || status != http.StatusOK || location != "JP" || exitIP != "203.0.113.8" {
			t.Fatalf("checkCloudflareDetailed() = %t, %t, %d, %q, %q, %v", ok, received, status, location, exitIP, err)
		}
	})

	t.Run("HTTP response without valid trace", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return testResponse(req, http.StatusForbidden, "blocked", nil), nil
		})}
		ok, received, status, _, _, err := checkCloudflareDetailed(client, []string{"https://trace.test"})
		if err == nil || ok || !received || status != http.StatusForbidden {
			t.Fatalf("checkCloudflareDetailed() = %t, %t, %d, %v", ok, received, status, err)
		}
	})

	t.Run("no HTTP response", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("failed to dial WebSocket: unexpected status: 502 Bad Gateway")
		})}
		ok, received, status, _, _, err := checkCloudflareDetailed(client, []string{"https://trace.test"})
		if err == nil || ok || received || status != 0 {
			t.Fatalf("checkCloudflareDetailed() = %t, %t, %d, %v", ok, received, status, err)
		}
	})
}

func TestCheckGoogleGenerate204UsesOnlyExactEndpoint(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", req.Method)
		}
		if req.URL.Scheme != "https" || req.URL.Host != "www.google.com" || req.URL.Path != "/generate_204" {
			t.Fatalf("unexpected endpoint: %s", req.URL)
		}
		return testResponse(req, http.StatusNoContent, "", nil), nil
	})}
	if err := CheckGoogleGenerate204(context.Background(), client); err != nil {
		t.Fatalf("CheckGoogleGenerate204() error = %v", err)
	}
	if calls != 1 {
		t.Fatalf("request count = %d, want exactly one", calls)
	}
}

func TestCheckGoogleGenerate204RejectsAnyStatusOtherThan204(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusForbidden, http.StatusFound, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return testResponse(req, status, "not a 204 response", nil), nil
			})}
			err := CheckGoogleGenerate204(context.Background(), client)
			if err == nil {
				t.Fatalf("CheckGoogleGenerate204() unexpectedly accepted HTTP %d", status)
			}
		})
	}
}

func TestCheckGoogleGenerate204DoesNotFollowRedirects(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		header := make(http.Header)
		header.Set("Location", "https://example.com/login")
		return testResponse(req, http.StatusFound, "", header), nil
	})}
	err := CheckGoogleGenerate204(context.Background(), client)
	if err == nil {
		t.Fatal("redirect response must not pass liveness")
	}
	if calls != 1 {
		t.Fatalf("request count = %d, want one request without following redirect", calls)
	}
}

func TestCheckGoogleRequiresBoth204Endpoints(t *testing.T) {
	var endpoints []string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodHead {
			t.Fatalf("method = %s, want HEAD", req.Method)
		}
		endpoints = append(endpoints, req.URL.Host)
		return testResponse(req, http.StatusNoContent, "", nil), nil
	})}
	ok, err := CheckGoogle(client)
	if err != nil || !ok {
		t.Fatalf("CheckGoogle() = %t, %v", ok, err)
	}
	if strings.Join(endpoints, ",") != "gstatic.com,www.google.com" {
		t.Fatalf("endpoints = %v", endpoints)
	}
}

func TestCheckYouTubeRedirectToSorryMarksCN(t *testing.T) {
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			header := make(http.Header)
			header.Set("Location", "https://www.google.com/sorry/index")
			return testResponse(req, http.StatusFound, "", header), nil
		}),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	region, err := CheckYoutube(client)
	if err != nil || region != "CN" {
		t.Fatalf("CheckYoutube() = %q, %v; want CN", region, err)
	}
}

func TestCheckNetflixRequiresHTTP200(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/title/81280792" {
			t.Fatalf("path = %s", req.URL.Path)
		}
		return testResponse(req, http.StatusOK, "", nil), nil
	})}
	ok, status, err := CheckNetflix(client)
	if err != nil || !ok || status != http.StatusOK {
		t.Fatalf("CheckNetflix() = %t, %d, %v", ok, status, err)
	}
}

func TestCheckNetflixRejectsNon200(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return testResponse(req, http.StatusNotFound, "", nil), nil
	})}
	ok, status, err := CheckNetflix(client)
	if err != nil || ok || status != http.StatusNotFound {
		t.Fatalf("CheckNetflix() = %t, %d, %v; want false, 404, nil", ok, status, err)
	}
}

func TestParseYouTubePage(t *testing.T) {
	for _, test := range []struct{ body, want string }{
		{`{"INNERTUBE_CONTEXT_GL":"JP"}`, "JP"},
		{`{"INNERTUBE_CONTEXT_GL":"US","message":"Premium is not available in your country"}`, "US⁻"},
		{`<a href="https://www.google.cn">`, "CN"},
	} {
		got := parseYouTubePage([]byte(test.body))
		if got != test.want {
			t.Errorf("parseYouTubePage(%q) = %q; want %q", test.body, got, test.want)
		}
	}
}

func TestParseGeminiStatus(t *testing.T) {
	normal, err := parseGeminiStatus([]byte(`[1,null,null,123,456,"JPN","en"]`))
	if err != nil || normal.Region != "JP" || normal.Access != GeminiAccessNormal {
		t.Fatalf("normal Gemini status = %+v, %v", normal, err)
	}
	blocked, err := parseGeminiStatus([]byte(`[1,null,null,123,456,"CHN","zh"]`))
	if err != nil || blocked.Access != GeminiAccessBlocked {
		t.Fatalf("blocked Gemini status = %+v, %v", blocked, err)
	}
	suspectBody := []byte(`[1,null,null,123,456,"CHN","zh"] [45700351,null,true,null,null,null,"edHLke"] [45631641,null,true,null,null,null,"XgpeRd"]`)
	suspect, err := parseGeminiStatus(suspectBody)
	if err != nil || suspect.Access != GeminiAccessSuspect {
		t.Fatalf("suspect Gemini status = %+v, %v", suspect, err)
	}
	unknown, err := parseGeminiStatus([]byte(`page markup changed`))
	if err != nil || unknown.Region != "" || unknown.Label() != "无法判定（页面未提供地区标记）" {
		t.Fatalf("unknown Gemini status = %+v, %v", unknown, err)
	}
}

func TestParseTikTokRegion(t *testing.T) {
	got, err := parseTikTokRegion([]byte(`{"region":"JP"}`))
	if err != nil || got != "JP" {
		t.Fatalf("parseTikTokRegion() = %q, %v", got, err)
	}
	if _, err := parseTikTokRegion([]byte(`{"status":"ok"}`)); err == nil {
		t.Fatal("expected missing region marker to fail")
	}
}

func TestOpenAICountryMarkers(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := `{"status":"ok"}`
		if req.URL.Host == "api.openai.com" {
			body = `{"unsupported_country":true}`
		}
		return testResponse(req, http.StatusOK, body, nil), nil
	})}
	cookiesOK, clientOK, cookiesErr, clientErr := CheckOpenAI(client)
	if cookiesErr != nil || clientErr != nil || cookiesOK || !clientOK {
		t.Fatalf("CheckOpenAI() = %t, %t, %v, %v", cookiesOK, clientOK, cookiesErr, clientErr)
	}
}

func TestCheckOpenAIClientTreats403WithoutRestrictionMarkerAsAvailable(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "ios.chat.openai.com" || req.Method != http.MethodGet {
			t.Fatalf("unexpected OpenAI client request: %s %s", req.Method, req.URL)
		}
		wantUA := "Mozilla/5.0 (iPhone; CPU iPhone OS 16_6_0 like Mac OS X) AppleWebKit/537.36 (KHTML, like Gecko) Mobile/16G29 ChatGPT/3.0"
		if req.Header.Get("User-Agent") != wantUA || req.Header.Get("X-Requested-With") != "com.openai.chatgpt" || req.Header.Get("Origin") != "https://chat.openai.com" {
			t.Fatalf("mobile client headers missing or incorrect: %#v", req.Header)
		}
		return testResponse(req, http.StatusForbidden, `{"status":"forbidden"}`, nil), nil
	})}
	ok, err := CheckOpenAIClient(client)
	if err != nil || !ok {
		t.Fatalf("CheckOpenAIClient() = %t, %v; want true, nil for an unmarked HTTP 403 body", ok, err)
	}
}

func TestCheckOpenAIClientRejectsRegionMarkersRegardlessOfStatus(t *testing.T) {
	for _, body := range []string{`{"error":"unsupported_country"}`, `{"message":"VPN restricted"}`} {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return testResponse(req, http.StatusForbidden, body, nil), nil
		})}
		ok, err := CheckOpenAIClient(client)
		if err != nil || ok {
			t.Fatalf("CheckOpenAIClient(%q) = %t, %v; want false, nil", body, ok, err)
		}
	}
}

func TestCheckGoogleStopsWhenGstaticIsNot204(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return testResponse(req, http.StatusForbidden, "", nil), nil
	})}
	ok, err := CheckGoogle(client)
	if err != nil || ok || calls != 1 {
		t.Fatalf("CheckGoogle() = %t, %v; calls=%d", ok, err, calls)
	}
}

func TestCheckTikTokMissingRegionIsUnknown(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return testResponse(req, http.StatusOK, `{"status":"ok"}`, nil), nil
	})}
	region, err := CheckTikTok(client)
	if err != nil || region != "" {
		t.Fatalf("CheckTikTok() = %q, %v; want empty region and nil error", region, err)
	}
}

func TestCheckDisneyReadsSupportedLocation(t *testing.T) {
	responses := []string{
		`{"assertion":"assertion-token"}`,
		`{"refresh_token":"refresh-token"}`,
		`{"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"US"}}}}}`,
	}
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if calls >= len(responses) {
			t.Fatalf("unexpected Disney request %s", req.URL)
		}
		calls++
		return testResponse(req, http.StatusOK, responses[calls-1], nil), nil
	})}
	status, err := checkDisneyDetailed(client, disneyTestEndpoints())
	if err != nil || !status.Determined || !status.Supported || status.Region != "US" || calls != 3 {
		t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
	}
}

func TestCheckDisneyMissingLocationMarkerIsUnknown(t *testing.T) {
	responses := []string{
		`{"assertion":"assertion-token"}`,
		`{"refresh_token":"refresh-token"}`,
		`{"extensions":{"sdk":{"session":{"location":{"countryCode":"US"}}}}}`,
	}
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return testResponse(req, http.StatusOK, responses[calls-1], nil), nil
	})}
	status, err := checkDisneyDetailed(client, disneyTestEndpoints())
	if err != nil || status.Determined || status.Supported {
		t.Fatalf("checkDisneyDetailed() = %+v, %v; want unknown", status, err)
	}
}

func TestCheckDisneyUsesExpectedThreeStepProtocol(t *testing.T) {
	responses := []string{
		`{"assertion":"assertion-token"}`,
		`{"refresh_token":"refresh-token"}`,
		`{"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"US"}}}}}`,
	}
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		defer func() { calls++ }()
		switch calls {
		case 0:
			if req.Method != http.MethodPost || req.URL.Path != "/devices" || req.Header.Get("Content-Type") != "application/json" {
				t.Fatalf("devices request = %s %s, Content-Type=%q", req.Method, req.URL, req.Header.Get("Content-Type"))
			}
		case 1:
			if req.Method != http.MethodPost || req.URL.Path != "/token" || req.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
				t.Fatalf("token request = %s %s, Content-Type=%q", req.Method, req.URL, req.Header.Get("Content-Type"))
			}
			body, err := io.ReadAll(req.Body)
			if err != nil {
				t.Fatal(err)
			}
			values, err := url.ParseQuery(string(body))
			if err != nil {
				t.Fatal(err)
			}
			if values.Get("subject_token") != "assertion-token" || values.Get("subject_token_type") != "urn:bamtech:params:oauth:token-type:device" {
				t.Fatalf("token form values = %#v", values)
			}
		case 2:
			if req.Method != http.MethodPost || req.URL.Path != "/graphql" {
				t.Fatalf("GraphQL request = %s %s", req.Method, req.URL)
			}
			body, err := io.ReadAll(req.Body)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(body), `"refreshToken":"refresh-token"`) {
				t.Fatalf("GraphQL body missing refresh token: %s", body)
			}
		default:
			t.Fatalf("unexpected Disney request: %s", req.URL)
		}
		return testResponse(req, http.StatusOK, responses[calls], nil), nil
	})}
	status, err := checkDisneyDetailed(client, disneyEndpoints{
		Devices: "https://disney.test/devices", Token: "https://disney.test/token", GraphQL: "https://disney.test/graphql",
	})
	if err != nil || !status.Determined || !status.Supported || status.Stage != "graphql" || calls != 3 {
		t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
	}
}

func TestCheckDisneyDetailedDistinguishesTokenAndGraphQLResults(t *testing.T) {
	t.Run("token forbidden location", func(t *testing.T) {
		responses := []string{
			`{"assertion":"assertion-token"}`,
			`{"error_description":"forbidden-location"}`,
		}
		calls := 0
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path == "/graphql" {
				t.Fatal("GraphQL must not be called after forbidden-location")
			}
			if calls >= len(responses) {
				t.Fatalf("unexpected Disney request: %s", req.URL)
			}
			calls++
			return testResponse(req, http.StatusOK, responses[calls-1], nil), nil
		})}
		status, err := checkDisneyDetailed(client, disneyEndpoints{
			Devices: "https://disney.test/devices", Token: "https://disney.test/token", GraphQL: "https://disney.test/graphql",
		})
		if err != nil || !status.Determined || status.Supported || status.Stage != "token" || !strings.Contains(status.Reason, "forbidden-location") || calls != 2 {
			t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
		}
	})

	t.Run("GraphQL supported-location false", func(t *testing.T) {
		responses := []string{
			`{"assertion":"assertion-token"}`,
			`{"refresh_token":"refresh-token"}`,
			`{"extensions":{"sdk":{"session":{"inSupportedLocation":false,"location":{"countryCode":"US"}}}}}`,
		}
		calls := 0
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if calls >= len(responses) {
				t.Fatalf("unexpected Disney request: %s", req.URL)
			}
			calls++
			return testResponse(req, http.StatusOK, responses[calls-1], nil), nil
		})}
		status, err := checkDisneyDetailed(client, disneyEndpoints{
			Devices: "https://disney.test/devices", Token: "https://disney.test/token", GraphQL: "https://disney.test/graphql",
		})
		if err != nil || !status.Determined || status.Supported || !status.Soon || status.Region != "US" || status.Stage != "graphql" || !strings.Contains(status.Reason, "inSupportedLocation=false") || calls != 3 {
			t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
		}
	})
}

func disneyTestEndpoints() disneyEndpoints {
	return disneyEndpoints{
		Devices: "https://disney.test/devices",
		Token:   "https://disney.test/token",
		GraphQL: "https://disney.test/graphql",
	}
}

func TestCheckDisneyUsesJPRegionOverride(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		switch req.URL.Path {
		case "/devices":
			return testResponse(req, http.StatusOK, `{"assertion":"assertion-token"}`, nil), nil
		case "/token":
			return testResponse(req, http.StatusOK, `{"refresh_token":"refresh-token"}`, nil), nil
		case "/":
			return testResponse(req, http.StatusOK, `<script>{"region":"JP"}</script>`, nil), nil
		case "/graphql":
			return testResponse(req, http.StatusOK, `{"extensions":{"sdk":{"session":{"inSupportedLocation":false,"location":{"countryCode":"JP"}}}}}`, nil), nil
		default:
			t.Fatalf("unexpected Disney request: %s", req.URL)
			return nil, nil
		}
	})}
	endpoints := disneyTestEndpoints()
	endpoints.Home = "https://disney.test/"
	status, err := checkDisneyDetailed(client, endpoints)
	if err != nil || !status.Determined || !status.Supported || status.Soon || status.Region != "JP" || calls != 4 {
		t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
	}
}

func TestCheckDisneyFallsBackToHomepageRegionWhenGraphQLFails(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		switch req.URL.Path {
		case "/devices":
			return testResponse(req, http.StatusOK, `{"assertion":"assertion-token"}`, nil), nil
		case "/token":
			return testResponse(req, http.StatusOK, `{"refresh_token":"refresh-token"}`, nil), nil
		case "/":
			if req.Header.Get("Authorization") != "" {
				t.Fatal("homepage request must not include the API authorization header")
			}
			return testResponse(req, http.StatusOK, `<script>{"region":"CA"}</script>`, nil), nil
		case "/graphql":
			return testResponse(req, http.StatusForbidden, `graphql endpoint blocked`, nil), nil
		default:
			t.Fatalf("unexpected Disney request: %s", req.URL)
			return nil, nil
		}
	})}
	endpoints := disneyTestEndpoints()
	endpoints.Home = "https://disney.test/"
	status, err := checkDisneyDetailed(client, endpoints)
	if err != nil || !status.Determined || !status.Supported || status.Region != "CA" || status.Stage != "homepage-fallback" || calls != 4 {
		t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
	}
}

func TestCheckDisneyDetectsNonJSONHTTP403(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Path == "/devices" {
			return testResponse(req, http.StatusOK, `{"assertion":"assertion-token"}`, nil), nil
		}
		if req.URL.Path == "/token" {
			return testResponse(req, http.StatusForbidden, `<html>403 error</html>`, nil), nil
		}
		t.Fatalf("unexpected Disney request after HTTP 403: %s", req.URL)
		return nil, nil
	})}
	status, err := checkDisneyDetailed(client, disneyTestEndpoints())
	if err != nil || !status.Determined || status.Supported || !status.Banned || status.Stage != "token" || calls != 2 {
		t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
	}
}

func TestCheckDisneyUnavailableHomepageIsNotUnlocked(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		switch req.URL.Path {
		case "/devices":
			return testResponse(req, http.StatusOK, `{"assertion":"assertion-token"}`, nil), nil
		case "/token":
			return testResponse(req, http.StatusOK, `{"refresh_token":"refresh-token"}`, nil), nil
		case "/":
			resp := testResponse(req, http.StatusOK, `<html>preview</html>`, nil)
			finalRequest := *req
			finalURL := *req.URL
			finalURL.Path = "/preview/unavailable"
			finalRequest.URL = &finalURL
			resp.Request = &finalRequest
			return resp, nil
		case "/graphql":
			return testResponse(req, http.StatusOK, `{"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"US"}}}}}`, nil), nil
		default:
			t.Fatalf("unexpected Disney request: %s", req.URL)
			return nil, nil
		}
	})}
	endpoints := disneyTestEndpoints()
	endpoints.Home = "https://disney.test/"
	status, err := checkDisneyDetailed(client, endpoints)
	if err != nil || !status.Determined || status.Supported || status.Stage != "homepage" || calls != 4 {
		t.Fatalf("checkDisneyDetailed() = %+v, %v; calls=%d", status, err, calls)
	}
}

func TestGeminiCountryFallbackIncludesEU(t *testing.T) {
	status := CheckGeminiByCountry("DE")
	if status.Region != "DE" || !status.IsEU || status.Access != GeminiAccessNormal {
		t.Fatalf("Gemini fallback = %+v", status)
	}
}

func TestParseGoogleCountryVersion(t *testing.T) {
	for _, test := range []struct{ body, want string }{
		{`<span>Country version:</span><b>Japan</b>`, "JP"},
		{`Country version: United States`, "US"},
		{`Country version: United Arab Emirates`, "AE"},
		{`Country version: Germany`, "DE"},
	} {
		got, err := parseGoogleCountryVersion([]byte(test.body))
		if err != nil || got != test.want {
			t.Errorf("parseGoogleCountryVersion(%q) = %q, %v; want %q", test.body, got, err, test.want)
		}
	}
}

func TestResolveYouTubeRegion(t *testing.T) {
	for _, test := range []struct {
		page, google, want  string
		fallback, noPremium bool
	}{
		{"JP", "JP", "JP", false, false},
		{"US", "JP", "JP", true, false},
		{"", "DE", "DE", true, false},
		{"US⁻", "US", "US", false, true},
		{"US⁻", "JP", "JP", true, true},
		{"CN", "JP", "CN", false, false},
	} {
		got, fallback, noPremium := ResolveYouTubeRegion(test.page, test.google)
		if got != test.want || fallback != test.fallback || noPremium != test.noPremium {
			t.Errorf("ResolveYouTubeRegion(%q, %q) = %q, %t, %t; want %q, %t, %t", test.page, test.google, got, fallback, noPremium, test.want, test.fallback, test.noPremium)
		}
	}
}

func TestOpenAIHTTPErrorWithoutRegionMarkerIsNotSupported(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return testResponse(req, http.StatusServiceUnavailable, `<html>maintenance</html>`, nil), nil
	})}
	if ok, err := CheckOpenAICookies(client); err == nil || ok {
		t.Fatalf("CheckOpenAICookies() = %t, %v; want an error", ok, err)
	}
}

func TestCheckCloudflareFallsBackToValidTraceIP(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case req.Method == http.MethodHead && req.URL.Host == "cp.cloudflare.com" && req.URL.Path == "/generate_204":
			return testResponse(req, http.StatusForbidden, "blocked", nil), nil
		case req.Method == http.MethodGet && req.URL.Path == "/cdn-cgi/trace":
			return testResponse(req, http.StatusOK, "ip=198.51.100.10\nloc=JP\n", nil), nil
		default:
			t.Fatalf("unexpected endpoint: %s %s", req.Method, req.URL)
			return nil, nil
		}
	})}
	ok, region, ip, err := CheckCloudflare(client)
	if err != nil || !ok || region != "JP" || ip != "198.51.100.10" {
		t.Fatalf("CheckCloudflare() = %t, %q, %q, %v", ok, region, ip, err)
	}
}

func TestCheckCloudflareRejectsGenericHTTP200Page(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return testResponse(req, http.StatusOK, "<html>generic page</html>", nil), nil
	})}
	ok, _, _, err := CheckCloudflare(client)
	if err == nil || ok {
		t.Fatalf("CheckCloudflare() = %t, %v; want false and trace marker error", ok, err)
	}
}
