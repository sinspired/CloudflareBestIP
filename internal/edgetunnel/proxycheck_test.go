package edgetunnel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProxyIPCheckerBuildsRequestAndParsesCurrentResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/check" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		if r.URL.Query().Get("proxyip") != "[2606:4700::1]:443" {
			t.Fatalf("proxyip = %q", r.URL.Query().Get("proxyip"))
		}
		if r.Header.Get("Authorization") != "Bearer secret" {
			t.Fatalf("Authorization token missing: %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true, "proxyIP": "2606:4700::1", "portRemote": 443,
			"inferred_stack": "ipv6_only", "supports_ipv4": false,
			"supports_ipv6": true, "dual_stack": false,
			"responseTime": 132, "colo": "NRT", "message": "valid",
			"timestamp":     "2026-11-22T00:00:00Z",
			"probe_results": map[string]any{"ipv6": map[string]any{"ok": true}},
		})
	}))
	defer server.Close()
	got, err := (ProxyIPChecker{Endpoint: server.URL, Token: "secret"}).Check(context.Background(), "[2606:4700::1]:443")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Success || got.ProxyIP != "2606:4700::1" || got.Colo != "NRT" || !got.SupportsIPv6 {
		t.Fatalf("unexpected result: %#v", got)
	}
	if strings.TrimSpace(string(got.ResponseTime)) != "132" {
		t.Fatalf("responseTime = %s", got.ResponseTime)
	}
}

func TestProxyIPCheckerEndpointURLAcceptsDomain(t *testing.T) {
	checker := ProxyIPChecker{Endpoint: "https://api.example.com/custom"}
	got, err := checker.endpointURL("/check")
	if err != nil {
		t.Fatalf("endpointURL rejected domain endpoint: %v", err)
	}
	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Hostname() != "api.example.com" || parsed.Path != "/custom/check" {
		t.Fatalf("endpointURL = %q, want https://api.example.com/custom/check", got)
	}
}

func TestProxyIPCheckerRejectsBadEndpointAndHTTPError(t *testing.T) {
	if _, err := (ProxyIPChecker{Endpoint: "file:///tmp"}).Check(context.Background(), "1.1.1.1:443"); err == nil {
		t.Fatal("expected invalid endpoint error")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "unauthorized", http.StatusUnauthorized) }))
	defer server.Close()
	if _, err := (ProxyIPChecker{Endpoint: server.URL}).Check(context.Background(), "1.1.1.1:443"); err == nil {
		t.Fatal("expected HTTP status error")
	}
}

func TestProxyIPCheckerCheckManyUsesPOSTBatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/check" {
			t.Fatalf("request = %s %s", r.Method, r.URL.Path)
		}
		var body struct {
			ProxyIPs []string `json:"proxyips"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if len(body.ProxyIPs) != 2 {
			t.Fatalf("batch candidates = %#v", body.ProxyIPs)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]ProxyCheckResult{
			{Candidate: body.ProxyIPs[0], Success: true, ProxyIP: "1.1.1.1", PortRemote: 443},
			{Candidate: body.ProxyIPs[1], Success: false, ProxyIP: "2.2.2.2", PortRemote: 443},
		})
	}))
	defer server.Close()
	got, err := (ProxyIPChecker{Endpoint: server.URL}).CheckMany(context.Background(), []string{"1.1.1.1:443", "2.2.2.2:443", "1.1.1.1:443"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[0].Success || got[1].Success {
		t.Fatalf("unexpected batch results: %#v", got)
	}
}

func TestProxyIPCheckerCheckManyAcceptsSingleObjectResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"candidate":"1.1.1.1:443","success":true,"proxyIP":"1.1.1.1","portRemote":443,"timeStamp":"2026-11-22T00:00:00Z"}`))
	}))
	defer server.Close()
	got, err := (ProxyIPChecker{Endpoint: server.URL}).CheckMany(context.Background(), []string{"1.1.1.1:443"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].Success || got[0].TimeStamp == "" {
		t.Fatalf("unexpected result: %#v", got)
	}
}

func TestProxyIPCheckerResolveManyUsesWorkerDNSAndBatchLimit(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/resolve-batch" || r.Method != http.MethodPost {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		var body struct {
			Targets []string `json:"targets"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if len(body.Targets) > 15 {
			t.Fatalf("batch size = %d, want <= 15", len(body.Targets))
		}
		calls++
		results := make([]ProxyIPResolveItem, 0, len(body.Targets))
		for _, input := range body.Targets {
			results = append(results, ProxyIPResolveItem{Input: input, Targets: []string{input + ":443"}})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer server.Close()

	inputs := make([]string, 31)
	for i := range inputs {
		inputs[i] = fmt.Sprintf("host-%02d.example", i)
	}
	got, err := (ProxyIPChecker{Endpoint: server.URL}).ResolveMany(context.Background(), inputs)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 31 {
		t.Fatalf("got %d resolved inputs, want 31", len(got))
	}
	if calls != 3 {
		t.Fatalf("resolve batch calls = %d, want 3", calls)
	}
}

func TestProxyIPCheckerCheckBatchUsesWorkerEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/check" || r.Method != http.MethodPost {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		var body struct {
			ProxyIPs []string `json:"proxyips"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if len(body.ProxyIPs) != 2 {
			t.Fatalf("got %d candidates", len(body.ProxyIPs))
		}
		_ = json.NewEncoder(w).Encode([]ProxyCheckResult{
			{Candidate: body.ProxyIPs[0], Success: true, Colo: "NRT", InferredStack: "dual_stack"},
			{Candidate: body.ProxyIPs[1], Success: false, Message: "probe failed"},
		})
	}))
	defer server.Close()

	got, err := (ProxyIPChecker{Endpoint: server.URL}).CheckBatch(context.Background(), []string{"1.1.1.1:443", "2.2.2.2:443"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[0].Success || got[0].Colo != "NRT" || got[1].Success {
		t.Fatalf("unexpected check results: %#v", got)
	}
}

func TestProxyIPCheckerClassifiesManagedChallenge(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("cf-mitigated", "challenge")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<html>challenge</html>"))
	}))
	defer server.Close()
	_, err := (ProxyIPChecker{Endpoint: server.URL}).Check(context.Background(), "1.1.1.1:443")
	if err == nil || !strings.Contains(err.Error(), "安全规则拦截") || !strings.Contains(err.Error(), "应用内 HTTP") || !strings.Contains(err.Error(), "WebView") || !strings.Contains(err.Error(), "cf_clearance") {
		t.Fatalf("expected Managed Challenge and cookie-sharing diagnostic, got %v", err)
	}
}

func TestProxyIPCheckerPreservesResolvePerInputErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []ProxyIPResolveItem{
			{Input: "ok.example", Targets: []string{"1.1.1.1:443"}},
			{Input: "bad.example", Targets: []string{}, Error: "Could not resolve domain"},
		}})
	}))
	defer server.Close()
	got, err := (ProxyIPChecker{Endpoint: server.URL}).ResolveMany(context.Background(), []string{"ok.example", "bad.example"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1].Error == "" || len(got[0].Targets) != 1 {
		t.Fatalf("unexpected resolve results: %#v", got)
	}
}

func TestProxyIPCheckerAutoDetectsToiCFFullREADMEURLAndDropsSampleCandidate(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/probe" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		if r.URL.Query().Has("candidate") || r.URL.Query().Has("candidates") {
			t.Fatalf("sample query leaked into request: %s", r.URL.RawQuery)
		}
		if r.URL.Query().Get("timeoutMs") != "8000" || r.URL.Query().Get("readLimit") != "131072" {
			t.Fatalf("ToiCF optional parameters = %s", r.URL.RawQuery)
		}
		if r.Method != http.MethodPost {
			t.Fatalf("method = %s", r.Method)
		}
		var body struct {
			Candidates []string `json:"candidates"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if len(body.Candidates) != 1 || body.Candidates[0] != "118.34.215.56:34042" {
			t.Fatalf("body = %#v", body)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidate": body.Candidates[0], "ok": true, "inferred_stack": "ipv4_only",
			"supports_ipv4": true, "supports_ipv6": false, "dual_stack": false,
			"probe_results": []any{map[string]any{
				"probe_name": "dbip", "target": "https://api.db-ip.com/v2/free/self", "candidate": body.Candidates[0],
				"connect_ms": 10, "tls_ms": 20, "http_ms": 30, "status_code": 200, "ok": true,
				"exit_ip": "203.0.113.8", "exit_family": "ipv4", "exit_country": "JP", "exit_colo": "NRT", "exit_asn": "13335", "exit_org": "Cloudflare",
			}},
		})
	}))
	defer server.Close()
	endpoint := server.URL + "/probe?candidate=1.1.1.1:443"
	checker := ProxyIPChecker{Endpoint: endpoint, Provider: "auto"}
	if checker.APIProvider() != ProxyCheckProviderToiCF {
		t.Fatalf("provider = %q", checker.APIProvider())
	}
	got, err := checker.CheckMany(context.Background(), []string{"118.34.215.56:34042"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].Success || got[0].Colo != "NRT" || got[0].Candidate != "118.34.215.56:34042" {
		t.Fatalf("unexpected ToiCF result: %#v", got)
	}
	if strings.TrimSpace(string(got[0].ResponseTime)) != "10" {
		t.Fatalf("responseTime = %s, want TCP connect average 10", got[0].ResponseTime)
	}
	var probes map[string]map[string]any
	if err := json.Unmarshal(got[0].ProbeResults, &probes); err != nil {
		t.Fatal(err)
	}
	if probes["dbip"]["exit"].(map[string]any)["ip"] != "203.0.113.8" {
		t.Fatalf("exit detail missing: %#v", probes)
	}
}

func TestToiCFRuntimeWithoutSocketsDoesNotAbortRemainingBatches(t *testing.T) {
	var mu sync.Mutex
	var received []string
	requestCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/probe" {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
		}
		var body struct {
			Candidates []string `json:"candidates"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if len(body.Candidates) == 0 || len(body.Candidates) > 3 {
			t.Fatalf("batch size = %d, want 1..3", len(body.Candidates))
		}
		mu.Lock()
		requestCount++
		received = append(received, body.Candidates...)
		mu.Unlock()

		results := make([]map[string]any, 0, len(body.Candidates))
		for _, candidate := range body.Candidates {
			results = append(results, map[string]any{
				"candidate": candidate, "ok": false, "inferred_stack": "unknown",
				"probe_results": []any{
					map[string]any{"probe_name": "dbip", "candidate": candidate, "ok": false, "error": "connect() is not available in Snippets"},
					map[string]any{"probe_name": "ipsb", "candidate": candidate, "ok": false, "error": "connect() is not available in Snippets"},
				},
			})
		}
		_ = json.NewEncoder(w).Encode(results)
	}))
	defer server.Close()

	candidates := []string{
		"118.34.215.56:34042", "131.186.36.43:443", "155.248.171.154:443",
		"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443", "4.2.2.2:443",
	}
	got, err := (ProxyIPChecker{Endpoint: server.URL + "/probe?candidate=sample"}).CheckMany(context.Background(), candidates)
	if err != nil {
		t.Fatalf("runtime error must not abort ToiCF batches: %v", err)
	}
	if len(got) != len(candidates) {
		t.Fatalf("results = %d, want %d", len(got), len(candidates))
	}
	mu.Lock()
	defer mu.Unlock()
	if requestCount != 3 {
		t.Fatalf("request count = %d, want 3 batches", requestCount)
	}
	if len(received) != len(candidates) {
		t.Fatalf("submitted %d candidates, want %d: %#v", len(received), len(candidates), received)
	}
	receivedSet := make(map[string]int, len(received))
	for _, candidate := range received {
		receivedSet[candidate]++
	}
	for _, candidate := range candidates {
		if receivedSet[candidate] != 1 {
			t.Fatalf("candidate %q submitted %d times; received=%#v", candidate, receivedSet[candidate], received)
		}
	}
	for i, result := range got {
		if result.Candidate != candidates[i] || result.RuntimeError == "" || result.Success {
			t.Fatalf("result[%d] = %#v; runtime environment failure must remain distinct from candidate failure", i, result)
		}
	}
}

func TestToiCFCheckBatchReportsIncrementalProgress(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Candidates []string `json:"candidates"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
			return
		}
		results := make([]map[string]any, 0, len(body.Candidates))
		for _, candidate := range body.Candidates {
			results = append(results, map[string]any{"candidate": candidate, "ok": true})
		}
		_ = json.NewEncoder(w).Encode(results)
	}))
	defer server.Close()

	candidates := make([]string, 10)
	for i := range candidates {
		candidates[i] = fmt.Sprintf("198.51.100.%d:443", i+1)
	}
	var mu sync.Mutex
	progress := make([]int, 0, 4)
	got, err := (ProxyIPChecker{Endpoint: server.URL + "/probe", Provider: string(ProxyCheckProviderToiCF)}).CheckBatchWithProgress(
		context.Background(), candidates, func(done, total int) {
			if total != len(candidates) {
				t.Errorf("progress total = %d, want %d", total, len(candidates))
			}
			mu.Lock()
			progress = append(progress, done)
			mu.Unlock()
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(candidates) {
		t.Fatalf("got %d results, want %d", len(got), len(candidates))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(progress) < 3 {
		t.Fatalf("got %d progress updates, want one per API batch", len(progress))
	}
	previous := 0
	for _, done := range progress {
		if done <= previous {
			t.Fatalf("progress is not strictly increasing: %v", progress)
		}
		previous = done
	}
	if previous != len(candidates) {
		t.Fatalf("last progress = %d, want %d", previous, len(candidates))
	}
}

func TestToiCFBatchesRunWithBoundedConcurrencyAndKeepInputOrder(t *testing.T) {
	var active atomic.Int32
	var maximum atomic.Int32
	var started atomic.Int32
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current := active.Add(1)
		defer active.Add(-1)
		for previous := maximum.Load(); current > previous; previous = maximum.Load() {
			if maximum.CompareAndSwap(previous, current) {
				break
			}
		}
		if started.Add(1) == 2 {
			close(release)
		}
		select {
		case <-release:
		case <-time.After(2 * time.Second):
			http.Error(w, "parallel batch was not started", http.StatusGatewayTimeout)
			return
		}
		var body struct {
			Candidates []string `json:"candidates"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode body: %v", err)
			return
		}
		if len(body.Candidates) > 3 {
			t.Errorf("batch size = %d, want <= 3", len(body.Candidates))
		}
		// Deliberately reverse each response to ensure the result order is
		// reconstructed from candidate identifiers, not response array order.
		results := make([]map[string]any, 0, len(body.Candidates))
		for i := len(body.Candidates) - 1; i >= 0; i-- {
			results = append(results, map[string]any{"candidate": body.Candidates[i], "ok": true})
		}
		_ = json.NewEncoder(w).Encode(results)
	}))
	defer server.Close()

	candidates := []string{
		"198.51.100.1:443", "198.51.100.2:443", "198.51.100.3:443",
		"198.51.100.4:443", "198.51.100.5:443", "198.51.100.6:443",
	}
	got, err := (ProxyIPChecker{Endpoint: server.URL + "/probe"}).CheckMany(context.Background(), candidates)
	if err != nil {
		t.Fatalf("CheckMany: %v", err)
	}
	if maximum.Load() < 2 || maximum.Load() > 3 {
		t.Fatalf("maximum in-flight batches = %d, want 2..3", maximum.Load())
	}
	if len(got) != len(candidates) {
		t.Fatalf("results = %d, want %d", len(got), len(candidates))
	}
	for index, result := range got {
		if result.Candidate != candidates[index] || !result.Success {
			t.Fatalf("result[%d] = %#v, want candidate %q successful", index, result, candidates[index])
		}
	}
}

func TestToiCFRateLimitStopsQueuedBatches(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	defer server.Close()

	candidates := make([]string, 30)
	for i := range candidates {
		candidates[i] = fmt.Sprintf("198.51.100.%d:443", i+1)
	}
	_, err := (ProxyIPChecker{Endpoint: server.URL + "/probe"}).CheckMany(context.Background(), candidates)
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("expected HTTP 429 to stop ToiCF batches, got %v", err)
	}
	if count := calls.Load(); count < 1 || count > 3 {
		t.Fatalf("requests after rate limit = %d, want 1..3 (bounded in-flight requests)", count)
	}
}

func TestToiCFResolveAcceptsIPv4AndBracketedIPv6(t *testing.T) {
	got, err := resolveToiCFInputs(context.Background(), []string{"118.34.215.56:34042", "[2606:4700::1]:443"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(got[0].Targets) != 1 || got[0].Targets[0] != "118.34.215.56:34042" || got[1].Targets[0] != "[2606:4700::1]:443" {
		t.Fatalf("unexpected candidates: %#v", got)
	}
}

func TestCloudflareBestIPProviderUsesOwnWorkerRoutes(t *testing.T) {
	var checkCalled, resolveCalled atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/check":
			checkCalled.Store(true)
			if r.Method != http.MethodPost {
				t.Fatalf("check method = %s, want POST", r.Method)
			}
			var body struct {
				ProxyIPs []string `json:"proxyips"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode check body: %v", err)
			}
			if len(body.ProxyIPs) != 1 || body.ProxyIPs[0] != "190.93.247.207:443" {
				t.Fatalf("check candidates = %#v", body.ProxyIPs)
			}
			_ = json.NewEncoder(w).Encode([]ProxyCheckResult{{Candidate: body.ProxyIPs[0], Success: true, SupportsIPv4: true}})
		case "/resolve-batch":
			resolveCalled.Store(true)
			if r.Method != http.MethodPost {
				t.Fatalf("resolve method = %s, want POST", r.Method)
			}
			var body struct {
				Targets []string `json:"targets"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode resolve body: %v", err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []ProxyIPResolveItem{{Input: body.Targets[0], Targets: []string{"190.93.247.207:443"}}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	checker := ProxyIPChecker{Endpoint: server.URL, Provider: string(ProxyCheckProviderCloudflareBestIP)}
	results, err := checker.CheckMany(context.Background(), []string{"190.93.247.207:443"})
	if err != nil || len(results) != 1 || !results[0].Success {
		t.Fatalf("CheckMany = %#v, err=%v", results, err)
	}
	resolved, err := checker.ResolveMany(context.Background(), []string{"example.com"})
	if err != nil || len(resolved) != 1 || len(resolved[0].Targets) != 1 {
		t.Fatalf("ResolveMany = %#v, err=%v", resolved, err)
	}
	if !checkCalled.Load() || !resolveCalled.Load() {
		t.Fatalf("Worker routes not both called: check=%t resolve=%t", checkCalled.Load(), resolveCalled.Load())
	}
}

func TestProxyIPCheckerAutoFallsBackToOTCForUnknownRootAndRecognizesLegacyCheckRoute(t *testing.T) {
	if got := (ProxyIPChecker{Endpoint: "https://check.proxyip.cmliussss.net"}).APIProvider(); got != ProxyCheckProviderOTC {
		t.Fatalf("legacy public demo must not be selected as CMLiu provider, got %q", got)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/check" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		if r.URL.Query().Has("proxyip") {
			t.Fatalf("sample proxyip leaked: %s", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(ProxyCheckResult{Candidate: "1.1.1.1:443", Success: true})
	}))
	defer server.Close()
	got, err := (ProxyIPChecker{Endpoint: server.URL + "/check?proxyip=sample"}).CheckMany(context.Background(), []string{"1.1.1.1:443"})
	if err != nil || len(got) != 1 || !got[0].Success {
		t.Fatalf("got=%#v err=%v", got, err)
	}
}

func TestDetectAPIRecognizesCMLiuCheckContractAtRootURL(t *testing.T) {
	var checkCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/check" {
			checkCalls.Add(1)
			if r.Method != http.MethodGet || r.URL.Query().Has("proxyip") {
				t.Fatalf("protocol probe should request /check without a candidate: %s %s", r.Method, r.URL.String())
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"missing proxyip"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	checker := (ProxyIPChecker{Endpoint: server.URL}).DetectAPI(context.Background())
	if got := checker.APIProvider(); got != ProxyCheckProviderCMLiu {
		t.Fatalf("detected provider = %q, want CMLiu compatibility protocol", got)
	}
	if checkCalls.Load() != 1 {
		t.Fatalf("CMLiu protocol probe called %d times, want 1", checkCalls.Load())
	}
}

func TestDetectAPIRecognizesToiCFAtRootURL(t *testing.T) {
	var probeCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/probe" {
			probeCalls.Add(1)
			if r.Method != http.MethodPost {
				t.Fatalf("probe method = %s, want POST", r.Method)
			}
			var payload struct {
				Candidates []string `json:"candidates"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatalf("decode empty probe request: %v", err)
			}
			if len(payload.Candidates) != 0 {
				t.Fatalf("protocol detection must not test candidates: %#v", payload.Candidates)
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"missing candidate"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	checker := (ProxyIPChecker{Endpoint: server.URL}).DetectAPI(context.Background())
	if got := checker.APIProvider(); got != ProxyCheckProviderToiCF {
		t.Fatalf("detected provider = %q, want ToiCF", got)
	}
	if probeCalls.Load() != 1 {
		t.Fatalf("ToiCF protocol probe called %d times, want 1", probeCalls.Load())
	}
}

func TestDetectAPIPrefersCloudflareBestIPHealthContract(t *testing.T) {
	var healthCalls, rootCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			healthCalls.Add(1)
			http.NotFound(w, r)
		case "/":
			rootCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "service": "CloudflareBestIP ProxyIP API", "provider": "cloudflarebestip",
				"endpoints": []string{"/resolve", "/resolve-batch", "/check"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	checker := (ProxyIPChecker{Endpoint: server.URL}).DetectAPI(context.Background())
	if got := checker.APIProvider(); got != ProxyCheckProviderCloudflareBestIP {
		t.Fatalf("detected provider = %q, want CloudflareBestIP", got)
	}
	if healthCalls.Load() != 1 || rootCalls.Load() != 1 {
		t.Fatalf("health probes = /health:%d /:%d, want one each", healthCalls.Load(), rootCalls.Load())
	}
}

func TestToiCFMissingCandidateExplainsProtocolMismatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error":"missing candidate"}`))
	}))
	defer server.Close()
	_, err := (ProxyIPChecker{Endpoint: server.URL + "/probe?candidate=sample"}).CheckMany(context.Background(), []string{"118.34.215.56:34042"})
	if err == nil || !strings.Contains(err.Error(), "missing candidate") || !strings.Contains(err.Error(), "POST JSON") {
		t.Fatalf("expected a protocol-mismatch error for the whole batch, got %v", err)
	}
}

func TestProxyIPCheckerCheckManyContinuesAfterFailedBatch(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		call := calls
		mu.Unlock()
		if call == 1 {
			http.Error(w, "temporary worker error", http.StatusBadGateway)
			return
		}
		var body struct {
			ProxyIPs []string `json:"proxyips"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode batch: %v", err)
			return
		}
		_ = json.NewEncoder(w).Encode([]ProxyCheckResult{{Candidate: body.ProxyIPs[0], Success: true}})
	}))
	defer server.Close()

	candidates := make([]string, 13)
	for i := range candidates {
		candidates[i] = fmt.Sprintf("198.51.100.%d:443", i+1)
	}
	got, err := (ProxyIPChecker{Endpoint: server.URL}).CheckMany(context.Background(), candidates)
	if err != nil {
		t.Fatalf("batch errors should be represented per candidate: %v", err)
	}
	if len(got) != len(candidates) {
		t.Fatalf("got %d results, want %d", len(got), len(candidates))
	}
	for i := 0; i < 12; i++ {
		if got[i].Candidate != candidates[i] || got[i].RuntimeError == "" {
			t.Fatalf("result %d should preserve failed batch candidate: %#v", i, got[i])
		}
	}
	if !got[12].Success || got[12].Candidate != candidates[12] {
		t.Fatalf("later batch was not checked: %#v", got[12])
	}
}

func TestProxyIPCheckerCheckManyCorrelatesByCandidate(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]ProxyCheckResult{
			{Candidate: "3.3.3.3:443", Success: true},
			{Candidate: "1.1.1.1:443", Success: false},
		})
	}))
	defer server.Close()
	candidates := []string{"1.1.1.1:443", "2.2.2.2:443", "3.3.3.3:443"}
	got, err := (ProxyIPChecker{Endpoint: server.URL}).CheckMany(context.Background(), candidates)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Candidate != candidates[0] || got[0].Success || got[1].Candidate != candidates[1] || got[1].RuntimeError == "" || got[2].Candidate != candidates[2] || !got[2].Success {
		t.Fatalf("unexpected correlated results: %#v", got)
	}
}

func TestProxyIPCheckerResolveManyContinuesAfterFailedBatch(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		call := calls
		mu.Unlock()
		if call == 1 {
			http.Error(w, "temporary DNS worker error", http.StatusBadGateway)
			return
		}
		var body struct {
			Targets []string `json:"targets"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode resolve batch: %v", err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []ProxyIPResolveItem{{Input: body.Targets[0], Targets: []string{"203.0.113.10:443"}}}})
	}))
	defer server.Close()

	inputs := make([]string, 16)
	for i := range inputs {
		inputs[i] = fmt.Sprintf("host-%02d.example", i)
	}
	got, err := (ProxyIPChecker{Endpoint: server.URL}).ResolveMany(context.Background(), inputs)
	if err != nil {
		t.Fatalf("resolve batch errors should be represented per input: %v", err)
	}
	if len(got) != len(inputs) {
		t.Fatalf("got %d resolved rows, want %d", len(got), len(inputs))
	}
	for i := 0; i < 15; i++ {
		if got[i].Input != inputs[i] || got[i].Error == "" {
			t.Fatalf("resolve row %d should retain batch error: %#v", i, got[i])
		}
	}
	if got[15].Input != inputs[15] || got[15].Error != "" || len(got[15].Targets) != 1 {
		t.Fatalf("later resolve batch was not processed: %#v", got[15])
	}
}

func TestProxyIPCheckerResolveManyCorrelatesByInput(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []ProxyIPResolveItem{
			{Input: "third.example", Targets: []string{"3.3.3.3:443"}},
			{Input: "first.example", Targets: []string{"1.1.1.1:443"}},
		}})
	}))
	defer server.Close()
	inputs := []string{"first.example", "second.example", "third.example"}
	got, err := (ProxyIPChecker{Endpoint: server.URL}).ResolveMany(context.Background(), inputs)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Input != inputs[0] || got[0].Targets[0] != "1.1.1.1:443" || got[1].Input != inputs[1] || got[1].Error == "" || got[2].Input != inputs[2] || got[2].Targets[0] != "3.3.3.3:443" {
		t.Fatalf("unexpected correlated DNS results: %#v", got)
	}
}

func TestProxyIPCheckerStopsAfterWorkerRateLimit(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"rate limited"}`))
	}))
	defer server.Close()

	candidates := make([]string, 13)
	for i := range candidates {
		candidates[i] = fmt.Sprintf("198.51.100.%d:443", i+1)
	}
	_, err := (ProxyIPChecker{Endpoint: server.URL}).CheckMany(context.Background(), candidates)
	if err == nil || !strings.Contains(err.Error(), "429") && !strings.Contains(err.Error(), "频繁") {
		t.Fatalf("expected rate-limit error, got %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("Worker requests = %d, want 1 after HTTP 429", calls)
	}
}

func TestCloudflareBestIPBatchesRunConcurrentlyAndKeepInputOrder(t *testing.T) {
	var active atomic.Int32
	var maxActive atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/check" {
			t.Errorf("path = %q, want /check", r.URL.Path)
		}
		current := active.Add(1)
		for {
			previous := maxActive.Load()
			if current <= previous || maxActive.CompareAndSwap(previous, current) {
				break
			}
		}
		defer active.Add(-1)
		time.Sleep(40 * time.Millisecond)

		var payload struct {
			ProxyIPs []string `json:"proxyips"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode request: %v", err)
			return
		}
		rows := make([]ProxyCheckResult, 0, len(payload.ProxyIPs))
		for _, candidate := range payload.ProxyIPs {
			rows = append(rows, ProxyCheckResult{Candidate: candidate, Success: true})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rows)
	}))
	defer server.Close()

	candidates := make([]string, 36)
	for i := range candidates {
		candidates[i] = fmt.Sprintf("203.0.113.%d:443", i+1)
	}
	checker := ProxyIPChecker{Endpoint: server.URL, Provider: string(ProxyCheckProviderCloudflareBestIP)}
	var progressMu sync.Mutex
	lastProgress := 0
	results, err := checker.CheckBatchWithProgress(context.Background(), candidates, func(done, total int) {
		progressMu.Lock()
		defer progressMu.Unlock()
		if total != len(candidates) || done < lastProgress {
			t.Errorf("non-monotonic progress: done=%d total=%d previous=%d", done, total, lastProgress)
		}
		lastProgress = done
	})
	if err != nil {
		t.Fatalf("CheckBatchWithProgress: %v", err)
	}
	if len(results) != len(candidates) {
		t.Fatalf("got %d results, want %d", len(results), len(candidates))
	}
	if got := maxActive.Load(); got < 2 || got > 10 {
		t.Fatalf("max concurrent requests = %d, want 2..10", got)
	}
	if lastProgress != len(candidates) {
		t.Fatalf("final progress = %d, want %d", lastProgress, len(candidates))
	}
	for i, result := range results {
		if result.Candidate != candidates[i] || !result.Success {
			t.Fatalf("result[%d] = %+v, want candidate %q success", i, result, candidates[i])
		}
	}
}

func TestMarkCloudflareWorkerPlatformLimit(t *testing.T) {
	cases := []struct {
		name     string
		provider ProxyCheckProvider
		result   ProxyCheckResult
		wantErr  bool
	}{
		{
			name:     "self worker cannot verify failed Cloudflare range",
			provider: ProxyCheckProviderCloudflareBestIP,
			result:   ProxyCheckResult{Candidate: "104.16.1.1:443"},
			wantErr:  true,
		},
		{
			name:     "external provider keeps its own verdict",
			provider: ProxyCheckProviderWasmer,
			result:   ProxyCheckResult{Candidate: "104.16.1.1:443"},
		},
		{
			name:     "non Cloudflare candidate remains a normal failure",
			provider: ProxyCheckProviderCloudflareBestIP,
			result:   ProxyCheckResult{Candidate: "1.2.3.4:443"},
		},
		{
			name:     "successful candidate keeps success",
			provider: ProxyCheckProviderCloudflareBestIP,
			result:   ProxyCheckResult{Candidate: "104.16.1.1:443", Success: true},
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.result
			ClassifyProxyIPResult(&got)
			MarkCloudflareWorkerPlatformLimit(&got, tt.provider)
			if (got.RuntimeError != "") != tt.wantErr {
				t.Fatalf("RuntimeError = %q, want error %v", got.RuntimeError, tt.wantErr)
			}
		})
	}
}

func TestClassifyProxyIPResult(t *testing.T) {
	tests := []struct {
		name           string
		result         ProxyCheckResult
		wantFamily     string
		wantKnown      bool
		wantCloudflare bool
	}{
		{name: "official ipv4 with port", result: ProxyCheckResult{Candidate: "172.64.41.44:443"}, wantFamily: "IPv4", wantKnown: true, wantCloudflare: true},
		{name: "official ipv6 with port", result: ProxyCheckResult{Candidate: "[2a06:98c0::103]:443"}, wantFamily: "IPv6", wantKnown: true, wantCloudflare: true},
		{name: "non cloudflare ipv4", result: ProxyCheckResult{Candidate: "23.141.4.185:16673"}, wantFamily: "IPv4", wantKnown: true, wantCloudflare: false},
		{name: "hostname remains unknown without resolved relay IP", result: ProxyCheckResult{Candidate: "example.invalid:443", ProxyIP: "172.64.41.44"}, wantKnown: false},
		{name: "relay ownership does not use exit IP", result: ProxyCheckResult{Candidate: "23.141.4.185:443", ProxyIP: "172.64.41.44"}, wantFamily: "IPv4", wantKnown: true, wantCloudflare: false},
		{name: "hostname remains unknown", result: ProxyCheckResult{Candidate: "proxy.example.invalid:443"}, wantKnown: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.result
			ClassifyProxyIPResult(&got)
			if got.CandidateIPFamily != tt.wantFamily || got.CloudflareIPKnown != tt.wantKnown || got.CloudflareOfficial != tt.wantCloudflare {
				t.Fatalf("ClassifyProxyIPResult() = family:%q known:%v cloudflare:%v, want family:%q known:%v cloudflare:%v", got.CandidateIPFamily, got.CloudflareIPKnown, got.CloudflareOfficial, tt.wantFamily, tt.wantKnown, tt.wantCloudflare)
			}
		})
	}
}

func TestOTCWasmerBatchMapsChineseResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/" {
			t.Fatalf("request = %s %s", r.Method, r.URL.Path)
		}
		if got := r.URL.Query().Get("ip"); got != "1.1.1.1:443,2.2.2.2:443" {
			t.Fatalf("ip query = %q", got)
		}
		if r.Header.Get("Accept") != "*/*" {
			t.Fatalf("Accept = %q", r.Header.Get("Accept"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"目标":"1.1.1.1:443","有效ProxyIP":true,"ip":"1.1.1.1","端口":443,"出口ip":"2602:f3f2:c4:60a8:ba02:c72c:7238:7a20","出口类型":"ipv6","双栈":false,"数据中心":"NRT","国家":"JP","地区":"Asia Pacific","城市":"Tokyo","响应时间":"467ms","出口国家":"JP","出口城市":"Tokyo","ASN":"401615","组织":"Example ASN","出口IPv4":"","出口IPv6":"2602:f3f2:c4:60a8:ba02:c72c:7238:7a20","是否为Cloudflare官方IP":false},
			{"目标":"2.2.2.2:443","有效ProxyIP":false,"ip":"2.2.2.2","端口":443,"响应时间":"timeout"}
		]`))
	}))
	defer server.Close()

	checker := ProxyIPChecker{Endpoint: server.URL, Provider: string(ProxyCheckProviderWasmer)}
	got, err := checker.CheckMany(context.Background(), []string{"1.1.1.1:443", "2.2.2.2:443"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d results, want 2", len(got))
	}
	first := got[0]
	if first.Candidate != "1.1.1.1:443" || !first.Success || first.ProxyIP != "1.1.1.1" || first.PortRemote != 443 {
		t.Fatalf("unexpected first result: %#v", first)
	}
	if !first.SupportsIPv6 || first.SupportsIPv4 || first.DualStack || first.Colo != "NRT" || string(first.ResponseTime) != `"467ms"` {
		t.Fatalf("Wasmer fields were not normalized: %#v", first)
	}
	if first.CandidateASN != "401615" || first.CandidateOrg != "Example ASN" {
		t.Fatalf("generic ASN / organization should describe the candidate: asn=%q org=%q", first.CandidateASN, first.CandidateOrg)
	}
	if !strings.Contains(string(first.ProbeResults), `"ipv6"`) || !strings.Contains(string(first.ProbeResults), `"Tokyo"`) || strings.Contains(string(first.ProbeResults), `"asn":401615`) {
		t.Fatalf("exit metadata missing or candidate ASN was misattributed: %s", first.ProbeResults)
	}
	if got[1].Success || got[1].Candidate != "2.2.2.2:443" {
		t.Fatalf("unexpected negative result: %#v", got[1])
	}
}

func TestOTCCheckBatchReportsIncrementalProgress(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested := strings.Split(r.URL.Query().Get("ip"), ",")
		entries := make([]map[string]any, 0, len(requested))
		for _, candidate := range requested {
			entries = append(entries, map[string]any{
				"目标": candidate, "有效ProxyIP": true, "ip": strings.TrimSuffix(candidate, ":443"), "端口": 443, "响应时间": "25ms",
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(entries)
	}))
	defer server.Close()

	candidates := make([]string, 25)
	for i := range candidates {
		candidates[i] = fmt.Sprintf("198.51.100.%d:443", i+1)
	}
	var mu sync.Mutex
	progress := make([]int, 0, 3)
	got, err := (ProxyIPChecker{Endpoint: server.URL, Provider: string(ProxyCheckProviderWasmer)}).CheckBatchWithProgress(
		context.Background(), candidates, func(done, total int) {
			if total != len(candidates) {
				t.Errorf("progress total = %d, want %d", total, len(candidates))
			}
			mu.Lock()
			progress = append(progress, done)
			mu.Unlock()
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(candidates) {
		t.Fatalf("got %d results, want %d", len(got), len(candidates))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(progress) < 3 {
		t.Fatalf("got %d progress updates, want one per API batch", len(progress))
	}
	previous := 0
	for _, done := range progress {
		if done <= previous {
			t.Fatalf("progress is not strictly increasing: %v", progress)
		}
		previous = done
	}
	if previous != len(candidates) {
		t.Fatalf("last progress = %d, want %d", previous, len(candidates))
	}
}

func TestOTCProviderAcceptsIPv4AndIPv6Candidates(t *testing.T) {
	var requested string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = r.URL.Query().Get("ip")
		_, _ = w.Write([]byte(`[{"目标":"1.1.1.1:443","有效ProxyIP":true,"ip":"1.1.1.1","端口":443},{"目标":"[2606:4700::1]:443","有效ProxyIP":true,"ip":"2606:4700::1","端口":443,"出口类型":"ipv6","出口IPv6":"2606:4700::2"}]`))
	}))
	defer server.Close()

	checker := ProxyIPChecker{Endpoint: server.URL, Provider: string(ProxyCheckProviderOTC)}
	got, err := checker.CheckMany(context.Background(), []string{"1.1.1.1:443", "[2606:4700::1]:443"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(requested, "1.1.1.1:443") || !strings.Contains(requested, "[2606:4700::1]:443") {
		t.Fatalf("OTC request omitted an address family: %q", requested)
	}
	if len(got) != 2 || !got[0].Success || !got[1].Success {
		t.Fatalf("unexpected IPv4/IPv6 results: %#v", got)
	}
}

func TestOTCProviderAutoDetection(t *testing.T) {
	cases := []struct {
		endpoint string
		want     ProxyCheckProvider
	}{
		{"https://proxyip.wasmer.app/", ProxyCheckProviderWasmer},
		{"https://cfproxy.hstn.me/", ProxyCheckProviderOTC},
		{"https://proxyip.thsite.top/", ProxyCheckProviderOTC},
		{"https://cfproxy.cu.ma/", ProxyCheckProviderOTC},
		{"https://cfproxy.xyz/", ProxyCheckProviderOTCAPI},
		{"https://example.workers.dev/probe", ProxyCheckProviderToiCF},
		{"https://example.workers.dev/", ProxyCheckProviderOTC},
	}
	for _, tt := range cases {
		t.Run(tt.endpoint, func(t *testing.T) {
			got := (ProxyIPChecker{Endpoint: tt.endpoint}).APIProvider()
			if got != tt.want {
				t.Fatalf("provider = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestOTCResponseWithoutVerdictRemainsUntested(t *testing.T) {
	result, err := decodeOTCEntry(json.RawMessage(`{"目标":"1.1.1.1:443","ip":"1.1.1.1","端口":443,"响应时间":"100ms"}`))
	if err != nil {
		t.Fatal(err)
	}
	if result.Success || result.RuntimeError == "" {
		t.Fatalf("response without a verdict must remain untested, got %#v", result)
	}
}

func TestOTCGenericLocationDoesNotBecomeExitLocation(t *testing.T) {
	result, err := decodeOTCEntry(json.RawMessage(`{"目标":"1.1.1.1:443","有效ProxyIP":true,"ip":"1.1.1.1","国家":"US","地区":"California","城市":"Los Angeles"}`))
	if err != nil {
		t.Fatal(err)
	}
	var probes map[string]map[string]any
	if err := json.Unmarshal(result.ProbeResults, &probes); err != nil {
		t.Fatal(err)
	}
	if len(probes) != 0 {
		t.Fatalf("candidate location fields must not be presented as exit metadata: %#v", probes)
	}
}

func TestNormalizeProxyCheckResultTreatsUnsupportedTLSOptionAsRuntimeError(t *testing.T) {
	result := ProxyCheckResult{
		Candidate: "34.136.112.104:443",
		Success:   false,
		Message:   "The options.ALPNProtocols option is not implemented",
	}
	NormalizeProxyCheckResult(&result)
	if result.RuntimeError == "" {
		t.Fatalf("unsupported runtime option must not be classified as an invalid candidate: %#v", result)
	}
}

func TestNormalizeProxyCheckResultTreatsCloudflareSocketErrorsAsRuntimeError(t *testing.T) {
	cases := []string{
		"proxy request failed, cannot connect to the specified address",
		"cannot connect to the specified address",
		"trying to connect to a HTTP-based service using TCP socket",
	}
	for _, message := range cases {
		t.Run(message, func(t *testing.T) {
			result := ProxyCheckResult{Candidate: "168.138.212.80:443", Message: message}
			NormalizeProxyCheckResult(&result)
			if result.RuntimeError == "" {
				t.Fatalf("Cloudflare socket platform error must not be classified as invalid: %#v", result)
			}
		})
	}
}

func TestOTCNumericVerdict(t *testing.T) {
	result, err := decodeOTCEntry(json.RawMessage(`{"目标":"1.1.1.1:443","有效ProxyIP":1,"ip":"1.1.1.1","端口":443}`))
	if err != nil {
		t.Fatal(err)
	}
	if !result.Success {
		t.Fatalf("numeric positive verdict was not recognized: %#v", result)
	}
}

func TestOTCResponseEnvelopeObject(t *testing.T) {
	results, err := decodeOTCResponse([]byte(`{"data":{"target":"1.1.1.1:443","isValid":true,"ip":"1.1.1.1","port":443}}`), []string{"1.1.1.1:443"})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || !results[0].Success || results[0].Candidate != "1.1.1.1:443" {
		t.Fatalf("unexpected envelope response: %#v", results)
	}
}

func TestOTCDecodeSeparatesRelayAndExitAttribution(t *testing.T) {
	got, err := decodeOTCEntry(json.RawMessage(`{
		"目标":"23.141.4.185:443",
		"ip":"172.64.41.44",
		"有效ProxyIP":true,
		"出口ip":"172.64.41.44",
		"ASN":"64500",
		"组织":"Example Relay Network",
		"中转网络类型":"机房",
		"出口ASN":"13335",
		"出口组织":"Cloudflare, Inc."
	}`))
	if err != nil {
		t.Fatalf("decodeOTCEntry: %v", err)
	}
	ClassifyProxyIPResult(&got)
	if got.CandidateOrg != "Example Relay Network" || got.CandidateASN != "64500" {
		t.Fatalf("relay attribution was not decoded: org=%q asn=%q", got.CandidateOrg, got.CandidateASN)
	}
	if got.CandidateNetworkType != "机房" {
		t.Fatalf("relay network type was not decoded: %q", got.CandidateNetworkType)
	}
	if !strings.Contains(string(got.ProbeResults), `"asn":13335`) || !strings.Contains(string(got.ProbeResults), `"asOrganization":"Cloudflare, Inc."`) {
		t.Fatalf("explicit exit attribution was not decoded: %s", got.ProbeResults)
	}
	if got.CloudflareOfficial {
		t.Fatalf("relay was classified using the Cloudflare exit IP: %+v", got)
	}
}

func TestProxyIPCheckerReportsSuccessfulProxyRoute(t *testing.T) {
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Scheme != "http" || r.URL.Host != "target.example" {
			t.Errorf("proxy received unexpected request target: %s", r.URL.String())
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer proxyServer.Close()

	proxyURL, err := url.Parse(proxyServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	previousRoutes := proxyCheckHTTPRoutes
	proxyCheckHTTPRoutes = []proxyCheckHTTPRoute{{
		name:      "系统代理",
		transport: newProxyCheckTransport(http.ProxyURL(proxyURL)),
	}}
	defer func() { proxyCheckHTTPRoutes = previousRoutes }()

	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://target.example/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	var usedRoute string
	checker := ProxyIPChecker{OnNetworkRoute: func(route string) { usedRoute = route }}
	response, err := checker.do(request, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if usedRoute != "系统代理" {
		t.Fatalf("reported route = %q, want 系统代理", usedRoute)
	}
}

func TestIsCloudflareOfficialCandidate(t *testing.T) {
	tests := []struct {
		candidate string
		want      bool
	}{
		{candidate: "172.64.41.44:443", want: true},
		{candidate: "[2a06:98c0:3600::103]:443", want: true},
		{candidate: "168.138.212.80:443", want: false},
		{candidate: "150.230.63.93:443", want: false},
		{candidate: "not-an-ip:443", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.candidate, func(t *testing.T) {
			if got := IsCloudflareOfficialCandidate(tt.candidate); got != tt.want {
				t.Fatalf("IsCloudflareOfficialCandidate(%q) = %v, want %v", tt.candidate, got, tt.want)
			}
		})
	}
}
