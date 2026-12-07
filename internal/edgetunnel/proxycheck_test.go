package edgetunnel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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

func TestRemoteCheckerDoesNotDefaultToPublicService(t *testing.T) {
	if _, err := (ProxyIPChecker{}).Check(context.Background(), "1.1.1.1:443"); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("empty endpoint should require explicit opt-in, got %v", err)
	}
	if _, err := (ProxyIPChecker{}).CheckMany(context.Background(), []string{"1.1.1.1:443"}); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("empty endpoint should require explicit opt-in, got %v", err)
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
	if err == nil || !strings.Contains(err.Error(), "安全规则拦截") {
		t.Fatalf("expected Managed Challenge diagnostic, got %v", err)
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

func TestProxyIPCheckerAutoUsesCMLiuForRootAndRouteForCheckURL(t *testing.T) {
	if got := (ProxyIPChecker{Endpoint: "https://check.proxyip.cmliussss.net"}).APIProvider(); got != ProxyCheckProviderCMLiu {
		t.Fatalf("root provider = %q", got)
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

func TestToiCFMissingCandidateExplainsProtocolMismatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error":"missing candidate"}`))
	}))
	defer server.Close()
	got, err := (ProxyIPChecker{Endpoint: server.URL + "/probe?candidate=sample"}).CheckMany(context.Background(), []string{"118.34.215.56:34042"})
	if err != nil || len(got) != 1 || got[0].RuntimeError == "" || !strings.Contains(got[0].RuntimeError, "POST JSON") {
		t.Fatalf("expected ToiCF request guidance as a per-candidate runtime error, got results=%#v err=%v", got, err)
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
		{name: "prefer normalized proxy ip", result: ProxyCheckResult{Candidate: "example.invalid:443", ProxyIP: "172.64.41.44"}, wantFamily: "IPv4", wantKnown: true, wantCloudflare: true},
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
