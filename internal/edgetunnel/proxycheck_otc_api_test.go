package edgetunnel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProxyIPCheckerRecognizesOTCSharedAPIHosts(t *testing.T) {
	hosts := []string{
		"https://llllllll.loc.cc",
		"https://proxyip.otc.xyz.ci",
		"https://proxyip.otc.kz.ci",
		"https://proxyip.otc.pvf.cc",
		"https://cfproxy.xyz",
	}
	for _, endpoint := range hosts {
		t.Run(endpoint, func(t *testing.T) {
			checker := ProxyIPChecker{Endpoint: endpoint, Provider: "auto"}
			if got := checker.APIProvider(); got != ProxyCheckProviderOTCAPI {
				t.Fatalf("APIProvider() = %q, want %q", got, ProxyCheckProviderOTCAPI)
			}
		})
	}
}

func TestProxyIPCheckerDetectsOTCSharedAPIByMissingTargetResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/check" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error":"缺少 target 参数"}`))
	}))
	defer server.Close()

	checker := (ProxyIPChecker{Endpoint: server.URL, Provider: "auto", Client: server.Client()}).DetectAPI(context.Background())
	if got := checker.APIProvider(); got != ProxyCheckProviderOTCAPI {
		t.Fatalf("detected provider = %q, want %q", got, ProxyCheckProviderOTCAPI)
	}
}

func TestOTCAPIResolveAndCheckUseBrowserHeadersAndPreserveSeparateVerdicts(t *testing.T) {
	var retryCalls atomic.Int32
	var mu sync.Mutex
	var checkedTargets []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != proxyCheckBrowserUserAgent {
			t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
		}
		if r.Header.Get("Accept") != "*/*" || r.Header.Get("Accept-Language") != "zh-CN,zh;q=0.9" {
			t.Errorf("unexpected Accept headers: %#v", r.Header)
		}
		if r.Header.Get("Referer") != "http://"+r.Host+"/" {
			t.Errorf("Referer = %q", r.Header.Get("Referer"))
		}
		if r.Header.Get("Sec-Ch-Ua-Mobile") != "?0" || r.Header.Get("Sec-Ch-Ua-Platform") != `"Windows"` ||
			r.Header.Get("Sec-Fetch-Dest") != "empty" || r.Header.Get("Sec-Fetch-Mode") != "cors" ||
			r.Header.Get("Sec-Fetch-Site") != "same-origin" {
			t.Errorf("missing browser request headers: %#v", r.Header)
		}

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/resolve":
			if r.URL.Query().Get("host") != "resolver.example" {
				t.Errorf("resolve host = %q", r.URL.Query().Get("host"))
			}
			_, _ = w.Write([]byte(`{"host":"resolver.example","ips":["203.0.113.7","2001:db8::7"],"txtRecords":["_verification"],"txtTargets":["192.0.2.10:8443"]}`))
		case "/api/check":
			target := r.URL.Query().Get("target")
			mu.Lock()
			checkedTargets = append(checkedTargets, target)
			mu.Unlock()
			if target == "198.51.100.2:443" && r.URL.Query().Get("retry") != "1" {
				_, _ = w.Write([]byte(`{"ok":false,"target":"198.51.100.2:443","walled":true,"kind":"fail"}`))
				return
			}
			if target == "198.51.100.2:443" {
				retryCalls.Add(1)
				_, _ = w.Write([]byte(`{"ok":true,"ms":523,"target":"198.51.100.2:443","note":"反代可用","kind":"proxy","alsoYouxuan":true,"walled":false,"colo":"NRT","geoCountry":"JP","geoRegion":"Asia Pacific","geoCity":"Tokyo","exitIp":"2001:db8::8","exitType":"ipv6","asnLabel":"Example ASN","officialCF":false}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":false,"ms":0,"target":"198.51.100.3:443","note":"未通过","kind":"fail","alsoYouxuan":false,"walled":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	checker := ProxyIPChecker{Endpoint: server.URL, Provider: string(ProxyCheckProviderOTCAPI), Client: server.Client()}
	resolved, err := checker.ResolveMany(context.Background(), []string{"resolver.example:443", "1.1.1.1:8443"})
	if err != nil {
		t.Fatal(err)
	}
	if len(resolved) != 2 {
		t.Fatalf("resolved %d inputs, want 2", len(resolved))
	}
	wantTargets := []string{"203.0.113.7:443", "[2001:db8::7]:443", "192.0.2.10:8443"}
	if !reflect.DeepEqual(resolved[0].Targets, wantTargets) {
		t.Fatalf("resolved targets = %#v, want %#v", resolved[0].Targets, wantTargets)
	}
	if !reflect.DeepEqual(resolved[1].Targets, []string{"1.1.1.1:8443"}) {
		t.Fatalf("IP input resolution = %#v", resolved[1].Targets)
	}

	var progressMu sync.Mutex
	var progress []int
	var resultProgress [][4]int
	results, err := checker.CheckBatchWithResultProgress(context.Background(), []string{"198.51.100.2:443", "198.51.100.3:443"}, func(done, total, alive, dualStack int) {
		progressMu.Lock()
		progress = append(progress, done*1000+total)
		resultProgress = append(resultProgress, [4]int{done, total, alive, dualStack})
		progressMu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	byCandidate := make(map[string]ProxyCheckResult, len(results))
	for _, result := range results {
		byCandidate[result.Candidate] = result
	}
	valid := byCandidate["198.51.100.2:443"]
	if !valid.Success || valid.Kind != "proxy" || valid.AlsoYouxuan == nil || !*valid.AlsoYouxuan {
		t.Fatalf("valid candidate did not preserve separate verdicts: %#v", valid)
	}
	if valid.ResponseTime == nil || string(valid.ResponseTime) != "523" || !valid.SupportsIPv6 || valid.SupportsIPv4 || valid.Colo != "NRT" {
		t.Fatalf("valid candidate metadata not mapped: %#v", valid)
	}
	invalid := byCandidate["198.51.100.3:443"]
	if invalid.Success || invalid.AlsoYouxuan == nil || *invalid.AlsoYouxuan {
		t.Fatalf("HTTP 200 with ok=false must remain invalid: %#v", invalid)
	}
	if retryCalls.Load() != 1 {
		t.Fatalf("walled retry calls = %d, want 1", retryCalls.Load())
	}
	mu.Lock()
	if len(checkedTargets) != 3 {
		t.Errorf("/api/check calls = %d, want 3 (including one retry): %#v", len(checkedTargets), checkedTargets)
	}
	mu.Unlock()
	progressMu.Lock()
	defer progressMu.Unlock()
	if len(progress) != 2 || progress[0]/1000 == progress[1]/1000 {
		t.Fatalf("progress callbacks = %#v, want two increasing updates", progress)
	}
	if got := resultProgress[len(resultProgress)-1]; got != [4]int{2, 2, 1, 0} {
		t.Fatalf("final result progress = %#v, want done/total/alive/dual-stack = [2 2 1 0]", got)
	}
}

func TestOTCAPIURLRemovesKnownRouteAndKeepsBasePath(t *testing.T) {
	got, err := otcAPIURL("https://example.com/prefix/api/check?target=old", "/api/resolve")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Path != "/prefix/api/resolve" || parsed.RawQuery != "" {
		t.Fatalf("OTC API URL = %s", got)
	}
}

func TestOTCAPIProbeResponseRecognizesMissingTarget(t *testing.T) {
	if !isOTCAPIProbeResponse(http.StatusBadRequest, []byte(`{"ok":false,"error":"缺少 target 参数"}`)) {
		t.Fatal("OTC API missing target response was not recognized")
	}
	if isOTCAPIProbeResponse(http.StatusOK, []byte(`{"ok":false,"error":"缺少 target 参数"}`)) {
		t.Fatal("unexpectedly recognized HTTP 200 as the OTC API probe response")
	}
	if isOTCAPIProbeResponse(http.StatusBadRequest, []byte(`{"error":"missing host"}`)) {
		t.Fatal("unexpectedly recognized unrelated missing-parameter response")
	}
}

func TestOTCAPIURLAcceptsConfiguredEndpointWithTrailingRoute(t *testing.T) {
	for _, route := range []string{"/api/check", "/api/resolve"} {
		endpoint := "https://proxyip.otc.pvf.cc" + route
		got, err := otcAPIURL(endpoint, "/api/check")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(got, "/api/check") {
			t.Fatalf("route %s produced %s", route, got)
		}
	}
}

func TestOTCAPIResolveRequestUsesHostQuery(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("host") == "" {
			t.Fatal("missing host query")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"host":"example.test","ips":["192.0.2.1"]}`)
	}))
	defer server.Close()
	item := (ProxyIPChecker{Endpoint: server.URL, Provider: string(ProxyCheckProviderOTCAPI), Client: server.Client()}).resolveOTCAPISingle(context.Background(), "example.test:443")
	if item.Error != "" || len(item.Targets) != 1 || item.Targets[0] != "192.0.2.1:443" {
		t.Fatalf("resolve result = %#v", item)
	}
}

func TestOTCAPIResolveFallsBackToOriginalTargetWhenNoRecords(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"host":"empty.example","ips":[],"txtRecords":[],"txtTargets":[]}`)
	}))
	defer server.Close()

	item := (ProxyIPChecker{Endpoint: server.URL, Provider: string(ProxyCheckProviderOTCAPI), Client: server.Client()}).resolveOTCAPISingle(context.Background(), "empty.example:8443")
	if item.Error != "" || !reflect.DeepEqual(item.Targets, []string{"empty.example:8443"}) {
		t.Fatalf("resolve fallback = %#v, want original target", item)
	}
}

func TestOTCAPICheckUsesBoundedParallelRequests(t *testing.T) {
	var active atomic.Int32
	var maxActive atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current := active.Add(1)
		for {
			previous := maxActive.Load()
			if current <= previous || maxActive.CompareAndSwap(previous, current) {
				break
			}
		}
		defer active.Add(-1)
		target := r.URL.Query().Get("target")
		if target == "" {
			http.Error(w, `{"error":"missing target"}`, http.StatusBadRequest)
			return
		}
		time.Sleep(25 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "target": target, "kind": "proxy"})
	}))
	defer server.Close()

	candidates := make([]string, 32)
	for i := range candidates {
		candidates[i] = fmt.Sprintf("198.51.100.%d:443", i+1)
	}
	checker := ProxyIPChecker{Endpoint: server.URL, Provider: string(ProxyCheckProviderOTCAPI), Client: server.Client()}
	results, err := checker.CheckBatch(context.Background(), candidates)
	if err != nil {
		t.Fatalf("CheckBatch: %v", err)
	}
	if len(results) != len(candidates) {
		t.Fatalf("got %d results, want %d", len(results), len(candidates))
	}
	got := maxActive.Load()
	if got < 2 || got > otcAPICheckConcurrency {
		t.Fatalf("maximum concurrent requests = %d, want 2..%d", got, otcAPICheckConcurrency)
	}
}

func TestCFProxyXYZUsesOTCSharedAPIProtocol(t *testing.T) {
	endpoint, err := otcAPIURL("https://cfproxy.xyz/", "/api/check")
	if err != nil {
		t.Fatal(err)
	}
	if endpoint != "https://cfproxy.xyz/api/check" {
		t.Fatalf("OTC check endpoint = %q", endpoint)
	}
	resolve, err := otcAPIURL("https://cfproxy.xyz/api/resolve", "/api/resolve")
	if err != nil {
		t.Fatal(err)
	}
	if resolve != "https://cfproxy.xyz/api/resolve" {
		t.Fatalf("OTC resolve endpoint = %q", resolve)
	}
}
