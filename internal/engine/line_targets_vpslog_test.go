package engine

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const vpslogTestHeader = "ID,Location,Datacenter,ipaddress,lookingglass,provider\n"

func TestParseVPSLogLookingGlassCSVParsesIPv4IPv6AndMetadata(t *testing.T) {
	input := vpslogTestHeader +
		"DMIT_LAX2,美国洛杉矶,Los Angeles Pro,154.17.30.96[2605:52c0:2:d96:942f:3fff:fedf:1746],lax-pro.lg.dmit.sh:8443[ lax-pro-v6.lg.dmit.sh:8443],DMIT\n" +
		"BWG_HKHK_8,中国香港,香港 CN2 GIA,93.179.124.115,nan,BandwagonHost\n" +
		"HOSTDZIRE_INBOM,印度孟买,Mumbai,nan,https://lg-mum-india.hostdzire.com,HostDzire\n"
	targets, issues, err := parseVPSLogLookingGlassCSV(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 4 {
		t.Fatalf("want 4 targets (dual stack + IPv4 + metadata-only), got %d", len(targets))
	}
	if targets[0].IP != "154.17.30.96" || targets[1].IP != "2605:52c0:2:d96:942f:3fff:fedf:1746" {
		t.Fatalf("unexpected dual-stack IPs: %q / %q", targets[0].IP, targets[1].IP)
	}
	if targets[1].ID != "DMIT_LAX2-v6" || targets[1].SourceID != "DMIT_LAX2" {
		t.Fatalf("unexpected IPv6 identity: %+v", targets[1])
	}
	if targets[2].IP != "93.179.124.115" || targets[2].Datacenter != "香港 CN2 GIA" {
		t.Fatalf("unexpected BWG target: %+v", targets[2])
	}
	if targets[3].IP != "" || targets[3].LookingGlass != "https://lg-mum-india.hostdzire.com" {
		t.Fatalf("metadata-only target was not retained: %+v", targets[3])
	}
	if len(issues) != 0 {
		t.Fatalf("unexpected parse issues: %+v", issues)
	}
}

func TestParseVPSLogLookingGlassCSVHandlesMalformedRowsAndDuplicateIDs(t *testing.T) {
	input := vpslogTestHeader +
		"BAD_IP,Tokyo,Test,not-an-ip,lg.example,Provider\n" +
		"DUP,Tokyo,First,192.0.2.1,nan,Provider\n" +
		"DUP,Tokyo,Second,192.0.2.2,nan,Provider\n" +
		"SHORT,Tokyo,Short,192.0.2.3\n" +
		",Tokyo,No ID,192.0.2.4,nan,Provider\n"
	targets, issues, err := parseVPSLogLookingGlassCSV(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 {
		t.Fatalf("want metadata-only invalid-IP row plus first duplicate ID, got %d", len(targets))
	}
	if targets[0].ID != "BAD_IP" || targets[0].IP != "" {
		t.Fatalf("invalid IP row should remain metadata-only: %+v", targets[0])
	}
	if targets[1].ID != "DUP" || targets[1].IP != "192.0.2.1" {
		t.Fatalf("duplicate ID should retain first row: %+v", targets[1])
	}
	if len(issues) != 4 {
		t.Fatalf("want 4 row issues, got %d: %+v", len(issues), issues)
	}
}

func TestParseVPSLogLookingGlassCSVRejectsMissingColumns(t *testing.T) {
	_, _, err := parseVPSLogLookingGlassCSV(strings.NewReader("ID,Location,ipaddress\nA,B,192.0.2.1\n"))
	if err == nil || !strings.Contains(err.Error(), "datacenter") {
		t.Fatalf("expected missing required column error, got %v", err)
	}
}

func TestParseVPSLogLookingGlassCSVHandles113Rows(t *testing.T) {
	var input strings.Builder
	input.WriteString(vpslogTestHeader)
	for i := 0; i < 113; i++ {
		fmt.Fprintf(&input, "TEST_%03d,Tokyo,DC-%03d,192.0.2.%d,nan,Provider\n", i, i, i%250+1)
	}
	targets, issues, err := parseVPSLogLookingGlassCSV(strings.NewReader(input.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 113 || len(issues) != 0 {
		t.Fatalf("want 113 valid records and no issues; got targets=%d issues=%d", len(targets), len(issues))
	}
}

func TestParseVPSLogIPFieldDeduplicatesAndReportsInvalidTokens(t *testing.T) {
	ips, invalid := parseVPSLogIPField("192.0.2.1[2001:db8::1] 192.0.2.1[bad]")
	if len(ips) != 2 {
		t.Fatalf("want two unique IPs, got %v", ips)
	}
	if len(invalid) != 1 || invalid[0] != "bad" {
		t.Fatalf("unexpected invalid tokens: %v", invalid)
	}
}

func TestBuildLineTestJobsFromTargetsSkipsMetadataOnlyByRejectingSelection(t *testing.T) {
	targets := []lineTestTarget{
		{ID: "with-ip", Name: "Target", IP: "192.0.2.1", Provider: "Provider"},
		{ID: "lg-only", Name: "LG only", LookingGlass: "https://lg.example", Provider: "Provider"},
	}
	jobs, err := buildLineTestJobsFromTargets(targets, []string{"with-ip"})
	if err != nil || len(jobs) != 1 {
		t.Fatalf("valid IP target should create one job, jobs=%d err=%v", len(jobs), err)
	}
	if _, err := buildLineTestJobsFromTargets(targets, []string{"lg-only"}); err == nil || !strings.Contains(err.Error(), "没有有效 IP") {
		t.Fatalf("metadata-only target must not create a traceroute job, got %v", err)
	}
}

func TestParseVPSLogLookingGlassCSVSupportsBOMAndReorderedColumns(t *testing.T) {
	input := "\ufeffprovider,ipaddress,ID,lookingglass,datacenter,location\n" +
		"Provider,2001:db8::5,REORDERED,nan,Test DC,Test City\n"
	targets, issues, err := parseVPSLogLookingGlassCSV(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 0 || len(targets) != 1 {
		t.Fatalf("unexpected parse result: targets=%d issues=%+v", len(targets), issues)
	}
	if targets[0].ID != "REORDERED" || targets[0].IP != "2001:db8::5" || targets[0].Location != "Test City" {
		t.Fatalf("header mapping failed: %+v", targets[0])
	}
}

func TestLoadVPSLogTargetsDownloadsAndUsesFreshCache(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("ETag", `"v1"`)
		w.Write([]byte(vpslogTestHeader + "A,Tokyo,DC,192.0.2.10,nan,Provider\n"))
	}))
	defer server.Close()
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	opts := vpslogFetchOptions{SourceURL: server.URL, CacheDir: t.TempDir(), MaxAge: time.Hour, Now: func() time.Time { return now }, Primary: server.Client(), Fallback: server.Client()}
	first, err := loadVPSLogLookingGlassTargetsWithOptions(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if first.FromCache || first.Rows != 1 || first.IPTargets != 1 || first.ContentSHA256 == "" {
		t.Fatalf("unexpected first fetch result: %+v", first)
	}
	second, err := loadVPSLogLookingGlassTargetsWithOptions(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !second.FromCache || calls != 1 {
		t.Fatalf("fresh cache should avoid another request; fromCache=%v calls=%d", second.FromCache, calls)
	}
}

func TestLoadVPSLogTargetsSendsConditionalHeadersAndAccepts304(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("ETag", `"stable"`)
			w.Header().Set("Last-Modified", "Fri, 11 Dec 2026 00:00:00 GMT")
			w.Write([]byte(vpslogTestHeader + "A,Tokyo,DC,192.0.2.10,nan,Provider\n"))
			return
		}
		if r.Header.Get("If-None-Match") != `"stable"` || r.Header.Get("If-Modified-Since") == "" {
			t.Errorf("conditional request headers missing: %+v", r.Header)
		}
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	opts := vpslogFetchOptions{SourceURL: server.URL, CacheDir: t.TempDir(), MaxAge: time.Minute, Now: func() time.Time { return now }, Primary: server.Client(), Fallback: server.Client()}
	if _, err := loadVPSLogLookingGlassTargetsWithOptions(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	got, err := loadVPSLogLookingGlassTargetsWithOptions(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !got.FromCache || calls != 2 {
		t.Fatalf("304 should refresh cache validation timestamp; result=%+v calls=%d", got, calls)
	}
}

func TestLoadVPSLogTargetsRetainsLastGoodCacheOnInvalidUpdate(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Write([]byte(vpslogTestHeader + "A,Tokyo,DC,192.0.2.10,nan,Provider\n"))
			return
		}
		w.Write([]byte("not,a,valid,looking,glass,csv\n"))
	}))
	defer server.Close()
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	opts := vpslogFetchOptions{SourceURL: server.URL, CacheDir: t.TempDir(), MaxAge: time.Minute, Now: func() time.Time { return now }, Primary: server.Client(), Fallback: server.Client()}
	first, err := loadVPSLogLookingGlassTargetsWithOptions(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	cachePath := filepath.Join(opts.CacheDir, vpslogCacheFileName)
	before, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	second, err := loadVPSLogLookingGlassTargetsWithOptions(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if !second.FromCache || first.ContentSHA256 != second.ContentSHA256 || string(before) != string(after) {
		t.Fatalf("invalid update replaced last-good cache: first=%+v second=%+v", first, second)
	}
}

func TestLoadVPSLogTargetsRetriesDirectAfterHTTPError(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if calls == 1 {
					http.Error(w, http.StatusText(status), status)
					return
				}
				_, _ = w.Write([]byte(vpslogTestHeader + "A,Tokyo,DC,192.0.2.10,nan,Provider\n"))
			}))
			defer server.Close()
			opts := vpslogFetchOptions{SourceURL: server.URL, CacheDir: t.TempDir(), Primary: server.Client(), Fallback: server.Client()}
			got, err := loadVPSLogLookingGlassTargetsWithOptions(context.Background(), opts)
			if err != nil {
				t.Fatalf("direct retry should recover from HTTP %d: %v", status, err)
			}
			if calls != 2 || got.IPTargets != 1 {
				t.Fatalf("HTTP %d retry calls/result: calls=%d result=%+v", status, calls, got)
			}
		})
	}
}

func TestLoadVPSLogTargetsFallsBackToDirectAfterProxyTransportFailure(t *testing.T) {
	fallbackCalls := 0
	fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackCalls++
		w.Write([]byte(vpslogTestHeader + "A,Tokyo,DC,192.0.2.10,nan,Provider\n"))
	}))
	defer fallback.Close()
	brokenProxy := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("system proxy unavailable")
	})}
	opts := vpslogFetchOptions{SourceURL: fallback.URL, CacheDir: t.TempDir(), Primary: brokenProxy, Fallback: fallback.Client()}
	got, err := loadVPSLogLookingGlassTargetsWithOptions(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if got.FromCache || got.IPTargets != 1 || fallbackCalls != 1 {
		t.Fatalf("direct fallback did not load target: result=%+v calls=%d", got, fallbackCalls)
	}
}

// roundTripFunc adapts a function into an http.RoundTripper for proxy-failure tests.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
