// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/edgetunnel"
	"github.com/sinspired/CloudflareBestIP/internal/engine"
)

func TestCountProxyIPDualStackResultsCountsOnlySuccessfulDualStack(t *testing.T) {
	results := []edgetunnel.ProxyCheckResult{
		{Candidate: "192.0.2.1:443", Success: true, DualStack: true},
		{Candidate: "192.0.2.2:443", Success: true, DualStack: false},
		{Candidate: "192.0.2.3:443", Success: false, DualStack: true},
	}
	if got := countProxyIPDualStackResults(results); got != 1 {
		t.Fatalf("dual-stack count = %d, want 1", got)
	}
}

func TestLocalResultToProxyCheckResultPreservesWorkerProbeShape(t *testing.T) {
	local := edgetunnel.LocalProxyIPResult{
		Candidate:     "192.0.2.1:443",
		Success:       true,
		ProxyIP:       "192.0.2.1",
		PortRemote:    443,
		InferredStack: "ipv4_only",
		SupportsIPv4:  true,
		ResponseTime:  15 * time.Millisecond,
		CheckedAt:     time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC),
		ProbeResults: map[string]edgetunnel.ProxyIPProbeResult{
			"ipv4": {
				Family: "ipv4", OK: true, ConnectTime: 15 * time.Millisecond,
				TLSHandshake: 20 * time.Millisecond, HTTPTime: 30 * time.Millisecond,
				StatusCode: 200, ExitIP: "8.8.8.8", ExitIPType: "ipv4", ExitColo: "SJC",
			},
			"ipv6": {Family: "ipv6", Error: "tcp connect: timeout"},
		},
	}

	got := localResultToProxyCheckResult(local.Candidate, local)
	if !got.Success || got.ProbeSource != "local-go" || got.Kind != "" || got.Candidate != local.Candidate {
		t.Fatalf("unexpected local result: %+v", got)
	}
	var probes map[string]localWorkerProbe
	if err := json.Unmarshal(got.ProbeResults, &probes); err != nil {
		t.Fatalf("decode worker-compatible probe_results: %v", err)
	}
	probe, ok := probes["ipv4"]
	if !ok || !probe.OK || probe.Exit == nil || probe.Exit.IP != "8.8.8.8" {
		t.Fatalf("IPv4 probe not preserved: %+v", probes)
	}
	if probe.ConnectMS == nil || *probe.ConnectMS != 15 || probe.StatusCode == nil || *probe.StatusCode != 200 {
		t.Fatalf("probe timings/status not preserved: %+v", probe)
	}
	if ipv6, ok := probes["ipv6"]; !ok || ipv6.OK || ipv6.Stage != "tcp_connect" {
		t.Fatalf("IPv6 failure stage not preserved: %+v", ipv6)
	}
}

func TestLocalTraceResultToProxyCheckResultPreservesExitAndPOP(t *testing.T) {
	got := localTraceResultToProxyCheckResult("198.51.100.10:443", proxyIPCloudflareTrace{
		ExitIP: "1.1.1.1", Country: "US", Colo: "SJC", StatusCode: 200,
		ConnectTime: 12 * time.Millisecond, TLSHandshake: 18 * time.Millisecond, HTTPTime: 25 * time.Millisecond,
	})
	if !got.Success || got.ProbeSource != "local-cdn-trace" || got.Colo != "SJC" {
		t.Fatalf("unexpected Trace result: %+v", got)
	}
	if !got.CloudflareCDNChecked || !got.CloudflareCDNOK || got.CloudflareCDNColo != "SJC" {
		t.Fatalf("successful Trace should also confirm preferred-IP availability: %+v", got)
	}
	var probes map[string]localWorkerProbe
	if err := json.Unmarshal(got.ProbeResults, &probes); err != nil {
		t.Fatal(err)
	}
	trace, ok := probes["trace"]
	if !ok || !trace.OK || trace.Target != "speed.cloudflare.com/cdn-cgi/trace" || trace.Exit == nil || trace.Exit.IP != "1.1.1.1" {
		t.Fatalf("Trace result details were not preserved: %+v", probes)
	}
	if trace.ConnectMS == nil || *trace.ConnectMS != 12 || trace.TLSMS == nil || *trace.TLSMS != 18 || trace.HTTPMS == nil || *trace.HTTPMS != 25 {
		t.Fatalf("Trace phase timings were not preserved: %+v", trace)
	}
}

func TestProxyIPCandidateKeyNormalizesIPAndHostname(t *testing.T) {
	if a, b := proxyIPCandidateKey("[2001:0db8:0:0::1]:443"), proxyIPCandidateKey("[2001:db8::1]:443"); a != b {
		t.Fatalf("IPv6 aliases were not normalized: %q != %q", a, b)
	}
	if a, b := proxyIPCandidateKey("Proxy.Example:443"), proxyIPCandidateKey("proxy.example:443"); a != b {
		t.Fatalf("hostname case was not normalized: %q != %q", a, b)
	}
}

func TestNormalizeTraceConfirmedCandidatesKeepsEntriesWithoutPOP(t *testing.T) {
	got := normalizeTraceConfirmedCandidates(map[string]string{
		"198.51.100.10:443": "",
		"[2001:db8::1]:443": "SJC",
	})
	if _, ok := got[proxyIPCandidateKey("198.51.100.10:443")]; !ok {
		t.Fatal("positive CDN result without POP should still be reusable")
	}
	if colo := got[proxyIPCandidateKey("[2001:db8::1]:443")]; colo != "SJC" {
		t.Fatalf("normalized POP = %q, want SJC", colo)
	}
}

func TestPreservePreferredIPTraceEvidenceKeepsTraceFailureSeparate(t *testing.T) {
	local := edgetunnel.ProxyCheckResult{
		CloudflareCDNChecked: true,
		CloudflareCDNOK:      false,
		CloudflareCDNColo:    "",
	}
	remote := edgetunnel.ProxyCheckResult{Success: true, ProbeSource: "online-api-fallback"}
	preservePreferredIPTraceEvidence(&remote, local)
	if !remote.Success || !remote.CloudflareCDNChecked || remote.CloudflareCDNOK {
		t.Fatalf("ProxyIP success must not overwrite a failed preferred-IP Trace verdict: %+v", remote)
	}
}

func TestPreservePreferredIPTraceEvidenceRejectsProviderOnlyEvidence(t *testing.T) {
	remote := edgetunnel.ProxyCheckResult{
		Success:              true,
		ProbeSource:          "online-api-fallback",
		CloudflareCDNChecked: true,
		CloudflareCDNOK:      true,
		CloudflareCDNColo:    "SJC",
	}
	preservePreferredIPTraceEvidence(&remote, edgetunnel.ProxyCheckResult{})
	if remote.CloudflareCDNChecked || remote.CloudflareCDNOK || remote.CloudflareCDNColo != "" {
		t.Fatalf("online API fields must not impersonate local Trace evidence: %+v", remote)
	}
}

func TestLocalCDNScanReuseCarriesPreferredIPEvidence(t *testing.T) {
	got := localCDNScanResultToProxyCheckResult("198.51.100.10:443", "SJC")
	if !got.Success || got.ProbeSource != "local-cdn-scan" || got.Colo != "SJC" {
		t.Fatalf("unexpected reused CDN result: %+v", got)
	}
	if !got.CloudflareCDNChecked || !got.CloudflareCDNOK || got.CloudflareCDNColo != "SJC" {
		t.Fatalf("reused Trace evidence should confirm preferred-IP availability: %+v", got)
	}
	var probes map[string]localWorkerProbe
	if err := json.Unmarshal(got.ProbeResults, &probes); err != nil {
		t.Fatal(err)
	}
	probe, ok := probes["cdn_scan_reused"]
	if !ok || !probe.OK || probe.StatusCode != nil || probe.Exit != nil || probe.Target != "CDN 扫描结果（复用）" {
		t.Fatalf("reused CDN result should not claim a fabricated HTTP status: %+v", probes)
	}
}

func TestLocalResultToProxyCheckResultHidesInternalProbeHosts(t *testing.T) {
	local := edgetunnel.LocalProxyIPResult{
		Candidate: "192.0.2.10:443",
		ProbeResults: map[string]edgetunnel.ProxyIPProbeResult{
			"ipv4": {Family: "ipv4", Error: "tls handshake: certificate is valid for " + edgetunnel.DefaultIPv4ProbeHost},
		},
	}
	got := localResultToProxyCheckResult(local.Candidate, local)
	if strings.Contains(string(got.ProbeResults), "090227") || strings.Contains(string(got.ProbeResults), edgetunnel.DefaultIPv4ProbeHost) {
		t.Fatalf("internal probe host leaked into result detail: %s", got.ProbeResults)
	}
}

func TestDisplayLocalProbeErrorHidesInternalProbeHosts(t *testing.T) {
	message := "tls handshake: certificate is valid for " + edgetunnel.DefaultIPv4ProbeHost + ", not other.example"
	got := displayLocalProbeError(message)
	if strings.Contains(got, "090227") || strings.Contains(got, edgetunnel.DefaultIPv4ProbeHost) {
		t.Fatalf("internal probe host leaked into display error: %q", got)
	}
	if !strings.Contains(got, "IPv4 出口探针") {
		t.Fatalf("friendly probe name missing: %q", got)
	}
}

func TestToScanSummaryPreservesTraceCompatibility(t *testing.T) {
	got := toScanSummary(engine.Summary{ProxyIPTraceCompatible: true})
	if !got.ProxyIPTraceCompatible {
		t.Fatal("CDN scan summary dropped the Trace compatibility marker")
	}
}

func TestLooksLikeCustomIPTemplateOrCIDRRecognizesFullWildcardMasks(t *testing.T) {
	for _, input := range []string{
		"x.x.x.x",
		"123.x.x.x",
		"123.+.22.11:443",
		"123.?.22.11/24",
		"123.x.22.11.11",
	} {
		if !looksLikeCustomIPTemplateOrCIDR(input) {
			t.Errorf("expected custom IP expression to be recognized: %q", input)
		}
	}
	for _, input := range []string{
		"x.foo.example.com",
		"example.com",
	} {
		if looksLikeCustomIPTemplateOrCIDR(input) {
			t.Errorf("ordinary hostname was mistaken for custom IP expression: %q", input)
		}
	}
}

func TestExpandProxyIPLocalInputsAcceptsCIDRAndWildcardTemplates(t *testing.T) {
	service := &ScanService{}
	candidates, unresolved, err := service.expandProxyIPLocalInputs(context.Background(), []string{
		"203.0.113.x:8443",
		"198.51.100.0/30:9443",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(unresolved) != 0 {
		t.Fatalf("unresolved inputs = %v, want none", unresolved)
	}
	if len(candidates) != 260 {
		t.Fatalf("expanded ProxyIP candidates = %d, want 260", len(candidates))
	}
	seen := make(map[string]struct{}, len(candidates))
	for _, candidate := range candidates {
		seen[candidate] = struct{}{}
	}
	for _, candidate := range []string{
		"203.0.113.0:8443",
		"203.0.113.255:8443",
		"198.51.100.0:9443",
		"198.51.100.3:9443",
	} {
		if _, ok := seen[candidate]; !ok {
			t.Errorf("expanded candidate missing: %s", candidate)
		}
	}
}
