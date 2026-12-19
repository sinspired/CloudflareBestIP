// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"testing"

	"github.com/sinspired/CloudflareBestIP/task"
)

func TestNormalizeMihomoPublicIP(t *testing.T) {
	for input, want := range map[string]string{
		" 1.1.1.1 ":              "1.1.1.1",
		"[2606:4700:4700::1111]": "2606:4700:4700::1111",
		"::ffff:1.1.1.1":         "1.1.1.1",
		"192.168.1.1":            "",
		"127.0.0.1":              "",
		"169.254.1.1":            "",
		"not-an-ip":              "",
		"224.0.0.1":              "",
	} {
		if got := normalizeMihomoPublicIP(input); got != want {
			t.Errorf("normalizeMihomoPublicIP(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestApplyMihomoExitMetadataRequiresMatchingPublicIP(t *testing.T) {
	info := &task.ISPInfo{
		IP: "1.1.1.1", Country: "Australia", CountryCode: "AU",
		Org: "Cloudflare, Inc.", ASN: "AS13335", Type: "hosting", Details: "机房", Source: "ipapi.is",
	}
	result := MihomoResult{CFExitIP: "1.1.1.1"}
	if !applyMihomoExitMetadata(&result, "1.1.1.1", info) {
		t.Fatal("matching public IP metadata should be applied")
	}
	if result.CFExitCountry != "Australia" || result.CFExitCountryCode != "AU" || result.CFExitASN != "AS13335" || result.CFExitOrg != "Cloudflare, Inc." || result.CFExitNetworkType != "机房" || result.CFExitIPInfoSource != "ipapi.is" {
		t.Fatalf("unexpected enriched result: %+v", result)
	}

	mismatch := MihomoResult{}
	if applyMihomoExitMetadata(&mismatch, "8.8.8.8", info) {
		t.Fatal("metadata for a different IP must not be applied")
	}
}

func TestApplyMihomoNonCFExitCloudflareClassification(t *testing.T) {
	tests := []struct {
		name         string
		ip           string
		wantKnown    bool
		wantOfficial bool
	}{
		{name: "Cloudflare official IP", ip: "104.16.0.1", wantKnown: true, wantOfficial: true},
		{name: "regular public IP", ip: "8.8.8.8", wantKnown: true, wantOfficial: false},
		{name: "missing IP", ip: "", wantKnown: false, wantOfficial: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := &MihomoResult{NonCFExitIP: tt.ip}
			applyMihomoNonCFExitCloudflareClassification(result)
			if result.NonCFExitIPCloudflareKnown != tt.wantKnown || result.NonCFExitIPCloudflareOfficial != tt.wantOfficial {
				t.Fatalf("classification = known:%v official:%v, want known:%v official:%v", result.NonCFExitIPCloudflareKnown, result.NonCFExitIPCloudflareOfficial, tt.wantKnown, tt.wantOfficial)
			}
		})
	}
}

func TestMihomoEndpointHost(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "IPv4 with port", input: "104.16.10.20:443", want: "104.16.10.20"},
		{name: "domain with port", input: "edge.example.com:8443", want: "edge.example.com"},
		{name: "bracketed IPv6 with port", input: "[2606:4700:4700::1111]:443", want: "2606:4700:4700::1111"},
		{name: "bare IPv6", input: "2606:4700:4700::1111", want: "2606:4700:4700::1111"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mihomoEndpointHost(tt.input); got != tt.want {
				t.Fatalf("mihomoEndpointHost(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestMihomoServerAndProxyIPNetworkTypesAreIndependent(t *testing.T) {
	serverInfo := &task.ISPInfo{IP: "203.0.113.10", Type: "hosting", Details: "机房", Source: "server-source"}
	proxyInfo := &task.ISPInfo{IP: "203.0.113.20", Type: "residential", Details: "住宅", Source: "proxy-source"}
	var serverType, serverSource, proxyType, proxySource string
	if !applyMihomoNetworkType(&serverType, &serverSource, serverInfo) {
		t.Fatal("expected Server network metadata to be applied")
	}
	if !applyMihomoNetworkType(&proxyType, &proxySource, proxyInfo) {
		t.Fatal("expected ProxyIP network metadata to be applied")
	}
	if serverType != "机房" || serverSource != "server-source" {
		t.Fatalf("unexpected Server metadata: type=%q source=%q", serverType, serverSource)
	}
	if proxyType != "住宅" || proxySource != "proxy-source" {
		t.Fatalf("unexpected ProxyIP metadata: type=%q source=%q", proxyType, proxySource)
	}
}

func TestMihomoEndpointNeedsDNS(t *testing.T) {
	tests := []struct {
		name string
		host string
		want bool
	}{
		{name: "empty", host: "", want: false},
		{name: "ipv4", host: "1.1.1.1", want: false},
		{name: "ipv6", host: "2606:4700:4700::1111", want: false},
		{name: "private ip", host: "192.168.1.1", want: false},
		{name: "hostname", host: "edge.example.com", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mihomoEndpointNeedsDNS(tt.host); got != tt.want {
				t.Fatalf("mihomoEndpointNeedsDNS(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}
}

func TestMihomoResolveDirectPublicIPWithoutDNS(t *testing.T) {
	if got := resolveMihomoHostIP(context.Background(), "1.1.1.1"); got != "1.1.1.1" {
		t.Fatalf("resolveMihomoHostIP(public IP) = %q, want 1.1.1.1", got)
	}
	if got := resolveMihomoHostIP(context.Background(), "192.168.1.1"); got != "" {
		t.Fatalf("private address should not be used for public IP intelligence, got %q", got)
	}
}

func TestMihomoMetadataEligibilityKeepsProxyIPTraceIndependent(t *testing.T) {
	result := &MihomoResult{
		TransportStatus: "failed",
		Checks: map[string]MihomoTargetCheck{
			"liveness": {Status: "available", Value: "ChatGPT Cloudflare Trace 测活通过"},
			"google":   {Status: "failed", Value: "Google 204 未通过"},
		},
	}
	server, proxyIP, exit := mihomoMetadataEligibility(result)
	if !server || !proxyIP || !exit {
		t.Fatalf("successful ProxyIP Trace should prove the full configured tunnel path: server=%v proxyIP=%v exit=%v", server, proxyIP, exit)
	}
}

func TestMihomoMetadataEligibilityForConnectedResult(t *testing.T) {
	result := &MihomoResult{TransportStatus: "connected"}
	server, proxyIP, exit := mihomoMetadataEligibility(result)
	if !server || !proxyIP || !exit {
		t.Fatalf("connected result should allow all endpoint metadata: server=%v proxyIP=%v exit=%v", server, proxyIP, exit)
	}
}

func TestMihomoNonCloudflareExitAndProxyIPMetadataRemainDistinct(t *testing.T) {
	nonCFInfo := &task.ISPInfo{
		IP: "198.51.100.30", Country: "Hong Kong", CountryCode: "HK",
		Org: "Example Residential ISP", ASN: "AS64500", Type: "residential", Details: "住宅", Source: "ipapi.is",
	}
	proxyInfo := &task.ISPInfo{
		IP: "203.0.113.40", Country: "United States", CountryCode: "US",
		Org: "Example Hosting", ASN: "AS64501", Type: "hosting", Details: "机房", Source: "ipapi.is",
	}
	result := MihomoResult{NonCFExitIP: "198.51.100.30", ProxyIP: "203.0.113.40"}
	if !applyMihomoNonCFExitMetadata(&result, result.NonCFExitIP, nonCFInfo) {
		t.Fatal("expected non-Cloudflare exit metadata to be applied")
	}
	if !applyMihomoProxyIPMetadata(&result, result.ProxyIP, proxyInfo) {
		t.Fatal("expected ProxyIP metadata to be applied")
	}
	if result.NonCFExitCountryCode != "HK" || result.NonCFExitNetworkType != "住宅" || result.NonCFExitIP != "198.51.100.30" {
		t.Fatalf("unexpected non-Cloudflare exit metadata: %+v", result)
	}
	if result.ProxyIPCountryCode != "US" || result.ProxyIPNetworkType != "机房" || result.ProxyIP != "203.0.113.40" {
		t.Fatalf("unexpected ProxyIP metadata: %+v", result)
	}
	if result.CFExitIP != "" || result.CFExitCountryCode != "" {
		t.Fatalf("non-Cloudflare and ProxyIP metadata must not overwrite Cloudflare Trace data: %+v", result)
	}
}
