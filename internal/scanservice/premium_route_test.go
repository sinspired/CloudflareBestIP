package scanservice

import (
	"reflect"
	"testing"

	"github.com/sinspired/CloudflareBestIP/internal/edgetunnel"
)

func TestCollectCDNRouteTargetsMergesDeferredCDNAndSuccessfulAPIResults(t *testing.T) {
	results := []edgetunnel.ProxyCheckResult{
		{Candidate: "1.1.1.1:443", Success: true},
		{Candidate: "8.8.8.8:443", Success: true},
		{Candidate: "node.example:443", ProxyIP: "2001:0db8::1", Success: true},
		{Candidate: "9.9.9.9:443", Success: false},
		{Candidate: "4.4.4.4:443", Success: true, Skipped: true},
		{Candidate: "7.7.7.7:443", Success: true, RuntimeError: "partial"},
	}
	got := collectProxyIPRouteTargets("cdn", []string{"1.1.1.1", "1.1.1.1:443", "2001:db8::1"}, results)
	want := []string{"1.1.1.1", "2001:db8::1", "8.8.8.8"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CDN route targets = %v, want %v", got, want)
	}
}

func TestCollectStandaloneProxyIPRouteTargetsOnlyValidResults(t *testing.T) {
	results := []edgetunnel.ProxyCheckResult{
		{Candidate: "1.1.1.1:443", Success: true},
		{Candidate: "8.8.8.8:443", Success: false},
		{Candidate: "9.9.9.9:443", Success: true, Skipped: true},
		{Candidate: "4.2.2.2:443", Success: true, RuntimeError: "partial"},
	}
	got := collectProxyIPRouteTargets("proxyip", nil, results)
	want := []string{"1.1.1.1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ProxyIP route targets = %v, want %v", got, want)
	}
}
