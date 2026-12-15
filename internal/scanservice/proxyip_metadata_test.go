package scanservice

import (
	"encoding/json"
	"testing"

	"github.com/sinspired/CloudflareBestIP/internal/edgetunnel"
	"github.com/sinspired/CloudflareBestIP/task"
)

func TestProxyIPExitNeedsMetadataChecksAllMatchingFamilies(t *testing.T) {
	probeResults := json.RawMessage(`{
		"ipv4":{"exit":{"ip":"198.51.100.10","asn":"13335","asOrganization":"Cloudflare","country":"Japan"}},
		"ipv6":{"exit":{"ip":"198.51.100.10","asn":"13335","asOrganization":"Cloudflare"}}
	}`)
	if !proxyIPExitNeedsMetadata(probeResults, "198.51.100.10") {
		t.Fatal("expected metadata lookup because one matching probe is missing country")
	}
}

func TestProxyIPCandidateAddressNormalizesIPv6AndHostPort(t *testing.T) {
	if got, want := proxyIPCandidateAddress("[2606:4700::1]:443"), "2606:4700::1"; got != want {
		t.Fatalf("proxyIPCandidateAddress() = %q, want %q", got, want)
	}
	if got, want := proxyIPCandidateAddress("168.138.212.80:443"), "168.138.212.80"; got != want {
		t.Fatalf("proxyIPCandidateAddress() = %q, want %q", got, want)
	}
	if got := proxyIPCandidateAddress("proxy.example.com:443"); got != "" {
		t.Fatalf("proxyIPCandidateAddress(domain) = %q, want empty", got)
	}
}

func TestProxyIPNeedsRelayMetadataWhenTypeIsMissing(t *testing.T) {
	result := &edgetunnel.ProxyCheckResult{
		Candidate: "168.138.212.80:443", CandidateASN: "AS31898", CandidateOrg: "Oracle Corporation",
	}
	if !proxyIPNeedsRelayMetadata(result) {
		t.Fatal("missing network type must trigger metadata lookup even when ASN and organization exist")
	}
	result.CandidateNetworkType = "机房"
	if proxyIPNeedsRelayMetadata(result) {
		t.Fatal("complete relay metadata should not trigger another lookup")
	}
}

func TestProxyIPNetworkTypeLabelUsesProviderClassification(t *testing.T) {
	tests := []struct {
		name string
		info *task.ISPInfo
		want string
	}{
		{name: "datacenter", info: &task.ISPInfo{Type: "hosting", Details: "机房"}, want: "机房"},
		{name: "residential", info: &task.ISPInfo{Type: "residential", Details: "住宅"}, want: "住宅"},
		{name: "fallback type", info: &task.ISPInfo{Type: "mobile"}, want: "移动"},
		{name: "unknown", info: &task.ISPInfo{Type: "unknown"}, want: "未知"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := proxyIPNetworkTypeLabel(tt.info); got != tt.want {
				t.Fatalf("proxyIPNetworkTypeLabel() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestProxyIPMetadataAcceptsClassificationWithoutASNFields(t *testing.T) {
	info := &task.ISPInfo{Type: "hosting", Details: "机房"}
	if !proxyIPMetadataHasFields(info) {
		t.Fatal("network type alone must be retained as useful IP metadata")
	}
}

func TestProxyIPRouteTargetAcceptsOfficialAndThirdPartyLiteralAddresses(t *testing.T) {
	cases := []struct {
		name   string
		result edgetunnel.ProxyCheckResult
		want   string
	}{
		{
			name:   "third party IPv4 candidate",
			result: edgetunnel.ProxyCheckResult{Candidate: "38.207.178.214:443"},
			want:   "38.207.178.214",
		},
		{
			name:   "Cloudflare official IPv4 candidate",
			result: edgetunnel.ProxyCheckResult{Candidate: "104.16.184.241:443"},
			want:   "104.16.184.241",
		},
		{
			name:   "IPv6 candidate",
			result: edgetunnel.ProxyCheckResult{Candidate: "[2606:4700::1]:443"},
			want:   "2606:4700::1",
		},
		{
			name:   "fallback to returned ProxyIP",
			result: edgetunnel.ProxyCheckResult{Candidate: "proxy.example.com:443", ProxyIP: "8.8.8.8:443"},
			want:   "8.8.8.8",
		},
		{
			name:   "domain is not silently resolved",
			result: edgetunnel.ProxyCheckResult{Candidate: "proxy.example.com:443"},
			want:   "",
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			if got := proxyIPRouteTarget(tt.result); got != tt.want {
				t.Fatalf("proxyIPRouteTarget() = %q, want %q", got, tt.want)
			}
		})
	}
}
