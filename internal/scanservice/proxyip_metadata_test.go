package scanservice

import (
	"encoding/json"
	"testing"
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
