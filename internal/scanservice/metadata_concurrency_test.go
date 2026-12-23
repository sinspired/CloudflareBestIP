package scanservice

import "testing"

func TestMetadataLookupConcurrencyDefaults(t *testing.T) {
	if proxyIPMetadataConcurrency != 8 {
		t.Fatalf("ProxyIP metadata concurrency = %d, want 8", proxyIPMetadataConcurrency)
	}
	if mihomoIPInfoConcurrency != 8 {
		t.Fatalf("Mihomo IP metadata concurrency = %d, want 8", mihomoIPInfoConcurrency)
	}
	if mihomoExitIPProbeConcurrency != 6 {
		t.Fatalf("Mihomo exit-IP probe concurrency = %d, want 6", mihomoExitIPProbeConcurrency)
	}
}
