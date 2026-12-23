package scanservice

import (
	"testing"

	"github.com/sinspired/CloudflareBestIP/internal/engine"
)

func TestMetadataLookupConcurrencyDefaults(t *testing.T) {
	if engine.DefaultIPInfoConcurrency != 12 {
		t.Fatalf("default IP metadata concurrency = %d, want 12", engine.DefaultIPInfoConcurrency)
	}
	if engine.MaxIPInfoConcurrency != 64 {
		t.Fatalf("maximum IP metadata concurrency = %d, want 64", engine.MaxIPInfoConcurrency)
	}
	if mihomoEndpointDNSConcurrency != 8 {
		t.Fatalf("Mihomo endpoint DNS concurrency = %d, want 8", mihomoEndpointDNSConcurrency)
	}
	if mihomoExitIPProbeConcurrency != 6 {
		t.Fatalf("Mihomo exit-IP probe concurrency = %d, want 6", mihomoExitIPProbeConcurrency)
	}
}
