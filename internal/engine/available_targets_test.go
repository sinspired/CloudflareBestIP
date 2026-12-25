package engine

import (
	"testing"
	"time"
)

func TestLimitAvailableTargetsKeepsFastestCompletedResults(t *testing.T) {
	results := []latencyTestResult{
		{ip: "192.0.2.10", tcpDuration: 40 * time.Millisecond},
		{ip: "192.0.2.20", tcpDuration: 10 * time.Millisecond},
		{ip: "192.0.2.30", tcpDuration: 25 * time.Millisecond},
	}

	got := limitAvailableTargets(results, 2)
	if len(got) != 2 {
		t.Fatalf("limited result count = %d, want 2", len(got))
	}
	if got[0].ip != "192.0.2.20" || got[1].ip != "192.0.2.30" {
		t.Fatalf("limited results = [%s, %s], want fastest completed targets [192.0.2.20, 192.0.2.30]", got[0].ip, got[1].ip)
	}
}

func TestLimitAvailableTargetsZeroMeansUnlimited(t *testing.T) {
	results := []latencyTestResult{
		{ip: "192.0.2.10", tcpDuration: 40 * time.Millisecond},
		{ip: "192.0.2.20", tcpDuration: 10 * time.Millisecond},
	}
	got := limitAvailableTargets(results, 0)
	if len(got) != len(results) {
		t.Fatalf("unlimited result count = %d, want %d", len(got), len(results))
	}
}
