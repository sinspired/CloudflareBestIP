package engine

import "testing"

func TestFilterProbeJobsIPv6(t *testing.T) {
	jobs := []probeJob{
		{IPPort: IPPort{IP: "192.0.2.10", Port: 443}},
		{IPPort: IPPort{IP: "2001:db8::10", Port: 443}},
		{IPPort: IPPort{IP: "198.51.100.20", Port: 8443}},
		{IPPort: IPPort{IP: "::ffff:192.0.2.30", Port: 443}},
	}
	got := filterProbeJobsIPv6(jobs, false)
	if len(got) != 3 {
		t.Fatalf("filtered jobs = %d, want 3 (IPv4 and IPv4-mapped should remain)", len(got))
	}
	for _, job := range got {
		if job.IP == "2001:db8::10" {
			t.Fatalf("IPv6 candidate was not removed: %+v", job)
		}
	}
	all := filterProbeJobsIPv6(jobs, true)
	if len(all) != len(jobs) {
		t.Fatalf("IPv6-enabled jobs = %d, want %d", len(all), len(jobs))
	}
}
