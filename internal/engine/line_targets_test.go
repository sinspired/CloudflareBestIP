package engine

import (
	"net"
	"testing"
)

func TestLineTestTargetsAreValidAndUnique(t *testing.T) {
	seen := make(map[string]struct{}, len(lineTestTargets))
	for _, target := range lineTestTargets {
		if target.ID == "" || target.Name == "" || target.Provider == "" {
			t.Errorf("incomplete line test target: %+v", target)
		}
		if net.ParseIP(target.IP) == nil {
			t.Errorf("target %q has invalid IP %q", target.ID, target.IP)
		}
		if _, ok := seen[target.ID]; ok {
			t.Errorf("duplicate line test target ID %q", target.ID)
		}
		seen[target.ID] = struct{}{}
	}
}

func TestBuildLineTestJobsDeduplicatesAndRejectsUnknownIDs(t *testing.T) {
	if len(lineTestTargets) == 0 {
		t.Fatal("expected line test targets")
	}
	id := lineTestTargets[0].ID
	jobs, err := buildLineTestJobs([]string{id, id})
	if err != nil {
		t.Fatalf("buildLineTestJobs returned error: %v", err)
	}
	if len(jobs) != 1 {
		t.Fatalf("expected duplicate IDs to be removed, got %d jobs", len(jobs))
	}
	if _, err := buildLineTestJobs([]string{"not-a-known-target"}); err == nil {
		t.Fatal("expected unknown target ID to be rejected")
	}
	if _, err := buildLineTestJobs(nil); err == nil {
		t.Fatal("expected empty target list to be rejected")
	}
}

func TestLineTestTargetsCoverMainRequestedCategories(t *testing.T) {
	wanted := []string{"CMIN2", "CN2 GIA", "AS9929", "AS10099", "搬瓦工", "DMIT"}
	found := make(map[string]bool, len(wanted))
	for _, target := range lineTestTargets {
		for _, tag := range target.Tags {
			if _, ok := found[tag]; !ok {
				found[tag] = true
			}
		}
	}
	for _, tag := range wanted {
		if !found[tag] {
			t.Errorf("expected line targets to include category %q", tag)
		}
	}
}
