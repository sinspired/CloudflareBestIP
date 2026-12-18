package scanservice

import (
	"strings"
	"testing"
)

func TestValidateCDNSourceSelectionRequiresAtLeastOneSelectedSource(t *testing.T) {
	err := validateCDNSourceSelection(ScanOptions{
		TaskMode:                "cdn",
		LibraryCategory:         "custom",
		CustomSources:           []CustomInputSource{{ID: "custom-1", Source: "https://example.com/ips.txt", Kind: "url"}},
		SelectedCustomSourceIDs: nil,
	})
	if err == nil || !strings.Contains(err.Error(), "自定义分类没有勾选任何来源") {
		t.Fatalf("validateCDNSourceSelection() error = %v, want an empty custom-selection error", err)
	}
}

func TestValidateCDNSourceSelectionIgnoresCDNCategoryForMihomo(t *testing.T) {
	err := validateCDNSourceSelection(ScanOptions{
		TaskMode:        "mihomo",
		LibraryCategory: "custom",
		// No CDN IP source is selected. Mihomo must still be allowed to use
		// its subscription input and Mihomo-specific candidates.
		InputSources: nil,
		DirectIP:     "",
	})
	if err != nil {
		t.Fatalf("validateCDNSourceSelection() error = %v, want nil for Mihomo", err)
	}
}

func TestValidateCDNSourceSelectionAllowsSelectedManualIP(t *testing.T) {
	err := validateCDNSourceSelection(ScanOptions{
		TaskMode:         "cdn",
		LibraryCategory:  "custom",
		DirectIP:         "1.1.1.1",
		ManualIPSelected: true,
	})
	if err != nil {
		t.Fatalf("validateCDNSourceSelection() error = %v, want nil for selected manual IP", err)
	}
}
