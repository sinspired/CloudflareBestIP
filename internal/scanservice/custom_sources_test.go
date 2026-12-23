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

func TestNormalizeCDNSourceSelectionKeepsBuiltInCategoryIsolated(t *testing.T) {
	for _, category := range []string{"cidr", "tri-network", "optimized", "community"} {
		t.Run(category, func(t *testing.T) {
			got := normalizeCDNSourceSelection(ScanOptions{
				TaskMode:        "cdn",
				LibraryCategory: category,
				InputFile:       "legacy-custom-file.txt",
				InputFiles:      []string{"tri-network-library.txt"},
				InputSources:    []string{"https://example.com/custom-ips.txt"},
				DirectIP:        "192.0.2.1",
			})
			if got.InputFile != "" {
				t.Fatalf("InputFile = %q, want empty for built-in category", got.InputFile)
			}
			if len(got.InputFiles) != 1 || got.InputFiles[0] != "tri-network-library.txt" {
				t.Fatalf("InputFiles = %v, want the selected built-in library only", got.InputFiles)
			}
			if len(got.InputSources) != 0 {
				t.Fatalf("InputSources = %v, want no custom sources", got.InputSources)
			}
			if got.DirectIP != "" {
				t.Fatalf("DirectIP = %q, want empty for built-in category", got.DirectIP)
			}
		})
	}
}

func TestNormalizeCDNSourceSelectionKeepsCustomCategoryIsolated(t *testing.T) {
	got := normalizeCDNSourceSelection(ScanOptions{
		TaskMode:         "cdn",
		LibraryCategory:  "custom",
		InputFile:        "cidr-blind-scan-bundle",
		InputFiles:       []string{"tri-network-library.txt"},
		InputSources:     []string{"https://example.com/custom-ips.txt"},
		DirectIP:         "192.0.2.1",
		ManualIPSelected: false,
	})
	if got.InputFile != "" || len(got.InputFiles) != 0 {
		t.Fatalf("built-in sources leaked into custom scan: inputFile=%q inputFiles=%v", got.InputFile, got.InputFiles)
	}
	if len(got.InputSources) != 1 || got.InputSources[0] != "https://example.com/custom-ips.txt" {
		t.Fatalf("InputSources = %v, want selected custom source", got.InputSources)
	}
	if got.DirectIP != "" {
		t.Fatalf("unselected DirectIP = %q, want empty", got.DirectIP)
	}

	selectedManual := normalizeCDNSourceSelection(ScanOptions{
		LibraryCategory:  "custom",
		DirectIP:         "192.0.2.1",
		ManualIPSelected: true,
	})
	if selectedManual.DirectIP != "192.0.2.1" {
		t.Fatalf("selected manual DirectIP = %q, want preserved", selectedManual.DirectIP)
	}
}

func TestNormalizeCDNSourceSelectionDoesNotAlterMihomoOrLegacyRequests(t *testing.T) {
	mihomo := ScanOptions{
		TaskMode:        "mihomo",
		LibraryCategory: "custom",
		InputFiles:      []string{"mihomo-input.yaml"},
		InputSources:    []string{"mihomo-subscription"},
		DirectIP:        "192.0.2.1",
	}
	gotMihomo := normalizeCDNSourceSelection(mihomo)
	if len(gotMihomo.InputFiles) != 1 || len(gotMihomo.InputSources) != 1 || gotMihomo.DirectIP != mihomo.DirectIP {
		t.Fatalf("Mihomo inputs were altered: %+v", gotMihomo)
	}

	legacy := ScanOptions{InputFile: "legacy.txt", DirectIP: "192.0.2.1"}
	gotLegacy := normalizeCDNSourceSelection(legacy)
	if gotLegacy.InputFile != legacy.InputFile || gotLegacy.DirectIP != legacy.DirectIP {
		t.Fatalf("legacy request without category was altered: %+v", gotLegacy)
	}
}
