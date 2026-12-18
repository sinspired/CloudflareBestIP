package scanservice

import (
	"strings"
	"testing"
)

func TestStartCustomCategoryRequiresAtLeastOneSelectedSource(t *testing.T) {
	service := &ScanService{}
	err := service.Start(ScanOptions{
		LibraryCategory:         "custom",
		CustomSources:           []CustomInputSource{{ID: "custom-1", Source: "https://example.com/ips.txt", Kind: "url"}},
		SelectedCustomSourceIDs: nil,
	})
	if err == nil || !strings.Contains(err.Error(), "自定义分类没有勾选任何来源") {
		t.Fatalf("Start() error = %v, want an empty custom-selection error", err)
	}
}
