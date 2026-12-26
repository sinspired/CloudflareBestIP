package scanservice

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestIsPathWithin(t *testing.T) {
	tests := []struct {
		name string
		path string
		root string
		want bool
	}{
		{name: "same directory", path: filepath.Join("C:", "Program Files"), root: filepath.Join("C:", "Program Files"), want: true},
		{name: "child directory", path: filepath.Join("C:", "Program Files", "Vendor", "App"), root: filepath.Join("C:", "Program Files"), want: true},
		{name: "sibling prefix is not child", path: filepath.Join("C:", "Program Files Old", "App"), root: filepath.Join("C:", "Program Files"), want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isPathWithin(tt.path, tt.root, true); got != tt.want {
				t.Fatalf("isPathWithin(%q, %q) = %v, want %v", tt.path, tt.root, got, tt.want)
			}
		})
	}
}

func TestMigrateLegacyAppDataCopyPreservesInstallFiles(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(t.TempDir(), "data")
	legacyFile := filepath.Join(root, "ip-list.txt")
	legacyCache := filepath.Join(root, "source-cache", "source.csv")
	if err := os.MkdirAll(filepath.Dir(legacyCache), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyFile, []byte("1.1.1.1:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyCache, []byte("legacy cache\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := migrateLegacyAppDataCopy(root, dataDir); err != nil {
		t.Fatalf("migrateLegacyAppDataCopy failed: %v", err)
	}
	for _, path := range []string{
		legacyFile,
		legacyCache,
		filepath.Join(dataDir, "ip-lists", "ip-list.txt"),
		filepath.Join(dataDir, "cache", "sources", "source.csv"),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("expected file to remain/exist at %q: %v", path, err)
		}
	}
}

func TestProtectedInstallPathDetectionIsWindowsOnly(t *testing.T) {
	if runtime.GOOS != "windows" {
		if isUnderWindowsProtectedDir(t.TempDir()) {
			t.Fatal("non-Windows platform must not use Windows protected path detection")
		}
	}
}
