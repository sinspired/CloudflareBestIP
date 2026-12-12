package engine

import (
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

func TestEstimateCIDRAddressSpaceCountsUnionWithoutOverlap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ranges.txt")
	content := "# test ranges\n192.0.2.0/24\n192.0.2.0/25\n198.51.100.0/24\n2001:db8::/126\n2001:db8::/127\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := estimateCIDRAddressSpace(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.PrefixCount != 5 {
		t.Fatalf("prefix count = %d, want 5", got.PrefixCount)
	}
	if got.IPv4.String() != "512" {
		t.Fatalf("IPv4 address count = %s, want 512", got.IPv4)
	}
	if got.IPv6.String() != "4" {
		t.Fatalf("IPv6 address count = %s, want 4", got.IPv6)
	}
}

func TestFormatAddressCount(t *testing.T) {
	if got := formatAddressCount(big.NewInt(1234567890)); got != "1,234,567,890" {
		t.Fatalf("formatted count = %q", got)
	}
}
