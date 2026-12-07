package appupdate

import "testing"

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		left, right string
		want        int
	}{
		{"v2.0.0-alpha.10", "v2.0.0-alpha.9", 1},
		{"2.0.0", "2.0.0-rc.1", 1},
		{"2.0.1", "2.0.0", 1},
		{"2.0.0-beta.2", "2.0.0-beta.10", -1},
		{"v2.0.0-alpha.7", "2.0.0-alpha.7", 0},
		{"1.9.9", "2.0.0-alpha.1", -1},
	}
	for _, tt := range tests {
		if got := CompareVersions(tt.left, tt.right); got != tt.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tt.left, tt.right, got, tt.want)
		}
	}
}
