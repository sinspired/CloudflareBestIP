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

func TestMobileAssetNames(t *testing.T) {
	tests := []struct {
		platform string
		arch     string
		want     string
	}{
		{"android", "arm64", "CloudflareBestIP-android-arm64-v8a.apk"},
		{"android", "amd64", "CloudflareBestIP-android-x86_64.apk"},
		{"ios", "arm64", "CloudflareBestIP-ios-device.ipa"},
	}
	for _, tt := range tests {
		got, err := mobileAssetNames(tt.platform, tt.arch)
		if err != nil || len(got) == 0 || got[0] != tt.want {
			t.Errorf("mobileAssetNames(%q, %q) = %v, %v; want first asset %q", tt.platform, tt.arch, got, err, tt.want)
		}
	}
}

func TestFindMobileAssetPrefersSignedIPA(t *testing.T) {
	assets := []githubReleaseAsset{
		{Name: "CloudflareBestIP-ios-device-unsigned.ipa", BrowserDownloadURL: "https://github.com/sinspired/CloudflareBestIP/releases/download/v1/unsigned.ipa"},
		{Name: "CloudflareBestIP-ios-device.ipa", BrowserDownloadURL: "https://github.com/sinspired/CloudflareBestIP/releases/download/v1/signed.ipa"},
	}
	expected, _ := mobileAssetNames("ios", "arm64")
	got, ok := findMobileAsset(assets, expected)
	if !ok || got.name != "CloudflareBestIP-ios-device.ipa" {
		t.Fatalf("findMobileAsset() = %#v, %t; want signed IPA", got, ok)
	}
}

func TestValidGitHubDownloadURL(t *testing.T) {
	valid := []string{
		"https://github.com/sinspired/CloudflareBestIP/releases/download/v1/app.apk",
		"https://GITHUB.com/sinspired/CloudflareBestIP/releases/download/v1/app.ipa",
	}
	for _, raw := range valid {
		if !validGitHubDownloadURL(raw) {
			t.Errorf("validGitHubDownloadURL(%q) = false", raw)
		}
	}
	invalid := []string{
		"http://github.com/sinspired/CloudflareBestIP/app.apk",
		"https://github.com.evil.example/app.apk",
		"https://user@github.com/sinspired/CloudflareBestIP/app.apk",
		"https://github.com:8443/sinspired/CloudflareBestIP/app.apk",
	}
	for _, raw := range invalid {
		if validGitHubDownloadURL(raw) {
			t.Errorf("validGitHubDownloadURL(%q) = true", raw)
		}
	}
}
