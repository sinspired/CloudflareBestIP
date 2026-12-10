package appupdate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const repository = "sinspired/CloudflareBestIP"

// MobileInfo is sent to the frontend when a newer release is available.
type MobileInfo struct {
	HasUpdate      bool   `json:"hasUpdate"`
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	ReleaseNotes   string `json:"releaseNotes"`
	PublishDate    string `json:"publishDate"`
	DownloadURL    string `json:"downloadURL"`
	AssetSize      string `json:"assetSize"`
	Platform       string `json:"platform"`
	Arch           string `json:"arch"`
	FileName       string `json:"fileName"`
}

type githubRelease struct {
	TagName     string               `json:"tag_name"`
	Body        string               `json:"body"`
	PublishedAt string               `json:"published_at"`
	Draft       bool                 `json:"draft"`
	Assets      []githubReleaseAsset `json:"assets"`
}

type githubReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

type releaseAsset struct {
	name string
	url  string
	size int64
}

// CheckMobile checks GitHub Releases directly. It deliberately does not use
// the application's proxy helpers or inspect system proxy settings.
func CheckMobile(ctx context.Context, currentVersion, platform, arch string) (MobileInfo, error) {
	currentVersion = normalizeVersion(currentVersion)
	if currentVersion == "" || currentVersion == "dev" || currentVersion == "unknown" {
		return MobileInfo{CurrentVersion: currentVersion, Platform: platform, Arch: arch}, nil
	}

	assetNames, err := mobileAssetNames(platform, arch)
	if err != nil {
		return MobileInfo{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.github.com/repos/"+repository+"/releases?per_page=30", nil)
	if err != nil {
		return MobileInfo{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "CloudflareBestIP-Updater")

	client := &http.Client{Timeout: 25 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return MobileInfo{}, fmt.Errorf("请求 GitHub Releases 失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return MobileInfo{}, fmt.Errorf("GitHub Releases 返回 HTTP %d", resp.StatusCode)
	}

	var releases []githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&releases); err != nil {
		return MobileInfo{}, fmt.Errorf("解析 GitHub Releases 失败: %w", err)
	}

	var newest *githubRelease
	var selected releaseAsset
	for i := range releases {
		release := &releases[i]
		if release.Draft || release.TagName == "" || CompareVersions(release.TagName, currentVersion) <= 0 {
			continue
		}

		asset, ok := findMobileAsset(release.Assets, assetNames)
		if !ok || !validGitHubDownloadURL(asset.url) {
			continue
		}
		if newest == nil || CompareVersions(release.TagName, newest.TagName) > 0 {
			newest = release
			selected = asset
		}
	}

	if newest == nil {
		return MobileInfo{CurrentVersion: currentVersion, Platform: platform, Arch: arch}, nil
	}

	publishDate := newest.PublishedAt
	if len(publishDate) >= 10 {
		publishDate = publishDate[:10]
	}
	size := ""
	if selected.size > 0 {
		size = fmt.Sprintf("%.1f MB", float64(selected.size)/(1024*1024))
	}

	return MobileInfo{
		HasUpdate:      true,
		CurrentVersion: currentVersion,
		LatestVersion:  normalizeVersion(newest.TagName),
		ReleaseNotes:   newest.Body,
		PublishDate:    publishDate,
		DownloadURL:    selected.url,
		AssetSize:      size,
		Platform:       platform,
		Arch:           arch,
		FileName:       selected.name,
	}, nil
}

func mobileAssetNames(platform, arch string) ([]string, error) {
	switch platform {
	case "android":
		switch arch {
		case "arm64":
			return []string{"CloudflareBestIP-android-arm64-v8a.apk"}, nil
		case "amd64":
			return []string{"CloudflareBestIP-android-x86_64.apk"}, nil
		default:
			return nil, fmt.Errorf("暂不支持 Android %s 架构的更新包", arch)
		}
	case "ios":
		if arch != "arm64" {
			return nil, fmt.Errorf("暂不支持 iOS %s 架构的更新包", arch)
		}
		// Prefer the signed IPA when a future release provides one.
		return []string{"CloudflareBestIP-ios-device.ipa", "CloudflareBestIP-ios-device-unsigned.ipa"}, nil
	default:
		return nil, fmt.Errorf("不支持的平台: %s", platform)
	}
}

func findMobileAsset(assets []githubReleaseAsset, expected []string) (releaseAsset, bool) {
	for _, name := range expected {
		for _, asset := range assets {
			if asset.Name == name {
				return releaseAsset{name: asset.Name, url: asset.BrowserDownloadURL, size: asset.Size}, true
			}
		}
	}
	return releaseAsset{}, false
}

func validGitHubDownloadURL(raw string) bool {
	parsed, err := url.Parse(raw)
	return err == nil && parsed.Scheme == "https" &&
		strings.EqualFold(parsed.Hostname(), "github.com") && parsed.User == nil && parsed.Port() == ""
}

func normalizeVersion(version string) string {
	return strings.TrimPrefix(strings.TrimSpace(version), "v")
}

type parsedVersion struct {
	major, minor, patch uint64
	prerelease          []string
}

func parseVersion(version string) (parsedVersion, bool) {
	version = normalizeVersion(version)
	version, _, _ = strings.Cut(version, "+")
	core, pre, hasPre := strings.Cut(version, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return parsedVersion{}, false
	}
	values := [3]uint64{}
	for i, part := range parts {
		value, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return parsedVersion{}, false
		}
		values[i] = value
	}
	result := parsedVersion{major: values[0], minor: values[1], patch: values[2]}
	if hasPre {
		if pre == "" {
			return parsedVersion{}, false
		}
		result.prerelease = strings.Split(pre, ".")
	}
	return result, true
}

// CompareVersions compares SemVer versions and returns -1, 0 or 1.
func CompareVersions(left, right string) int {
	a, okA := parseVersion(left)
	b, okB := parseVersion(right)
	if !okA || !okB {
		return strings.Compare(normalizeVersion(left), normalizeVersion(right))
	}
	for _, pair := range [][2]uint64{{a.major, b.major}, {a.minor, b.minor}, {a.patch, b.patch}} {
		if pair[0] > pair[1] {
			return 1
		}
		if pair[0] < pair[1] {
			return -1
		}
	}
	if len(a.prerelease) == 0 && len(b.prerelease) == 0 {
		return 0
	}
	if len(a.prerelease) == 0 {
		return 1
	}
	if len(b.prerelease) == 0 {
		return -1
	}
	for i := 0; i < len(a.prerelease) && i < len(b.prerelease); i++ {
		leftID, rightID := a.prerelease[i], b.prerelease[i]
		leftNum, leftErr := strconv.ParseUint(leftID, 10, 64)
		rightNum, rightErr := strconv.ParseUint(rightID, 10, 64)
		switch {
		case leftErr == nil && rightErr == nil:
			if leftNum > rightNum {
				return 1
			}
			if leftNum < rightNum {
				return -1
			}
		case leftErr == nil:
			return -1
		case rightErr == nil:
			return 1
		default:
			if cmp := strings.Compare(leftID, rightID); cmp != 0 {
				if cmp > 0 {
					return 1
				}
				return -1
			}
		}
	}
	if len(a.prerelease) > len(b.prerelease) {
		return 1
	}
	if len(a.prerelease) < len(b.prerelease) {
		return -1
	}
	return 0
}
