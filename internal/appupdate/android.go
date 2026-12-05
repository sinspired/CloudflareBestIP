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

	"github.com/sinspired/CloudflareBestIP/internal/githubproxy"
)

const (
	repository = "sinspired/CloudflareBestIP"
	apkAsset   = "CloudflareBestIP-android-universal.apk"
)

type MobileInfo struct {
	HasUpdate      bool   `json:"hasUpdate"`
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	ReleaseNotes   string `json:"releaseNotes"`
	PublishDate    string `json:"publishDate"`
	DownloadURL    string `json:"downloadURL"`
	AssetSize      string `json:"assetSize"`
}

type githubRelease struct {
	TagName     string `json:"tag_name"`
	Body        string `json:"body"`
	PublishedAt string `json:"published_at"`
	Draft       bool   `json:"draft"`
	Assets      []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
		Size               int64  `json:"size"`
	} `json:"assets"`
}

// CheckAndroid looks for the newest published release carrying the universal APK.
// Android can notify the user but must not attempt to replace its own native package.
func CheckAndroid(ctx context.Context, currentVersion string) (MobileInfo, error) {
	currentVersion = normalizeVersion(currentVersion)
	if currentVersion == "" || currentVersion == "dev" {
		return MobileInfo{CurrentVersion: currentVersion}, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.github.com/repos/"+repository+"/releases?per_page=20", nil)
	if err != nil {
		return MobileInfo{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "CloudflareBestIP-Updater")

	client := githubproxy.NewHTTPClient(35 * time.Second)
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
	var apkURL string
	var apkSize int64
	for i := range releases {
		release := &releases[i]
		if release.Draft || release.TagName == "" || CompareVersions(release.TagName, currentVersion) <= 0 {
			continue
		}
		for _, asset := range release.Assets {
			if asset.Name != apkAsset {
				continue
			}
			parsed, parseErr := url.Parse(asset.BrowserDownloadURL)
			if parseErr != nil || parsed.Scheme != "https" || !strings.EqualFold(parsed.Hostname(), "github.com") {
				continue
			}
			if newest == nil || CompareVersions(release.TagName, newest.TagName) > 0 {
				newest = release
				apkURL = asset.BrowserDownloadURL
				apkSize = asset.Size
			}
		}
	}

	if newest == nil {
		return MobileInfo{CurrentVersion: currentVersion}, nil
	}

	publishDate := newest.PublishedAt
	if len(publishDate) >= 10 {
		publishDate = publishDate[:10]
	}
	size := ""
	if apkSize > 0 {
		size = fmt.Sprintf("%.1f MB", float64(apkSize)/(1024*1024))
	}

	return MobileInfo{
		HasUpdate:      true,
		CurrentVersion: currentVersion,
		LatestVersion:  normalizeVersion(newest.TagName),
		ReleaseNotes:   newest.Body,
		PublishDate:    publishDate,
		DownloadURL:    apkURL,
		AssetSize:      size,
	}, nil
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
