//go:build !android && !ios

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/appupdate"
	"github.com/sinspired/CloudflareBestIP/internal/githubproxy"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/updater"
	"github.com/wailsapp/wails/v3/pkg/updater/providers/github"
)

const updateRepository = "sinspired/CloudflareBestIP"

func canSelfUpdate() (bool, string) {
	executable, err := os.Executable()
	if err != nil {
		return false, "无法确定当前程序路径: " + err.Error()
	}
	if resolved, resolveErr := filepath.EvalSymlinks(executable); resolveErr == nil {
		executable = resolved
	}
	targetDir := filepath.Dir(executable)

	switch runtime.GOOS {
	case "windows":
		programFiles := []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")}
		pathLower := strings.ToLower(filepath.Clean(executable))
		for _, root := range programFiles {
			if root == "" {
				continue
			}
			root = strings.ToLower(filepath.Clean(root)) + string(os.PathSeparator)
			if strings.HasPrefix(pathLower, root) {
				return false, "当前安装在 Program Files，更新需要管理员权限；请使用用户级安装版"
			}
		}
	case "linux":
		cleanDir := filepath.Clean(targetDir)
		if cleanDir == "/usr/bin" || cleanDir == "/usr/local/bin" || cleanDir == "/bin" || cleanDir == "/sbin" || cleanDir == "/usr/sbin" {
			return false, "当前程序由系统包管理器安装，请使用包管理器更新"
		}
	case "darwin":
		for dir := targetDir; dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
			if strings.HasSuffix(strings.ToLower(dir), ".app") {
				targetDir = filepath.Dir(dir)
				break
			}
		}
	}

	probe, err := os.CreateTemp(targetDir, ".cloudflarebestip-update-check-*")
	if err != nil {
		return false, "程序所在目录不可写: " + err.Error()
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return true, ""
}

func initDesktopUpdater(app *application.App) error {
	version := strings.TrimPrefix(strings.TrimSpace(GuiVersion), "v")
	if version == "" || version == "dev" || version == "unknown" {
		return nil
	}

	provider, err := github.New(github.Config{
		Repository:    updateRepository,
		Prerelease:    true,
		ChecksumAsset: "checksums-platform.txt",
		AssetMatcher:  matchDesktopUpdateAsset,
		HTTPClient:    githubproxy.NewHTTPClient(45 * time.Second),
	})
	if err != nil {
		return err
	}

	// Window is intentionally left at the default built-in Wails updater UI.
	// Checks are driven by our own timer so an up-to-date result stays silent.
	return app.Updater.Init(updater.Config{
		CurrentVersion: version,
		Providers:      []updater.Provider{provider},
	})
}

func matchDesktopUpdateAsset(req updater.CheckRequest, assets []github.ReleaseAsset) int {
	arch := req.Arch
	switch arch {
	case "x86_64", "x64":
		arch = "amd64"
	case "aarch64":
		arch = "arm64"
	}
	if arch != "amd64" && arch != "arm64" {
		return -1
	}

	var expected string
	switch req.Platform {
	case "windows":
		expected = "CloudflareBestIP-windows-" + arch + ".exe"
	case "darwin":
		expected = "CloudflareBestIP-macos-" + arch + ".app.zip"
	case "linux":
		expected = "CloudflareBestIP-linux-" + arch + ".tar.gz"
	default:
		return -1
	}

	for i := range assets {
		if assets[i].Name == expected {
			return i
		}
	}
	return -1
}

func startDesktopUpdateChecks(app *application.App, notify func(title, body string)) {
	go func() {
		timer := time.NewTimer(15 * time.Second)
		defer timer.Stop()
		lastAutoOpened := ""
		lastNotified := ""
		for {
			select {
			case <-app.Context().Done():
				return
			case <-timer.C:
			}
			ctx, cancel := context.WithTimeout(app.Context(), 30*time.Second)
			release, err := app.Updater.Check(ctx)
			cancel()
			if err != nil {
				log.Printf("自动检查更新失败: %v", err)
			} else if release != nil {
				info := desktopUpdateInfo(release)
				if info.LatestVersion != lastNotified {
					lastNotified = info.LatestVersion
					publishAppUpdate(app, info, notify)
				} else {
					app.Event.Emit("app:update-available", info)
				}
				if info.LatestVersion != lastAutoOpened {
					lastAutoOpened = info.LatestVersion
					log.Printf("发现 CloudflareBestIP 新版本 %s", release.Version)
					if err := app.Updater.CheckAndInstall(app.Context()); err != nil {
						log.Printf("启动更新器失败: %v", err)
					}
				}
			}
			timer.Reset(6 * time.Hour)
		}
	}()
}

func desktopUpdateInfo(release *updater.Release) appupdate.MobileInfo {
	version := strings.TrimPrefix(strings.TrimSpace(release.Version), "v")
	publishDate := ""
	if !release.PublishedAt.IsZero() {
		publishDate = release.PublishedAt.Format("2006-01-02")
	}
	size := ""
	if release.Artifact.Size > 0 {
		size = fmt.Sprintf("%.1f MB", float64(release.Artifact.Size)/(1024*1024))
	}
	return appupdate.MobileInfo{
		HasUpdate:      true,
		CurrentVersion: strings.TrimPrefix(strings.TrimSpace(GuiVersion), "v"),
		LatestVersion:  version,
		ReleaseNotes:   release.Notes,
		PublishDate:    publishDate,
		DownloadURL:    "https://github.com/" + updateRepository + "/releases/tag/v" + version,
		AssetSize:      size,
		Platform:       release.Artifact.Platform,
		Arch:           release.Artifact.Arch,
		FileName:       release.Artifact.Filename,
	}
}
