//go:build !android && !ios

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/appupdate"
	"github.com/sinspired/CloudflareBestIP/internal/githubproxy"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/updater"
	"github.com/wailsapp/wails/v3/pkg/updater/providers/github"
)

const updateRepository = "sinspired/CloudflareBestIP"

var desktopUpdateActions struct {
	sync.Mutex
	checking        bool
	installing      bool
	restarting      bool
	cancel          context.CancelFunc
	cancelRequested bool
}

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

	// The main window owns the update experience. Background checks are silent;
	// the custom dialog starts the official Wails download/install flow only
	// after the user chooses “应用内更新”.
	if err := app.Updater.Init(updater.Config{
		CurrentVersion: version,
		Providers:      []updater.Provider{provider},
		Window:         updater.WindowNone,
	}); err != nil {
		return err
	}
	registerDesktopUpdaterActions(app)
	return nil
}

func registerDesktopUpdaterActions(app *application.App) {
	app.Event.On("app:update-install-request", func(_ *application.CustomEvent) {
		desktopUpdateActions.Lock()
		if desktopUpdateActions.checking || desktopUpdateActions.installing || desktopUpdateActions.restarting {
			desktopUpdateActions.Unlock()
			app.Event.Emit("app:update-action-error", "更新检查或更新任务正在进行，请稍后再试。")
			return
		}
		ctx, cancel := context.WithCancel(app.Context())
		desktopUpdateActions.installing = true
		desktopUpdateActions.cancel = cancel
		desktopUpdateActions.cancelRequested = false
		desktopUpdateActions.Unlock()

		go func() {
			defer func() {
				cancel()
				desktopUpdateActions.Lock()
				wasCancelled := desktopUpdateActions.cancelRequested
				updateIsReady := app.Updater.State() == updater.StateReady
				desktopUpdateActions.cancelRequested = false
				desktopUpdateActions.cancel = nil
				desktopUpdateActions.installing = false
				desktopUpdateActions.Unlock()
				if wasCancelled && !updateIsReady {
					app.Event.Emit("app:update-cancelled", struct{}{})
				}
			}()
			if err := app.Updater.CheckAndInstall(ctx); err != nil {
				if errors.Is(err, context.Canceled) {
					log.Printf("用户停止了应用内更新")
					return
				}
				log.Printf("应用内更新失败: %v", err)
				app.Event.Emit("app:update-action-error", err.Error())
			}
		}()
	})

	app.Event.On("app:update-cancel-request", func(_ *application.CustomEvent) {
		desktopUpdateActions.Lock()
		cancel := desktopUpdateActions.cancel
		if !desktopUpdateActions.installing || cancel == nil {
			desktopUpdateActions.Unlock()
			app.Event.Emit("app:update-action-error", "当前没有正在进行的应用内更新。")
			return
		}
		if app.Updater.State() == updater.StateReady {
			desktopUpdateActions.Unlock()
			app.Event.Emit("app:update-action-error", "更新已经准备完成，请直接重启并应用。")
			return
		}
		desktopUpdateActions.cancelRequested = true
		cancel()
		desktopUpdateActions.Unlock()
	})

	app.Event.On("app:update-restart-request", func(_ *application.CustomEvent) {
		desktopUpdateActions.Lock()
		state := app.Updater.State()
		// EventUpdateReady can reach the frontend just before the CheckAndInstall
		// goroutine returns. StateReady is authoritative, so don't reject a valid
		// restart merely because the wrapper goroutine is finishing its defer.
		if desktopUpdateActions.restarting || (desktopUpdateActions.installing && state != updater.StateReady) {
			desktopUpdateActions.Unlock()
			return
		}
		if state != updater.StateReady {
			desktopUpdateActions.Unlock()
			app.Event.Emit("app:update-action-error", "更新尚未准备完成，请稍后重试。")
			return
		}
		desktopUpdateActions.installing = false
		desktopUpdateActions.restarting = true
		desktopUpdateActions.Unlock()

		go func() {
			if err := app.Updater.Restart(app.Context()); err != nil {
				desktopUpdateActions.Lock()
				desktopUpdateActions.restarting = false
				desktopUpdateActions.Unlock()
				log.Printf("重启并应用更新失败: %v", err)
				app.Event.Emit("app:update-action-error", err.Error())
			}
		}()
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
		lastNotified := ""
		for {
			select {
			case <-app.Context().Done():
				return
			case <-timer.C:
			}
			desktopUpdateActions.Lock()
			if desktopUpdateActions.checking || desktopUpdateActions.installing || desktopUpdateActions.restarting {
				desktopUpdateActions.Unlock()
				timer.Reset(6 * time.Hour)
				continue
			}
			desktopUpdateActions.checking = true
			desktopUpdateActions.Unlock()

			ctx, cancel := context.WithTimeout(app.Context(), 30*time.Second)
			release, err := app.Updater.Check(ctx)
			cancel()
			desktopUpdateActions.Lock()
			desktopUpdateActions.checking = false
			desktopUpdateActions.Unlock()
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
				log.Printf("发现 CloudflareBestIP 新版本 %s", release.Version)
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
