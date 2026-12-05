//go:build !android && !ios

package main

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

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

func startDesktopUpdateChecks(app *application.App) {
	go func() {
		timer := time.NewTimer(15 * time.Second)
		defer timer.Stop()
		for {
			<-timer.C
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			release, err := app.Updater.Check(ctx)
			cancel()
			if err != nil {
				log.Printf("自动检查更新失败: %v", err)
			} else if release != nil {
				log.Printf("发现 CloudflareBestIP 新版本 %s", release.Version)
				if err := app.Updater.CheckAndInstall(context.Background()); err != nil {
					log.Printf("启动更新器失败: %v", err)
				}
			}
			timer.Reset(6 * time.Hour)
		}
	}()
}
