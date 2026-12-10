//go:build android || ios

package main

import "github.com/wailsapp/wails/v3/pkg/application"

// Mobile builds must not start the desktop self-replacing updater: Wails mobile
// displays only the main native window. Android uses an in-page release notice
// and opens the APK download in the system browser; iOS installation is user-managed.
func canSelfUpdate() (bool, string)             { return false, "移动端不支持应用内替换更新" }
func initDesktopUpdater(*application.App) error { return nil }
func startDesktopUpdateChecks(*application.App) {}
