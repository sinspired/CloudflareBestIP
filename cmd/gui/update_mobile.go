//go:build android || ios

package main

import "github.com/wailsapp/wails/v3/pkg/application"

// The Wails self-replacing updater is desktop-only. Mobile builds use the
// release notification flow in update_android.go instead.
func canSelfUpdate() (bool, string)             { return false, "移动端不支持应用内替换更新" }
func initDesktopUpdater(*application.App) error { return nil }
func startDesktopUpdateChecks(*application.App) {}
