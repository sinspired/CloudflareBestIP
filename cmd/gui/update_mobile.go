//go:build android || ios

package main

import (
	"github.com/wailsapp/wails/v3/pkg/application"
)

func canSelfUpdate() (bool, string)                                       { return false, "移动端需要手动安装更新" }
func initDesktopUpdater(*application.App) error                           { return nil }
func startDesktopUpdateChecks(*application.App, func(title, body string)) {}
