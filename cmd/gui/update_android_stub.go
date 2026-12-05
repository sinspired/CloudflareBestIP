//go:build !android

package main

import "github.com/wailsapp/wails/v3/pkg/application"

// Android 更新检查只在 Android 构建中启用。
// 桌面端和 iOS 仍会编译 main.go，因此提供空实现满足跨平台编译。
func startAndroidUpdateChecks(*application.App) {}
