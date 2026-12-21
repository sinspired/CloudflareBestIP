//go:build android

package scanservice

import "github.com/wailsapp/wails/v3/pkg/application"

func startPlatformBackgroundExecution(locale string) {
	if locale == "en" {
		application.Android.StartForegroundService(`{"title":"Cloudflare Best IP","text":"Scan in progress."}`)
		return
	}
	application.Android.StartForegroundService(`{"title":"Cloudflare Best IP","text":"正在检测，完成后会自动停止。"}`)
}

func stopPlatformBackgroundExecution() {
	application.Android.StopForegroundService()
}
