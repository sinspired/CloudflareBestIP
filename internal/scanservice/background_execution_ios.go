//go:build ios

package scanservice

import "github.com/wailsapp/wails/v3/pkg/application"

// Wails also ends the task after this timeout; let iOS expire it first.
const iosBackgroundTaskWindowSeconds = 24 * 60 * 60

func startPlatformBackgroundExecution(string) {
	application.IOS.BeginBackgroundTask(iosBackgroundTaskWindowSeconds)
}

func stopPlatformBackgroundExecution() {
	application.IOS.EndBackgroundTask()
}
