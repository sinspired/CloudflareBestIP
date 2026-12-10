package main

import (
	"context"
	"log"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/appupdate"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// startAndroidUpdateChecks reports release availability to the main WebView.
// It does not create a second Wails window or replace the installed APK.
func startAndroidUpdateChecks(app *application.App) {
	go func() {
		initial := time.NewTimer(10 * time.Second)
		defer initial.Stop()
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		lastNotified := ""
		for {
			select {
			case <-initial.C:
			case <-ticker.C:
			}
			ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
			info, err := appupdate.CheckAndroid(ctx, GuiVersion)
			cancel()
			if err != nil {
				log.Printf("Android 检查更新失败: %v", err)
				continue
			}
			if info.HasUpdate && info.LatestVersion != lastNotified {
				lastNotified = info.LatestVersion
				app.Event.Emit("app:update-available", info)
			}
		}
	}()
}
