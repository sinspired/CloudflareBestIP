package main

import (
	"sync"

	"github.com/sinspired/CloudflareBestIP/internal/appupdate"
	"github.com/wailsapp/wails/v3/pkg/application"
)

var latestUpdateState struct {
	sync.RWMutex
	info *appupdate.MobileInfo
}

func publishAppUpdate(app *application.App, info appupdate.MobileInfo, notify func(title, body string)) {
	if !info.HasUpdate {
		return
	}

	latestUpdateState.Lock()
	latestUpdateState.info = &info
	latestUpdateState.Unlock()

	if notify != nil {
		body := "发现新版本，请打开应用查看更新说明和下载地址。"
		if info.LatestVersion != "" {
			body = "新版本 v" + info.LatestVersion + " 已发布，请打开应用查看更新说明和下载地址。"
		}
		notify("Cloudflare Best IP 更新", body)
	}
	app.Event.Emit("app:update-available", info)
}

func registerUpdateFrontendReady(app *application.App) {
	app.Event.On("app:update-ui-ready", func(_ *application.CustomEvent) {
		latestUpdateState.RLock()
		info := latestUpdateState.info
		if info != nil {
			copy := *info
			info = &copy
		}
		latestUpdateState.RUnlock()
		if info != nil {
			app.Event.Emit("app:update-available", *info)
		}
	})
}
