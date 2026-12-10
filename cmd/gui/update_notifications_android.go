//go:build android

package main

import (
	"encoding/json"
	"log/slog"

	"github.com/wailsapp/wails/v3/pkg/application"
)

func newUpdateNotifier() (application.Service, bool, func(title, body string)) {
	return application.Service{}, false, sendOSNotification
}

// sendOSNotification 通过 Wails Android API 发送带正文的系统通知。
func sendOSNotification(title, body string) {
	defer func() {
		if recovered := recover(); recovered != nil {
			slog.Warn("发送 Android 系统通知异常", "panic", recovered)
		}
	}()

	payload, err := json.Marshal(map[string]string{
		"title": title,
		"body":  body,
	})
	if err != nil {
		slog.Warn("构建 Android 通知内容失败", "error", err)
		return
	}

	application.Android.Notify(string(payload))
	application.Mobile.Haptic("notification")
}
