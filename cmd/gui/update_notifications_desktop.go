//go:build !android && !ios

package main

import (
	"log/slog"
	"strings"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/services/notifications"
)

func newUpdateNotifier() (application.Service, bool, func(title, body string)) {
	service := notifications.New()
	send := func(title, body string) {
		title = strings.TrimSpace(title)
		body = strings.TrimSpace(body)
		if title == "" || body == "" {
			return
		}

		go func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					slog.Warn("发送桌面系统通知异常", "panic", recovered)
				}
			}()

			authorized, err := service.CheckNotificationAuthorization()
			if err != nil {
				slog.Warn("检查系统通知权限失败", "error", err)
				return
			}
			if !authorized {
				authorized, err = service.RequestNotificationAuthorization()
				if err != nil {
					slog.Warn("请求系统通知权限失败", "error", err)
					return
				}
				if !authorized {
					slog.Debug("系统通知权限未获授权")
					return
				}
			}

			// Wails v3.1.0 的 Windows 实现生成 Toast header 时遗漏必填的 arguments，
			// 因此不设置 ThreadID，避免生成不符合 Windows Toast schema 的 XML。
			if err := service.SendNotification(notifications.NotificationOptions{
				ID:    "cloudflarebestip",
				Title: title,
				Body:  body,
			}); err != nil {
				slog.Warn("发送系统通知失败", "error", err)
			}
		}()
	}
	return application.NewService(service), true, send
}
