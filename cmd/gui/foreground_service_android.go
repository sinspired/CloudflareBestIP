//go:build android

package main

import (
	"log"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// startScanForegroundService 在 Android 上启动检测专用前台服务。
// 调用时检测任务已经被 ScanService 接受，调用方应确保当前 Activity 仍在前台。
func startScanForegroundService() {
	application.Android.StartForegroundService(`{"title":"Cloudflare Best IP 检测中","text":"正在执行 VPN/TUN、连通性及流量测速任务"}`)
	log.Printf("已启动 Android 检测前台服务")
}

// stopScanForegroundService 在检测任务退出时关闭前台服务及常驻通知。
func stopScanForegroundService() {
	application.Android.StopForegroundService()
	log.Printf("已停止 Android 检测前台服务")
}
