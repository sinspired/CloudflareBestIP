//go:build android

package scanservice

import (
	"log"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// startForegroundService keeps the Android process eligible to continue the
// active scan while the Activity is backgrounded. Wails owns the native
// service and notification implementation.
func startForegroundService() {
	application.Android.StartForegroundService(`{"title":"Cloudflare Best IP 检测中","text":"正在检测 VPN/TUN 环境、网络连通性及流量测速"}`)
	log.Printf("started Android scan foreground service")
}

func stopForegroundService() {
	application.Android.StopForegroundService()
	log.Printf("stopped Android scan foreground service")
}
