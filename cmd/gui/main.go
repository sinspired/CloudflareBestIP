package main

import (
	"embed"
	"log"

	"github.com/sinspired/CloudflareBestIP/internal/scanservice"
	"github.com/wailsapp/wails/v3/pkg/application"
)

var (
	GuiVersion    = "dev"
	CurrentCommit = "unknown"
)

//go:embed all:frontend/dist
var assets embed.FS

//go:embed frontend/public/appicon.png
var appIcon []byte

func init() {
	application.RegisterEvent[scanservice.ScanProgress]("scan:progress")
	application.RegisterEvent[scanservice.ScanLog]("scan:log")
	application.RegisterEvent[scanservice.ScanState]("scan:state")
	application.RegisterEvent[scanservice.ScanError]("scan:error")
	application.RegisterEvent[scanservice.ScanSummary]("scan:complete")
	application.RegisterEvent[scanservice.ProxyIPTaskSummary]("proxyip:complete")
}

func main() {
	isMobile := application.System.IsMobile()

	var app *application.App
	service := scanservice.New(func() *application.App { return app })
	app = application.New(application.Options{
		Name:        "Cloudflare Best IP",
		Description: "Cloudflare IP 优选与测速工具",
		Services:    []application.Service{application.NewService(service)},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
	})

	windowOptions := application.WebviewWindowOptions{
		Name:  "main",
		Title: "Cloudflare Best IP",
		URL:   "/",
	}
	if isMobile {
		// Mobile WebViews use the full native screen; CSS handles responsive layout
		// and safe-area insets. Desktop-only sizing and icons stay off mobile.
	} else {
		app.SetIcon(appIcon)
		// The app draws its own title bar so the window chrome follows the
		// selected surface theme. Keep native resizing and Windows hit-testing.
		windowOptions.Frameless = true
		windowOptions.Windows = application.WindowsWindow{
			NonClientRegionSupport: true,
		}
		windowOptions.Width = 1160
		windowOptions.Height = 780
		windowOptions.MinWidth = 760
		windowOptions.MinHeight = 560
		windowOptions.BackgroundColour = application.NewRGB(246, 246, 244)
	}
	app.Window.NewWithOptions(windowOptions)

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
