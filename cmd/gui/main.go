package main

import (
	"embed"
	"log"

	"github.com/sinspired/CloudflareBestIP/internal/appupdate"
	"github.com/sinspired/CloudflareBestIP/internal/scanservice"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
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
	application.RegisterEvent[scanservice.NetworkPreflightRequest]("scan:network-preflight")
	application.RegisterEvent[struct{}]("scan:network-preflight-continue")
	application.RegisterEvent[struct{}]("scan:network-preflight-cancel")
	application.RegisterEvent[scanservice.ProxyIPTaskSummary]("proxyip:complete")
	application.RegisterEvent[appupdate.MobileInfo]("app:update-available")
	application.RegisterEvent[struct{}]("app:update-ui-ready")
	application.RegisterEvent[UpdateCapability]("app:update-capability")
	application.RegisterEvent[struct{}]("app:update-install-request")
	application.RegisterEvent[struct{}]("app:update-cancel-request")
	application.RegisterEvent[struct{}]("app:update-cancelled")
	application.RegisterEvent[struct{}]("app:update-restart-request")
	application.RegisterEvent[string]("app:update-action-error")
	application.RegisterEvent[struct{}]("app:haptic")
	application.RegisterEvent[map[string]any]("ios:backgroundTask")
	application.RegisterEvent[map[string]any]("app:system-notification")
	application.RegisterEvent[map[string]any]("app:custom-source-files-dropped")
}

func main() {
	isMobile := application.System.IsMobile()

	var app *application.App
	notifierService, registerNotifierService, sendNotification := newUpdateNotifier()
	service := scanservice.New(func() *application.App { return app }, sendNotification)
	services := []application.Service{application.NewService(service)}
	if registerNotifierService {
		services = append(services, notifierService)
	}
	app = application.New(application.Options{
		Name:        "Cloudflare Best IP",
		Description: "Cloudflare IP 优选与测速工具",
		Services:    services,
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
		IOS: application.IOSOptions{
			// Match the native window to the initial page theme while the
			// edge-to-edge WKWebView is starting up.
			BackgroundColour: application.NewRGB(244, 246, 248),
		},
		Android: application.AndroidOptions{
			BackgroundColour: application.NewRGB(244, 246, 248),
		},
	})

	windowOptions := application.WebviewWindowOptions{
		Name:           "main",
		Title:          "Cloudflare Best IP",
		URL:            "/",
		EnableFileDrop: !isMobile,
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
	app.Event.On("ios:backgroundTask", func(event *application.CustomEvent) {
		data, ok := event.Data.(map[string]any)
		if ok && (data["message"] == "expired" || data["message"] == "finished") {
			scanservice.MarkBackgroundExecutionExpired()
			service.Stop()
			service.StopLineTrace()
		}
	})
	// The frontend sends one consolidated notification after the complete task
	// pipeline ends. Stage-level workers intentionally do not notify directly.
	app.Event.On("app:system-notification", func(event *application.CustomEvent) {
		data, ok := event.Data.(map[string]any)
		if !ok {
			return
		}
		title, _ := data["title"].(string)
		body, _ := data["body"].(string)
		if title != "" && body != "" && sendNotification != nil {
			sendNotification(title, body)
		}
	})

	mainWindow := app.Window.NewWithOptions(windowOptions)
	if !isMobile {
		mainWindow.OnWindowEvent(events.Common.WindowFilesDropped, func(event *application.WindowEvent) {
			files := event.Context().DroppedFiles()
			details := event.Context().DropTargetDetails()
			if len(files) == 0 || details.ElementID != "customSourceFileDrop" {
				return
			}
			app.Event.Emit("app:custom-source-files-dropped", map[string]any{"files": files})
		})
	}
	app.Event.On("app:haptic", func(_ *application.CustomEvent) {
		if isMobile {
			application.Mobile.Haptic("selection")
		}
	})
	if isMobile {
		// Use Wails' native IME inset watcher on both Android and iOS. The
		// frontend combines this event with visualViewport geometry so the
		// custom-source editor remains above keyboards across WebView resize modes.
		app.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(_ *application.ApplicationEvent) {
			application.Mobile.SetKeyboardWatch(true)
		})
	}
	registerUpdateFrontendReady(app)

	if !isMobile {
		if GuiVersion == "" || GuiVersion == "dev" || GuiVersion == "unknown" {
			setUpdateCapability(false, "当前开发版本不支持应用内更新")
			log.Printf("开发版本不启用自动更新")
		} else if canUpdate, reason := canSelfUpdate(); !canUpdate {
			setUpdateCapability(false, reason)
			log.Printf("当前安装方式不支持应用内自更新: %s", reason)
		} else if err := initDesktopUpdater(app); err != nil {
			setUpdateCapability(false, err.Error())
			log.Printf("初始化自动更新失败: %v", err)
		} else {
			setUpdateCapability(true, "")
			app.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(_ *application.ApplicationEvent) {
				startDesktopUpdateChecks(app, sendNotification)
			})
		}
	}

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
