package main

import (
	"embed"
	"log"

	"github.com/sinspired/CloudflareBestIP/internal/scanservice"
	"github.com/wailsapp/wails/v3/pkg/application"
)

//go:embed all:frontend/dist
var assets embed.FS

func init() {
	application.RegisterEvent[scanservice.ScanProgress]("scan:progress")
	application.RegisterEvent[scanservice.ScanLog]("scan:log")
	application.RegisterEvent[scanservice.ScanState]("scan:state")
	application.RegisterEvent[scanservice.ScanError]("scan:error")
	application.RegisterEvent[scanservice.ScanSummary]("scan:complete")
}

func main() {
	var app *application.App
	service := scanservice.New(func() *application.App { return app })
	app = application.New(application.Options{
		Name:        "Cloudflare Best IP",
		Description: "Cloudflare IP 优选与测速工具",
		Services:    []application.Service{application.NewService(service)},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
	})
	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:  "main",
		Title: "Cloudflare Best IP",
		URL:   "/",
	})
	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
