package scanservice

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/appupdate"
)

// CheckMobileUpdate checks GitHub Releases and returns update metadata only.
// The frontend calls this after the WebView is ready; no native updater window,
// notification, or background-service API is involved.
func (s *ScanService) CheckMobileUpdate(currentVersion string) (info appupdate.MobileInfo, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("检查更新异常: %v", recovered)
		}
	}()

	if runtime.GOOS != "android" && runtime.GOOS != "ios" {
		return appupdate.MobileInfo{}, errors.New("移动端更新检查仅支持 Android 和 iOS")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	info, err = appupdate.CheckMobile(ctx, currentVersion, runtime.GOOS, runtime.GOARCH)
	if err == nil && info.HasUpdate {
		body := "有新版本 v" + info.LatestVersion + " 已发布。打开应用查看更新说明和下载地址。"
		s.notifyOS("Cloudflare Best IP 更新", body)
	}
	return info, err
}
