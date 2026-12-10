package edgetunnel

import (
	"net/http"
)

const proxyCheckBrowserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// applyProxyCheckHeaders makes API requests resemble same-origin browser
// requests. Several public ProxyIP APIs apply browser-oriented request checks;
// use the API host itself as Referer so the same defaults work across providers.
func applyProxyCheckHeaders(req *http.Request) {
	if req == nil {
		return
	}
	req.Header.Set("User-Agent", proxyCheckBrowserUserAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
	req.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
	req.Header.Set("Sec-Fetch-Dest", "empty")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if req.URL != nil && req.Header.Get("Referer") == "" {
		referer := *req.URL
		referer.Path = "/"
		referer.RawPath = ""
		referer.RawQuery = ""
		referer.Fragment = ""
		req.Header.Set("Referer", referer.String())
	}
	if req.Body != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
}
