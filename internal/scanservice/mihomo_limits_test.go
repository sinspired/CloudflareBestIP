// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type countingReadCloser struct {
	reader *strings.Reader
	read   int64
}

func (r *countingReadCloser) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.read += int64(n)
	return n, err
}

func (r *countingReadCloser) Close() error { return nil }

type slowChunkReadCloser struct {
	chunk []byte
	delay time.Duration
}

func (r *slowChunkReadCloser) Read(p []byte) (int, error) {
	time.Sleep(r.delay)
	n := copy(p, r.chunk)
	return n, nil
}

func (r *slowChunkReadCloser) Close() error { return nil }

func TestNormalizeMihomoRuntimeLimitsDefaultsAndClamps(t *testing.T) {
	defaults := normalizeMihomoRuntimeLimits(ScanOptions{})
	if defaults.livenessTimeout != 6*time.Second {
		t.Fatalf("default proxy dial timeout = %s, want 6s", defaults.livenessTimeout)
	}
	if defaults.speedTimeout != 10*time.Second {
		t.Fatalf("default speed timeout = %s, want 10s", defaults.speedTimeout)
	}
	if defaults.speedMaxBytes != 50_000_000 {
		t.Fatalf("default speed byte cap = %d, want 50 MB", defaults.speedMaxBytes)
	}

	clamped := normalizeMihomoRuntimeLimits(ScanOptions{
		MihomoLivenessTimeoutMS: 100_000,
		MihomoSpeedTimeoutMS:    100_000,
		MihomoSpeedMaxBytesMB:   200,
	})
	if clamped.livenessTimeout != 15*time.Second {
		t.Fatalf("maximum proxy dial timeout = %s, want 15s", clamped.livenessTimeout)
	}
	if clamped.speedTimeout != 15*time.Second {
		t.Fatalf("maximum speed timeout = %s, want 15s", clamped.speedTimeout)
	}
	if clamped.speedMaxBytes != 100_000_000 {
		t.Fatalf("maximum speed byte cap = %d, want 100 MB", clamped.speedMaxBytes)
	}

	minimums := normalizeMihomoRuntimeLimits(ScanOptions{
		MihomoLivenessTimeoutMS: 100,
		MihomoSpeedTimeoutMS:    100,
	})
	if minimums.livenessTimeout != time.Second || minimums.speedTimeout != time.Second {
		t.Fatalf("minimum timeout limits not enforced: %+v", minimums)
	}
}

func TestMeasureMihomoSpeedHonorsConfiguredByteLimit(t *testing.T) {
	body := &countingReadCloser{reader: strings.NewReader(strings.Repeat("x", 512*1024))}
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       body,
			Request:    req,
		}, nil
	})

	speed, err := measureMihomoSpeed(context.Background(), transport, "https://speed.example.test/file", 64<<10, time.Second)
	if err != nil {
		t.Fatalf("measure speed: %v", err)
	}
	if speed <= 0 {
		t.Fatalf("speed = %f, want positive sample", speed)
	}
	if body.read != 64<<10 {
		t.Fatalf("read %d bytes, want exact 64 KiB cap", body.read)
	}
}

func TestMeasureMihomoSpeedExcludesConnectionAndHeaderDelay(t *testing.T) {
	body := &countingReadCloser{reader: strings.NewReader(strings.Repeat("x", 2<<20))}
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		// Simulate slow proxy establishment / TLS / response headers.
		time.Sleep(250 * time.Millisecond)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       body,
			Request:    req,
		}, nil
	})

	speed, err := measureMihomoSpeed(context.Background(), transport, "https://speed.example.test/file", 2<<20, time.Second)
	if err != nil {
		t.Fatalf("measure speed: %v", err)
	}
	// The 250 ms pre-body delay must not be counted as download time.
	if speed < 5 {
		t.Fatalf("speed = %.2f MB/s; connection/header delay appears included", speed)
	}
}

func TestMeasureMihomoSpeedTimeoutDoesNotConsumeDownloadWindowDuringHeaders(t *testing.T) {
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		time.Sleep(250 * time.Millisecond)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       &countingReadCloser{reader: strings.NewReader(strings.Repeat("x", 2<<20))},
			Request:    req,
		}, nil
	})
	speed, err := measureMihomoSpeed(context.Background(), transport, "https://speed.example.test/slow-headers", 2<<20, 40*time.Millisecond)
	if err != nil {
		t.Fatalf("header delay must not consume the download window: %v", err)
	}
	if speed <= 0 {
		t.Fatalf("speed = %f, want positive sample", speed)
	}
}

func TestMeasureMihomoSpeedBodyTimeoutReturnsPartialSample(t *testing.T) {
	body := &slowChunkReadCloser{chunk: make([]byte, 32*1024), delay: 5 * time.Millisecond}
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: body, Request: req}, nil
	})
	speed, err := measureMihomoSpeed(context.Background(), transport, "https://speed.example.test/slow-body", 20<<20, 350*time.Millisecond)
	if err != nil {
		t.Fatalf("expected partial body sample at timeout, got %v", err)
	}
	if speed <= 0 {
		t.Fatalf("speed = %f, want positive partial sample", speed)
	}
}

func TestMeasureMihomoSpeedUsesRangeForCacheFly100MBAsset(t *testing.T) {
	const sampleBytes = int64(1 << 20)
	body := &countingReadCloser{reader: strings.NewReader(strings.Repeat("x", int(sampleBytes)))}
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if got, want := req.Header.Get("Range"), "bytes=0-1048575"; got != want {
			t.Fatalf("Range header = %q, want %q", got, want)
		}
		return &http.Response{
			StatusCode: http.StatusPartialContent,
			Header:     http.Header{"Content-Range": []string{"bytes 0-1048575/104857600"}},
			Body:       body,
			Request:    req,
		}, nil
	})

	speed, err := measureMihomoSpeed(context.Background(), transport, "https://cachefly.cachefly.net/100mb.test", sampleBytes, time.Second)
	if err != nil {
		t.Fatalf("measure CacheFly range response: %v", err)
	}
	if speed <= 0 || body.read != sampleBytes {
		t.Fatalf("speed=%f MB/s, read=%d bytes; want positive speed and %d bytes", speed, body.read, sampleBytes)
	}
}

func TestMeasureMihomoSpeedRejectsTinyResponseWithDiagnostics(t *testing.T) {
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header: http.Header{
				"Content-Type": []string{"text/html; charset=utf-8"},
			},
			Body:    &countingReadCloser{reader: strings.NewReader("I just served you 100mb\r\n")},
			Request: req,
		}, nil
	})
	_, err := measureMihomoSpeed(context.Background(), transport, "https://cachefly.example.test/100mb.test", 1<<20, time.Second)
	if err == nil {
		t.Fatal("expected tiny response to be rejected")
	}
	for _, want := range []string{"仅读取 25 字节", "HTTP 200", "text/html", "I just served you 100mb"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not contain diagnostic %q", err, want)
		}
	}
}

func TestMeasureMihomoSpeedDoesNotRejectByContentTypeAlone(t *testing.T) {
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/html"}},
			Body:       &countingReadCloser{reader: strings.NewReader(strings.Repeat("x", 256*1024))},
			Request:    req,
		}, nil
	})
	speed, err := measureMihomoSpeed(context.Background(), transport, "https://speed.example.test/file", 256*1024, time.Second)
	if err != nil {
		t.Fatalf("a sufficiently large 2xx response must be measured regardless of MIME type: %v", err)
	}
	if speed <= 0 {
		t.Fatalf("speed = %f, want positive sample", speed)
	}
}

func TestMeasureMihomoSpeedReportsRedirectTarget(t *testing.T) {
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"https://other.example.test/file"}},
			Body:       &countingReadCloser{reader: strings.NewReader("redirect")},
			Request:    req,
		}, nil
	})
	_, err := measureMihomoSpeed(context.Background(), transport, "https://cachefly.example.test/100mb.test", 1<<20, time.Second)
	if err == nil || !strings.Contains(err.Error(), "https://other.example.test/file") {
		t.Fatalf("expected redirect target in error, got %v", err)
	}
}

func TestConfigureMihomoRuntimeUsesRandomLibraryByDefault(t *testing.T) {
	got := configureMihomoRuntime("", true)
	if got != "random" {
		t.Fatalf("default speed URL = %q, want random library", got)
	}
	if got := configureMihomoRuntime("https://custom.example.test/file", true); got != "https://custom.example.test/file" {
		t.Fatalf("custom speed URL was not preserved: %q", got)
	}
}

func TestManualNodesCanTryReplacementsAlongsideOrdinarySubscription(t *testing.T) {
	manualNode := "vless://123e4567-e89b-12d3-a456-426614174001@manual.example.com:443?encryption=none&security=tls&type=ws&host=manual.example.com&path=%2Fws#manual"
	subscriptionNode := "vless://aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa@ordinary.example.com:443?encryption=none&security=tls&type=ws&host=ordinary.example.com&path=%2Fws#ordinary"
	groups := []mihomoSubscriptionInputGroup{
		{Source: "本地配置", Data: manualNode},
		{Source: "https://ordinary.example/sub", Data: subscriptionNode},
	}
	candidates := []string{"1.1.1.1:8443", "1.0.0.1:8443"}

	serverTasks, _, err := buildMihomoTasksForGroups(groups, candidates, "server")
	if err != nil {
		t.Fatalf("build Server tasks: %v", err)
	}
	var manualServerVariants, subscriptionServerVariants int
	for _, task := range serverTasks {
		if task.serverOverride {
			if strings.Contains(task.sourceID, "0:") {
				manualServerVariants++
			} else {
				subscriptionServerVariants++
			}
		}
	}
	if manualServerVariants != len(candidates) || subscriptionServerVariants != 0 {
		t.Fatalf("Server variants: manual=%d subscription=%d; want %d and 0; tasks=%#v", manualServerVariants, subscriptionServerVariants, len(candidates), serverTasks)
	}

	proxyTasks, _, err := buildMihomoTasksForGroups(groups, candidates, "proxyip")
	if err != nil {
		t.Fatalf("build ProxyIP tasks: %v", err)
	}
	var manualProxyVariants, subscriptionProxyVariants int
	for _, task := range proxyTasks {
		if task.proxyIP != "" {
			if strings.Contains(task.sourceID, "0:") {
				manualProxyVariants++
			} else {
				subscriptionProxyVariants++
			}
		}
	}
	if manualProxyVariants != 1 || subscriptionProxyVariants != 0 {
		t.Fatalf("a manually supplied Host + UUID + TLS EdgeTunnel-like node should qualify, while a single ordinary subscription node should not: manual=%d subscription=%d; tasks=%#v", manualProxyVariants, subscriptionProxyVariants, proxyTasks)
	}

	cloudflareManual := []mihomoSubscriptionInputGroup{{
		Source: "本地配置",
		Data:   strings.Replace(manualNode, "manual.example.com:443", "104.16.0.1:443", 1),
	}}
	cloudflareTasks, _, err := buildMihomoTasksForGroups(cloudflareManual, candidates, "proxyip")
	if err != nil {
		t.Fatalf("build Cloudflare manual ProxyIP tasks: %v", err)
	}
	cloudflareProxyVariants := 0
	for _, task := range cloudflareTasks {
		if task.proxyIP != "" {
			cloudflareProxyVariants++
		}
	}
	if cloudflareProxyVariants != 1 {
		t.Fatalf("Cloudflare IP manual node ProxyIP variants=%d, want 1; tasks=%#v", cloudflareProxyVariants, cloudflareTasks)
	}

}

func TestMihomoRandomSpeedTestURLUsesCuratedLibrary(t *testing.T) {
	if len(mihomoRandomSpeedTestURLs) == 0 {
		t.Fatal("random speed test URL library must not be empty")
	}
	for i := 0; i < 50; i++ {
		got := randomMihomoSpeedTestURL()
		found := false
		for _, candidate := range mihomoRandomSpeedTestURLs {
			if got == candidate {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("random URL %q is not in the curated library", got)
		}
	}
}

func TestMihomoProxyIPSpeedTestOnlyMeasuresInjectedCandidates(t *testing.T) {
	baseline := mihomoTask{}
	candidate := mihomoTask{proxyIP: "198.51.100.10:443", proxyIPSpeedRepresentative: true}
	if mihomoShouldRunSpeedTest(true, true, baseline) {
		t.Fatal("ProxyIP-only speed test must skip the original-node baseline")
	}
	if !mihomoShouldRunSpeedTest(true, true, candidate) {
		t.Fatal("ProxyIP-only speed test must measure injected candidates")
	}
	if mihomoShouldRunSpeedTest(false, true, candidate) {
		t.Fatal("disabled speed test must remain disabled")
	}
	if !mihomoShouldRunSpeedTest(true, false, baseline) {
		t.Fatal("normal speed test must continue measuring baseline nodes")
	}
}

func TestConfigureMihomoRuntimePreservesRandomSpeedLibrarySelection(t *testing.T) {
	if got := configureMihomoRuntime("random", true); got != "random" {
		t.Fatalf("random speed URL = %q, want random sentinel", got)
	}
	if got := configureMihomoRuntime("random", false); got != "" {
		t.Fatalf("disabled random speed URL = %q, want empty", got)
	}
}

func TestMihomoProxyIPSpeedTestDeduplicatesSharedEdgeTunnelIdentity(t *testing.T) {
	seen := make(map[string]struct{})
	base := mihomoTask{sourceID: "0:node-a", proxyIP: "198.51.100.10:443", mapping: map[string]any{
		"type": "vless", "uuid": "same-uuid", "servername": "edge.example.com",
	}}
	base.mapping["ws-opts"] = map[string]any{"headers": map[string]any{"Host": "shared.example.com"}}
	other := base
	other.sourceID = "0:node-b"
	if !isMihomoProxyIPSpeedRepresentative(base, seen) {
		t.Fatal("first shared identity should be selected")
	}
	if isMihomoProxyIPSpeedRepresentative(other, seen) {
		t.Fatal("same subscription, type, UUID and Host should only be measured once")
	}
	differentGroup := other
	differentGroup.sourceID = "1:node-c"
	if !isMihomoProxyIPSpeedRepresentative(differentGroup, seen) {
		t.Fatal("same node identity in a different subscription should be measured independently")
	}

	differentHost := other
	differentHost.mapping = cloneMihomoMapping(other.mapping)
	differentHost.mapping["ws-opts"] = map[string]any{"headers": map[string]any{"Host": "different.example.com"}}
	if !isMihomoProxyIPSpeedRepresentative(differentHost, seen) {
		t.Fatal("a different Host in the same subscription should be measured independently")
	}

	differentProtocol := other
	differentProtocol.mapping = cloneMihomoMapping(other.mapping)
	differentProtocol.mapping["type"] = "vmess"
	if !isMihomoProxyIPSpeedRepresentative(differentProtocol, seen) {
		t.Fatal("a different protocol in the same subscription should be measured independently")
	}
}
