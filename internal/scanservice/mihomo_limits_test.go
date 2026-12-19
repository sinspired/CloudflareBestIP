// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"errors"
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
	if len(mihomoRandomSpeedTestURLs) < 5 {
		t.Fatalf("random speed test URL library has only %d sources; want multiple fallbacks", len(mihomoRandomSpeedTestURLs))
	}
	for _, source := range mihomoSpeedTestSourceHistoryList {
		if source.attempts < 15 || source.successes*100 < source.attempts*75 {
			t.Fatalf("unqualified source entered the pool: %s (%d/%d)", source.url, source.successes, source.attempts)
		}
	}
	for i := 0; i < 50; i++ {
		got := shuffledMihomoSpeedTestURLs()
		if len(got) != len(mihomoRandomSpeedTestURLs) {
			t.Fatalf("shuffled URL count = %d, want %d", len(got), len(mihomoRandomSpeedTestURLs))
		}
		seen := make(map[string]bool, len(got))
		for _, candidate := range got {
			if seen[candidate] {
				t.Fatalf("shuffled library contains duplicate URL %q", candidate)
			}
			seen[candidate] = true
		}
		for _, candidate := range mihomoRandomSpeedTestURLs {
			if !seen[candidate] {
				t.Fatalf("shuffled library is missing curated URL %q", candidate)
			}
		}
	}
}

func mihomoSpeedTestTask(server, proxyIP string) mihomoTask {
	mapping := map[string]any{
		"type": "vless", "uuid": "same-uuid", "server": server, "port": 443,
		"servername": "edge.example.com",
		"ws-opts":    map[string]any{"headers": map[string]any{"Host": "shared.example.com"}},
	}
	return mihomoTask{sourceID: "0:node-a", mapping: mapping, proxyIP: proxyIP}
}

func TestMihomoServerSpeedIdentityGroupsOnlyTheSameConcreteServerRoute(t *testing.T) {
	base := mihomoSpeedTestTask("edge.example.com", "198.51.100.10:443")
	differentProxy := mihomoSpeedTestTask("edge.example.com", "198.51.100.11:443")
	differentServer := mihomoSpeedTestTask("edge-2.example.com", "198.51.100.10:443")
	if mihomoServerSpeedIdentityKey(base) != mihomoServerSpeedIdentityKey(differentProxy) {
		t.Fatal("same subscription/protocol/Host/UUID/Server with different ProxyIP must share the Server speed group")
	}
	if mihomoServerSpeedIdentityKey(base) == mihomoServerSpeedIdentityKey(differentServer) {
		t.Fatal("different Server replacements must be measured independently")
	}
	differentPort := mihomoSpeedTestTask("edge.example.com", "198.51.100.10:443")
	differentPort.mapping["port"] = 8443
	if mihomoServerSpeedIdentityKey(differentPort) == mihomoServerSpeedIdentityKey(base) {
		t.Fatal("different Server ports must be measured independently")
	}
	differentGroup := base
	differentGroup.sourceID = "1:node-a"
	if mihomoServerSpeedIdentityKey(differentGroup) == mihomoServerSpeedIdentityKey(base) {
		t.Fatal("different subscription groups must not share Server speed measurements")
	}
	differentHost := base
	differentHost.mapping = cloneMihomoMapping(base.mapping)
	differentHost.mapping["ws-opts"] = map[string]any{"headers": map[string]any{"Host": "different.example.com"}}
	if mihomoServerSpeedIdentityKey(differentHost) == mihomoServerSpeedIdentityKey(base) {
		t.Fatal("different Host values must create independent Server speed groups")
	}
	differentProtocol := base
	differentProtocol.mapping = cloneMihomoMapping(base.mapping)
	differentProtocol.mapping["type"] = "vmess"
	if mihomoServerSpeedIdentityKey(differentProtocol) == mihomoServerSpeedIdentityKey(base) {
		t.Fatal("different protocols must create independent Server speed groups")
	}
	differentUUID := base
	differentUUID.mapping = cloneMihomoMapping(base.mapping)
	differentUUID.mapping["uuid"] = "another-uuid"
	if mihomoServerSpeedIdentityKey(differentUUID) == mihomoServerSpeedIdentityKey(base) {
		t.Fatal("different UUID values must create independent Server speed groups")
	}
}

func TestMihomoSharedSpeedMeasurementPreservesOriginalTaskOrder(t *testing.T) {
	measurement := &mihomoSharedSpeedMeasurement{}
	order0 := measurement.registerOrder()
	order1 := measurement.registerOrder()
	order2 := measurement.registerOrder()

	if err := measurement.waitTurn(context.Background(), order0); err != nil {
		t.Fatalf("first source-order task should run immediately: %v", err)
	}
	result := make(chan error, 1)
	go func() { result <- measurement.waitTurn(context.Background(), order2) }()
	select {
	case err := <-result:
		t.Fatalf("third task must wait for earlier tasks, got %v", err)
	case <-time.After(25 * time.Millisecond):
	}

	// The first route is skipped after liveness failure; the second route can
	// then run, while the third still waits for the second route to finish.
	measurement.completeOrder(order0)
	if err := measurement.waitTurn(context.Background(), order1); err != nil {
		t.Fatalf("second task should proceed after first task is resolved: %v", err)
	}
	select {
	case err := <-result:
		t.Fatalf("third task must still wait for second task, got %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	measurement.completeOrder(order1)
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("third task wait failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("third task was not released after the second task completed")
	}
	measurement.completeOrder(order2)
}

func TestMihomoSharedServerSpeedMeasurementAveragesUpToThreeSamples(t *testing.T) {
	measurement := &mihomoSharedSpeedMeasurement{}
	for _, speed := range []float64{3, 6, 9} {
		if !measurement.reserveSample() {
			t.Fatal("each of the first three paths should reserve a sample")
		}
		measurement.recordSample("https://speed-a.example.test/file", speed, nil)
	}
	if measurement.reserveSample() {
		t.Fatal("fourth and later paths must not be sampled")
	}
	average, err, attempted, samples, successes := measurement.snapshot()
	if err != nil || !attempted || samples != 3 || successes != 3 || average != 6 {
		t.Fatalf("average=%v err=%v attempted=%v samples=%d successes=%d; want 6, attempted, 3/3", average, err, attempted, samples, successes)
	}
}

func TestMihomoSharedServerSpeedMeasurementAveragesSuccessfulSamplesOnly(t *testing.T) {
	measurement := &mihomoSharedSpeedMeasurement{}
	measurement.reserveSample()
	measurement.recordSample("https://speed-a.example.test/file", 4, nil)
	measurement.reserveSample()
	measurement.recordSample("", 0, errors.New("TLS handshake failure"))
	measurement.reserveSample()
	measurement.recordSample("https://speed-a.example.test/file", 8, nil)

	average, err, attempted, samples, successes := measurement.snapshot()
	if err != nil || !attempted || samples != 3 || successes != 2 || average != 6 {
		t.Fatalf("average=%v err=%v attempted=%v samples=%d successes=%d; want average 6 from 2 successful samples", average, err, attempted, samples, successes)
	}
}

func TestMihomoSharedServerSpeedMeasurementAllFailuresRemainFailures(t *testing.T) {
	measurement := &mihomoSharedSpeedMeasurement{}
	for i := 0; i < mihomoMaxSpeedSamplesPerServer; i++ {
		if !measurement.reserveSample() {
			t.Fatalf("sample %d should be reserved", i+1)
		}
		measurement.recordSample("", 0, errors.New("connection failed"))
	}
	average, err, attempted, samples, successes := measurement.snapshot()
	if average != 0 || err == nil || !attempted || samples != 3 || successes != 0 {
		t.Fatalf("average=%v err=%v attempted=%v samples=%d successes=%d; all failed samples must remain failed", average, err, attempted, samples, successes)
	}
}

func TestMihomoServerSpeedMeasurementRegistryDeduplicatesServerGroups(t *testing.T) {
	registry := newMihomoSpeedMeasurementRegistry()
	sameServer := registry.serverMeasurement("same-server")
	if sameServer == nil || registry.serverMeasurement("same-server") != sameServer {
		t.Fatal("same concrete Server route must retrieve the shared measurement group")
	}
	if registry.serverMeasurement("different-server") == sameServer {
		t.Fatal("different Server routes must receive different measurement groups")
	}
}

func TestMihomoTaskProxyIPExtractsExistingTransportPath(t *testing.T) {
	mapping := map[string]any{
		"type": "vless", "uuid": "same-uuid", "server": "edge.example.com", "port": 443,
		"network": "ws", "ws-opts": map[string]any{"path": "/ws?ed=2560&proxyip=proxy.example.net:443"},
	}
	if got := mihomoTaskProxyIP("", mapping); got != "proxy.example.net:443" {
		t.Fatalf("ProxyIP extracted from YAML transport path = %q", got)
	}
	if got := mihomoTaskProxyIP("vless://uuid@edge.example.com:443?type=ws&path=%2Fws%3Fproxyip%3Duri-proxy.example.net%3A443", mapping); got != "uri-proxy.example.net:443" {
		t.Fatalf("ProxyIP extracted from original URI = %q", got)
	}
}

func TestMihomoSpeedSourceHistoryRequiresEnoughSuccessfulSamples(t *testing.T) {
	for _, source := range mihomoSpeedTestSourceHistoryList {
		if source.attempts < 15 {
			t.Errorf("source %s has only %d historical samples; want at least 15", source.url, source.attempts)
		}
		if source.successes <= 0 || source.successes*100 < source.attempts*75 {
			t.Errorf("source %s historical reliability is %d/%d; want at least 75%%", source.url, source.successes, source.attempts)
		}
	}
}

func TestMihomoRandomSpeedLibraryUsesCuratedHTTPSFiles(t *testing.T) {
	if len(mihomoRandomSpeedTestURLs) < 5 {
		t.Fatal("ordinary speed-test library must contain multiple fallback sources")
	}
	for _, candidate := range mihomoRandomSpeedTestURLs {
		lower := strings.ToLower(candidate)
		if !strings.HasPrefix(lower, "https://") {
			t.Fatalf("speed-test source must use HTTPS: %s", candidate)
		}
		for _, deprecated := range []string{"speed.cloudflare.com", "proof.ovh.net/files/10mb.dat", "thinkbroadband.com", "speedtest.tele2.net", "fsn1-speed.hetzner.com"} {
			if strings.Contains(lower, deprecated) {
				t.Fatalf("deprecated or historically unreliable source remains in random library: %s", candidate)
			}
		}
	}
}

func TestMihomoSpeedSourceWeightFavorsHigherHistoricalReliability(t *testing.T) {
	high := mihomoSpeedTestSourceHistory{url: "https://high.example.test/file", successes: 20, attempts: 20}
	low := mihomoSpeedTestSourceHistory{url: "https://low.example.test/file", successes: 15, attempts: 20}
	if mihomoSpeedSourceWeight(high) <= mihomoSpeedSourceWeight(low) {
		t.Fatalf("high reliability weight=%d, low reliability weight=%d; high must be more likely to appear earlier", mihomoSpeedSourceWeight(high), mihomoSpeedSourceWeight(low))
	}
}

func TestPrioritizeMihomoSpeedTestURLsUsesPreviouslySuccessfulSource(t *testing.T) {
	urls := []string{
		"https://broken.example.test/file",
		"https://working.example.test/file",
		"https://backup.example.test/file",
	}
	got := prioritizeMihomoSpeedTestURLs(urls, "https://working.example.test/file")
	want := []string{
		"https://working.example.test/file",
		"https://broken.example.test/file",
		"https://backup.example.test/file",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("ordered speed sources = %#v; want %#v", got, want)
	}
	if got := prioritizeMihomoSpeedTestURLs(urls, "https://missing.example.test/file"); strings.Join(got, "|") != strings.Join(urls, "|") {
		t.Fatalf("unknown preferred source changed order: %#v", got)
	}
}

func TestMihomoSpeedFallbackUsesNextSourceAfterFailure(t *testing.T) {
	var requests []string
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests = append(requests, req.URL.String())
		if req.URL.Host == "broken.example.test" {
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Header:     http.Header{"Content-Length": []string{"0"}},
				Body:       &countingReadCloser{reader: strings.NewReader("")},
				Request:    req,
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Length": []string{"131072"}},
			Body:       &countingReadCloser{reader: strings.NewReader(strings.Repeat("x", 128*1024))},
			Request:    req,
		}, nil
	})
	speed, usedURL, err := measureMihomoSpeedWithFallback(context.Background(), transport, []string{
		"https://broken.example.test/file",
		"https://working.example.test/file",
	}, 64*1024, time.Second)
	if err != nil || speed <= 0 {
		t.Fatalf("fallback speed=%f url=%q err=%v; want successful fallback", speed, usedURL, err)
	}
	if usedURL != "https://working.example.test/file" {
		t.Fatalf("used URL = %q; want working fallback URL", usedURL)
	}
	if len(requests) != 2 {
		t.Fatalf("requests = %v; want first failure and one fallback", requests)
	}
}

func TestMihomoSharedSpeedMeasurementAveragesOnlyMostReliableSource(t *testing.T) {
	measurement := &mihomoSharedSpeedMeasurement{}
	measurement.reserveSample()
	measurement.recordSample("https://a.example.test/file", 10, nil)
	measurement.reserveSample()
	measurement.recordSample("https://b.example.test/file", 100, nil)
	measurement.reserveSample()
	measurement.recordSample("https://a.example.test/file", 20, nil)
	average, err, attempted, samples, successes := measurement.snapshot()
	if err != nil || !attempted || samples != 3 || successes != 2 || average != 15 {
		t.Fatalf("average=%v err=%v attempted=%v samples=%d successes=%d; want source A average=15 from 2/3 attempts", average, err, attempted, samples, successes)
	}
	if got := measurement.selectedSource(); got != "https://a.example.test/file" {
		t.Fatalf("selected source = %q; want source with most successful samples", got)
	}
}

func TestBuildMihomoSpeedTestURLsPutsCustomURLFirstAndKeepsFallbacks(t *testing.T) {
	custom := "https://custom.example.test/speed.bin"
	urls, replaced := buildMihomoSpeedTestURLs(custom, true)
	if replaced || len(urls) < 2 || urls[0] != custom {
		t.Fatalf("custom fallback URLs = %#v, replaced=%v; custom URL must be first with built-in backups", urls, replaced)
	}
	urls, replaced = buildMihomoSpeedTestURLs("random", true)
	if replaced || len(urls) != len(mihomoRandomSpeedTestURLs) {
		t.Fatalf("random URL pool = %d, replaced=%v; want full curated pool", len(urls), replaced)
	}
}

func TestLegacySpeedURLsAreMigratedToOrdinaryPool(t *testing.T) {
	legacyURLs := []string{
		"https://speed.cloudflare.com/__down?bytes=1073741824",
		"https://proof.ovh.net/files/10Mb.dat",
		"https://download.thinkbroadband.com/10MB.zip",
	}
	for _, legacyURL := range legacyURLs {
		got, replaced := configureMihomoOrdinarySpeedURL(legacyURL, true)
		if got != defaultMihomoSpeedTestURL || !replaced {
			t.Errorf("legacy URL %q = (%q, replaced=%v), want random ordinary pool", legacyURL, got, replaced)
		}
	}
	if got, replaced := configureMihomoOrdinarySpeedURL(legacyURLs[0], false); got != "" || replaced {
		t.Fatalf("disabled ordinary speed test must remain disabled: (%q, replaced=%v)", got, replaced)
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

func TestMeasureMihomoSpeedFollowsSafeHTTPSRedirect(t *testing.T) {
	var requests []string
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests = append(requests, req.URL.String())
		if req.URL.Host == "first.example.test" {
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": []string{"https://second.example.test/file"}}, Body: &countingReadCloser{reader: strings.NewReader("redirect")}, Request: req}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: &countingReadCloser{reader: strings.NewReader(strings.Repeat("x", 128*1024))}, Request: req}, nil
	})
	if _, err := measureMihomoSpeed(context.Background(), transport, "https://first.example.test/file", 64*1024, time.Second); err != nil {
		t.Fatalf("safe HTTPS redirect should succeed: %v", err)
	}
	if len(requests) != 2 || requests[1] != "https://second.example.test/file" {
		t.Fatalf("redirect sequence = %#v; want original and HTTPS destination", requests)
	}
}

func TestMeasureMihomoSpeedBlocksHTTPSDowngradeRedirect(t *testing.T) {
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": []string{"http://insecure.example.test/file"}}, Body: &countingReadCloser{reader: strings.NewReader("redirect")}, Request: req}, nil
	})
	_, err := measureMihomoSpeed(context.Background(), transport, "https://first.example.test/file", 64*1024, time.Second)
	if err == nil || !strings.Contains(err.Error(), "非 HTTPS") {
		t.Fatalf("HTTP downgrade should be rejected, got %v", err)
	}
}
