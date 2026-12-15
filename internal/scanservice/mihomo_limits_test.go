// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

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

func TestNormalizeMihomoRuntimeLimitsDefaultsAndClamps(t *testing.T) {
	defaults := normalizeMihomoRuntimeLimits(ScanOptions{})
	if defaults.livenessTimeout != 6*time.Second {
		t.Fatalf("default proxy dial timeout = %s, want 6s", defaults.livenessTimeout)
	}
	if defaults.speedTimeout != 10*time.Second {
		t.Fatalf("default speed timeout = %s, want 10s", defaults.speedTimeout)
	}
	if defaults.speedMaxBytes != 20_000_000 {
		t.Fatalf("default speed byte cap = %d, want 20 MB", defaults.speedMaxBytes)
	}

	clamped := normalizeMihomoRuntimeLimits(ScanOptions{
		MihomoLivenessTimeoutMS: 100_000,
		MihomoSpeedTimeoutMS:    100_000,
		MihomoSpeedMaxBytesMB:   200,
	})
	if clamped.livenessTimeout != 15*time.Second {
		t.Fatalf("maximum proxy dial timeout = %s, want 15s", clamped.livenessTimeout)
	}
	if clamped.speedTimeout != 60*time.Second {
		t.Fatalf("maximum speed timeout = %s, want 60s", clamped.speedTimeout)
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

func TestMeasureMihomoSpeedTimeoutCoversResponseHeaders(t *testing.T) {
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		<-req.Context().Done()
		return nil, req.Context().Err()
	})

	started := time.Now()
	_, err := measureMihomoSpeed(context.Background(), transport, "https://speed.example.test/slow-headers", 1<<20, 40*time.Millisecond)
	if err == nil {
		t.Fatal("expected total request timeout before response headers")
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("timeout took %s, want <500ms", elapsed)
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
