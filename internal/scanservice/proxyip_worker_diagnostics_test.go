package scanservice

import (
	"strings"
	"testing"

	"github.com/sinspired/CloudflareBestIP/internal/edgetunnel"
)

func TestFormatProxyIPWorkerFailureDiagnosticsReportsStageAndTiming(t *testing.T) {
	result := edgetunnel.ProxyCheckResult{
		Candidate:    "203.0.113.10:443",
		RuntimeError: "TLS 证书验证未完成，当前结果不能判定为无效",
		ProbeResults: []byte(`{
			"ipv4":{"stage":"tls_handshake","ok":false,"error":"certificate has expired","connect_ms":32,"tls_ms":4000,"http_ms":0},
			"ipv6":{"stage":"tls_handshake","ok":false,"error":"certificate has expired","connect_ms":28,"tls_ms":4000,"http_ms":0}
		}`),
	}

	got := formatProxyIPWorkerFailureDiagnostics([]edgetunnel.ProxyCheckResult{result})
	for _, want := range []string{
		"TLS 握手失败 2 次",
		"平均 4000ms",
		"certificate has expired",
		"运行时/平台异常 1 个",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("diagnostic %q does not contain %q", got, want)
		}
	}
}
