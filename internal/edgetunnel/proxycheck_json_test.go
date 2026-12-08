package edgetunnel

import (
	"strings"
	"testing"
)

func TestHasOTCResultJSONFields(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{
			name: "Wasmer array response",
			body: `[{"目标":"1.2.3.4:443","有效ProxyIP":true,"出口ip":"2001:db8::1","响应时间":"28ms"}]`,
			want: true,
		},
		{
			name: "wrapped results response",
			body: `{"ok":true,"results":[{"target":"1.2.3.4:443","valid":false}]}`,
			want: true,
		},
		{
			name: "generic health response",
			body: `{"ok":true,"service":"ProxyIP API","provider":"example"}`,
			want: false,
		},
		{
			name: "candidate message without verdict",
			body: `{"target":"1.2.3.4:443","message":"unknown"}`,
			want: false,
		},
		{
			name: "candidate with explicit negative verdict",
			body: `{"target":"1.2.3.4:443","ok":false}`,
			want: true,
		},
		{
			name: "empty array",
			body: `[]`,
			want: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hasOTCResultJSONFields([]byte(test.body)); got != test.want {
				t.Fatalf("hasOTCResultJSONFields() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestInspectProxyJSONFormatIncludesRecognizedFields(t *testing.T) {
	body := []byte(`[{"目标":"1.2.3.4:443","有效ProxyIP":true,"出口ip":"2001:db8::1"}]`)
	got := inspectProxyJSONFormat(body)
	if !strings.HasPrefix(got, "JSON 数组（字段：") {
		t.Fatalf("inspectProxyJSONFormat() = %q", got)
	}
	for _, key := range []string{"目标", "出口ip", "有效ProxyIP"} {
		if !strings.Contains(got, key) {
			t.Errorf("format %q does not include field %q", got, key)
		}
	}
}

func TestHasToiCFResultJSONFields(t *testing.T) {
	body := []byte(`[{"candidate":"1.2.3.4:443","ok":true,"supports_ipv4":true,"supports_ipv6":false,"inferred_stack":"ipv4_only"}]`)
	if !hasToiCFResultJSONFields(body) {
		t.Fatal("expected ToiCF result schema to be recognized")
	}
}

func TestHasProxyResultJSONFields(t *testing.T) {
	body := []byte(`{"candidate":"1.2.3.4:443","success":false,"runtime_error":"TLS failed"}`)
	if !hasProxyResultJSONFields(body) {
		t.Fatal("expected CloudflareBestIP Worker result schema to be recognized")
	}
}
