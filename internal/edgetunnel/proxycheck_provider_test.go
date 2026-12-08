package edgetunnel

import "testing"

func TestHasChatGPTRegionCapability(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{name: "capability", body: `{"provider":"cloudflarebestip","capabilities":["tcp","chatgpt-region-check"]}`, want: true},
		{name: "service probe", body: `{"provider":"cloudflarebestip","service_probes":["chatgpt.com"]}`, want: true},
		{name: "base only", body: `{"provider":"cloudflarebestip","capabilities":["tcp","tls","http"]}`, want: false},
		{name: "malformed", body: `not-json`, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasChatGPTRegionCapability([]byte(tt.body)); got != tt.want {
				t.Fatalf("hasChatGPTRegionCapability() = %v, want %v", got, tt.want)
			}
		})
	}
}
