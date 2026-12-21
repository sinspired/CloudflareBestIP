package scanservice

import "testing"

func TestIsLikelyVPNInterface(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{name: "tun0", want: true},
		{name: "tap1", want: true},
		{name: "wg0", want: true},
		{name: "utun2", want: true},
		{name: "ppp0", want: true},
		{name: "ipsec0", want: true},
		{name: "my-vpn", want: true},
		{name: "sing-tun Tunnel", want: true},
		{name: "Wintun Userspace Tunnel", want: true},
		{name: "WireGuard Tunnel", want: true},
		{name: "Tailscale Tunnel", want: true},
		{name: "wlan0", want: false},
		{name: "rmnet_data0", want: false},
		{name: "eth0", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isLikelyVPNInterface(tc.name); got != tc.want {
				t.Fatalf("isLikelyVPNInterface(%q) = %t, want %t", tc.name, got, tc.want)
			}
		})
	}
}

func TestIsLikelyVPNAdapter(t *testing.T) {
	cases := []struct {
		caseName     string
		name         string
		description  string
		isTunnel     bool
		pointToPoint bool
		want         bool
	}{
		{caseName: "localized friendly name with TUN driver description", name: "以太网 5", description: "sing-tun Tunnel", want: true},
		{caseName: "Wintun driver description", name: "以太网 6", description: "Wintun Userspace Tunnel", want: true},
		{caseName: "native tunnel interface type", name: "Ethernet 7", isTunnel: true, want: true},
		{caseName: "point-to-point adapter fallback", name: "Ethernet 8", pointToPoint: true, want: true},
		{caseName: "ordinary ethernet", name: "Ethernet 3", description: "Intel Ethernet Controller", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.caseName, func(t *testing.T) {
			if got := isLikelyVPNAdapter(tc.name, tc.description, tc.isTunnel, tc.pointToPoint); got != tc.want {
				t.Fatalf("isLikelyVPNAdapter(%q, %q, %t, %t) = %t, want %t", tc.name, tc.description, tc.isTunnel, tc.pointToPoint, got, tc.want)
			}
		})
	}
}

func TestApplyMobileNetworkStatus(t *testing.T) {
	cases := []struct {
		name      string
		json      string
		available bool
		connected bool
		network   string
		vpnLikely bool
	}{
		{name: "wifi", json: `{"connected":true,"type":"wifi"}`, available: true, connected: true, network: "wifi"},
		{name: "cellular", json: `{"connected":true,"type":"cellular"}`, available: true, connected: true, network: "cellular"},
		{name: "native vpn flag", json: `{"connected":true,"type":"wifi","vpn":true}`, available: true, connected: true, network: "wifi", vpnLikely: true},
		{name: "VPN active transport", json: `{"connected":true,"type":"vpn"}`, available: true, connected: true, network: "vpn", vpnLikely: true},
		{name: "VPN transport flag", json: `{"connected":true,"type":"cellular","hasVpnTransport":true}`, available: true, connected: true, network: "cellular", vpnLikely: true},
		{name: "native diagnostic unavailable", json: `{"available":false,"connected":false,"type":"none","vpn":false}`, available: false},
		{name: "legacy bridge without available field", json: `{"connected":true,"type":"wifi"}`, available: true, connected: true, network: "wifi"},
		{name: "invalid JSON", json: `{invalid`, available: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got MobileNetworkDiagnostics
			applyMobileNetworkStatus(tc.json, &got)
			if got.Available != tc.available || got.Connected != tc.connected || got.Type != tc.network || got.VPNLikely != tc.vpnLikely {
				t.Fatalf("unexpected diagnostics: %+v", got)
			}
		})
	}
}
