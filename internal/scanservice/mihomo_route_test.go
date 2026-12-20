package scanservice

import "testing"

func TestMihomoRouteConfigKeyUsesHostUUIDAndServer(t *testing.T) {
	base := map[string]any{
		"type":    "vless",
		"server":  "EDGE.Example.COM",
		"port":    443,
		"uuid":    "USER-UUID",
		"network": "ws",
		"ws-opts": map[string]any{"headers": map[string]any{"Host": "CDN.Example.COM"}},
	}
	variant := cloneMihomoMapping(base)
	variant["name"] = "different result label"
	if got, want := mihomoRouteConfigKey(base), mihomoRouteConfigKey(variant); got != want {
		t.Fatalf("route config key changed for presentation-only variant: got %q, want %q", got, want)
	}

	changedHost := cloneMihomoMapping(base)
	changedHost["ws-opts"].(map[string]any)["headers"].(map[string]any)["Host"] = "other.example.com"
	if mihomoRouteConfigKey(base) == mihomoRouteConfigKey(changedHost) {
		t.Fatal("changing Host must produce a different route config key")
	}

	changedUUID := cloneMihomoMapping(base)
	changedUUID["uuid"] = "OTHER-UUID"
	if mihomoRouteConfigKey(base) == mihomoRouteConfigKey(changedUUID) {
		t.Fatal("changing UUID must produce a different route config key")
	}

	changedServer := cloneMihomoMapping(base)
	changedServer["server"] = "other.example.com"
	if mihomoRouteConfigKey(base) == mihomoRouteConfigKey(changedServer) {
		t.Fatal("changing Server must produce a different route config key")
	}
}

func TestMihomoRouteConfigKeyNormalizesCaseAndTrailingDot(t *testing.T) {
	first := map[string]any{
		"server": "edge.example.com.", "uuid": "ABC", "sni": "CDN.EXAMPLE.COM",
	}
	second := map[string]any{
		"server": "EDGE.EXAMPLE.COM", "uuid": "abc", "sni": "cdn.example.com.",
	}
	if got, want := mihomoRouteConfigKey(first), mihomoRouteConfigKey(second); got != want {
		t.Fatalf("normalized route config keys differ: got %q, want %q", got, want)
	}
}

func TestMihomoProxyRouteTargetUsesProxyIPAndServerModeCFExitFallback(t *testing.T) {
	result := MihomoResult{Success: true, ProxyIP: "192.0.2.10", CFExitIP: "198.51.100.10"}
	if got, fallback := mihomoProxyRouteTarget("server", result); got != "192.0.2.10" || fallback {
		t.Fatalf("configured ProxyIP target = %q, fallback=%v; want configured ProxyIP", got, fallback)
	}

	result.ProxyIP = ""
	if got, fallback := mihomoProxyRouteTarget("server", result); got != "198.51.100.10" || !fallback {
		t.Fatalf("Server-mode fallback target = %q, fallback=%v; want CF exit IP", got, fallback)
	}
	if got, fallback := mihomoProxyRouteTarget("original", result); got != "" || fallback {
		t.Fatalf("original-mode target = %q, fallback=%v; must not substitute CF exit IP", got, fallback)
	}
	if got, fallback := mihomoProxyRouteTarget("proxyip", result); got != "" || fallback {
		t.Fatalf("ProxyIP-mode target = %q, fallback=%v; must not substitute CF exit IP", got, fallback)
	}
}

func TestMihomoProxyRouteTargetOnlyUsesSuccessfulTasks(t *testing.T) {
	result := MihomoResult{Success: false, ProxyIP: "192.0.2.10", CFExitIP: "198.51.100.10"}
	if got, fallback := mihomoProxyRouteTarget("server", result); got != "" || fallback {
		t.Fatalf("failed task returned route target %q, fallback=%v", got, fallback)
	}
}
