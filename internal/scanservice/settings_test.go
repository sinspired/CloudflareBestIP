package scanservice

import (
	"encoding/json"
	"os"
	"testing"
)

func TestSettingsPersistAcrossServiceInstances(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	first := New(nil)
	settings := first.GetDefaults()
	settings.IPInfoAPIKey = "ipapi-secret"
	settings.IPInfoAPIKeyProxyCheck = "proxycheck-secret"
	settings.WorkerEndpoint = "https://my-checker.workers.dev"
	settings.WorkerToken = "worker-secret"
	settings.WorkerProvider = "toicf"
	settings.ProxyIPCandidates = "1.1.1.1:443\n2.2.2.2:443"
	settings.SubscriptionInput = "vless://private-subscription"
	settings.TaskMode = "mihomo"
	settings.MihomoMediaCheck = true
	settings.MihomoSpeedTest = false
	settings.MihomoMode = "proxyip"
	settings.MihomoConcurrency = 12
	settings.StatusBarTheme = "dark"

	payload, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.SaveResults(string(payload), "", "settings"); err != nil {
		t.Fatalf("save settings through SaveResults binding: %v", err)
	}

	second := New(nil)
	loaded := second.GetDefaults()
	if loaded.IPInfoAPIKey != settings.IPInfoAPIKey || loaded.IPInfoAPIKeyProxyCheck != settings.IPInfoAPIKeyProxyCheck {
		t.Fatalf("API keys were not restored: %#v", loaded)
	}
	if loaded.WorkerEndpoint != settings.WorkerEndpoint || loaded.WorkerToken != settings.WorkerToken || loaded.WorkerProvider != settings.WorkerProvider {
		t.Fatalf("Worker settings were not restored: %#v", loaded)
	}
	if loaded.ProxyIPCandidates != settings.ProxyIPCandidates || loaded.SubscriptionInput != settings.SubscriptionInput || loaded.TaskMode != "mihomo" || loaded.MihomoMediaCheck != settings.MihomoMediaCheck || loaded.MihomoSpeedTest != settings.MihomoSpeedTest || loaded.MihomoMode != settings.MihomoMode || loaded.MihomoConcurrency != settings.MihomoConcurrency || loaded.StatusBarTheme != "dark" {
		t.Fatalf("ProxyIP settings were not restored: %#v", loaded)
	}

	path, err := second.settingsFilePath()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("settings permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestDefaultsIncludeZeroConfigurationProxyIP(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)
	settings := New(nil).GetDefaults()
	if settings.WorkerEndpoint == "" {
		t.Fatal("default Worker endpoint is empty")
	}
	if settings.WorkerProvider != "auto" {
		t.Fatalf("default Worker provider = %q", settings.WorkerProvider)
	}
	if settings.ProxyIPLibrary != "default" {
		t.Fatalf("default ProxyIP library = %q", settings.ProxyIPLibrary)
	}
	if !settings.MihomoMediaCheck {
		t.Fatal("Mihomo media checks should be enabled by default")
	}
	if settings.StatusBarTheme != "light" {
		t.Fatalf("default status bar theme = %q, want light", settings.StatusBarTheme)
	}
	if settings.MihomoMode != "original" {
		t.Fatalf("default Mihomo mode = %q, want original", settings.MihomoMode)
	}
	if settings.MihomoConcurrency != defaultMihomoConcurrency {
		t.Fatalf("default Mihomo concurrency = %d, want %d", settings.MihomoConcurrency, defaultMihomoConcurrency)
	}
}

func TestMobileStatusBarPayloadTracksTheme(t *testing.T) {
	tests := []struct {
		theme string
		style string
		color string
	}{
		{theme: "light", style: "dark", color: "#f4f3ed"},
		{theme: "dark", style: "light", color: "#111713"},
	}
	for _, tt := range tests {
		t.Run(tt.theme, func(t *testing.T) {
			var got struct {
				Style  string `json:"style"`
				Hidden bool   `json:"hidden"`
				Color  string `json:"color"`
			}
			if err := json.Unmarshal([]byte(mobileStatusBarPayload(tt.theme)), &got); err != nil {
				t.Fatal(err)
			}
			if got.Style != tt.style || got.Color != tt.color || got.Hidden {
				t.Fatalf("status bar payload = %#v, want style=%q color=%q hidden=false", got, tt.style, tt.color)
			}
		})
	}
}
