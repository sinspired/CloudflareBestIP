package scanservice

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/sinspired/CloudflareBestIP/internal/engine"
)

func TestDefaultMihomoTimeoutAndDownloadLimit(t *testing.T) {
	defaults := (&ScanService{}).defaultScanOptions()
	if defaults.MihomoLivenessTimeoutMS != 6000 {
		t.Fatalf("default proxy dial timeout = %dms, want 6000ms", defaults.MihomoLivenessTimeoutMS)
	}
	if defaults.MihomoSpeedTimeoutMS != 10000 {
		t.Fatalf("default speed timeout = %dms, want 10000ms", defaults.MihomoSpeedTimeoutMS)
	}
	if defaults.MihomoSpeedMaxBytesMB != defaultMihomoSpeedMaxBytesMB {
		t.Fatalf("default speed download cap = %dMB, want %dMB", defaults.MihomoSpeedMaxBytesMB, defaultMihomoSpeedMaxBytesMB)
	}
	if defaults.IPInfoConcurrency != engine.DefaultIPInfoConcurrency {
		t.Fatalf("default IP information concurrency = %d, want %d", defaults.IPInfoConcurrency, engine.DefaultIPInfoConcurrency)
	}
	if defaults.ProxyIPLocalConcurrency != defaultProxyIPLocalConcurrency {
		t.Fatalf("default ProxyIP local concurrency = %d, want %d", defaults.ProxyIPLocalConcurrency, defaultProxyIPLocalConcurrency)
	}
	if !defaults.UseIPv6 {
		t.Fatal("IPv6 should be enabled by default outside the official IPv4-only source override")
	}
	if defaults.InputFile != "cidr-blind-scan-bundle" {
		t.Fatalf("default CDN source = %q, want unified CIDR blind-scan bundle", defaults.InputFile)
	}
}

func TestPrevious15SecondMihomoTimeoutMigratesTo6SecondDialTimeout(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	service := New(nil)
	settings := service.defaultScanOptions()
	settings.MihomoLivenessTimeoutMS = legacyDefaultMihomoLivenessTimeoutMS
	payload, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	path, err := service.settingsFilePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded := service.GetDefaults()
	if loaded.MihomoLivenessTimeoutMS != defaultMihomoLivenessTimeoutMS {
		t.Fatalf("previous 15000 ms default = %d ms, want migrated dial timeout %d ms", loaded.MihomoLivenessTimeoutMS, defaultMihomoLivenessTimeoutMS)
	}
}

func TestPreviousMihomoCacheFly50MBDefaultMigratesTo100MB(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	service := New(nil)
	settings := service.defaultScanOptions()
	settings.MihomoSpeedTestURL = "https://cachefly.cachefly.net/50mb.test"
	payload, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	path, err := service.settingsFilePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded := service.GetDefaults()
	if loaded.MihomoSpeedTestURL != defaultMihomoSpeedTestURL {
		t.Fatalf("previous built-in URL = %q, want migrated URL %q", loaded.MihomoSpeedTestURL, defaultMihomoSpeedTestURL)
	}
}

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
	settings.WorkerProvider = "manual"
	settings.WorkerAPIChoice = "otc-pvf"
	settings.ProxyIPCandidates = "1.1.1.1:443\n2.2.2.2:443"
	settings.MihomoServerFallbackCandidates = "104.16.184.241:443\n172.64.157.133:443"
	settings.SubscriptionInput = "vless://private-subscription"
	settings.TaskMode = "mihomo"
	settings.MihomoMediaCheck = true
	settings.MihomoSpeedTest = false
	settings.PremiumRouteTraceEnabled = true
	settings.IPInfoConcurrency = 24
	settings.ProxyIPPremiumRouteTraceEnabled = true
	settings.MihomoPremiumRouteTraceEnabled = true
	settings.MihomoMode = "proxyip"
	settings.ProxyIPUseOptimizedCandidates = false
	settings.MihomoUseOptimizedCandidates = true
	settings.MihomoUsePreviousProxyIPCandidates = false
	settings.MihomoConcurrency = 12
	settings.MihomoLivenessTimeoutMS = 9000
	settings.MihomoSpeedTimeoutMS = 15000
	settings.MihomoSpeedMaxBytesMB = 45
	settings.StatusBarTheme = "dark"
	settings.DownloadTestEnabled = false
	settings.AutoProxyIPCheck = false
	settings.DefaultPorts = []int{443, 2083, 8443, 5000, 3001}
	settings.CustomHTTPSPorts = []int{5000, 3001}
	settings.CustomHTTPSPortStart = 5001
	settings.CustomHTTPSPortEnd = 5010
	settings.InputFile = ""
	settings.InputFiles = nil
	settings.InputSources = []string{"https://example.com/custom-ips.txt"}
	settings.CustomSources = []CustomInputSource{
		{ID: "custom-local-01", Source: "/tmp/custom-ips.txt", Kind: "file"},
		{ID: "custom-url-01", Source: "https://example.com/custom-ips.txt", Kind: "url"},
	}
	settings.SelectedCustomSourceIDs = []string{"custom-url-01"}
	settings.LibraryCategory = "custom"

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
	if loaded.WorkerEndpoint != settings.WorkerEndpoint || loaded.WorkerToken != settings.WorkerToken || loaded.WorkerProvider != settings.WorkerProvider || loaded.WorkerAPIChoice != settings.WorkerAPIChoice {
		t.Fatalf("Worker settings were not restored: %#v", loaded)
	}
	if loaded.ProxyIPCandidates != settings.ProxyIPCandidates || loaded.MihomoServerFallbackCandidates != settings.MihomoServerFallbackCandidates || loaded.SubscriptionInput != settings.SubscriptionInput || loaded.TaskMode != "mihomo" || !loaded.PremiumRouteTraceEnabled || !loaded.ProxyIPPremiumRouteTraceEnabled || !loaded.MihomoPremiumRouteTraceEnabled || loaded.MihomoMediaCheck != settings.MihomoMediaCheck || loaded.MihomoSpeedTest != settings.MihomoSpeedTest || loaded.MihomoMode != settings.MihomoMode || loaded.MihomoConcurrency != settings.MihomoConcurrency || loaded.MihomoLivenessTimeoutMS != settings.MihomoLivenessTimeoutMS || loaded.MihomoSpeedTimeoutMS != settings.MihomoSpeedTimeoutMS || loaded.MihomoSpeedMaxBytesMB != settings.MihomoSpeedMaxBytesMB || loaded.IPInfoConcurrency != settings.IPInfoConcurrency || loaded.StatusBarTheme != "dark" {
		t.Fatalf("ProxyIP settings were not restored: %#v", loaded)
	}
	if loaded.ProxyIPUseOptimizedCandidates != settings.ProxyIPUseOptimizedCandidates || loaded.MihomoUseOptimizedCandidates != settings.MihomoUseOptimizedCandidates || loaded.MihomoUsePreviousProxyIPCandidates != settings.MihomoUsePreviousProxyIPCandidates {
		t.Fatalf("quick candidate preferences were not restored: proxyip optimized=%t, mihomo optimized=%t, mihomo previous=%t", loaded.ProxyIPUseOptimizedCandidates, loaded.MihomoUseOptimizedCandidates, loaded.MihomoUsePreviousProxyIPCandidates)
	}
	if loaded.DownloadTestEnabled || loaded.AutoProxyIPCheck {
		t.Fatalf("disabled scan toggles were not restored: download=%t autoProxyIP=%t", loaded.DownloadTestEnabled, loaded.AutoProxyIPCheck)
	}
	if len(loaded.DefaultPorts) != 5 || loaded.DefaultPorts[0] != 443 || loaded.DefaultPorts[1] != 2083 || loaded.DefaultPorts[2] != 8443 || loaded.DefaultPorts[3] != 5000 || loaded.DefaultPorts[4] != 3001 {
		t.Fatalf("default ports were not restored: %v", loaded.DefaultPorts)
	}
	if len(loaded.CustomHTTPSPorts) != 2 || loaded.CustomHTTPSPorts[0] != 5000 || loaded.CustomHTTPSPorts[1] != 3001 {
		t.Fatalf("custom HTTPS ports were not restored: %v", loaded.CustomHTTPSPorts)
	}
	if loaded.CustomHTTPSPortStart != 5001 || loaded.CustomHTTPSPortEnd != 5010 {
		t.Fatalf("custom HTTPS port range was not restored: %d-%d", loaded.CustomHTTPSPortStart, loaded.CustomHTTPSPortEnd)
	}
	if loaded.LibraryCategory != "custom" || len(loaded.CustomSources) != 2 || len(loaded.SelectedCustomSourceIDs) != 1 || loaded.SelectedCustomSourceIDs[0] != "custom-url-01" {
		t.Fatalf("custom source list / selection was not restored: category=%q sources=%+v selected=%v", loaded.LibraryCategory, loaded.CustomSources, loaded.SelectedCustomSourceIDs)
	}

	// An intentionally empty selection must survive JSON persistence. Omitting
	// this field would make the frontend treat it as a legacy config and select
	// every custom entry again on the next launch.
	settings.SelectedCustomSourceIDs = []string{}
	emptySelectionPayload, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	var persistedFields map[string]json.RawMessage
	if err := json.Unmarshal(emptySelectionPayload, &persistedFields); err != nil {
		t.Fatal(err)
	}
	if string(persistedFields["selectedCustomSourceIDs"]) != "[]" {
		t.Fatalf("empty custom selection was not persisted explicitly: %s", persistedFields["selectedCustomSourceIDs"])
	}
	if _, err := first.SaveResults(string(emptySelectionPayload), "", "settings"); err != nil {
		t.Fatalf("save empty custom selection: %v", err)
	}
	loadedEmptySelection := New(nil).GetDefaults()
	if loadedEmptySelection.SelectedCustomSourceIDs == nil || len(loadedEmptySelection.SelectedCustomSourceIDs) != 0 {
		t.Fatalf("empty custom selection was not restored: %v", loadedEmptySelection.SelectedCustomSourceIDs)
	}
}

func TestLegacySettingsDefaultQuickCandidatePreferencesToEnabled(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	service := New(nil)
	path, err := service.settingsFilePath()
	if err != nil {
		t.Fatal(err)
	}
	legacySettings := service.defaultScanOptions()
	payload, err := json.Marshal(legacySettings)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "proxyIPUseOptimizedCandidates")
	delete(fields, "mihomoUseOptimizedCandidates")
	delete(fields, "mihomoUsePreviousProxyIPCandidates")
	payload, err = json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded := New(nil).GetDefaults()
	if !loaded.ProxyIPUseOptimizedCandidates || !loaded.MihomoUseOptimizedCandidates || !loaded.MihomoUsePreviousProxyIPCandidates {
		t.Fatalf("legacy settings should default available quick candidate sources to enabled: proxyip=%t mihomo=%t previous=%t", loaded.ProxyIPUseOptimizedCandidates, loaded.MihomoUseOptimizedCandidates, loaded.MihomoUsePreviousProxyIPCandidates)
	}
}

func TestLegacyCustomHTTPPortsMigrateToHTTPS(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	service := New(nil)
	path, err := service.settingsFilePath()
	if err != nil {
		t.Fatal(err)
	}
	legacySettings := service.defaultScanOptions()
	payload, err := json.Marshal(legacySettings)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "customHttpsPorts")
	fields["customHTTPPorts"] = json.RawMessage(`[5000,3001]`)
	payload, err = json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded := New(nil).GetDefaults()
	if len(loaded.CustomHTTPSPorts) != 2 || loaded.CustomHTTPSPorts[0] != 5000 || loaded.CustomHTTPSPorts[1] != 3001 {
		t.Fatalf("legacy custom HTTP ports were not migrated to HTTPS: %v", loaded.CustomHTTPSPorts)
	}
	if len(loaded.DefaultPorts) != 3 || loaded.DefaultPorts[0] != 443 || loaded.DefaultPorts[1] != 5000 || loaded.DefaultPorts[2] != 3001 {
		t.Fatalf("migrated custom HTTPS ports were not included in defaults: %v", loaded.DefaultPorts)
	}
}

func TestDefaultsIncludeZeroConfigurationProxyIP(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)
	settings := New(nil).GetDefaults()
	if settings.MaxThreads != 1000 {
		t.Fatalf("default latency concurrency = %d, want 1000", settings.MaxThreads)
	}
	if settings.SpeedTestThreads != 10 {
		t.Fatalf("default speed-test concurrency = %d, want 10", settings.SpeedTestThreads)
	}
	if settings.PremiumRouteConcurrency != engine.DefaultPremiumRouteConcurrency {
		t.Fatalf("default route concurrency = %d, want %d", settings.PremiumRouteConcurrency, engine.DefaultPremiumRouteConcurrency)
	}
	if settings.WorkerEndpoint == "" {
		t.Fatal("default Worker endpoint is empty")
	}
	if settings.WorkerProvider != "auto" {
		t.Fatalf("default Worker provider = %q, want auto", settings.WorkerProvider)
	}
	if settings.WorkerAPIChoice != "wasmer" {
		t.Fatalf("default Worker API choice = %q, want wasmer", settings.WorkerAPIChoice)
	}
	if settings.ProxyIPLibrary != "__scan_current__" {
		t.Fatalf("default ProxyIP library = %q, want previous CDN scan results", settings.ProxyIPLibrary)
	}
	if !settings.MihomoMediaCheck {
		t.Fatal("Mihomo media checks should be enabled by default")
	}
	if !settings.DownloadTestEnabled || !settings.AutoProxyIPCheck {
		t.Fatal("download testing and automatic ProxyIP checks should be enabled by default")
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

func TestSavedConcurrencyValuesAlwaysRemainUserControlled(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	t.Run("preserve values equal to previous defaults", func(t *testing.T) {
		service := New(nil)
		path, err := service.settingsFilePath()
		if err != nil {
			t.Fatal(err)
		}
		userSettings := service.defaultScanOptions()
		// These may be intentional user choices. Never overwrite them based
		// only on their numeric values matching an older built-in default.
		userSettings.MaxThreads = 200
		userSettings.SpeedTestThreads = 1
		userSettings.PremiumRouteConcurrency = 96
		userSettings.IPInfoConcurrency = 20
		userSettings.ProxyIPLocalConcurrency = 96
		payload, err := json.Marshal(userSettings)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, payload, 0o600); err != nil {
			t.Fatal(err)
		}

		loaded := New(nil).GetDefaults()
		if loaded.MaxThreads != 200 || loaded.SpeedTestThreads != 1 || loaded.PremiumRouteConcurrency != 96 || loaded.IPInfoConcurrency != 20 || loaded.ProxyIPLocalConcurrency != 96 {
			t.Fatalf("saved concurrency = latency %d / speed %d / route %d / IP info %d / ProxyIP local %d, want 200 / 1 / 96 / 20 / 96", loaded.MaxThreads, loaded.SpeedTestThreads, loaded.PremiumRouteConcurrency, loaded.IPInfoConcurrency, loaded.ProxyIPLocalConcurrency)
		}
	})

	t.Run("apply new defaults only when fields are absent", func(t *testing.T) {
		service := New(nil)
		path, err := service.settingsFilePath()
		if err != nil {
			t.Fatal(err)
		}
		legacy := service.defaultScanOptions()
		payload, err := json.Marshal(legacy)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(payload, &fields); err != nil {
			t.Fatal(err)
		}
		delete(fields, "maxThreads")
		delete(fields, "speedTestThreads")
		delete(fields, "premiumRouteConcurrency")
		delete(fields, "ipInfoConcurrency")
		delete(fields, "proxyIPLocalConcurrency")
		payload, err = json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, payload, 0o600); err != nil {
			t.Fatal(err)
		}

		loaded := New(nil).GetDefaults()
		if loaded.MaxThreads != 1000 || loaded.SpeedTestThreads != 10 || loaded.PremiumRouteConcurrency != engine.DefaultPremiumRouteConcurrency || loaded.IPInfoConcurrency != engine.DefaultIPInfoConcurrency || loaded.ProxyIPLocalConcurrency != defaultProxyIPLocalConcurrency {
			t.Fatalf("missing-field defaults = latency %d / speed %d / route %d / IP info %d / ProxyIP local %d, want 1000 / 10 / %d / %d / %d", loaded.MaxThreads, loaded.SpeedTestThreads, loaded.PremiumRouteConcurrency, loaded.IPInfoConcurrency, loaded.ProxyIPLocalConcurrency, engine.DefaultPremiumRouteConcurrency, engine.DefaultIPInfoConcurrency, defaultProxyIPLocalConcurrency)
		}
	})

	t.Run("preserve customized values", func(t *testing.T) {
		service := New(nil)
		path, err := service.settingsFilePath()
		if err != nil {
			t.Fatal(err)
		}
		custom := service.defaultScanOptions()
		custom.MaxThreads = 360
		custom.SpeedTestThreads = 8
		custom.PremiumRouteConcurrency = 128
		custom.IPInfoConcurrency = 48
		custom.ProxyIPLocalConcurrency = 128
		payload, err := json.Marshal(custom)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, payload, 0o600); err != nil {
			t.Fatal(err)
		}

		loaded := New(nil).GetDefaults()
		if loaded.MaxThreads != 360 || loaded.SpeedTestThreads != 8 || loaded.PremiumRouteConcurrency != 128 || loaded.IPInfoConcurrency != 48 || loaded.ProxyIPLocalConcurrency != 128 {
			t.Fatalf("custom concurrency changed to latency %d / speed %d / route %d / IP info %d / ProxyIP local %d, want 360 / 8 / 128 / 48 / 128", loaded.MaxThreads, loaded.SpeedTestThreads, loaded.PremiumRouteConcurrency, loaded.IPInfoConcurrency, loaded.ProxyIPLocalConcurrency)
		}
	})
}

func TestSettingsKeepAutoModeWithCustomEndpoint(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	first := New(nil)
	settings := first.GetDefaults()
	settings.WorkerEndpoint = "https://check.example.com"
	settings.WorkerProvider = "auto"
	payload, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.SaveResults(string(payload), "", "settings"); err != nil {
		t.Fatalf("save settings: %v", err)
	}

	loaded := New(nil).GetDefaults()
	if loaded.WorkerProvider != "auto" {
		t.Fatalf("Worker provider = %q, want auto", loaded.WorkerProvider)
	}
	if loaded.WorkerEndpoint != settings.WorkerEndpoint {
		t.Fatalf("Worker endpoint = %q, want %q", loaded.WorkerEndpoint, settings.WorkerEndpoint)
	}
}

func TestSettingsMigrateRetiredProxyIPAPIToAuto(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	first := New(nil)
	settings := first.GetDefaults()
	settings.WorkerEndpoint = "https://proxyip.thsite.top"
	settings.WorkerProvider = "manual"
	payload, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.SaveResults(string(payload), "", "settings"); err != nil {
		t.Fatalf("save settings: %v", err)
	}

	loaded := New(nil).GetDefaults()
	if loaded.WorkerProvider != "auto" {
		t.Fatalf("retired API provider = %q, want auto", loaded.WorkerProvider)
	}
	if loaded.WorkerEndpoint != defaultProxyIPWorkerEndpoint {
		t.Fatalf("retired API endpoint = %q, want built-in %q", loaded.WorkerEndpoint, defaultProxyIPWorkerEndpoint)
	}
}

func TestSettingsPreserveExplicitUnlimitedCandidateLimitAndMigrateMissingField(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	service := New(nil)
	path, err := service.settingsFilePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}

	settings := service.defaultScanOptions()
	settings.MaxCandidates = 0
	payload, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := service.loadSettings()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.MaxCandidates != 0 {
		t.Fatalf("explicit unlimited candidate limit = %d, want 0", loaded.MaxCandidates)
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "maxCandidates")
	legacyPayload, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, legacyPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err = service.loadSettings()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.MaxCandidates != service.defaultScanOptions().MaxCandidates {
		t.Fatalf("legacy settings candidate limit = %d, want safe default %d", loaded.MaxCandidates, service.defaultScanOptions().MaxCandidates)
	}
}

func TestSettingsMigrateMissingScanTogglesToEnabled(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	service := New(nil)
	payload, err := json.Marshal(service.defaultScanOptions())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "downloadTestEnabled")
	delete(fields, "autoProxyIPCheck")
	payload, err = json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	path, err := service.settingsFilePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := service.loadSettings()
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.DownloadTestEnabled || !loaded.AutoProxyIPCheck {
		t.Fatalf("legacy settings should migrate both toggles to enabled: download=%t autoProxyIP=%t", loaded.DownloadTestEnabled, loaded.AutoProxyIPCheck)
	}
}

func TestSettingsMigrateLegacyDirectIPToSelected(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	service := New(nil)
	legacy := service.defaultScanOptions()
	legacy.LibraryCategory = "custom"
	legacy.DirectIP = "154.9.227.100:443"
	payload, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "manualIPSelected")
	payload, err = json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	path, err := service.settingsFilePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := service.loadSettings()
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.ManualIPSelected {
		t.Fatal("legacy non-empty directIP should migrate to selected")
	}
}

func TestLegacySingleDefaultPortMigratesToCloudflarePortSelection(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	service := New(nil)
	path, err := service.settingsFilePath()
	if err != nil {
		t.Fatal(err)
	}
	legacy := service.defaultScanOptions()
	legacy.Port = 443
	payload, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "defaultPorts")
	payload, err = json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded := New(nil).GetDefaults()
	want := []int{443}
	if len(loaded.DefaultPorts) != len(want) {
		t.Fatalf("migrated default ports = %v, want %v", loaded.DefaultPorts, want)
	}
	for index := range want {
		if loaded.DefaultPorts[index] != want[index] {
			t.Fatalf("migrated default ports = %v, want %v", loaded.DefaultPorts, want)
		}
	}
}

func TestPreviousMultiPortDefaultMigratesTo443Only(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	service := New(nil)
	path, err := service.settingsFilePath()
	if err != nil {
		t.Fatal(err)
	}
	settings := service.defaultScanOptions()
	settings.DefaultPorts = []int{443, 8443, 2096}
	payload, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded := New(nil).GetDefaults()
	if len(loaded.DefaultPorts) != 1 || loaded.DefaultPorts[0] != 443 {
		t.Fatalf("previous default ports = %v, want [443]", loaded.DefaultPorts)
	}
}

func TestLegacyCustomDefaultPortMigratesWhenSupported(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	service := New(nil)
	path, err := service.settingsFilePath()
	if err != nil {
		t.Fatal(err)
	}
	legacy := service.defaultScanOptions()
	legacy.Port = 5000
	payload, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "defaultPorts")
	payload, err = json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded := New(nil).GetDefaults()
	if len(loaded.DefaultPorts) != 1 || loaded.DefaultPorts[0] != 5000 {
		t.Fatalf("migrated default ports = %v, want [5000]", loaded.DefaultPorts)
	}
	if len(loaded.CustomHTTPSPorts) != 1 || loaded.CustomHTTPSPorts[0] != 5000 {
		t.Fatalf("migrated custom HTTPS ports = %v, want [5000]", loaded.CustomHTTPSPorts)
	}
}

func TestValidProxyIPAPIChoiceIncludesCFProxy(t *testing.T) {
	if !isValidProxyIPAPIChoice("otc-cfproxy") {
		t.Fatal("otc-cfproxy should be accepted as a built-in API choice")
	}
}

func TestIPInfoConcurrencySettingsAreClamped(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	service := New(nil)
	settings := service.defaultScanOptions()
	settings.IPInfoConcurrency = engine.MaxIPInfoConcurrency + 100
	payload, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	path, err := service.settingsFilePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded := New(nil).GetDefaults()
	if loaded.IPInfoConcurrency != engine.MaxIPInfoConcurrency {
		t.Fatalf("IP information concurrency = %d, want clamped maximum %d", loaded.IPInfoConcurrency, engine.MaxIPInfoConcurrency)
	}
}

func TestProxyIPLocalConcurrencySettingsAreClamped(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("AppData", configDir)
	t.Setenv("HOME", configDir)

	service := New(nil)
	settings := service.defaultScanOptions()
	settings.ProxyIPLocalConcurrency = maxProxyIPLocalConcurrency + 100
	payload, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	path, err := service.settingsFilePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded := New(nil).GetDefaults()
	if loaded.ProxyIPLocalConcurrency != maxProxyIPLocalConcurrency {
		t.Fatalf("ProxyIP local concurrency = %d, want clamped maximum %d", loaded.ProxyIPLocalConcurrency, maxProxyIPLocalConcurrency)
	}
}
