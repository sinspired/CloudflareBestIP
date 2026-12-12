package engine

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadAndMergeMultipleCustomInputSources(t *testing.T) {
	previousConfig := config
	t.Cleanup(func() { config = previousConfig })
	config = DefaultOptions()
	config.DataDir = t.TempDir()
	config.EnableTLS = true
	config.CustomHTTPSPorts = []int{5000}
	config.MaxCandidates = 0

	firstPath := filepath.Join(t.TempDir(), "first.txt")
	secondPath := filepath.Join(t.TempDir(), "second.txt")
	if err := os.WriteFile(firstPath, []byte("1.1.1.1:443\n1.0.0.1:80\n8.8.4.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secondPath, []byte("1.1.1.1:443\n8.8.8.8:5000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("9.9.9.9:443\n"))
	}))
	defer server.Close()

	sources := []string{firstPath, secondPath, server.URL + "/third.txt"}
	jobs := make([]probeJob, 0)
	seen := make(map[IPPort]struct{})
	for _, source := range sources {
		loaded, err := loadCustomInputSourceJobs(source)
		if err != nil {
			t.Fatalf("loadCustomInputSourceJobs(%q): %v", source, err)
		}
		for _, job := range loaded {
			appendUniqueProbeJob(&jobs, seen, job)
		}
	}

	if len(jobs) != 6 {
		t.Fatalf("merged jobs = %d, want 6 unique IP:port endpoints: %#v", len(jobs), jobs)
	}
	gotTLS := make(map[IPPort]bool, len(jobs))
	for _, job := range jobs {
		gotTLS[job.IPPort] = job.TLS
	}
	if !gotTLS[IPPort{IP: "1.1.1.1", Port: 443}] {
		t.Fatal("port 443 should retain TLS")
	}
	if gotTLS[IPPort{IP: "1.0.0.1", Port: 80}] {
		t.Fatal("port 80 should be plain HTTP")
	}
	if !gotTLS[IPPort{IP: "8.8.8.8", Port: 5000}] {
		t.Fatal("custom HTTPS port 5000 should use TLS by default")
	}
	if !gotTLS[IPPort{IP: "8.8.4.4", Port: 5000}] {
		t.Fatal("portless IPs expanded to a custom HTTPS port should use TLS")
	}
	if !gotTLS[IPPort{IP: "9.9.9.9", Port: 443}] {
		t.Fatal("HTTPS endpoint from HTTP(S) source should retain TLS on port 443")
	}
}

func TestResolveCustomInputSourceTreatsWindowsDriveAsLocalPath(t *testing.T) {
	previousConfig := config
	t.Cleanup(func() { config = previousConfig })
	config = DefaultOptions()

	_, err := resolveCustomInputSource(`C:\Users\Public\ips.txt`)
	if err == nil {
		t.Fatal("nonexistent Windows path should report a local file error")
	}
	if strings.Contains(err.Error(), "不支持的 URL 协议") {
		t.Fatalf("Windows drive path was interpreted as a URL scheme: %v", err)
	}
}
