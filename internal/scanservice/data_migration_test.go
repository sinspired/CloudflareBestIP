package scanservice

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMigrateLegacyAppDataMovesDownloadsCachesAndResults(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")

	files := map[string]string{
		"ip_HubbyleiBestCF.txt":                    "1.1.1.1:443\n",
		"ip_TG-CMIN2.txt":                          "223.120.128.1:443\n",
		"ip_TG-CMIN2.txt.cache-revision":           "tg-asn-origin-v2\n",
		"ip_TG-CMIN2.txt.evidence.json":            "{}\n",
		"ip_AS58807_CMIN2_CIDR.txt.cache-revision": "bgp-origin-v2\n",
		"ip.txt":                               "8.8.8.8\n",
		"scan_ips.txt":                         "mixed scan cache\n",
		"scan_ips.csv":                         "shared csv cache\n",
		"cf_ips.csv":                           "daily csv cache\n",
		"proxyip.csv":                          "proxy cache\n",
		"locations.json":                       "[]\n",
		"result_Tg-Cmin2.csv":                  "ip,port\n",
		"result_Unqualified.csv":               "ip,port\n",
		"result_ProxyIP.csv":                   "ip,port\n",
		"result_Mihomo.csv":                    "ip,port\n",
		"result.csv":                           "ip,port\n",
		filepath.Join("source-cache", "a.csv"): "shared artifact\n",
		filepath.Join("tmp", "old.tmp"):        "temporary\n",
	}
	for name, body := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := migrateLegacyAppData(root, dataDir); err != nil {
		t.Fatalf("migrateLegacyAppData failed: %v", err)
	}

	expected := map[string]string{
		"ip_HubbyleiBestCF.txt":                    filepath.Join(dataDir, "ip-lists", "ip_HubbyleiBestCF.txt"),
		"ip_TG-CMIN2.txt":                          filepath.Join(dataDir, "ip-lists", "ip_TG-CMIN2.txt"),
		"ip_TG-CMIN2.txt.cache-revision":           filepath.Join(dataDir, "ip-lists", "ip_TG-CMIN2.txt.cache-revision"),
		"ip_TG-CMIN2.txt.evidence.json":            filepath.Join(dataDir, "ip-lists", "ip_TG-CMIN2.txt.evidence.json"),
		"ip_AS58807_CMIN2_CIDR.txt.cache-revision": filepath.Join(dataDir, "ip-lists", "ip_AS58807_CMIN2_CIDR.txt.cache-revision"),
		"ip.txt":                               filepath.Join(dataDir, "ip-lists", "ip.txt"),
		"scan_ips.txt":                         filepath.Join(dataDir, "cache", "sources", "scan_ips.txt"),
		"scan_ips.csv":                         filepath.Join(dataDir, "cache", "sources", "scan_ips.csv"),
		"cf_ips.csv":                           filepath.Join(dataDir, "cache", "sources", "cf_ips.csv"),
		"proxyip.csv":                          filepath.Join(dataDir, "cache", "sources", "proxyip.csv"),
		"locations.json":                       filepath.Join(dataDir, "cache", "locations.json"),
		"result_Tg-Cmin2.csv":                  filepath.Join(dataDir, "results", "cdn", "result_Tg-Cmin2.csv"),
		"result_Unqualified.csv":               filepath.Join(dataDir, "results", "unqualified", "result_Unqualified.csv"),
		"result_ProxyIP.csv":                   filepath.Join(dataDir, "results", "proxyip", "result_ProxyIP.csv"),
		"result_Mihomo.csv":                    filepath.Join(dataDir, "results", "mihomo", "result_Mihomo.csv"),
		"result.csv":                           filepath.Join(dataDir, "results", "cdn", "result.csv"),
		filepath.Join("source-cache", "a.csv"): filepath.Join(dataDir, "cache", "sources", "a.csv"),
		filepath.Join("tmp", "old.tmp"):        filepath.Join(dataDir, "tmp", "old.tmp"),
	}
	for source, destination := range expected {
		if _, err := os.Stat(destination); err != nil {
			t.Errorf("migrated file %q missing at %q: %v", source, destination, err)
		}
		if _, err := os.Stat(filepath.Join(root, source)); !os.IsNotExist(err) {
			t.Errorf("legacy root file %q was not removed after migration: %v", source, err)
		}
	}
}
