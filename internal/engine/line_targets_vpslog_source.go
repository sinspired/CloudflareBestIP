package engine

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	vpslogLookingGlassCSVURL = "https://raw.githubusercontent.com/vpslog/looking-glass-list/refs/heads/main/lg.csv"
	vpslogCacheFileName      = "lg.csv"
	vpslogCacheMetaFileName  = "lg.csv.meta.json"
	vpslogMaxCSVBytes        = 5 << 20
	vpslogDefaultMaxAge      = 24 * time.Hour
)

type vpslogCacheMetadata struct {
	SourceURL    string    `json:"source_url"`
	FetchedAt    time.Time `json:"fetched_at"`
	CheckedAt    time.Time `json:"checked_at"`
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	SHA256       string    `json:"sha256"`
	Bytes        int       `json:"bytes"`
	Rows         int       `json:"rows"`
	Targets      int       `json:"targets"`
	IPTargets    int       `json:"ip_targets"`
}

// vpslogTargetLoadResult reports whether the target list came from the network
// or a last-known-good cache. Metadata-only Looking Glass rows are counted but
// are not eligible for IP traceroute jobs.
type vpslogTargetLoadResult struct {
	Targets       []lineTestTarget
	Issues        []lineTargetParseIssue
	SourceURL     string
	FetchedAt     time.Time
	FromCache     bool
	CacheAge      time.Duration
	Rows          int
	IPTargets     int
	MetadataOnly  int
	ContentSHA256 string
}

type vpslogFetchOptions struct {
	SourceURL string
	CacheDir  string
	MaxAge    time.Duration
	Now       func() time.Time
	Primary   *http.Client
	Fallback  *http.Client
}

func defaultVPSLogCacheDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("resolve user cache directory: %w", err)
	}
	return filepath.Join(base, "CloudflareBestIP", "line-targets", "vpslog"), nil
}

// loadVPSLogLookingGlassTargets refreshes the upstream CSV with conditional
// HTTP requests. The configured system proxy is attempted first; direct access
// is used only after a transient transport/server failure. A valid cache is
// never replaced by an empty, malformed, oversized, or unavailable response.
func loadVPSLogLookingGlassTargets(ctx context.Context) (vpslogTargetLoadResult, error) {
	cacheDir, err := defaultVPSLogCacheDir()
	if err != nil {
		return vpslogTargetLoadResult{}, err
	}
	return loadVPSLogLookingGlassTargetsWithOptions(ctx, vpslogFetchOptions{
		SourceURL: vpslogLookingGlassCSVURL,
		CacheDir:  cacheDir,
		MaxAge:    vpslogDefaultMaxAge,
		Primary:   newIEProxyClient(25 * time.Second),
		Fallback:  newNoProxyClient(25 * time.Second),
	})
}

func loadVPSLogLookingGlassTargetsWithOptions(ctx context.Context, opts vpslogFetchOptions) (vpslogTargetLoadResult, error) {
	if strings.TrimSpace(opts.SourceURL) == "" || strings.TrimSpace(opts.CacheDir) == "" {
		return vpslogTargetLoadResult{}, errors.New("vpslog source URL and cache directory are required")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.MaxAge <= 0 {
		opts.MaxAge = vpslogDefaultMaxAge
	}
	if opts.Primary == nil {
		opts.Primary = newIEProxyClient(25 * time.Second)
	}
	if opts.Fallback == nil {
		opts.Fallback = newNoProxyClient(25 * time.Second)
	}
	defer opts.Primary.CloseIdleConnections()
	defer opts.Fallback.CloseIdleConnections()

	csvPath := filepath.Join(opts.CacheDir, vpslogCacheFileName)
	metaPath := filepath.Join(opts.CacheDir, vpslogCacheMetaFileName)
	unlock := lockSharedArtifactCache(csvPath)
	defer unlock()

	cachedBody, cachedMeta, cacheOK := readVPSLogCache(csvPath, metaPath, opts.SourceURL)
	now := opts.Now()
	if cacheOK && now.Sub(cachedMeta.CheckedAt) >= 0 && now.Sub(cachedMeta.CheckedAt) < opts.MaxAge {
		return buildVPSLogLoadResult(cachedBody, cachedMeta, true, now), nil
	}

	meta := cachedMeta
	if !cacheOK {
		meta = vpslogCacheMetadata{SourceURL: opts.SourceURL}
	}
	body, headers, status, fetchErr := fetchVPSLogCSV(ctx, opts.Primary, opts.SourceURL, meta)
	if fetchErr != nil && !isVPSLogDefinitiveHTTPError(status) && opts.Fallback != nil {
		body, headers, status, fetchErr = fetchVPSLogCSV(ctx, opts.Fallback, opts.SourceURL, meta)
	}
	if fetchErr != nil {
		if cacheOK {
			return buildVPSLogLoadResult(cachedBody, cachedMeta, true, now), nil
		}
		return vpslogTargetLoadResult{}, fetchErr
	}
	if status == http.StatusNotModified {
		if !cacheOK {
			return vpslogTargetLoadResult{}, errors.New("vpslog server returned 304 but no valid local cache exists")
		}
		cachedMeta.CheckedAt = now
		if err := writeVPSLogMetadata(metaPath, cachedMeta); err != nil {
			return vpslogTargetLoadResult{}, fmt.Errorf("update vpslog cache metadata: %w", err)
		}
		return buildVPSLogLoadResult(cachedBody, cachedMeta, true, now), nil
	}

	targets, issues, parseErr := parseVPSLogLookingGlassCSV(strings.NewReader(string(body)))
	if parseErr != nil {
		if cacheOK {
			return buildVPSLogLoadResult(cachedBody, cachedMeta, true, now), nil
		}
		return vpslogTargetLoadResult{}, fmt.Errorf("parse downloaded vpslog CSV: %w", parseErr)
	}
	if len(targets) == 0 {
		if cacheOK {
			return buildVPSLogLoadResult(cachedBody, cachedMeta, true, now), nil
		}
		return vpslogTargetLoadResult{}, errors.New("downloaded vpslog CSV contains no usable records")
	}
	ipCount := countVPSLogIPTargets(targets)
	sum := sha256.Sum256(body)
	newMeta := vpslogCacheMetadata{
		SourceURL: opts.SourceURL, FetchedAt: now, CheckedAt: now,
		ETag: headers.Get("ETag"), LastModified: headers.Get("Last-Modified"),
		SHA256: hex.EncodeToString(sum[:]), Bytes: len(body), Rows: countVPSLogCSVRows(body),
		Targets: len(targets), IPTargets: ipCount,
	}
	if err := os.MkdirAll(opts.CacheDir, 0o755); err != nil {
		return vpslogTargetLoadResult{}, fmt.Errorf("create vpslog cache directory: %w", err)
	}
	// Keep a recoverable pair: if the metadata sidecar cannot be committed,
	// restore the previous CSV/metadata pair so the last-known-good cache is
	// still verifiable on the next launch.
	oldCSV, oldCSVErr := os.ReadFile(csvPath)
	oldMeta, oldMetaErr := os.ReadFile(metaPath)
	if err := writeFileAtomic(csvPath, body, 0o600); err != nil {
		return vpslogTargetLoadResult{}, fmt.Errorf("write vpslog CSV cache: %w", err)
	}
	if err := writeVPSLogMetadata(metaPath, newMeta); err != nil {
		if oldCSVErr == nil && oldMetaErr == nil {
			_ = writeFileAtomic(csvPath, oldCSV, 0o600)
			_ = writeFileAtomic(metaPath, oldMeta, 0o600)
		} else {
			_ = os.Remove(csvPath)
			_ = os.Remove(metaPath)
		}
		return vpslogTargetLoadResult{}, fmt.Errorf("write vpslog cache metadata: %w", err)
	}
	return vpslogTargetLoadResult{
		Targets: targets, Issues: issues, SourceURL: opts.SourceURL, FetchedAt: now,
		Rows: newMeta.Rows, IPTargets: ipCount, MetadataOnly: len(targets) - ipCount,
		ContentSHA256: newMeta.SHA256,
	}, nil
}

func fetchVPSLogCSV(ctx context.Context, client *http.Client, sourceURL string, meta vpslogCacheMetadata) ([]byte, http.Header, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sourceURL, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	setBrowserHeaders(req)
	if meta.ETag != "" {
		req.Header.Set("If-None-Match", meta.ETag)
	}
	if meta.LastModified != "" {
		req.Header.Set("If-Modified-Since", meta.LastModified)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("request vpslog CSV: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return nil, resp.Header.Clone(), resp.StatusCode, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.Header.Clone(), resp.StatusCode, responseStatusError(resp, "vpslog Looking Glass 数据源")
	}
	if resp.ContentLength > vpslogMaxCSVBytes {
		return nil, resp.Header.Clone(), resp.StatusCode, fmt.Errorf("vpslog CSV exceeds %d-byte limit", vpslogMaxCSVBytes)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, vpslogMaxCSVBytes+1))
	if err != nil {
		return nil, resp.Header.Clone(), resp.StatusCode, fmt.Errorf("read vpslog CSV: %w", err)
	}
	if len(body) == 0 || len(body) > vpslogMaxCSVBytes {
		return nil, resp.Header.Clone(), resp.StatusCode, fmt.Errorf("invalid vpslog CSV size: %d bytes", len(body))
	}
	return body, resp.Header.Clone(), resp.StatusCode, nil
}

func isVPSLogDefinitiveHTTPError(status int) bool {
	return status == http.StatusNotFound || status == http.StatusGone
}

func readVPSLogCache(csvPath, metaPath, sourceURL string) ([]byte, vpslogCacheMetadata, bool) {
	body, err := os.ReadFile(csvPath)
	if err != nil || len(body) == 0 || len(body) > vpslogMaxCSVBytes {
		return nil, vpslogCacheMetadata{}, false
	}
	metaBytes, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, vpslogCacheMetadata{}, false
	}
	var meta vpslogCacheMetadata
	if json.Unmarshal(metaBytes, &meta) != nil || meta.SourceURL != sourceURL {
		return nil, vpslogCacheMetadata{}, false
	}
	sum := sha256.Sum256(body)
	if meta.SHA256 != hex.EncodeToString(sum[:]) {
		return nil, vpslogCacheMetadata{}, false
	}
	targets, _, err := parseVPSLogLookingGlassCSV(strings.NewReader(string(body)))
	if err != nil || len(targets) == 0 {
		return nil, vpslogCacheMetadata{}, false
	}
	return body, meta, true
}

func writeVPSLogMetadata(path string, meta vpslogCacheMetadata) error {
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o600)
}

func buildVPSLogLoadResult(body []byte, meta vpslogCacheMetadata, fromCache bool, now time.Time) vpslogTargetLoadResult {
	targets, issues, _ := parseVPSLogLookingGlassCSV(strings.NewReader(string(body)))
	ipCount := countVPSLogIPTargets(targets)
	age := time.Duration(0)
	if !meta.FetchedAt.IsZero() {
		age = now.Sub(meta.FetchedAt)
	}
	return vpslogTargetLoadResult{
		Targets: targets, Issues: issues, SourceURL: meta.SourceURL, FetchedAt: meta.FetchedAt,
		FromCache: fromCache, CacheAge: age, Rows: meta.Rows, IPTargets: ipCount,
		MetadataOnly: len(targets) - ipCount, ContentSHA256: meta.SHA256,
	}
}

func countVPSLogIPTargets(targets []lineTestTarget) int {
	count := 0
	for _, target := range targets {
		if target.IP != "" {
			count++
		}
	}
	return count
}

// countVPSLogCSVRows counts source CSV records (excluding the header), not
// expanded target entries; a dual-stack source row therefore counts once.
func countVPSLogCSVRows(body []byte) int {
	reader := csv.NewReader(strings.NewReader(string(body)))
	reader.FieldsPerRecord = -1
	if _, err := reader.Read(); err != nil {
		return 0
	}
	count := 0
	for {
		_, err := reader.Read()
		if err == io.EOF {
			return count
		}
		if err != nil {
			continue
		}
		count++
	}
}
