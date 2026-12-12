package engine

import (
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"strings"
	"unicode"
)

const vpslogLookingGlassSource = "vpslog/looking-glass-list"

// lineTargetParseIssue describes a recoverable row-level problem. A malformed
// row must not invalidate otherwise usable Looking Glass targets.
type lineTargetParseIssue struct {
	Row     int
	ID      string
	Message string
}

// parseVPSLogLookingGlassCSV parses the upstream six-column lg.csv format.
// Records without an IP are retained as metadata-only targets so a future LG
// adapter can use their LookingGlass field. Only valid parsed IPs are eligible
// for traceroute jobs.
func parseVPSLogLookingGlassCSV(r io.Reader) ([]lineTestTarget, []lineTargetParseIssue, error) {
	reader := csv.NewReader(r)
	reader.FieldsPerRecord = -1 // report malformed row widths ourselves
	reader.TrimLeadingSpace = true

	header, err := reader.Read()
	if err != nil {
		if err == io.EOF {
			return nil, nil, fmt.Errorf("vpslog CSV is empty")
		}
		return nil, nil, fmt.Errorf("read vpslog CSV header: %w", err)
	}
	columns := make(map[string]int, len(header))
	for i, name := range header {
		name = strings.TrimSpace(strings.TrimPrefix(name, "\ufeff"))
		columns[strings.ToLower(name)] = i
	}
	required := []string{"id", "location", "datacenter", "ipaddress", "lookingglass", "provider"}
	for _, name := range required {
		if _, ok := columns[name]; !ok {
			return nil, nil, fmt.Errorf("vpslog CSV missing required column %q", name)
		}
	}

	var targets []lineTestTarget
	var issues []lineTargetParseIssue
	seenIDs := make(map[string]struct{})
	rowNumber := 1 // header is row 1
	for {
		record, readErr := reader.Read()
		if readErr == io.EOF {
			break
		}
		rowNumber++
		if readErr != nil {
			issues = append(issues, lineTargetParseIssue{Row: rowNumber, Message: "CSV row parse error: " + readErr.Error()})
			continue
		}
		if len(record) == 1 && strings.TrimSpace(record[0]) == "" {
			continue
		}
		if len(record) != len(header) {
			issues = append(issues, lineTargetParseIssue{Row: rowNumber, Message: fmt.Sprintf("column count mismatch: got %d, want %d", len(record), len(header))})
			continue
		}
		value := func(name string) string { return strings.TrimSpace(record[columns[name]]) }
		id := value("id")
		if isVPSLogEmptyValue(id) {
			issues = append(issues, lineTargetParseIssue{Row: rowNumber, Message: "missing ID; row skipped"})
			continue
		}
		if _, exists := seenIDs[id]; exists {
			issues = append(issues, lineTargetParseIssue{Row: rowNumber, ID: id, Message: "duplicate ID; later row skipped"})
			continue
		}
		seenIDs[id] = struct{}{}

		ipField := value("ipaddress")
		ips, invalidTokens := parseVPSLogIPField(ipField)
		if len(invalidTokens) > 0 {
			issues = append(issues, lineTargetParseIssue{Row: rowNumber, ID: id, Message: "invalid IP token(s): " + strings.Join(invalidTokens, ", ")})
		}
		// One source row can advertise IPv4 and IPv6. Keep one target per IP
		// with a stable derived ID, while preserving the original source ID.
		if len(ips) == 0 {
			targets = append(targets, lineTestTarget{
				ID: id, Name: firstNonEmpty(value("datacenter"), id),
				Provider:     normalizeVPSLogValue(value("provider")),
				Location:     normalizeVPSLogValue(value("location")),
				Datacenter:   normalizeVPSLogValue(value("datacenter")),
				LookingGlass: normalizeVPSLogValue(value("lookingglass")),
				SourceID:     id, Source: vpslogLookingGlassSource,
			})
			continue
		}
		for i, ip := range ips {
			targetID := id
			if i > 0 {
				targetID = id + "-v6"
			}
			targets = append(targets, lineTestTarget{
				ID: targetID, Name: firstNonEmpty(value("datacenter"), id), IP: ip,
				Provider:     normalizeVPSLogValue(value("provider")),
				Location:     normalizeVPSLogValue(value("location")),
				Datacenter:   normalizeVPSLogValue(value("datacenter")),
				LookingGlass: normalizeVPSLogValue(value("lookingglass")),
				SourceID:     id, Source: vpslogLookingGlassSource,
			})
		}
	}
	return targets, issues, nil
}

func parseVPSLogIPField(raw string) ([]string, []string) {
	raw = strings.TrimSpace(raw)
	if isVPSLogEmptyValue(raw) {
		return nil, nil
	}
	// Upstream uses e.g. 154.17.30.96[2605:...]. Brackets are delimiters,
	// not part of net.ParseIP input. Whitespace/comma/semicolon are also
	// accepted as separators without splitting IPv6 on its colons.
	var tokens []string
	var token strings.Builder
	flush := func() {
		if token.Len() > 0 {
			tokens = append(tokens, token.String())
			token.Reset()
		}
	}
	for _, r := range raw {
		switch {
		case r == '[' || r == ']' || r == ',' || r == ';' || unicode.IsSpace(r):
			flush()
		default:
			token.WriteRune(r)
		}
	}
	flush()

	var ips, invalid []string
	seen := make(map[string]struct{})
	for _, candidate := range tokens {
		ip := net.ParseIP(candidate)
		if ip == nil {
			invalid = append(invalid, candidate)
			continue
		}
		normalized := ip.String()
		if _, exists := seen[normalized]; exists {
			continue
		}
		seen[normalized] = struct{}{}
		ips = append(ips, normalized)
	}
	return ips, invalid
}

func isVPSLogEmptyValue(value string) bool {
	value = strings.TrimSpace(value)
	return value == "" || strings.EqualFold(value, "nan") || strings.EqualFold(value, "null") || strings.EqualFold(value, "n/a")
}

func normalizeVPSLogValue(value string) string {
	if isVPSLogEmptyValue(value) {
		return ""
	}
	return strings.TrimSpace(value)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
