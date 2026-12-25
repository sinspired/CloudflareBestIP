package engine

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sinspired/CloudflareBestIP/task"
)

func parseIPTargets(reader io.Reader, fallbackPort int) ([]IPPort, error) {
	return parseIPTargetsLimited(reader, fallbackPort, 0)
}

// parseIPTargetsLimited preserves the legacy single-fallback-port behavior.
func parseIPTargetsLimited(reader io.Reader, fallbackPort, limit int) ([]IPPort, error) {
	return parseIPTargetsWithPortsLimited(reader, []int{fallbackPort}, limit)
}

// parseIPTargetsWithPortsLimited expands addresses without an explicit port
// to every selected fallback port. The limit counts unique IP addresses, not
// IP:port tasks, so adding more ports does not silently reduce the IP budget.
func parseIPTargetsWithPortsLimited(reader io.Reader, fallbackPorts []int, limit int) ([]IPPort, error) {
	if len(fallbackPorts) == 0 {
		fallbackPorts = []int{443}
	}
	ports := make([]int, 0, len(fallbackPorts))
	seenPorts := make(map[int]struct{}, len(fallbackPorts))
	for _, port := range fallbackPorts {
		if port < 1 || port > 65535 {
			continue
		}
		if _, exists := seenPorts[port]; exists {
			continue
		}
		seenPorts[port] = struct{}{}
		ports = append(ports, port)
	}
	if len(ports) == 0 {
		return nil, errors.New("没有有效的默认端口")
	}

	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	seenIPs := make(map[string]struct{})
	seenTargets := make(map[IPPort]struct{})
	targets := make([]IPPort, 0)
	addTarget := func(target IPPort) {
		if target.Port < 1 || target.Port > 65535 {
			return
		}
		if _, exists := seenIPs[target.IP]; !exists {
			if limit > 0 && len(seenIPs) >= limit {
				return
			}
			seenIPs[target.IP] = struct{}{}
		}
		if _, exists := seenTargets[target]; exists {
			return
		}
		seenTargets[target] = struct{}{}
		targets = append(targets, target)
	}
	addAddressWithPorts := func(address netip.Addr, targetPorts []int) {
		ip := address.Unmap().String()
		if _, exists := seenIPs[ip]; !exists {
			if limit > 0 && len(seenIPs) >= limit {
				return
			}
			seenIPs[ip] = struct{}{}
		}
		for _, port := range targetPorts {
			if port < 1 || port > 65535 {
				continue
			}
			target := IPPort{IP: ip, Port: port}
			if _, exists := seenTargets[target]; exists {
				continue
			}
			seenTargets[target] = struct{}{}
			targets = append(targets, target)
		}
	}
	addAddress := func(address netip.Addr) { addAddressWithPorts(address, ports) }

	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Community feeds commonly export either a plain IP list or a metadata
		// table (CSV/TSV/semicolon/Markdown). Extract only valid IP and adjacent
		// port fields; TLS, colo, region, city and latency columns are metadata.
		if hasDelimitedIPSourceRow(line) {
			remaining := 0
			if limit > 0 {
				remaining = limit - len(seenIPs)
				if remaining <= 0 {
					continue
				}
			}
			if rowTargets, ok := parseCSVIPTargetLine(line, ports, remaining); ok {
				for _, target := range rowTargets {
					addTarget(target)
				}
			}
			// Header/separator rows and malformed table rows are not scan targets.
			continue
		}

		// A second whitespace-separated field is treated as an explicit port,
		// including for CIDR and wildcard expressions.
		if fields := strings.Fields(line); len(fields) == 2 && parseIPSourcePort(fields[1]) > 0 {
			host := strings.Trim(fields[0], "[]")
			port := strings.TrimSpace(fields[1])
			if strings.Contains(host, "/") || strings.Count(host, ".") == 3 {
				line = host + ":" + port
			} else {
				line = net.JoinHostPort(host, port)
			}
		}

		if prefix, explicitPort, ok := parsePrefixWithOptionalPort(line); ok {
			targetPorts := ports
			if explicitPort > 0 {
				targetPorts = []int{explicitPort}
			}
			remaining := 0
			if limit > 0 {
				remaining = limit - len(seenIPs)
				if remaining <= 0 {
					continue
				}
			}
			addresses, expandErr := expandPrefixAddresses(prefix, remaining)
			if expandErr != nil {
				return nil, fmt.Errorf("CIDR %s 展开失败: %w", prefix, expandErr)
			}
			for _, addr := range addresses {
				addAddressWithPorts(addr, targetPorts)
			}
			continue
		}

		if limit > 0 && len(seenIPs) >= limit {
			continue
		}
		remaining := 0
		if limit > 0 {
			remaining = limit - len(seenIPs)
		}
		if expanded, recognized, expandErr := expandIPv4WildcardLine(line, ports, remaining); recognized {
			if expandErr != nil {
				printf("跳过无效通配 IP: %s (%v)\n", line, expandErr)
				continue
			}
			for _, target := range expanded {
				addTarget(target)
			}
			continue
		}
		if addrPort, err := netip.ParseAddrPort(line); err == nil {
			port := int(addrPort.Port())
			if port < 1 || port > 65535 {
				continue
			}
			addTarget(IPPort{IP: addrPort.Addr().Unmap().String(), Port: port})
			continue
		}
		if addr, err := netip.ParseAddr(strings.Trim(line, "[]")); err == nil {
			addAddress(addr)
			continue
		}
		target, err := parseIPPort(line, ports[0])
		if err != nil {
			printf("跳过无效 IP: %s (%v)\n", line, err)
			continue
		}
		addTarget(target)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return targets, nil
}

// parseOfficialCloudflareCIDR keeps the legacy single-port API. The parser
// itself is generic: callers decide whether the file contains Cloudflare,
// carrier-ASN, or another public BGP prefix set.
func parseOfficialCloudflareCIDR(reader io.Reader, fallbackPort, candidateLimit, perPrefixLimit int) ([]IPPort, error) {
	return parseCIDRWithPorts(reader, []int{fallbackPort}, candidateLimit, perPrefixLimit)
}

// parseOfficialCloudflareCIDRWithPorts is retained for compatibility with
// older call sites and tests. New code should use parseCIDRWithPorts.
func parseOfficialCloudflareCIDRWithPorts(reader io.Reader, fallbackPorts []int, candidateLimit, perPrefixLimit int) ([]IPPort, error) {
	return parseCIDRWithPorts(reader, fallbackPorts, candidateLimit, perPrefixLimit)
}

// parseCIDRWithPorts uniformly samples globally routable prefixes from any
// ASN/CIDR list, skipping private, special-use, and reserved ranges. It creates
// a task for each selected port. CandidateLimit and PerPrefixLimit count IP
// addresses rather than IP:port tasks. A positive CandidateLimit is the
// primary budget and is distributed across prefixes, even when that requires
// exceeding the configured per-prefix baseline. PerPrefixLimit is used only
// when no global candidate limit is configured.
func parseCIDRWithPorts(reader io.Reader, fallbackPorts []int, candidateLimit, perPrefixLimit int) ([]IPPort, error) {
	if len(fallbackPorts) == 0 {
		fallbackPorts = []int{443}
	}
	ports := make([]int, 0, len(fallbackPorts))
	seenPorts := make(map[int]struct{}, len(fallbackPorts))
	for _, port := range fallbackPorts {
		if port < 1 || port > 65535 {
			continue
		}
		if _, exists := seenPorts[port]; exists {
			continue
		}
		seenPorts[port] = struct{}{}
		ports = append(ports, port)
	}
	if len(ports) == 0 {
		return nil, errors.New("没有有效的默认端口")
	}

	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	prefixes := make([]netip.Prefix, 0, 32)
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		prefix, err := netip.ParsePrefix(line)
		if err != nil {
			continue
		}
		prefix = prefix.Masked()
		if !isScannableAnnouncedPrefix(prefix) {
			continue
		}
		prefixes = append(prefixes, prefix)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(prefixes) == 0 {
		return nil, errors.New("CIDR 文件中没有可扫描的全球单播网段")
	}

	result := make([]IPPort, 0)
	seenIPs := make(map[string]struct{})
	seenTargets := make(map[IPPort]struct{})
	addPrefixSamples := func(prefix netip.Prefix, count int) {
		for _, addr := range samplePrefixCount(prefix, count) {
			ip := addr.Unmap().String()
			if _, exists := seenIPs[ip]; exists {
				continue
			}
			seenIPs[ip] = struct{}{}
			for _, port := range ports {
				target := IPPort{IP: ip, Port: port}
				if _, exists := seenTargets[target]; exists {
					continue
				}
				seenTargets[target] = struct{}{}
				result = append(result, target)
			}
		}
	}

	if candidateLimit > 0 {
		// The global candidate limit is authoritative. Distribute the full
		// budget across prefixes, increasing a prefix's share when smaller
		// prefixes run out of addresses. CIDRSamples is only a fallback density
		// when the caller explicitly disables the global limit.
		allocations := make([]int, len(prefixes))
		capacities := make([]int, len(prefixes))
		for index, prefix := range prefixes {
			capacities[index] = cidrSampleCapacity(prefix, candidateLimit)
		}
		remaining := candidateLimit
		for remaining > 0 {
			active := make([]int, 0, len(prefixes))
			for index := range prefixes {
				if allocations[index] < capacities[index] {
					active = append(active, index)
				}
			}
			if len(active) == 0 {
				break
			}
			quota := remaining / len(active)
			if quota < 1 {
				quota = 1
			}
			progress := 0
			for _, index := range active {
				share := min(quota, capacities[index]-allocations[index], remaining)
				if share <= 0 {
					continue
				}
				allocations[index] += share
				remaining -= share
				progress += share
				if remaining == 0 {
					break
				}
			}
			if progress == 0 {
				break
			}
		}
		for index, prefix := range prefixes {
			if allocations[index] > 0 {
				addPrefixSamples(prefix, allocations[index])
			}
			if len(seenIPs) >= candidateLimit {
				break
			}
		}
	} else {
		if perPrefixLimit < 1 {
			perPrefixLimit = 1
		}
		for _, prefix := range prefixes {
			addPrefixSamples(prefix, perPrefixLimit)
		}
	}
	return result, nil
}

// cidrSampleCapacity returns the number of distinct addresses available in
// a prefix, capped at the caller's remaining candidate budget.
func cidrSampleCapacity(prefix netip.Prefix, budget int) int {
	if budget <= 0 {
		return 0
	}
	hostBits := prefix.Addr().BitLen() - prefix.Bits()
	if hostBits >= 63 {
		return budget
	}
	count := uint64(1) << uint(hostBits)
	if count >= uint64(budget) {
		return budget
	}
	return int(count)
}

// maxUnboundedWildcardCombinations prevents a typo such as "*.*.*.*" from
// materializing billions of addresses when the user explicitly disables the
// normal candidate cap. A configured candidate limit is still honored first.
const (
	maxUnboundedWildcardCombinations = 1_000_000
	maxUnboundedCIDRExpansion        = 1_000_000
)

// expandPrefixAddresses enumerates CIDR addresses in ascending order. Custom
// input is an explicit address list, so it must not inherit the random
// per-prefix CIDRSamples budget used by built-in network inventories.
// A positive limit is the caller's remaining global candidate budget. When
// unlimited, a safety ceiling prevents accidentally expanding IPv6 /0-/108
// sized ranges into unbounded memory and probe jobs.
func expandPrefixAddresses(prefix netip.Prefix, limit int) ([]netip.Addr, error) {
	prefix = prefix.Masked()
	base := prefix.Addr()
	hostBits := base.BitLen() - prefix.Bits()
	addressCount := new(big.Int).Lsh(big.NewInt(1), uint(hostBits))
	count := int64(0)
	if limit > 0 {
		count = int64(limit)
		if addressCount.IsInt64() && addressCount.Int64() < count {
			count = addressCount.Int64()
		}
		if addressCount.Cmp(big.NewInt(int64(limit))) > 0 {
			printf("[自定义 CIDR] %s：共 %s 个 IP，本次展开 %d 个（受候选上限限制）。\n", prefix, addressCount.String(), count)
		}
	} else {
		if !addressCount.IsInt64() || addressCount.Int64() > maxUnboundedCIDRExpansion {
			return nil, fmt.Errorf("地址空间共 %s 个 IP，超过无上限模式的安全展开限制 %s；请设置候选 IP 总数上限", addressCount.String(), formatInt(maxUnboundedCIDRExpansion))
		}
		count = addressCount.Int64()
	}
	if count <= 0 {
		return nil, nil
	}
	result := make([]netip.Addr, 0, int(count))
	address := base
	for index := int64(0); index < count && prefix.Contains(address); index++ {
		result = append(result, address)
		address = address.Next()
	}
	return result, nil
}

// parsePrefixWithOptionalPort accepts CIDR notation with an optional port,
// e.g. 192.0.2.0/24:8443, 192.0.2.0:8443/24 and 2001:db8::/64:443.
func parsePrefixWithOptionalPort(value string) (netip.Prefix, int, bool) {
	value = strings.TrimSpace(value)
	address, suffix, ok := strings.Cut(value, "/")
	if !ok {
		return netip.Prefix{}, 0, false
	}
	bitsText := suffix
	port := 0
	if bits, portText, hasPort := strings.Cut(suffix, ":"); hasPort {
		bitsText = bits
		port = parseIPSourcePort(portText)
		if port == 0 {
			return netip.Prefix{}, 0, false
		}
	}
	// Also accept IPv4:port/CIDR and [IPv6]:port/CIDR. Requiring dots or
	// brackets avoids mistaking the final hextet of an unbracketed IPv6 CIDR
	// for a port.
	if index := strings.LastIndex(address, ":"); index >= 0 {
		addressPart := address[:index]
		portPart := parseIPSourcePort(address[index+1:])
		if portPart > 0 && (strings.Contains(addressPart, ".") || strings.HasSuffix(addressPart, "]")) {
			if port > 0 && port != portPart {
				return netip.Prefix{}, 0, false
			}
			port = portPart
			address = addressPart
		}
	}
	address = strings.Trim(address, "[]")
	prefix, err := netip.ParsePrefix(address + "/" + bitsText)
	if err != nil {
		return netip.Prefix{}, 0, false
	}
	return prefix.Masked(), port, true
}

// parseIPv4WildcardParts parses four-octet IPv4 templates. The tokens '*',
// 'x', '+', and '?' each represent the complete 0..255 range; numeric octets
// remain fixed. An optional CIDR suffix and endpoint port are accepted.
func parseIPv4WildcardParts(value string) (octets [4]int, wildcard [4]bool, prefixBits int, hasPrefix bool, explicitPort int, recognized bool, err error) {
	value = strings.TrimSpace(value)
	address := value
	suffix := ""
	if before, after, ok := strings.Cut(value, "/"); ok {
		address, suffix, hasPrefix = before, after, true
	}

	bitsText := suffix
	if hasPrefix {
		if bits, portText, hasPort := strings.Cut(suffix, ":"); hasPort {
			bitsText = bits
			explicitPort = parseIPSourcePort(portText)
			if explicitPort == 0 {
				return octets, wildcard, 0, false, 0, true, errors.New("CIDR 后面的端口必须在 1-65535 之间")
			}
		}
	}
	if index := strings.LastIndex(address, ":"); index >= 0 {
		portText := address[index+1:]
		if port := parseIPSourcePort(portText); port > 0 {
			if explicitPort != 0 && explicitPort != port {
				return octets, wildcard, 0, false, 0, true, errors.New("地址中指定了两个不同的端口")
			}
			explicitPort = port
			address = address[:index]
		}
	}

	parts := strings.Split(address, ".")
	hasPlaceholder := false
	for _, part := range parts {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case "*", "x", "+", "?":
			hasPlaceholder = true
		}
	}
	// Do not interpret ordinary IPv6 CIDRs or hostnames as IPv4 templates.
	if !hasPlaceholder {
		return octets, wildcard, 0, false, 0, false, nil
	}
	if len(parts) != 4 {
		return octets, wildcard, 0, false, 0, true, errors.New("IPv4 通配符地址必须包含恰好四个段，例如 123.x.22.11")
	}
	if hasPrefix {
		bits, parseErr := strconv.Atoi(bitsText)
		if parseErr != nil || bits < 0 || bits > 32 {
			return octets, wildcard, 0, false, 0, true, errors.New("IPv4 CIDR 前缀长度必须在 0-32 之间")
		}
		prefixBits = bits
	}
	if hasPrefix && suffix != bitsText && explicitPort == 0 {
		return octets, wildcard, 0, false, 0, true, errors.New("CIDR 后面的端口必须在 1-65535 之间")
	}
	for index, part := range parts {
		part = strings.ToLower(strings.TrimSpace(part))
		switch part {
		case "*", "x", "+", "?":
			wildcard[index] = true
		default:
			value, parseErr := strconv.Atoi(part)
			if parseErr != nil || value < 0 || value > 255 {
				return octets, wildcard, 0, false, 0, true, fmt.Errorf("IPv4 第 %d 段必须是 0-255 的数字或通配符", index+1)
			}
			octets[index] = value
		}
	}
	return octets, wildcard, prefixBits, hasPrefix, explicitPort, true, nil
}

func expandIPv4WildcardLine(line string, fallbackPorts []int, remainingLimit int) ([]IPPort, bool, error) {
	octets, wildcard, prefixBits, hasPrefix, explicitPort, recognized, err := parseIPv4WildcardParts(line)
	if !recognized || err != nil {
		return nil, recognized, err
	}
	ports := fallbackPorts
	if explicitPort > 0 {
		ports = []int{explicitPort}
	}
	combinations := int64(1)
	for index, isWildcard := range wildcard {
		if !isWildcard {
			continue
		}
		relevantBits := 8
		if hasPrefix {
			relevantBits = max(0, min(8, prefixBits-index*8))
		}
		combinations *= int64(1 << uint(relevantBits))
	}
	if remainingLimit > 0 && combinations > int64(remainingLimit) && !hasPrefix {
		combinations = int64(remainingLimit)
	}
	if remainingLimit <= 0 && combinations > maxUnboundedWildcardCombinations {
		return nil, true, fmt.Errorf("通配符将展开为 %s 个地址，超过无上限模式的安全展开限制 %s；请设置候选 IP 总数上限", strconv.FormatInt(combinations, 10), formatInt(maxUnboundedWildcardCombinations))
	}
	capacity := maxUnboundedWildcardCombinations
	if combinations < int64(capacity) {
		capacity = int(combinations)
	}
	result := make([]IPPort, 0, capacity)
	seen := make(map[IPPort]struct{})
	seenIPs := make(map[string]struct{})
	var walkErr error
	var walk func(int)
	walk = func(index int) {
		if walkErr != nil {
			return
		}
		if remainingLimit > 0 && len(seenIPs) >= remainingLimit {
			return
		}
		if index == 4 {
			address := netip.AddrFrom4([4]byte{byte(octets[0]), byte(octets[1]), byte(octets[2]), byte(octets[3])})
			addresses := []netip.Addr{address}
			if hasPrefix {
				prefix := netip.PrefixFrom(address, prefixBits).Masked()
				var expandErr error
				if remainingLimit > 0 {
					remaining := remainingLimit - len(seenIPs)
					if remaining <= 0 {
						return
					}
					addresses, expandErr = expandPrefixAddresses(prefix, remaining)
				} else {
					addresses, expandErr = expandPrefixAddresses(prefix, 0)
					if expandErr == nil && len(seenIPs)+len(addresses) > maxUnboundedCIDRExpansion {
						expandErr = fmt.Errorf("CIDR/通配符组合超过安全展开限制 %s", formatInt(maxUnboundedCIDRExpansion))
					}
				}
				if expandErr != nil {
					walkErr = expandErr
					return
				}
			}
			for _, candidate := range addresses {
				ip := candidate.String()
				if _, exists := seenIPs[ip]; exists {
					continue
				}
				if remainingLimit > 0 && len(seenIPs) >= remainingLimit {
					return
				}
				seenIPs[ip] = struct{}{}
				for _, port := range ports {
					target := IPPort{IP: ip, Port: port}
					if _, exists := seen[target]; exists {
						continue
					}
					seen[target] = struct{}{}
					result = append(result, target)
				}
			}
			return
		}
		if wildcard[index] {
			valueCount, valueStep := 256, 1
			if hasPrefix {
				// Wildcard bits after the CIDR prefix do not create a new
				// network. Enumerate only distinct prefix values, avoiding
				// pathological repeated work for inputs such as *.*.*.*/0.
				relevantBits := max(0, min(8, prefixBits-index*8))
				valueCount = 1 << uint(relevantBits)
				valueStep = 1 << uint(8-relevantBits)
			}
			for value := 0; value < valueCount; value++ {
				octets[index] = value * valueStep
				walk(index + 1)
				if remainingLimit > 0 && len(seenIPs) >= remainingLimit {
					return
				}
			}
			return
		}
		walk(index + 1)
	}
	walk(0)
	if walkErr != nil {
		return nil, true, walkErr
	}
	return result, true, nil
}

// ParseCustomIPTargets parses inline manual IP input with the same grammar
// used for local files and HTTP(S) custom sources. Hostnames are intentionally
// ignored here and can still be resolved by the ProxyIP DNS fallback.
func ParseCustomIPTargets(input string, fallbackPort, candidateLimit, cidrSamples int) ([]IPPort, error) {
	if fallbackPort < 1 || fallbackPort > 65535 {
		fallbackPort = 443
	}
	runMu.Lock()
	defer runMu.Unlock()
	previous := config
	defer func() { config = previous }()
	config.CIDRSamples = cidrSamples
	if config.CIDRSamples < 1 {
		config.CIDRSamples = DefaultOptions().CIDRSamples
	}
	scanner := bufio.NewScanner(strings.NewReader(input))
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") || hasDelimitedIPSourceRow(line) {
			continue
		}
		line, _, _ = strings.Cut(line, "#")
		_, _, _, _, _, recognized, parseErr := parseIPv4WildcardParts(strings.TrimSpace(line))
		if recognized && parseErr != nil {
			return nil, fmt.Errorf("第 %d 行：%w", lineNumber, parseErr)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return parseIPTargetsWithPortsLimited(strings.NewReader(input), []int{fallbackPort}, candidateLimit)
}

// formatInt keeps parser errors compact without importing formatting state.
func formatInt(value int) string { return strconv.Itoa(value) }

// hasDelimitedIPSourceRow detects tabular source formats without mistaking
// ordinary IPv6 addresses or host:port strings for CSV records.
func hasDelimitedIPSourceRow(line string) bool {
	return strings.ContainsAny(line, ",;，；|\t")
}

// parseCSVIPTargetLine accepts CSV, TSV, semicolon-separated and Markdown
// table rows. The port is read only from the column immediately following the
// IP; unrelated numeric metadata such as latency is never mistaken for a port.
func parseCSVIPTargetLine(line string, fallbackPorts []int, candidateLimit int) ([]IPPort, bool) {
	line = strings.TrimSpace(line)
	line = strings.Trim(line, "|")
	delimiter := ','
	counts := map[rune]int{',': strings.Count(line, ","), ';': strings.Count(line, ";"), '|': strings.Count(line, "|"), '\t': strings.Count(line, "\t"), '，': strings.Count(line, "，"), '；': strings.Count(line, "；")}
	for candidate, count := range counts {
		if count > counts[delimiter] {
			delimiter = candidate
		}
	}
	if delimiter == '，' {
		delimiter = ','
		line = strings.ReplaceAll(line, "，", ",")
	}
	if delimiter == '；' {
		delimiter = ';'
		line = strings.ReplaceAll(line, "；", ";")
	}
	reader := csv.NewReader(strings.NewReader(line))
	reader.Comma = delimiter
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true
	reader.TrimLeadingSpace = true
	fields, err := reader.Read()
	if err != nil || len(fields) == 0 {
		return nil, false
	}
	if len(fallbackPorts) == 0 {
		fallbackPorts = []int{443}
	}
	result := make([]IPPort, 0, 2)
	seen := make(map[IPPort]struct{})
	seenIPs := make(map[string]struct{})
	for index, raw := range fields {
		token := cleanIPSourceToken(raw)
		if token == "" {
			continue
		}
		if addrPort, parseErr := netip.ParseAddrPort(token); parseErr == nil {
			target := IPPort{IP: addrPort.Addr().Unmap().String(), Port: int(addrPort.Port())}
			if target.Port > 0 && target.Port <= 65535 {
				if _, exists := seenIPs[target.IP]; !exists && candidateLimit > 0 && len(seenIPs) >= candidateLimit {
					continue
				}
				seenIPs[target.IP] = struct{}{}
				if _, exists := seen[target]; !exists {
					seen[target] = struct{}{}
					result = append(result, target)
				}
				continue
			}
		}
		port := 0
		if index+1 < len(fields) {
			port = parseIPSourcePort(fields[index+1])
		}
		targetPorts := fallbackPorts
		if port > 0 {
			targetPorts = []int{port}
		}
		// Table exports may contain a CIDR or wildcard expression in the IP
		// column, with the port in the adjacent column. Keep the token intact:
		// an embedded :port takes precedence over a neighboring metadata column.
		if prefix, explicitPort, ok := parsePrefixWithOptionalPort(token); ok {
			if explicitPort > 0 {
				targetPorts = []int{explicitPort}
			}
			remaining := candidateLimit
			if remaining > 0 {
				remaining -= len(seenIPs)
				if remaining <= 0 {
					continue
				}
			}
			addresses, expandErr := expandPrefixAddresses(prefix, remaining)
			if expandErr != nil {
				printf("跳过无法展开的表格 CIDR %s：%v\n", token, expandErr)
			} else {
				for _, address := range addresses {
					ip := address.Unmap().String()
					seenIPs[ip] = struct{}{}
					for _, targetPort := range targetPorts {
						target := IPPort{IP: ip, Port: targetPort}
						if _, exists := seen[target]; !exists {
							seen[target] = struct{}{}
							result = append(result, target)
						}
					}
				}
			}
			continue
		}
		remaining := candidateLimit
		if remaining > 0 {
			remaining -= len(seenIPs)
			if remaining <= 0 {
				continue
			}
		}
		if expanded, recognized, expandErr := expandIPv4WildcardLine(token, targetPorts, remaining); recognized {
			if expandErr != nil {
				printf("跳过无法展开的表格通配地址 %s：%v\n", token, expandErr)
			} else {
				for _, target := range expanded {
					seenIPs[target.IP] = struct{}{}
					if _, exists := seen[target]; !exists {
						seen[target] = struct{}{}
						result = append(result, target)
					}
				}
			}
			continue
		}
		addr, parseErr := netip.ParseAddr(strings.Trim(token, "[]"))
		if parseErr != nil {
			continue
		}
		addr = addr.Unmap()
		if _, exists := seenIPs[addr.String()]; !exists && candidateLimit > 0 && len(seenIPs) >= candidateLimit {
			continue
		}
		seenIPs[addr.String()] = struct{}{}
		for _, targetPort := range targetPorts {
			target := IPPort{IP: addr.String(), Port: targetPort}
			if _, exists := seen[target]; !exists {
				seen[target] = struct{}{}
				result = append(result, target)
			}
		}
	}
	return result, len(result) > 0
}

func cleanIPSourceToken(value string) string {
	value = strings.TrimSpace(value)
	// Remove Markdown bold wrappers without stripping leading/trailing '*'
	// octets, which are valid IPv4 wildcard placeholders.
	if strings.HasPrefix(value, "**") && strings.HasSuffix(value, "**") && len(value) > 4 {
		value = value[2 : len(value)-2]
	}
	value = strings.Trim(value, "`\"'<>| \t")
	return strings.TrimSpace(value)
}

func parseIPSourcePort(value string) int {
	value = cleanIPSourceToken(value)
	if value == "" {
		return 0
	}
	// Some feeds decorate the port with a protocol suffix, e.g. 443/tcp.
	if before, _, ok := strings.Cut(value, "/"); ok {
		value = strings.TrimSpace(before)
	}
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return 0
	}
	return port
}

func parseIPPort(value string, fallbackPort int) (IPPort, error) {
	value = strings.TrimSpace(value)
	value = strings.Trim(value, "*`\"'<>| \t")
	value = strings.TrimSpace(value)
	if addrPort, err := netip.ParseAddrPort(value); err == nil {
		addr := addrPort.Addr().Unmap()
		port := int(addrPort.Port())
		if port < 1 || port > 65535 {
			return IPPort{}, fmt.Errorf("端口必须在 1-65535 之间")
		}
		return IPPort{IP: addr.String(), Port: port}, nil
	}
	if addr, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
		return IPPort{IP: addr.Unmap().String(), Port: fallbackPort}, nil
	}
	return IPPort{}, fmt.Errorf("无法识别 IP 地址或端口")
}

func samplePrefix(prefix netip.Prefix) []netip.Addr {
	return samplePrefixLimit(prefix, 0)
}

func samplePrefixLimit(prefix netip.Prefix, limit int) []netip.Addr {
	count := config.CIDRSamples
	if limit > 0 {
		count = min(count, limit)
	}
	return samplePrefixCount(prefix, count)
}

// samplePrefixCount returns up to count unique addresses from a prefix. Unlike
// samplePrefixLimit, it does not apply the generic CIDRSamples setting. This is
// important for a dedicated official Cloudflare CIDR source: its own candidate
// budget must be honored instead of being silently capped at 64 per prefix.
func samplePrefixCount(prefix netip.Prefix, count int) []netip.Addr {
	if count <= 0 {
		return nil
	}
	prefix = prefix.Masked()
	base := prefix.Addr().Unmap()
	hostBits := base.BitLen() - prefix.Bits()
	if hostBits <= 0 {
		return []netip.Addr{base}
	}
	if hostBits <= 16 {
		count = min(count, 1<<uint(hostBits))
	}
	seen := make(map[netip.Addr]struct{}, count)
	result := make([]netip.Addr, 0, count)

	if hostBits <= 16 && (1<<uint(hostBits)) <= count {
		addr := base
		for range count {
			result = append(result, addr)
			addr = addr.Next()
		}
		return result
	}
	for len(result) < count {
		addr := randomAddrInPrefix(prefix)
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		result = append(result, addr)
	}
	return result
}

func randomAddrInPrefix(prefix netip.Prefix) netip.Addr {
	base := prefix.Masked().Addr().Unmap()
	prefixBits := prefix.Bits()
	var random [16]byte
	first, second := rand.Uint64(), rand.Uint64()
	for i := 0; i < 8; i++ {
		random[i] = byte(first >> (56 - 8*i))
		random[i+8] = byte(second >> (56 - 8*i))
	}

	if base.Is4() {
		value := base.As4()
		for i := 0; i < len(value); i++ {
			networkBits := prefixBits - i*8
			switch {
			case networkBits >= 8:
				continue
			case networkBits > 0:
				value[i] |= random[i] & byte(0xff>>uint(networkBits))
			default:
				value[i] = random[i]
			}
		}
		return netip.AddrFrom4(value)
	}

	value := base.As16()
	for i := 0; i < len(value); i++ {
		networkBits := prefixBits - i*8
		switch {
		case networkBits >= 8:
			continue
		case networkBits > 0:
			value[i] |= random[i] & byte(0xff>>uint(networkBits))
		default:
			value[i] = random[i]
		}
	}
	return netip.AddrFrom16(value)
}

func getNetworkSegment(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	prefixBits := 64
	if addr.Is4() {
		prefixBits = 24
	}
	return netip.PrefixFrom(addr, prefixBits).Masked().String()
}

func checkGptProxy() {
	if len(totalResultChan) == 0 {
		return
	}
	println("\n检测候选 IP 的 ChatGPT 可达性...")

	type job struct {
		index  int
		result latencyTestResult
	}
	jobs := make(chan job)
	alive := make([]bool, len(totalResultChan))
	workers := min(config.MaxThreads, len(totalResultChan))
	var wg sync.WaitGroup

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range jobs {
				alive[item.index] = task.CheckGptProxy(item.result.ip, strconv.Itoa(item.result.port))
			}
		}()
	}
	for i, result := range totalResultChan {
		jobs <- job{index: i, result: result}
	}
	close(jobs)
	wg.Wait()

	count := 0
	for i, ok := range alive {
		if ok {
			count++
			printf("ChatGPT 可访问候选 IP: %s:%d\n", totalResultChan[i].ip, totalResultChan[i].port)
		}
	}
	if count == 0 {
		println("没有可以直接访问 ChatGPT 的候选 IP")
	} else {
		printf("ChatGPT 可访问候选 IP 数量: %d\n", count)
	}
	pause()
}

// routeEvidencePreferred puts candidates with a locally observed target-ASN hop
// ahead of untraced/nonmatching candidates; latency remains the tie-breaker.
func routeEvidencePreferred(a, b latencyTestResult) bool {
	if a.routeTargetHit != b.routeTargetHit {
		return a.routeTargetHit
	}
	if a.tcpDuration != b.tcpDuration {
		return a.tcpDuration < b.tcpDuration
	}
	return a.ip < b.ip
}

func downloadSpeedTest(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(totalResultChan) == 0 {
		return nil
	}
	candidates := append([]latencyTestResult(nil), totalResultChan...)
	sort.SliceStable(candidates, func(i, j int) bool {
		return routeEvidencePreferred(candidates[i], candidates[j])
	})

	if config.SpeedTestThreads == 0 {
		results := make([]speedTestResult, 0, len(candidates))
		for _, result := range candidates {
			results = append(results, speedTestResult{latencyTestResult: result})
		}
		completedQualified = completedQualified[:0]
		enrichTopISPInfo(ctx)
		writeResults(results, nil)
		return ctx.Err()
	}

	if config.Interactive && config.PromptSpeedTestCompensation && config.SpeedTestThreads >= 5 && config.MultipleNum == 1 {
		reader := bufio.NewReader(os.Stdin)
		for {
			print("请输入并发测速补偿系数（直接回车使用 1）：")
			input, err := reader.ReadString('\n')
			if err != nil {
				break
			}
			input = strings.TrimSpace(input)
			if input == "" {
				break
			}
			value, err := strconv.ParseFloat(input, 64)
			if err != nil || value <= 0 {
				println("请输入大于 0 的数字")
				continue
			}
			config.MultipleNum = value
			break
		}
	}
	println("\n开始下载测速")
	results, badResults := runSpeedTests(ctx, candidates)
	// Persist all completed work even when cancellation happened while workers
	// were finishing. The result summary is still marked as stopped by Run.
	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i].latencyTestResult, results[j].latencyTestResult
		if a.routeTargetHit != b.routeTargetHit {
			return a.routeTargetHit
		}
		if results[i].downloadSpeed != results[j].downloadSpeed {
			return results[i].downloadSpeed > results[j].downloadSpeed
		}
		return routeEvidencePreferred(a, b)
	})
	sort.SliceStable(badResults, func(i, j int) bool {
		a, b := badResults[i].latencyTestResult, badResults[j].latencyTestResult
		if a.routeTargetHit != b.routeTargetHit {
			return a.routeTargetHit
		}
		if badResults[i].downloadSpeed != badResults[j].downloadSpeed {
			return badResults[i].downloadSpeed > badResults[j].downloadSpeed
		}
		return routeEvidencePreferred(a, b)
	})
	if ctx.Err() == nil {
		// Enrich the fastest qualified IPs before CSV tagging. This lets the
		// exporter reuse the cache instead of issuing a second set of per-IP
		// requests after the batch enrichment completes.
		completedQualified = append(completedQualified[:0], results...)
		enrichTopISPInfo(ctx)
	}
	writeResults(results, badResults)
	return ctx.Err()
}

type speedJob struct {
	network string
	result  latencyTestResult
}

type speedOutcome struct {
	job     speedJob
	speed   float64
	partial bool
	err     error
}

func runSpeedTests(ctx context.Context, candidates []latencyTestResult) ([]speedTestResult, []speedTestResult) {
	groups := make(map[string][]latencyTestResult)
	order := make([]string, 0)
	for _, result := range candidates {
		network := getNetworkSegment(result.ip)
		if _, exists := groups[network]; !exists {
			order = append(order, network)
		}
		groups[network] = append(groups[network], result)
	}
	if len(order) == 0 {
		return nil, nil
	}

	workers := min(config.SpeedTestThreads, len(order))
	jobs := make(chan speedJob, workers)
	completed := make(chan speedOutcome, workers)
	var wg sync.WaitGroup

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				speed, partial, err := measureDownloadSpeed(ctx, job.result)
				completed <- speedOutcome{job: job, speed: speed, partial: partial, err: err}
			}
		}()
	}

	nextIndex := make(map[string]int, len(groups))
	qualifiedNetworks := make(map[string]struct{}, len(groups))
	results := make([]speedTestResult, 0, min(config.RequestNum, len(groups)))
	badResults := make([]speedTestResult, 0)
	active, nextGroup, tested, finishedGroups := 0, 0, 0, 0
	stopped := false
	reachedTarget := false
	step := max(1, len(groups)/100)

	dispatch := func(network string) {
		items := groups[network]
		index := nextIndex[network]
		jobs <- speedJob{network: network, result: items[index]}
		nextIndex[network]++
		active++
	}

	for active < workers && nextGroup < len(order) {
		dispatch(order[nextGroup])
		nextGroup++
	}

	for active > 0 {
		outcome := <-completed
		active--
		tested++
		network := outcome.job.network
		speed := outcome.speed
		if config.SpeedTestThreads >= 5 && config.MultipleNum != 1 {
			speed *= config.MultipleNum
		}
		speedErr := ""
		if outcome.err != nil {
			speedErr = outcome.err.Error()
		}
		completedSpeedResults = append(completedSpeedResults, speedTestResult{
			latencyTestResult: outcome.job.result, downloadSpeed: speed,
			speedPartial: outcome.partial, speedError: speedErr,
		})
		passed := outcome.err == nil && speed > 0 && speed >= config.SpeedLimit
		groupDone := false

		if passed {
			if _, exists := qualifiedNetworks[network]; !exists {
				qualifiedNetworks[network] = struct{}{}
				// Keep every successful result from work already in flight. The
				// target stops dispatching new network groups; it is not a hard
				// truncation limit for concurrent jobs that have already started.
				results = append(results, speedTestResult{latencyTestResult: outcome.job.result, downloadSpeed: speed, speedPartial: outcome.partial, speedError: speedErr})
			}
			groupDone = true
		} else {
			badResults = append(badResults, speedTestResult{latencyTestResult: outcome.job.result, downloadSpeed: speed, speedPartial: outcome.partial, speedError: speedErr})
			if !stopped && nextIndex[network] < len(groups[network]) {
				dispatch(network)
			} else {
				groupDone = true
			}
		}

		if passed && len(results) >= config.RequestNum && !config.DownloadTestAll {
			stopped = true
			reachedTarget = true
		}
		if ctx.Err() != nil {
			stopped = true
		}
		if groupDone {
			finishedGroups++
		}

		detailPrinted := speed >= config.SpeedLimit/2 || outcome.err != nil || outcome.partial
		if outcome.err != nil {
			if speed > 0 {
				printf("[测速异常] %s:%d: %v；已接收样本 %s MB/s（不计入优选）\n", outcome.job.result.ip, outcome.job.result.port, outcome.err, formatDownloadSpeed(speed))
			} else {
				printf("[测速失败] %s:%d: %v\n", outcome.job.result.ip, outcome.job.result.port, outcome.err)
			}
		} else if detailPrinted {
			printf("-IP %-15s 端口 %-5d 国家 %2s 延迟 %3d ms 速度 %s MB/s", outcome.job.result.ip, outcome.job.result.port, outcome.job.result.country, outcome.job.result.tcpDuration.Milliseconds(), formatDownloadSpeed(speed))
			if outcome.partial {
				print(" [超时采样]")
			}
			if passed {
				print(" [合格]")
			}
			println()
		}
		if detailPrinted || tested%step == 0 || tested == len(candidates) || groupDone {
			renderSpeedProgress(finishedGroups, len(order), tested, len(candidates), len(results))
		}

		for !stopped && active < workers && nextGroup < len(order) {
			dispatch(order[nextGroup])
			nextGroup++
		}
	}
	close(jobs)
	wg.Wait()
	sort.SliceStable(completedSpeedResults, func(i, j int) bool {
		a, b := completedSpeedResults[i].latencyTestResult, completedSpeedResults[j].latencyTestResult
		if a.routeTargetHit != b.routeTargetHit {
			return a.routeTargetHit
		}
		if completedSpeedResults[i].downloadSpeed != completedSpeedResults[j].downloadSpeed {
			return completedSpeedResults[i].downloadSpeed > completedSpeedResults[j].downloadSpeed
		}
		return routeEvidencePreferred(a, b)
	})
	renderSpeedProgress(finishedGroups, len(order), tested, len(candidates), len(results))
	println()
	if ctx.Err() != nil {
		println("已收到停止请求，停止派发后续网段；已完成的并发任务均已收尾，剩余网段未扫描。")
	} else if reachedTarget {
		printf("\033[32m已达到测速打标目标 %d，停止派发后续网段；已完成的并发任务均已收尾，剩余网段未扫描。\033[0m\n", config.RequestNum)
	}
	return results, badResults
}

func renderSpeedProgress(doneGroups, totalGroups, tested, totalCandidates, qualified int) {
	if totalGroups == 0 {
		return
	}
	emitProgress(Progress{Phase: "speed", Done: tested, Total: totalCandidates, Alive: countAlive, Qualified: qualified})
	percent := float64(doneGroups) / float64(totalGroups) * 100
	filled := min(28, int(percent/100*28))
	bar := strings.Repeat("■", filled) + strings.Repeat("▣", 28-filled)
	printf("\r\033[2K测速 %s %6.2f%% 网段 %d/%d 目标测速 %d/%d 打标目标 %d/%d", bar, percent, doneGroups, totalGroups, tested, totalCandidates, qualified, config.RequestNum)
}

var ispInfoCache sync.Map     // map[string]*task.ISPInfo; populated for enriched CSV/GUI results.
var ispInfoAttempted sync.Map // map[string]struct{}; prevents duplicate provider calls within one run.

func measureDownloadSpeed(parent context.Context, result latencyTestResult) (float64, bool, error) {
	rounds := config.SpeedTestRounds
	if rounds < 1 {
		rounds = 1
	}
	samples := make([]float64, 0, rounds)
	var sampleErrors []error
	partial := false
	for round := 0; round < rounds; round++ {
		if parent.Err() != nil {
			break
		}
		speed, samplePartial, err := measureDownloadSpeedOnce(parent, result)
		if err != nil {
			sampleErrors = append(sampleErrors, fmt.Errorf("第 %d 轮: %w", round+1, err))
			continue
		}
		if speed > 0 {
			samples = append(samples, speed)
			partial = partial || samplePartial
		}
	}
	if len(samples) == 0 {
		if len(sampleErrors) == 0 && parent.Err() != nil {
			return 0, false, parent.Err()
		}
		if len(sampleErrors) == 0 {
			return 0, false, errors.New("没有获取到有效测速样本")
		}
		return 0, false, errors.Join(sampleErrors...)
	}
	if len(samples) < rounds {
		partial = true
	}
	return medianFloat64(samples), partial, nil
}

func medianFloat64(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	ordered := append([]float64(nil), values...)
	sort.Float64s(ordered)
	middle := len(ordered) / 2
	if len(ordered)%2 == 1 {
		return ordered[middle]
	}
	return (ordered[middle-1] + ordered[middle]) / 2
}

func measureDownloadSpeedOnce(parent context.Context, result latencyTestResult) (float64, bool, error) {
	rawURL, err := normalizeDownloadURL(config.SpeedTestURL, result.tls)
	if err != nil {
		return 0, false, err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: tcpTimeout, KeepAlive: dlTimeout}
			return dialer.DialContext(ctx, network, net.JoinHostPort(result.ip, strconv.Itoa(result.port)))
		},
		TLSHandshakeTimeout:   dlTimeout,
		ResponseHeaderTimeout: dlTimeout,
		DisableKeepAlives:     true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || (len(via) > 0 && (!strings.EqualFold(req.URL.Host, via[0].URL.Host) || req.URL.Scheme != via[0].URL.Scheme)) {
				// Keep the download test on the selected candidate port's protocol.
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, false, fmt.Errorf("创建测速请求失败: %w", err)
	}
	origin := req.URL.Scheme + "://" + req.URL.Host
	// 模拟 speed.cloudflare.com 网页中的同源 fetch 请求；旧版只设置 UA，
	// 部分边缘安全策略可能因此返回 403。
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	req.Header.Set("Origin", origin)
	req.Header.Set("Referer", origin+"/")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Site", "same-origin")

	resp, err := client.Do(req)
	if err != nil {
		return 0, false, fmt.Errorf("连接测速地址失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return 0, false, responseStatusError(resp, "测速服务器")
	}

	// 下载计时从响应头到达后开始，避免 DNS/TCP/TLS/首字节等待占用 10 秒采样窗口。
	started := time.Now()
	timer := time.AfterFunc(dlTimeout, cancel)
	n, readErr := io.CopyBuffer(io.Discard, resp.Body, make([]byte, bufferSize))
	timerFired := !timer.Stop()
	elapsed := time.Since(started)
	interrupted := timerFired || parent.Err() != nil
	return calculateDownloadSpeed(n, elapsed, readErr, interrupted)
}

func calculateDownloadSpeed(n int64, elapsed time.Duration, readErr error, interrupted bool) (float64, bool, error) {
	if n <= 0 || elapsed <= 0 {
		if readErr != nil {
			return 0, false, fmt.Errorf("测速数据读取失败: %w", readErr)
		}
		return 0, false, errors.New("测速服务器未返回有效数据")
	}

	speed := float64(n) / elapsed.Seconds() / (1024 * 1024)
	if readErr == nil {
		return speed, false, nil
	}
	if interrupted {
		// 单次采样超时或用户主动停止时，保留已接收字节数作为部分样本。
		return speed, true, nil
	}
	// 连接在采样窗口内意外中断时保留实际吞吐样本，但标记错误，不能作为达标结果。
	return speed, true, fmt.Errorf("测速数据读取中断: %w", readErr)
}

func formatDownloadSpeed(speed float64) string {
	if speed < 0.01 {
		return fmt.Sprintf("%.6f", speed)
	}
	if speed < 1 {
		return fmt.Sprintf("%.4f", speed)
	}
	return fmt.Sprintf("%.2f", speed)
}

func writeResults(results, badResults []speedTestResult) {
	countQualified = len(results)
	completedQualified = append(completedQualified[:0], results...)
	if len(results) == 0 && len(badResults) == 0 {
		println("没有可写入的测速结果")
		return
	}
	if len(results) == 0 && len(badResults) > 0 {
		printf("\n未发现下载速度达到 %s MB/s 的 IP，但存在低速或测速失败的 IP\n", formatDownloadSpeed(config.SpeedLimit))
	}
	if len(results) > 0 {
		outputCreated = handleQualifiedResults(results)
	}
	if len(badResults) > 0 {
		unqualifiedOutputCreated = handleUnqualifiedResults(badResults)
	}
}

func routeEvidenceCSVFields(result latencyTestResult) []string {
	status := strings.TrimSpace(result.routeTraceStatus)
	if status == "" {
		status = "未探测"
	}
	return []string{
		status,
		result.routeTraceError,
		strings.Join(result.routePathASNs, " > "),
		strings.Join(result.routeMatchedASNs, ","),
		strconv.FormatBool(result.routeTraceReached),
		strconv.Itoa(result.routeTraceHops),
	}
}

func handleQualifiedResults(results []speedTestResult) bool {
	file, err := os.Create(config.OutputFile)
	if err != nil {
		printf("创建文件失败: %v\n", err)
		return false
	}
	defer file.Close()
	if _, err := file.WriteString("\xEF\xBB\xBF"); err != nil {
		printf("写入 BOM 失败: %v\n", err)
		return false
	}

	writer := csv.NewWriter(file)
	routeHeaders := []string{"本机Traceroute状态", "Traceroute错误", "本地缓存识别ASN候选序列", "目标ASN本地前缀候选命中", "是否到达目标", "ICMP Time Exceeded 跳数"}
	if config.SpeedTestThreads > 0 {
		_ = writer.Write(append([]string{"IP地址", "端口", "TLS", "数据中心", "地区", "国家", "城市", "http延迟", "tcp延迟", "下载速度(MB/s)"}, routeHeaders...))
	} else {
		_ = writer.Write(append([]string{"IP地址", "端口", "TLS", "数据中心", "地区", "国家", "城市", "延迟(ms)"}, routeHeaders...))
	}

	tags := make([]string, len(results))
	tagCount := len(results)
	base := strings.TrimSuffix(filepath.Base(config.OutputFile), filepath.Ext(config.OutputFile))
	if _, suffix, ok := strings.Cut(base, "_"); ok {
		base = suffix
	}
	jobs := make(chan int)
	workers := min(4, tagCount)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				r := results[index].latencyTestResult
				// Enrichment ran before writing. Read only cached metadata here so
				// IPs excluded by the 100/20 selection policy do not trigger extra
				// per-address API calls while exporting the CSV.
				tags[index] = getCachedIPTag(r.ip, r.country, base)
			}
		}()
	}
	for index := 0; index < tagCount; index++ {
		jobs <- index
	}
	close(jobs)
	wg.Wait()

	println("\n正在写入测速结果...")
	for i, result := range results {
		r := result.latencyTestResult
		country := r.country
		if i < tagCount && tags[i] != "" {
			country = tags[i]
		}
		var row []string
		if config.SpeedTestThreads > 0 {
			row = []string{r.ip, strconv.Itoa(r.port), strconv.FormatBool(r.tls), r.dataCenter, r.region, country, r.city, formatDuration(r.latency), formatDuration(r.tcpDuration), formatDownloadSpeed(result.downloadSpeed)}
		} else {
			row = []string{r.ip, strconv.Itoa(r.port), strconv.FormatBool(r.tls), r.dataCenter, r.region, country, r.city, formatDuration(r.latency)}
		}
		row = append(row, routeEvidenceCSVFields(r)...)
		if err := writer.Write(row); err != nil {
			printf("写入 CSV 失败: %v\n", err)
			return false
		}
		if i < config.RequestNum && config.SpeedTestThreads > 0 {
			printf("%-15s:%-5d#%-2s-%s MB/s 平均延迟 %-3d ms\n", r.ip, r.port, r.country, formatDownloadSpeed(result.downloadSpeed), r.tcpDuration.Milliseconds())
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		printf("刷新 CSV 失败: %v\n", err)
		return false
	}
	printf("\n\033[32m> 优质 IP 写入 %s，耗时 %d 秒\033[0m\n", config.OutputFile, int(time.Since(startTime).Seconds()))
	return true
}

func handleUnqualifiedResults(results []speedTestResult) bool {
	fileName := dataPath("result_Unqualified.csv")
	file, err := os.Create(fileName)
	if err != nil {
		printf("创建文件失败: %v\n", err)
		return false
	}
	defer file.Close()
	if _, err := file.WriteString("\xEF\xBB\xBF"); err != nil {
		printf("写入 BOM 失败: %v\n", err)
		return false
	}

	writer := csv.NewWriter(file)
	routeHeaders := []string{"本机Traceroute状态", "Traceroute错误", "本地缓存识别ASN候选序列", "目标ASN本地前缀候选命中", "是否到达目标", "ICMP Time Exceeded 跳数"}
	if config.SpeedTestThreads > 0 {
		_ = writer.Write(append([]string{"IP地址", "端口", "TLS", "数据中心", "地区", "国家", "城市", "http延迟", "tcp延迟", "下载速度(MB/s)"}, routeHeaders...))
	} else {
		_ = writer.Write(append([]string{"IP地址", "端口", "TLS", "数据中心", "地区", "国家", "城市", "延迟(ms)"}, routeHeaders...))
	}
	for _, result := range results {
		r := result.latencyTestResult
		var row []string
		if config.SpeedTestThreads > 0 {
			row = []string{r.ip, strconv.Itoa(r.port), strconv.FormatBool(r.tls), r.dataCenter, r.region, r.country, r.city, formatDuration(r.latency), formatDuration(r.tcpDuration), formatDownloadSpeed(result.downloadSpeed)}
		} else {
			row = []string{r.ip, strconv.Itoa(r.port), strconv.FormatBool(r.tls), r.dataCenter, r.region, r.country, r.city, formatDuration(r.latency)}
		}
		row = append(row, routeEvidenceCSVFields(r)...)
		if err := writer.Write(row); err != nil {
			printf("写入 CSV 失败: %v\n", err)
			return false
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		printf("刷新 CSV 失败: %v\n", err)
		return false
	}
	printf("\033[31m> 低速或失败 IP 写入 %s，耗时 %d 秒\033[0m\n", fileName, int(time.Since(startTime).Seconds()))
	return true
}

const (
	ispNoSpeedEnrichmentLimit         = 100
	ispSparseQualifiedEnrichmentCount = 20
)

// selectISPEnrichmentTargets ranks API enrichment candidates deterministically:
// all qualified results first, then the lowest-TCP-latency remainder. A limit
// of zero means all unique IPs; a positive limit caps the number of IPs.
func selectISPEnrichmentTargets(qualifiedResults []speedTestResult, latencyResults []latencyTestResult, limit int) []string {
	if limit < 0 {
		return nil
	}
	qualified := append([]speedTestResult(nil), qualifiedResults...)
	sort.SliceStable(qualified, func(i, j int) bool {
		if qualified[i].downloadSpeed != qualified[j].downloadSpeed {
			return qualified[i].downloadSpeed > qualified[j].downloadSpeed
		}
		if qualified[i].latencyTestResult.tcpDuration != qualified[j].latencyTestResult.tcpDuration {
			return qualified[i].latencyTestResult.tcpDuration < qualified[j].latencyTestResult.tcpDuration
		}
		return qualified[i].ip < qualified[j].ip
	})
	latency := append([]latencyTestResult(nil), latencyResults...)
	sort.SliceStable(latency, func(i, j int) bool {
		if latency[i].tcpDuration != latency[j].tcpDuration {
			return latency[i].tcpDuration < latency[j].tcpDuration
		}
		return latency[i].ip < latency[j].ip
	})
	capacity := len(qualified) + len(latency)
	if limit > 0 && capacity > limit {
		capacity = limit
	}
	targets := make([]string, 0, capacity)
	seen := make(map[string]struct{}, capacity)
	add := func(ip string) {
		if ip == "" || (limit > 0 && len(targets) >= limit) {
			return
		}
		if _, exists := seen[ip]; exists {
			return
		}
		seen[ip] = struct{}{}
		targets = append(targets, ip)
	}
	for _, result := range qualified {
		add(result.ip)
	}
	for _, result := range latency {
		add(result.ip)
	}
	return targets
}

// chooseISPEnrichmentTargets avoids needless API calls while retaining useful
// coverage. Without download testing, query every alive IP for small scans and
// cap larger scans at the 100 lowest-latency unique IPs. With download testing,
// query all qualified IPs once there are at least 20; when fewer qualify, query
// all alive IPs so sparse speed-test results do not hide useful IP metadata.
func chooseISPEnrichmentTargets(speedTestEnabled bool, qualifiedResults []speedTestResult, aliveResults []latencyTestResult) []string {
	if speedTestEnabled {
		qualified := selectISPEnrichmentTargets(qualifiedResults, nil, 0)
		if len(qualified) >= ispSparseQualifiedEnrichmentCount {
			return qualified
		}
		return selectISPEnrichmentTargets(nil, aliveResults, 0)
	}
	return selectISPEnrichmentTargets(nil, aliveResults, ispNoSpeedEnrichmentLimit)
}

const ispEnrichmentTimeout = 12 * time.Second

// enrichTopISPInfo only queries addresses selected by chooseISPEnrichmentTargets.
// IP metadata is optional and must not stall the scan pipeline for the full
// multi-provider fallback budget when a mobile network cannot reach an API.
func enrichTopISPInfo(ctx context.Context) {
	if len(totalResultChan) == 0 || ctx.Err() != nil {
		return
	}
	speedTestEnabled := config.SpeedTestThreads > 0
	targets := chooseISPEnrichmentTargets(speedTestEnabled, completedQualified, totalResultChan)
	if len(targets) == 0 {
		return
	}
	// Mark every selected address before attempting network calls. Failed lookups
	// must not be reissued by getIPTag while CSV rows are being written.
	for _, ip := range targets {
		ispInfoAttempted.Store(ip, struct{}{})
	}

	strategy := "未测速：最多查询 100 个低延迟可用 IP"
	if speedTestEnabled {
		if len(selectISPEnrichmentTargets(completedQualified, nil, 0)) < ispSparseQualifiedEnrichmentCount {
			strategy = "测速达标不足 20 个：查询全部可用 IP"
		} else {
			strategy = "测速达标达到 20 个：查询全部达标 IP"
		}
	} else if len(selectISPEnrichmentTargets(nil, totalResultChan, 0)) < ispNoSpeedEnrichmentLimit {
		strategy = "未测速：可用 IP 少于 100 个，全部查询"
	}
	concurrency := config.IPInfoConcurrency
	if concurrency <= 0 {
		concurrency = DefaultIPInfoConcurrency
	}
	concurrency = min(MaxIPInfoConcurrency, concurrency)
	printf("正在查询 %d 个候选 IP 的运营商信息（%s；IP 情报查询并发上限 %d；免费接口默认启用，API Key 可补充 VPN、代理等分类）\n", len(targets), strategy, concurrency)
	var queried atomic.Int32
	var progressMu sync.Mutex
	total := len(targets)
	reportProgress := func(message string) {
		done := int(queried.Load())
		emitProgress(Progress{Phase: "isp", Done: done, Total: total, Alive: countAlive, Qualified: len(completedQualified), Message: message})
	}
	reportProgress("正在连接运营商信息服务")
	keys := task.ISPAPIKeys{
		IPAPI: config.IPInfoAPIKey, ProxyCheck: config.IPInfoAPIKeyProxyCheck,
		IPLocate: config.IPInfoAPIKeyIPLocate, IPData: config.IPInfoAPIKeyIPData,
	}

	// ipapi.is supports keyed bulk POST requests of up to 100 IPs. Always
	// prefer this endpoint whenever its key is configured, even when other
	// provider keys are also present. This avoids turning a fast bulk lookup
	// into hundreds of individual requests just to make progress look smoother.
	if strings.TrimSpace(keys.IPAPI) != "" {
		batchInfo := make(map[string]*task.ISPInfo, len(targets))
		var batchErr error
		chunks := make([][]string, 0, (len(targets)+99)/100)
		for start := 0; start < len(targets); start += 100 {
			end := min(start+100, len(targets))
			chunks = append(chunks, targets[start:end])
		}
		type batchLookupResult struct {
			index int
			info  map[string]*task.ISPInfo
			err   error
		}
		batchJobs := make(chan int)
		batchResults := make(chan batchLookupResult, len(chunks))
		batchWorkers := min(concurrency, len(chunks))
		var batchWG sync.WaitGroup
		for range batchWorkers {
			batchWG.Add(1)
			go func() {
				defer batchWG.Done()
				for index := range batchJobs {
					info, err := task.GetIPAPIIsBatchContext(ctx, chunks[index], keys.IPAPI)
					batchResults <- batchLookupResult{index: index, info: info, err: err}
				}
			}()
		}
		go func() {
			defer close(batchJobs)
			for index := range chunks {
				select {
				case batchJobs <- index:
				case <-ctx.Done():
					return
				}
			}
		}()
		go func() {
			batchWG.Wait()
			close(batchResults)
		}()
		completedBatches := 0
		for result := range batchResults {
			completedBatches++
			for ip, info := range result.info {
				if info != nil {
					ispInfoCache.Store(ip, info)
					batchInfo[ip] = info
				}
			}
			if result.err != nil {
				batchErr = errors.Join(batchErr, fmt.Errorf("第 %d/%d 批：%w", result.index+1, len(chunks), result.err))
			}
			queried.Store(int32(len(batchInfo)))
			reportProgress(fmt.Sprintf("批量查询已完成 %d/%d 批，返回 %d/%d 个节点", completedBatches, len(chunks), len(batchInfo), total))
		}
		if batchErr != nil {
			if len(batchInfo) == 0 {
				printf("ipapi.is 批量查询失败（0/%d），其余候选改用其他渠道：%v\n", len(targets), batchErr)
			} else {
				printf("ipapi.is 批量查询部分成功（%d/%d），保留成功结果，其余候选改用其他渠道：%v\n", len(batchInfo), len(targets), batchErr)
			}
		}
		missing := make([]string, 0, len(targets)-len(batchInfo))
		for _, ip := range targets {
			if _, ok := batchInfo[ip]; !ok {
				missing = append(missing, ip)
			}
		}
		if len(missing) == 0 {
			reportProgress(fmt.Sprintf("运营商信息查询完成 %d/%d", total, total))
			return
		}
		// The keyed bulk endpoint has already been tried for these IPs. Do not
		// repeat it with one request per address; only use other configured/free
		// providers for missing records.
		keys.IPAPI = ""
		printf("ipapi.is 批量响应缺少 %d 个 IP，改用其他渠道补查\n", len(missing))
		targets = missing
	}

	jobs := make(chan string)
	workers := min(concurrency, len(targets))
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if _, ok := ispInfoCache.Load(ip); !ok {
					lookupCtx, cancel := context.WithTimeout(ctx, ispEnrichmentTimeout)
					info, err := task.GetISPInfoContext(lookupCtx, ip, keys)
					cancel()
					if err != nil {
						printf("查询 IP 信息失败 %s（非连通性失败）: %v\n", ip, err)
					} else if info != nil {
						ispInfoCache.Store(ip, info)
					}
				}
				progressMu.Lock()
				done := int(queried.Add(1))
				reportProgress(fmt.Sprintf("正在查询运营商信息 %d/%d", done, total))
				progressMu.Unlock()
			}
		}()
	}
	for _, ip := range targets {
		if ctx.Err() != nil {
			break
		}
		jobs <- ip
	}
	close(jobs)
	wg.Wait()
	reportProgress(fmt.Sprintf("运营商信息查询完成 %d/%d", int(queried.Load()), total))
}

func getCachedIPTag(ip, dataCenterCountry, tag string) string {
	cached, ok := ispInfoCache.Load(ip)
	if !ok {
		return ""
	}
	info, _ := cached.(*task.ISPInfo)
	return formatIPTag(info, dataCenterCountry, tag)
}

func getIPTag(ip, dataCenterCountry, tag string) string {
	var info *task.ISPInfo
	if cached, ok := ispInfoCache.Load(ip); ok {
		info, _ = cached.(*task.ISPInfo)
	}
	if info == nil {
		if _, attempted := ispInfoAttempted.Load(ip); attempted {
			return ""
		}
		if _, loaded := ispInfoAttempted.LoadOrStore(ip, struct{}{}); loaded {
			return ""
		}
		var err error
		parent := runCtx
		if parent == nil {
			parent = context.Background()
		}
		lookupCtx, cancel := context.WithTimeout(parent, ispEnrichmentTimeout)
		info, err = task.GetISPInfoContext(lookupCtx, ip, task.ISPAPIKeys{
			IPAPI: config.IPInfoAPIKey, ProxyCheck: config.IPInfoAPIKeyProxyCheck,
			IPLocate: config.IPInfoAPIKeyIPLocate, IPData: config.IPInfoAPIKeyIPData,
		})
		cancel()
		if err != nil {
			printf("查询 IP 信息失败 %s（非连通性失败）: %v\n", ip, err)
			return ""
		}
		if info != nil {
			ispInfoCache.Store(ip, info)
		}
	}
	return formatIPTag(info, dataCenterCountry, tag)
}

func formatIPTag(info *task.ISPInfo, dataCenterCountry, tag string) string {
	if info == nil {
		return ""
	}
	ipCountry := info.CountryCode
	ipLocation := info.CountryCode
	if ipLocation == "" {
		ipLocation = info.Country
	}
	if ipLocation == "" {
		ipLocation = dataCenterCountry
	}
	cnProxy := ""
	if dataCenterCountry != "" && ipCountry != "" && ipCountry != dataCenterCountry {
		ipLocation = ipCountry + "-" + dataCenterCountry
		if ipCountry == "CN" {
			cnProxy = "中转"
		}
	}
	if info.Details == "" && ipLocation == "" && info.Org == "" && info.ASN == "" {
		return ""
	}
	uniIPStatus := "未知"
	if info.NativeKnown {
		uniIPStatus = "Bro"
		if info.IsNative {
			uniIPStatus = "Uni"
		}
	}
	asn := strings.TrimPrefix(info.ASN, "AS")
	return fmt.Sprintf("%s-%s%s%s-%s-%s丨%s", ipLocation, uniIPStatus, info.Details, cnProxy, task.AbbreviateISPOrg(info.Org), asn, tag)
}
