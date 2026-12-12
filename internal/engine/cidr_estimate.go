package engine

import (
	"bufio"
	"math/big"
	"net/netip"
	"os"
	"sort"
	"strings"
)

type cidrAddressInterval struct {
	start *big.Int
	end   *big.Int
}

type CIDRAddressSpaceEstimate struct {
	IPv4        *big.Int
	IPv6        *big.Int
	PrefixCount int
}

// estimateCIDRAddressSpace counts the union of addresses described by a CIDR
// file. Overlapping and adjacent prefixes are merged, so the result does not
// double-count addresses. It reports address-space size, not the number of IPs
// that will be sampled by the scanner.
func estimateCIDRAddressSpace(fileName string) (CIDRAddressSpaceEstimate, error) {
	file, err := os.Open(fileName)
	if err != nil {
		return CIDRAddressSpaceEstimate{}, err
	}
	defer file.Close()

	var v4, v6 []cidrAddressInterval
	estimate := CIDRAddressSpaceEstimate{IPv4: new(big.Int), IPv6: new(big.Int)}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line, _, _ = strings.Cut(line, "#"); strings.TrimSpace(line) == "" {
			continue
		}
		prefix, parseErr := netip.ParsePrefix(strings.TrimSpace(line))
		if parseErr != nil {
			continue
		}
		prefix = prefix.Masked()
		addr := prefix.Addr()
		start := new(big.Int).SetBytes(addr.AsSlice())
		hostBits := addr.BitLen() - prefix.Bits()
		size := new(big.Int).Lsh(big.NewInt(1), uint(hostBits))
		end := new(big.Int).Sub(new(big.Int).Add(new(big.Int).Set(start), size), big.NewInt(1))
		interval := cidrAddressInterval{start: start, end: end}
		if addr.Is4() {
			v4 = append(v4, interval)
		} else {
			v6 = append(v6, interval)
		}
		estimate.PrefixCount++
	}
	if err := scanner.Err(); err != nil {
		return CIDRAddressSpaceEstimate{}, err
	}
	if estimate.PrefixCount == 0 {
		return CIDRAddressSpaceEstimate{}, os.ErrNotExist
	}
	estimate.IPv4 = sumCIDRIntervalUnion(v4)
	estimate.IPv6 = sumCIDRIntervalUnion(v6)
	return estimate, nil
}

func sumCIDRIntervalUnion(intervals []cidrAddressInterval) *big.Int {
	total := new(big.Int)
	if len(intervals) == 0 {
		return total
	}
	sort.Slice(intervals, func(i, j int) bool {
		return intervals[i].start.Cmp(intervals[j].start) < 0
	})
	currentStart := new(big.Int).Set(intervals[0].start)
	currentEnd := new(big.Int).Set(intervals[0].end)
	for _, interval := range intervals[1:] {
		nextAllowed := new(big.Int).Add(new(big.Int).Set(currentEnd), big.NewInt(1))
		if interval.start.Cmp(nextAllowed) <= 0 {
			if interval.end.Cmp(currentEnd) > 0 {
				currentEnd.Set(interval.end)
			}
			continue
		}
		total.Add(total, intervalSize(currentStart, currentEnd))
		currentStart.Set(interval.start)
		currentEnd.Set(interval.end)
	}
	total.Add(total, intervalSize(currentStart, currentEnd))
	return total
}

func intervalSize(start, end *big.Int) *big.Int {
	return new(big.Int).Add(new(big.Int).Sub(new(big.Int).Set(end), start), big.NewInt(1))
}

func formatAddressCount(value *big.Int) string {
	if value == nil {
		return "0"
	}
	raw := value.String()
	if len(raw) <= 3 {
		return raw
	}
	first := len(raw) % 3
	if first == 0 {
		first = 3
	}
	var builder strings.Builder
	builder.Grow(len(raw) + len(raw)/3)
	builder.WriteString(raw[:first])
	for index := first; index < len(raw); index += 3 {
		builder.WriteByte(',')
		builder.WriteString(raw[index : index+3])
	}
	return builder.String()
}
