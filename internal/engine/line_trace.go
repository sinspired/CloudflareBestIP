package engine

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sinspired/CloudflareBestIP/internal/cloudflareip"
	"github.com/sinspired/CloudflareBestIP/internal/routeinfo"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// LineTraceOptions controls a bounded Go-native UDP TTL / ICMP route probe.
type LineTraceOptions struct {
	MaxHops       int           `json:"maxHops"`
	ProbesPerHop  int           `json:"probesPerHop"`
	ProbeTimeout  time.Duration `json:"probeTimeout"`
	MaxConcurrent int           `json:"maxConcurrent"`
}

// LineTraceHop is one observed hop. ASN is populated only when a locally
// cached, unambiguous BGP prefix identifies the address.
type LineTraceHop struct {
	TTL       int     `json:"ttl"`
	IP        string  `json:"ip,omitempty"`
	ASN       string  `json:"asn,omitempty"`
	Org       string  `json:"org,omitempty"`
	RTTMillis float64 `json:"rttMillis,omitempty"`
	TimedOut  bool    `json:"timedOut"`
}

type LineTraceResult struct {
	Target            LineTestTargetInfo `json:"target"`
	ASNPrefixesLoaded int                `json:"asnPrefixesLoaded"`
	ASNUnknownHops    int                `json:"asnUnknownHops"`
	StartedAt         time.Time          `json:"startedAt"`
	FinishedAt        time.Time          `json:"finishedAt"`
	DurationMS        int64              `json:"durationMs"`
	Hops              []LineTraceHop     `json:"hops"`
	Reached           bool               `json:"reached"`
	Complete          bool               `json:"complete"`
	Status            string             `json:"status"`
	Error             string             `json:"error,omitempty"`
	ProviderClaim     []string           `json:"providerClaim,omitempty"`
}

// BuildLineTestTargetCatalog combines pinned targets with the latest valid
// vpslog cache/download. Metadata-only rows remain in the catalog.
func BuildLineTestTargetCatalog(ctx context.Context) ([]LineTestTargetInfo, error) {
	loaded, err := loadVPSLogLookingGlassTargets(ctx)
	all := make([]lineTestTarget, 0, len(lineTestTargets)+len(loaded.Targets))
	all = append(all, lineTestTargets...)
	if err != nil {
		// The remote catalog is supplemental. Keep the pinned targets usable
		// when the first-run network request fails and no cache exists.
		printf("刷新 vpslog 线路目标失败，暂时使用内置目标: %v\n", err)
	} else {
		all = append(all, loaded.Targets...)
	}
	seen := make(map[string]struct{}, len(all))
	out := make([]LineTestTargetInfo, 0, len(all))
	for _, target := range all {
		if _, ok := seen[target.ID]; ok {
			continue
		}
		seen[target.ID] = struct{}{}
		out = append(out, LineTestTargetInfo{ID: target.ID, Name: target.Name, IP: target.IP, Provider: target.Provider, Tags: append([]string(nil), target.Tags...), Location: target.Location, Datacenter: target.Datacenter, LookingGlass: target.LookingGlass, Source: target.Source, CanTrace: net.ParseIP(target.IP) != nil})
	}
	return out, nil
}

// LineTestTargetInfo is the serializable target catalog entry exposed to Wails.
type LineTestTargetInfo struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	IP           string   `json:"ip,omitempty"`
	Provider     string   `json:"provider"`
	Tags         []string `json:"tags,omitempty"`
	Location     string   `json:"location,omitempty"`
	Datacenter   string   `json:"datacenter,omitempty"`
	LookingGlass string   `json:"lookingGlass,omitempty"`
	Source       string   `json:"source,omitempty"`
	CanTrace     bool     `json:"canTrace"`
}

// RunLineTraces runs selected targets with a strict worker limit. Go-native UDP/ICMP
// sockets are closed when the context is cancelled; no OS command is launched.
func RunLineTraces(ctx context.Context, ids []string, opts LineTraceOptions) ([]LineTraceResult, error) {
	return RunLineTracesWithDataDir(ctx, ids, opts, config.DataDir)
}

// RunLineTracesWithDataDir loads an independent immutable ASN prefix index from
// the scanner cache. It does not depend on a previous scan having populated globals.
func RunLineTracesWithDataDir(ctx context.Context, ids []string, opts LineTraceOptions, dataDir string) ([]LineTraceResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	catalog, err := BuildLineTestTargetCatalog(ctx)
	if err != nil {
		return nil, fmt.Errorf("加载线路测试目标失败: %w", err)
	}
	targets := make([]lineTestTarget, 0, len(catalog))
	for _, item := range catalog {
		targets = append(targets, lineTestTarget{ID: item.ID, Name: item.Name, IP: item.IP, Provider: item.Provider, Tags: item.Tags, Location: item.Location, Datacenter: item.Datacenter, LookingGlass: item.LookingGlass, Source: item.Source})
	}
	jobs, err := buildLineTestJobsFromTargets(targets, ids)
	if err != nil {
		return nil, err
	}
	if opts.MaxHops <= 0 {
		opts.MaxHops = 30
	}
	if opts.MaxHops > 64 {
		opts.MaxHops = 64
	}
	opts.ProbesPerHop = normalizedProbesPerHop(opts.ProbesPerHop)
	if opts.ProbeTimeout <= 0 {
		opts.ProbeTimeout = 2 * time.Second
	}
	if opts.ProbeTimeout > 10*time.Second {
		opts.ProbeTimeout = 10 * time.Second
	}
	if opts.MaxConcurrent <= 0 {
		opts.MaxConcurrent = 2
	}
	if opts.MaxConcurrent > 8 {
		opts.MaxConcurrent = 8
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Make the premium transit ownership evidence available on a first run too;
	// this refreshes the same registered CIDR cache files used by CDN scanning.
	ensureASNPrefixCaches(premiumRouteASNCacheLibraries(), dataDir)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	asnIndex, asnPrefixCount := loadLineTraceASNPrefixIndex(dataDir)
	results := make([]LineTraceResult, len(jobs))
	sem := make(chan struct{}, opts.MaxConcurrent)
	var wg sync.WaitGroup
	for i, job := range jobs {
		if err := ctx.Err(); err != nil {
			break
		}
		wg.Add(1)
		go func(i int, target lineTestTarget) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results[i] = LineTraceResult{Target: LineTestTargetInfo{ID: target.ID, Name: target.Name, IP: target.IP, Provider: target.Provider, CanTrace: net.ParseIP(target.IP) != nil}, Status: "cancelled", Error: ctx.Err().Error()}
				return
			}
			defer func() { <-sem }()
			results[i] = traceOneTarget(ctx, target, opts, asnIndex, asnPrefixCount)
		}(i, job.Target)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return results, ctx.Err()
	}
	return results, nil
}

func traceOneTarget(parent context.Context, target lineTestTarget, opts LineTraceOptions, asnIndex map[netip.Prefix]candidateASNInfo, asnPrefixCount int) LineTraceResult {
	started := time.Now()
	result := LineTraceResult{Target: LineTestTargetInfo{ID: target.ID, Name: target.Name, IP: target.IP, Provider: target.Provider, Tags: append([]string(nil), target.Tags...), Location: target.Location, Datacenter: target.Datacenter, LookingGlass: target.LookingGlass, Source: target.Source, CanTrace: net.ParseIP(target.IP) != nil}, StartedAt: started, Status: "incomplete", ProviderClaim: append([]string(nil), target.Tags...), ASNPrefixesLoaded: asnPrefixCount}
	targetAddr, err := netip.ParseAddr(strings.TrimSpace(target.IP))
	if err == nil {
		targetAddr = targetAddr.Unmap()
	}
	if err != nil || !targetAddr.IsValid() {
		result.Status = "error"
		result.Error = fmt.Sprintf("无效线路测试 IP: %s", target.IP)
		result.FinishedAt = time.Now()
		result.DurationMS = result.FinishedAt.Sub(started).Milliseconds()
		return result
	}
	probeCount := normalizedProbesPerHop(opts.ProbesPerHop)
	perHopBudget := opts.ProbeTimeout + time.Duration(probeCount-1)*goTraceProbeInterval + 150*time.Millisecond
	ctx, cancel := context.WithTimeout(parent, time.Duration(opts.MaxHops)*perHopBudget+5*time.Second)
	defer cancel()

	var hops []LineTraceHop
	var reached bool
	if targetAddr.Is4() {
		hops, reached, err = traceUDPIPv4(ctx, targetAddr, opts)
	} else {
		hops, reached, err = traceUDPIPv6(ctx, targetAddr, opts)
	}
	result.Hops = hops
	result.Reached = reached
	for i := range result.Hops {
		if result.Hops[i].IP == "" {
			continue
		}
		if info, ok := matchLineTraceASNPrefix(result.Hops[i].IP, asnIndex); ok {
			result.Hops[i].ASN = info.ASN
			result.Hops[i].Org = info.Org
		} else {
			result.ASNUnknownHops++
		}
	}
	result.Complete = reached
	result.Status, result.Error = classifyLineTraceResult(ctx.Err(), parent.Err(), err, reached, result.Hops)
	result.FinishedAt = time.Now()
	result.DurationMS = result.FinishedAt.Sub(started).Milliseconds()
	return result
}

const (
	goTraceFirstPort     = 33434
	goTraceMaxPacket     = 2048
	goTraceProbeInterval = 50 * time.Millisecond
)

func normalizedProbesPerHop(value int) int {
	if value <= 0 {
		return 3
	}
	if value > 10 {
		return 10
	}
	return value
}

func classifyLineTraceResult(ctxErr, parentErr, traceErr error, reached bool, hops []LineTraceHop) (string, string) {
	switch {
	case errors.Is(ctxErr, context.Canceled), errors.Is(parentErr, context.Canceled):
		return "cancelled", "线路测试已取消"
	case errors.Is(ctxErr, context.DeadlineExceeded), errors.Is(parentErr, context.DeadlineExceeded):
		return "timeout", "线路测试超时"
	case traceErr != nil:
		return "error", traceErr.Error()
	case reached:
		return "reached", ""
	}
	for _, hop := range hops {
		if strings.TrimSpace(hop.IP) != "" {
			return "incomplete", ""
		}
	}
	// traceUDPHops stores empty TimedOut placeholders for every silent TTL.
	// They are not observed hops and must not turn a fully silent trace into
	// an "incomplete path" result.
	return "no_route", "Go 原生 UDP/ICMP 探测未收到可解析的逐跳响应"
}

func traceUDPIPv4(ctx context.Context, target netip.Addr, opts LineTraceOptions) ([]LineTraceHop, bool, error) {
	icmpConn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, false, fmt.Errorf("打开 IPv4 ICMP 原始套接字失败（可能需要管理员/root 或 CAP_NET_RAW 权限）: %w", err)
	}
	defer icmpConn.Close()
	udpConn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, false, fmt.Errorf("创建 Go UDP 探测套接字失败: %w", err)
	}
	defer udpConn.Close()
	packetConn := ipv4.NewPacketConn(udpConn)
	localPort := udpConn.LocalAddr().(*net.UDPAddr).Port
	probeCount := normalizedProbesPerHop(opts.ProbesPerHop)
	destination := &net.UDPAddr{IP: net.IP(target.AsSlice()), Port: goTraceFirstPort}
	return traceUDPHops(ctx, opts, func(ttl, probeIndex int) error {
		if err := packetConn.SetTTL(ttl); err != nil {
			return fmt.Errorf("设置 IPv4 TTL=%d 失败: %w", ttl, err)
		}
		destination.Port = goTraceFirstPort + (ttl-1)*probeCount + probeIndex
		_, err := udpConn.WriteToUDP([]byte("CloudflareBestIP-GoRouteTrace"), destination)
		return err
	}, func(ttl int, remotePorts []int, started, deadline time.Time) ([]LineTraceHop, bool, error) {
		return readIPv4RouteReplies(ctx, icmpConn, target, localPort, remotePorts, ttl, started, deadline)
	})
}

func traceUDPIPv6(ctx context.Context, target netip.Addr, opts LineTraceOptions) ([]LineTraceHop, bool, error) {
	icmpConn, err := net.ListenPacket("ip6:ipv6-icmp", "::")
	if err != nil {
		return nil, false, fmt.Errorf("打开 IPv6 ICMP 原始套接字失败（可能需要管理员/root 或 CAP_NET_RAW 权限）: %w", err)
	}
	defer icmpConn.Close()
	udpConn, err := net.ListenUDP("udp6", nil)
	if err != nil {
		return nil, false, fmt.Errorf("创建 Go UDPv6 探测套接字失败: %w", err)
	}
	defer udpConn.Close()
	packetConn := ipv6.NewPacketConn(udpConn)
	localPort := udpConn.LocalAddr().(*net.UDPAddr).Port
	probeCount := normalizedProbesPerHop(opts.ProbesPerHop)
	destination := &net.UDPAddr{IP: net.IP(target.AsSlice()), Port: goTraceFirstPort}
	return traceUDPHops(ctx, opts, func(ttl, probeIndex int) error {
		if err := packetConn.SetHopLimit(ttl); err != nil {
			return fmt.Errorf("设置 IPv6 HopLimit=%d 失败: %w", ttl, err)
		}
		destination.Port = goTraceFirstPort + (ttl-1)*probeCount + probeIndex
		_, err := udpConn.WriteToUDP([]byte("CloudflareBestIP-GoRouteTrace"), destination)
		return err
	}, func(ttl int, remotePorts []int, started, deadline time.Time) ([]LineTraceHop, bool, error) {
		return readIPv6RouteReplies(ctx, icmpConn, target, localPort, remotePorts, ttl, started, deadline)
	})
}

type routeProbeSender func(ttl, probeIndex int) error
type routeProbeReceiver func(ttl int, remotePorts []int, started, deadline time.Time) ([]LineTraceHop, bool, error)

func traceUDPHops(ctx context.Context, opts LineTraceOptions, send routeProbeSender, receive routeProbeReceiver) ([]LineTraceHop, bool, error) {
	hops := make([]LineTraceHop, 0, opts.MaxHops)
	probeCount := normalizedProbesPerHop(opts.ProbesPerHop)
	for ttl := 1; ttl <= opts.MaxHops; ttl++ {
		if err := ctx.Err(); err != nil {
			return hops, false, err
		}
		started := time.Now()
		remotePorts := make([]int, 0, probeCount)
		var sendErrors []string
		for probeIndex := 0; probeIndex < probeCount; probeIndex++ {
			if err := send(ttl, probeIndex); err != nil {
				sendErrors = append(sendErrors, err.Error())
				continue
			}
			remotePorts = append(remotePorts, goTraceFirstPort+(ttl-1)*probeCount+probeIndex)
			if probeIndex+1 < probeCount {
				timer := time.NewTimer(goTraceProbeInterval)
				select {
				case <-ctx.Done():
					timer.Stop()
					return hops, false, ctx.Err()
				case <-timer.C:
				}
			}
		}
		if len(remotePorts) == 0 {
			return hops, false, fmt.Errorf("发送 TTL=%d 的全部 Go UDP 探测包失败: %s", ttl, strings.Join(sendErrors, "; "))
		}
		deadline := time.Now().Add(opts.ProbeTimeout)
		observed, reached, err := receive(ttl, remotePorts, started, deadline)
		if err != nil {
			return hops, false, err
		}
		if len(observed) == 0 {
			hops = append(hops, LineTraceHop{TTL: ttl, TimedOut: true})
		} else {
			for i := range observed {
				observed[i].TTL = ttl
				if observed[i].RTTMillis <= 0 {
					observed[i].RTTMillis = float64(time.Since(started).Microseconds()) / 1000
				}
				hops = append(hops, observed[i])
			}
		}
		if reached {
			return hops, true, nil
		}
	}
	return hops, false, nil
}

func readIPv4RouteReplies(ctx context.Context, conn net.PacketConn, target netip.Addr, localPort int, remotePorts []int, ttl int, started, deadline time.Time) ([]LineTraceHop, bool, error) {
	allowedPorts := make(map[int]struct{}, len(remotePorts))
	for _, port := range remotePorts {
		allowedPorts[port] = struct{}{}
	}
	seenPorts := make(map[int]struct{}, len(remotePorts))
	seenHops := make(map[string]struct{}, len(remotePorts))
	hops := make([]LineTraceHop, 0, len(remotePorts))
	buffer := make([]byte, goTraceMaxPacket)
	for time.Now().Before(deadline) && len(seenPorts) < len(allowedPorts) {
		if err := ctx.Err(); err != nil {
			return hops, false, err
		}
		readDeadline := time.Now().Add(100 * time.Millisecond)
		if deadline.Before(readDeadline) {
			readDeadline = deadline
		}
		_ = conn.SetReadDeadline(readDeadline)
		n, peer, err := conn.ReadFrom(buffer)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			return hops, false, fmt.Errorf("读取 IPv4 ICMP 响应失败: %w", err)
		}
		message, err := icmp.ParseMessage(1, buffer[:n])
		if err != nil {
			continue
		}
		var quote []byte
		switch body := message.Body.(type) {
		case *icmp.TimeExceeded:
			quote = body.Data
		case *icmp.DstUnreach:
			quote = body.Data
		default:
			continue
		}
		remotePort, ok := quotedIPv4UDPRemotePort(quote, target, localPort)
		if !ok {
			continue
		}
		if _, ok := allowedPorts[remotePort]; !ok {
			continue
		}
		hopIP := routePeerIP(peer)
		if hopIP == "" {
			continue
		}
		seenPorts[remotePort] = struct{}{}
		reached := false
		if addr, parseErr := netip.ParseAddr(hopIP); parseErr == nil {
			reached = addr.Unmap() == target.Unmap()
		}
		if _, duplicate := seenHops[hopIP]; !duplicate {
			seenHops[hopIP] = struct{}{}
			hops = append(hops, LineTraceHop{TTL: ttl, IP: hopIP, RTTMillis: float64(time.Since(started).Microseconds()) / 1000})
		}
		if reached {
			return hops, true, nil
		}
	}
	return hops, false, nil
}

func readIPv6RouteReplies(ctx context.Context, conn net.PacketConn, target netip.Addr, localPort int, remotePorts []int, ttl int, started, deadline time.Time) ([]LineTraceHop, bool, error) {
	allowedPorts := make(map[int]struct{}, len(remotePorts))
	for _, port := range remotePorts {
		allowedPorts[port] = struct{}{}
	}
	seenPorts := make(map[int]struct{}, len(remotePorts))
	seenHops := make(map[string]struct{}, len(remotePorts))
	hops := make([]LineTraceHop, 0, len(remotePorts))
	buffer := make([]byte, goTraceMaxPacket)
	for time.Now().Before(deadline) && len(seenPorts) < len(allowedPorts) {
		if err := ctx.Err(); err != nil {
			return hops, false, err
		}
		readDeadline := time.Now().Add(100 * time.Millisecond)
		if deadline.Before(readDeadline) {
			readDeadline = deadline
		}
		_ = conn.SetReadDeadline(readDeadline)
		n, peer, err := conn.ReadFrom(buffer)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			return hops, false, fmt.Errorf("读取 IPv6 ICMP 响应失败: %w", err)
		}
		message, err := icmp.ParseMessage(58, buffer[:n])
		if err != nil {
			continue
		}
		var quote []byte
		switch message.Type {
		case ipv6.ICMPTypeTimeExceeded, ipv6.ICMPTypeDestinationUnreachable:
			if body, ok := message.Body.(*icmp.TimeExceeded); ok {
				quote = body.Data
			} else if body, ok := message.Body.(*icmp.DstUnreach); ok {
				quote = body.Data
			}
		default:
			continue
		}
		remotePort, ok := quotedIPv6UDPRemotePort(quote, target, localPort)
		if !ok {
			continue
		}
		if _, ok := allowedPorts[remotePort]; !ok {
			continue
		}
		hopIP := routePeerIP(peer)
		if hopIP == "" {
			continue
		}
		seenPorts[remotePort] = struct{}{}
		reached := false
		if addr, parseErr := netip.ParseAddr(hopIP); parseErr == nil {
			reached = addr.Unmap() == target.Unmap()
		}
		if _, duplicate := seenHops[hopIP]; !duplicate {
			seenHops[hopIP] = struct{}{}
			hops = append(hops, LineTraceHop{TTL: ttl, IP: hopIP, RTTMillis: float64(time.Since(started).Microseconds()) / 1000})
		}
		if reached {
			return hops, true, nil
		}
	}
	return hops, false, nil
}

func quotedIPv4UDPRemotePort(quote []byte, target netip.Addr, localPort int) (int, bool) {
	header, err := ipv4.ParseHeader(quote)
	if err != nil || header.Protocol != 17 || header.Len < 20 || len(quote) < header.Len+8 {
		return 0, false
	}
	destination, err := netip.ParseAddr(header.Dst.String())
	if err != nil || destination.Unmap() != target.Unmap() {
		return 0, false
	}
	if int(binary.BigEndian.Uint16(quote[header.Len:header.Len+2])) != localPort {
		return 0, false
	}
	return int(binary.BigEndian.Uint16(quote[header.Len+2 : header.Len+4])), true
}

func quotedIPv4UDPMatches(quote []byte, target netip.Addr, localPort, remotePort int) bool {
	got, ok := quotedIPv4UDPRemotePort(quote, target, localPort)
	return ok && got == remotePort
}

func quotedIPv6UDPRemotePort(quote []byte, target netip.Addr, localPort int) (int, bool) {
	// The probe uses a plain IPv6+UDP packet without extension headers, so the
	// quoted UDP header starts at byte 40. Packets with extension headers are
	// intentionally ignored instead of being loosely attributed to this probe.
	if len(quote) < 48 || quote[0]>>4 != 6 || quote[6] != 17 {
		return 0, false
	}
	var destinationBytes [16]byte
	copy(destinationBytes[:], quote[24:40])
	destination := netip.AddrFrom16(destinationBytes)
	if destination != target {
		return 0, false
	}
	if int(binary.BigEndian.Uint16(quote[40:42])) != localPort {
		return 0, false
	}
	return int(binary.BigEndian.Uint16(quote[42:44])), true
}

func quotedIPv6UDPMatches(quote []byte, target netip.Addr, localPort, remotePort int) bool {
	got, ok := quotedIPv6UDPRemotePort(quote, target, localPort)
	return ok && got == remotePort
}

func routePeerIP(peer net.Addr) string {
	if address, ok := peer.(*net.IPAddr); ok && address.IP != nil {
		return strings.TrimSpace(address.IP.String())
	}
	if peer == nil {
		return ""
	}
	address, err := netip.ParseAddr(strings.TrimSpace(peer.String()))
	if err == nil {
		return address.String()
	}
	return ""
}

const maxAutomaticCandidateRouteTraces = 12

// extractRouteASNEvidence returns unique ASN labels derived from the hop IPs
// actually observed by the local traceroute. These are longest-prefix origin-ASN
// hints for hop addresses, not a complete AS_PATH or a return-path guarantee.
func extractRouteASNEvidence(trace LineTraceResult, targetASNs []string) (pathASNs, matchedASNs []string) {
	targetSet := make(map[string]struct{}, len(targetASNs))
	for _, asn := range targetASNs {
		if normalized := strings.ToUpper(strings.TrimSpace(asn)); normalized != "" {
			targetSet[normalized] = struct{}{}
		}
	}
	pathSeen := make(map[string]struct{})
	matchedSeen := make(map[string]struct{})
	for _, hop := range trace.Hops {
		asn := strings.ToUpper(strings.TrimSpace(hop.ASN))
		if asn == "" {
			continue
		}
		if _, exists := pathSeen[asn]; !exists {
			pathSeen[asn] = struct{}{}
			pathASNs = append(pathASNs, asn)
		}
		if _, wanted := targetSet[asn]; wanted {
			if _, exists := matchedSeen[asn]; !exists {
				matchedSeen[asn] = struct{}{}
				matchedASNs = append(matchedASNs, asn)
			}
		}
	}
	return pathASNs, matchedASNs
}

// premiumRouteASNs covers carrier international networks commonly used as
// optimized-route indicators. These are observed-hop labels, not guarantees
// of a retail tier or end-to-end route quality. CTGNet is supplementary
// international-carriage evidence, not a synonym for CN2.
var premiumRouteASNs = []string{"AS58807", "AS9929", "AS4809", "AS10099", "AS58453", "AS23764"}

func premiumRouteASNCacheLibraries() []ipLibrary {
	libraries := make([]ipLibrary, 0, len(premiumRouteASNs))
	for _, asn := range premiumRouteASNs {
		libraries = append(libraries, ipLibrary{EnsureBGPASN: asn})
	}
	return libraries
}

func isPremiumRouteASN(asn string) bool {
	asn = strings.ToUpper(strings.TrimSpace(asn))
	for _, target := range premiumRouteASNs {
		if asn == target {
			return true
		}
	}
	return false
}

const (
	premiumRouteMaxHops       = 24
	premiumRouteProbesPerHop  = 3
	premiumRouteProbeTimeout  = 900 * time.Millisecond
	premiumRouteMaxConcurrent = 8
)

// TracePremiumRouteIPs probes every unique literal IP supplied by a CDN or
// ProxyIP result. The scan source and Cloudflare ownership are irrelevant: the
// route detector only needs a target IP. onProgress is called after each IP.
func TracePremiumRouteIPs(ctx context.Context, ips []string, dataDir string, onProgress func(done, total int)) map[string]routeinfo.PremiumRouteEvidence {
	if ctx == nil {
		ctx = context.Background()
	}
	unique := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		key := addr.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		unique = append(unique, key)
	}
	results := make(map[string]routeinfo.PremiumRouteEvidence, len(unique))
	if len(unique) == 0 {
		return results
	}
	// Switch the UI to the route-detection phase before any BGP feed refresh.
	// Otherwise the progress dock can remain on the completed ISP lookup phase
	// while the six target ASN prefix sources are being fetched.
	if onProgress != nil {
		onProgress(0, len(unique))
	}

	ensureASNPrefixCaches(premiumRouteASNCacheLibraries(), dataDir)
	if ctx.Err() != nil {
		return results
	}
	asnDataReady := premiumRouteBGPOriginCachesReady(dataDir)
	asnIndex, prefixCount := loadLineTraceASNPrefixIndexWithPremiumGate(dataDir, true)
	targets := make([]lineTestTarget, len(unique))
	for i, ip := range unique {
		targets[i] = lineTestTarget{ID: "result-" + ip, Name: ip, IP: ip, Provider: "扫描结果", Source: "本机 UDP/ICMP 逐跳探测"}
	}
	traces := make([]LineTraceResult, len(targets))
	opts := LineTraceOptions{MaxHops: premiumRouteMaxHops, ProbesPerHop: premiumRouteProbesPerHop, ProbeTimeout: premiumRouteProbeTimeout, MaxConcurrent: premiumRouteMaxConcurrent}
	workerCount := min(opts.MaxConcurrent, len(targets))
	jobs := make(chan int)
	var wg sync.WaitGroup
	var progressMu sync.Mutex
	done := 0
	markDone := func() {
		progressMu.Lock()
		defer progressMu.Unlock()
		done++
		if onProgress != nil {
			onProgress(done, len(unique))
		}
	}
	for worker := 0; worker < workerCount; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if ctx.Err() != nil {
					traces[index] = LineTraceResult{Target: LineTestTargetInfo{ID: targets[index].ID, Name: targets[index].Name, IP: targets[index].IP, Provider: targets[index].Provider, Source: targets[index].Source, CanTrace: true}, Status: "cancelled", Error: ctx.Err().Error()}
				} else {
					traces[index] = traceOneTarget(ctx, targets[index], opts, asnIndex, prefixCount)
				}
				markDone()
			}
		}()
	}
	sendCancelled := false
	for index := range targets {
		select {
		case jobs <- index:
		case <-ctx.Done():
			for pending := index; pending < len(targets); pending++ {
				traces[pending] = LineTraceResult{Target: LineTestTargetInfo{ID: targets[pending].ID, Name: targets[pending].Name, IP: targets[pending].IP, Provider: targets[pending].Provider, Source: targets[pending].Source, CanTrace: true}, Status: "cancelled", Error: ctx.Err().Error()}
				markDone()
			}
			sendCancelled = true
		}
		if sendCancelled {
			break
		}
	}
	close(jobs)
	wg.Wait()

	for i, trace := range traces {
		if trace.Status == "" {
			if ctx.Err() != nil {
				trace.Status = "cancelled"
				trace.Error = ctx.Err().Error()
			} else {
				trace.Status = "not_tested"
			}
		}
		respondingHops := 0
		for _, hop := range trace.Hops {
			if hop.IP != "" {
				respondingHops++
			}
		}
		ip := unique[i]
		pathASNs, matchedASNs := extractRouteASNEvidence(trace, premiumRouteASNs)
		results[ip] = routeinfo.PremiumRouteEvidence{
			Status: trace.Status, Error: trace.Error, Reached: trace.Reached,
			Hops: respondingHops, UnknownHops: trace.ASNUnknownHops,
			ASNPrefixCount: prefixCount, ASNDataReady: asnDataReady,
			PathASNs: pathASNs, MatchedASNs: matchedASNs,
			Segments: premiumRouteSegmentsFromHops(trace.Hops),
		}
	}
	return results
}

// PremiumRouteEvidenceDiagnostic summarizes observable trace quality without
// treating an unresponsive route as evidence that a premium carrier was absent.
func PremiumRouteEvidenceDiagnostic(evidence map[string]routeinfo.PremiumRouteEvidence) string {
	if len(evidence) == 0 {
		return ""
	}
	counts := map[string]int{}
	respondingHops := 0
	unknownHops := 0
	prefixCount := 0
	dataReadyTargets := 0
	observedASNs := make(map[string]struct{})
	matchedASNs := make(map[string]struct{})
	firstError := ""
	for _, item := range evidence {
		counts[item.Status]++
		respondingHops += item.Hops
		unknownHops += item.UnknownHops
		if item.ASNDataReady {
			dataReadyTargets++
		}
		if item.ASNPrefixCount > prefixCount {
			prefixCount = item.ASNPrefixCount
		}
		for _, asn := range item.PathASNs {
			observedASNs[strings.ToUpper(strings.TrimSpace(asn))] = struct{}{}
		}
		for _, asn := range item.MatchedASNs {
			matchedASNs[strings.ToUpper(strings.TrimSpace(asn))] = struct{}{}
		}
		if firstError == "" && item.Status != "no_route" && strings.TrimSpace(item.Error) != "" {
			firstError = strings.TrimSpace(item.Error)
		}
	}
	message := fmt.Sprintf("精品线路逐跳诊断：到达目标 %d · 路径不完整 %d · 无逐跳响应 %d · 超时 %d · 错误 %d · 收到 %d 个跳点响应 · ASN 未识别 %d · BGP 数据就绪 %d/%d 个目标，共 %d 条前缀。", counts["reached"], counts["incomplete"], counts["no_route"], counts["timeout"], counts["error"], respondingHops, unknownHops, dataReadyTargets, len(evidence), prefixCount)
	if counts["no_route"] == len(evidence) {
		message += "全部目标均未收到可解析的 ICMP 跳点响应。"
	} else if respondingHops > 0 && unknownHops > 0 && dataReadyTargets == 0 {
		message += "已收到路由器响应，但目标 ASN 的 BGP 前缀数据尚未就绪。"
	} else if len(matchedASNs) == 0 && respondingHops > 0 && unknownHops > 0 {
		message += "部分响应跳点未能映射到当前 BGP 前缀。"
	} else if len(matchedASNs) == 0 && len(observedASNs) > 0 {
		message += "已识别到其他 ASN 跳点，但未观察到 CMIN2、9929、CN2、10099/CUG、CMI 或 CTGNet。"
	}
	if firstError != "" {
		message += "示例错误：" + firstError
	}
	return message
}

func premiumRouteSegmentsFromHops(hops []LineTraceHop) []routeinfo.PremiumRouteSegment {
	segments := make([]routeinfo.PremiumRouteSegment, 0, len(premiumRouteASNs))
	seen := make(map[string]struct{}, len(premiumRouteASNs))
	for _, hop := range hops {
		asn := strings.ToUpper(strings.TrimSpace(hop.ASN))
		var segment routeinfo.PremiumRouteSegment
		switch asn {
		case "AS58807":
			segment = routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国移动", Line: "CMIN2", Color: "mobile"}
		case "AS9929":
			segment = routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国联通", Line: "9929 / CUII", Color: "unicom"}
		case "AS4809":
			segment = routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国电信", Line: "CN2", Color: "telecom"}
		case "AS10099":
			segment = routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国联通国际", Line: "10099 / CUG", Color: "unicom"}
		case "AS58453":
			segment = routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国移动国际", Line: "CMI", Color: "mobile"}
		case "AS23764":
			segment = routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国电信国际", Line: "CTGNet", Color: "telecom"}
		default:
			continue
		}
		if _, exists := seen[asn]; exists {
			continue
		}
		if len(segments) >= len(premiumRouteASNs) {
			continue
		}
		segment.HopStart = hop.TTL
		segment.HopEnd = hop.TTL
		seen[asn] = struct{}{}
		segments = append(segments, segment)
	}
	return segments
}

func hasNonOfficialCloudflareRouteCandidate(candidates []latencyTestResult) bool {
	for _, candidate := range candidates {
		addr, err := netip.ParseAddr(strings.TrimSpace(candidate.ip))
		if err != nil {
			continue
		}
		known, official := cloudflareip.CheckAddr(addr.Unmap())
		if !(known && official) {
			return true
		}
	}
	return false
}

func shouldDeferPremiumRouteTrace(routeTraceEnabled, autoProxyIPCheck bool, candidates []latencyTestResult) bool {
	return routeTraceEnabled && autoProxyIPCheck && hasNonOfficialCloudflareRouteCandidate(candidates)
}

func tracePremiumRouteResults(ctx context.Context, candidates []latencyTestResult, dataDir string) []latencyTestResult {
	if len(candidates) == 0 {
		return candidates
	}
	ips := make([]string, 0, len(candidates))
	for _, item := range candidates {
		ips = append(ips, item.ip)
	}
	uniqueCount := countUniqueLiteralIPs(ips)
	if uniqueCount == 0 {
		return candidates
	}
	printf("开始检测精品线路：%d 个唯一结果 IP；识别 CMIN2（AS58807）、CMI（AS58453）、联通 9929/CUII（AS9929）、10099/CUG（AS10099）、CN2（AS4809）及 CTGNet（AS23764）。\n", uniqueCount)
	progressAt := time.Time{}
	var progressMu sync.Mutex
	evidence := TracePremiumRouteIPs(ctx, ips, dataDir, func(done, total int) {
		progressMu.Lock()
		defer progressMu.Unlock()
		now := time.Now()
		if done == 0 || done == total || now.Sub(progressAt) >= 500*time.Millisecond {
			progressAt = now
			message := "正在准备 BGP 前缀数据并启动 Go 原生逐跳检测"
			if done > 0 {
				message = fmt.Sprintf("精品线路检测 %d/%d", done, total)
			}
			emitProgress(Progress{Phase: "premium-route", Done: done, Total: total, Alive: countAlive, Qualified: countQualified, Message: message})
		}
	})
	if diagnostic := PremiumRouteEvidenceDiagnostic(evidence); diagnostic != "" {
		printf("%s\n", diagnostic)
	}
	matchedIPs := make(map[string]struct{})
	for i := range candidates {
		item := &candidates[i]
		item.routeTraceStatus = "未探测"
		ipKey, validIP := canonicalLiteralRouteIP(item.ip)
		if !validIP {
			continue
		}
		if route, ok := evidence[ipKey]; ok {
			item.routeTraceStatus = route.Status
			item.routeTraceError = route.Error
			item.routePathASNs = append([]string(nil), route.PathASNs...)
			item.routeMatchedASNs = append([]string(nil), route.MatchedASNs...)
			item.routeTraceHops = route.Hops
			item.routeTraceReached = route.Reached
			item.premiumRouteASNDataReady = route.ASNDataReady
			item.premiumRouteSegments = append([]routeinfo.PremiumRouteSegment(nil), route.Segments...)
			item.routeTargetHit = len(route.Segments) > 0
			if item.routeTargetHit {
				matchedIPs[ipKey] = struct{}{}
				labels := make([]string, 0, len(route.Segments))
				for _, segment := range route.Segments {
					labels = append(labels, segment.Line)
				}
				printf("精品/国际承载线路命中：%s -> %s（基于可观测逐跳地址与 BGP 前缀匹配）。\n", item.ip, strings.Join(labels, " / "))
			}
			if route.Error != "" {
				printf("精品线路探测未完成：%s · %s\n", item.ip, route.Error)
			}
		}
	}
	printf("精品线路检测完成：命中 %d/%d 个唯一结果 IP。未命中不等于路径一定不经过目标网络；未响应跳点和 MPLS 可能隐藏路径。\n", len(matchedIPs), uniqueCount)
	return candidates
}

func canonicalLiteralRouteIP(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	return addr.Unmap().String(), true
}

func countUniqueLiteralIPs(ips []string) int {
	seen := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		if ip, ok := canonicalLiteralRouteIP(raw); ok {
			seen[ip] = struct{}{}
		}
	}
	return len(seen)
}

// traceCandidateRoutes probes a bounded sample of the fastest TCP/HTTP-alive
// candidates. A target ASN is only a ranking signal when a local hop address
// matches that ASN's cached longest-prefix origin; no candidate is re-labelled
// as an exact ingress-ASN match by this process.
func traceCandidateRoutes(ctx context.Context, candidates []latencyTestResult, targetASNs []string, dataDir string) []latencyTestResult {
	for index := range candidates {
		if strings.TrimSpace(candidates[index].routeTraceStatus) == "" {
			candidates[index].routeTraceStatus = "未探测"
		}
	}
	if len(candidates) == 0 || len(targetASNs) == 0 {
		return candidates
	}
	libraries := make([]ipLibrary, 0, len(targetASNs))
	for _, asn := range targetASNs {
		libraries = append(libraries, ipLibrary{EnsureBGPASN: asn})
	}
	ensureASNPrefixCaches(libraries, dataDir)
	asnIndex, prefixCount := loadLineTraceASNPrefixIndex(dataDir)
	if prefixCount == 0 {
		printf("没有可用的本地 BGP 前缀索引，跳过自动 Go 路径 ASN 排序；候选仍按常规测速结果排序。\n")
		return candidates
	}

	sorted := append([]latencyTestResult(nil), candidates...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].tcpDuration != sorted[j].tcpDuration {
			return sorted[i].tcpDuration < sorted[j].tcpDuration
		}
		return sorted[i].ip < sorted[j].ip
	})
	selected := make([]lineTestTarget, 0, maxAutomaticCandidateRouteTraces)
	seenIPs := make(map[string]struct{}, maxAutomaticCandidateRouteTraces)
	for _, candidate := range sorted {
		ip := strings.TrimSpace(candidate.ip)
		if net.ParseIP(ip) == nil {
			continue
		}
		if _, exists := seenIPs[ip]; exists {
			continue
		}
		seenIPs[ip] = struct{}{}
		selected = append(selected, lineTestTarget{ID: "candidate-" + ip, Name: "测速候选 " + ip, IP: ip, Provider: "Cloudflare 候选", Source: "本机 Go UDP/ICMP 路径探测"})
		if len(selected) >= maxAutomaticCandidateRouteTraces {
			break
		}
	}
	if len(selected) == 0 {
		return candidates
	}

	targetSet := make(map[string]struct{}, len(targetASNs))
	for _, asn := range targetASNs {
		targetSet[strings.ToUpper(strings.TrimSpace(asn))] = struct{}{}
	}
	probeResults := make([]LineTraceResult, len(selected))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	opts := LineTraceOptions{MaxHops: 12, ProbeTimeout: 150 * time.Millisecond, MaxConcurrent: 4}
	for index, target := range selected {
		if err := ctx.Err(); err != nil {
			break
		}
		index, target := index, target
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				probeResults[index] = LineTraceResult{Target: LineTestTargetInfo{ID: target.ID, Name: target.Name, IP: target.IP}, Status: "cancelled", Error: ctx.Err().Error()}
				return
			}
			defer func() { <-sem }()
			probeResults[index] = traceOneTarget(ctx, target, opts, asnIndex, prefixCount)
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return candidates
	}

	type routeEvidence struct {
		status  string
		err     string
		path    []string
		matched []string
		hops    int
		reached bool
		hit     bool
	}
	evidenceByIP := make(map[string]routeEvidence, len(probeResults))
	hitCount := 0
	for _, trace := range probeResults {
		path, matched := extractRouteASNEvidence(trace, targetASNs)
		if len(matched) > 0 {
			hitCount++
		}
		ip := strings.TrimSpace(trace.Target.IP)
		evidenceByIP[ip] = routeEvidence{status: trace.Status, err: trace.Error, path: path, matched: matched, hops: len(trace.Hops), reached: trace.Reached, hit: len(matched) > 0}
		if trace.Error != "" {
			printf("Go 路径探测未完成：%s，状态 %s：%s\n", ip, trace.Status, trace.Error)
		}
		if len(matched) > 0 {
			printf("Go 路径探测命中目标 ASN：%s -> %s（逐跳地址最长前缀归属；不是完整 AS_PATH 证明）。\n", ip, strings.Join(matched, ", "))
		}
	}

	for index := range candidates {
		if evidence, ok := evidenceByIP[candidates[index].ip]; ok {
			candidates[index].routeTraceStatus = evidence.status
			candidates[index].routeTraceError = evidence.err
			candidates[index].routePathASNs = append([]string(nil), evidence.path...)
			candidates[index].routeMatchedASNs = append([]string(nil), evidence.matched...)
			candidates[index].routeTraceHops = evidence.hops
			candidates[index].routeTraceReached = evidence.reached
			candidates[index].routeTargetHit = evidence.hit
		}
	}
	printf("本机 Go 路径探测排序：目标 ASN %s；对 TCP/HTTP 存活候选中最快的 %d 个唯一 IP 进行逐跳探测，%d 个观测到目标 ASN 跳点。未命中不代表路径一定不经过目标 ASN（可能受路由器不回应、MPLS 隐藏或 BGP 缓存不全影响）。\n", strings.Join(targetASNs, "/"), len(selected), hitCount)
	return candidates
}

// loadLineTraceASNPrefixIndex builds an isolated longest-prefix index from the
// registered BGP CIDR cache files. It deliberately avoids candidateASNPrefixIndex,
// whose lifecycle belongs to the active CDN scan and may be empty or concurrently reset.
func loadLineTraceASNPrefixIndex(dataDir string) (map[netip.Prefix]candidateASNInfo, int) {
	return loadLineTraceASNPrefixIndexWithPremiumGate(dataDir, false)
}

// loadLineTraceASNPrefixIndexWithPremiumGate optionally requires complete,
// current caches for all six target ASNs before exposing any premium-route
// prefixes. General/manual route analysis keeps its historical per-ASN behavior.
func loadLineTraceASNPrefixIndexWithPremiumGate(dataDir string, requireCompletePremium bool) (map[netip.Prefix]candidateASNInfo, int) {
	asnPrefixCacheMu.RLock()
	defer asnPrefixCacheMu.RUnlock()
	index := make(map[netip.Prefix]candidateASNInfo)
	premiumCachesReady := !requireCompletePremium || premiumRouteBGPOriginCachesReady(dataDir)
	for _, lib := range ipLibs {
		if strings.TrimSpace(lib.BGPASN) == "" {
			continue
		}
		path := dataPathUnder(dataDir, lib.Name)
		info, err := os.Stat(path)
		if err != nil || info.IsDir() || info.Size() == 0 || time.Since(info.ModTime()) < 0 || time.Since(info.ModTime()) > 7*24*time.Hour {
			continue
		}
		if !libraryCacheRevisionMatches(lib, path) {
			// Ignore pre-versioned carrier CIDR files left by older builds. In
			// particular, old CMIN2 caches could contain a broad /16 or unrelated
			// CN2 IRR prefix and must never be treated as current origin evidence.
			continue
		}
		asn := strings.ToUpper(strings.TrimSpace(lib.BGPASN))
		if isPremiumRouteASN(asn) && !premiumCachesReady {
			// Keep all target origins together for MOAS detection; never
			// treat a missing target-ASN feed as evidence that a route avoids it.
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 4096), 1<<20)
		asnInfo := candidateASNInfo{ASN: strings.ToUpper(strings.TrimSpace(lib.BGPASN)), Org: strings.TrimSpace(lib.Provider), Source: "本地 BGP CIDR 缓存：" + lib.Name}
		var prefixes []netip.Prefix
		for scanner.Scan() {
			prefix, parseErr := netip.ParsePrefix(strings.TrimSpace(scanner.Text()))
			if parseErr != nil {
				continue
			}
			prefix = prefix.Masked()
			if isScannableAnnouncedPrefix(prefix) {
				prefixes = append(prefixes, prefix)
			}
		}
		scanErr := scanner.Err()
		_ = file.Close()
		if scanErr != nil {
			continue
		}
		for _, prefix := range prefixes {
			if old, exists := index[prefix]; exists {
				if old.ASN != asnInfo.ASN {
					old.ASN = ""
					old.Org = "多起源前缀"
					old.Source = "多个 ASN 缓存存在相同前缀；不自动标注"
					index[prefix] = old
				}
				continue
			}
			index[prefix] = asnInfo
		}
	}
	return index, len(index)
}

func matchLineTraceASNPrefix(rawIP string, index map[netip.Prefix]candidateASNInfo) (candidateASNInfo, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return candidateASNInfo{}, false
	}
	if addr.Is6() && addr.Zone() != "" {
		// Interface-scoped zones are local routing metadata, not part of the
		// globally announced address used for BGP prefix matching.
		addr = addr.WithZone("")
	}
	addr = addr.Unmap()
	for bits := addr.BitLen(); bits >= 0; bits-- {
		prefix := netip.PrefixFrom(addr, bits).Masked()
		if info, ok := index[prefix]; ok {
			return info, info.ASN != ""
		}
	}
	return candidateASNInfo{}, false
}
