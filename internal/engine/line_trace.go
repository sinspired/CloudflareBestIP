package engine

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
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

// LineTraceOptions controls a bounded Go-native hop-by-hop route probe.
type LineTraceOptions struct {
	MaxHops       int           `json:"maxHops"`
	ProbesPerHop  int           `json:"probesPerHop"`
	ProbeTimeout  time.Duration `json:"probeTimeout"`
	MaxConcurrent int           `json:"maxConcurrent"`
	Locale        string        `json:"locale,omitempty"`
	probePacer    *routeProbePacer
}

// LineTraceHop is one observed hop. ASN is a local prefix-cache candidate,
// populated only when the cached target-ASN prefix is unambiguous. It is not
// proof that no non-target ASN announces a more-specific route.
type LineTraceHop struct {
	TTL              int       `json:"ttl"`
	IP               string    `json:"ip,omitempty"`
	ASN              string    `json:"asn,omitempty"`
	Org              string    `json:"org,omitempty"`
	MatchedPrefix    string    `json:"matchedPrefix,omitempty"`
	ASNSource        string    `json:"asnSource,omitempty"`
	RIPEPrefix       string    `json:"ripePrefix,omitempty"`
	RIPEOriginASNs   []string  `json:"ripeOriginAsns,omitempty"`
	RIPEValidation   string    `json:"ripeValidation,omitempty"` // confirmed, mismatch, ambiguous, unrouted, unavailable
	RIPEValidationAt time.Time `json:"ripeValidationAt,omitempty"`
	ReplyKind        string    `json:"replyKind,omitempty"` // time_exceeded, destination, unreachable, unexpected
	ReplyDetail      string    `json:"replyDetail,omitempty"`
	ProbePort        int       `json:"probePort,omitempty"`
	ProbeIndex       int       `json:"probeIndex,omitempty"`
	RTTMillis        float64   `json:"rttMillis,omitempty"`
	TimedOut         bool      `json:"timedOut"`
	Destination      bool      `json:"destination,omitempty"`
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
	Diagnostics       string             `json:"diagnostics,omitempty"`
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

// RunLineTraces runs selected targets with a strict worker limit. Platform-native
// ICMP/UDP sockets are closed when the context is cancelled; no traceroute command is launched.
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
		opts.MaxConcurrent = DefaultPremiumRouteConcurrency
	}
	if opts.MaxConcurrent > MaxPremiumRouteConcurrency {
		opts.MaxConcurrent = MaxPremiumRouteConcurrency
	}
	if opts.probePacer == nil {
		// Keep the probe stream paced as concurrency rises. The aggregate rate
		// scales with the worker setting but is capped to protect local routers.
		opts.probePacer = newRouteProbePacer(premiumRouteProbeRateForConcurrency(opts.MaxConcurrent))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Make all supported route-line ownership evidence available on a first run;
	// this refreshes the same registered CIDR cache files used by CDN scanning.
	ensureASNPrefixCaches(routeEvidenceASNCacheLibraries(), dataDir)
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
	// Keep enough platform/probe context in the serialized result to explain
	// desktop-vs-Android differences without requiring a debugger.
	var observed []string
	for _, hop := range hops {
		switch {
		case hop.TimedOut:
			detail := strings.TrimSpace(hop.ReplyDetail)
			if detail != "" {
				observed = append(observed, fmt.Sprintf("TTL%d=timeout(%s)", hop.TTL, detail))
			} else {
				observed = append(observed, fmt.Sprintf("TTL%d=timeout", hop.TTL))
			}
		case hop.IP != "":
			kind := hop.ReplyKind
			if kind == "" {
				kind = "unclassified"
			}
			detail := strings.TrimSpace(hop.ReplyDetail)
			if detail != "" {
				observed = append(observed, fmt.Sprintf("TTL%d=%s(%s:%s)", hop.TTL, hop.IP, kind, detail))
			} else {
				observed = append(observed, fmt.Sprintf("TTL%d=%s(%s)", hop.TTL, hop.IP, kind))
			}
		}
	}
	backend := "udp-icmp"
	switch runtime.GOOS {
	case "windows":
		backend = "windows-iphelper-icmp-echo"
	case "linux", "android":
		backend = "udp-error-queue"
	case "darwin", "ios":
		backend = "udp-icmp-datagram"
	}
	result.Diagnostics = fmt.Sprintf("platform=%s/%s backend=%s family=%s probesPerHop=%d maxHops=%d probeTimeout=%s observedHops=%d reached=%t path=[%s]",
		runtime.GOOS, runtime.GOARCH, backend, map[bool]string{true: "IPv4", false: "IPv6"}[targetAddr.Is4()],
		probeCount, opts.MaxHops, opts.ProbeTimeout, len(hops), reached, strings.Join(observed, ","))
	for i := range result.Hops {
		hop := &result.Hops[i]
		if !isTransitRouteHop(*hop, targetAddr) {
			// Live backends explicitly tag success as destination. Preserve
			// unreachable/unexpected status even when its responder address is
			// the target, so an error cannot be promoted into a reached result.
			if hop.ReplyKind == "" {
				if responder, parseErr := netip.ParseAddr(strings.TrimSpace(hop.IP)); parseErr == nil && responder.Unmap() == targetAddr.Unmap() {
					hop.ReplyKind = "destination"
					hop.Destination = true
				}
			}
			continue
		}
		if info, prefix, ok := matchLineTraceASNPrefixWithPrefix(hop.IP, asnIndex); ok {
			hop.ASN = info.ASN
			hop.Org = info.Org
			hop.MatchedPrefix = prefix.String()
			hop.ASNSource = info.Source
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

// routeProbePacer limits the aggregate probe rate across all target workers.
// A worker count alone does not bound packet bursts: 32 targets can otherwise
// send hundreds of probes at nearly the same instant. The pacer keeps the
// concurrency high while protecting local Wi-Fi/router queues and remote ICMP
// control planes from burst traffic.
type routeProbePacer struct {
	mu       sync.Mutex
	next     time.Time
	interval time.Duration
}

func newRouteProbePacer(probesPerSecond int) *routeProbePacer {
	if probesPerSecond < 1 {
		probesPerSecond = 1
	}
	return &routeProbePacer{interval: time.Second / time.Duration(probesPerSecond)}
}

func (p *routeProbePacer) Wait(ctx context.Context) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	now := time.Now()
	slot := p.next
	if slot.Before(now) {
		slot = now
	}
	p.next = slot.Add(p.interval)
	p.mu.Unlock()
	if delay := time.Until(slot); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	return ctx.Err()
}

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
	return "no_route", "Go 原生逐跳探测未收到可解析的 ICMP 跳点响应"
}

type routeProbeSender func(ttl, probeIndex int) (time.Time, error)
type routeProbeReceiver func(ttl int, remotePorts []int, sentAt map[int]time.Time, deadline time.Time) ([]LineTraceHop, bool, error)

func traceUDPHops(ctx context.Context, opts LineTraceOptions, send routeProbeSender, receive routeProbeReceiver) ([]LineTraceHop, bool, error) {
	hops := make([]LineTraceHop, 0, opts.MaxHops)
	probeCount := normalizedProbesPerHop(opts.ProbesPerHop)
	for ttl := 1; ttl <= opts.MaxHops; ttl++ {
		if err := ctx.Err(); err != nil {
			return hops, false, err
		}
		remotePorts := make([]int, 0, probeCount)
		sentAt := make(map[int]time.Time, probeCount)
		var sendErrors []string
		for probeIndex := 0; probeIndex < probeCount; probeIndex++ {
			remotePort := goTraceFirstPort + (ttl-1)*probeCount + probeIndex
			probeSentAt, sendErr := send(ttl, probeIndex)
			if sendErr != nil {
				sendErrors = append(sendErrors, sendErr.Error())
				continue
			}
			sentAt[remotePort] = probeSentAt
			remotePorts = append(remotePorts, remotePort)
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
		observed, reached, err := receive(ttl, remotePorts, sentAt, deadline)
		if err != nil {
			return hops, false, err
		}
		if len(observed) == 0 {
			hops = append(hops, LineTraceHop{TTL: ttl, TimedOut: true})
		} else {
			for i := range observed {
				observed[i].TTL = ttl
				hops = append(hops, observed[i])
			}
		}
		if reached {
			return hops, true, nil
		}
	}
	return hops, false, nil
}

func readIPv4RouteReplies(ctx context.Context, conn net.PacketConn, target netip.Addr, localPort int, remotePorts []int, ttl int, sentAt map[int]time.Time, deadline time.Time) ([]LineTraceHop, bool, error) {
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
		var (
			quote     []byte
			replyKind string
		)
		switch body := message.Body.(type) {
		case *icmp.TimeExceeded:
			if message.Code != 0 { // only TTL expired in transit; not fragment reassembly timeout
				continue
			}
			quote, replyKind = body.Data, "time_exceeded"
		case *icmp.DstUnreach:
			quote, replyKind = body.Data, "unreachable"
			if message.Code != 3 { // only UDP port-unreachable can prove target arrival
				continue
			}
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
		addr, parseErr := netip.ParseAddr(hopIP)
		reached := parseErr == nil && addr.Unmap() == target.Unmap() && replyKind == "unreachable"
		if reached {
			replyKind = "destination"
		}
		if _, duplicate := seenHops[hopIP+"/"+replyKind]; !duplicate {
			seenHops[hopIP+"/"+replyKind] = struct{}{}
			hops = append(hops, LineTraceHop{TTL: ttl, IP: hopIP, ReplyKind: replyKind, ReplyDetail: fmt.Sprintf("ICMPv4 type=%d code=%d", message.Type, message.Code), ProbePort: remotePort, Destination: reached, RTTMillis: float64(time.Since(sentAt[remotePort]).Microseconds()) / 1000})
		}
		if reached {
			return hops, true, nil
		}
	}
	return hops, false, nil
}

func readIPv6RouteReplies(ctx context.Context, conn net.PacketConn, target netip.Addr, localPort int, remotePorts []int, ttl int, sentAt map[int]time.Time, deadline time.Time) ([]LineTraceHop, bool, error) {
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
		var (
			quote     []byte
			replyKind string
		)
		switch message.Type {
		case ipv6.ICMPTypeTimeExceeded:
			if message.Code != 0 { // hop limit exceeded in transit
				continue
			}
			if body, ok := message.Body.(*icmp.TimeExceeded); ok {
				quote, replyKind = body.Data, "time_exceeded"
			}
		case ipv6.ICMPTypeDestinationUnreachable:
			if message.Code != 4 { // UDP port unreachable
				continue
			}
			if body, ok := message.Body.(*icmp.DstUnreach); ok {
				quote, replyKind = body.Data, "unreachable"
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
		addr, parseErr := netip.ParseAddr(hopIP)
		reached := parseErr == nil && addr.Unmap() == target.Unmap() && replyKind == "unreachable"
		if reached {
			replyKind = "destination"
		}
		if _, duplicate := seenHops[hopIP+"/"+replyKind]; !duplicate {
			seenHops[hopIP+"/"+replyKind] = struct{}{}
			hops = append(hops, LineTraceHop{TTL: ttl, IP: hopIP, ReplyKind: replyKind, ReplyDetail: fmt.Sprintf("ICMPv6 type=%d code=%d", message.Type, message.Code), ProbePort: remotePort, Destination: reached, RTTMillis: float64(time.Since(sentAt[remotePort]).Microseconds()) / 1000})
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
	switch address := peer.(type) {
	case *net.IPAddr:
		if address != nil && address.IP != nil {
			ip := strings.TrimSpace(address.IP.String())
			if address.Zone != "" {
				ip += "%" + address.Zone
			}
			return ip
		}
	case *net.UDPAddr:
		// net.FilePacketConn infers UDPAddr from SOCK_DGRAM sockets on some
		// Unix platforms, including Apple's unprivileged ICMP datagram socket.
		// The UDP port is not part of the ICMP responder identity.
		if address != nil && address.IP != nil {
			ip := strings.TrimSpace(address.IP.String())
			if address.Zone != "" {
				ip += "%" + address.Zone
			}
			return ip
		}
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

// isTransitRouteHop accepts only an explicitly classified ICMP Time Exceeded
// reply from an intermediate router. Missing/unknown response types are not
// evidence: this prevents legacy, malformed, destination, or API-error rows
// from being promoted into a carrier ASN match.
func isTransitRouteHop(hop LineTraceHop, target netip.Addr) bool {
	if strings.TrimSpace(hop.IP) == "" || hop.Destination || hop.ReplyKind != "time_exceeded" {
		return false
	}
	if responder, err := netip.ParseAddr(strings.TrimSpace(hop.IP)); err == nil && target.IsValid() && responder.Unmap() == target.Unmap() {
		return false
	}
	return true
}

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
	targetAddr, _ := netip.ParseAddr(strings.TrimSpace(trace.Target.IP))
	for _, hop := range trace.Hops {
		if !isTransitRouteHop(hop, targetAddr) {
			continue
		}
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

// premiumRouteASNs contains the lines treated as premium evidence.
// routeEvidenceASNs additionally contains ordinary carrier/education-network
// exits so the UI can identify them without counting them as premium hits.
var premiumRouteASNs = []string{"AS58807", "AS9929", "AS4809", "AS23764"}

var routeEvidenceASNs = []string{
	"AS58807", "AS9929", "AS4809", "AS10099", "AS58453", "AS23764",
	"AS4134", "AS4837", "AS4538", "AS23910", "AS23911", "AS24348", "AS7497", "AS7641",
}

// PreparePremiumRouteEvidenceData refreshes the BGP prefix datasets used by
// premium-route identification before a caller switches network routes for
// direct probing. It uses the same cache files and proxy/fallback downloader
// as the subsequent route trace.
func PreparePremiumRouteEvidenceData(ctx context.Context, dataDir string, writer io.Writer) error {
	runMu.Lock()
	defer runMu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	previousConfig, previousOutput, previousRunCtx := config, output, runCtx
	config.DataDir = dataDir
	if writer == nil {
		output = io.Discard
	} else {
		output = writer
	}
	runCtx = ctx
	defer func() {
		config, output, runCtx = previousConfig, previousOutput, previousRunCtx
	}()
	ensureASNPrefixCaches(routeEvidenceASNCacheLibraries(), dataDir)
	return ctx.Err()
}

func routeEvidenceASNCacheLibraries() []ipLibrary {
	libraries := make([]ipLibrary, 0, len(routeEvidenceASNs))
	for _, asn := range routeEvidenceASNs {
		libraries = append(libraries, ipLibrary{EnsureBGPASN: asn})
	}
	return libraries
}

func isRouteEvidenceASN(asn string) bool {
	asn = strings.ToUpper(strings.TrimSpace(asn))
	for _, target := range routeEvidenceASNs {
		if asn == target {
			return true
		}
	}
	return false
}

func routeTierForASN(asn string, hasCUII bool) string {
	meta, ok := premiumRouteLineMetadata(asn)
	if !ok {
		return ""
	}
	if strings.EqualFold(strings.TrimSpace(asn), "AS10099") && hasCUII {
		return "premium"
	}
	return meta.RouteTier
}

func isPremiumRouteASN(asn string) bool {
	asn = strings.ToUpper(strings.TrimSpace(asn))
	for _, premiumASN := range premiumRouteASNs {
		if asn == premiumASN {
			return true
		}
	}
	return false
}

// CountPremiumRouteTargets returns the number of distinct targets whose
// observed transit path contains a premium-route ASN.
func CountPremiumRouteTargets(results []LineTraceResult) int {
	matched := make(map[string]struct{}, len(results))
	for _, trace := range results {
		target, err := netip.ParseAddr(strings.TrimSpace(trace.Target.IP))
		if err != nil {
			continue
		}
		hasCUII := lineTraceHasCUII(trace)
		for _, hop := range trace.Hops {
			if isTransitRouteHop(hop, target) && routeTierForASN(hop.ASN, hasCUII) == "premium" {
				matched[target.Unmap().String()] = struct{}{}
				break
			}
		}
	}
	return len(matched)
}

func lineTraceHasCUII(trace LineTraceResult) bool {
	target, _ := netip.ParseAddr(strings.TrimSpace(trace.Target.IP))
	for _, hop := range trace.Hops {
		if isTransitRouteHop(hop, target) && strings.EqualFold(strings.TrimSpace(hop.ASN), "AS9929") {
			return true
		}
	}
	return false
}

const (
	premiumRouteMaxHops       = 32
	premiumRouteProbesPerHop  = 3
	premiumRouteProbeTimeout  = 900 * time.Millisecond
	premiumRouteMaxConcurrent = DefaultPremiumRouteConcurrency
	premiumRouteProbeRate     = 150 // Legacy rate for the short automatic candidate sampler.
	premiumRouteMinProbeRate  = 50
	premiumRouteMaxProbeRate  = 800
	premiumRouteRatePerWorker = 5
)

func normalizePremiumRouteConcurrency(value int) int {
	if value <= 0 {
		return DefaultPremiumRouteConcurrency
	}
	return min(value, MaxPremiumRouteConcurrency)
}

func premiumRouteProbeRateForConcurrency(concurrency int) int {
	workers := normalizePremiumRouteConcurrency(concurrency)
	return min(premiumRouteMaxProbeRate, max(premiumRouteMinProbeRate, workers*premiumRouteRatePerWorker))
}

// TracePremiumRouteIPs probes every unique literal IP supplied by a CDN or
// ProxyIP result. The scan source and Cloudflare ownership are irrelevant: the
// route detector only needs a target IP. onProgress is called after each IP.
func TracePremiumRouteIPs(ctx context.Context, ips []string, dataDir string, onProgress func(done, total int)) map[string]routeinfo.PremiumRouteEvidence {
	return TracePremiumRouteIPsWithConcurrency(ctx, ips, dataDir, DefaultPremiumRouteConcurrency, onProgress)
}

// TracePremiumRouteIPsWithConcurrency performs automatic result route tracing
// with a caller-controlled worker limit and a bounded aggregate probe rate.
func TracePremiumRouteIPsWithConcurrency(ctx context.Context, ips []string, dataDir string, maxConcurrent int, onProgress func(done, total int)) map[string]routeinfo.PremiumRouteEvidence {
	return tracePremiumRouteIPs(ctx, ips, dataDir, true, maxConcurrent, onProgress)
}

// TracePremiumRouteIPsWithPreparedData uses the route-evidence cache already
// prepared before the mobile network confirmation. It deliberately avoids a
// second refresh after the user may have changed VPN/TUN routing.
func TracePremiumRouteIPsWithPreparedData(ctx context.Context, ips []string, dataDir string, onProgress func(done, total int)) map[string]routeinfo.PremiumRouteEvidence {
	return TracePremiumRouteIPsWithPreparedDataAndConcurrency(ctx, ips, dataDir, DefaultPremiumRouteConcurrency, onProgress)
}

// TracePremiumRouteIPsWithPreparedDataAndConcurrency reuses prepared BGP data
// while applying the selected route worker count.
func TracePremiumRouteIPsWithPreparedDataAndConcurrency(ctx context.Context, ips []string, dataDir string, maxConcurrent int, onProgress func(done, total int)) map[string]routeinfo.PremiumRouteEvidence {
	return tracePremiumRouteIPs(ctx, ips, dataDir, false, maxConcurrent, onProgress)
}

func tracePremiumRouteIPs(ctx context.Context, ips []string, dataDir string, refreshASNData bool, maxConcurrent int, onProgress func(done, total int)) map[string]routeinfo.PremiumRouteEvidence {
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
	// while all recognized route-evidence ASN prefix sources are being fetched.
	if onProgress != nil {
		onProgress(0, len(unique))
	}

	if refreshASNData {
		ensureASNPrefixCaches(routeEvidenceASNCacheLibraries(), dataDir)
	}
	if ctx.Err() != nil {
		return results
	}
	asnDataReady := routeEvidenceBGPOriginCachesReady(dataDir)
	asnIndex, prefixCount := loadLineTraceASNPrefixIndexWithCompleteEvidenceGate(dataDir, true)
	targets := make([]lineTestTarget, len(unique))
	for i, ip := range unique {
		targets[i] = lineTestTarget{ID: "result-" + ip, Name: ip, IP: ip, Provider: "扫描结果", Source: "本机 Go 原生逐跳探测"}
	}
	traces := make([]LineTraceResult, len(targets))
	opts := LineTraceOptions{MaxHops: premiumRouteMaxHops, ProbesPerHop: premiumRouteProbesPerHop, ProbeTimeout: premiumRouteProbeTimeout, MaxConcurrent: normalizePremiumRouteConcurrency(maxConcurrent)}
	probeRate := premiumRouteProbeRateForConcurrency(opts.MaxConcurrent)
	opts.probePacer = newRouteProbePacer(probeRate)
	workerCount := min(opts.MaxConcurrent, len(targets))
	printf("逐跳探测调度：目标 %d · worker %d/%d · 全局探测速率上限 %d 包/秒 · 每跳 %d 次探测 · 单跳等待 %s · 最大 TTL %d。\n", len(targets), workerCount, opts.MaxConcurrent, probeRate, opts.ProbesPerHop, opts.ProbeTimeout, opts.MaxHops)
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

	// Independently verify only local-prefix candidate hop addresses against
	// RIPE RIS. This is diagnostic corroboration, not a replacement for the
	// locally cached prefix candidate and not a complete global routing view.
	ripeCtx, cancelRIPE := context.WithTimeout(ctx, ripeOriginVerificationBudget)
	verifyRouteHopOriginsWithRIPE(ripeCtx, traces, dataDir)
	cancelRIPE()

	// Detailed per-target diagnostics remain available for support sessions.
	// Normal logs show only an aggregate to avoid flooding the user-facing log.
	debugTrace := strings.EqualFold(strings.TrimSpace(os.Getenv("CLOUDFLAREBESTIP_TRACE_DEBUG")), "1") || strings.EqualFold(strings.TrimSpace(os.Getenv("CLOUDFLAREBESTIP_TRACE_DEBUG")), "true")
	if debugTrace {
		for _, trace := range traces {
			if trace.Target.IP == "" {
				continue
			}
			printf("[逐跳探测调试] %s · %s · 状态=%s · 耗时=%dms\n", trace.Target.IP, trace.Diagnostics, trace.Status, trace.DurationMS)
			if trace.Error != "" {
				printf("[逐跳探测错误] %s · %s\n", trace.Target.IP, trace.Error)
			}
		}
	} else {
		reached, incomplete, failed := 0, 0, 0
		for _, trace := range traces {
			switch trace.Status {
			case "reached":
				reached++
			case "incomplete":
				incomplete++
			default:
				failed++
			}
		}
		printf("逐跳探测完成：目标 %d · 到达目标 %d · 路径不完整 %d · 未完成/失败 %d。详细探测记录可通过 CLOUDFLAREBESTIP_TRACE_DEBUG=1 启用。\n", len(traces), reached, incomplete, failed)
	}

	for i, trace := range traces {
		if trace.Status == "" {
			if ctx.Err() != nil {
				trace.Status = "cancelled"
				trace.Error = ctx.Err().Error()
			} else {
				trace.Status = "not_tested"
			}
		}
		transitHops, destinationReplies, nonTransitReplies, matchedResponders := 0, 0, 0, 0
		hasCUII := lineTraceHasCUII(trace)
		ripeConfirmed, ripeMismatch, ripeAmbiguous, ripeUnrouted, ripeUnavailable, ripeNotPublic := 0, 0, 0, 0, 0, 0
		for _, hop := range trace.Hops {
			if hop.IP == "" {
				continue
			}
			switch {
			case hop.Destination || hop.ReplyKind == "destination":
				destinationReplies++
			case hop.ReplyKind == "time_exceeded":
				transitHops++
				if hop.ASN != "" && routeTierForASN(hop.ASN, hasCUII) == "premium" {
					matchedResponders++
					switch hop.RIPEValidation {
					case "confirmed":
						ripeConfirmed++
					case "mismatch":
						ripeMismatch++
					case "ambiguous":
						ripeAmbiguous++
					case "unrouted":
						ripeUnrouted++
					case "unavailable":
						ripeUnavailable++
					case "not_public":
						ripeNotPublic++
					}
				}
			default:
				nonTransitReplies++
			}
		}
		ip := unique[i]
		pathASNs, matchedASNs := extractRouteASNEvidence(trace, routeEvidenceASNs)
		segments, matchedTTLCount, uniqueMatchedResponders, confirmedTTLCount, evidenceLevel, verification, position := summarizePremiumRouteTrace(trace)
		destinationTTL := lineTraceDestinationTTL(trace)
		results[ip] = routeinfo.PremiumRouteEvidence{
			Status: trace.Status, Error: trace.Error, Reached: trace.Reached, DestinationTTL: destinationTTL,
			RIPEConfirmedHops: ripeConfirmed, RIPEMismatchHops: ripeMismatch,
			RIPEAmbiguousHops: ripeAmbiguous, RIPEUnroutedHops: ripeUnrouted,
			RIPEUnavailableHops: ripeUnavailable, RIPENotPublicHops: ripeNotPublic,
			Hops: transitHops, DestinationReplies: destinationReplies, NonTransitReplies: nonTransitReplies,
			MatchedHops: matchedResponders, UnknownHops: trace.ASNUnknownHops,
			MatchedTTLCount: matchedTTLCount, MatchedResponderCount: uniqueMatchedResponders,
			RIPEConfirmedTTLCount: confirmedTTLCount, EvidenceLevel: evidenceLevel,
			Verification: verification, Position: position,
			ASNPrefixCount: prefixCount, ASNDataReady: asnDataReady,
			PathASNs: pathASNs, MatchedASNs: matchedASNs, Segments: segments,
			HopDetails: premiumRouteHopDetails(trace.Hops), MaxHops: premiumRouteMaxHops,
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
	respondingHops, unknownHops, matchedHops, matchedTTLs := 0, 0, 0, 0
	ripeConfirmedHops, ripeMismatchHops := 0, 0
	dataReadyTargets := 0
	observedASNs := make(map[string]struct{})
	matchedASNs := make(map[string]struct{})
	firstError := ""
	for _, item := range evidence {
		counts[item.Status]++
		respondingHops += item.Hops
		unknownHops += item.UnknownHops
		matchedHops += item.MatchedHops
		matchedTTLs += item.MatchedTTLCount
		ripeConfirmedHops += item.RIPEConfirmedHops
		ripeMismatchHops += item.RIPEMismatchHops
		if item.ASNDataReady {
			dataReadyTargets++
		}
		for _, asn := range item.PathASNs {
			observedASNs[strings.ToUpper(strings.TrimSpace(asn))] = struct{}{}
		}
		for _, asn := range item.MatchedASNs {
			matchedASNs[strings.ToUpper(strings.TrimSpace(asn))] = struct{}{}
		}
		if firstError == "" && strings.TrimSpace(item.Error) != "" {
			firstError = strings.TrimSpace(item.Error)
		}
	}

	message := fmt.Sprintf(
		"线路检测：目标 %d 个（完整 %d · 不完整 %d · 无响应 %d · 超时 %d · 异常 %d）；中间跳点 %d，线路 ASN 命中 %d（%d 个 TTL）；RIPE 吻合 %d、冲突 %d；BGP 前缀库 %d/%d 就绪。",
		len(evidence), counts["reached"], counts["incomplete"], counts["no_route"], counts["timeout"], counts["error"],
		respondingHops, matchedHops, matchedTTLs, ripeConfirmedHops, ripeMismatchHops, dataReadyTargets, len(evidence),
	)
	if counts["no_route"] == len(evidence) {
		message += "未收到逐跳响应，可能是路径设备不回 ICMP。"
	} else if respondingHops > 0 && unknownHops > 0 && dataReadyTargets == 0 {
		message += "已收到跳点响应，但 BGP 前缀数据未就绪。"
	} else if len(matchedASNs) == 0 && len(observedASNs) > 0 {
		message += "已识别到其他 ASN，未命中已配置线路 ASN。"
	} else if respondingHops > 0 && len(matchedASNs) == 0 {
		message += "已收到跳点响应，但未识别到受支持线路 ASN。"
	}
	if firstError != "" {
		const maxErrorRunes = 120
		runes := []rune(firstError)
		if len(runes) > maxErrorRunes {
			firstError = string(runes[:maxErrorRunes]) + "…"
		}
		message += " 错误示例：" + firstError
	}
	return message
}

func lineTraceDestinationTTL(trace LineTraceResult) int {
	destinationTTL := 0
	for _, hop := range trace.Hops {
		if (hop.Destination || hop.ReplyKind == "destination") && hop.TTL > 0 && (destinationTTL == 0 || hop.TTL < destinationTTL) {
			destinationTTL = hop.TTL
		}
	}
	return destinationTTL
}

type premiumRouteTTLGroup struct {
	Responders map[string]string // responder IP -> RIPE validation verdict
}

func premiumRouteLineMetadata(asn string) (routeinfo.PremiumRouteSegment, bool) {
	asn = strings.ToUpper(strings.TrimSpace(asn))
	switch asn {
	case "AS58807":
		return routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国移动", Line: "CMIN2", Color: "mobile", RouteType: "international", RouteTier: "premium"}, true
	case "AS9929":
		return routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国联通", Line: "9929 / CUII", Color: "unicom", RouteType: "backbone", RouteTier: "premium"}, true
	case "AS4809":
		return routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国电信", Line: "CN2", Color: "telecom", RouteType: "backbone", RouteTier: "premium"}, true
	case "AS10099":
		return routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国联通国际", Line: "CUG", Color: "unicom", RouteType: "international", RouteTier: "egress"}, true
	case "AS58453":
		return routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国移动国际", Line: "CMI", Color: "mobile", RouteType: "international", RouteTier: "egress"}, true
	case "AS23764":
		return routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国电信国际", Line: "CTGNet", Color: "telecom", RouteType: "international", RouteTier: "premium"}, true
	case "AS4134":
		return routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国电信", Line: "163", Color: "telecom", RouteTier: "egress"}, true
	case "AS4837":
		return routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国联通", Line: "169", Color: "unicom", RouteTier: "egress"}, true
	case "AS4538":
		return routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国教育网", Line: "CERNET", Color: "cernet", RouteTier: "egress"}, true
	case "AS23910", "AS23911", "AS24348":
		return routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国教育网", Line: "CERNET2", Color: "cernet", RouteTier: "egress"}, true
	case "AS7497":
		return routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国科技网", Line: "CSTNET", Color: "cstnet", RouteTier: "egress"}, true
	case "AS7641":
		return routeinfo.PremiumRouteSegment{ASN: asn, Provider: "中国广电", Line: "CBNET", Color: "broadnet", RouteTier: "egress"}, true
	default:
		return routeinfo.PremiumRouteSegment{}, false
	}
}

// premiumRouteHopDetails preserves every probed TTL position for the result UI.
// One TTL may produce multiple responder records; a timeout placeholder remains
// visible so the interface never mistakes a silent router for a confirmed gap.
func premiumRouteHopDetails(hops []LineTraceHop) []routeinfo.PremiumRouteHop {
	if len(hops) == 0 {
		return nil
	}
	result := make([]routeinfo.PremiumRouteHop, 0, len(hops))
	hasCUII := false
	for _, hop := range hops {
		if hop.ReplyKind == "time_exceeded" && !hop.Destination && strings.EqualFold(strings.TrimSpace(hop.ASN), "AS9929") {
			hasCUII = true
			break
		}
	}
	for _, hop := range hops {
		if hop.TTL <= 0 {
			continue
		}
		detail := routeinfo.PremiumRouteHop{
			TTL: hop.TTL, IP: strings.TrimSpace(hop.IP), ASN: strings.ToUpper(strings.TrimSpace(hop.ASN)),
			Org: strings.TrimSpace(hop.Org), ReplyKind: strings.TrimSpace(hop.ReplyKind),
			RIPEStatus: strings.TrimSpace(hop.RIPEValidation), RTTMillis: hop.RTTMillis,
			TimedOut: hop.TimedOut, Destination: hop.Destination || hop.ReplyKind == "destination",
		}
		if meta, ok := premiumRouteLineMetadata(detail.ASN); ok {
			detail.Line, detail.Provider, detail.Color, detail.RouteType = meta.Line, meta.Provider, meta.Color, meta.RouteType
			detail.RouteTier = routeTierForASN(detail.ASN, hasCUII)
		}
		result = append(result, detail)
	}
	sort.SliceStable(result, func(i, j int) bool {
		if result[i].TTL != result[j].TTL {
			return result[i].TTL < result[j].TTL
		}
		return result[i].IP < result[j].IP
	})
	return result
}

// summarizePremiumRouteTrace groups responses by ASN and TTL. Repeated probes
// or multiple ECMP responders at one TTL count as one hop position, not several.
// Access/transit placement is a relative heuristic based on the first observed
// globally-routable Time Exceeded responder; it does not identify the user's ISP.
func summarizePremiumRouteTrace(trace LineTraceResult) (segments []routeinfo.PremiumRouteSegment, matchedTTLCount, matchedResponderCount, ripeConfirmedTTLCount int, evidenceLevel, verification, position string) {
	target, _ := netip.ParseAddr(strings.TrimSpace(trace.Target.IP))
	byASN := make(map[string]map[int]*premiumRouteTTLGroup)
	allMatchedTTL := make(map[int]map[string]string)
	hasCUII := lineTraceHasCUII(trace)
	firstPublicTTL := 0
	for _, hop := range trace.Hops {
		if !isTransitRouteHop(hop, target) {
			continue
		}
		if isRIPEResourceIP(hop.IP) && (firstPublicTTL == 0 || hop.TTL < firstPublicTTL) {
			firstPublicTTL = hop.TTL
		}
		asn := strings.ToUpper(strings.TrimSpace(hop.ASN))
		if !isRouteEvidenceASN(asn) {
			continue
		}
		if byASN[asn] == nil {
			byASN[asn] = make(map[int]*premiumRouteTTLGroup)
		}
		group := byASN[asn][hop.TTL]
		if group == nil {
			group = &premiumRouteTTLGroup{Responders: make(map[string]string)}
			byASN[asn][hop.TTL] = group
		}
		ip := strings.TrimSpace(hop.IP)
		if ip == "" {
			continue
		}
		group.Responders[ip] = hop.RIPEValidation
		if routeTierForASN(asn, hasCUII) == "premium" {
			if allMatchedTTL[hop.TTL] == nil {
				allMatchedTTL[hop.TTL] = make(map[string]string)
			}
			allMatchedTTL[hop.TTL][ip] = hop.RIPEValidation
		}
	}
	matchedTTLCount = len(allMatchedTTL)
	responderSet := make(map[string]struct{})
	allConfirmedTTL := 0
	anyConflict, anyNotPublic := false, false
	for _, responders := range allMatchedTTL {
		allConfirmed := len(responders) > 0
		for ip, verdict := range responders {
			responderSet[ip] = struct{}{}
			switch verdict {
			case "confirmed":
			case "mismatch", "ambiguous":
				anyConflict = true
				allConfirmed = false
			default:
				allConfirmed = false
				if verdict == "not_public" {
					anyNotPublic = true
				}
			}
		}
		if allConfirmed {
			allConfirmedTTL++
		}
	}
	matchedResponderCount = len(responderSet)
	if matchedTTLCount > 0 {
		evidenceLevel = "single_hop"
		if matchedTTLCount >= 2 {
			evidenceLevel = "multi_hop"
		}
		if anyConflict {
			verification = "conflict"
		} else if allConfirmedTTL == matchedTTLCount {
			verification = "confirmed"
		} else if allConfirmedTTL > 0 {
			verification = "partial"
		} else if anyNotPublic {
			verification = "not_public"
		} else {
			verification = "unverified"
		}
		ripeConfirmedTTLCount = allConfirmedTTL
	}
	if len(byASN) == 0 {
		return
	}
	asns := make([]string, 0, len(byASN))
	for asn := range byASN {
		asns = append(asns, asn)
	}
	// Segment display follows the route's first TTL occurrence, not map order.
	sort.Slice(asns, func(i, j int) bool {
		minTTL := func(asn string) int {
			value := int(^uint(0) >> 1)
			for ttl := range byASN[asn] {
				if ttl < value {
					value = ttl
				}
			}
			return value
		}
		if minTTL(asns[i]) != minTTL(asns[j]) {
			return minTTL(asns[i]) < minTTL(asns[j])
		}
		return asns[i] < asns[j]
	})
	segmentPositions := make(map[string]struct{})
	for _, asn := range asns {
		ttls := make([]int, 0, len(byASN[asn]))
		for ttl := range byASN[asn] {
			ttls = append(ttls, ttl)
		}
		sort.Ints(ttls)
		var current *routeinfo.PremiumRouteSegment
		var segmentResponders map[string]struct{}
		var segmentTTLAllConfirmed map[int]bool
		var segmentConflict, segmentNotPublic bool
		flush := func() {
			if current == nil {
				return
			}
			current.ResponderCount = len(segmentResponders)
			for _, allConfirmed := range segmentTTLAllConfirmed {
				if allConfirmed {
					current.RIPEConfirmedHops++
				}
			}
			if segmentConflict {
				current.RIPEStatus = "conflict"
			} else if current.RIPEConfirmedHops == current.HopCount {
				current.RIPEStatus = "confirmed"
			} else if current.RIPEConfirmedHops > 0 {
				current.RIPEStatus = "partial"
			} else if segmentNotPublic {
				current.RIPEStatus = "not_public"
			} else {
				current.RIPEStatus = "unverified"
			}
			if firstPublicTTL == 0 {
				current.Position = "unknown"
			} else if current.HopStart <= firstPublicTTL+1 {
				current.Position = "access_side"
			} else {
				current.Position = "transit"
			}
			if current.RouteTier == "premium" {
				segmentPositions[current.Position] = struct{}{}
			}
			segments = append(segments, *current)
			current = nil
		}
		for _, ttl := range ttls {
			group := byASN[asn][ttl]
			if current == nil || ttl != current.HopEnd+1 {
				flush()
				meta, _ := premiumRouteLineMetadata(asn)
				meta.RouteTier = routeTierForASN(asn, hasCUII)
				current = &meta
				current.HopStart, current.HopEnd, current.HopCount = ttl, ttl, 1
				segmentResponders = make(map[string]struct{})
				segmentTTLAllConfirmed = make(map[int]bool)
				segmentTTLAllConfirmed[ttl] = len(group.Responders) > 0
				segmentConflict, segmentNotPublic = false, false
			} else {
				current.HopEnd = ttl
				current.HopCount++
				segmentTTLAllConfirmed[ttl] = len(group.Responders) > 0
			}
			for ip, verdict := range group.Responders {
				segmentResponders[ip] = struct{}{}
				switch verdict {
				case "confirmed":
				case "mismatch", "ambiguous":
					segmentConflict = true
					segmentTTLAllConfirmed[ttl] = false
				default:
					segmentTTLAllConfirmed[ttl] = false
					if verdict == "not_public" {
						segmentNotPublic = true
					}
				}
			}
		}
		flush()
	}
	sort.SliceStable(segments, func(i, j int) bool {
		if segments[i].HopStart != segments[j].HopStart {
			return segments[i].HopStart < segments[j].HopStart
		}
		return segments[i].ASN < segments[j].ASN
	})
	if len(segmentPositions) == 1 {
		for value := range segmentPositions {
			position = value
		}
	} else if len(segmentPositions) > 1 {
		position = "mixed"
	} else {
		position = "unknown"
	}
	return
}

// premiumRouteSegmentsFromHops is retained for focused legacy tests and callers;
// full evidence classification requires the complete trace for position/RIPE data.
func premiumRouteSegmentsFromHops(hops []LineTraceHop) []routeinfo.PremiumRouteSegment {
	segments, _, _, _, _, _, _ := summarizePremiumRouteTrace(LineTraceResult{Hops: hops})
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

func tracePremiumRouteResults(ctx context.Context, candidates []latencyTestResult, dataDir string, routeEvidencePrepared bool, maxConcurrent int) []latencyTestResult {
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
	printf("开始线路检测：%d 个唯一结果 IP；同时识别精品线路和普通出口（含教育网、科技网及广电）。\n", uniqueCount)
	progressAt := time.Time{}
	var progressMu sync.Mutex
	traceIPs := TracePremiumRouteIPsWithConcurrency
	if routeEvidencePrepared {
		traceIPs = TracePremiumRouteIPsWithPreparedDataAndConcurrency
	}
	evidence := traceIPs(ctx, ips, dataDir, maxConcurrent, func(done, total int) {
		progressMu.Lock()
		defer progressMu.Unlock()
		now := time.Now()
		if done == 0 || done == total || now.Sub(progressAt) >= 500*time.Millisecond {
			progressAt = now
			message := "正在执行 Go 原生逐跳检测"
			if done > 0 {
				message = fmt.Sprintf("线路检测 %d/%d", done, total)
			}
			emitProgress(Progress{Phase: "premium-route", Done: done, Total: total, Alive: countAlive, Qualified: countQualified, Message: message})
		}
	})
	if diagnostic := PremiumRouteEvidenceDiagnostic(evidence); diagnostic != "" {
		printf("%s\n", diagnostic)
	}
	matchedIPs := make(map[string]struct{})
	loggedHits := make(map[string]struct{})
	portRowsByIP := make(map[string]int)
	for _, item := range candidates {
		if key, ok := canonicalLiteralRouteIP(item.ip); ok {
			portRowsByIP[key]++
		}
	}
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
			item.premiumRouteEvidenceLevel = route.EvidenceLevel
			item.premiumRouteDestinationTTL = route.DestinationTTL
			item.premiumRouteVerification = route.Verification
			item.premiumRoutePosition = route.Position
			item.premiumRouteMatchedTTLCount = route.MatchedTTLCount
			item.premiumRouteMatchedResponders = route.MatchedResponderCount
			item.premiumRouteRIPEConfirmedTTLs = route.RIPEConfirmedTTLCount
			item.premiumRouteSegments = append([]routeinfo.PremiumRouteSegment(nil), route.Segments...)
			item.premiumRouteHopDetails = append([]routeinfo.PremiumRouteHop(nil), route.HopDetails...)
			item.premiumRouteMaxHops = route.MaxHops
			item.routeTargetHit = len(route.Segments) > 0
			if item.routeTargetHit {
				matchedIPs[ipKey] = struct{}{}
				if _, alreadyLogged := loggedHits[ipKey]; !alreadyLogged {
					loggedHits[ipKey] = struct{}{}
					labels := make([]string, 0, len(route.Segments))
					premiumHit := false
					for _, segment := range route.Segments {
						labels = append(labels, segment.Line)
						premiumHit = premiumHit || segment.RouteTier == "premium"
					}
					kind := "普通出口识别"
					if premiumHit {
						kind = "精品线路命中"
					}
					printf("%s：%s -> %s（精品线路 TTL %d；响应 IP %d；RIPE 吻合 TTL %d；位置 %s；测速端口行 %d）。\n", kind, ipKey, strings.Join(labels, " / "), route.MatchedTTLCount, route.MatchedResponderCount, route.RIPEConfirmedTTLCount, route.Position, portRowsByIP[ipKey])
				}
			}
			if route.Error != "" {
				printf("线路探测未完成：%s · %s\n", item.ip, route.Error)
			}
		}
	}
	printf("线路 ASN 识别完成：%d/%d 个唯一 IP 出现支持线路的前缀候选。单跳也保留，多跳按不同 TTL 位置统计；RIPE 复核独立显示吻合/冲突，不作为丢弃单跳候选的硬门槛。接入侧/中途位置仅按首个可观测公网跳点估算，不等同于确认用户宽带 ASN；本结果不代表完整 AS_PATH、去回程或商业线路等级。未命中也不证明路径未经过目标网络。\n", len(matchedIPs), uniqueCount)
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
		selected = append(selected, lineTestTarget{ID: "candidate-" + ip, Name: "测速候选 " + ip, IP: ip, Provider: "Cloudflare 候选", Source: "本机 Go 原生路径探测"})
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
	const automaticRouteWorkers = 12
	sem := make(chan struct{}, automaticRouteWorkers)
	var wg sync.WaitGroup
	opts := LineTraceOptions{MaxHops: 12, ProbeTimeout: 150 * time.Millisecond, MaxConcurrent: automaticRouteWorkers}
	opts.probePacer = newRouteProbePacer(premiumRouteProbeRate)
	printf("候选线路抽样调度：目标 %d · worker 上限 %d · 全局探测速率上限 %d 包/秒。\n", len(selected), min(automaticRouteWorkers, len(selected)), premiumRouteProbeRate)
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
	return loadLineTraceASNPrefixIndexWithCompleteEvidenceGate(dataDir, false)
}

// loadLineTraceASNPrefixIndexWithCompleteEvidenceGate optionally requires complete,
// current caches for every supported route-evidence ASN before exposing route
// prefixes. General/manual route analysis keeps its historical per-ASN behavior.
func loadLineTraceASNPrefixIndexWithCompleteEvidenceGate(dataDir string, requireCompleteEvidence bool) (map[netip.Prefix]candidateASNInfo, int) {
	asnPrefixCacheMu.RLock()
	defer asnPrefixCacheMu.RUnlock()
	index := make(map[netip.Prefix]candidateASNInfo)
	completeEvidenceReady := !requireCompleteEvidence || routeEvidenceBGPOriginCachesReady(dataDir)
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
		if isRouteEvidenceASN(asn) && !completeEvidenceReady {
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
	info, _, ok := matchLineTraceASNPrefixWithPrefix(rawIP, index)
	return info, ok
}

func matchLineTraceASNPrefixWithPrefix(rawIP string, index map[netip.Prefix]candidateASNInfo) (candidateASNInfo, netip.Prefix, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return candidateASNInfo{}, netip.Prefix{}, false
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
			return info, prefix, info.ASN != ""
		}
	}
	return candidateASNInfo{}, netip.Prefix{}, false
}
