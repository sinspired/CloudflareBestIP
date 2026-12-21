//go:build windows

package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	iphlpapiDLL       = syscall.NewLazyDLL("iphlpapi.dll")
	procIcmpCreate    = iphlpapiDLL.NewProc("IcmpCreateFile")
	procIcmp6Create   = iphlpapiDLL.NewProc("Icmp6CreateFile")
	procIcmpClose     = iphlpapiDLL.NewProc("IcmpCloseHandle")
	procIcmpSend      = iphlpapiDLL.NewProc("IcmpSendEcho")
	procIcmp6SendEcho = iphlpapiDLL.NewProc("Icmp6SendEcho2")
)

const (
	windowsIPSuccess            = 0
	windowsIPReqTimedOut        = 11010
	windowsIPTTLExpiredTransit  = 11013
	windowsAFInet6              = 23
	windowsICMPEchoRequestBytes = "CloudflareBestIP-GoRouteTrace"
)

type windowsIPOptionInformation32 struct {
	TTL         uint8
	TOS         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uint32
}

// The IP Helper API uses the 32-bit wire layout for these structures even
// when the caller is a 64-bit process (ICMP_ECHO_REPLY32 / IP_OPTION_INFORMATION32).
type windowsICMPEchoReply32 struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          uint32
	Options       windowsIPOptionInformation32
}

type windowsSockaddrIn6 struct {
	Family   uint16
	Port     uint16
	FlowInfo uint32
	Address  [16]byte
	ScopeID  uint32
}

// IPV6_ADDRESS_EX is the IP Helper reply-buffer layout, not SOCKADDR_IN6.
// sin6_family is intentionally absent: its address bytes begin at offset 6.
// Split flowinfo into two uint16 fields to preserve the native ABI offsets.
type windowsIPv6AddressEx struct {
	Port          uint16
	FlowInfoUpper uint16
	FlowInfoLower uint16
	Address       [16]byte
	ScopeID       uint32
}

type windowsICMPv6EchoReply struct {
	Address       windowsIPv6AddressEx
	Status        uint32
	RoundTripTime uint32
}

// Windows exposes ICMP echo APIs through IP Helper. They create an ICMP
// endpoint without requiring the application to open a raw IP socket.
func traceUDPIPv4(ctx context.Context, target netip.Addr, opts LineTraceOptions) ([]LineTraceHop, bool, error) {
	handle, err := openWindowsICMPHandle(procIcmpCreate, "IcmpCreateFile")
	if err != nil {
		return nil, false, err
	}
	defer procIcmpClose.Call(handle)

	hops, reached, traceErr := traceWindowsICMPEcho(ctx, target, opts, func(ttl, timeoutMS int) (LineTraceHop, uint32, bool, error) {
		if err := opts.probePacer.Wait(ctx); err != nil {
			return LineTraceHop{}, 0, false, err
		}
		return sendWindowsICMPEcho4(handle, target, ttl, timeoutMS)
	})
	return verifyWindowsTraceWithTracert(ctx, target, opts, hops, reached, traceErr)
}

func traceUDPIPv6(ctx context.Context, target netip.Addr, opts LineTraceOptions) ([]LineTraceHop, bool, error) {
	handle, err := openWindowsICMPHandle(procIcmp6Create, "Icmp6CreateFile")
	if err != nil {
		return nil, false, err
	}
	defer procIcmpClose.Call(handle)

	// Icmp6SendEcho2 requires an explicit source sockaddr. A UDP connect only
	// asks the local network stack to select the route/source address; it sends
	// no payload and does not require raw-socket privileges.
	udpConn, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.IP(target.AsSlice()), Port: goTraceFirstPort, Zone: target.Zone()})
	if err != nil {
		return nil, false, fmt.Errorf("为 Windows IPv6 ICMP 选择本地源地址失败: %w", err)
	}
	local, ok := udpConn.LocalAddr().(*net.UDPAddr)
	if !ok || local.IP == nil {
		_ = udpConn.Close()
		return nil, false, fmt.Errorf("为 Windows IPv6 ICMP 取得本地源地址失败")
	}
	source := windowsSockaddrFromUDPAddr(local)
	_ = udpConn.Close()

	hops, reached, traceErr := traceWindowsICMPEcho(ctx, target, opts, func(ttl, timeoutMS int) (LineTraceHop, uint32, bool, error) {
		if err := opts.probePacer.Wait(ctx); err != nil {
			return LineTraceHop{}, 0, false, err
		}
		return sendWindowsICMPEcho6(handle, source, target, ttl, timeoutMS)
	})
	return verifyWindowsTraceWithTracert(ctx, target, opts, hops, reached, traceErr)
}

// A public target reported as reached at TTL=1 is unusual on an ordinary
// routed Internet connection. Verify that specific case with Windows' own
// TRACERT implementation before trusting it as a complete one-hop route.
// This is a secondary check only; ordinary traces continue to use IP Helper.
func verifyWindowsTraceWithTracert(ctx context.Context, target netip.Addr, opts LineTraceOptions, hops []LineTraceHop, reached bool, traceErr error) ([]LineTraceHop, bool, error) {
	if traceErr != nil || !reached || !windowsTraceReachedAtTTL1(hops, target) || !isRIPEResourceIP(target.WithZone("").String()) {
		return hops, reached, traceErr
	}

	fallbackHops, fallbackReached, fallbackDetail, fallbackErr := traceWindowsSystemTracert(ctx, target, opts)
	if fallbackErr == nil {
		foundTransit := windowsTraceHasTransitHop(fallbackHops, target)
		reachedAfterFirstHop := windowsTraceReachedAfterTTL1(fallbackHops, target)
		if reachedAfterFirstHop || (fallbackReached && foundTransit) {
			for i := range fallbackHops {
				fallbackHops[i].ReplyDetail = strings.TrimSpace("Windows tracert.exe secondary verification; " + fallbackHops[i].ReplyDetail)
			}
			return fallbackHops, true, nil
		}
		if foundTransit {
			for i := range fallbackHops {
				fallbackHops[i].ReplyDetail = strings.TrimSpace("Windows tracert.exe secondary verification; " + fallbackHops[i].ReplyDetail)
			}
			// TRACERT may reveal intermediate routers but fail to receive the
			// final echo reply. Keep those route observations without discarding
			// the native IP Helper destination response that triggered this check.
			merged := mergeWindowsTracertWithNativeDestinationEvidence(fallbackHops, hops, target)
			return merged, true, nil
		}
	}

	// Keep the original API result but make the second probe's evidence
	// visible in the per-hop diagnostic line; do not silently claim validation.
	if len(hops) > 0 {
		detail := "Windows tracert.exe secondary verification did not find an intermediate hop"
		if fallbackDetail != "" {
			detail += "; " + fallbackDetail
		}
		if fallbackErr != nil {
			detail += "; error=" + fallbackErr.Error()
		}
		hops[len(hops)-1].ReplyDetail = strings.TrimSpace(hops[len(hops)-1].ReplyDetail + "; " + detail)
	}
	return hops, reached, nil
}

func windowsTraceReachedAtTTL1(hops []LineTraceHop, target netip.Addr) bool {
	for _, hop := range hops {
		if hop.TTL != 1 || !hop.Destination || strings.TrimSpace(hop.IP) == "" {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(hop.IP))
		return err == nil && addr.WithZone("").Unmap() == target.WithZone("").Unmap()
	}
	return false
}

func windowsTraceReachedAfterTTL1(hops []LineTraceHop, target netip.Addr) bool {
	for _, hop := range hops {
		if hop.TTL <= 1 || !hop.Destination || strings.TrimSpace(hop.IP) == "" {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(hop.IP))
		if err == nil && addr.WithZone("").Unmap() == target.WithZone("").Unmap() {
			return true
		}
	}
	return false
}

func windowsTraceHasTransitHop(hops []LineTraceHop, target netip.Addr) bool {
	for _, hop := range hops {
		if hop.IP == "" || hop.TimedOut || hop.ReplyKind == "unreachable" || hop.ReplyKind == "unexpected" {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(hop.IP))
		if err == nil && addr.WithZone("").Unmap() != target.WithZone("").Unmap() {
			return true
		}
	}
	return false
}

func mergeWindowsTracertWithNativeDestinationEvidence(fallbackHops, nativeHops []LineTraceHop, target netip.Addr) []LineTraceHop {
	merged := append([]LineTraceHop(nil), fallbackHops...)
	for _, nativeHop := range nativeHops {
		if nativeHop.TTL != 1 || !nativeHop.Destination || strings.TrimSpace(nativeHop.IP) == "" {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(nativeHop.IP))
		if err != nil || addr.WithZone("").Unmap() != target.WithZone("").Unmap() {
			continue
		}
		nativeHop.ReplyDetail = strings.TrimSpace("IP Helper reported destination at TTL=1; Windows tracert.exe found transit hops but did not reach the target; " + nativeHop.ReplyDetail)
		insertAt := len(merged)
		for index, existing := range merged {
			if existing.TTL > nativeHop.TTL {
				insertAt = index
				break
			}
		}
		merged = append(merged, LineTraceHop{})
		copy(merged[insertAt+1:], merged[insertAt:])
		merged[insertAt] = nativeHop
		break // one destination record is sufficient; probes are deduplicated by the native tracer
	}
	return merged
}

func traceWindowsSystemTracert(ctx context.Context, target netip.Addr, opts LineTraceOptions) ([]LineTraceHop, bool, string, error) {
	// Resolve the executable from the Windows system directory instead of
	// searching PATH first; a PATH entry must not be able to replace the
	// system diagnostic command.
	systemRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if systemRoot == "" {
		systemRoot = strings.TrimSpace(os.Getenv("WINDIR"))
	}
	tracertPath := ""
	if systemRoot != "" {
		candidate := filepath.Join(systemRoot, "System32", "tracert.exe")
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
			tracertPath = candidate
		}
	}
	if tracertPath == "" {
		return nil, false, "Windows system tracert.exe not found under SystemRoot/System32", fmt.Errorf("找不到 Windows 系统 tracert.exe")
	}

	maxHops := opts.MaxHops
	if maxHops <= 0 {
		maxHops = 30
	}
	waitMS := int(opts.ProbeTimeout / time.Duration(normalizedProbesPerHop(opts.ProbesPerHop)) / time.Millisecond)
	if waitMS < 150 {
		waitMS = 150
	}
	if waitMS > 1000 {
		waitMS = 1000
	}
	familyFlag := "-4"
	if target.Is6() {
		familyFlag = "-6"
	}
	cmd := exec.CommandContext(ctx, tracertPath,
		"-d", familyFlag,
		"-h", strconv.Itoa(maxHops),
		"-w", strconv.Itoa(waitMS),
		target.WithZone("").String(),
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, runErr := cmd.Output()
	if ctx.Err() != nil {
		return nil, false, "tracert.exe cancelled", ctx.Err()
	}

	hops, reached := parseWindowsTracertOutput(string(output), target, maxHops)
	stdoutDetail := compactWindowsTraceText(string(output), 900)
	stderrDetail := compactWindowsTraceText(stderr.String(), 300)
	detail := fmt.Sprintf("tracert.exe path=%s wait=%dms output=%q", tracertPath, waitMS, stdoutDetail)
	if stderrDetail != "" {
		detail += fmt.Sprintf(" stderr=%q", stderrDetail)
	}
	if runErr != nil {
		detail += fmt.Sprintf(" exit=%v", runErr)
	}
	if len(hops) == 0 && runErr != nil {
		return nil, false, detail, runErr
	}
	return hops, reached, detail, nil
}

func parseWindowsTracertOutput(output string, target netip.Addr, maxHops int) ([]LineTraceHop, bool) {
	if maxHops <= 0 {
		maxHops = 30
	}
	hops := make([]LineTraceHop, 0, maxHops)
	reached := false
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		ttlToken := strings.Trim(fields[0], ":.,")
		ttl, err := strconv.Atoi(ttlToken)
		if err != nil || ttl < 1 || ttl > maxHops {
			continue
		}

		var responder netip.Addr
		for _, token := range fields[1:] {
			candidate := strings.Trim(token, "[](){}<>,;:")
			if addr, parseErr := netip.ParseAddr(candidate); parseErr == nil {
				responder = addr
				break
			}
		}
		lowerLine := strings.ToLower(line)
		unreachable := strings.Contains(lowerLine, "unreachable") || strings.Contains(line, "不可达") || strings.Contains(line, "无法访问")
		if responder.IsValid() {
			hop := LineTraceHop{TTL: ttl, IP: responder.String(), ReplyKind: "time_exceeded"}
			if unreachable {
				hop.ReplyKind = "unreachable"
			} else if responder.WithZone("").Unmap() == target.WithZone("").Unmap() {
				hop.ReplyKind = "destination"
				hop.Destination = true
				reached = true
			}
			hops = append(hops, hop)
		} else {
			hops = append(hops, LineTraceHop{TTL: ttl, TimedOut: true, ReplyKind: "timeout", ReplyDetail: "tracert.exe received no address for this TTL"})
		}
		if reached {
			break
		}
	}
	return hops, reached
}

func compactWindowsTraceText(value string, limit int) string {
	value = strings.Join(strings.Fields(value), " ")
	if limit > 0 && len(value) > limit {
		value = value[:limit] + "…"
	}
	return value
}

func windowsSockaddrFromUDPAddr(addr *net.UDPAddr) windowsSockaddrIn6 {
	var result windowsSockaddrIn6
	result.Family = windowsAFInet6
	if ip := addr.IP.To16(); ip != nil {
		copy(result.Address[:], ip)
	}
	if addr.Zone != "" {
		if index, err := strconv.ParseUint(addr.Zone, 10, 32); err == nil {
			result.ScopeID = uint32(index)
		} else if iface, err := net.InterfaceByName(addr.Zone); err == nil {
			result.ScopeID = uint32(iface.Index)
		}
	}
	return result
}

func openWindowsICMPHandle(proc *syscall.LazyProc, name string) (uintptr, error) {
	if err := proc.Find(); err != nil {
		return 0, fmt.Errorf("Windows ICMP API %s 不可用: %w", name, err)
	}
	handle, _, callErr := proc.Call()
	if handle == 0 || handle == ^uintptr(0) {
		if callErr == syscall.Errno(0) {
			callErr = syscall.EINVAL
		}
		return 0, fmt.Errorf("打开 Windows ICMP 句柄 %s 失败: %w", name, callErr)
	}
	return handle, nil
}

func traceWindowsICMPEcho(ctx context.Context, target netip.Addr, opts LineTraceOptions, probe func(ttl, timeoutMS int) (LineTraceHop, uint32, bool, error)) ([]LineTraceHop, bool, error) {
	probeCount := normalizedProbesPerHop(opts.ProbesPerHop)
	maxHops := opts.MaxHops
	if maxHops <= 0 {
		maxHops = 30
	}
	intervalBudget := time.Duration(probeCount-1) * goTraceProbeInterval
	perProbeTimeout := (opts.ProbeTimeout - intervalBudget) / time.Duration(probeCount)
	if perProbeTimeout <= 0 {
		perProbeTimeout = opts.ProbeTimeout / time.Duration(probeCount)
	}
	if perProbeTimeout <= 0 {
		perProbeTimeout = 100 * time.Millisecond
	}
	timeoutMS := int((perProbeTimeout + time.Millisecond - 1) / time.Millisecond)
	if timeoutMS < 1 {
		timeoutMS = 1
	}
	if timeoutMS > 10000 {
		timeoutMS = 10000
	}

	hops := make([]LineTraceHop, 0, maxHops)
	for ttl := 1; ttl <= maxHops; ttl++ {
		if err := ctx.Err(); err != nil {
			return hops, false, err
		}
		observed := make([]LineTraceHop, 0, probeCount)
		seen := make(map[string]struct{}, probeCount)
		probeDiagnostics := make([]string, 0, probeCount)
		reached := false
		for probeIndex := 0; probeIndex < probeCount; probeIndex++ {
			if err := ctx.Err(); err != nil {
				return hops, false, err
			}
			if probeIndex > 0 {
				timer := time.NewTimer(goTraceProbeInterval)
				select {
				case <-ctx.Done():
					timer.Stop()
					return hops, false, ctx.Err()
				case <-timer.C:
				}
			}
			hop, status, received, err := probe(ttl, timeoutMS)
			if err != nil {
				return hops, false, err
			}
			if !received || strings.TrimSpace(hop.IP) == "" {
				detail := strings.TrimSpace(hop.ReplyDetail)
				if detail == "" {
					detail = fmt.Sprintf("status=%d no responder", status)
				}
				probeDiagnostics = append(probeDiagnostics, fmt.Sprintf("probe%d=no-reply(%s)", probeIndex+1, detail))
				continue
			}
			hop.TTL = ttl
			hop.ProbeIndex = probeIndex + 1
			hop.TimedOut = false
			apiReplyDetail := strings.TrimSpace(hop.ReplyDetail)
			replyAddr, parseErr := netip.ParseAddr(strings.TrimSpace(hop.IP))
			switch status {
			case windowsIPTTLExpiredTransit:
				hop.ReplyKind = "time_exceeded"
				hop.ReplyDetail = fmt.Sprintf("Windows IP_STATUS=IP_TTL_EXPIRED_TRANSIT(11013) requestedTTL=%d", ttl)
			case windowsIPSuccess:
				if parseErr == nil && replyAddr.Unmap() == target.Unmap() {
					hop.ReplyKind = "destination"
					hop.ReplyDetail = fmt.Sprintf("Windows IP_STATUS=IP_SUCCESS(0) requestedTTL=%d", ttl)
					hop.Destination = true
					reached = true
				} else {
					hop.ReplyKind = "unexpected"
					hop.ReplyDetail = fmt.Sprintf("IP_SUCCESS returned non-target address %s requestedTTL=%d", hop.IP, ttl)
				}
			default:
				hop.ReplyKind = "unreachable"
				hop.ReplyDetail = fmt.Sprintf("Windows IP_STATUS=%d (%s) requestedTTL=%d", status, windowsIPStatusName(status), ttl)
			}
			if apiReplyDetail != "" {
				hop.ReplyDetail += "; " + apiReplyDetail
			}
			probeDiagnostics = append(probeDiagnostics, fmt.Sprintf("probe%d=%s status=%d responder=%s", probeIndex+1, hop.ReplyKind, status, hop.IP))
			key := hop.IP + "/" + hop.ReplyKind
			if _, duplicate := seen[key]; !duplicate {
				seen[key] = struct{}{}
				observed = append(observed, hop)
			}
		}
		if len(observed) == 0 {
			hops = append(hops, LineTraceHop{TTL: ttl, TimedOut: true, ReplyKind: "timeout", ReplyDetail: strings.Join(probeDiagnostics, " | ")})
		} else {
			observed[0].ReplyDetail += "; probes=[" + strings.Join(probeDiagnostics, " | ") + "]"
			hops = append(hops, observed...)
		}
		if reached {
			return hops, true, nil
		}
	}
	return hops, false, nil
}

func isWindowsICMPNoReplyError(err error) bool {
	if err == nil {
		return true
	}
	errno, ok := err.(syscall.Errno)
	if !ok {
		return false
	}
	// Only an actual request timeout (or an empty last-error value) is a
	// silent probe. Network-unreachable, bad-route, packet-too-big, access
	// and malformed-request statuses are not silently relabelled as timeout.
	code := uint32(errno)
	return code == 0 || code == windowsIPReqTimedOut || code == 10060 // WSAETIMEDOUT
}

func windowsLastErrorCode(err error) uint32 {
	if errno, ok := err.(syscall.Errno); ok {
		return uint32(errno)
	}
	return 0
}

func windowsICMPNoReplyDetail(api string, ttl int, err error) string {
	return fmt.Sprintf("%s requestedTTL=%d replyCount=0 GetLastError=%d (%v)", api, ttl, windowsLastErrorCode(err), err)
}

func windowsIPStatusName(status uint32) string {
	switch status {
	case windowsIPSuccess:
		return "IP_SUCCESS"
	case 11002:
		return "IP_DEST_NET_UNREACHABLE"
	case 11003:
		return "IP_DEST_HOST_UNREACHABLE"
	case 11004:
		return "IP_DEST_PROT_UNREACHABLE"
	case 11005:
		return "IP_DEST_PORT_UNREACHABLE"
	case 11009:
		return "IP_PACKET_TOO_BIG"
	case windowsIPReqTimedOut:
		return "IP_REQ_TIMED_OUT"
	case windowsIPTTLExpiredTransit:
		return "IP_TTL_EXPIRED_TRANSIT"
	case 11014:
		return "IP_TTL_EXPIRED_REASSEM"
	case 11050:
		return "IP_GENERAL_FAILURE"
	default:
		return "IP_STATUS_UNKNOWN"
	}
}

// IPV6_ADDRESS_EX.sin6_scope_id is documented in network byte order. The
// Windows hosts supported here are little-endian, so reverse the uint32 after
// loading it from the reply buffer before formatting a zone-qualified address.
func windowsIPv6ReplyScopeID(address windowsIPv6AddressEx) uint32 {
	var raw [4]byte
	binary.LittleEndian.PutUint32(raw[:], address.ScopeID)
	return binary.BigEndian.Uint32(raw[:])
}

func sendWindowsICMPEcho4(handle uintptr, target netip.Addr, ttl, timeoutMS int) (LineTraceHop, uint32, bool, error) {
	address := target.Unmap().As4()
	// IPAddr is an in-memory network-order address; LittleEndian preserves the
	// address byte sequence on Windows' little-endian architectures.
	destination := binary.LittleEndian.Uint32(address[:])
	request := []byte(windowsICMPEchoRequestBytes)
	options := windowsIPOptionInformation32{TTL: uint8(ttl)}
	replyBuffer := make([]byte, 1024)
	count, _, callErr := procIcmpSend.Call(
		handle,
		uintptr(destination),
		uintptr(unsafe.Pointer(&request[0])),
		uintptr(uint16(len(request))),
		uintptr(unsafe.Pointer(&options)),
		uintptr(unsafe.Pointer(&replyBuffer[0])),
		uintptr(uint32(len(replyBuffer))),
		uintptr(uint32(timeoutMS)),
	)
	runtime.KeepAlive(request)
	runtime.KeepAlive(options)
	runtime.KeepAlive(replyBuffer)
	if count == 0 {
		if isWindowsICMPNoReplyError(callErr) {
			return LineTraceHop{ReplyDetail: windowsICMPNoReplyDetail("IcmpSendEcho", ttl, callErr)}, windowsIPReqTimedOut, false, nil
		}
		return LineTraceHop{}, 0, false, fmt.Errorf("Windows IcmpSendEcho requestedTTL=%d replyCount=0 GetLastError=%d: %w", ttl, windowsLastErrorCode(callErr), callErr)
	}
	reply := (*windowsICMPEchoReply32)(unsafe.Pointer(&replyBuffer[0]))
	var ipBytes [4]byte
	binary.LittleEndian.PutUint32(ipBytes[:], reply.Address)
	hopIP := netip.AddrFrom4(ipBytes)
	if reply.Address == 0 {
		return LineTraceHop{ReplyDetail: fmt.Sprintf("IcmpSendEcho replyCount=%d requestedTTL=%d replyAddress=0 status=%d", count, ttl, reply.Status)}, reply.Status, false, nil
	}
	return LineTraceHop{IP: hopIP.String(), RTTMillis: float64(reply.RoundTripTime), ReplyDetail: fmt.Sprintf("IcmpSendEcho replyCount=%d", count)}, reply.Status, true, nil
}

func sendWindowsICMPEcho6(handle uintptr, source windowsSockaddrIn6, target netip.Addr, ttl, timeoutMS int) (LineTraceHop, uint32, bool, error) {
	destination := windowsSockaddrIn6{Family: windowsAFInet6, Address: target.As16()}
	if zone := target.Zone(); zone != "" {
		if index, err := strconv.ParseUint(zone, 10, 32); err == nil {
			destination.ScopeID = uint32(index)
		} else if iface, err := net.InterfaceByName(zone); err == nil {
			destination.ScopeID = uint32(iface.Index)
		}
	}
	request := []byte(windowsICMPEchoRequestBytes)
	options := windowsIPOptionInformation32{TTL: uint8(ttl)}
	replyBuffer := make([]byte, 1024)
	count, _, callErr := procIcmp6SendEcho.Call(
		handle,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&source)),
		uintptr(unsafe.Pointer(&destination)),
		uintptr(unsafe.Pointer(&request[0])),
		uintptr(uint16(len(request))),
		uintptr(unsafe.Pointer(&options)),
		uintptr(unsafe.Pointer(&replyBuffer[0])),
		uintptr(uint32(len(replyBuffer))),
		uintptr(uint32(timeoutMS)),
	)
	runtime.KeepAlive(source)
	runtime.KeepAlive(destination)
	runtime.KeepAlive(request)
	runtime.KeepAlive(options)
	runtime.KeepAlive(replyBuffer)
	if count == 0 {
		if isWindowsICMPNoReplyError(callErr) {
			return LineTraceHop{ReplyDetail: windowsICMPNoReplyDetail("Icmp6SendEcho2", ttl, callErr)}, windowsIPReqTimedOut, false, nil
		}
		return LineTraceHop{}, 0, false, fmt.Errorf("Windows Icmp6SendEcho2 requestedHopLimit=%d replyCount=0 GetLastError=%d: %w", ttl, windowsLastErrorCode(callErr), callErr)
	}
	reply := (*windowsICMPv6EchoReply)(unsafe.Pointer(&replyBuffer[0]))
	hopIP := netip.AddrFrom16(reply.Address.Address)
	scopeID := windowsIPv6ReplyScopeID(reply.Address)
	if scopeID != 0 && hopIP.IsLinkLocalUnicast() {
		hopIP = hopIP.WithZone(strconv.FormatUint(uint64(scopeID), 10))
	}
	if !hopIP.IsValid() || hopIP.IsUnspecified() {
		return LineTraceHop{ReplyDetail: fmt.Sprintf("Icmp6SendEcho2 replyCount=%d requestedHopLimit=%d invalidReply status=%d", count, ttl, reply.Status)}, reply.Status, false, nil
	}
	return LineTraceHop{IP: hopIP.String(), RTTMillis: float64(reply.RoundTripTime), ReplyDetail: fmt.Sprintf("Icmp6SendEcho2 replyCount=%d", count)}, reply.Status, true, nil
}
