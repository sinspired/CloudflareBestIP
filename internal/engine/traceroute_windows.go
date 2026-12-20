//go:build windows

package engine

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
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

	return traceWindowsICMPEcho(ctx, target, opts, func(ttl, timeoutMS int) (LineTraceHop, uint32, bool, error) {
		if err := opts.probePacer.Wait(ctx); err != nil {
			return LineTraceHop{}, 0, false, err
		}
		return sendWindowsICMPEcho4(handle, target, ttl, timeoutMS)
	})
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

	return traceWindowsICMPEcho(ctx, target, opts, func(ttl, timeoutMS int) (LineTraceHop, uint32, bool, error) {
		if err := opts.probePacer.Wait(ctx); err != nil {
			return LineTraceHop{}, 0, false, err
		}
		return sendWindowsICMPEcho6(handle, source, target, ttl, timeoutMS)
	})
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
				continue
			}
			hop.TTL = ttl
			hop.ProbeIndex = probeIndex + 1
			hop.TimedOut = false
			replyAddr, parseErr := netip.ParseAddr(strings.TrimSpace(hop.IP))
			switch status {
			case windowsIPTTLExpiredTransit:
				hop.ReplyKind = "time_exceeded"
				hop.ReplyDetail = "Windows IP_STATUS=IP_TTL_EXPIRED_TRANSIT(11013)"
			case windowsIPSuccess:
				if parseErr == nil && replyAddr.Unmap() == target.Unmap() {
					hop.ReplyKind = "destination"
					hop.ReplyDetail = "Windows IP_STATUS=IP_SUCCESS(0)"
					hop.Destination = true
					reached = true
				} else {
					hop.ReplyKind = "unexpected"
					hop.ReplyDetail = fmt.Sprintf("IP_SUCCESS returned non-target address %s", hop.IP)
				}
			default:
				hop.ReplyKind = "unreachable"
				hop.ReplyDetail = fmt.Sprintf("Windows IP_STATUS=%d (%s)", status, windowsIPStatusName(status))
			}
			key := hop.IP + "/" + hop.ReplyKind
			if _, duplicate := seen[key]; !duplicate {
				seen[key] = struct{}{}
				observed = append(observed, hop)
			}
		}
		if len(observed) == 0 {
			hops = append(hops, LineTraceHop{TTL: ttl, TimedOut: true})
		} else {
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
			return LineTraceHop{}, windowsIPReqTimedOut, false, nil
		}
		return LineTraceHop{}, 0, false, fmt.Errorf("Windows IcmpSendEcho 调用失败: %w", callErr)
	}
	reply := (*windowsICMPEchoReply32)(unsafe.Pointer(&replyBuffer[0]))
	var ipBytes [4]byte
	binary.LittleEndian.PutUint32(ipBytes[:], reply.Address)
	hopIP := netip.AddrFrom4(ipBytes)
	if reply.Address == 0 {
		return LineTraceHop{}, reply.Status, false, nil
	}
	return LineTraceHop{IP: hopIP.String(), RTTMillis: float64(reply.RoundTripTime)}, reply.Status, true, nil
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
			return LineTraceHop{}, windowsIPReqTimedOut, false, nil
		}
		return LineTraceHop{}, 0, false, fmt.Errorf("Windows Icmp6SendEcho2 调用失败: %w", callErr)
	}
	reply := (*windowsICMPv6EchoReply)(unsafe.Pointer(&replyBuffer[0]))
	hopIP := netip.AddrFrom16(reply.Address.Address)
	scopeID := windowsIPv6ReplyScopeID(reply.Address)
	if scopeID != 0 && hopIP.IsLinkLocalUnicast() {
		hopIP = hopIP.WithZone(strconv.FormatUint(uint64(scopeID), 10))
	}
	if !hopIP.IsValid() || hopIP.IsUnspecified() {
		return LineTraceHop{}, reply.Status, false, nil
	}
	return LineTraceHop{IP: hopIP.String(), RTTMillis: float64(reply.RoundTripTime)}, reply.Status, true, nil
}
