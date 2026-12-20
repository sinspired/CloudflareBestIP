//go:build linux || android

package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// Linux and Android can receive ICMP errors on the UDP socket's error queue.
// IP_RECVERR/IPV6_RECVERR are ordinary UDP socket options and do not require
// CAP_NET_RAW, unlike an ip4:icmp or ip6:ipv6-icmp raw socket.
func traceUDPIPv4(ctx context.Context, target netip.Addr, opts LineTraceOptions) ([]LineTraceHop, bool, error) {
	hops, reached, err := traceUDPErrorQueue(ctx, target, opts, false)
	if err == nil || ctx.Err() != nil {
		return hops, reached, err
	}
	if len(hops) > 0 {
		return hops, false, fmt.Errorf("UDP ICMP 错误队列在收到部分跳点后失败，保留已观测路径；不回退到需要 CAP_NET_RAW 的原始 ICMP: %w", err)
	}
	return nil, false, fmt.Errorf("Go UDP ICMP 错误队列不可用；为避免要求 CAP_NET_RAW，不尝试原始 ICMP 回退: %w", err)
}

func traceUDPIPv6(ctx context.Context, target netip.Addr, opts LineTraceOptions) ([]LineTraceHop, bool, error) {
	hops, reached, err := traceUDPErrorQueue(ctx, target, opts, true)
	if err == nil || ctx.Err() != nil {
		return hops, reached, err
	}
	if len(hops) > 0 {
		return hops, false, fmt.Errorf("UDP ICMPv6 错误队列在收到部分跳点后失败，保留已观测路径；不回退到需要 CAP_NET_RAW 的原始 ICMPv6: %w", err)
	}
	return nil, false, fmt.Errorf("Go UDP ICMPv6 错误队列不可用；为避免要求 CAP_NET_RAW，不尝试原始 ICMPv6 回退: %w", err)
}

func traceUDPErrorQueue(ctx context.Context, target netip.Addr, opts LineTraceOptions, useIPv6 bool) ([]LineTraceHop, bool, error) {
	network := "udp4"
	if useIPv6 {
		network = "udp6"
	}
	udpConn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, false, fmt.Errorf("创建 Go UDP 探测套接字失败: %w", err)
	}
	defer udpConn.Close()
	if err := enableUDPErrorQueue(udpConn, useIPv6); err != nil {
		return nil, false, fmt.Errorf("启用 UDP ICMP 错误队列失败（无需 CAP_NET_RAW；当前内核/系统可能不支持）: %w", err)
	}

	probeCount := normalizedProbesPerHop(opts.ProbesPerHop)
	destination := &net.UDPAddr{IP: net.IP(target.AsSlice()), Port: goTraceFirstPort, Zone: target.Zone()}
	var send routeProbeSender
	if useIPv6 {
		packetConn := ipv6.NewPacketConn(udpConn)
		send = func(ttl, probeIndex int) (time.Time, error) {
			if err := opts.probePacer.Wait(ctx); err != nil {
				return time.Time{}, err
			}
			if err := packetConn.SetHopLimit(ttl); err != nil {
				return time.Time{}, fmt.Errorf("设置 IPv6 HopLimit=%d 失败: %w", ttl, err)
			}
			destination.Port = goTraceFirstPort + (ttl-1)*probeCount + probeIndex
			sentAt := time.Now()
			_, err := udpConn.WriteToUDP([]byte("CloudflareBestIP-GoRouteTrace"), destination)
			return sentAt, err
		}
	} else {
		packetConn := ipv4.NewPacketConn(udpConn)
		send = func(ttl, probeIndex int) (time.Time, error) {
			if err := opts.probePacer.Wait(ctx); err != nil {
				return time.Time{}, err
			}
			if err := packetConn.SetTTL(ttl); err != nil {
				return time.Time{}, fmt.Errorf("设置 IPv4 TTL=%d 失败: %w", ttl, err)
			}
			destination.Port = goTraceFirstPort + (ttl-1)*probeCount + probeIndex
			sentAt := time.Now()
			_, err := udpConn.WriteToUDP([]byte("CloudflareBestIP-GoRouteTrace"), destination)
			return sentAt, err
		}
	}

	return traceUDPHops(ctx, opts, send, func(ttl int, remotePorts []int, sentAt map[int]time.Time, deadline time.Time) ([]LineTraceHop, bool, error) {
		return readUDPErrorQueueReplies(ctx, udpConn, target, remotePorts, ttl, sentAt, deadline, useIPv6)
	})
}

func enableUDPErrorQueue(conn *net.UDPConn, useIPv6 bool) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var socketErr error
	controlErr := rawConn.Control(func(fd uintptr) {
		level, option := unix.SOL_IP, 11 // IP_RECVERR
		if useIPv6 {
			level, option = unix.IPPROTO_IPV6, 25 // IPV6_RECVERR
		}
		socketErr = unix.SetsockoptInt(int(fd), level, option, 1)
	})
	if controlErr != nil {
		return controlErr
	}
	return socketErr
}

func readUDPErrorQueueReplies(ctx context.Context, conn *net.UDPConn, target netip.Addr, remotePorts []int, ttl int, sentAt map[int]time.Time, deadline time.Time, useIPv6 bool) ([]LineTraceHop, bool, error) {
	allowedPorts := make(map[int]struct{}, len(remotePorts))
	for _, port := range remotePorts {
		allowedPorts[port] = struct{}{}
	}
	seenPorts := make(map[int]struct{}, len(remotePorts))
	seenHops := make(map[string]struct{}, len(remotePorts))
	hops := make([]LineTraceHop, 0, len(remotePorts))
	payload := make([]byte, goTraceMaxPacket)
	oob := make([]byte, 256)
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return nil, false, fmt.Errorf("获取 UDP socket 原生句柄失败: %w", err)
	}

	for time.Now().Before(deadline) && len(seenPorts) < len(allowedPorts) {
		if err := ctx.Err(); err != nil {
			return hops, false, err
		}
		// A short poll interval makes context cancellation responsive without
		// spinning while waiting for the kernel's asynchronous error queue.
		readDeadline := time.Now().Add(100 * time.Millisecond)
		if deadline.Before(readDeadline) {
			readDeadline = deadline
		}
		if err := conn.SetReadDeadline(readDeadline); err != nil {
			return hops, false, fmt.Errorf("设置 UDP 错误队列读取期限失败: %w", err)
		}

		var (
			n, oobn  int
			from     unix.Sockaddr
			recvErr  error
			received bool
		)
		pollErr := rawConn.Read(func(fd uintptr) bool {
			n, oobn, _, from, recvErr = unix.Recvmsg(int(fd), payload, oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
			if errors.Is(recvErr, unix.EAGAIN) || errors.Is(recvErr, unix.EWOULDBLOCK) {
				recvErr = nil
				return false
			}
			received = true
			return true
		})
		if pollErr != nil {
			if netErr, ok := pollErr.(net.Error); ok && netErr.Timeout() {
				continue
			}
			if ctx.Err() != nil {
				return hops, false, ctx.Err()
			}
			return hops, false, fmt.Errorf("读取 UDP ICMP 错误队列失败: %w", pollErr)
		}
		if !received {
			continue
		}
		if recvErr != nil {
			return hops, false, fmt.Errorf("读取 UDP ICMP 错误队列失败: %w", recvErr)
		}
		if n < 0 || oobn <= 0 || oobn > len(oob) {
			continue
		}
		remotePort, matchesTarget := udpErrorQueueDestination(from, target, useIPv6)
		if !matchesTarget {
			continue
		}
		if _, ok := allowedPorts[remotePort]; !ok {
			continue
		}
		reply, ok := parseUDPErrorQueueReply(oob[:oobn], useIPv6)
		if !ok || !reply.Address.IsValid() {
			continue
		}
		seenPorts[remotePort] = struct{}{}
		hopIP := reply.Address.String()
		reached := reply.Kind == "port_unreachable" && reply.Address.Unmap() == target.Unmap()
		replyKind := reply.Kind
		if reached {
			replyKind = "destination"
		}
		key := hopIP + "/" + replyKind
		if _, duplicate := seenHops[key]; !duplicate {
			seenHops[key] = struct{}{}
			hops = append(hops, LineTraceHop{TTL: ttl, IP: hopIP, ReplyKind: replyKind, ReplyDetail: reply.Detail, ProbePort: remotePort, Destination: reached, RTTMillis: float64(time.Since(sentAt[remotePort]).Microseconds()) / 1000})
		}
		if reached {
			return hops, true, nil
		}
	}
	return hops, false, nil
}

func udpErrorQueueDestination(from unix.Sockaddr, target netip.Addr, useIPv6 bool) (int, bool) {
	if useIPv6 {
		addr, ok := from.(*unix.SockaddrInet6)
		if !ok || netip.AddrFrom16(addr.Addr) != target.WithZone("") {
			return 0, false
		}
		return addr.Port, true
	}
	addr, ok := from.(*unix.SockaddrInet4)
	if !ok || netip.AddrFrom4(addr.Addr) != target.Unmap() {
		return 0, false
	}
	return addr.Port, true
}

// udpErrorQueueReply describes an ICMP error correlated to one of our UDP
// probes. Only Time Exceeded (code 0) is accepted as a transit router. A UDP
// Port Unreachable from the destination proves arrival, but is not an
// intermediate carrier hop.
type udpErrorQueueReply struct {
	Address netip.Addr
	Kind    string
	Detail  string
}

func parseUDPErrorQueueReply(oob []byte, useIPv6 bool) (udpErrorQueueReply, bool) {
	messages, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return udpErrorQueueReply{}, false
	}
	for _, message := range messages {
		if len(message.Data) < 16 {
			continue
		}
		data := message.Data
		var (
			family   int
			addrOff  int
			addrSize int
			kind     string
			detail   string
		)
		if useIPv6 {
			if message.Header.Level != unix.IPPROTO_IPV6 || message.Header.Type != 25 || data[4] != 3 {
				continue
			}
			family, addrOff, addrSize = unix.AF_INET6, 24, 16
			switch data[5] {
			case 3: // ICMP6_TIME_EXCEEDED
				if data[6] != 0 { // fragment reassembly timeout is not a transit hop
					continue
				}
				kind = "time_exceeded"
			case 1: // ICMP6_DST_UNREACH
				kind = "port_unreachable"
				if data[6] != 4 { // only UDP port unreachable proves target arrival
					kind = "unreachable"
				}
			default:
				continue
			}
			detail = fmt.Sprintf("ICMPv6 type=%d code=%d", data[5], data[6])
		} else {
			if message.Header.Level != unix.SOL_IP || message.Header.Type != 11 || data[4] != 2 {
				continue
			}
			family, addrOff, addrSize = unix.AF_INET, 20, 4
			switch data[5] {
			case 11: // ICMP_TIME_EXCEEDED
				if data[6] != 0 {
					continue
				}
				kind = "time_exceeded"
			case 3: // ICMP_DEST_UNREACH
				kind = "port_unreachable"
				if data[6] != 3 { // ICMP_PORT_UNREACH
					kind = "unreachable"
				}
			default:
				continue
			}
			detail = fmt.Sprintf("ICMPv4 type=%d code=%d", data[5], data[6])
		}
		if len(data) < addrOff+addrSize || binary.NativeEndian.Uint16(data[16:18]) != uint16(family) {
			continue
		}
		if useIPv6 {
			var bytes [16]byte
			copy(bytes[:], data[addrOff:addrOff+addrSize])
			return udpErrorQueueReply{Address: netip.AddrFrom16(bytes), Kind: kind, Detail: detail}, true
		}
		var bytes [4]byte
		copy(bytes[:], data[addrOff:addrOff+addrSize])
		return udpErrorQueueReply{Address: netip.AddrFrom4(bytes), Kind: kind, Detail: detail}, true
	}
	return udpErrorQueueReply{}, false
}
