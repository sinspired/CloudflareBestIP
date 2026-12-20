//go:build darwin || ios

package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// Apple platforms provide non-privileged ICMP datagram sockets. Unlike raw
// IP sockets, SOCK_DGRAM + IPPROTO_ICMP/ICMPV6 does not require CAP_NET_RAW or
// an elevated process. The UDP socket sends probes with per-packet TTL/HopLimit;
// the ICMP datagram socket receives the resulting Time Exceeded messages.
// Some managed networks / OS policy profiles may still suppress ICMP errors,
// which is reported as a silent trace rather than a permission failure.
func traceUDPIPv4(ctx context.Context, target netip.Addr, opts LineTraceOptions) ([]LineTraceHop, bool, error) {
	icmpConn, err := openAppleICMPPacketConn(false)
	if err != nil {
		return nil, false, fmt.Errorf("打开 Apple 非特权 IPv4 ICMP datagram socket 失败: %w", err)
	}
	defer icmpConn.Close()

	udpConn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, false, fmt.Errorf("创建 Go UDPv4 探测套接字失败: %w", err)
	}
	defer udpConn.Close()
	packetConn := ipv4.NewPacketConn(udpConn)
	localPort := udpConn.LocalAddr().(*net.UDPAddr).Port
	probeCount := normalizedProbesPerHop(opts.ProbesPerHop)
	destination := &net.UDPAddr{IP: net.IP(target.AsSlice()), Port: goTraceFirstPort}
	return traceUDPHops(ctx, opts, func(ttl, probeIndex int) (time.Time, error) {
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
	}, func(ttl int, remotePorts []int, sentAt map[int]time.Time, deadline time.Time) ([]LineTraceHop, bool, error) {
		return readIPv4RouteReplies(ctx, icmpConn, target, localPort, remotePorts, ttl, sentAt, deadline)
	})
}

func traceUDPIPv6(ctx context.Context, target netip.Addr, opts LineTraceOptions) ([]LineTraceHop, bool, error) {
	icmpConn, err := openAppleICMPPacketConn(true)
	if err != nil {
		return nil, false, fmt.Errorf("打开 Apple 非特权 IPv6 ICMP datagram socket 失败: %w", err)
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
	destination := &net.UDPAddr{IP: net.IP(target.AsSlice()), Port: goTraceFirstPort, Zone: target.Zone()}
	return traceUDPHops(ctx, opts, func(ttl, probeIndex int) (time.Time, error) {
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
	}, func(ttl int, remotePorts []int, sentAt map[int]time.Time, deadline time.Time) ([]LineTraceHop, bool, error) {
		return readIPv6RouteReplies(ctx, icmpConn, target, localPort, remotePorts, ttl, sentAt, deadline)
	})
}

func openAppleICMPPacketConn(useIPv6 bool) (net.PacketConn, error) {
	family, protocol := unix.AF_INET, unix.IPPROTO_ICMP
	name := "apple-icmp4"
	if useIPv6 {
		family, protocol = unix.AF_INET6, unix.IPPROTO_ICMPV6
		name = "apple-icmp6"
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM, protocol)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("将 ICMP socket 转为 Go 文件句柄失败")
	}
	conn, connErr := net.FilePacketConn(file)
	closeErr := file.Close() // FilePacketConn duplicates the descriptor.
	if connErr != nil {
		return nil, connErr
	}
	if closeErr != nil {
		_ = conn.Close()
		return nil, closeErr
	}
	return &appleICMPPacketConn{PacketConn: conn, stripIPv4Header: !useIPv6}, nil
}

type appleICMPPacketConn struct {
	net.PacketConn
	stripIPv4Header bool
}

func (c *appleICMPPacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	// macOS' non-privileged IPv4 ICMP socket delivers the complete IPv4 packet
	// (header + ICMP); IPv6 delivers the ICMPv6 payload. Give the shared parser
	// the same ICMP-only representation on both families.
	raw := make([]byte, len(buffer)+60)
	n, peer, err := c.PacketConn.ReadFrom(raw)
	if err != nil {
		return 0, peer, err
	}
	if n > len(raw) {
		return 0, peer, fmt.Errorf("Apple ICMP 接收数据长度异常: %d", n)
	}
	payload := raw[:n]
	if c.stripIPv4Header {
		payload, err = stripAppleIPv4Header(payload)
		if err != nil {
			return 0, peer, err
		}
	}
	if len(payload) > len(buffer) {
		return 0, peer, fmt.Errorf("Apple ICMP 响应超过接收缓冲区: %d > %d", len(payload), len(buffer))
	}
	return copy(buffer, payload), peer, nil
}

func stripAppleIPv4Header(packet []byte) ([]byte, error) {
	if len(packet) == 0 || packet[0]>>4 != 4 {
		return packet, nil
	}
	headerLen := int(packet[0]&0x0f) * 4
	if headerLen < 20 || len(packet) < headerLen+8 {
		return nil, fmt.Errorf("Apple IPv4 ICMP 响应头部不完整: packet=%d header=%d", len(packet), headerLen)
	}
	return packet[headerLen:], nil
}
