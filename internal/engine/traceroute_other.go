//go:build !windows && !linux && !android && !darwin && !ios

package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Platforms without an unprivileged UDP error queue use the portable raw ICMP
// implementation. Permission failures are reported explicitly to the caller.
func traceUDPIPv4(ctx context.Context, target netip.Addr, opts LineTraceOptions) ([]LineTraceHop, bool, error) {
	return traceUDPIPv4Raw(ctx, target, opts)
}

func traceUDPIPv6(ctx context.Context, target netip.Addr, opts LineTraceOptions) ([]LineTraceHop, bool, error) {
	return traceUDPIPv6Raw(ctx, target, opts)
}

func traceUDPIPv4Raw(ctx context.Context, target netip.Addr, opts LineTraceOptions) ([]LineTraceHop, bool, error) {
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

func traceUDPIPv6Raw(ctx context.Context, target netip.Addr, opts LineTraceOptions) ([]LineTraceHop, bool, error) {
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
