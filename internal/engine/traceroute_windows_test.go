//go:build windows

package engine

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestWindowsICMPNoReplyError(t *testing.T) {
	for _, err := range []error{nil, syscall.Errno(0), syscall.Errno(windowsIPReqTimedOut), syscall.Errno(10060)} {
		if !isWindowsICMPNoReplyError(err) {
			t.Errorf("%v should be treated as a non-fatal no-reply result", err)
		}
	}
	for _, err := range []error{syscall.Errno(5), syscall.Errno(11003), syscall.Errno(11013), syscall.Errno(11009)} {
		if isWindowsICMPNoReplyError(err) {
			t.Fatalf("%v must remain a meaningful ICMP API error/status, not timeout", err)
		}
	}
}

func TestWindowsICMPEchoContinuesAfterSilentHops(t *testing.T) {
	probes := 0
	const maxHops = 8
	hops, reached, err := traceWindowsICMPEcho(
		context.Background(),
		netip.MustParseAddr("192.0.2.10"),
		LineTraceOptions{MaxHops: maxHops, ProbesPerHop: 1, ProbeTimeout: 100 * time.Millisecond},
		func(ttl, timeoutMS int) (LineTraceHop, uint32, bool, error) {
			probes++
			if ttl == maxHops {
				return LineTraceHop{IP: "192.0.2.10", RTTMillis: 4}, windowsIPSuccess, true, nil
			}
			return LineTraceHop{}, windowsIPReqTimedOut, false, nil
		},
	)
	if err != nil {
		t.Fatalf("silent Windows trace returned error: %v", err)
	}
	if !reached || probes != maxHops || len(hops) != maxHops || hops[len(hops)-1].IP != "192.0.2.10" || hops[len(hops)-1].ReplyKind != "destination" || !hops[len(hops)-1].Destination {
		t.Fatalf("Windows trace stopped before a later responding destination: reached=%v probes=%d hops=%+v", reached, probes, hops)
	}
}

func TestWindowsICMPEchoRecognizesTTLExpiredAndDestination(t *testing.T) {
	probes := 0
	hops, reached, err := traceWindowsICMPEcho(
		context.Background(),
		netip.MustParseAddr("192.0.2.10"),
		LineTraceOptions{MaxHops: 8, ProbesPerHop: 1, ProbeTimeout: time.Second},
		func(ttl, timeoutMS int) (LineTraceHop, uint32, bool, error) {
			probes++
			if ttl == 1 {
				return LineTraceHop{IP: "192.0.2.1", RTTMillis: 2}, windowsIPTTLExpiredTransit, true, nil
			}
			return LineTraceHop{IP: "192.0.2.10", RTTMillis: 4}, windowsIPSuccess, true, nil
		},
	)
	if err != nil {
		t.Fatalf("Windows trace returned error: %v", err)
	}
	if !reached || len(hops) != 2 || probes != 2 || hops[0].IP != "192.0.2.1" || hops[0].ReplyKind != "time_exceeded" || hops[1].IP != "192.0.2.10" || hops[1].ReplyKind != "destination" {
		t.Fatalf("Windows ICMP statuses were not converted to route hops: reached=%v probes=%d hops=%+v", reached, probes, hops)
	}
}

func TestWindowsSockaddrFromUDPAddr(t *testing.T) {
	addr := &net.UDPAddr{IP: net.ParseIP("fe80::1234"), Zone: "7"}
	got := windowsSockaddrFromUDPAddr(addr)
	if got.Family != windowsAFInet6 || got.ScopeID != 7 || netip.AddrFrom16(got.Address) != netip.MustParseAddr("fe80::1234") {
		t.Fatalf("IPv6 source sockaddr = %+v", got)
	}
}

func TestWindowsICMPEchoDoesNotTreatUnreachableAsTransitHop(t *testing.T) {
	hops, reached, err := traceWindowsICMPEcho(
		context.Background(),
		netip.MustParseAddr("192.0.2.10"),
		LineTraceOptions{MaxHops: 2, ProbesPerHop: 1, ProbeTimeout: time.Second},
		func(ttl, timeoutMS int) (LineTraceHop, uint32, bool, error) {
			return LineTraceHop{IP: "192.0.2.1", RTTMillis: 3}, 11003, true, nil // host unreachable
		},
	)
	if err != nil {
		t.Fatalf("trace returned error: %v", err)
	}
	if reached || len(hops) != 2 {
		t.Fatalf("unreachable reply should not prove destination arrival: reached=%v hops=%+v", reached, hops)
	}
	for _, hop := range hops {
		if hop.ReplyKind != "unreachable" {
			t.Fatalf("unreachable IP_STATUS was mislabeled as a transit hop: %+v", hop)
		}
	}
}

func TestWindowsICMPEchoDoesNotTreatSuccessFromDifferentAddressAsDestination(t *testing.T) {
	hops, reached, err := traceWindowsICMPEcho(
		context.Background(),
		netip.MustParseAddr("192.0.2.10"),
		LineTraceOptions{MaxHops: 1, ProbesPerHop: 1, ProbeTimeout: time.Second},
		func(ttl, timeoutMS int) (LineTraceHop, uint32, bool, error) {
			return LineTraceHop{IP: "192.0.2.11", RTTMillis: 3}, windowsIPSuccess, true, nil
		},
	)
	if err != nil {
		t.Fatalf("trace returned error: %v", err)
	}
	if reached || len(hops) != 1 || hops[0].ReplyKind != "unexpected" {
		t.Fatalf("success from a non-target address must not mark target reached: reached=%v hops=%+v", reached, hops)
	}
}

func TestWindowsIPStatusName(t *testing.T) {
	if got := windowsIPStatusName(windowsIPTTLExpiredTransit); got != "IP_TTL_EXPIRED_TRANSIT" {
		t.Fatalf("TTL-expired status name = %q", got)
	}
	if got := windowsIPStatusName(11003); got != "IP_DEST_HOST_UNREACHABLE" {
		t.Fatalf("host-unreachable status name = %q", got)
	}
}

func TestWindowsICMPv6ReplyABI(t *testing.T) {
	var address windowsIPv6AddressEx
	var reply windowsICMPv6EchoReply
	if got := unsafe.Offsetof(address.Address); got != 6 {
		t.Fatalf("IPV6_ADDRESS_EX address offset = %d, want 6", got)
	}
	if got := unsafe.Offsetof(address.ScopeID); got != 24 {
		t.Fatalf("IPV6_ADDRESS_EX scope ID offset = %d, want 24", got)
	}
	if got := unsafe.Sizeof(address); got != 28 {
		t.Fatalf("IPV6_ADDRESS_EX size = %d, want 28", got)
	}
	if got := unsafe.Offsetof(reply.Status); got != 28 {
		t.Fatalf("ICMPV6_ECHO_REPLY_LH status offset = %d, want 28", got)
	}
	want := netip.MustParseAddr("2001:db8::1234")
	address.Address = want.As16()
	if got := netip.AddrFrom16(address.Address); got != want {
		t.Fatalf("IPv6 address field decoded as %s, want %s", got, want)
	}
}

func TestWindowsIPv6ReplyScopeIDNetworkByteOrder(t *testing.T) {
	// The reply buffer contains 00 00 00 07 for scope 7; reading that as a
	// native little-endian uint32 would incorrectly produce 0x07000000.
	address := windowsIPv6AddressEx{ScopeID: 0x07000000}
	if got := windowsIPv6ReplyScopeID(address); got != 7 {
		t.Fatalf("decoded IPv6 scope ID = %d, want 7", got)
	}
}
