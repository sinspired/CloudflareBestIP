//go:build windows

package engine

import (
	"context"
	"net"
	"net/netip"
	"strings"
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

func TestWindowsIPOptionInformation32ABI(t *testing.T) {
	var options windowsIPOptionInformation32
	if got := unsafe.Sizeof(options); got != 8 {
		t.Fatalf("IP_OPTION_INFORMATION32 size = %d, want 8", got)
	}
	if got := unsafe.Offsetof(options.OptionsData); got != 4 {
		t.Fatalf("IP_OPTION_INFORMATION32 OptionsData offset = %d, want 4", got)
	}
	options.TTL = 7
	if options.TTL != 7 {
		t.Fatalf("IP_OPTION_INFORMATION32 TTL was not retained: %+v", options)
	}
}

func TestParseWindowsTracertOutput(t *testing.T) {
	target := netip.MustParseAddr("104.36.184.7")
	output := `Tracing route to 104.36.184.7 over a maximum of 8 hops
  1    2 ms    2 ms    3 ms  192.168.1.1
  2    5 ms    4 ms    6 ms  10.0.0.1
  3     *        *        *     Request timed out.
  4   20 ms   21 ms   19 ms  104.36.184.7
Trace complete.`
	hops, reached := parseWindowsTracertOutput(output, target, 8)
	if !reached || len(hops) != 4 {
		t.Fatalf("parsed Windows tracert result reached=%v hops=%+v", reached, hops)
	}
	if hops[0].TTL != 1 || hops[0].IP != "192.168.1.1" || hops[0].ReplyKind != "time_exceeded" {
		t.Fatalf("first hop parsed incorrectly: %+v", hops[0])
	}
	if !hops[2].TimedOut || hops[2].ReplyKind != "timeout" {
		t.Fatalf("silent hop parsed incorrectly: %+v", hops[2])
	}
	if hops[3].TTL != 4 || hops[3].IP != target.String() || hops[3].ReplyKind != "destination" || !hops[3].Destination {
		t.Fatalf("destination parsed incorrectly: %+v", hops[3])
	}
}

func TestWindowsSuspiciousDirectReachRequiresTargetAtTTL1(t *testing.T) {
	target := netip.MustParseAddr("104.36.184.7")
	if !windowsTraceReachedAtTTL1([]LineTraceHop{{TTL: 1, IP: target.String(), Destination: true}}, target) {
		t.Fatal("destination at TTL=1 should trigger independent route verification")
	}
	if windowsTraceReachedAtTTL1([]LineTraceHop{{TTL: 2, IP: target.String(), Destination: true}}, target) {
		t.Fatal("destination at TTL=2 must not be classified as suspicious TTL=1")
	}
}

func TestWindowsTraceReachedAfterTTL1(t *testing.T) {
	target := netip.MustParseAddr("104.36.184.7")
	if !windowsTraceReachedAfterTTL1([]LineTraceHop{
		{TTL: 1, TimedOut: true, ReplyKind: "timeout"},
		{TTL: 2, IP: target.String(), ReplyKind: "destination", Destination: true},
	}, target) {
		t.Fatal("a destination response after TTL=1 should be retained by fallback verification")
	}
}

func TestMergeWindowsTracertKeepsNativeDestinationWhenFallbackStopsEarly(t *testing.T) {
	target := netip.MustParseAddr("104.36.184.7")
	fallback := []LineTraceHop{
		{TTL: 1, IP: "192.168.1.1", ReplyKind: "time_exceeded"},
		{TTL: 2, TimedOut: true, ReplyKind: "timeout"},
	}
	native := []LineTraceHop{{
		TTL: 1, IP: target.String(), ReplyKind: "destination", Destination: true,
		ReplyDetail: "IcmpSendEcho IP_SUCCESS(0)",
	}}

	got := mergeWindowsTracertWithNativeDestinationEvidence(fallback, native, target)
	if len(got) != 3 {
		t.Fatalf("merged hop count = %d, want 3: %+v", len(got), got)
	}
	if got[0].TTL != 1 || got[0].IP != "192.168.1.1" || got[0].ReplyKind != "time_exceeded" {
		t.Fatalf("fallback transit hop was not preserved: %+v", got[0])
	}
	if got[1].TTL != 1 || got[1].IP != target.String() || !got[1].Destination || !strings.Contains(got[1].ReplyDetail, "tracert.exe found transit hops") {
		t.Fatalf("native destination evidence was not preserved and labelled: %+v", got[1])
	}
	if got[2].TTL != 2 || !got[2].TimedOut {
		t.Fatalf("fallback timeout evidence was not preserved: %+v", got[2])
	}
}
