//go:build linux || android

package engine

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func makeRouteErrorControlMessage(level, messageType int, data []byte) []byte {
	out := make([]byte, unix.CmsgSpace(len(data)))
	header := (*unix.Cmsghdr)(unsafe.Pointer(&out[0]))
	header.Level = int32(level)
	header.Type = int32(messageType)
	header.SetLen(unix.CmsgLen(len(data)))
	copy(out[unix.CmsgLen(0):], data)
	return out
}

func TestParseUDPErrorQueueReplyIPv4TimeExceeded(t *testing.T) {
	data := make([]byte, 16+16)
	binary.NativeEndian.PutUint32(data[:4], 11013) // ee_errno
	data[4] = 2                                    // SO_EE_ORIGIN_ICMP
	data[5] = 11                                   // ICMP_TIME_EXCEEDED
	data[6] = 0                                    // TTL expired in transit
	binary.NativeEndian.PutUint16(data[16:18], unix.AF_INET)
	copy(data[20:24], netip.MustParseAddr("192.0.2.1").AsSlice())
	oob := makeRouteErrorControlMessage(unix.SOL_IP, 11, data)

	got, ok := parseUDPErrorQueueReply(oob, false)
	if !ok || got.Address != netip.MustParseAddr("192.0.2.1") || got.Kind != "time_exceeded" {
		t.Fatalf("decoded IPv4 reply = %+v, %v; want 192.0.2.1 time_exceeded", got, ok)
	}
}

func TestParseUDPErrorQueueReplyIPv6TimeExceeded(t *testing.T) {
	data := make([]byte, 16+28)
	binary.NativeEndian.PutUint32(data[:4], 11013)
	data[4] = 3 // SO_EE_ORIGIN_ICMP6
	data[5] = 3 // ICMP6_TIME_EXCEEDED
	data[6] = 0 // hop limit exceeded in transit
	binary.NativeEndian.PutUint16(data[16:18], unix.AF_INET6)
	copy(data[24:40], netip.MustParseAddr("2001:db8::1").AsSlice())
	oob := makeRouteErrorControlMessage(unix.IPPROTO_IPV6, 25, data)

	got, ok := parseUDPErrorQueueReply(oob, true)
	if !ok || got.Address != netip.MustParseAddr("2001:db8::1") || got.Kind != "time_exceeded" {
		t.Fatalf("decoded IPv6 reply = %+v, %v; want 2001:db8::1 time_exceeded", got, ok)
	}
}

func TestParseUDPErrorQueueOffenderRejectsNonRouteErrors(t *testing.T) {
	data := make([]byte, 16+16)
	data[4] = 1 // SO_EE_ORIGIN_LOCAL, not an ICMP router response.
	data[5] = 11
	data[6] = 0
	binary.NativeEndian.PutUint16(data[16:18], unix.AF_INET)
	copy(data[20:24], netip.MustParseAddr("192.0.2.1").AsSlice())
	oob := makeRouteErrorControlMessage(unix.SOL_IP, 11, data)
	if got, ok := parseUDPErrorQueueReply(oob, false); ok {
		t.Fatalf("local socket error was incorrectly accepted as hop %+v", got)
	}
}

func TestParseUDPErrorQueueRejectsFragmentTimeoutAsTransit(t *testing.T) {
	data := make([]byte, 16+16)
	data[4] = 2  // SO_EE_ORIGIN_ICMP
	data[5] = 11 // ICMP_TIME_EXCEEDED
	data[6] = 1  // fragment reassembly timeout, not TTL exceeded in transit
	binary.NativeEndian.PutUint16(data[16:18], unix.AF_INET)
	copy(data[20:24], netip.MustParseAddr("192.0.2.1").AsSlice())
	oob := makeRouteErrorControlMessage(unix.SOL_IP, 11, data)
	if got, ok := parseUDPErrorQueueReply(oob, false); ok {
		t.Fatalf("fragment timeout was incorrectly accepted as transit hop: %+v", got)
	}
}

func TestParseUDPErrorQueueLabelsPortUnreachableSeparately(t *testing.T) {
	data := make([]byte, 16+16)
	data[4] = 2 // SO_EE_ORIGIN_ICMP
	data[5] = 3 // ICMP_DEST_UNREACH
	data[6] = 3 // ICMP_PORT_UNREACH
	binary.NativeEndian.PutUint16(data[16:18], unix.AF_INET)
	copy(data[20:24], netip.MustParseAddr("192.0.2.10").AsSlice())
	oob := makeRouteErrorControlMessage(unix.SOL_IP, 11, data)
	got, ok := parseUDPErrorQueueReply(oob, false)
	if !ok || got.Address != netip.MustParseAddr("192.0.2.10") || got.Kind != "port_unreachable" {
		t.Fatalf("decoded port-unreachable = %+v, %v", got, ok)
	}
}
