//go:build darwin || ios

package engine

import (
	"bytes"
	"testing"
)

func TestStripAppleIPv4Header(t *testing.T) {
	packet := make([]byte, 28)
	packet[0] = 0x45                                   // IPv4, 20-byte header.
	copy(packet[20:], []byte{11, 0, 0, 0, 1, 2, 3, 4}) // ICMP Time Exceeded header + quote prefix.
	got, err := stripAppleIPv4Header(packet)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, packet[20:]) {
		t.Fatalf("stripped payload = %v, want %v", got, packet[20:])
	}
}

func TestStripAppleIPv4HeaderLeavesICMPOnlyPayload(t *testing.T) {
	payload := []byte{11, 0, 0, 0, 1, 2, 3, 4}
	got, err := stripAppleIPv4Header(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("ICMP-only payload changed: %v", got)
	}
}

func TestStripAppleIPv4HeaderRejectsTruncatedHeader(t *testing.T) {
	if _, err := stripAppleIPv4Header([]byte{0x4f, 0, 0, 0, 0, 0, 0, 0}); err == nil {
		t.Fatal("truncated IPv4 header should be rejected")
	}
}
