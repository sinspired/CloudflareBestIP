// SPDX-License-Identifier: GPL-3.0-only
package scanservice

import (
	"testing"

	"github.com/sinspired/CloudflareBestIP/task"
)

func TestNormalizeMihomoPublicIP(t *testing.T) {
	for input, want := range map[string]string{
		" 1.1.1.1 ":              "1.1.1.1",
		"[2606:4700:4700::1111]": "2606:4700:4700::1111",
		"::ffff:1.1.1.1":         "1.1.1.1",
		"192.168.1.1":            "",
		"127.0.0.1":              "",
		"169.254.1.1":            "",
		"not-an-ip":              "",
		"224.0.0.1":              "",
	} {
		if got := normalizeMihomoPublicIP(input); got != want {
			t.Errorf("normalizeMihomoPublicIP(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestApplyMihomoExitMetadataRequiresMatchingPublicIP(t *testing.T) {
	info := &task.ISPInfo{
		IP: "1.1.1.1", Country: "Australia", CountryCode: "AU",
		Org: "Cloudflare, Inc.", ASN: "AS13335", Type: "hosting", Details: "机房", Source: "ipapi.is",
	}
	result := MihomoResult{CFExitIP: "1.1.1.1"}
	if !applyMihomoExitMetadata(&result, "1.1.1.1", info) {
		t.Fatal("matching public IP metadata should be applied")
	}
	if result.CFExitCountry != "Australia" || result.CFExitCountryCode != "AU" || result.CFExitASN != "AS13335" || result.CFExitOrg != "Cloudflare, Inc." || result.CFExitNetworkType != "机房" || result.CFExitIPInfoSource != "ipapi.is" {
		t.Fatalf("unexpected enriched result: %+v", result)
	}

	mismatch := MihomoResult{}
	if applyMihomoExitMetadata(&mismatch, "8.8.8.8", info) {
		t.Fatal("metadata for a different IP must not be applied")
	}
}
