package task

import "testing"

func TestClassifyISPComputesNativeWithoutNetworkType(t *testing.T) {
	got := classifyISP("ipapi.is", ispSignals{
		IP:         "203.0.113.8",
		LocationCC: "US",
		ASNCC:      "JP",
	})
	if got.Type != "unknown" || got.Details != "未知" {
		t.Fatalf("缺少 Company / ASN 类型时网络类型应保持未知，实际: %#v", got)
	}
	if !got.NativeKnown || got.IsNative {
		t.Fatalf("国家信息完整且不一致时应判断为广播，实际: %#v", got)
	}
}

func TestClassifyISPNetworkTypes(t *testing.T) {
	tests := []struct {
		name        string
		signals     ispSignals
		wantType    string
		wantDetails string
	}{
		{
			name:        "dual isp residential",
			signals:     ispSignals{IP: "203.0.113.8", CompanyType: "isp", ASNType: "isp"},
			wantType:    "residential",
			wantDetails: "住宅",
		},
		{
			name:        "hosting company on isp asn is residential dialup",
			signals:     ispSignals{IP: "203.0.113.8", CompanyType: "hosting", ASNType: "isp"},
			wantType:    "residential",
			wantDetails: "住宅拨号",
		},
		{
			name:        "hosting",
			signals:     ispSignals{IP: "203.0.113.8", CompanyType: "hosting", ASNType: "hosting"},
			wantType:    "hosting",
			wantDetails: "机房",
		},
		{
			name:        "business",
			signals:     ispSignals{IP: "203.0.113.8", CompanyType: "business", ASNType: "business"},
			wantType:    "business",
			wantDetails: "商宽",
		},
		{
			name:        "mobile",
			signals:     ispSignals{IP: "203.0.113.8", IsMobile: true},
			wantType:    "mobile",
			wantDetails: "移动",
		},
		{
			name:        "vpn",
			signals:     ispSignals{IP: "203.0.113.8", IsVPN: true},
			wantType:    "vpn",
			wantDetails: "VPN 出口",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyISP("test", tt.signals)
			if got.Type != tt.wantType || got.Details != tt.wantDetails {
				t.Fatalf("classifyISP() = (%q, %q), want (%q, %q)", got.Type, got.Details, tt.wantType, tt.wantDetails)
			}
		})
	}
}
