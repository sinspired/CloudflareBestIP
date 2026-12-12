package scanservice

import (
	"reflect"
	"testing"

	"github.com/sinspired/CloudflareBestIP/internal/engine"
)

func TestMergeDefaultProxyIPCandidateSourcesFairAndDeduplicated(t *testing.T) {
	sources := []engine.ProxyIPCandidateSource{
		{
			Label: "来源 A",
			Candidates: []engine.IPPort{
				{IP: "1.1.1.1", Port: 443},
				{IP: "2.2.2.2", Port: 443},
				{IP: "3.3.3.3", Port: 443},
			},
		},
		{
			Label: "来源 B",
			Candidates: []engine.IPPort{
				{IP: "1.1.1.1", Port: 443}, // duplicate of A; keep the first source label
				{IP: "2001:db8::1", Port: 8443},
			},
		},
		{Label: "不可用来源", Error: "upstream unavailable"},
	}

	got := mergeDefaultProxyIPCandidates(sources, 1500)
	want := []ProxyIPCandidateInfo{
		{Source: "来源 A", Candidate: "1.1.1.1:443"},
		{Source: "来源 A", Candidate: "2.2.2.2:443"},
		{Source: "来源 B", Candidate: "[2001:db8::1]:8443"},
		{Source: "来源 A", Candidate: "3.3.3.3:443"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("merged ProxyIP candidates = %#v, want %#v", got, want)
	}
}

func TestMergeDefaultProxyIPCandidateSourcesHonorsLimit(t *testing.T) {
	sources := []engine.ProxyIPCandidateSource{{
		Label: "source",
		Candidates: []engine.IPPort{
			{IP: "1.1.1.1", Port: 443},
			{IP: "2.2.2.2", Port: 443},
			{IP: "3.3.3.3", Port: 443},
		},
	}}
	got := mergeDefaultProxyIPCandidates(sources, 2)
	if len(got) != 2 {
		t.Fatalf("merged candidate count = %d, want 2", len(got))
	}
}
