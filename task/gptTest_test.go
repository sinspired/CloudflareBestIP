package task

import (
	"net/http"
	"testing"
)

func TestIsChatGPTResponseAccessible(t *testing.T) {
	tests := []struct {
		name   string
		status int
		header http.Header
		body   string
		want   bool
	}{
		{name: "normal page", status: http.StatusOK, header: http.Header{"Cf-Ray": []string{"abc123-NRT"}}, body: "<!doctype html><title>ChatGPT</title>", want: true},
		{name: "challenge header", status: http.StatusOK, header: http.Header{"Cf-Mitigated": []string{"challenge"}, "Cf-Ray": []string{"abc123-NRT"}}, body: "challenge", want: false},
		{name: "generic HTTP 200", status: http.StatusOK, header: http.Header{}, body: "<html>hello</html>", want: false},
		{name: "challenge document", status: http.StatusOK, header: http.Header{"Cf-Ray": []string{"abc123-NRT"}}, body: "<html>Just a moment...</html>", want: false},
		{name: "redirect", status: http.StatusFound, header: http.Header{}, body: "redirect", want: false},
		{name: "forbidden", status: http.StatusForbidden, header: http.Header{}, body: "blocked", want: false},
		{name: "empty body", status: http.StatusOK, header: http.Header{}, body: "", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isChatGPTResponseAccessible(tt.status, tt.header, []byte(tt.body)); got != tt.want {
				t.Fatalf("isChatGPTResponseAccessible() = %v, want %v", got, tt.want)
			}
		})
	}
}
