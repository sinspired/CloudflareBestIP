package scanservice

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sinspired/CloudflareBestIP/internal/edgetunnel"
)

func TestPreflightKeepsCandidateRuntimeErrorWithoutRejectingAPI(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/check" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("upstream temporarily unavailable"))
	}))
	defer server.Close()

	checker := edgetunnel.ProxyIPChecker{
		Endpoint: server.URL,
		Provider: string(edgetunnel.ProxyCheckProviderOTCAPI),
		Client:   server.Client(),
	}
	result, err := preflightProxyIPCandidate(context.Background(), checker, "192.0.2.1:443")
	if err != nil {
		t.Fatalf("candidate-level runtime error must not fail API preflight: %v", err)
	}
	if result.RuntimeError == "" {
		t.Fatalf("expected candidate runtime error, got %#v", result)
	}
}

func TestPreflightRejectsSuccessfulResponseWithoutRecognizedSchema(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/check" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":"hello"}`))
	}))
	defer server.Close()

	checker := edgetunnel.ProxyIPChecker{
		Endpoint: server.URL,
		Provider: string(edgetunnel.ProxyCheckProviderOTCAPI),
		Client:   server.Client(),
	}
	result, err := preflightProxyIPCandidate(context.Background(), checker, "192.0.2.1:443")
	if err == nil || !strings.Contains(err.Error(), "缺少 OTC 检测协议要求的 ok 字段") {
		t.Fatalf("preflight error = %v, want missing OTC ok field", err)
	}
	if result.RuntimeError == "" {
		t.Fatalf("expected malformed candidate result to be preserved, got %#v", result)
	}
}

func TestPreflightAcceptsValidOTCJSONEvenWhenCandidateIsInvalid(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/check" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":false,"target":"192.0.2.1:443","note":"not a usable ProxyIP","kind":"fail","alsoYouxuan":false}`))
	}))
	defer server.Close()

	checker := edgetunnel.ProxyIPChecker{
		Endpoint: server.URL,
		Provider: string(edgetunnel.ProxyCheckProviderOTCAPI),
		Client:   server.Client(),
	}
	result, err := preflightProxyIPCandidate(context.Background(), checker, "192.0.2.1:443")
	if err != nil {
		t.Fatalf("a valid OTC response schema must pass preflight even when candidate is invalid: %v", err)
	}
	if result.RuntimeError != "" || result.ResponseFormat == "" || result.Success {
		t.Fatalf("unexpected preflight result: %#v", result)
	}
}
