// SPDX-License-Identifier: GPL-3.0-only
package edgetunnel

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNormalizeProbeCandidate(t *testing.T) {
	tests := []struct{ input, want string }{
		{"1.2.3.4", "1.2.3.4:443"},
		{"1.2.3.4:8443", "1.2.3.4:8443"},
		{"[2606:4700::1]:443", "[2606:4700::1]:443"},
		{"2606:4700::1", "[2606:4700::1]:443"},
		{"proxy.example:2053", "proxy.example:2053"},
	}
	for _, test := range tests {
		got, err := normalizeProbeCandidate(test.input)
		if err != nil || got != test.want {
			t.Errorf("normalizeProbeCandidate(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
	for _, input := range []string{"", "bad host:443", "example.com:0", "1.2.3.4:65536"} {
		if _, err := normalizeProbeCandidate(input); err == nil {
			t.Errorf("normalizeProbeCandidate(%q) unexpectedly succeeded", input)
		}
	}
}

func TestParseResolveTarget(t *testing.T) {
	tests := []struct {
		input, host string
		port        int
	}{
		{"proxy.example", "proxy.example", 443},
		{"proxy.example:8443", "proxy.example", 8443},
		{"[2001:db8::1]:2053", "2001:db8::1", 2053},
		{"2001:db8::1", "2001:db8::1", 443},
	}
	for _, test := range tests {
		host, port, err := parseResolveTarget(test.input)
		if err != nil || host != test.host || port != test.port {
			t.Errorf("parseResolveTarget(%q) = %q:%d, %v", test.input, host, port, err)
		}
	}
}

func TestResolveProxyCandidatesForLiteralIP(t *testing.T) {
	got, err := ResolveProxyCandidates(context.Background(), "[2001:db8::1]:8443", nil)
	if err != nil || len(got) != 1 || got[0] != "[2001:db8::1]:8443" {
		t.Fatalf("ResolveProxyCandidates() = %#v, %v", got, err)
	}
}

func TestCheckProxyIPAgainstLocalTLSProbe(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: DefaultIPv4ProbeHost},
		DNSNames:     []string{DefaultIPv4ProbeHost, DefaultIPv6ProbeHost},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.EqualFold(r.Host, DefaultIPv6ProbeHost) {
			fmt.Fprint(w, `{"ip":"2001:db8::2","ipType":"ipv6"}`)
			return
		}
		fmt.Fprint(w, `{"ip":"203.0.113.2","ipType":"ipv4"}`)
	})}
	go func() {
		_ = server.Serve(tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{cert}}))
	}()
	defer server.Close()

	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := CheckProxyIP(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), ProxyIPProbeConfig{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("CheckProxyIP() error = %v; result=%+v", err, result)
	}
	if !result.Success || !result.SupportsIPv4 || !result.SupportsIPv6 || !result.DualStack {
		t.Fatalf("unexpected probe result: %+v", result)
	}
}

type fakeProxyIPResolver struct {
	txt []string
	ips []net.IPAddr
}

func (r fakeProxyIPResolver) LookupTXT(context.Context, string) ([]string, error) { return r.txt, nil }
func (r fakeProxyIPResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return r.ips, nil
}

func TestResolveProxyCandidatesExpandsTXTAndIPRecords(t *testing.T) {
	resolver := fakeProxyIPResolver{
		txt: []string{"1.2.3.4:8443, proxy.example:2053"},
		ips: []net.IPAddr{{IP: net.ParseIP("203.0.113.7")}, {IP: net.ParseIP("2001:db8::7")}},
	}
	got, err := ResolveProxyCandidates(context.Background(), "proxy.example", resolver)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"1.2.3.4:8443": false, "proxy.example:2053": false, "203.0.113.7:443": false, "[2001:db8::7]:443": false}
	for _, candidate := range got {
		if _, ok := want[candidate]; ok {
			want[candidate] = true
		} else {
			t.Errorf("unexpected candidate %q", candidate)
		}
	}
	for candidate, found := range want {
		if !found {
			t.Errorf("candidate %q was not returned", candidate)
		}
	}
}

func TestResolveProxyCandidatesHonorsTPPortMarker(t *testing.T) {
	resolver := fakeProxyIPResolver{ips: []net.IPAddr{{IP: net.ParseIP("203.0.113.8")}}}
	got, err := ResolveProxyCandidates(context.Background(), "proxy.tp8443.example", resolver)
	if err != nil || len(got) != 1 || got[0] != "203.0.113.8:8443" {
		t.Fatalf("ResolveProxyCandidates() = %#v, %v", got, err)
	}
}
