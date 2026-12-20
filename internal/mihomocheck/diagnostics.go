// SPDX-License-Identifier: GPL-3.0-only
package mihomocheck

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"
)

type probeDiagnosticContextKey struct{}

// HTTPProbeDiagnostic records the stages of one HTTP request sent through a
// Mihomo adapter. It intentionally stores metadata only, never headers,
// credentials, request bodies, or certificate raw bytes.
type HTTPProbeDiagnostic struct {
	Method              string
	URL                 string
	Duration            time.Duration
	DialTarget          string
	DialDuration        time.Duration
	DialError           string
	TunnelRemoteAddress string
	TLSStarted          bool
	TLSDuration         time.Duration
	TLSError            string
	TLSServerName       string
	TLSVersion          string
	ALPN                string
	CertificateSubject  string
	CertificateIssuer   string
	CertificateDNSNames []string
	HTTPStatus          int
	HTTPProtocol        string
	FirstByteDuration   time.Duration
	RequestError        string
	started             time.Time
	tlsStarted          time.Time

	mu sync.Mutex
}

func newDiagnosticRequest(req *http.Request) (*http.Request, *HTTPProbeDiagnostic) {
	diagnostic := &HTTPProbeDiagnostic{Method: req.Method, URL: req.URL.String(), started: time.Now()}
	ctx := context.WithValue(req.Context(), probeDiagnosticContextKey{}, diagnostic)
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() {
			diagnostic.mu.Lock()
			diagnostic.TLSStarted = true
			diagnostic.tlsStarted = time.Now()
			diagnostic.mu.Unlock()
		},
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			diagnostic.recordTLS(state, err)
		},
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn == nil {
				return
			}
			diagnostic.mu.Lock()
			diagnostic.TunnelRemoteAddress = safeAddress(info.Conn.RemoteAddr())
			diagnostic.mu.Unlock()
		},
		GotFirstResponseByte: func() {
			diagnostic.mu.Lock()
			if !diagnostic.started.IsZero() {
				diagnostic.FirstByteDuration = time.Since(diagnostic.started)
			}
			diagnostic.mu.Unlock()
		},
	}
	return req.WithContext(httptrace.WithClientTrace(ctx, trace)), diagnostic
}

func probeDiagnosticFromContext(ctx context.Context) *HTTPProbeDiagnostic {
	if ctx == nil {
		return nil
	}
	diagnostic, _ := ctx.Value(probeDiagnosticContextKey{}).(*HTTPProbeDiagnostic)
	return diagnostic
}

func (d *HTTPProbeDiagnostic) recordDialStart(target string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.DialTarget = target
	d.mu.Unlock()
}

func (d *HTTPProbeDiagnostic) recordDialResult(started time.Time, conn net.Conn, err error) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.DialDuration = time.Since(started)
	if err != nil {
		d.DialError = err.Error()
	} else if conn != nil {
		d.TunnelRemoteAddress = safeAddress(conn.RemoteAddr())
	}
	d.mu.Unlock()
}

func (d *HTTPProbeDiagnostic) recordTLS(state tls.ConnectionState, err error) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.TLSStarted = true
	if !d.tlsStarted.IsZero() {
		d.TLSDuration = time.Since(d.tlsStarted)
	}
	if err != nil {
		d.TLSError = err.Error()
	}
	if state.ServerName != "" {
		d.TLSServerName = state.ServerName
	}
	if state.Version != 0 {
		d.TLSVersion = tlsVersionLabel(state.Version)
	}
	d.ALPN = state.NegotiatedProtocol
	if len(state.PeerCertificates) > 0 {
		certificate := state.PeerCertificates[0]
		d.CertificateSubject = certificate.Subject.String()
		d.CertificateIssuer = certificate.Issuer.String()
		d.CertificateDNSNames = append([]string(nil), certificate.DNSNames...)
		if len(d.CertificateDNSNames) > 8 {
			d.CertificateDNSNames = d.CertificateDNSNames[:8]
		}
	}
	d.mu.Unlock()
}

func (d *HTTPProbeDiagnostic) recordResponse(started time.Time, response *http.Response) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.Duration = time.Since(started)
	if response != nil {
		d.HTTPStatus = response.StatusCode
		d.HTTPProtocol = response.Proto
		if response.TLS != nil {
			if d.TLSServerName == "" {
				d.TLSServerName = response.TLS.ServerName
			}
			if d.TLSVersion == "" {
				d.TLSVersion = tlsVersionLabel(response.TLS.Version)
			}
			if d.ALPN == "" {
				d.ALPN = response.TLS.NegotiatedProtocol
			}
			if len(d.CertificateDNSNames) == 0 && len(response.TLS.PeerCertificates) > 0 {
				certificate := response.TLS.PeerCertificates[0]
				d.CertificateSubject = certificate.Subject.String()
				d.CertificateIssuer = certificate.Issuer.String()
				d.CertificateDNSNames = append([]string(nil), certificate.DNSNames...)
				if len(d.CertificateDNSNames) > 8 {
					d.CertificateDNSNames = d.CertificateDNSNames[:8]
				}
			}
		}
	}
	d.mu.Unlock()
}

func (d *HTTPProbeDiagnostic) recordError(started time.Time, err error) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.Duration = time.Since(started)
	if err != nil {
		d.RequestError = err.Error()
	}
	d.mu.Unlock()
}

func (d *HTTPProbeDiagnostic) Snapshot() HTTPProbeDiagnostic {
	if d == nil {
		return HTTPProbeDiagnostic{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return HTTPProbeDiagnostic{
		Method:              d.Method,
		URL:                 d.URL,
		Duration:            d.Duration,
		DialTarget:          d.DialTarget,
		DialDuration:        d.DialDuration,
		DialError:           d.DialError,
		TunnelRemoteAddress: d.TunnelRemoteAddress,
		TLSStarted:          d.TLSStarted,
		TLSDuration:         d.TLSDuration,
		TLSError:            d.TLSError,
		TLSServerName:       d.TLSServerName,
		TLSVersion:          d.TLSVersion,
		ALPN:                d.ALPN,
		CertificateSubject:  d.CertificateSubject,
		CertificateIssuer:   d.CertificateIssuer,
		CertificateDNSNames: append([]string(nil), d.CertificateDNSNames...),
		HTTPStatus:          d.HTTPStatus,
		HTTPProtocol:        d.HTTPProtocol,
		FirstByteDuration:   d.FirstByteDuration,
		RequestError:        d.RequestError,
	}
}

func (d *HTTPProbeDiagnostic) String() string {
	if d == nil {
		return "无请求诊断数据"
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	parts := []string{
		fmt.Sprintf("%s %s", d.Method, d.URL),
		"耗时=" + d.Duration.Round(time.Millisecond).String(),
	}
	if d.DialTarget != "" {
		parts = append(parts, "代理拨号目标="+d.DialTarget)
	}
	if d.DialDuration > 0 || d.DialError != "" {
		dial := "拨号=" + d.DialDuration.Round(time.Millisecond).String()
		if d.DialError != "" {
			dial += " 失败(" + d.DialError + ")"
		} else {
			dial += " 成功"
		}
		parts = append(parts, dial)
	}
	if d.TunnelRemoteAddress != "" {
		parts = append(parts, "连接地址="+d.TunnelRemoteAddress)
	}
	if d.TLSStarted {
		tlsPart := "TLS=" + d.TLSVersion
		if d.TLSServerName != "" {
			tlsPart += " SNI=" + d.TLSServerName
		}
		if d.ALPN != "" {
			tlsPart += " ALPN=" + d.ALPN
		}
		if d.TLSDuration > 0 {
			tlsPart += " 耗时=" + d.TLSDuration.Round(time.Millisecond).String()
		}
		if d.TLSError != "" {
			tlsPart += " 失败(" + d.TLSError + ")"
		}
		parts = append(parts, tlsPart)
	}
	if d.CertificateSubject != "" || d.CertificateIssuer != "" {
		parts = append(parts, "证书Subject="+d.CertificateSubject, "证书Issuer="+d.CertificateIssuer)
		if len(d.CertificateDNSNames) > 0 {
			parts = append(parts, "证书SAN="+strings.Join(d.CertificateDNSNames, ","))
		}
	}
	if d.FirstByteDuration > 0 {
		parts = append(parts, "首字节="+d.FirstByteDuration.Round(time.Millisecond).String())
	}
	if d.HTTPStatus > 0 {
		parts = append(parts, fmt.Sprintf("HTTP=%d %s", d.HTTPStatus, d.HTTPProtocol))
	}
	if d.RequestError != "" {
		parts = append(parts, "请求错误="+d.RequestError)
	}
	return strings.Join(parts, " | ")
}

func safeAddress(address net.Addr) string {
	if address == nil {
		return ""
	}
	return address.String()
}

func tlsVersionLabel(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return "unknown"
	}
}
