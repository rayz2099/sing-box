package mitm

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
)

const (
	// ErrCatCertUntrusted 表示客户端拒绝 MITM 叶子证书（未信任根证书或启用了证书锁定）。
	ErrCatCertUntrusted = "cert_untrusted"
	// ErrCatProtocolIncompat 表示 TLS 版本、扩展、套件、ALPN 或 0-RTT 行为不兼容。
	ErrCatProtocolIncompat = "protocol_incompat"
	// ErrCatConnAborted 表示握手或转发阶段发生 EOF、重置、超时或主动取消。
	ErrCatConnAborted = "conn_aborted"
	// ErrCatOriginError 表示 MITM 与真实源站建立连接或交换数据时失败。
	ErrCatOriginError = "origin_error"
	// ErrCatBypass 表示该连接被策略性跳过解密并直接透传。
	ErrCatBypass = "bypass"

	// EventKindHTTPS 表示普通 HTTPS 请求。
	EventKindHTTPS = "https"
	// EventKindHTTP 表示明文 HTTP 请求。
	EventKindHTTP = "http"
	// EventKindH2Stream 表示 HTTP/2 长流（如 SSE、gRPC 或尚未结束的流）。
	EventKindH2Stream = "h2_stream"
	// EventKindWebSocket 表示 WebSocket 握手及隧道生命周期事件。
	EventKindWebSocket = "websocket"
	// EventKindTLSError 表示 Client-Leg TLS 握手失败诊断事件。
	EventKindTLSError = "tls_error"
	// EventKindBypass 表示被跳过解密的透传连接。
	EventKindBypass = "bypass"
)

// classifyHandshakeError 将 TLS 握手错误归类为稳定的诊断枚举，方便区分证书不信任、协议不兼容与连接中断。
func classifyHandshakeError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, net.ErrClosed) {
		return ErrCatConnAborted
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return ErrCatConnAborted
	}

	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "mitm origin"):
		return ErrCatOriginError
	case containsAny(msg,
		"unknown certificate",
		"unknown ca",
		"bad certificate",
		"certificate unknown",
		"certificate expired",
		"certificate revoked",
		"unsupported certificate",
		"access denied",
		"decrypt error",
		"x509:",
	):
		return ErrCatCertUntrusted
	case containsAny(msg,
		"unexpected early data",
		"early_data",
		"exceeded max skipped early data",
		"unsupported extension",
		"protocol version",
		"no cipher suite",
		"no key exchange",
		"no application protocol",
		"unsupported alpn",
		"illegal parameter",
		"handshake failure",
		"inappropriate fallback",
		"record overflow",
		"missing server name",
		"leaf requires server name",
		"decode error",
		"unexpected message",
	):
		return ErrCatProtocolIncompat
	case containsAny(msg,
		"eof",
		"connection reset",
		"broken pipe",
		"closed pipe",
		"i/o timeout",
		"context canceled",
		"context deadline exceeded",
		"closed network connection",
		"use of closed",
	):
		return ErrCatConnAborted
	default:
		return ErrCatProtocolIncompat
	}
}

func containsAny(s string, patterns ...string) bool {
	for _, p := range patterns {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// tlsVersionLabel 将 TLS 协议版本号转为人类可读标签，供抓包列表与详情诊断展示。
func tlsVersionLabel(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return ""
	}
}
