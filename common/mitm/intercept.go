package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/buf"
	sbufio "github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/http2"
)

const (
	nextH2 = "h2"
	nextH1 = "http/1.1"
)

var sessSeq atomic.Uint64

// bufConn 把 Peek 过的字节还回后续解码器.
// 为什么: 无 ALPN 时要先看 h2 preface, 丢掉已读字节会把整条流打坏.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

type peekedConn interface {
	net.Conn
	PeekedClientHello() *tls.ClientHelloInfo
	HasEarlyData() bool
}

type peekedHelloConn struct {
	net.Conn
	hello        *tls.ClientHelloInfo
	hasEarlyData bool
}

func (c *peekedHelloConn) PeekedClientHello() *tls.ClientHelloInfo {
	return c.hello
}

func (c *peekedHelloConn) HasEarlyData() bool {
	return c.hasEarlyData
}

type hsResult struct {
	conn         net.Conn
	hello        *tls.ClientHelloInfo
	host         string
	tlsVersion   string
	tlsResumed   bool
	earlySkipped int64
}

// sess 绑住一次拦截的两段连接 (HTTPS 双段 TLS 或 HTTP 明文 TCP).
// 为什么: Filter/Capture 只活在两段之间, Origin 必须按需建, 否则 block 也会打真站.
type sess struct {
	ctx              context.Context
	engine           *Engine
	meta             adapter.InboundContext
	dialer           N.Dialer
	filters          []storedFilter
	sid              string
	host             string
	scheme           string
	plainHTTP        bool
	alpns            []string
	neg              string
	tlsVersion       string
	tlsResumed       bool
	earlyDataSkipped int64
	cli              net.Conn
	cliR             *bufio.Reader
	orig             net.Conn
	origR            *bufio.Reader
	h2cc             *http2.ClientConn
	h1Tr             *http.Transport
	origMu           sync.Mutex
}

func (e *Engine) Intercept(
	ctx context.Context,
	conn net.Conn,
	metadata adapter.InboundContext,
	dialer N.Dialer,
	onClose N.CloseHandlerFunc,
) {
	if metadata.Protocol == C.ProtocolHTTP {
		host := leafHint(metadata)
		s := &sess{
			ctx:       ctx,
			engine:    e,
			meta:      metadata,
			dialer:    dialer,
			filters:   e.snapshotFilters(),
			sid:       newSessID(host),
			host:      host,
			scheme:    "http",
			plainHTTP: true,
			cli:       conn,
		}
		e.logger.InfoContext(ctx, "mitm intercept http host=", host, " client=", clientIPString(metadata))
		err := s.serveH1(bufio.NewReader(conn))
		s.closeOrig()
		_ = conn.Close()
		s.finishOnClose(err, onClose)
		return
	}

	hello, conn, err := PeekClientHello(ctx, conn)
	if hello != nil && !allowInterceptALPN(hello.SupportedProtos) {
		e.bypass(ctx, conn, metadata, dialer, onClose, "non-http alpn")
		return
	}
	if err != nil && hello == nil {
		e.bypass(ctx, conn, metadata, dialer, onClose, "client hello")
		return
	}
	hs, err := e.hsClient(ctx, conn, metadata)
	if err != nil {
		// Client Leg 验签失败必须进 ERROR: tun 的 err.log 只收 warn/error, 只推 WS 会让本机看起来像「没 MITM」.
		cat := classifyHandshakeError(err)
		e.logHsFail(ctx, metadata, cat, err)
		if ctx.Err() == nil {
			e.markSkip(metadata)
			e.logger.WarnContext(ctx, "mitm client handshake failed, later Bypass host=", leafHint(metadata), " category=", cat, " process=", skipOwnerFromMeta(metadata))
		}
		e.publishCaptured(captureEvent(metadata, adapter.MITMCaptureEvent{
			Complete:      true,
			Kind:          EventKindTLSError,
			ErrorCategory: cat,
			Host:          leafHint(metadata),
			Scheme:        "https",
			Timestamp:     time.Now().UnixMilli(),
			Warning:       err.Error(),
		}))
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}

	var neg string
	if tc, ok := hs.conn.(clientTLSConn); ok {
		neg = tc.ConnectionState().NegotiatedProtocol
	}
	s := &sess{
		ctx:              ctx,
		engine:           e,
		meta:             metadata,
		dialer:           dialer,
		filters:          e.snapshotFilters(),
		sid:              newSessID(hs.host),
		host:             hs.host,
		scheme:           "https",
		alpns:            httpALPNs(hs.hello.SupportedProtos),
		neg:              neg,
		tlsVersion:       hs.tlsVersion,
		tlsResumed:       hs.tlsResumed,
		earlyDataSkipped: hs.earlySkipped,
		cli:              hs.conn,
	}
	e.logSess(ctx, metadata, hs.host, s.neg, s.tlsVersion, s.tlsResumed, s.earlyDataSkipped)

	err = s.serve()
	s.closeOrig()
	_ = hs.conn.Close()
	s.finishOnClose(err, onClose)
}

func (s *sess) finishOnClose(err error, onClose N.CloseHandlerFunc) {
	if err != nil && !isNormalClose(err) {
		cat := classifyHandshakeError(err)
		s.engine.logger.ErrorContext(s.ctx, "mitm intercept category=", cat, " err=", err)
		s.engine.publishCaptured(s.event(adapter.MITMCaptureEvent{
			Complete:      true,
			Kind:          s.scheme,
			ErrorCategory: cat,
			Timestamp:     time.Now().UnixMilli(),
			Warning:       err.Error(),
		}))
	} else {
		err = nil
	}
	if onClose != nil {
		onClose(err)
	}
}

func (e *Engine) getServerTLSBase() *tls.Config {
	e.access.Lock()
	defer e.access.Unlock()
	if e.serverTLSBase == nil {
		e.serverTLSBase = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}
	return e.serverTLSBase
}

// hsClient 用 Capture CA 终态 Client Leg，支持 SNI 绑定会话恢复与 RFC 8446 §4.2.10 0-RTT 拒绝协商.
// 为什么: 无 SNI/Fqdn 时按 IP 乱签会让证书和目标对不上；共享 Ticket Key 时必须绑定 SNI 防止跨站复用会话.
func (e *Engine) hsClient(
	ctx context.Context,
	conn net.Conn,
	metadata adapter.InboundContext,
) (*hsResult, error) {
	if pc, ok := conn.(peekedConn); ok && pc.HasEarlyData() {
		edConn, hello, host, err := handshakeTLS13RejectEarlyData(
			ctx,
			conn,
			metadata.Destination.Fqdn,
			e.ca.leafFor,
			selectALPNs,
		)
		if err != nil {
			return nil, E.Cause(err, "mitm client handshake")
		}
		cs := edConn.ConnectionState()
		return &hsResult{
			conn:         edConn,
			hello:        hello,
			host:         host,
			tlsVersion:   tlsVersionLabel(cs.Version),
			tlsResumed:   cs.DidResume,
			earlySkipped: edConn.EarlyDataSkipped(),
		}, nil
	}

	var (
		hello *tls.ClientHelloInfo
		host  string
	)
	ticketBase := e.getServerTLSBase()
	wrapSession := func(cs tls.ConnectionState, state *tls.SessionState) ([]byte, error) {
		if cs.ServerName == "" {
			return nil, nil
		}
		state.Extra = [][]byte{[]byte(skipHost(cs.ServerName))}
		return ticketBase.EncryptTicket(cs, state)
	}
	unwrapSession := func(identity []byte, cs tls.ConnectionState) (*tls.SessionState, error) {
		if cs.ServerName == "" {
			return nil, nil
		}
		state, err := ticketBase.DecryptTicket(identity, cs)
		if err != nil || state == nil {
			return nil, err
		}
		if len(state.Extra) != 1 || string(state.Extra[0]) != skipHost(cs.ServerName) {
			return nil, nil
		}
		return state, nil
	}

	cli := tls.Server(conn, &tls.Config{
		MinVersion:    tls.VersionTLS12,
		WrapSession:   wrapSession,
		UnwrapSession: unwrapSession,
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			name, err := leafName(chi.ServerName, metadata.Destination.Fqdn)
			if err != nil {
				return nil, err
			}
			leaf, err := e.ca.leafFor(name)
			if err != nil {
				return nil, err
			}
			next, err := selectALPNs(chi.SupportedProtos)
			if err != nil {
				return nil, err
			}
			copied := *chi
			copied.SupportedProtos = append([]string{}, chi.SupportedProtos...)
			hello = &copied
			host = name
			return &tls.Config{
				Certificates:  []tls.Certificate{*leaf},
				NextProtos:    next,
				MinVersion:    tls.VersionTLS12,
				WrapSession:   wrapSession,
				UnwrapSession: unwrapSession,
			}, nil
		},
	})
	err := cli.HandshakeContext(ctx)
	if err != nil {
		return nil, E.Cause(err, "mitm client handshake")
	}
	if hello == nil || host == "" {
		_ = cli.Close()
		return nil, E.New("mitm leaf requires server name")
	}
	cs := cli.ConnectionState()
	return &hsResult{
		conn:       cli,
		hello:      hello,
		host:       host,
		tlsVersion: tlsVersionLabel(cs.Version),
		tlsResumed: cs.DidResume,
	}, nil
}

// hsOrigin 用已选 dialer 建 Origin TLS.
// 为什么: SNI/ALPN 必须复用 ClientHello, 禁止再 Match 以免二次 MITM.
func (e *Engine) hsOrigin(
	ctx context.Context,
	dialer N.Dialer,
	metadata adapter.InboundContext,
	sni string,
	alpns []string,
) (*tls.Conn, error) {
	raw, err := dialer.DialContext(ctx, N.NetworkTCP, metadata.Destination)
	if err != nil {
		return nil, E.Cause(err, "mitm origin dial")
	}
	cfg := &tls.Config{
		ServerName:         sni,
		NextProtos:         alpns,
		InsecureSkipVerify: e.options.Insecure,
		RootCAs:            adapter.RootPoolFromContext(e.ctx),
		MinVersion:         tls.VersionTLS12,
		ClientSessionCache: e.originSessionCache,
	}
	orig := tls.Client(raw, cfg)
	err = orig.HandshakeContext(ctx)
	if err != nil {
		_ = raw.Close()
		return nil, E.Cause(err, "mitm origin handshake")
	}
	return orig, nil
}

// isLocalForwardHost 判断 transparent forward 的目标是否为本机、局域网、Tailscale 或无点主机名（如 wale），
// 命中时直接走宿主机拨号，避免联调服务被误送入远程代理节点。
func isLocalForwardHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	if h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".lan") ||
		strings.HasSuffix(h, ".ts.net") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() {
			return true
		}
		cgnat := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, 0}), 10)
		return cgnat.Contains(addr)
	}
	return !strings.Contains(h, ".")
}

// dialForwardConn 为透明转发（尤其是 WebSocket Upgrade / Vite HMR）建立直连或代理上游连接，
// 本地/局域网目标优先复用继承了防回环 mark 的 DefaultDialer。
func (e *Engine) dialForwardConn(
	ctx context.Context,
	dialer N.Dialer,
	targetURL *url.URL,
	insecure bool,
) (net.Conn, error) {
	if targetURL == nil || (targetURL.Scheme != "http" && targetURL.Scheme != "https") || targetURL.Host == "" {
		return nil, E.New("mitm forward requires http/https target URL")
	}
	hostname := targetURL.Hostname()
	portStr := targetURL.Port()
	if portStr == "" {
		if targetURL.Scheme == "https" {
			portStr = "443"
		} else {
			portStr = "80"
		}
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, E.Cause(err, "mitm forward invalid port")
	}

	var raw net.Conn
	if isLocalForwardHost(hostname) {
		addr := net.JoinHostPort(hostname, portStr)
		if e.localDirectDialer != nil {
			raw, err = e.localDirectDialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(addr))
		} else {
			netDialer := &net.Dialer{Timeout: 10 * time.Second}
			raw, err = netDialer.DialContext(ctx, "tcp", addr)
		}
	} else {
		if dialer == nil {
			return nil, E.New("mitm forward remote target requires dialer: ", hostname)
		}
		raw, err = dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort(hostname, uint16(portNum)))
	}
	if err != nil {
		return nil, E.Cause(err, "mitm forward dial")
	}
	if targetURL.Scheme != "https" {
		return raw, nil
	}
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName:         hostname,
		InsecureSkipVerify: insecure,
		RootCAs:            adapter.RootPoolFromContext(e.ctx),
		MinVersion:         tls.VersionTLS12,
		ClientSessionCache: e.originSessionCache,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, E.Cause(err, "mitm forward tls handshake")
	}
	return tlsConn, nil
}

// roundTripForward 执行透明反向代理转发（Map Remote）：支持 HTTPS↔HTTP 协议转换、
// 路径重写、自定义上游 Host（显式指定优先，否则跟随目标 Host）及可选忽略自签证书。
func (e *Engine) roundTripForward(
	ctx context.Context,
	dialer N.Dialer,
	req *http.Request,
	targetRaw string,
	explicitHost string,
	insecure bool,
) (*http.Response, error) {
	targetURL, err := url.Parse(strings.TrimSpace(targetRaw))
	if err != nil {
		return nil, E.Cause(err, "mitm forward parse target url")
	}
	if (targetURL.Scheme != "http" && targetURL.Scheme != "https") || targetURL.Host == "" {
		return nil, E.New("mitm forward requires http/https target URL: ", targetRaw)
	}

	outReq := req.Clone(ctx)
	outReq.RequestURI = ""
	outReq.URL = targetURL
	if explicitHost != "" {
		outReq.Host = explicitHost
	} else {
		outReq.Host = targetURL.Host
	}

	teHeader := outReq.Header.Get("Te")
	stripHopHeaders(outReq.Header)
	if strings.EqualFold(strings.TrimSpace(teHeader), "trailers") {
		outReq.Header.Set("Te", "trailers")
	}

	hostname := targetURL.Hostname()
	portStr := targetURL.Port()
	if portStr == "" {
		if targetURL.Scheme == "https" {
			portStr = "443"
		} else {
			portStr = "80"
		}
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, E.Cause(err, "mitm forward invalid port")
	}

	useDirect := isLocalForwardHost(hostname)
	var (
		tr          *http.Transport
		closeOnDone bool
	)
	if useDirect {
		if insecure && e.forwardDirectInsecureTr != nil {
			tr = e.forwardDirectInsecureTr
		} else if e.forwardDirectTr != nil {
			tr = e.forwardDirectTr
		}
	}
	if tr == nil {
		if !useDirect && dialer == nil {
			return nil, E.New("mitm forward remote target requires dialer: ", hostname)
		}
		netDialer := &net.Dialer{Timeout: 10 * time.Second}
		tr = &http.Transport{
			ForceAttemptHTTP2:     true,
			DisableCompression:    true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			DialContext: func(dialCtx context.Context, _ string, _ string) (net.Conn, error) {
				if useDirect {
					addr := net.JoinHostPort(hostname, portStr)
					if e.localDirectDialer != nil {
						return e.localDirectDialer.DialContext(dialCtx, N.NetworkTCP, M.ParseSocksaddr(addr))
					}
					return netDialer.DialContext(dialCtx, "tcp", addr)
				}
				return dialer.DialContext(dialCtx, N.NetworkTCP, M.ParseSocksaddrHostPort(hostname, uint16(portNum)))
			},
			TLSClientConfig: &tls.Config{
				ServerName:         hostname,
				InsecureSkipVerify: insecure,
				RootCAs:            adapter.RootPoolFromContext(e.ctx),
				MinVersion:         tls.VersionTLS12,
				ClientSessionCache: e.originSessionCache,
			},
		}
		closeOnDone = true
	}

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		if closeOnDone {
			tr.CloseIdleConnections()
		}
		return nil, E.Cause(err, "mitm forward roundtrip")
	}
	if closeOnDone {
		if resp.Body != nil {
			origBody := resp.Body
			resp.Body = readCloserWrapper{
				Reader: origBody,
				closeFn: func() error {
					closeErr := origBody.Close()
					tr.CloseIdleConnections()
					return closeErr
				},
			}
		} else {
			tr.CloseIdleConnections()
		}
	}
	return resp, nil
}

func (s *sess) serve() error {
	switch s.neg {
	case nextH2:
		return s.serveH2()
	case nextH1, "http/1.0":
		return s.serveH1(bufio.NewReader(s.cli))
	case "":
		br := bufio.NewReader(s.cli)
		pre, err := br.Peek(len(http2.ClientPreface))
		if err == nil && string(pre) == http2.ClientPreface {
			s.cli = &bufConn{Conn: s.cli, r: br}
			return s.serveH2()
		}
		if err != nil && !isNormalClose(err) && err != bufio.ErrBufferFull {
			return E.Cause(err, "mitm peek http preface")
		}
		return s.serveH1(br)
	default:
		return E.New("mitm unsupported alpn: ", s.neg)
	}
}

func (s *sess) ensureOrig(want string) (net.Conn, error) {
	s.origMu.Lock()
	defer s.origMu.Unlock()
	if s.orig != nil {
		return s.orig, nil
	}
	if s.plainHTTP {
		raw, err := s.dialer.DialContext(s.ctx, N.NetworkTCP, s.meta.Destination)
		if err != nil {
			return nil, E.Cause(err, "mitm plain origin dial")
		}
		s.orig = raw
		s.origR = bufio.NewReader(raw)
		return raw, nil
	}
	next := s.alpns
	if want != "" {
		next = []string{want}
	} else if s.neg != "" {
		next = []string{s.neg}
	}
	orig, err := s.engine.hsOrigin(
		s.ctx,
		s.dialer,
		s.meta,
		s.host,
		next,
	)
	if err != nil {
		return nil, err
	}
	neg := orig.ConnectionState().NegotiatedProtocol
	if want != "" && neg != "" && neg != want {
		_ = orig.Close()
		return nil, E.New("mitm origin alpn mismatch: ", neg)
	}
	if want == nextH2 && neg != "" && neg != nextH2 {
		_ = orig.Close()
		return nil, E.New("mitm origin alpn is not h2")
	}
	s.orig = orig
	s.origR = bufio.NewReader(orig)
	return orig, nil
}

func (s *sess) closeOrig() {
	s.origMu.Lock()
	h2cc := s.h2cc
	h1Tr := s.h1Tr
	orig := s.orig
	s.h2cc = nil
	s.h1Tr = nil
	s.orig = nil
	s.origR = nil
	s.origMu.Unlock()

	if h2cc != nil {
		_ = h2cc.Close()
	}
	if h1Tr != nil {
		h1Tr.CloseIdleConnections()
	}
	if orig != nil {
		_ = orig.Close()
	}
}

func (e *Engine) logHsFail(
	ctx context.Context,
	metadata adapter.InboundContext,
	category string,
	err error,
) {
	host := leafHint(metadata)
	if metadata.ProcessInfo != nil && metadata.ProcessInfo.ProcessPath != "" {
		e.logger.ErrorContext(ctx, "mitm client handshake: ", err, " category=", category, " host=", host, " process=", metadata.ProcessInfo.ProcessPath, " pid=", metadata.ProcessInfo.ProcessID)
		return
	}
	e.logger.ErrorContext(ctx, "mitm client handshake: ", err, " category=", category, " host=", host)
}

func (e *Engine) logSess(
	ctx context.Context,
	metadata adapter.InboundContext,
	sni string,
	neg string,
	tlsVer string,
	resumed bool,
	earlySkipped int64,
) {
	if metadata.ProcessInfo != nil && metadata.ProcessInfo.ProcessPath != "" {
		if metadata.ProcessInfo.ProcessID != 0 {
			e.logger.InfoContext(ctx, "mitm intercept sni=", sni, " alpn=", neg, " tls=", tlsVer, " resumed=", resumed, " early_skipped=", earlySkipped, " process=", metadata.ProcessInfo.ProcessPath, " pid=", metadata.ProcessInfo.ProcessID)
			return
		}
		e.logger.InfoContext(ctx, "mitm intercept sni=", sni, " alpn=", neg, " tls=", tlsVer, " resumed=", resumed, " early_skipped=", earlySkipped, " process=", metadata.ProcessInfo.ProcessPath)
		return
	}
	e.logger.InfoContext(ctx, "mitm intercept sni=", sni, " alpn=", neg, " tls=", tlsVer, " resumed=", resumed, " early_skipped=", earlySkipped, " client=", clientIPString(metadata))
}

func leafName(sni string, fqdn string) (string, error) {
	name := sni
	if name == "" {
		name = fqdn
	}
	if name == "" || net.ParseIP(name) != nil {
		return "", E.New("mitm leaf requires server name")
	}
	return name, nil
}

func leafHint(metadata adapter.InboundContext) string {
	if metadata.Domain != "" {
		return metadata.Domain
	}
	return metadata.Destination.Fqdn
}

func selectALPNs(protos []string) ([]string, error) {
	if len(protos) == 0 {
		return nil, nil
	}
	next := httpALPNs(protos)
	if len(next) == 0 {
		return nil, E.New("mitm unsupported alpn")
	}
	return next, nil
}

func allowInterceptALPN(protos []string) bool {
	if len(protos) == 0 {
		return true
	}
	return len(httpALPNs(protos)) > 0
}

var errPeekHello = E.New("mitm peek client hello")

// PeekClientHello 读 ClientHello 并把字节塞回 CachedConn.
// 为什么: 关 sniff 时 Router 要自己拿 SNI 再 Match, 缓存结果避免 Intercept 阶段二次套壳 Peek.
func PeekClientHello(ctx context.Context, conn net.Conn) (*tls.ClientHelloInfo, net.Conn, error) {
	if pc, ok := conn.(peekedConn); ok && pc.PeekedClientHello() != nil {
		return pc.PeekedClientHello(), conn, nil
	}
	var cache bytes.Buffer
	reader := io.TeeReader(conn, &cache)
	var hello *tls.ClientHelloInfo
	err := tls.Server(sbufio.NewReadOnlyConn(reader), &tls.Config{
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			copied := *chi
			copied.SupportedProtos = append([]string{}, chi.SupportedProtos...)
			hello = &copied
			return nil, errPeekHello
		},
	}).HandshakeContext(ctx)
	replay := conn
	var hasEarlyData bool
	if cache.Len() > 0 {
		raw := cache.Bytes()
		hasEarlyData, _ = inspectRawClientHello(raw)
		replay = sbufio.NewCachedConn(conn, buf.As(raw).ToOwned())
	}
	if hello == nil {
		return nil, replay, err
	}
	return hello, &peekedHelloConn{Conn: replay, hello: hello, hasEarlyData: hasEarlyData}, nil
}

func (e *Engine) bypass(
	ctx context.Context,
	conn net.Conn,
	metadata adapter.InboundContext,
	dialer N.Dialer,
	onClose N.CloseHandlerFunc,
	reason string,
) {
	e.PublishBypass(ctx, metadata, reason)
	dest, err := dialer.DialContext(ctx, N.NetworkTCP, metadata.Destination)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	err = sbufio.CopyConn(ctx, conn, dest)
	if onClose != nil {
		onClose(err)
	}
}

func httpALPNs(protos []string) []string {
	var next []string
	for _, proto := range protos {
		if proto == nextH2 || proto == nextH1 || proto == "http/1.0" {
			next = append(next, proto)
		}
	}
	return next
}

func newSessID(host string) string {
	return host + "-" + itoa(sessSeq.Add(1))
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

func isNormalClose(err error) bool {
	return err == nil || E.IsClosedOrCanceled(err) || E.IsClosed(err) || err == io.EOF
}

func (s *sess) maxBodyBytes() int {
	if s.engine != nil && s.engine.options.MaxBodyBytes > 0 {
		return s.engine.options.MaxBodyBytes
	}
	return defaultMaxBodyBytes
}

func (s *sess) event(event adapter.MITMCaptureEvent) adapter.MITMCaptureEvent {
	if event.SessionID == "" {
		event.SessionID = s.sid
	}
	if event.Host == "" {
		event.Host = s.host
	}
	if event.Scheme == "" {
		event.Scheme = s.scheme
	}
	if event.ClientIP == "" {
		event.ClientIP = clientIPString(s.meta)
	}
	if event.ALPN == "" {
		event.ALPN = s.neg
	}
	if event.TLSVersion == "" {
		event.TLSVersion = s.tlsVersion
	}
	if s.tlsResumed {
		event.TLSResumed = true
	}
	if event.EarlyDataSkipped == 0 && s.earlyDataSkipped > 0 {
		event.EarlyDataSkipped = s.earlyDataSkipped
	}
	fillOwner(&event, s.meta.ProcessInfo)
	return event
}
