package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

func TestClientIPScopeAndWildcardRejection(t *testing.T) {
	t.Parallel()

	engine := newTestEngine(t)
	require.NoError(t, engine.SetEnabled(true))

	err := engine.AddScope(adapter.MITMScope{
		ID:       "bad-v4",
		ClientIP: []string{"0.0.0.0/0"},
	})
	require.Error(t, err)

	err = engine.AddScope(adapter.MITMScope{
		ID:       "bad-v6",
		ClientIP: []string{"::/0"},
	})
	require.Error(t, err)

	require.NoError(t, engine.AddScope(adapter.MITMScope{
		ID:       "phone",
		ClientIP: []string{"192.168.31.120", "10.20.0.0/16"},
	}))

	matchPhone := adapter.InboundContext{
		Domain: "api.example.com",
		Source: M.Socksaddr{Addr: netip.MustParseAddr("192.168.31.120"), Port: 54321},
	}
	require.True(t, engine.Match(&matchPhone))

	matchSubnet := adapter.InboundContext{
		Domain: "api.example.com",
		Source: M.Socksaddr{Addr: netip.MustParseAddr("10.20.5.9"), Port: 54322},
	}
	require.True(t, engine.Match(&matchSubnet))

	otherHost := adapter.InboundContext{
		Domain: "api.example.com",
		Source: M.Socksaddr{Addr: netip.MustParseAddr("192.168.31.10"), Port: 54323},
	}
	require.False(t, engine.Match(&otherHost))
}

func TestDisablePersistSkipsStatePath(t *testing.T) {
	t.Parallel()

	engine, err := NewEngine(context.Background(), log.NewNOPFactory().Logger(), option.MITMOptions{
		AutoGenerate:   true,
		DisablePersist: true,
		Enabled:        true,
		Scopes: []option.MITMScope{{
			ID:     "demo",
			Domain: []string{"example.com"},
		}},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = engine.Close() })

	require.NoError(t, engine.Start(adapter.StartStateStart))
	require.True(t, engine.Enabled())
	require.Len(t, engine.Scopes(), 1)
}

func TestCASubjectKeyIDAndLeafCacheBoundedExpiry(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	ca := &authority{
		options:   option.MITMOptions{AutoGenerate: true},
		timeFunc:  func() time.Time { return now },
		leafCache: make(map[string]cachedLeaf),
	}
	require.NoError(t, ca.ensure())

	caCert, err := x509.ParseCertificate(ca.cert.Raw)
	require.NoError(t, err)
	require.NotEmpty(t, caCert.SubjectKeyId)

	firstLeaf, err := ca.leafFor("one.example.com")
	require.NoError(t, err)
	cachedAgain, err := ca.leafFor("one.example.com")
	require.NoError(t, err)
	require.Same(t, firstLeaf, cachedAgain)

	// 时间推进到接近过期（超过 29 天进入 24h 续期窗口），应自动重签而非继续返回快过期的证书。
	now = now.Add(29*24*time.Hour + time.Hour)
	renewedLeaf, err := ca.leafFor("one.example.com")
	require.NoError(t, err)
	require.NotSame(t, firstLeaf, renewedLeaf)

	// 验证缓存上限：插入超过 maxLeafCacheEntries 后缓存大小仍被严格限制。
	for i := 0; i < maxLeafCacheEntries+10; i++ {
		_, err := ca.leafFor(fmt.Sprintf("host-%d.example.com", i))
		require.NoError(t, err)
	}
	ca.access.Lock()
	cacheLen := len(ca.leafCache)
	ca.access.Unlock()
	require.LessOrEqual(t, cacheLen, maxLeafCacheEntries)
}

func TestBodyCaptureAndTruncationHTTP1(t *testing.T) {
	t.Parallel()

	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/plain")
		// 返回大于 32 字节（MaxBodyBytes=32）的 chunked 响应。
		_, _ = fmt.Fprintf(w, "echo:%s|extra-padding-to-exceed-limit", string(body))
	}))
	origin.TLS = &tls.Config{NextProtos: []string{"http/1.1"}}
	origin.StartTLS()
	defer origin.Close()

	engine, err := NewEngine(context.Background(), log.NewNOPFactory().Logger(), option.MITMOptions{
		AutoGenerate:   true,
		DisablePersist: true,
		Insecure:       true,
		Enabled:        true,
		MaxBodyBytes:   32,
		Scopes: []option.MITMScope{{
			ID:     "ex",
			Domain: []string{"example.com"},
		}},
	})
	require.NoError(t, err)
	require.NoError(t, engine.Start(adapter.StartStateStart))
	t.Cleanup(func() { _ = engine.Close() })

	events, unsub := engine.SubscribeCapture()
	defer unsub()

	client, server := net.Pipe()
	defer client.Close()
	go engine.Intercept(
		context.Background(),
		server,
		adapter.InboundContext{
			Domain:      "example.com",
			Destination: M.ParseSocksaddr(origin.Listener.Addr().String()),
			Source:      M.Socksaddr{Addr: netip.MustParseAddr("192.168.31.88"), Port: 12345},
		},
		staticDialer{addr: origin.Listener.Addr().String()},
		nil,
	)

	tlsClient := handshakeClient(t, engine, client, "example.com")
	reqPayload := strings.Repeat("A", 40)
	req, err := http.NewRequest(http.MethodPost, "https://example.com/upload", strings.NewReader(reqPayload))
	require.NoError(t, err)
	req.Header.Set("Connection", "close")
	require.NoError(t, req.Write(tlsClient))

	resp, err := http.ReadResponse(bufio.NewReader(tlsClient), req)
	require.NoError(t, err)
	fullResp, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, "echo:"+reqPayload+"|extra-padding-to-exceed-limit", string(fullResp))

	var completed adapter.MITMCaptureEvent
	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-events:
			if ev.Complete {
				completed = ev
				goto VERIFY
			}
		case <-deadline:
			t.Fatal("timed out waiting for completed capture event")
		}
	}

VERIFY:
	require.Equal(t, "192.168.31.88", completed.ClientIP)
	require.Equal(t, "https", completed.Scheme)
	require.True(t, completed.RequestBodyTruncated)
	require.Equal(t, int64(40), completed.RequestBodySize)
	require.Len(t, completed.RequestBody, 32)
	require.True(t, completed.ResponseBodyTruncated)
	require.Equal(t, int64(len(fullResp)), completed.ResponseBodySize)
	require.Len(t, completed.ResponseBody, 32)
}

func TestHTTP2ClientToHTTP1OriginDowngradeAndSSEFlush(t *testing.T) {
	t.Parallel()

	releaseSecond := make(chan struct{})
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: first\n\n")
		flusher.Flush()
		<-releaseSecond
		_, _ = io.WriteString(w, "data: second\n\n")
		flusher.Flush()
	}))
	// 源站刻意仅允许 HTTP/1.1（关闭 HTTP/2），验证 H2 客户端连接不会报 origin alpn is not h2。
	origin.TLS = &tls.Config{NextProtos: []string{"http/1.1"}}
	origin.StartTLS()
	defer origin.Close()

	engine, err := NewEngine(context.Background(), log.NewNOPFactory().Logger(), option.MITMOptions{
		AutoGenerate:   true,
		DisablePersist: true,
		Insecure:       true,
		Enabled:        true,
		Scopes: []option.MITMScope{{
			ID:     "sse",
			Domain: []string{"stream.example"},
		}},
	})
	require.NoError(t, err)
	require.NoError(t, engine.Start(adapter.StartStateStart))
	t.Cleanup(func() { _ = engine.Close() })

	client, server := net.Pipe()
	defer client.Close()
	go engine.Intercept(
		context.Background(),
		server,
		adapter.InboundContext{
			Domain:      "stream.example",
			Destination: M.ParseSocksaddr(origin.Listener.Addr().String()),
		},
		staticDialer{addr: origin.Listener.Addr().String()},
		nil,
	)

	tlsClient := handshakeClientWithALPN(t, engine, client, "stream.example", []string{"h2"})
	tr := &http2.Transport{}
	cc, err := tr.NewClientConn(tlsClient)
	require.NoError(t, err)
	defer cc.Close()

	req, err := http.NewRequest(http.MethodGet, "https://stream.example/events", nil)
	require.NoError(t, err)
	resp, err := cc.RoundTrip(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// 首包 SSE 数据必须在源站关闭连接前立即到达客户端。
	firstChunk := make([]byte, 64)
	n, err := resp.Body.Read(firstChunk)
	require.NoError(t, err)
	require.Contains(t, string(firstChunk[:n]), "data: first")

	close(releaseSecond)
	rest, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Contains(t, string(rest), "data: second")
}

func TestPlainHTTPInterceptCapture(t *testing.T) {
	t.Parallel()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Origin", "plain")
		_, _ = w.Write(bytes.ToUpper(body))
	}))
	defer origin.Close()

	engine, err := NewEngine(context.Background(), log.NewNOPFactory().Logger(), option.MITMOptions{
		AutoGenerate:   true,
		DisablePersist: true,
		Enabled:        true,
		Scopes: []option.MITMScope{{
			ID:     "plain",
			Domain: []string{"plain.example"},
		}},
	})
	require.NoError(t, err)
	require.NoError(t, engine.Start(adapter.StartStateStart))
	t.Cleanup(func() { _ = engine.Close() })

	events, unsub := engine.SubscribeCapture()
	defer unsub()

	client, server := net.Pipe()
	defer client.Close()
	go engine.Intercept(
		context.Background(),
		server,
		adapter.InboundContext{
			Protocol:    C.ProtocolHTTP,
			Domain:      "plain.example",
			Destination: M.ParseSocksaddr(strings.TrimPrefix(origin.URL, "http://")),
		},
		staticDialer{addr: strings.TrimPrefix(origin.URL, "http://")},
		nil,
	)

	req, err := http.NewRequest(http.MethodPost, "http://plain.example/ping", strings.NewReader("hello"))
	require.NoError(t, err)
	req.Header.Set("Connection", "close")
	require.NoError(t, req.Write(client))

	resp, err := http.ReadResponse(bufio.NewReader(client), req)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, "HELLO", string(body))

	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-events:
			if ev.Complete {
				require.Equal(t, "http", ev.Scheme)
				require.Equal(t, "hello", string(ev.RequestBody))
				require.Equal(t, "HELLO", string(ev.ResponseBody))
				require.Equal(t, "plain", ev.ResponseHeaders["X-Origin"][0])
				return
			}
		case <-deadline:
			t.Fatal("timed out waiting for plain HTTP capture event")
		}
	}
}

func TestEngineEmptyScopesMatchesAllWhenEnabled(t *testing.T) {
	t.Parallel()

	engine, err := NewEngine(context.Background(), log.NewNOPFactory().Logger(), option.MITMOptions{
		AutoGenerate:   true,
		DisablePersist: true,
		Enabled:        false,
	})
	require.NoError(t, err)
	require.NoError(t, engine.Start(adapter.StartStateStart))
	t.Cleanup(func() { _ = engine.Close() })

	withHost := &adapter.InboundContext{
		Domain: "www.baidu.com",
		ProcessInfo: &adapter.ConnectionOwner{
			ProcessPath: "/usr/bin/curl",
			ProcessID:   100,
		},
	}
	noHost := &adapter.InboundContext{}

	// 解密关闭时，空范围同样不匹配。
	require.False(t, engine.Match(withHost))

	// 解密开启且范围为空时，默认匹配全部含 SNI/Fqdn 的流量，无 host 仍拒绝。
	require.NoError(t, engine.SetEnabled(true))
	require.True(t, engine.Match(withHost))
	require.False(t, engine.Match(noHost))

	// 同进程+host 粘性跳过依然优先生效。
	engine.markSkip(*withHost)
	require.False(t, engine.Match(withHost))

	// 添加具体白名单后，切换为仅命中规则才解密。
	require.NoError(t, engine.AddScope(adapter.MITMScope{
		ID:     "only-api",
		Domain: []string{"api.example.com"},
	}))
	require.True(t, engine.Match(&adapter.InboundContext{Domain: "api.example.com"}))
	require.False(t, engine.Match(&adapter.InboundContext{Domain: "other.example.com"}))
}

func TestHTTPRewriteRedirectMockAndBody(t *testing.T) {
	t.Parallel()

	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"plan":"free","header":"` + r.Header.Get("X-Rewrite") + `"}`))
	}))
	origin.TLS = &tls.Config{NextProtos: []string{"http/1.1"}}
	origin.StartTLS()
	defer origin.Close()

	engine, err := NewEngine(context.Background(), log.NewNOPFactory().Logger(), option.MITMOptions{
		AutoGenerate:   true,
		DisablePersist: true,
		Insecure:       true,
		Enabled:        true,
		Filters: []option.MITMFilter{
			{
				ID:       "redirect-old",
				Type:     "redirect",
				Priority: 10,
				When:     option.MITMFilterWhen{URLRegex: `^https://rewrite\.example/old/(.*)$`},
				Target:   "https://rewrite.example/new/$1",
				Status:   http.StatusFound,
			},
			{
				ID:       "mock-vip",
				Type:     "mock",
				Priority: 20,
				When:     option.MITMFilterWhen{URLRegex: `^https://rewrite\.example/mock$`},
				Status:   http.StatusCreated,
				Response: &option.MITMHeaderPatch{Set: map[string]string{"Content-Type": "application/json"}},
				MockBody: `{"mock":true}`,
			},
			{
				ID:       "req-header",
				Type:     "header",
				Priority: 30,
				When:     option.MITMFilterWhen{URLRegex: `^https://rewrite\.example/api`},
				Request:  &option.MITMHeaderPatch{Set: map[string]string{"X-Rewrite": "applied"}},
				Response: &option.MITMHeaderPatch{Set: map[string]string{"X-Resp": "patched"}},
			},
			{
				ID:              "body-upgrade",
				Type:            "body",
				Priority:        40,
				When:            option.MITMFilterWhen{URLRegex: `^https://rewrite\.example/api`},
				BodyPattern:     `"plan":"free"`,
				BodyReplacement: `"plan":"pro"`,
			},
		},
	})
	require.NoError(t, err)
	require.NoError(t, engine.Start(adapter.StartStateStart))
	t.Cleanup(func() { _ = engine.Close() })

	roundTrip := func(rawURL string) (*http.Response, string) {
		client, server := net.Pipe()
		defer client.Close()
		go engine.Intercept(
			context.Background(),
			server,
			adapter.InboundContext{
				Domain:      "rewrite.example",
				Destination: M.ParseSocksaddr(origin.Listener.Addr().String()),
			},
			staticDialer{addr: origin.Listener.Addr().String()},
			nil,
		)
		tlsClient := handshakeClientWithALPN(t, engine, client, "rewrite.example", []string{"http/1.1"})
		req, reqErr := http.NewRequest(http.MethodGet, rawURL, nil)
		require.NoError(t, reqErr)
		req.Header.Set("Connection", "close")
		require.NoError(t, req.Write(tlsClient))
		resp, respErr := http.ReadResponse(bufio.NewReader(tlsClient), req)
		require.NoError(t, respErr)
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		require.NoError(t, readErr)
		return resp, string(body)
	}

	redirResp, _ := roundTrip("https://rewrite.example/old/v2")
	require.Equal(t, http.StatusFound, redirResp.StatusCode)
	require.Equal(t, "https://rewrite.example/new/v2", redirResp.Header.Get("Location"))

	mockResp, mockBody := roundTrip("https://rewrite.example/mock")
	require.Equal(t, http.StatusCreated, mockResp.StatusCode)
	require.Equal(t, `{"mock":true}`, mockBody)

	apiResp, apiBody := roundTrip("https://rewrite.example/api")
	require.Equal(t, http.StatusOK, apiResp.StatusCode)
	require.Equal(t, "patched", apiResp.Header.Get("X-Resp"))
	require.JSONEq(t, `{"plan":"pro","header":"applied"}`, apiBody)
}

func TestHTTP2GRPCTrailersPreserved(t *testing.T) {
	t.Parallel()

	var seenTE string
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenTE = r.Header.Get("Te")
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
		w.WriteHeader(http.StatusOK)
		// 发送 5 字节 gRPC 帧 + 4 字节负载。
		_, _ = w.Write([]byte{0, 0, 0, 0, 4, 0x08, 0x96, 0x01, 0x10})
		w.Header().Set("Grpc-Status", "0")
		w.Header().Set("Grpc-Message", "ok")
	}))
	origin.EnableHTTP2 = true
	origin.TLS = &tls.Config{NextProtos: []string{"h2"}}
	origin.StartTLS()
	defer origin.Close()

	engine, err := NewEngine(context.Background(), log.NewNOPFactory().Logger(), option.MITMOptions{
		AutoGenerate:   true,
		DisablePersist: true,
		Insecure:       true,
		Enabled:        true,
	})
	require.NoError(t, err)
	require.NoError(t, engine.Start(adapter.StartStateStart))
	t.Cleanup(func() { _ = engine.Close() })

	events, unsub := engine.SubscribeCapture()
	defer unsub()

	client, server := net.Pipe()
	defer client.Close()
	go engine.Intercept(
		context.Background(),
		server,
		adapter.InboundContext{
			Domain:      "grpc.example",
			Destination: M.ParseSocksaddr(origin.Listener.Addr().String()),
		},
		staticDialer{addr: origin.Listener.Addr().String()},
		nil,
	)

	tlsClient := handshakeClientWithALPN(t, engine, client, "grpc.example", []string{"h2"})
	tr := &http2.Transport{}
	cc, err := tr.NewClientConn(tlsClient)
	require.NoError(t, err)
	defer cc.Close()

	req, err := http.NewRequest(http.MethodPost, "https://grpc.example/pkg.Svc/Call", bytes.NewReader([]byte{0, 0, 0, 0, 2, 0x08, 0x01}))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")

	resp, err := cc.RoundTrip(req)
	require.NoError(t, err)
	_, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, "trailers", strings.ToLower(seenTE))
	require.Equal(t, "0", resp.Trailer.Get("Grpc-Status"))
	require.Equal(t, "ok", resp.Trailer.Get("Grpc-Message"))

	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-events:
			if ev.Complete {
				require.Equal(t, "0", http.Header(ev.ResponseTrailers).Get("Grpc-Status"))
				require.Equal(t, "ok", http.Header(ev.ResponseTrailers).Get("Grpc-Message"))
				return
			}
		case <-deadline:
			t.Fatal("timed out waiting for completed gRPC capture event")
		}
	}
}

func TestDisableStopsCaptureAndFiltersImmediately(t *testing.T) {
	t.Parallel()

	engine := newTestEngine(t)
	require.NoError(t, engine.SetEnabled(true))
	require.NoError(t, engine.AddFilter(adapter.MITMFilter{
		ID:       "mock-1",
		Type:     "mock",
		MockBody: "ok",
	}))

	events, cancel := engine.SubscribeCapture()
	defer cancel()

	require.NotEmpty(t, engine.snapshotFilters())
	require.NoError(t, engine.SetEnabled(false))
	require.Empty(t, engine.snapshotFilters())

	engine.publishCaptured(adapter.MITMCaptureEvent{
		SessionID: "s-1",
		Host:      "example.com",
		Method:    "GET",
		Path:      "/",
	})

	select {
	case ev := <-events:
		t.Fatalf("unexpected capture event while MITM disabled: %+v", ev)
	default:
	}
}
