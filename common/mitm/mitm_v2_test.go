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
