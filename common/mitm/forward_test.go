package mitm

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/stretchr/testify/require"
)

func TestIsLocalForwardHost(t *testing.T) {
	t.Parallel()
	cases := []struct {
		host string
		want bool
	}{
		{"localhost", true},
		{"dev.localhost", true},
		{"wale", true},
		{"macbook.local", true},
		{"router.lan", true},
		{"wale.tail45bee.ts.net", true},
		{"127.0.0.1", true},
		{"::1", true},
		{"192.168.1.20", true},
		{"10.0.0.5", true},
		{"100.64.0.9", true},
		{"m.duitang.com", false},
		{"1.1.1.1", false},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.want, isLocalForwardHost(tc.host))
		})
	}
}

func TestForwardFilterAndRoundTrip(t *testing.T) {
	t.Parallel()

	var gotPath, gotHost, gotEnv string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RequestURI()
		gotHost = r.Host
		gotEnv = r.Header.Get("X-Env")
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte("console.log('dev')"))
	}))
	defer upstream.Close()

	engine := newTestEngine(t)
	urlRE := regexp.MustCompile(`^https://m\.duitang\.com/static/(.*)$`)
	req, err := http.NewRequest(http.MethodGet, "https://m.duitang.com/static/app.js?v=1", nil)
	require.NoError(t, err)
	req.Host = "m.duitang.com"

	filters := []storedFilter{
		{
			pub: adapter.MITMFilter{
				ID:     "fw-1",
				Type:   "forward",
				Target: upstream.URL + "/$1",
				Request: &adapter.MITMHeaderPatch{
					Set: map[string]string{"X-Env": "t123"},
				},
			},
			urlRE: urlRE,
		},
	}
	res := applyRequestFilters(filters, req, "https")
	require.False(t, res.shortCircuit)
	require.Equal(t, upstream.URL+"/app.js?v=1", res.forwardURL)
	require.Empty(t, res.forwardExplicitHost)

	resp, err := engine.roundTripForward(context.Background(), nil, req, res.forwardURL, res.forwardExplicitHost, false)
	require.NoError(t, err)
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "console.log('dev')", string(body))
	require.Equal(t, "/app.js?v=1", gotPath)
	require.Equal(t, "t123", gotEnv)
	require.Equal(t, strings.TrimPrefix(upstream.URL, "http://"), gotHost)

	// 显式指定 Host 时应保留用户自定义 Host。
	filters[0].pub.Request.Set["Host"] = "custom.internal"
	res2 := applyRequestFilters(filters, req, "https")
	require.Equal(t, "custom.internal", res2.forwardExplicitHost)

	resp2, err := engine.roundTripForward(context.Background(), nil, req, res2.forwardURL, res2.forwardExplicitHost, false)
	require.NoError(t, err)
	_ = resp2.Body.Close()
	require.Equal(t, "custom.internal", gotHost)
}

type countingFlushWriter struct {
	httptest.ResponseRecorder
	flushes int
}

func (c *countingFlushWriter) Flush() {
	c.flushes++
	c.ResponseRecorder.Flush()
}

func TestMediaSkipAndH2Flush(t *testing.T) {
	t.Parallel()

	engine := newTestEngine(t)
	require.True(t, engine.SkipMediaBody())

	imgResp := &http.Response{
		Header:        http.Header{"Content-Type": {"image/webp"}},
		ContentLength: 2048,
	}
	sseResp := &http.Response{
		Header:        http.Header{"Content-Type": {"text/event-stream"}},
		ContentLength: -1,
	}
	require.True(t, shouldSkipMediaBody(engine, imgResp, false))
	require.False(t, shouldSkipMediaBody(engine, imgResp, true))
	require.False(t, isStreamingResponse(imgResp))
	require.True(t, isStreamingResponse(sseResp))

	engine.SetSkipMediaBody(false)
	require.False(t, shouldSkipMediaBody(engine, imgResp, false))

	payload := bytes.Repeat([]byte("a"), 100*1024)
	wFast := &countingFlushWriter{}
	sample, total, trunc := copyWithFlushAndTap(wFast, bytes.NewReader(payload), 0, false)
	require.Equal(t, int64(len(payload)), total)
	require.Empty(t, sample)
	require.False(t, trunc)
	require.Zero(t, wFast.flushes)

	wStream := &countingFlushWriter{}
	_, total2, _ := copyWithFlushAndTap(wStream, bytes.NewReader(payload), 64, true)
	require.Equal(t, int64(len(payload)), total2)
	require.Greater(t, wStream.flushes, 1)
}

func TestReplaceStateAtomicityAndScopeRestricted(t *testing.T) {
	t.Parallel()

	engine := newTestEngine(t)
	require.NoError(t, engine.SetEnabled(true))

	// 初始放入一个有效白名单与规则。
	require.NoError(t, engine.ReplaceState(
		[]adapter.MITMScope{{ID: "group:dev", Domain: []string{"api.example.com"}}},
		[]adapter.MITMFilter{{ID: "f1", Type: "forward", Target: "http://127.0.0.1:8080/"}},
		true,
		true,
	))

	// 传入非法 filter，确认现有状态完全未被破坏。
	err := engine.ReplaceState(
		[]adapter.MITMScope{{ID: "group:other", Domain: []string{"other.example.com"}}},
		[]adapter.MITMFilter{{ID: "bad", Type: "forward", Target: ""}},
		false,
		false,
	)
	require.Error(t, err)
	require.Len(t, engine.Scopes(), 1)
	require.Equal(t, "group:dev", engine.Scopes()[0].ID)
	require.Len(t, engine.Filters(), 1)
	require.Equal(t, "f1", engine.Filters()[0].ID)
	require.True(t, engine.SkipMediaBody())
	require.True(t, engine.scopeRestricted.Load())

	// 白名单限制开启且有效 Scope 为空时，Match 必须返回 false（禁止退回全量解密）。
	require.NoError(t, engine.ReplaceState(nil, nil, true, true))
	meta := adapter.InboundContext{Domain: "cdn.example.com"}
	require.False(t, engine.Match(&meta))

	// 关闭白名单限制（纯全局抓包）且 Scope 为空时，Match 返回 true。
	require.NoError(t, engine.ReplaceState(nil, nil, true, false))
	require.True(t, engine.Match(&meta))
}

func TestMultipleForwardRulesFirstWinnerOwnsHostAndHeaders(t *testing.T) {
	t.Parallel()

	filters := []storedFilter{
		{
			pub: adapter.MITMFilter{
				ID:       "fw-order",
				Type:     "forward",
				Priority: 10,
				Target:   "http://server-a/order/$1",
				Request:  &adapter.MITMHeaderPatch{Set: map[string]string{"Host": "order.internal", "X-Winner": "a"}},
				Response: &adapter.MITMHeaderPatch{Set: map[string]string{"X-Resp": "a"}},
			},
			urlRE: regexp.MustCompile(`^https://api\.example\.com/api/order/(.*)$`),
		},
		{
			pub: adapter.MITMFilter{
				ID:       "fw-api",
				Type:     "forward",
				Priority: 20,
				Target:   "http://server-b/api/$1",
				Request:  &adapter.MITMHeaderPatch{Set: map[string]string{"Host": "api.internal", "X-Winner": "b"}},
				Response: &adapter.MITMHeaderPatch{Set: map[string]string{"X-Resp": "b"}},
			},
			urlRE: regexp.MustCompile(`^https://api\.example\.com/api/(.*)$`),
		},
	}

	req, err := http.NewRequest(http.MethodGet, "https://api.example.com/api/order/123", nil)
	require.NoError(t, err)
	req.Host = "api.example.com"

	res := applyRequestFilters(filters, req, "https")
	require.Equal(t, "fw-order", res.matchedForwardID)
	require.Equal(t, "http://server-a/order/123", res.forwardURL)
	require.Equal(t, "order.internal", res.forwardExplicitHost)
	require.Equal(t, "a", req.Header.Get("X-Winner"))

	resp := &http.Response{Header: make(http.Header)}
	applyResponseFilters(filters, req, resp, "https", 1024, res.matchedForwardID)
	require.Equal(t, "a", resp.Header.Get("X-Resp"))
}

func TestApplyBodyRewritePreservesOversizedAndCorruptGzip(t *testing.T) {
	t.Parallel()

	// 超出上限的响应体不得被截断。
	bigPayload := strings.Repeat("hello-world-", 100)
	respBig := &http.Response{
		Header:        http.Header{"Content-Type": {"text/plain"}},
		Body:          io.NopCloser(strings.NewReader(bigPayload)),
		ContentLength: int64(len(bigPayload)),
	}
	applyBodyRewrite(respBig, regexp.MustCompile("hello"), "hi", 64)
	gotBig, err := io.ReadAll(respBig.Body)
	require.NoError(t, err)
	require.NoError(t, respBig.Body.Close())
	require.Equal(t, bigPayload, string(gotBig))

	// 非法 gzip 不得删除 Content-Encoding 或篡改原始字节。
	badGzip := []byte("not-a-valid-gzip-stream")
	respGzip := &http.Response{
		Header:        http.Header{"Content-Encoding": {"gzip"}},
		Body:          io.NopCloser(bytes.NewReader(badGzip)),
		ContentLength: int64(len(badGzip)),
	}
	applyBodyRewrite(respGzip, regexp.MustCompile("not"), "ok", 1024)
	gotGzip, err := io.ReadAll(respGzip.Body)
	require.NoError(t, err)
	require.NoError(t, respGzip.Body.Close())
	require.Equal(t, "gzip", respGzip.Header.Get("Content-Encoding"))
	require.Equal(t, badGzip, gotGzip)
}

func TestForwardWebSocketUpgrade(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "expected upgrade", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
	}))
	defer upstream.Close()

	engine := newTestEngine(t)
	require.NoError(t, engine.SetEnabled(true))
	require.NoError(t, engine.ReplaceState(nil, []adapter.MITMFilter{
		{
			ID:     "fw-ws",
			Type:   "forward",
			Target: upstream.URL + "/ws",
			When:   adapter.MITMFilterWhen{URLRegex: `^https://dev\.example\.com/ws$`},
		},
	}, true, false))

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	go func() {
		defer serverConn.Close()
		s := &sess{
			ctx:    context.Background(),
			engine: engine,
			sid:    "ws-test",
			host:   "dev.example.com",
			scheme: "https",
			cli:    serverConn,
		}
		_ = s.serveH1(bufio.NewReader(serverConn))
	}()

	reqRaw := "GET /ws HTTP/1.1\r\nHost: dev.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
	_, err := clientConn.Write([]byte(reqRaw))
	require.NoError(t, err)

	req, _ := http.NewRequest(http.MethodGet, "https://dev.example.com/ws", nil)
	resp, err := http.ReadResponse(bufio.NewReader(clientConn), req)
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
	_ = resp.Body.Close()

	// 验证 dialForwardConn 直接解析 URL 也正常工作。
	u, err := url.Parse(upstream.URL + "/ws")
	require.NoError(t, err)
	c, err := engine.dialForwardConn(context.Background(), nil, u, false)
	require.NoError(t, err)
	_ = c.Close()
}
