package mitm

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	defaultMaxBodyBytes   = 1 << 20
	fastCopyChunkSize     = 64 * 1024
	streamFlushChunkSize  = 16 * 1024
)

// shouldSkipMediaBody 在响应为媒体或二进制大文件且未命中 body 重写时跳过 1 MiB 抓包缓冲，
// 降低图片密集页面的内存拷贝与 GC 抖动。
func shouldSkipMediaBody(engine *Engine, resp *http.Response, hasBodyRewrite bool) bool {
	if hasBodyRewrite || engine == nil || !engine.SkipMediaBody() || resp == nil {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	return strings.HasPrefix(ct, "image/") ||
		strings.HasPrefix(ct, "video/") ||
		strings.HasPrefix(ct, "audio/") ||
		strings.HasPrefix(ct, "font/") ||
		strings.HasPrefix(ct, "application/octet-stream")
}

// isStreamingResponse 仅对 SSE、gRPC 或未知长度的响应（含实时音视频流）逐片 Flush，
// 已知长度的静态图片/资源走批量写入避免每 16 KiB 强制冲刷。
func isStreamingResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") || strings.Contains(ct, "application/grpc") {
		return true
	}
	return resp.ContentLength < 0
}

// reqBodyCapture 记录有界抓包后的请求体切片与总字节数；
// 当体积超过上限时停止缓冲并改用流式转发，避免大上传把内核打 OOM。
type reqBodyCapture struct {
	data       []byte
	total      *atomic.Int64
	truncated  bool
	rewindable bool
}

func (c reqBodyCapture) snapshot() ([]byte, int64, bool) {
	if c.total == nil {
		return c.data, int64(len(c.data)), c.truncated
	}
	return c.data, c.total.Load(), c.truncated
}

type countingStreamReader struct {
	r     io.Reader
	total *atomic.Int64
}

func (c *countingStreamReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.total.Add(int64(n))
	}
	return n, err
}

type readCloserWrapper struct {
	io.Reader
	closeFn func() error
}

func (w readCloserWrapper) Close() error {
	if w.closeFn != nil {
		return w.closeFn()
	}
	return nil
}

// bodyTapReadCloser 边把响应体透传给客户端，边抽取不超过上限的明文副本用于抓包事件。
type bodyTapReadCloser struct {
	orig      io.ReadCloser
	limit     int
	buf       bytes.Buffer
	total     int64
	truncated bool
}

func newBodyTapReadCloser(orig io.ReadCloser, limit int) *bodyTapReadCloser {
	if orig == nil {
		return nil
	}
	return &bodyTapReadCloser{
		orig:  orig,
		limit: limit,
	}
}

func (t *bodyTapReadCloser) Read(p []byte) (int, error) {
	n, err := t.orig.Read(p)
	if n > 0 {
		t.total += int64(n)
		t.appendSample(p[:n])
	}
	return n, err
}

func (t *bodyTapReadCloser) appendSample(chunk []byte) {
	if t.limit <= 0 {
		return
	}
	remain := t.limit - t.buf.Len()
	if remain > 0 {
		if len(chunk) <= remain {
			_, _ = t.buf.Write(chunk)
		} else {
			_, _ = t.buf.Write(chunk[:remain])
			t.truncated = true
		}
		return
	}
	if len(chunk) > 0 {
		t.truncated = true
	}
}

func (t *bodyTapReadCloser) Close() error {
	return t.orig.Close()
}

func (t *bodyTapReadCloser) snapshot() ([]byte, int64, bool) {
	if t == nil {
		return nil, 0, false
	}
	return append([]byte(nil), t.buf.Bytes()...), t.total, t.truncated
}

func (s *sess) serveH1(br *bufio.Reader) error {
	s.cliR = br
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			if isNormalClose(err) {
				return nil
			}
			return E.Cause(err, "mitm read http1 request")
		}
		closeAfter, err := s.roundH1(req)
		_ = req.Body.Close()
		if err != nil {
			return err
		}
		if closeAfter {
			return nil
		}
	}
}

func (s *sess) roundH1(req *http.Request) (bool, error) {
	start := time.Now()
	if req.Host == "" {
		req.Host = s.host
	}
	path := req.URL.RequestURI()
	rawReq := cloneHeader(req.Header)
	upgrade := isH1WebSocket(req)
	closeRequested := req.Close

	// 每个 HTTP/1.1 请求获取一次最新不可变 Filter 快照，确保热开关分组对存量长连接立即生效。
	filters := s.engine.snapshotFilters()
	filterRes := applyRequestFilters(filters, req, s.scheme)
	if filterRes.shortCircuit {
		hdr := filterRes.headers
		if hdr == nil {
			hdr = make(http.Header)
		}
		var bodyReader io.ReadCloser = http.NoBody
		if len(filterRes.body) > 0 {
			bodyReader = io.NopCloser(bytes.NewReader(filterRes.body))
		}
		resp := &http.Response{
			StatusCode:    filterRes.status,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        hdr,
			Body:          bodyReader,
			ContentLength: int64(len(filterRes.body)),
			Close:         closeRequested,
		}
		if closeRequested {
			resp.Header.Set("Connection", "close")
		}
		writeErr := resp.Write(s.cli)
		s.emitFull(start, newSessID(s.sid), true, req, resp, path, rawReq, cloneHeader(resp.Header), nil, 0, false, filterRes.body, int64(len(filterRes.body)), false)
		return closeRequested || resp.Close, writeErr
	}
	if filterRes.stripAcceptEncoding {
		req.Header.Del("Accept-Encoding")
	}

	reqCapture, err := prepareRequestBody(req, s.maxBodyBytes())
	if err != nil {
		return false, err
	}
	if !upgrade {
		stripProxyOnlyHopHeaders(req.Header, true)
	}
	req.RequestURI = ""
	if req.URL.Scheme == "" {
		if s.plainHTTP {
			req.URL.Scheme = "http"
		} else {
			req.URL.Scheme = "https"
		}
	}
	req.URL.Host = req.Host

	var (
		orig         net.Conn
		resp         *http.Response
		originClosed bool
		isForward    = filterRes.forwardURL != ""
	)
	if isForward && upgrade {
		targetURL, parseErr := url.Parse(strings.TrimSpace(filterRes.forwardURL))
		if parseErr != nil {
			return false, E.Cause(parseErr, "mitm forward websocket parse target url")
		}
		orig, err = s.engine.dialForwardConn(s.ctx, s.dialer, targetURL, filterRes.forwardInsecure)
		if err != nil {
			return false, err
		}
		upReq := req.Clone(s.ctx)
		upReq.RequestURI = ""
		upReq.URL = targetURL
		if filterRes.forwardExplicitHost != "" {
			upReq.Host = filterRes.forwardExplicitHost
		} else {
			upReq.Host = targetURL.Host
		}
		if err = upReq.Write(orig); err != nil {
			_ = orig.Close()
			return false, E.Cause(err, "mitm forward websocket write upgrade")
		}
		resp, err = http.ReadResponse(bufio.NewReader(orig), upReq)
		if err != nil {
			_ = orig.Close()
			return false, E.Cause(err, "mitm forward websocket read response")
		}
		originClosed = resp.Close
	} else if isForward {
		resp, err = s.engine.roundTripForward(s.ctx, s.dialer, req, filterRes.forwardURL, filterRes.forwardExplicitHost, filterRes.forwardInsecure)
		if err != nil {
			return false, err
		}
		originClosed = true
	} else {
		orig, err = s.writeOrigH1(req, reqCapture.rewindable)
		if err != nil {
			return false, err
		}
		if s.origR == nil {
			s.origR = bufio.NewReader(orig)
		}
		resp, err = http.ReadResponse(s.origR, req)
		if err != nil {
			s.closeOrig()
			return false, E.Cause(err, "mitm read origin http1")
		}
		originClosed = resp.Close
	}
	applyResponseFilters(filters, req, resp, s.scheme, s.maxBodyBytes(), filterRes.matchedForwardID)
	rawResp := cloneHeader(resp.Header)
	if !upgrade {
		// 保留 Transfer-Encoding，避免 resp.Write(s.cli) 写出未知长度的响应时破坏 chunked 帧格式。
		stripProxyOnlyHopHeaders(resp.Header, false)
	}
	// 上游返回既无 Content-Length 又无 Transfer-Encoding 的 EOF 定界响应时，必须关闭下游连接避免客户端永久等待。
	eofDelimited := resp.ContentLength < 0 &&
		len(resp.TransferEncoding) == 0 &&
		resp.StatusCode != http.StatusSwitchingProtocols &&
		resp.StatusCode != http.StatusNoContent &&
		resp.StatusCode != http.StatusNotModified
	closeDownstream := closeRequested || eofDelimited
	if closeDownstream {
		resp.Close = true
	} else {
		// 仅源站要求 Connection: close 时只重连上游，不能把 Client-Leg 的 keep-alive 连接一并掐断。
		resp.Close = false
	}

	reqID := newSessID(s.sid)
	if upgrade && resp.StatusCode == http.StatusSwitchingProtocols {
		writeErr := resp.Write(s.cli)
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		if writeErr != nil {
			if isForward && orig != nil {
				_ = orig.Close()
			}
			return false, writeErr
		}
		return true, s.relayWebSocket(start, reqID, req, resp, path, rawReq, rawResp, orig)
	}

	reqData, reqSize, reqTrunc := reqCapture.snapshot()
	// 响应头到达时即推送一条事件，确保流式响应或未读完响应体的客户端也能即时看见请求。
	s.emitFull(start, reqID, false, req, resp, path, rawReq, rawResp, reqData, reqSize, reqTrunc, nil, 0, false)

	skipMedia := shouldSkipMediaBody(s.engine, resp, filterRes.hasBodyRewrite)
	tapLimit := s.maxBodyBytes()
	if skipMedia {
		tapLimit = 0
	}
	respTap := newBodyTapReadCloser(resp.Body, tapLimit)
	if respTap != nil {
		resp.Body = respTap
	}

	writeErr := resp.Write(s.cli)
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	if isForward && upgrade && orig != nil {
		_ = orig.Close()
	}

	reqData, reqSize, reqTrunc = reqCapture.snapshot()
	respData, respSize, respTrunc := respTap.snapshot()
	if skipMedia && respSize > 0 {
		respTrunc = true
	}
	if upgrade {
		s.emitWebSocketRejected(start, reqID, req, resp, path, rawReq, rawResp, reqData, reqSize, reqTrunc, respData, respSize, respTrunc)
	} else {
		s.emitFull(start, reqID, true, req, resp, path, rawReq, rawResp, reqData, reqSize, reqTrunc, respData, respSize, respTrunc)
	}

	if writeErr != nil {
		return false, writeErr
	}
	if (!isForward && originClosed) || closeDownstream {
		s.closeOrig()
	}
	return closeDownstream, nil
}

func (s *sess) writeOrigH1(req *http.Request, rewindable bool) (net.Conn, error) {
	orig, err := s.ensureOrig(nextH1)
	if err != nil {
		return nil, err
	}
	if err = resetBody(req); err != nil {
		return nil, err
	}
	err = req.Write(orig)
	if err == nil {
		return orig, nil
	}
	s.closeOrig()
	if !rewindable {
		return nil, E.Cause(err, "mitm write origin http1 (unrewindable body)")
	}
	orig, err = s.ensureOrig(nextH1)
	if err != nil {
		return nil, err
	}
	if err = resetBody(req); err != nil {
		return nil, err
	}
	err = req.Write(orig)
	if err != nil {
		s.closeOrig()
		return nil, E.Cause(err, "mitm write origin http1")
	}
	return orig, nil
}

func (s *sess) emit(
	start time.Time,
	reqID string,
	complete bool,
	req *http.Request,
	resp *http.Response,
	path string,
	rawReq map[string][]string,
	rawResp map[string][]string,
	reqCap reqBodyCapture,
	respTap *bodyTapReadCloser,
) {
	reqData, reqSize, reqTrunc := reqCap.snapshot()
	respData, respSize, respTrunc := respTap.snapshot()
	s.emitFull(start, reqID, complete, req, resp, path, rawReq, rawResp, reqData, reqSize, reqTrunc, respData, respSize, respTrunc)
}

func (s *sess) emitFull(
	start time.Time,
	reqID string,
	complete bool,
	req *http.Request,
	resp *http.Response,
	path string,
	rawReq map[string][]string,
	rawResp map[string][]string,
	reqBody []byte,
	reqSize int64,
	reqTrunc bool,
	respBody []byte,
	respSize int64,
	respTrunc bool,
) {
	now := time.Now()
	durationMs := now.Sub(start).Milliseconds()
	if durationMs < 0 {
		durationMs = 0
	}
	event := s.event(adapter.MITMCaptureEvent{
		RequestID:             reqID,
		Complete:              complete,
		Kind:                  s.scheme,
		Method:                req.Method,
		Path:                  path,
		RequestHeaders:        rawReq,
		RequestBody:           reqBody,
		RequestBodySize:       reqSize,
		RequestBodyTruncated:  reqTrunc,
		ResponseBody:          respBody,
		ResponseBodySize:      respSize,
		ResponseBodyTruncated: respTrunc,
		DurationMs:            durationMs,
		Timestamp:             now.UnixMilli(),
	})
	if resp != nil {
		event.Status = resp.StatusCode
		if rawResp != nil {
			event.ResponseHeaders = rawResp
		} else {
			event.ResponseHeaders = cloneHeader(resp.Header)
		}
		if complete && len(resp.Trailer) > 0 {
			event.ResponseTrailers = cloneHeader(resp.Trailer)
		}
	}
	s.engine.publishCaptured(event)
}

func (s *sess) emitWebSocketRejected(
	start time.Time,
	reqID string,
	req *http.Request,
	resp *http.Response,
	path string,
	rawReq map[string][]string,
	rawResp map[string][]string,
	reqBody []byte,
	reqSize int64,
	reqTrunc bool,
	respBody []byte,
	respSize int64,
	respTrunc bool,
) {
	now := time.Now()
	durationMs := now.Sub(start).Milliseconds()
	if durationMs < 0 {
		durationMs = 0
	}
	event := s.event(adapter.MITMCaptureEvent{
		RequestID:             reqID,
		Complete:              true,
		Kind:                  EventKindWebSocket,
		WSState:               wsStateRejected,
		Method:                req.Method,
		Path:                  path,
		Status:                resp.StatusCode,
		RequestHeaders:        rawReq,
		ResponseHeaders:       rawResp,
		RequestBody:           reqBody,
		RequestBodySize:       reqSize,
		RequestBodyTruncated:  reqTrunc,
		ResponseBody:          respBody,
		ResponseBodySize:      respSize,
		ResponseBodyTruncated: respTrunc,
		DurationMs:            durationMs,
		Timestamp:             now.UnixMilli(),
	})
	s.engine.publishCaptured(event)
}

func isH1WebSocket(req *http.Request) bool {
	return strings.EqualFold(req.Header.Get("Upgrade"), "websocket")
}

// prepareRequestBody 最多预读 limit 字节；未超限可完整抓包并在上游重连时重放，超限则只保留前缀样品并将剩余流量直接流式透传。
func prepareRequestBody(req *http.Request, limit int) (reqBodyCapture, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return reqBodyCapture{rewindable: true}, nil
	}
	if req.GetBody != nil {
		rc, err := req.GetBody()
		if err == nil {
			payload, readErr := io.ReadAll(io.LimitReader(rc, int64(limit)+1))
			_ = rc.Close()
			if readErr == nil && len(payload) <= limit {
				return reqBodyCapture{data: payload, rewindable: true}, nil
			}
			if readErr == nil {
				total := &atomic.Int64{}
				total.Store(int64(len(payload)))
				return reqBodyCapture{data: payload[:limit], total: total, truncated: true, rewindable: true}, nil
			}
		}
	}
	if limit <= 0 {
		limit = defaultMaxBodyBytes
	}
	orig := req.Body
	buf, err := io.ReadAll(io.LimitReader(orig, int64(limit)+1))
	if err != nil {
		_ = orig.Close()
		return reqBodyCapture{}, E.Cause(err, "mitm buffer request body")
	}
	if len(buf) <= limit {
		_ = orig.Close()
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(buf)), nil
		}
		req.Body = io.NopCloser(bytes.NewReader(buf))
		req.ContentLength = int64(len(buf))
		return reqBodyCapture{
			data:       buf,
			rewindable: true,
		}, nil
	}

	total := &atomic.Int64{}
	total.Store(int64(len(buf)))
	req.GetBody = nil
	req.Body = readCloserWrapper{
		Reader: io.MultiReader(
			bytes.NewReader(buf),
			&countingStreamReader{r: orig, total: total},
		),
		closeFn: orig.Close,
	}
	sample := append([]byte(nil), buf[:limit]...)
	return reqBodyCapture{
		data:       sample,
		total:      total,
		truncated:  true,
		rewindable: false,
	}, nil
}

func resetBody(req *http.Request) error {
	if req.GetBody == nil {
		return nil
	}
	body, err := req.GetBody()
	if err != nil {
		return err
	}
	req.Body = body
	return nil
}

func cloneHeader(header http.Header) map[string][]string {
	if header == nil {
		return nil
	}
	out := make(map[string][]string, len(header))
	for key, values := range header {
		out[key] = append([]string{}, values...)
	}
	return out
}

func stripProxyOnlyHopHeaders(header http.Header, stripTransfer bool) {
	for _, key := range []string{
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Proxy-Connection",
		"Keep-Alive",
		"Te",
		"Trailers",
		"Upgrade",
	} {
		header.Del(key)
	}
	if stripTransfer {
		header.Del("Connection")
	}
}
