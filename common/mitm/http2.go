package mitm

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/net/http2"
)

func (s *sess) serveH2() error {
	server := &http2.Server{}
	server.ServeConn(s.cli, &http2.ServeConnOpts{
		Context: s.ctx,
		Handler: http.HandlerFunc(s.roundH2),
	})
	return nil
}

func (s *sess) roundH2(writer http.ResponseWriter, req *http.Request) {
	start := time.Now()
	if req.Host == "" {
		req.Host = s.host
	}
	path := req.URL.RequestURI()
	rawReq := cloneHeader(req.Header)
	// 每个 HTTP/2 Stream 获取一次最新不可变 Filter 快照，确保关闭分组后同一长连接的后续 Stream 立即停止转发。
	filters := s.engine.snapshotFilters()
	filterRes := applyRequestFilters(filters, req, s.scheme)
	if filterRes.shortCircuit {
		for key, values := range filterRes.headers {
			for _, value := range values {
				writer.Header().Add(key, value)
			}
		}
		writer.WriteHeader(filterRes.status)
		if len(filterRes.body) > 0 {
			_, _ = writer.Write(filterRes.body)
		}
		s.emitFull(start, newSessID(s.sid), true, req, &http.Response{StatusCode: filterRes.status, Header: writer.Header()}, path, rawReq, cloneHeader(writer.Header()), nil, 0, false, filterRes.body, int64(len(filterRes.body)), false)
		return
	}
	if filterRes.stripAcceptEncoding {
		req.Header.Del("Accept-Encoding")
	}

	reqCapture, err := prepareRequestBody(req, s.maxBodyBytes())
	if err != nil {
		http.Error(writer, err.Error(), http.StatusBadGateway)
		s.publishH2Warning(start, req.Method, path, rawReq, err)
		return
	}

	// 使用当前 HTTP/2 Stream 的 Context 传播取消信号，避免客户端取消单个 Stream 后上游请求仍挂起。
	outReq := req.Clone(req.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "https"
	}
	outReq.URL.Host = s.host
	teHeader := outReq.Header.Get("Te")
	stripHopHeaders(outReq.Header)
	if strings.EqualFold(strings.TrimSpace(teHeader), "trailers") {
		// 为什么: gRPC over HTTP/2 强依赖 TE: trailers 请求头，hop-by-hop 剥离不可误删。
		outReq.Header.Set("Te", "trailers")
	}

	var resp *http.Response
	if filterRes.forwardURL != "" {
		resp, err = s.engine.roundTripForward(req.Context(), s.dialer, outReq, filterRes.forwardURL, filterRes.forwardExplicitHost, filterRes.forwardInsecure)
	} else {
		resp, err = s.roundTripH2OrH1(outReq, reqCapture.rewindable)
	}
	if err != nil {
		http.Error(writer, err.Error(), http.StatusBadGateway)
		s.publishH2Warning(start, req.Method, path, rawReq, err)
		return
	}
	defer resp.Body.Close()

	applyResponseFilters(filters, outReq, resp, s.scheme, s.maxBodyBytes(), filterRes.matchedForwardID)
	rawResp := cloneHeader(resp.Header)
	stripHopHeaders(resp.Header)
	for key, values := range resp.Header {
		for _, value := range values {
			writer.Header().Add(key, value)
		}
	}
	writer.WriteHeader(resp.StatusCode)

	reqID := newSessID(s.sid)
	reqData, reqSize, reqTrunc := reqCapture.snapshot()
	s.emitH2(start, reqID, false, outReq, resp, path, rawReq, rawResp, reqData, reqSize, reqTrunc, nil, 0, false)

	skipMedia := shouldSkipMediaBody(s.engine, resp, filterRes.hasBodyRewrite)
	tapLimit := s.maxBodyBytes()
	if skipMedia {
		tapLimit = 0
	}
	flushPerChunk := isStreamingResponse(resp)
	respBody, respSize, respTrunc := copyWithFlushAndTap(writer, resp.Body, tapLimit, flushPerChunk)
	if skipMedia && respSize > 0 {
		respTrunc = true
	}
	for key, values := range resp.Trailer {
		for _, value := range values {
			writer.Header().Add(http.TrailerPrefix+key, value)
		}
	}
	reqData, reqSize, reqTrunc = reqCapture.snapshot()
	s.emitH2(start, reqID, true, outReq, resp, path, rawReq, rawResp, reqData, reqSize, reqTrunc, respBody, respSize, respTrunc)
}

func (s *sess) emitH2(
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
	kind := EventKindHTTPS
	ct := ""
	if resp != nil {
		ct = strings.ToLower(resp.Header.Get("Content-Type"))
	}
	if !complete || strings.Contains(ct, "text/event-stream") || strings.Contains(ct, "application/grpc") {
		kind = EventKindH2Stream
	}
	now := time.Now()
	durationMs := now.Sub(start).Milliseconds()
	if durationMs < 0 {
		durationMs = 0
	}
	event := s.event(adapter.MITMCaptureEvent{
		RequestID:             reqID,
		Complete:              complete,
		Kind:                  kind,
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

func (s *sess) publishH2Warning(start time.Time, method, path string, rawReq map[string][]string, err error) {
	now := time.Now()
	durationMs := now.Sub(start).Milliseconds()
	if durationMs < 0 {
		durationMs = 0
	}
	s.engine.publishCaptured(s.event(adapter.MITMCaptureEvent{
		Complete:       true,
		Kind:           EventKindH2Stream,
		ErrorCategory:  classifyHandshakeError(err),
		Method:         method,
		Path:           path,
		RequestHeaders: rawReq,
		DurationMs:     durationMs,
		Timestamp:      now.UnixMilli(),
		Warning:        err.Error(),
	}))
}

func copyWithFlushAndTap(writer http.ResponseWriter, body io.Reader, limit int, flushPerChunk bool) ([]byte, int64, bool) {
	flusher, canFlush := writer.(http.Flusher)
	if canFlush && flushPerChunk {
		// 仅对 SSE/gRPC/流式响应把状态码与响应头立刻推给下游，避免静态图片频繁冲刷。
		flusher.Flush()
	}

	var (
		sampleBuf bytes.Buffer
		total     int64
		truncated bool
	)
	chunkSize := fastCopyChunkSize
	if flushPerChunk {
		chunkSize = streamFlushChunkSize
	}
	chunk := make([]byte, chunkSize)
	for {
		n, readErr := body.Read(chunk)
		if n > 0 {
			data := chunk[:n]
			total += int64(n)
			if limit > 0 {
				remain := limit - sampleBuf.Len()
				if remain > 0 {
					if len(data) <= remain {
						_, _ = sampleBuf.Write(data)
					} else {
						_, _ = sampleBuf.Write(data[:remain])
						truncated = true
					}
				} else {
					truncated = true
				}
			}
			if _, writeErr := writer.Write(data); writeErr != nil {
				break
			}
			if canFlush && flushPerChunk {
				flusher.Flush()
			}
		}
		if readErr != nil {
			break
		}
	}
	return append([]byte(nil), sampleBuf.Bytes()...), total, truncated
}

func (s *sess) roundTripH2OrH1(req *http.Request, rewindable bool) (*http.Response, error) {
	h2cc, h1Tr, err := s.originHTTPClients()
	if err != nil {
		return nil, err
	}
	if h1Tr != nil {
		return h1Tr.RoundTrip(req)
	}
	if err = resetBody(req); err != nil {
		return nil, err
	}
	resp, err := h2cc.RoundTrip(req)
	if err == nil {
		return resp, nil
	}
	s.retireH2(h2cc)
	if !rewindable {
		return nil, err
	}
	h2cc, h1Tr, err = s.originHTTPClients()
	if err != nil {
		return nil, err
	}
	if h1Tr != nil {
		if err = resetBody(req); err != nil {
			return nil, err
		}
		return h1Tr.RoundTrip(req)
	}
	if err = resetBody(req); err != nil {
		return nil, err
	}
	return h2cc.RoundTrip(req)
}

// retireH2 只关自己拿到的那条 Origin.
// 为什么: H2 stream 并发, closeOrig 会把别人正在用的 conn 一起掐死.
func (s *sess) retireH2(dead *http2.ClientConn) {
	s.origMu.Lock()
	defer s.origMu.Unlock()
	if s.h2cc != dead {
		return
	}
	_ = s.h2cc.Close()
	s.h2cc = nil
	if s.orig != nil {
		_ = s.orig.Close()
		s.orig = nil
	}
	s.origR = nil
}

// originHTTPClients 协商上游 ALPN：若源站支持 h2 则复用 HTTP/2 连接，
// 若源站仅支持 http/1.1 则自动降级为 HTTP/1.1 Transport，消除 h2 客户端访问 HTTP/1.1 源站失败问题。
func (s *sess) originHTTPClients() (*http2.ClientConn, *http.Transport, error) {
	s.origMu.Lock()
	if s.h2cc != nil {
		cc := s.h2cc
		s.origMu.Unlock()
		return cc, nil, nil
	}
	if s.h1Tr != nil {
		tr := s.h1Tr
		s.origMu.Unlock()
		return nil, tr, nil
	}
	s.origMu.Unlock()

	orig, err := s.engine.hsOrigin(
		s.ctx,
		s.dialer,
		s.meta,
		s.host,
		[]string{nextH2, nextH1},
	)
	if err != nil {
		return nil, nil, err
	}

	neg := orig.ConnectionState().NegotiatedProtocol
	if neg == nextH2 {
		transport := &http2.Transport{}
		client, err := transport.NewClientConn(orig)
		if err != nil {
			_ = orig.Close()
			return nil, nil, E.Cause(err, "mitm origin h2")
		}
		s.origMu.Lock()
		if s.h2cc != nil || s.h1Tr != nil {
			existingH2 := s.h2cc
			existingH1 := s.h1Tr
			s.origMu.Unlock()
			_ = client.Close()
			_ = orig.Close()
			return existingH2, existingH1, nil
		}
		s.orig = orig
		s.h2cc = client
		s.origMu.Unlock()
		return client, nil, nil
	}

	var firstMu sync.Mutex
	var firstConn net.Conn = orig
	tr := &http.Transport{
		MaxIdleConnsPerHost: 4,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			firstMu.Lock()
			c := firstConn
			firstConn = nil
			firstMu.Unlock()
			if c != nil {
				return c, nil
			}
			return s.engine.hsOrigin(ctx, s.dialer, s.meta, s.host, []string{nextH1})
		},
	}

	s.origMu.Lock()
	if s.h2cc != nil || s.h1Tr != nil {
		existingH2 := s.h2cc
		existingH1 := s.h1Tr
		s.origMu.Unlock()
		_ = orig.Close()
		return existingH2, existingH1, nil
	}
	s.h1Tr = tr
	s.origMu.Unlock()
	return nil, tr, nil
}
