package mitm

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/sagernet/sing-box/adapter"
	sbufio "github.com/sagernet/sing/common/bufio"
)

const (
	wsStateOpen     = "open"
	wsStateClosed   = "closed"
	wsStateRejected = "rejected"
	wsStateError    = "error"

	wsOpcodeClose      = 0x8
	wsMaxControlLen    = 125
	wsProgressInterval = time.Second
)

const (
	wsTapHeader = iota
	wsTapExtLen
	wsTapMask
	wsTapPayload
)

// wsFrameTap 在不缓存整段负载的前提下流式解析 RFC 6455 帧头，
// 仅统计帧数、字节数并提取首个 Close 控制帧的状态码与原因。
type wsFrameTap struct {
	r io.Reader

	frames    atomic.Int64
	wireBytes atomic.Int64

	mu           sync.Mutex
	stage        int
	hdr          [2]byte
	hdrPos       int
	extNeed      int
	extBuf       [8]byte
	extPos       int
	masked       bool
	maskKey      [4]byte
	maskPos      int
	opcode       byte
	payloadRem   uint64
	payloadIdx   uint64
	closeCapture [wsMaxControlLen]byte
	closeLen     int
	hasClose     bool
	closeCode    int
	closeReason  string
}

func newWSFrameTap(r io.Reader) *wsFrameTap {
	return &wsFrameTap{r: r}
}

func (t *wsFrameTap) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 {
		t.wireBytes.Add(int64(n))
		t.feed(p[:n])
	}
	return n, err
}

func (t *wsFrameTap) snapshot() (frames int64, bytes int64, hasClose bool, code int, reason string) {
	t.mu.Lock()
	hasClose = t.hasClose
	code = t.closeCode
	reason = t.closeReason
	t.mu.Unlock()
	return t.frames.Load(), t.wireBytes.Load(), hasClose, code, reason
}

func (t *wsFrameTap) feed(data []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()

	for len(data) > 0 {
		switch t.stage {
		case wsTapHeader:
			take := min(2-t.hdrPos, len(data))
			copy(t.hdr[t.hdrPos:], data[:take])
			t.hdrPos += take
			data = data[take:]
			if t.hdrPos < 2 {
				continue
			}
			t.hdrPos = 0
			t.opcode = t.hdr[0] & 0x0f
			t.masked = (t.hdr[1] & 0x80) != 0
			len7 := t.hdr[1] & 0x7f
			switch len7 {
			case 126:
				t.extNeed = 2
				t.extPos = 0
				t.stage = wsTapExtLen
			case 127:
				t.extNeed = 8
				t.extPos = 0
				t.stage = wsTapExtLen
			default:
				t.payloadRem = uint64(len7)
				t.afterLength()
			}

		case wsTapExtLen:
			take := min(t.extNeed-t.extPos, len(data))
			copy(t.extBuf[t.extPos:], data[:take])
			t.extPos += take
			data = data[take:]
			if t.extPos < t.extNeed {
				continue
			}
			if t.extNeed == 2 {
				t.payloadRem = uint64(binary.BigEndian.Uint16(t.extBuf[:2]))
			} else {
				t.payloadRem = binary.BigEndian.Uint64(t.extBuf[:8]) & 0x7fffffffffffffff
			}
			t.afterLength()

		case wsTapMask:
			take := min(4-t.maskPos, len(data))
			copy(t.maskKey[t.maskPos:], data[:take])
			t.maskPos += take
			data = data[take:]
			if t.maskPos < 4 {
				continue
			}
			t.maskPos = 0
			t.enterPayload()

		case wsTapPayload:
			if t.payloadRem == 0 {
				t.finishFrame()
				continue
			}
			take := len(data)
			if uint64(take) > t.payloadRem {
				take = int(t.payloadRem)
			}
			if t.opcode == wsOpcodeClose && !t.hasClose && t.closeLen < wsMaxControlLen {
				for i := 0; i < take && t.closeLen < wsMaxControlLen; i++ {
					b := data[i]
					if t.masked {
						b ^= t.maskKey[(t.payloadIdx+uint64(i))&3]
					}
					t.closeCapture[t.closeLen] = b
					t.closeLen++
				}
			}
			t.payloadIdx += uint64(take)
			t.payloadRem -= uint64(take)
			data = data[take:]
			if t.payloadRem == 0 {
				t.finishFrame()
			}
		}
	}
}

func (t *wsFrameTap) afterLength() {
	if t.masked {
		t.maskPos = 0
		t.stage = wsTapMask
		return
	}
	t.enterPayload()
}

func (t *wsFrameTap) enterPayload() {
	t.payloadIdx = 0
	if t.opcode == wsOpcodeClose && !t.hasClose {
		t.closeLen = 0
	}
	if t.payloadRem == 0 {
		t.finishFrame()
		return
	}
	t.stage = wsTapPayload
}

func (t *wsFrameTap) finishFrame() {
	t.frames.Add(1)
	if t.opcode == wsOpcodeClose && !t.hasClose {
		t.hasClose = true
		if t.closeLen >= 2 {
			t.closeCode = int(binary.BigEndian.Uint16(t.closeCapture[:2]))
			if t.closeLen > 2 && utf8.Valid(t.closeCapture[2:t.closeLen]) {
				t.closeReason = string(t.closeCapture[2:t.closeLen])
			}
		}
	}
	t.stage = wsTapHeader
}

// tapConn 组合原 net.Conn 的写/关闭能力与流式 wsFrameTap 读侧。
type tapConn struct {
	net.Conn
	tap *wsFrameTap
}

func (c *tapConn) Read(p []byte) (int, error) {
	return c.tap.Read(p)
}

func (s *sess) relayWebSocket(
	start time.Time,
	reqID string,
	req *http.Request,
	resp *http.Response,
	path string,
	rawReq map[string][]string,
	rawResp map[string][]string,
	orig net.Conn,
) error {
	cliR := s.cliR
	if cliR == nil {
		cliR = bufio.NewReader(s.cli)
	}
	origR := s.origR
	if origR == nil {
		origR = bufio.NewReader(orig)
	}
	upTap := newWSFrameTap(cliR)
	downTap := newWSFrameTap(origR)

	emitWS := func(state string, complete bool, warning string) {
		upFrames, upBytes, upClose, upCode, upReason := upTap.snapshot()
		downFrames, downBytes, downClose, downCode, downReason := downTap.snapshot()
		closeCode := 0
		closeReason := ""
		// 优先展示源站返回的关闭码，否则回退客户端发起的关闭码。
		if downClose && downCode != 0 {
			closeCode, closeReason = downCode, downReason
		} else if upClose && upCode != 0 {
			closeCode, closeReason = upCode, upReason
		}
		now := time.Now()
		dur := now.Sub(start).Milliseconds()
		if dur < 0 {
			dur = 0
		}
		s.engine.publishCaptured(s.event(adapter.MITMCaptureEvent{
			RequestID:        reqID,
			Complete:         complete,
			Kind:             EventKindWebSocket,
			Method:           req.Method,
			Path:             path,
			Status:           resp.StatusCode,
			RequestHeaders:   rawReq,
			ResponseHeaders:  rawResp,
			RequestBodySize:  upBytes,
			ResponseBodySize: downBytes,
			WSState:          state,
			WSUpFrames:       upFrames,
			WSDownFrames:     downFrames,
			WSCloseCode:      closeCode,
			WSCloseReason:    closeReason,
			DurationMs:       dur,
			Timestamp:        now.UnixMilli(),
			Warning:          warning,
		}))
	}

	emitWS(wsStateOpen, false, "")

	stopTick := make(chan struct{})
	tickDone := make(chan struct{})
	go func() {
		defer close(tickDone)
		ticker := time.NewTicker(wsProgressInterval)
		defer ticker.Stop()
		var lastUpF, lastDownF, lastUpB, lastDownB int64
		for {
			select {
			case <-stopTick:
				return
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				uf, ub, _, _, _ := upTap.snapshot()
				df, db, _, _, _ := downTap.snapshot()
				if uf != lastUpF || df != lastDownF || ub != lastUpB || db != lastDownB {
					lastUpF, lastDownF, lastUpB, lastDownB = uf, df, ub, db
					emitWS(wsStateOpen, false, "")
				}
			}
		}
	}()

	err := sbufio.CopyConn(s.ctx, &tapConn{Conn: s.cli, tap: upTap}, &tapConn{Conn: orig, tap: downTap})
	close(stopTick)
	<-tickDone

	if err != nil && !isNormalClose(err) {
		emitWS(wsStateError, true, err.Error())
		return err
	}
	emitWS(wsStateClosed, true, "")
	return err
}
