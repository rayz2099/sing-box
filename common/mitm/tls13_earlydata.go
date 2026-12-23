package mitm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

// clientTLSConn 统一抽象标准库 *tls.Conn 与 RFC 8446 0-RTT 拒绝协商连接。
type clientTLSConn interface {
	net.Conn
	ConnectionState() tls.ConnectionState
}

// tls13EarlyDataConn 在 TCP 上按 RFC 8446 §4.2.10 完成 TLS 1.3 0-RTT 拒绝握手，
// 安全跳过客户端预发的 0-RTT 密文并切回标准 1-RTT 应用流量加密。
type tls13EarlyDataConn struct {
	net.Conn
	state            tls.ConnectionState
	earlyDataSkipped atomic.Int64

	readMu  sync.Mutex
	in      *tls13TrafficState
	readBuf []byte
	readErr error
	hsBuf   []byte

	writeMu sync.Mutex
	out     *tls13TrafficState
}

func (c *tls13EarlyDataConn) ConnectionState() tls.ConnectionState {
	return c.state
}

func (c *tls13EarlyDataConn) EarlyDataSkipped() int64 {
	return c.earlyDataSkipped.Load()
}

func (c *tls13EarlyDataConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for len(c.readBuf) == 0 {
		if c.readErr != nil {
			return 0, c.readErr
		}
		typ, hdr, payload, err := readTLSRecord(c.Conn)
		if err != nil {
			c.readErr = err
			return 0, err
		}
		if typ != tlsRecApplicationData {
			c.writeMu.Lock()
			sendEncryptedTLSAlert(c.Conn, c.out, tlsAlertUnexpectedMessage)
			c.writeMu.Unlock()
			c.readErr = errors.New("tls: unexpected plaintext record after handshake")
			return 0, c.readErr
		}
		innerType, plain, err := c.in.open(hdr, payload)
		if err != nil {
			c.writeMu.Lock()
			sendEncryptedTLSAlert(c.Conn, c.out, tlsAlertDecryptError)
			c.writeMu.Unlock()
			c.readErr = fmt.Errorf("tls: decrypt application record: %w", err)
			return 0, c.readErr
		}
		switch innerType {
		case tlsRecApplicationData:
			c.readBuf = plain
		case tlsRecAlert:
			if len(plain) != 2 {
				c.readErr = errors.New("tls: malformed alert record")
				return 0, c.readErr
			}
			if plain[1] == tlsAlertUserCanceled {
				continue
			}
			c.readErr = tlsAlertError(plain[1])
			return 0, c.readErr
		case tlsRecHandshake:
			if err := c.handlePostHandshake(plain); err != nil {
				c.readErr = err
				return 0, err
			}
		default:
			c.writeMu.Lock()
			sendEncryptedTLSAlert(c.Conn, c.out, tlsAlertUnexpectedMessage)
			c.writeMu.Unlock()
			c.readErr = errors.New("tls: unexpected inner content type")
			return 0, c.readErr
		}
	}

	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

func (c *tls13EarlyDataConn) handlePostHandshake(data []byte) error {
	c.hsBuf = append(c.hsBuf, data...)
	for len(c.hsBuf) >= 4 {
		msgType := c.hsBuf[0]
		msgLen := int(c.hsBuf[1])<<16 | int(c.hsBuf[2])<<8 | int(c.hsBuf[3])
		if msgLen > tlsMaxHandshakeMsgLen {
			return errors.New("tls: post-handshake message too large")
		}
		if len(c.hsBuf) < 4+msgLen {
			return nil
		}
		body := c.hsBuf[4 : 4+msgLen]
		c.hsBuf = c.hsBuf[4+msgLen:]

		if msgType != tlsMsgKeyUpdate {
			c.writeMu.Lock()
			sendEncryptedTLSAlert(c.Conn, c.out, tlsAlertUnexpectedMessage)
			c.writeMu.Unlock()
			return errors.New("tls: unexpected post-handshake message")
		}
		if len(body) != 1 || body[0] > 1 {
			c.writeMu.Lock()
			sendEncryptedTLSAlert(c.Conn, c.out, tlsAlertIllegalParameter)
			c.writeMu.Unlock()
			return errors.New("tls: invalid KeyUpdate message")
		}
		nextInSecret, err := tls13ExpandLabel(c.in.suite.hash, c.in.secret, "traffic upd", nil, c.in.suite.hash.Size())
		if err != nil {
			return err
		}
		nextIn, err := newTLS13TrafficState(c.in.suite, nextInSecret)
		if err != nil {
			return err
		}
		c.in = nextIn

		if body[0] == 1 {
			if err := c.sendKeyUpdate(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *tls13EarlyDataConn) sendKeyUpdate() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	msg := []byte{tlsMsgKeyUpdate, 0, 0, 1, 0}
	if _, err := c.Conn.Write(c.out.seal(tlsRecHandshake, msg)); err != nil {
		return err
	}
	nextOutSecret, err := tls13ExpandLabel(c.out.suite.hash, c.out.secret, "traffic upd", nil, c.out.suite.hash.Size())
	if err != nil {
		return err
	}
	nextOut, err := newTLS13TrafficState(c.out.suite, nextOutSecret)
	if err != nil {
		return err
	}
	c.out = nextOut
	return nil
}

func (c *tls13EarlyDataConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > tlsMaxPlaintextLen {
			chunk = p[:tlsMaxPlaintextLen]
		}
		rec := c.out.seal(tlsRecApplicationData, chunk)
		if _, err := c.Conn.Write(rec); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *tls13EarlyDataConn) Close() error {
	c.writeMu.Lock()
	_, _ = c.Conn.Write(c.out.seal(tlsRecAlert, []byte{1, tlsAlertCloseNotify}))
	c.writeMu.Unlock()
	return c.Conn.Close()
}

// handshakeTLS13RejectEarlyData 严格执行 RFC 8446 §4.2.10 的 0-RTT 拒绝流程，
// 避免 Go 标准库 crypto/tls 在 TCP 上直接发送 alertUnsupportedExtension 掐断 iOS 客户端连接。
func handshakeTLS13RejectEarlyData(
	ctx context.Context,
	conn net.Conn,
	sniFallback string,
	getLeaf func(name string) (*tls.Certificate, error),
	selectALPN func(protos []string) ([]string, error),
) (*tls13EarlyDataConn, *tls.ClientHelloInfo, string, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		stopCancel()
		_ = conn.SetDeadline(time.Time{})
	}()

	ch, err := readClientHello(conn, false)
	if err != nil {
		return nil, nil, "", err
	}
	if !ch.supportsTLS13 {
		sendTLSAlert(conn, tlsAlertProtocolVersion)
		return nil, nil, "", errors.New("tls: early_data requires TLS 1.3")
	}
	if len(ch.compressionMethods) != 1 || ch.compressionMethods[0] != 0 {
		sendTLSAlert(conn, tlsAlertIllegalParameter)
		return nil, nil, "", errors.New("tls: TLS 1.3 client supports illegal compression methods")
	}
	if ch.hasRenegoInfo && len(ch.renegoInfo) != 0 {
		sendTLSAlert(conn, tlsAlertHandshakeFailure)
		return nil, nil, "", errors.New("tls: initial handshake had non-empty renegotiation extension")
	}
	if ch.hasEarlyData && !ch.hasPSK {
		sendTLSAlert(conn, tlsAlertIllegalParameter)
		return nil, nil, "", errors.New("tls: early_data without pre_shared_key")
	}
	if ch.hasQUICParams {
		sendTLSAlert(conn, tlsAlertUnsupportedExt)
		return nil, nil, "", errors.New("tls: client sent an unexpected quic_transport_parameters extension")
	}

	host, err := leafName(ch.serverName, sniFallback)
	if err != nil {
		sendTLSAlert(conn, tlsAlertHandshakeFailure)
		return nil, nil, "", err
	}
	leaf, err := getLeaf(host)
	if err != nil {
		sendTLSAlert(conn, tlsAlertInternalError)
		return nil, nil, "", err
	}
	nextALPNs, err := selectALPN(ch.alpns)
	if err != nil {
		sendTLSAlert(conn, tlsAlertNoApplicationProto)
		return nil, nil, "", err
	}
	selectedALPN, err := pickServerALPN(nextALPNs, ch.alpns)
	if err != nil {
		sendTLSAlert(conn, tlsAlertNoApplicationProto)
		return nil, nil, "", err
	}

	suite, ok := selectTLS13Suite(ch.cipherSuites)
	if !ok {
		sendTLSAlert(conn, tlsAlertHandshakeFailure)
		return nil, nil, "", fmt.Errorf("tls: no cipher suite supported by both client and server; client offered: %x", ch.cipherSuites)
	}

	transcript := suite.newHash()
	selectedGroup, clientShare := pickMutualGroupAndShare(ch.supportedGroups, ch.keyShares)
	if selectedGroup == 0 {
		sendTLSAlert(conn, tlsAlertHandshakeFailure)
		return nil, nil, "", errors.New("tls: no key exchanges supported by both client and server")
	}

	var skippedEarly int64
	if clientShare == nil {
		// RFC 8446 §4.1.4 HelloRetryRequest: replace transcript with message_hash(CH1).
		transcript.Write(ch.raw)
		chHash := transcript.Sum(nil)
		transcript.Reset()
		transcript.Write([]byte{tlsMsgMessageHash, 0, 0, byte(len(chHash))})
		transcript.Write(chHash)

		hrr, err := buildServerHelloMessage(tls13HRRRandom, ch.sessionID, suite.id, selectedGroup, nil, true)
		if err != nil {
			sendTLSAlert(conn, tlsAlertInternalError)
			return nil, nil, "", err
		}
		transcript.Write(hrr)
		if err := writePlainRecord(conn, tlsRecHandshake, hrr); err != nil {
			return nil, nil, "", err
		}
		if len(ch.sessionID) > 0 {
			if err := writePlainRecord(conn, tlsRecChangeCipherSpec, []byte{1}); err != nil {
				return nil, nil, "", err
			}
		}

		ch2, skipped, err := readClientHelloSkippingEarlyData(conn)
		skippedEarly += skipped
		if err != nil {
			return nil, nil, "", err
		}
		if ch2.hasEarlyData {
			sendTLSAlert(conn, tlsAlertIllegalParameter)
			return nil, nil, "", errors.New("tls: client indicated early data in second ClientHello")
		}
		if len(ch2.keyShares) != 1 || ch2.keyShares[0].group != selectedGroup {
			sendTLSAlert(conn, tlsAlertIllegalParameter)
			return nil, nil, "", errors.New("tls: client sent unexpected key share in second ClientHello")
		}
		clientShare = ch2.keyShares[0].data
		ch = ch2
	}

	sharedKey, serverShare, err := serverKeyExchange(selectedGroup, clientShare)
	if err != nil {
		sendTLSAlert(conn, tlsAlertIllegalParameter)
		return nil, nil, "", fmt.Errorf("tls: invalid client key share: %w", err)
	}

	transcript.Write(ch.raw)

	srvRandom := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, srvRandom); err != nil {
		sendTLSAlert(conn, tlsAlertInternalError)
		return nil, nil, "", err
	}
	sh, err := buildServerHelloMessage(srvRandom, ch.sessionID, suite.id, selectedGroup, serverShare, false)
	if err != nil {
		sendTLSAlert(conn, tlsAlertInternalError)
		return nil, nil, "", err
	}
	transcript.Write(sh)
	if err := writePlainRecord(conn, tlsRecHandshake, sh); err != nil {
		return nil, nil, "", err
	}
	if len(ch.sessionID) > 0 {
		if err := writePlainRecord(conn, tlsRecChangeCipherSpec, []byte{1}); err != nil {
			return nil, nil, "", err
		}
	}

	earlySecret, err := tls13Extract(suite.hash, nil, nil)
	if err != nil {
		sendTLSAlert(conn, tlsAlertInternalError)
		return nil, nil, "", err
	}
	derivedEarly, err := tls13DeriveSecret(suite.hash, earlySecret, "derived", nil)
	if err != nil {
		sendTLSAlert(conn, tlsAlertInternalError)
		return nil, nil, "", err
	}
	hsSecret, err := tls13Extract(suite.hash, sharedKey, derivedEarly)
	if err != nil {
		sendTLSAlert(conn, tlsAlertInternalError)
		return nil, nil, "", err
	}

	shTranscriptHash := transcript.Sum(nil)
	sHsTraffic, err := tls13DeriveSecret(suite.hash, hsSecret, "s hs traffic", shTranscriptHash)
	if err != nil {
		return nil, nil, "", err
	}
	cHsTraffic, err := tls13DeriveSecret(suite.hash, hsSecret, "c hs traffic", shTranscriptHash)
	if err != nil {
		return nil, nil, "", err
	}
	sHsState, err := newTLS13TrafficState(suite, sHsTraffic)
	if err != nil {
		return nil, nil, "", err
	}
	cHsState, err := newTLS13TrafficState(suite, cHsTraffic)
	if err != nil {
		return nil, nil, "", err
	}

	// EncryptedExtensions 故意不包含 early_data 扩展，显式通知客户端回退到 1-RTT。
	ee, err := buildEncryptedExtensionsMessage(selectedALPN)
	if err != nil {
		return nil, nil, "", err
	}
	certMsg, err := buildCertificateTLS13Message(leaf.Certificate)
	if err != nil {
		return nil, nil, "", err
	}
	transcript.Write(ee)
	transcript.Write(certMsg)

	cvMsg, err := buildCertificateVerifyMessage(leaf.PrivateKey, ch.sigAlgs, transcript.Sum(nil))
	if err != nil {
		sendEncryptedTLSAlert(conn, sHsState, tlsAlertHandshakeFailure)
		return nil, nil, "", err
	}
	transcript.Write(cvMsg)

	sFinKey, err := tls13ExpandLabel(suite.hash, sHsTraffic, "finished", nil, suite.hash.Size())
	if err != nil {
		return nil, nil, "", err
	}
	sFinMAC := hmac.New(suite.hash.New, sFinKey)
	sFinMAC.Write(transcript.Sum(nil))
	sFin, err := buildFinishedMessage(sFinMAC.Sum(nil))
	if err != nil {
		return nil, nil, "", err
	}
	transcript.Write(sFin)

	var flight bytes.Buffer
	flight.Write(sHsState.seal(tlsRecHandshake, ee))
	flight.Write(sHsState.seal(tlsRecHandshake, certMsg))
	flight.Write(sHsState.seal(tlsRecHandshake, cvMsg))
	flight.Write(sHsState.seal(tlsRecHandshake, sFin))
	if _, err := conn.Write(flight.Bytes()); err != nil {
		return nil, nil, "", err
	}

	sfTranscriptHash := transcript.Sum(nil)
	derivedHS, err := tls13DeriveSecret(suite.hash, hsSecret, "derived", nil)
	if err != nil {
		return nil, nil, "", err
	}
	masterSecret, err := tls13Extract(suite.hash, nil, derivedHS)
	if err != nil {
		return nil, nil, "", err
	}
	cApTraffic, err := tls13DeriveSecret(suite.hash, masterSecret, "c ap traffic", sfTranscriptHash)
	if err != nil {
		return nil, nil, "", err
	}
	sApTraffic, err := tls13DeriveSecret(suite.hash, masterSecret, "s ap traffic", sfTranscriptHash)
	if err != nil {
		return nil, nil, "", err
	}
	cFinKey, err := tls13ExpandLabel(suite.hash, cHsTraffic, "finished", nil, suite.hash.Size())
	if err != nil {
		return nil, nil, "", err
	}
	cFinMAC := hmac.New(suite.hash.New, cFinKey)
	cFinMAC.Write(sfTranscriptHash)
	expectedClientFinished := cFinMAC.Sum(nil)

	// RFC 8446 §4.2.10: 对客户端紧随 ClientHello 发送的 0-RTT ApplicationData 做试解密跳过。
	clientFin, skippedAfterSH, err := readClientFinishedSkippingEarlyData(conn, cHsState, sHsState, maxSkippedEarlyDataBytes-skippedEarly)
	skippedEarly += skippedAfterSH
	if err != nil {
		return nil, nil, "", err
	}
	if !hmac.Equal(clientFin, expectedClientFinished) {
		sendEncryptedTLSAlert(conn, sHsState, tlsAlertDecryptError)
		return nil, nil, "", errors.New("tls: invalid client finished hash")
	}

	cApState, err := newTLS13TrafficState(suite, cApTraffic)
	if err != nil {
		return nil, nil, "", err
	}
	sApState, err := newTLS13TrafficState(suite, sApTraffic)
	if err != nil {
		return nil, nil, "", err
	}

	out := &tls13EarlyDataConn{
		Conn: conn,
		in:   cApState,
		out:  sApState,
		state: tls.ConnectionState{
			Version:            tls.VersionTLS13,
			HandshakeComplete:  true,
			DidResume:          false,
			CipherSuite:        suite.id,
			NegotiatedProtocol: selectedALPN,
			ServerName:         host,
		},
	}
	out.earlyDataSkipped.Store(skippedEarly)

	chi := &tls.ClientHelloInfo{
		CipherSuites:      ch.cipherSuites,
		ServerName:        host,
		SupportedCurves:   ch.supportedGroups,
		SignatureSchemes:  ch.sigAlgs,
		SupportedProtos:   slices.Clone(ch.alpns),
		SupportedVersions: []uint16{tls.VersionTLS13},
		Conn:              conn,
	}
	return out, chi, host, nil
}

func readClientHello(conn net.Conn, allowSkipEarly bool) (*parsedClientHello, error) {
	ch, _, err := readClientHelloInternal(conn, allowSkipEarly)
	return ch, err
}

func readClientHelloSkippingEarlyData(conn net.Conn) (*parsedClientHello, int64, error) {
	return readClientHelloInternal(conn, true)
}

func readClientHelloInternal(conn net.Conn, allowSkipEarly bool) (*parsedClientHello, int64, error) {
	var (
		hsBuf   []byte
		skipped int64
	)
	for {
		typ, _, payload, err := readTLSRecord(conn)
		if err != nil {
			return nil, skipped, err
		}
		switch typ {
		case tlsRecChangeCipherSpec:
			if !allowSkipEarly {
				sendTLSAlert(conn, tlsAlertUnexpectedMessage)
				return nil, skipped, errors.New("tls: unexpected ChangeCipherSpec before ClientHello")
			}
			continue
		case tlsRecApplicationData:
			if !allowSkipEarly {
				sendTLSAlert(conn, tlsAlertUnexpectedMessage)
				return nil, skipped, errors.New("tls: unexpected ApplicationData before ClientHello")
			}
			skipped += int64(len(payload))
			if skipped > maxSkippedEarlyDataBytes {
				sendTLSAlert(conn, tlsAlertUnexpectedMessage)
				return nil, skipped, errors.New("tls: exceeded max skipped early data")
			}
			continue
		case tlsRecAlert:
			if len(payload) == 2 && payload[1] == tlsAlertUserCanceled {
				continue
			}
			if len(payload) == 2 {
				return nil, skipped, tlsAlertError(payload[1])
			}
			return nil, skipped, errors.New("tls: malformed alert during ClientHello")
		case tlsRecHandshake:
			hsBuf = append(hsBuf, payload...)
			if len(hsBuf) > tlsMaxHandshakeMsgLen {
				sendTLSAlert(conn, tlsAlertDecodeError)
				return nil, skipped, errors.New("tls: ClientHello exceeds maximum size")
			}
			if len(hsBuf) < 4 {
				continue
			}
			if hsBuf[0] != tlsMsgClientHello {
				sendTLSAlert(conn, tlsAlertUnexpectedMessage)
				return nil, skipped, errors.New("tls: expected ClientHello message")
			}
			msgLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			if msgLen > tlsMaxHandshakeMsgLen {
				sendTLSAlert(conn, tlsAlertDecodeError)
				return nil, skipped, errors.New("tls: ClientHello exceeds maximum size")
			}
			if len(hsBuf) < 4+msgLen {
				continue
			}
			if len(hsBuf) > 4+msgLen {
				sendTLSAlert(conn, tlsAlertUnexpectedMessage)
				return nil, skipped, errors.New("tls: trailing bytes coalesced with ClientHello")
			}
			ch, err := parseClientHelloMessage(hsBuf)
			if err != nil {
				sendTLSAlert(conn, tlsAlertDecodeError)
				return nil, skipped, err
			}
			return ch, skipped, nil
		default:
			sendTLSAlert(conn, tlsAlertUnexpectedMessage)
			return nil, skipped, errors.New("tls: unexpected record type waiting for ClientHello")
		}
	}
}

func readClientFinishedSkippingEarlyData(
	conn net.Conn,
	cHsState *tls13TrafficState,
	sHsState *tls13TrafficState,
	maxSkip int64,
) ([]byte, int64, error) {
	var (
		hsBuf   []byte
		skipped int64
	)
	if maxSkip < 0 {
		maxSkip = 0
	}
	for {
		typ, hdr, payload, err := readTLSRecord(conn)
		if err != nil {
			return nil, skipped, err
		}
		switch typ {
		case tlsRecChangeCipherSpec:
			continue
		case tlsRecAlert:
			if len(payload) == 2 && payload[1] == tlsAlertUserCanceled {
				continue
			}
			if len(payload) == 2 {
				return nil, skipped, tlsAlertError(payload[1])
			}
			return nil, skipped, errors.New("tls: malformed plaintext alert during handshake")
		case tlsRecApplicationData:
			innerType, plain, openErr := cHsState.open(hdr, payload)
			if openErr != nil {
				if cHsState.seq == 0 && len(hsBuf) == 0 {
					skipped += int64(len(payload))
					if skipped > maxSkip {
						sendEncryptedTLSAlert(conn, sHsState, tlsAlertUnexpectedMessage)
						return nil, skipped, errors.New("tls: exceeded max skipped early data")
					}
					continue
				}
				sendEncryptedTLSAlert(conn, sHsState, tlsAlertDecryptError)
				return nil, skipped, fmt.Errorf("tls: decrypt handshake record: %w", openErr)
			}
			switch innerType {
			case tlsRecAlert:
				if len(plain) == 2 && plain[1] == tlsAlertUserCanceled {
					continue
				}
				if len(plain) == 2 {
					return nil, skipped, tlsAlertError(plain[1])
				}
				return nil, skipped, errors.New("tls: malformed encrypted alert during handshake")
			case tlsRecHandshake:
				hsBuf = append(hsBuf, plain...)
				if len(hsBuf) > tlsMaxHandshakeMsgLen {
					sendEncryptedTLSAlert(conn, sHsState, tlsAlertDecodeError)
					return nil, skipped, errors.New("tls: client Finished exceeds maximum size")
				}
				if len(hsBuf) < 4 {
					continue
				}
				if hsBuf[0] != tlsMsgFinished {
					sendEncryptedTLSAlert(conn, sHsState, tlsAlertUnexpectedMessage)
					return nil, skipped, errors.New("tls: expected client Finished message")
				}
				msgLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
				if len(hsBuf) < 4+msgLen {
					continue
				}
				return hsBuf[4 : 4+msgLen], skipped, nil
			default:
				sendEncryptedTLSAlert(conn, sHsState, tlsAlertUnexpectedMessage)
				return nil, skipped, errors.New("tls: unexpected inner content type during handshake")
			}
		default:
			sendEncryptedTLSAlert(conn, sHsState, tlsAlertUnexpectedMessage)
			return nil, skipped, errors.New("tls: unexpected record type waiting for client Finished")
		}
	}
}

func pickMutualGroupAndShare(offeredGroups []tls.CurveID, keyShares []rawKeyShare) (tls.CurveID, []byte) {
	supported := supportedServerGroups()
	for _, g := range supported {
		if !slices.Contains(offeredGroups, g) {
			continue
		}
		for _, ks := range keyShares {
			if ks.group == g {
				return g, ks.data
			}
		}
	}
	for _, g := range supported {
		if slices.Contains(offeredGroups, g) {
			return g, nil
		}
	}
	return 0, nil
}

func pickServerALPN(serverProtos, clientProtos []string) (string, error) {
	if len(clientProtos) == 0 || len(serverProtos) == 0 {
		return "", nil
	}
	for _, sp := range serverProtos {
		if slices.Contains(clientProtos, sp) {
			return sp, nil
		}
	}
	return "", errors.New("tls: no mutually supported ALPN protocol")
}

func buildServerHelloMessage(random, sessionID []byte, suiteID uint16, group tls.CurveID, keyShare []byte, isHRR bool) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(tlsMsgServerHello)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(tls.VersionTLS12)
		b.AddBytes(random)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(sessionID)
		})
		b.AddUint16(suiteID)
		b.AddUint8(0)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(tlsExtSupportedVers)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16(tls.VersionTLS13)
			})
			b.AddUint16(tlsExtKeyShare)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16(uint16(group))
				if !isHRR {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddBytes(keyShare)
					})
				}
			})
		})
	})
	return b.Bytes()
}

func buildEncryptedExtensionsMessage(alpn string) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(tlsMsgEncryptedExtensions)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			if alpn != "" {
				b.AddUint16(tlsExtALPN)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
							b.AddBytes([]byte(alpn))
						})
					})
				})
			}
		})
	})
	return b.Bytes()
}

func buildCertificateTLS13Message(chain [][]byte) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(tlsMsgCertificate)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(0)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, der := range chain {
				b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddBytes(der)
				})
				b.AddUint16(0)
			}
		})
	})
	return b.Bytes()
}

func buildCertificateVerifyMessage(priv any, offered []tls.SignatureScheme, transcriptHash []byte) ([]byte, error) {
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, errors.New("tls: leaf private key must implement crypto.Signer")
	}
	scheme, hashFunc, opts, err := pickServerSigScheme(signer.Public(), offered)
	if err != nil {
		return nil, err
	}
	var content bytes.Buffer
	content.Write(bytes.Repeat([]byte{0x20}, 64))
	content.WriteString("TLS 1.3, server CertificateVerify")
	content.WriteByte(0x00)
	content.Write(transcriptHash)

	digest := content.Bytes()
	if hashFunc != 0 {
		h := hashFunc.New()
		h.Write(digest)
		digest = h.Sum(nil)
	}
	sig, err := signer.Sign(rand.Reader, digest, opts)
	if err != nil {
		return nil, err
	}

	var b cryptobyte.Builder
	b.AddUint8(tlsMsgCertificateVerify)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(uint16(scheme))
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(sig)
		})
	})
	return b.Bytes()
}

func pickServerSigScheme(pub crypto.PublicKey, offered []tls.SignatureScheme) (tls.SignatureScheme, crypto.Hash, crypto.SignerOpts, error) {
	accept := func(s tls.SignatureScheme) bool {
		return len(offered) == 0 || slices.Contains(offered, s)
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve.Params().BitSize {
		case 256:
			if accept(tls.ECDSAWithP256AndSHA256) {
				return tls.ECDSAWithP256AndSHA256, crypto.SHA256, crypto.SHA256, nil
			}
		case 384:
			if accept(tls.ECDSAWithP384AndSHA384) {
				return tls.ECDSAWithP384AndSHA384, crypto.SHA384, crypto.SHA384, nil
			}
		}
		return 0, 0, nil, errors.New("tls: client did not offer compatible ECDSA signature scheme")
	case ed25519.PublicKey:
		if accept(tls.Ed25519) {
			return tls.Ed25519, 0, crypto.Hash(0), nil
		}
		return 0, 0, nil, errors.New("tls: client did not offer Ed25519 signature scheme")
	case *rsa.PublicKey:
		for _, pair := range []struct {
			scheme tls.SignatureScheme
			hash   crypto.Hash
		}{
			{tls.PSSWithSHA256, crypto.SHA256},
			{tls.PSSWithSHA384, crypto.SHA384},
			{tls.PSSWithSHA512, crypto.SHA512},
		} {
			if accept(pair.scheme) {
				return pair.scheme, pair.hash, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: pair.hash}, nil
			}
		}
		return 0, 0, nil, errors.New("tls: client did not offer compatible RSA-PSS signature scheme")
	default:
		return 0, 0, nil, errors.New("tls: unsupported leaf key type")
	}
}

func buildFinishedMessage(verifyData []byte) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(tlsMsgFinished)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(verifyData)
	})
	return b.Bytes()
}
