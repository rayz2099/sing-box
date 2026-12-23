package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/net/http2"
)

// buildTestClientHello 构建携带 early_data + pre_shared_key 的标准 RFC 8446 TLS 1.3 ClientHello，
// 用于在受控环境中精确复现 iOS 客户端（Network.framework / BoringSSL）发送 0-RTT 的行为。
func buildTestClientHello(t *testing.T, serverName string, alpns []string, group tls.CurveID, includeEarlyData, includePSK bool) ([]byte, *ecdh.PrivateKey, *mlkem.DecapsulationKey768) {
	t.Helper()
	var (
		keyShareData []byte
		ecdhPriv     *ecdh.PrivateKey
		mlkemPriv    *mlkem.DecapsulationKey768
		err          error
	)
	switch group {
	case tls.X25519:
		ecdhPriv, err = ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keyShareData = ecdhPriv.PublicKey().Bytes()
	case tls.X25519MLKEM768:
		ecdhPriv, err = ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		mlkemPriv, err = mlkem.GenerateKey768()
		if err != nil {
			t.Fatal(err)
		}
		keyShareData = append(mlkemPriv.EncapsulationKey().Bytes(), ecdhPriv.PublicKey().Bytes()...)
	default:
		t.Fatalf("unsupported test group: %v", group)
	}

	rnd := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, rnd)
	sessID := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, sessID)

	var b cryptobyte.Builder
	b.AddUint8(tlsMsgClientHello)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(tls.VersionTLS12)
		b.AddBytes(rnd)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sessID) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(tls.TLS_AES_128_GCM_SHA256)
			b.AddUint16(tls.TLS_CHACHA20_POLY1305_SHA256)
			b.AddUint16(tls.TLS_AES_256_GCM_SHA384)
		})
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			if serverName != "" {
				b.AddUint16(tlsExtServerName)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint8(0)
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(serverName)) })
					})
				})
			}
			b.AddUint16(tlsExtSupportedVers)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(tls.VersionTLS13) })
			})
			b.AddUint16(tlsExtSupportedGroups)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16(uint16(group))
					if group != tls.X25519 {
						b.AddUint16(uint16(tls.X25519))
					}
				})
			})
			b.AddUint16(tlsExtSigAlgs)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16(uint16(tls.ECDSAWithP256AndSHA256))
					b.AddUint16(uint16(tls.ECDSAWithP384AndSHA384))
					b.AddUint16(uint16(tls.PSSWithSHA256))
					b.AddUint16(uint16(tls.Ed25519))
				})
			})
			if len(alpns) > 0 {
				b.AddUint16(tlsExtALPN)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						for _, p := range alpns {
							b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(p)) })
						}
					})
				})
			}
			b.AddUint16(tlsExtPSKModes)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(1) })
			})
			b.AddUint16(tlsExtKeyShare)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16(uint16(group))
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(keyShareData) })
				})
			})
			if includeEarlyData {
				b.AddUint16(tlsExtEarlyData)
				b.AddUint16(0)
			}
			if includePSK {
				b.AddUint16(tlsExtPreSharedKey)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte("fake-0rtt-ticket")) })
						b.AddUint32(12345)
					})
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(make([]byte, 32)) })
					})
				})
			}
		})
	})
	raw, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return raw, ecdhPriv, mlkemPriv
}

func makePlainRecordBytes(typ uint8, payload []byte) []byte {
	rec := make([]byte, tlsRecordHeaderLen+len(payload))
	rec[0] = typ
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[tlsRecordHeaderLen:], payload)
	return rec
}

// testEarlyDataClient 模拟 iOS 0-RTT 客户端：先发 ClientHello + CCS + 多条 0-RTT 密文，
// 收到不含 early_data 的 EncryptedExtensions 后验证服务端证书并完成 1-RTT Finished。
func testEarlyDataClient(
	t *testing.T,
	conn net.Conn,
	serverName string,
	alpns []string,
	group tls.CurveID,
	rootPool *x509.CertPool,
	earlyDataRecords [][]byte,
) (*tls13EarlyDataConn, bool, error) {
	t.Helper()
	chRaw, ecdhPriv, mlkemPriv := buildTestClientHello(t, serverName, alpns, group, true, true)

	// 单次 coalesced write，模拟真实移动端 TCP 首包粘连 ClientHello + CCS + 0-RTT records。
	var flight bytes.Buffer
	flight.Write(makePlainRecordBytes(tlsRecHandshake, chRaw))
	flight.Write(makePlainRecordBytes(tlsRecChangeCipherSpec, []byte{1}))
	for _, ed := range earlyDataRecords {
		flight.Write(makePlainRecordBytes(tlsRecApplicationData, ed))
	}
	if _, err := conn.Write(flight.Bytes()); err != nil {
		return nil, false, err
	}

	var (
		shRaw    []byte
		shSuite  uint16
		shGroup  uint16
		shShare  []byte
		serverEE bool
	)
	for shRaw == nil {
		typ, _, payload, err := readTLSRecord(conn)
		if err != nil {
			return nil, false, err
		}
		if typ == tlsRecAlert && len(payload) == 2 {
			return nil, false, tlsAlertError(payload[1])
		}
		if typ != tlsRecHandshake || len(payload) < 4 || payload[0] != tlsMsgServerHello {
			t.Fatalf("unexpected record type=%d while reading ServerHello", typ)
		}
		shRaw = payload
		s := cryptobyte.String(payload[4:])
		var ver uint16
		var rnd []byte
		var sid, exts cryptobyte.String
		var comp uint8
		if !s.ReadUint16(&ver) || !s.ReadBytes(&rnd, 32) || !s.ReadUint8LengthPrefixed(&sid) ||
			!s.ReadUint16(&shSuite) || !s.ReadUint8(&comp) || !s.ReadUint16LengthPrefixed(&exts) {
			t.Fatal("malformed ServerHello")
		}
		for !exts.Empty() {
			var et uint16
			var ed cryptobyte.String
			if !exts.ReadUint16(&et) || !exts.ReadUint16LengthPrefixed(&ed) {
				t.Fatal("malformed ServerHello ext")
			}
			if et == tlsExtKeyShare {
				var ks cryptobyte.String
				if !ed.ReadUint16(&shGroup) || !ed.ReadUint16LengthPrefixed(&ks) {
					t.Fatal("malformed ServerHello key_share")
				}
				shShare = append([]byte(nil), ks...)
			}
		}
	}

	suite, ok := tls13SuiteByID(shSuite)
	if !ok {
		t.Fatalf("unknown suite 0x%x", shSuite)
	}

	var sharedKey []byte
	switch tls.CurveID(shGroup) {
	case tls.X25519:
		peer, err := ecdh.X25519().NewPublicKey(shShare)
		if err != nil {
			t.Fatal(err)
		}
		sharedKey, err = ecdhPriv.ECDH(peer)
		if err != nil {
			t.Fatal(err)
		}
	case tls.X25519MLKEM768:
		mlkemCT := shShare[:mlkem.CiphertextSize768]
		ecdhPub := shShare[mlkem.CiphertextSize768:]
		mlkemShared, err := mlkemPriv.Decapsulate(mlkemCT)
		if err != nil {
			t.Fatal(err)
		}
		peer, err := ecdh.X25519().NewPublicKey(ecdhPub)
		if err != nil {
			t.Fatal(err)
		}
		ecdhShared, err := ecdhPriv.ECDH(peer)
		if err != nil {
			t.Fatal(err)
		}
		sharedKey = append(mlkemShared, ecdhShared...)
	default:
		t.Fatalf("unexpected server group 0x%x", shGroup)
	}

	transcript := suite.newHash()
	transcript.Write(chRaw)
	transcript.Write(shRaw)

	earlySecret, _ := tls13Extract(suite.hash, nil, nil)
	derivedEarly, _ := tls13DeriveSecret(suite.hash, earlySecret, "derived", nil)
	hsSecret, _ := tls13Extract(suite.hash, sharedKey, derivedEarly)

	shHash := transcript.Sum(nil)
	sHsTraffic, _ := tls13DeriveSecret(suite.hash, hsSecret, "s hs traffic", shHash)
	cHsTraffic, _ := tls13DeriveSecret(suite.hash, hsSecret, "c hs traffic", shHash)
	sHsState, _ := newTLS13TrafficState(suite, sHsTraffic)
	cHsState, _ := newTLS13TrafficState(suite, cHsTraffic)

	var (
		hsBuf          []byte
		negotiatedALPN string
		serverCerts    []*x509.Certificate
		gotFinished    bool
	)
	for !gotFinished {
		typ, hdr, payload, err := readTLSRecord(conn)
		if err != nil {
			return nil, false, err
		}
		if typ == tlsRecChangeCipherSpec {
			continue
		}
		if typ != tlsRecApplicationData {
			t.Fatalf("unexpected record type=%d during server flight", typ)
		}
		innerType, plain, err := sHsState.open(hdr, payload)
		if err != nil {
			return nil, false, err
		}
		if innerType == tlsRecAlert && len(plain) == 2 {
			return nil, false, tlsAlertError(plain[1])
		}
		if innerType != tlsRecHandshake {
			t.Fatalf("unexpected inner type=%d", innerType)
		}
		hsBuf = append(hsBuf, plain...)
		for len(hsBuf) >= 4 {
			mt := hsBuf[0]
			ml := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			if len(hsBuf) < 4+ml {
				break
			}
			full := hsBuf[:4+ml]
			body := hsBuf[4 : 4+ml]
			hsBuf = hsBuf[4+ml:]

			switch mt {
			case tlsMsgEncryptedExtensions:
				serverEE = true
				es := cryptobyte.String(body)
				var exts cryptobyte.String
				_ = es.ReadUint16LengthPrefixed(&exts)
				for !exts.Empty() {
					var et uint16
					var ed cryptobyte.String
					_ = exts.ReadUint16(&et)
					_ = exts.ReadUint16LengthPrefixed(&ed)
					if et == tlsExtEarlyData {
						t.Fatal("server unexpectedly accepted 0-RTT early_data")
					}
					if et == tlsExtALPN {
						var l1, l2 cryptobyte.String
						_ = ed.ReadUint16LengthPrefixed(&l1)
						_ = l1.ReadUint8LengthPrefixed(&l2)
						negotiatedALPN = string(l2)
					}
				}
				transcript.Write(full)
			case tlsMsgCertificate:
				cs := cryptobyte.String(body)
				var ctxBytes uint8
				var list cryptobyte.String
				_ = cs.ReadUint8(&ctxBytes)
				_ = cs.ReadUint24LengthPrefixed(&list)
				for !list.Empty() {
					var der, ext cryptobyte.String
					_ = list.ReadUint24LengthPrefixed(&der)
					_ = list.ReadUint16LengthPrefixed(&ext)
					cert, parseErr := x509.ParseCertificate(der)
					if parseErr != nil {
						return nil, false, parseErr
					}
					serverCerts = append(serverCerts, cert)
				}
				transcript.Write(full)
			case tlsMsgCertificateVerify:
				transcript.Write(full)
			case tlsMsgFinished:
				transcript.Write(full)
				gotFinished = true
			}
		}
	}

	if !serverEE || len(serverCerts) == 0 {
		return nil, false, errors.New("incomplete server handshake flight")
	}
	inter := x509.NewCertPool()
	for _, c := range serverCerts[1:] {
		inter.AddCert(c)
	}
	if _, err := serverCerts[0].Verify(x509.VerifyOptions{
		DNSName:       serverName,
		Roots:         rootPool,
		Intermediates: inter,
	}); err != nil {
		// 严格模拟客户端校验证书失败并发送 unknown_ca alert，绝不跳过验证。
		sendEncryptedTLSAlert(conn, cHsState, tlsAlertUnknownCA)
		return nil, false, err
	}

	sfHash := transcript.Sum(nil)
	cFinKey, _ := tls13ExpandLabel(suite.hash, cHsTraffic, "finished", nil, suite.hash.Size())
	cFinMAC := hmac.New(suite.hash.New, cFinKey)
	cFinMAC.Write(sfHash)
	cFin, _ := buildFinishedMessage(cFinMAC.Sum(nil))
	if _, err := conn.Write(cHsState.seal(tlsRecHandshake, cFin)); err != nil {
		return nil, false, err
	}

	derivedHS, _ := tls13DeriveSecret(suite.hash, hsSecret, "derived", nil)
	masterSecret, _ := tls13Extract(suite.hash, nil, derivedHS)
	cApTraffic, _ := tls13DeriveSecret(suite.hash, masterSecret, "c ap traffic", sfHash)
	sApTraffic, _ := tls13DeriveSecret(suite.hash, masterSecret, "s ap traffic", sfHash)

	cApState, _ := newTLS13TrafficState(suite, cApTraffic)
	sApState, _ := newTLS13TrafficState(suite, sApTraffic)

	return &tls13EarlyDataConn{
		Conn: conn,
		in:   sApState,
		out:  cApState,
		state: tls.ConnectionState{
			Version:            tls.VersionTLS13,
			HandshakeComplete:  true,
			CipherSuite:        suite.id,
			NegotiatedProtocol: negotiatedALPN,
			ServerName:         serverName,
		},
	}, true, nil
}

// TestRawGoTLSServerFailsOnEarlyData 证实未修改的 Go 标准库 crypto/tls.Server 在 TCP 上必然报
// "tls: client sent unexpected early data"。
func TestRawGoTLSServerFailsOnEarlyData(t *testing.T) {
	engine := newTestEngine(t)
	leaf, err := engine.ca.leafFor("sns-video-bd.xhscdn.com")
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	srvErr := make(chan error, 1)
	go func() {
		srv := tls.Server(server, &tls.Config{
			Certificates: []tls.Certificate{*leaf},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"h2", "http/1.1"},
		})
		srvErr <- srv.Handshake()
	}()

	chRaw, _, _ := buildTestClientHello(t, "sns-video-bd.xhscdn.com", []string{"h2", "http/1.1"}, tls.X25519, true, true)
	_, _ = client.Write(makePlainRecordBytes(tlsRecHandshake, chRaw))
	_, _, _, _ = readTLSRecord(client)

	err = <-srvErr
	if err == nil || !strings.Contains(err.Error(), "client sent unexpected early data") {
		t.Fatalf("expected stdlib error 'client sent unexpected early data', got %v", err)
	}
}

func TestInterceptTLS13EarlyDataRejectedGracefullyH2AndH1(t *testing.T) {
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok:" + r.URL.Path))
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	defer origin.Close()

	cases := []struct {
		name  string
		alpn  string
		group tls.CurveID
	}{
		{"h2_x25519", "h2", tls.X25519},
		{"h2_x25519mlkem768", "h2", tls.X25519MLKEM768},
		{"h1_x25519", "http/1.1", tls.X25519},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			engine := newTestEngine(t)
			engine.options.Insecure = true
			if err := engine.SetEnabled(true); err != nil {
				t.Fatal(err)
			}
			pemBytes, err := engine.CACertificatePEM()
			if err != nil {
				t.Fatal(err)
			}
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(pemBytes)

			events, cancel := engine.SubscribeCapture()
			defer cancel()

			client, server := net.Pipe()
			defer client.Close()
			go engine.Intercept(
				context.Background(),
				server,
				adapter.InboundContext{
					Domain:      "edith.xiaohongshu.com",
					Destination: M.ParseSocksaddr(origin.Listener.Addr().String()),
				},
				staticDialer{addr: origin.Listener.Addr().String()},
				nil,
			)

			// 模拟客户端连发两条 0-RTT 密文记录。
			ed1 := bytes.Repeat([]byte{0xaa}, 128)
			ed2 := bytes.Repeat([]byte{0xbb}, 96)
			edConn, rejected, err := testEarlyDataClient(
				t, client, "edith.xiaohongshu.com", []string{tc.alpn}, tc.group, pool, [][]byte{ed1, ed2},
			)
			if err != nil || !rejected {
				t.Fatalf("early data handshake failed: rejected=%v err=%v", rejected, err)
			}
			defer edConn.Close()

			if got := edConn.ConnectionState().NegotiatedProtocol; got != tc.alpn {
				t.Fatalf("negotiated alpn=%q want %q", got, tc.alpn)
			}

			if tc.alpn == "h2" {
				tr := &http2.Transport{}
				cc, err := tr.NewClientConn(edConn)
				if err != nil {
					t.Fatal(err)
				}
				defer cc.Close()
				req, _ := http.NewRequest(http.MethodGet, "https://edith.xiaohongshu.com/api/feed", nil)
				resp, err := cc.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != 200 || string(body) != "ok:/api/feed" {
					t.Fatalf("status=%d body=%q", resp.StatusCode, body)
				}
			} else {
				req, _ := http.NewRequest(http.MethodGet, "https://edith.xiaohongshu.com/api/ping", nil)
				if err := req.Write(edConn); err != nil {
					t.Fatal(err)
				}
				resp, err := http.ReadResponse(bufio.NewReader(edConn), req)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != 200 || string(body) != "ok:/api/ping" {
					t.Fatalf("status=%d body=%q", resp.StatusCode, body)
				}
			}

			select {
			case ev := <-events:
				if ev.TLSVersion != "TLS 1.3" {
					t.Fatalf("expected TLSVersion=TLS 1.3, got %q", ev.TLSVersion)
				}
				if ev.EarlyDataSkipped != int64(len(ed1)+len(ed2)) {
					t.Fatalf("EarlyDataSkipped=%d want %d", ev.EarlyDataSkipped, len(ed1)+len(ed2))
				}
			case <-time.After(2 * time.Second):
				t.Fatal("missing capture event")
			}
		})
	}
}

func TestInterceptTLS12AndTLS13SessionResumptionAndSNIIsolation(t *testing.T) {
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("resumed-ok"))
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	defer origin.Close()

	for _, tc := range []struct {
		name string
		ver  uint16
		want string
	}{
		{"tls13", tls.VersionTLS13, "TLS 1.3"},
		{"tls12", tls.VersionTLS12, "TLS 1.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			engine := newTestEngine(t)
			engine.options.Insecure = true
			if err := engine.SetEnabled(true); err != nil {
				t.Fatal(err)
			}
			pemBytes, _ := engine.CACertificatePEM()
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(pemBytes)
			cache := tls.NewLRUClientSessionCache(16)

			dialAndReq := func(host string) tls.ConnectionState {
				client, server := net.Pipe()
				defer client.Close()
				go engine.Intercept(
					context.Background(),
					server,
					adapter.InboundContext{
						Domain:      host,
						Destination: M.ParseSocksaddr(origin.Listener.Addr().String()),
					},
					staticDialer{addr: origin.Listener.Addr().String()},
					nil,
				)
				tcConn := tls.Client(client, &tls.Config{
					ServerName:         host,
					RootCAs:            pool,
					NextProtos:         []string{"h2"},
					MinVersion:         tc.ver,
					MaxVersion:         tc.ver,
					ClientSessionCache: cache,
				})
				if err := tcConn.Handshake(); err != nil {
					t.Fatalf("handshake(%s): %v", host, err)
				}
				tr := &http2.Transport{}
				cc, err := tr.NewClientConn(tcConn)
				if err != nil {
					t.Fatal(err)
				}
				defer cc.Close()
				req, _ := http.NewRequest(http.MethodGet, "https://"+host+"/v1", nil)
				resp, err := cc.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				return tcConn.ConnectionState()
			}

			s1 := dialAndReq("a.example.com")
			if s1.DidResume {
				t.Fatal("first handshake must not be resumed")
			}
			s2 := dialAndReq("a.example.com")
			if !s2.DidResume {
				t.Fatalf("second handshake for %s expected DidResume=true", tc.name)
			}

			// 验证跨 SNI 隔离：强制把 a.example.com 的 ticket 喂给 b.example.com 不得复用会话。
			if cs, ok := cache.Get("a.example.com"); ok {
				cache.Put("b.example.com", cs)
			}
			s3 := dialAndReq("b.example.com")
			if s3.DidResume {
				t.Fatal("cross-SNI ticket reuse must be rejected")
			}
		})
	}
}

func TestInterceptHandshakeErrorDiagnostics(t *testing.T) {
	cases := []struct {
		name    string
		wantCat string
		run     func(t *testing.T, client net.Conn, rootPool *x509.CertPool)
	}{
		{
			name:    "cert_untrusted_standard",
			wantCat: ErrCatCertUntrusted,
			run: func(t *testing.T, client net.Conn, _ *x509.CertPool) {
				tc := tls.Client(client, &tls.Config{
					ServerName: "pin.example.com",
					NextProtos: []string{"http/1.1"},
					MinVersion: tls.VersionTLS12,
				})
				_ = tc.Handshake()
			},
		},
		{
			name:    "cert_untrusted_early_data",
			wantCat: ErrCatCertUntrusted,
			run: func(t *testing.T, client net.Conn, _ *x509.CertPool) {
				emptyPool := x509.NewCertPool()
				_, _, _ = testEarlyDataClient(t, client, "pin.example.com", []string{"h2"}, tls.X25519, emptyPool, [][]byte{{1, 2, 3}})
			},
		},
		{
			name:    "protocol_incompat_early_data_without_psk",
			wantCat: ErrCatProtocolIncompat,
			run: func(t *testing.T, client net.Conn, _ *x509.CertPool) {
				chRaw, _, _ := buildTestClientHello(t, "bad.example.com", []string{"h2"}, tls.X25519, true, false)
				_, _ = client.Write(makePlainRecordBytes(tlsRecHandshake, chRaw))
				_, _, _, _ = readTLSRecord(client)
			},
		},
		{
			name:    "conn_aborted_eof",
			wantCat: ErrCatConnAborted,
			run: func(t *testing.T, client net.Conn, _ *x509.CertPool) {
				chRaw, _, _ := buildTestClientHello(t, "drop.example.com", []string{"h2"}, tls.X25519, true, true)
				_, _ = client.Write(makePlainRecordBytes(tlsRecHandshake, chRaw))
				_ = client.Close()
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			engine := newTestEngine(t)
			engine.options.Insecure = true
			if err := engine.SetEnabled(true); err != nil {
				t.Fatal(err)
			}
			pemBytes, _ := engine.CACertificatePEM()
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(pemBytes)
			events, cancel := engine.SubscribeCapture()
			defer cancel()

			client, server := net.Pipe()
			defer client.Close()
			go engine.Intercept(
				context.Background(),
				server,
				adapter.InboundContext{
					Domain:      "diag.example.com",
					Destination: M.ParseSocksaddr("127.0.0.1:1"),
				},
				staticDialer{addr: "127.0.0.1:1"},
				nil,
			)
			tc.run(t, client, pool)

			select {
			case ev := <-events:
				if ev.Kind != EventKindTLSError || ev.ErrorCategory != tc.wantCat {
					t.Fatalf("event kind=%q category=%q warning=%q want category=%q", ev.Kind, ev.ErrorCategory, ev.Warning, tc.wantCat)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("missing diagnostic event")
			}
		})
	}
}

func makeWSFrame(opcode byte, masked bool, payload []byte) []byte {
	var out []byte
	out = append(out, 0x80|opcode)
	l := len(payload)
	maskBit := byte(0)
	if masked {
		maskBit = 0x80
	}
	if l < 126 {
		out = append(out, maskBit|byte(l))
	} else {
		out = append(out, maskBit|126, byte(l>>8), byte(l))
	}
	if masked {
		key := [4]byte{1, 2, 3, 4}
		out = append(out, key[:]...)
		for i, b := range payload {
			out = append(out, b^key[i&3])
		}
	} else {
		out = append(out, payload...)
	}
	return out
}

func TestInterceptWebSocketLifecycle(t *testing.T) {
	var rejectUpgrade atomic.Bool
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rejectUpgrade.Load() {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("denied"))
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("hijack unsupported")
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ok\r\n\r\n")
		_ = rw.Flush()
		// 回复一帧文本与 Close(1000, "bye")，收到客户端 1 帧 ping 后优雅断开以免双端互等 EOF。
		_, _ = conn.Write(makeWSFrame(0x1, false, []byte("pong")))
		closePayload := append([]byte{0x03, 0xe8}, []byte("bye")...)
		_, _ = conn.Write(makeWSFrame(wsOpcodeClose, false, closePayload))
		var pingBuf [10]byte
		_, _ = io.ReadFull(rw, pingBuf[:])
	}))
	origin.TLS = &tls.Config{NextProtos: []string{"http/1.1"}}
	origin.StartTLS()
	defer origin.Close()

	engine := newTestEngine(t)
	engine.options.Insecure = true
	if err := engine.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	events, cancel := engine.SubscribeCapture()
	defer cancel()

	// 1. 正常 101 WebSocket 握手 -> open -> 帧统计 -> Close 1000 -> closed。
	client, server := net.Pipe()
	go engine.Intercept(
		context.Background(),
		server,
		adapter.InboundContext{
			Domain:      "ws.xiaohongshu.com",
			Destination: M.ParseSocksaddr(origin.Listener.Addr().String()),
		},
		staticDialer{addr: origin.Listener.Addr().String()},
		nil,
	)
	tlsClient := handshakeClient(t, engine, client, "ws.xiaohongshu.com")
	req, _ := http.NewRequest(http.MethodGet, "https://ws.xiaohongshu.com/socket", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Version", "13")
	if err := req.Write(tlsClient); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(tlsClient)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 101 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	_, _ = tlsClient.Write(makeWSFrame(0x1, true, []byte("ping")))
	_, _ = io.ReadAll(br)
	_ = tlsClient.Close()

	var sawOpen, sawClosed bool
	deadline := time.After(2 * time.Second)
	for !(sawOpen && sawClosed) {
		select {
		case ev := <-events:
			if ev.Kind == EventKindWebSocket && ev.WSState == wsStateOpen && !ev.Complete {
				sawOpen = true
			}
			if ev.Kind == EventKindWebSocket && ev.WSState == wsStateClosed && ev.Complete {
				sawClosed = true
				if ev.WSUpFrames < 1 || ev.WSDownFrames < 2 || ev.WSCloseCode != 1000 || ev.WSCloseReason != "bye" {
					t.Fatalf("unexpected ws closed event: %+v", ev)
				}
			}
		case <-deadline:
			t.Fatalf("timeout waiting for ws lifecycle events: sawOpen=%v sawClosed=%v", sawOpen, sawClosed)
		}
	}

	// 2. 拒绝升级 403 -> rejected。
	rejectUpgrade.Store(true)
	client2, server2 := net.Pipe()
	defer client2.Close()
	go engine.Intercept(
		context.Background(),
		server2,
		adapter.InboundContext{
			Domain:      "ws.xiaohongshu.com",
			Destination: M.ParseSocksaddr(origin.Listener.Addr().String()),
		},
		staticDialer{addr: origin.Listener.Addr().String()},
		nil,
	)
	tlsClient2 := handshakeClient(t, engine, client2, "ws.xiaohongshu.com")
	if err := req.Write(tlsClient2); err != nil {
		t.Fatal(err)
	}
	resp2, err := http.ReadResponse(bufio.NewReader(tlsClient2), req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()

	var sawRejected bool
	deadline = time.After(2 * time.Second)
	for !sawRejected {
		select {
		case ev := <-events:
			if ev.Kind == EventKindWebSocket && ev.WSState == wsStateRejected && ev.Complete && ev.Status == 403 {
				sawRejected = true
			}
		case <-deadline:
			t.Fatal("timeout waiting for ws rejected event")
		}
	}
}
