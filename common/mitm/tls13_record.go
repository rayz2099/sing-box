package mitm

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/cryptobyte"
)

const (
	tlsRecChangeCipherSpec uint8 = 20
	tlsRecAlert            uint8 = 21
	tlsRecHandshake        uint8 = 22
	tlsRecApplicationData  uint8 = 23

	tlsMsgClientHello         uint8 = 1
	tlsMsgServerHello         uint8 = 2
	tlsMsgNewSessionTicket    uint8 = 4
	tlsMsgEncryptedExtensions uint8 = 8
	tlsMsgCertificate         uint8 = 11
	tlsMsgCertificateVerify   uint8 = 15
	tlsMsgFinished            uint8 = 20
	tlsMsgKeyUpdate           uint8 = 24
	tlsMsgMessageHash         uint8 = 254

	tlsExtServerName       uint16 = 0
	tlsExtSupportedGroups  uint16 = 10
	tlsExtSigAlgs          uint16 = 13
	tlsExtALPN             uint16 = 16
	tlsExtPreSharedKey     uint16 = 41
	tlsExtEarlyData        uint16 = 42
	tlsExtSupportedVers    uint16 = 43
	tlsExtPSKModes         uint16 = 45
	tlsExtKeyShare         uint16 = 51
	tlsExtQUICParams       uint16 = 57
	tlsExtRenegotiationInf uint16 = 0xff01

	tlsAlertCloseNotify         uint8 = 0
	tlsAlertUnexpectedMessage   uint8 = 10
	tlsAlertRecordOverflow      uint8 = 22
	tlsAlertHandshakeFailure    uint8 = 40
	tlsAlertBadCertificate      uint8 = 42
	tlsAlertUnsupportedCert     uint8 = 43
	tlsAlertCertificateRevoked  uint8 = 44
	tlsAlertCertificateExpired  uint8 = 45
	tlsAlertCertificateUnknown  uint8 = 46
	tlsAlertIllegalParameter    uint8 = 47
	tlsAlertUnknownCA           uint8 = 48
	tlsAlertAccessDenied        uint8 = 49
	tlsAlertDecodeError         uint8 = 50
	tlsAlertDecryptError        uint8 = 51
	tlsAlertProtocolVersion     uint8 = 70
	tlsAlertInternalError       uint8 = 80
	tlsAlertUserCanceled        uint8 = 90
	tlsAlertMissingExtension    uint8 = 109
	tlsAlertUnsupportedExt      uint8 = 110
	tlsAlertNoApplicationProto  uint8 = 120

	tlsMaxPlaintextLen    = 16384
	tlsMaxCiphertextLen   = tlsMaxPlaintextLen + 256
	tlsMaxHandshakeMsgLen = 65536
	tlsRecordHeaderLen    = 5

	maxSkippedEarlyDataBytes = 64 * 1024
)

var tls13HRRRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

type tls13Suite struct {
	id     uint16
	hash   crypto.Hash
	keyLen int
	newAEAD func(key []byte) (cipher.AEAD, error)
}

func (s *tls13Suite) newHash() hash.Hash {
	return s.hash.New()
}

var tls13Suites = []tls13Suite{
	{
		id:     tls.TLS_AES_128_GCM_SHA256,
		hash:   crypto.SHA256,
		keyLen: 16,
		newAEAD: func(key []byte) (cipher.AEAD, error) {
			blk, err := aes.NewCipher(key)
			if err != nil {
				return nil, err
			}
			return cipher.NewGCM(blk)
		},
	},
	{
		id:     tls.TLS_CHACHA20_POLY1305_SHA256,
		hash:   crypto.SHA256,
		keyLen: chacha20poly1305.KeySize,
		newAEAD: func(key []byte) (cipher.AEAD, error) {
			return chacha20poly1305.New(key)
		},
	},
	{
		id:     tls.TLS_AES_256_GCM_SHA384,
		hash:   crypto.SHA384,
		keyLen: 32,
		newAEAD: func(key []byte) (cipher.AEAD, error) {
			blk, err := aes.NewCipher(key)
			if err != nil {
				return nil, err
			}
			return cipher.NewGCM(blk)
		},
	},
}

func selectTLS13Suite(offered []uint16) (*tls13Suite, bool) {
	for i := range tls13Suites {
		if slices.Contains(offered, tls13Suites[i].id) {
			return &tls13Suites[i], true
		}
	}
	return nil, false
}

func tls13SuiteByID(id uint16) (*tls13Suite, bool) {
	for i := range tls13Suites {
		if tls13Suites[i].id == id {
			return &tls13Suites[i], true
		}
	}
	return nil, false
}

type tls13TrafficState struct {
	suite  *tls13Suite
	secret []byte
	aead   cipher.AEAD
	iv     []byte
	seq    uint64
}

func newTLS13TrafficState(suite *tls13Suite, secret []byte) (*tls13TrafficState, error) {
	key, err := tls13ExpandLabel(suite.hash, secret, "key", nil, suite.keyLen)
	if err != nil {
		return nil, err
	}
	iv, err := tls13ExpandLabel(suite.hash, secret, "iv", nil, 12)
	if err != nil {
		return nil, err
	}
	aead, err := suite.newAEAD(key)
	if err != nil {
		return nil, err
	}
	return &tls13TrafficState{
		suite:  suite,
		secret: slices.Clone(secret),
		aead:   aead,
		iv:     iv,
	}, nil
}

func (st *tls13TrafficState) nonce(seq uint64) [12]byte {
	var n [12]byte
	copy(n[:], st.iv)
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)
	for i := range 8 {
		n[4+i] ^= seqBuf[i]
	}
	return n
}

func (st *tls13TrafficState) seal(innerType uint8, payload []byte) []byte {
	plaintext := make([]byte, len(payload)+1)
	copy(plaintext, payload)
	plaintext[len(payload)] = innerType

	ctLen := len(plaintext) + st.aead.Overhead()
	rec := make([]byte, tlsRecordHeaderLen, tlsRecordHeaderLen+ctLen)
	rec[0] = tlsRecApplicationData
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(ctLen))
	n := st.nonce(st.seq)
	st.seq++
	return st.aead.Seal(rec, n[:], plaintext, rec[:tlsRecordHeaderLen])
}

func (st *tls13TrafficState) open(hdr []byte, ciphertext []byte) (innerType uint8, payload []byte, err error) {
	n := st.nonce(st.seq)
	plain, err := st.aead.Open(nil, n[:], ciphertext, hdr)
	if err != nil {
		return 0, nil, err
	}
	st.seq++
	if len(plain) > tlsMaxPlaintextLen+1 {
		return 0, nil, errors.New("tls: plaintext record overflow")
	}
	for i := len(plain) - 1; i >= 0; i-- {
		if plain[i] != 0 {
			return plain[i], plain[:i], nil
		}
	}
	return 0, nil, errors.New("tls: empty inner plaintext content type")
}

func tls13Extract(h crypto.Hash, newSecret, currentSecret []byte) ([]byte, error) {
	if len(newSecret) == 0 {
		newSecret = make([]byte, h.Size())
	}
	return hkdf.Extract(h.New, newSecret, currentSecret)
}

func tls13ExpandLabel(h crypto.Hash, secret []byte, label string, context []byte, length int) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint16(uint16(length))
	b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes([]byte("tls13 "))
		b.AddBytes([]byte(label))
	})
	b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(context)
	})
	info, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	return hkdf.Expand(h.New, secret, string(info), length)
}

func tls13DeriveSecret(h crypto.Hash, secret []byte, label string, transcriptHash []byte) ([]byte, error) {
	if transcriptHash == nil {
		empty := h.New()
		transcriptHash = empty.Sum(nil)
	}
	return tls13ExpandLabel(h, secret, label, transcriptHash, h.Size())
}

type rawKeyShare struct {
	group tls.CurveID
	data  []byte
}

type parsedClientHello struct {
	raw                []byte
	legacyVersion      uint16
	random             []byte
	sessionID          []byte
	cipherSuites       []uint16
	compressionMethods []byte
	serverName         string
	supportedGroups    []tls.CurveID
	sigAlgs            []tls.SignatureScheme
	alpns              []string
	keyShares          []rawKeyShare
	supportsTLS13      bool
	hasEarlyData       bool
	hasPSK             bool
	hasQUICParams      bool
	hasRenegoInfo      bool
	renegoInfo         []byte
}

// inspectRawClientHello 从 PeekClientHello 缓存的明文记录中解析 early_data 与 TLS 1.3 支持标记，
// 用于在标准库拒绝 0-RTT 前切换到 RFC 8446 §4.2.10 拒绝协商路径。
func inspectRawClientHello(rawRecords []byte) (hasEarlyData bool, supportsTLS13 bool) {
	msg := extractFirstHandshakeMessage(rawRecords)
	if len(msg) == 0 || msg[0] != tlsMsgClientHello {
		return false, false
	}
	ch, err := parseClientHelloMessage(msg)
	if err != nil {
		return false, false
	}
	return ch.hasEarlyData, ch.supportsTLS13
}

func extractFirstHandshakeMessage(rawRecords []byte) []byte {
	var assembled []byte
	pos := 0
	for pos+tlsRecordHeaderLen <= len(rawRecords) {
		typ := rawRecords[pos]
		recLen := int(binary.BigEndian.Uint16(rawRecords[pos+3 : pos+5]))
		pos += tlsRecordHeaderLen
		if pos+recLen > len(rawRecords) {
			return nil
		}
		if typ != tlsRecHandshake {
			return nil
		}
		assembled = append(assembled, rawRecords[pos:pos+recLen]...)
		pos += recLen
		if len(assembled) >= 4 {
			msgLen := int(assembled[1])<<16 | int(assembled[2])<<8 | int(assembled[3])
			if msgLen > tlsMaxHandshakeMsgLen {
				return nil
			}
			if len(assembled) >= 4+msgLen {
				return assembled[:4+msgLen]
			}
		}
	}
	return nil
}

func parseClientHelloMessage(raw []byte) (*parsedClientHello, error) {
	s := cryptobyte.String(raw)
	var msgType uint8
	var body cryptobyte.String
	if !s.ReadUint8(&msgType) || msgType != tlsMsgClientHello || !s.ReadUint24LengthPrefixed(&body) || !s.Empty() {
		return nil, errors.New("tls: invalid ClientHello framing")
	}

	ch := &parsedClientHello{raw: slices.Clone(raw)}
	var randomBytes []byte
	var sessID cryptobyte.String
	var suites cryptobyte.String
	var comps cryptobyte.String

	if !body.ReadUint16(&ch.legacyVersion) ||
		!body.ReadBytes(&randomBytes, 32) ||
		!body.ReadUint8LengthPrefixed(&sessID) ||
		!body.ReadUint16LengthPrefixed(&suites) ||
		!body.ReadUint8LengthPrefixed(&comps) {
		return nil, errors.New("tls: malformed ClientHello body")
	}
	ch.random = slices.Clone(randomBytes)
	ch.sessionID = slices.Clone(sessID)
	ch.compressionMethods = slices.Clone(comps)
	for !suites.Empty() {
		var id uint16
		if !suites.ReadUint16(&id) {
			return nil, errors.New("tls: malformed cipher suites")
		}
		ch.cipherSuites = append(ch.cipherSuites, id)
	}

	if body.Empty() {
		return ch, nil
	}
	var exts cryptobyte.String
	if !body.ReadUint16LengthPrefixed(&exts) || !body.Empty() {
		return nil, errors.New("tls: malformed ClientHello extensions")
	}
	for !exts.Empty() {
		var extType uint16
		var extData cryptobyte.String
		if !exts.ReadUint16(&extType) || !exts.ReadUint16LengthPrefixed(&extData) {
			return nil, errors.New("tls: malformed ClientHello extension entry")
		}
		switch extType {
		case tlsExtServerName:
			var list cryptobyte.String
			if extData.ReadUint16LengthPrefixed(&list) {
				for !list.Empty() {
					var nameType uint8
					var name cryptobyte.String
					if !list.ReadUint8(&nameType) || !list.ReadUint16LengthPrefixed(&name) {
						return nil, errors.New("tls: malformed server_name extension")
					}
					if nameType == 0 {
						ch.serverName = string(name)
					}
				}
			}
		case tlsExtSupportedGroups:
			var list cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&list) || !extData.Empty() {
				return nil, errors.New("tls: malformed supported_groups extension")
			}
			for !list.Empty() {
				var g uint16
				if !list.ReadUint16(&g) {
					return nil, errors.New("tls: malformed supported_groups entry")
				}
				ch.supportedGroups = append(ch.supportedGroups, tls.CurveID(g))
			}
		case tlsExtSigAlgs:
			var list cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&list) || !extData.Empty() {
				return nil, errors.New("tls: malformed signature_algorithms extension")
			}
			for !list.Empty() {
				var alg uint16
				if !list.ReadUint16(&alg) {
					return nil, errors.New("tls: malformed signature_algorithms entry")
				}
				ch.sigAlgs = append(ch.sigAlgs, tls.SignatureScheme(alg))
			}
		case tlsExtALPN:
			var list cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&list) || !extData.Empty() {
				return nil, errors.New("tls: malformed ALPN extension")
			}
			for !list.Empty() {
				var proto cryptobyte.String
				if !list.ReadUint8LengthPrefixed(&proto) || proto.Empty() {
					return nil, errors.New("tls: malformed ALPN entry")
				}
				ch.alpns = append(ch.alpns, string(proto))
			}
		case tlsExtPreSharedKey:
			ch.hasPSK = true
		case tlsExtEarlyData:
			if !extData.Empty() {
				return nil, errors.New("tls: non-empty early_data extension in ClientHello")
			}
			ch.hasEarlyData = true
		case tlsExtSupportedVers:
			var list cryptobyte.String
			if !extData.ReadUint8LengthPrefixed(&list) || !extData.Empty() {
				return nil, errors.New("tls: malformed supported_versions extension")
			}
			for !list.Empty() {
				var v uint16
				if !list.ReadUint16(&v) {
					return nil, errors.New("tls: malformed supported_versions entry")
				}
				if v == tls.VersionTLS13 {
					ch.supportsTLS13 = true
				}
			}
		case tlsExtKeyShare:
			var list cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&list) || !extData.Empty() {
				return nil, errors.New("tls: malformed key_share extension")
			}
			for !list.Empty() {
				var g uint16
				var data cryptobyte.String
				if !list.ReadUint16(&g) || !list.ReadUint16LengthPrefixed(&data) {
					return nil, errors.New("tls: malformed key_share entry")
				}
				ch.keyShares = append(ch.keyShares, rawKeyShare{
					group: tls.CurveID(g),
					data:  slices.Clone(data),
				})
			}
		case tlsExtQUICParams:
			ch.hasQUICParams = true
		case tlsExtRenegotiationInf:
			var info cryptobyte.String
			if !extData.ReadUint8LengthPrefixed(&info) || !extData.Empty() {
				return nil, errors.New("tls: malformed renegotiation_info extension")
			}
			ch.hasRenegoInfo = true
			ch.renegoInfo = slices.Clone(info)
		}
	}
	return ch, nil
}

func writePlainRecord(w io.Writer, typ uint8, payload []byte) error {
	rec := make([]byte, tlsRecordHeaderLen+len(payload))
	rec[0] = typ
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[tlsRecordHeaderLen:], payload)
	_, err := w.Write(rec)
	return err
}

func readTLSRecord(r io.Reader) (typ uint8, hdr []byte, payload []byte, err error) {
	hdr = make([]byte, tlsRecordHeaderLen)
	if _, err = io.ReadFull(r, hdr); err != nil {
		return 0, nil, nil, err
	}
	typ = hdr[0]
	length := int(binary.BigEndian.Uint16(hdr[3:5]))
	if length > tlsMaxCiphertextLen {
		return 0, nil, nil, errors.New("tls: record overflow")
	}
	payload = make([]byte, length)
	if _, err = io.ReadFull(r, payload); err != nil {
		return 0, nil, nil, err
	}
	return typ, hdr, payload, nil
}

func sendTLSAlert(w io.Writer, code uint8) {
	_ = writePlainRecord(w, tlsRecAlert, []byte{2, code})
}

func sendEncryptedTLSAlert(w io.Writer, st *tls13TrafficState, code uint8) {
	if st == nil {
		sendTLSAlert(w, code)
		return
	}
	_, _ = w.Write(st.seal(tlsRecAlert, []byte{2, code}))
}

func tlsAlertError(code uint8) error {
	switch code {
	case tlsAlertCloseNotify:
		return io.EOF
	case tlsAlertUnexpectedMessage:
		return errors.New("remote error: tls: unexpected message")
	case tlsAlertRecordOverflow:
		return errors.New("remote error: tls: record overflow")
	case tlsAlertHandshakeFailure:
		return errors.New("remote error: tls: handshake failure")
	case tlsAlertBadCertificate:
		return errors.New("remote error: tls: bad certificate")
	case tlsAlertUnsupportedCert:
		return errors.New("remote error: tls: unsupported certificate")
	case tlsAlertCertificateRevoked:
		return errors.New("remote error: tls: certificate revoked")
	case tlsAlertCertificateExpired:
		return errors.New("remote error: tls: certificate expired")
	case tlsAlertCertificateUnknown:
		return errors.New("remote error: tls: certificate unknown")
	case tlsAlertIllegalParameter:
		return errors.New("remote error: tls: illegal parameter")
	case tlsAlertUnknownCA:
		return errors.New("remote error: tls: unknown certificate authority")
	case tlsAlertAccessDenied:
		return errors.New("remote error: tls: access denied")
	case tlsAlertDecodeError:
		return errors.New("remote error: tls: decode error")
	case tlsAlertDecryptError:
		return errors.New("remote error: tls: decrypt error")
	case tlsAlertProtocolVersion:
		return errors.New("remote error: tls: protocol version not supported")
	case tlsAlertInternalError:
		return errors.New("remote error: tls: internal error")
	case tlsAlertMissingExtension:
		return errors.New("remote error: tls: missing extension")
	case tlsAlertUnsupportedExt:
		return errors.New("remote error: tls: unsupported extension")
	case tlsAlertNoApplicationProto:
		return errors.New("remote error: tls: no application protocol")
	default:
		return fmt.Errorf("remote error: tls: alert(%d)", code)
	}
}

func supportedServerGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
}

func serverKeyExchange(group tls.CurveID, clientShare []byte) (sharedSecret []byte, serverShare []byte, err error) {
	switch group {
	case tls.X25519MLKEM768:
		if len(clientShare) != mlkem.EncapsulationKeySize768+32 {
			return nil, nil, errors.New("tls: invalid X25519MLKEM768 key share length")
		}
		mlkemKey, err := mlkem.NewEncapsulationKey768(clientShare[:mlkem.EncapsulationKeySize768])
		if err != nil {
			return nil, nil, err
		}
		ecdhShared, ecdhPub, err := ecdhServerExchange(ecdh.X25519(), clientShare[mlkem.EncapsulationKeySize768:])
		if err != nil {
			return nil, nil, err
		}
		mlkemShared, mlkemCT := mlkemKey.Encapsulate()
		sharedSecret = append(mlkemShared, ecdhShared...)
		serverShare = append(mlkemCT, ecdhPub...)
		return sharedSecret, serverShare, nil
	case tls.X25519:
		return ecdhServerExchange(ecdh.X25519(), clientShare)
	case tls.CurveP256:
		return ecdhServerExchange(ecdh.P256(), clientShare)
	case tls.CurveP384:
		return ecdhServerExchange(ecdh.P384(), clientShare)
	default:
		return nil, nil, errors.New("tls: unsupported key exchange group")
	}
}

func ecdhServerExchange(curve ecdh.Curve, clientShare []byte) (sharedSecret []byte, serverPub []byte, err error) {
	peerPub, err := curve.NewPublicKey(clientShare)
	if err != nil {
		return nil, nil, err
	}
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, nil, err
	}
	return shared, priv.PublicKey().Bytes(), nil
}
