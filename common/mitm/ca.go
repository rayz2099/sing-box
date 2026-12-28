package mitm

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/ntp"
)

const (
	maxLeafCacheEntries  = 512
	leafRenewalMargin    = 24 * time.Hour
	defaultLeafLifetime  = 30 * 24 * time.Hour
	defaultAuthorityDays = 365 * 10
)

type cachedLeaf struct {
	cert     *tls.Certificate
	notAfter time.Time
}

// authority 只为 Client Leg 签 leaf. 和 outbound CertificateStore 不是同一份信任锚.
type authority struct {
	options   option.MITMOptions
	timeFunc  func() time.Time
	access    sync.Mutex
	cert      *x509.Certificate
	key       crypto.Signer
	certPEM   []byte
	leafCache map[string]cachedLeaf
	leafOrder []string
}

func newAuthority(ctx context.Context, options option.MITMOptions) (*authority, error) {
	timeFunc := ntp.TimeFuncFromContext(ctx)
	if timeFunc == nil {
		timeFunc = time.Now
	}
	return &authority{
		options:   options,
		timeFunc:  timeFunc,
		leafCache: make(map[string]cachedLeaf),
	}, nil
}

func (a *authority) ensure() error {
	a.access.Lock()
	defer a.access.Unlock()
	if a.cert != nil && a.key != nil {
		return nil
	}
	certPEM, keyPEM, err := a.loadOrCreate()
	if err != nil {
		return err
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return E.Cause(err, "parse mitm ca")
	}
	if tlsCert.Leaf == nil {
		tlsCert.Leaf, err = x509.ParseCertificate(tlsCert.Certificate[0])
		if err != nil {
			return E.Cause(err, "parse mitm ca leaf")
		}
	}
	signer, ok := tlsCert.PrivateKey.(crypto.Signer)
	if !ok {
		return E.New("mitm ca key must implement crypto.Signer")
	}
	a.cert = tlsCert.Leaf
	a.key = signer
	a.certPEM = certPEM
	return nil
}

func (a *authority) certificatePEM() []byte {
	a.access.Lock()
	defer a.access.Unlock()
	return append([]byte{}, a.certPEM...)
}

func (a *authority) leafFor(serverName string) (*tls.Certificate, error) {
	if err := a.ensure(); err != nil {
		return nil, err
	}
	if serverName == "" {
		return nil, E.New("mitm leaf requires server name")
	}
	now := a.timeFunc()
	a.access.Lock()
	if entry, loaded := a.leafCache[serverName]; loaded {
		if !now.Add(leafRenewalMargin).After(entry.notAfter) {
			a.access.Unlock()
			return entry.cert, nil
		}
		delete(a.leafCache, serverName)
		a.removeOrderLocked(serverName)
	}
	parent := a.cert
	parentKey := a.key
	a.access.Unlock()

	leaf, notAfter, err := signLeaf(parent, parentKey, a.timeFunc, serverName)
	if err != nil {
		return nil, err
	}

	a.access.Lock()
	defer a.access.Unlock()
	a.evictExpiredLocked(now)
	if _, exists := a.leafCache[serverName]; !exists {
		for len(a.leafCache) >= maxLeafCacheEntries && len(a.leafOrder) > 0 {
			oldest := a.leafOrder[0]
			a.leafOrder = a.leafOrder[1:]
			delete(a.leafCache, oldest)
		}
		a.leafOrder = append(a.leafOrder, serverName)
	}
	a.leafCache[serverName] = cachedLeaf{
		cert:     leaf,
		notAfter: notAfter,
	}
	return leaf, nil
}

func (a *authority) evictExpiredLocked(now time.Time) {
	if len(a.leafOrder) == 0 {
		return
	}
	kept := a.leafOrder[:0]
	for _, key := range a.leafOrder {
		entry, ok := a.leafCache[key]
		if !ok {
			continue
		}
		if now.Add(leafRenewalMargin).After(entry.notAfter) {
			delete(a.leafCache, key)
			continue
		}
		kept = append(kept, key)
	}
	a.leafOrder = kept
}

func (a *authority) removeOrderLocked(target string) {
	for i, key := range a.leafOrder {
		if key == target {
			a.leafOrder = append(a.leafOrder[:i], a.leafOrder[i+1:]...)
			return
		}
	}
}

func (a *authority) loadOrCreate() (certPEM []byte, keyPEM []byte, err error) {
	if a.options.Certificate != "" {
		certPEM = []byte(a.options.Certificate)
	} else if a.options.CertificatePath != "" {
		certPEM, err = os.ReadFile(a.options.CertificatePath)
		if err != nil && !a.options.AutoGenerate {
			return nil, nil, E.Cause(err, "read mitm certificate")
		}
		if err != nil {
			certPEM = nil
			err = nil
		}
	}
	if a.options.Key != "" {
		keyPEM = []byte(a.options.Key)
	} else if a.options.KeyPath != "" {
		keyPEM, err = os.ReadFile(a.options.KeyPath)
		if err != nil && !a.options.AutoGenerate {
			return nil, nil, E.Cause(err, "read mitm key")
		}
		if err != nil {
			keyPEM = nil
			err = nil
		}
	}
	if len(certPEM) > 0 && len(keyPEM) > 0 {
		return certPEM, keyPEM, nil
	}
	if !a.options.AutoGenerate {
		return nil, nil, E.New("missing mitm ca, enable auto_generate or provide certificate/key")
	}
	certPEM, keyPEM, err = generateCA(a.timeFunc)
	if err != nil {
		return nil, nil, err
	}
	if a.options.CertificatePath != "" {
		if err = os.MkdirAll(filepath.Dir(a.options.CertificatePath), 0o755); err != nil {
			return nil, nil, E.Cause(err, "mkdir mitm certificate dir")
		}
		if err = os.WriteFile(a.options.CertificatePath, certPEM, 0o644); err != nil {
			return nil, nil, E.Cause(err, "write mitm certificate")
		}
	}
	if a.options.KeyPath != "" {
		if err = os.MkdirAll(filepath.Dir(a.options.KeyPath), 0o755); err != nil {
			return nil, nil, E.Cause(err, "mkdir mitm key dir")
		}
		if err = os.WriteFile(a.options.KeyPath, keyPEM, 0o600); err != nil {
			return nil, nil, E.Cause(err, "write mitm key")
		}
	}
	return certPEM, keyPEM, nil
}

func subjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum(spki)
	return sum[:], nil
}

func generateCA(timeFunc func() time.Time) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	now := timeFunc()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Kite Capture CA"},
		SubjectKeyId:          ski,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour * 24 * defaultAuthorityDays),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		nil
}

// signLeaf 用 Capture CA 签 Client Leg 的 SNI 叶子.
// parentKey 走 crypto.Signer, 这样系统已信任的 RSA CA 和自签 ECDSA CA 都能签发, 客户端不用再装一份新根.
func signLeaf(
	parent *x509.Certificate,
	parentKey crypto.Signer,
	timeFunc func() time.Time,
	serverName string,
) (*tls.Certificate, time.Time, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, time.Time{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, time.Time{}, err
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, time.Time{}, err
	}
	now := timeFunc()
	notAfter := now.Add(defaultLeafLifetime)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: serverName},
		SubjectKeyId:          ski,
		AuthorityKeyId:        parent.SubjectKeyId,
		DNSNames:              []string{serverName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		return nil, time.Time{}, err
	}
	// 为什么: 预解析 Leaf 避免 crypto/tls 在每次客户端 TLS 握手时重复解析证书 DER。
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, time.Time{}, err
	}
	return &tls.Certificate{
		Certificate: [][]byte{der, parent.Raw},
		PrivateKey:  key,
		Leaf:        leaf,
	}, notAfter, nil
}
