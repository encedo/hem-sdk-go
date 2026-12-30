package hem

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"reflect"
	"testing"
	"time"
)

// testPKI has the shape of the Encedo chain: an RSA root, a P-256 CA signed
// with RSA (Attestation CA), P-256 CAs signed with ECDSA (Custody CA, and a
// Signer CA on another branch), P-256 devices.
type testPKI struct {
	root, attestation, custody, signer *x509.Certificate
	keys                               map[*x509.Certificate]crypto.Signer
	t                                  *testing.T
	serial                             int64
}

func (p *testPKI) issue(cn string, parent *x509.Certificate, key crypto.Signer, ca bool) *x509.Certificate {
	p.t.Helper()
	p.serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{Country: []string{"UK"}, Organization: []string{"Encedo TEST"}, CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: ca}
	if ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	}
	signer := key
	if parent == nil {
		parent = tmpl
	} else {
		signer = p.keys[parent]
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	if err != nil {
		p.t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		p.t.Fatal(err)
	}
	p.keys[c] = key
	return c
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &testPKI{keys: map[*x509.Certificate]crypto.Signer{}, t: t}
	p.root = p.issue("Encedo TEST Root CA", nil, rsaKey, true)
	p.attestation = p.issue("Encedo TEST Attestation CA", p.root, ecKey(t), true)
	p.custody = p.issue("Encedo TEST Custody CA", p.attestation, ecKey(t), true)
	p.signer = p.issue("Encedo TEST Signer CA", p.root, ecKey(t), true)
	return p
}

func fp(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return hex.EncodeToString(h[:])
}

func pointOf(k *ecdsa.PrivateKey) []byte {
	p, _ := k.PublicKey.ECDH()
	return p.Bytes()
}

func (p *testPKI) opts() DeviceCertOpts {
	toPEM := func(c *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return DeviceCertOpts{
		CAs:            [][]byte{toPEM(p.root), p.attestation.Raw, []byte(base64.StdEncoding.EncodeToString(p.custody.Raw)), toPEM(p.signer)},
		RootSHA256:     fp(p.root),
		DeviceCASHA256: []string{fp(p.custody)},
	}
}

func TestVerifyDeviceCertificate(t *testing.T) {
	p := newTestPKI(t)
	devKey := ecKey(t)
	dev := p.issue("#0123TESTDEVICE", p.custody, devKey, false)
	opts := p.opts()

	r, err := VerifyDeviceCertificate(pointOf(devKey), dev.Raw, opts)
	want := []string{"#0123TESTDEVICE", "Encedo TEST Custody CA", "Encedo TEST Attestation CA", "Encedo TEST Root CA"}
	if err != nil || !r.OK || !reflect.DeepEqual(r.Chain, want) {
		t.Fatalf("device: %v, %+v", err, r)
	}
	// The certificate as PEM and as base64 DER.
	if r, _ := VerifyDeviceCertificate(pointOf(devKey), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: dev.Raw}), opts); !r.OK {
		t.Error("PEM refused")
	}
	if r, _ := VerifyDeviceCertificate(pointOf(devKey), []byte(base64.StdEncoding.EncodeToString(dev.Raw)), opts); !r.OK {
		t.Error("base64 DER refused")
	}

	reason := func(name, want string, point, crt []byte, o DeviceCertOpts) {
		t.Helper()
		r, err := VerifyDeviceCertificate(point, crt, o)
		var he *HemError
		if r.OK || r.Reason != want || !errors.As(err, &he) || he.Code != "device_invalid" {
			t.Errorf("%s: %+v, %v; want %s", name, r, err, want)
		}
	}
	reason("garbage", "certificate", pointOf(devKey), []byte("not a certificate"), opts)
	reason("another device key", "key", pointOf(ecKey(t)), dev.Raw, opts)
	noCustody := opts
	noCustody.CAs = [][]byte{p.root.Raw, p.attestation.Raw}
	reason("no issuer", "issuer", pointOf(devKey), dev.Raw, noCustody)
	tampered := append([]byte(nil), dev.Raw...)
	tampered[len(tampered)-5] ^= 1 // in the signature
	reason("tampered", "signature", pointOf(devKey), tampered, opts)
	// A certificate of the Signer CA branch: the same root, not a device.
	fwKey := ecKey(t)
	reason("signer branch", "not_device", pointOf(fwKey), p.issue("release key", p.signer, fwKey, false).Raw, opts)
	// Another root.
	otherRoot := opts
	otherRoot.RootSHA256 = EncedoRootSHA256
	reason("other root", "root", pointOf(devKey), dev.Raw, otherRoot)
	// A self-signed device: its issuer (itself) is not among the CAs.
	self := p.issue("#0123TESTDEVICE", nil, devKey, false)
	reason("self-signed", "issuer", pointOf(devKey), self.Raw, opts)
	// Not a P-256 key.
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	reason("P-384 device", "key", pointOf(k384), p.issue("p384", p.custody, k384, false).Raw, opts)
}

// The real Encedo CA certificates (pki.encedo.com) parse, carry the pinned
// fingerprints, and chain: Custody CA -> Attestation CA (ECDSA over an EC key)
// -> Root CA (RSA over an EC key) -> Root CA (self-signed RSA).
func TestEncedoPKIChains(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile("testdata/encedo-pki/" + name + ".pem")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	certs := map[string]*rawCert{}
	for _, n := range []string{"root-ca", "attestation-ca", "custody-ca", "epa-custody-ca", "signer-ca"} {
		c, err := parseRawCert(certDER(read(n)))
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		certs[n] = c
	}
	if certs["root-ca"].sha256() != EncedoRootSHA256 {
		t.Errorf("root fingerprint %s", certs["root-ca"].sha256())
	}
	if certs["custody-ca"].sha256() != EncedoDeviceCASHA256[0] || certs["epa-custody-ca"].sha256() != EncedoDeviceCASHA256[1] {
		t.Error("device CA fingerprints differ from EncedoDeviceCASHA256")
	}
	for child, parent := range map[string]string{"custody-ca": "attestation-ca", "epa-custody-ca": "attestation-ca", "attestation-ca": "root-ca", "signer-ca": "root-ca", "root-ca": "root-ca"} {
		if !certs[child].signedBy(certs[parent]) {
			t.Errorf("%s is not signed by %s", child, parent)
		}
	}
	if certs["custody-ca"].signedBy(certs["root-ca"]) {
		t.Error("custody-ca verified against the wrong key")
	}

	// The whole walk over the real certificates: the Custody CA standing in for a
	// device (its own key as the point), the Attestation CA allowed as its issuer.
	var cas [][]byte
	for _, n := range []string{"root-ca", "attestation-ca", "epa-custody-ca", "signer-ca"} {
		cas = append(cas, read(n))
	}
	custody, _ := x509.ParseCertificate(certs["custody-ca"].raw)
	point, _ := custody.PublicKey.(*ecdsa.PublicKey).ECDH()
	r, err := VerifyDeviceCertificate(point.Bytes(), read("custody-ca"), DeviceCertOpts{CAs: cas, DeviceCASHA256: []string{certs["attestation-ca"].sha256()}})
	want := []string{"Encedo Custody CA", "Encedo Attestation CA", "Encedo Root CA"}
	if err != nil || !reflect.DeepEqual(r.Chain, want) {
		t.Errorf("real chain: %v, %+v", err, r)
	}
	// With the pinned device CAs the Attestation CA is not one.
	if r, _ := VerifyDeviceCertificate(point.Bytes(), read("custody-ca"), DeviceCertOpts{CAs: cas}); r.Reason != "not_device" {
		t.Errorf("pinned device CAs: %+v", r)
	}
}
