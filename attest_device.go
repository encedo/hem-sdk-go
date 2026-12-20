package hem

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// -- Attestation level 1_ext: the device certificate ---------------------------

// EncedoRootSHA256 is the SHA-256 of the DER of the Encedo Root CA
// (pki.encedo.com), the anchor of VerifyDeviceCertificate.
const EncedoRootSHA256 = "b28f4ee4cf26028260cf4f0db18bd2fb7234d172925797dca7f81e53a2816e9c"

// EncedoDeviceCASHA256 are the SHA-256 of the DER of the CAs that issue device
// certificates (pki.encedo.com): Encedo Custody CA (HEM PPA) and Encedo EPA
// Custody CA (HEM EPA). The root has another branch, the Encedo Signer CA
// (firmware release keys); a certificate from it chains to the same root but
// is not a device.
var EncedoDeviceCASHA256 = []string{
	"1f1751e757c04ed3e8a897f8793bef6ae41e707c5e0d5545df9ecd9c1dec5c67", // Encedo Custody CA
	"fa6b1688b86e6e6e3bdff8efec29de3d77eb8bdd11237c723f16e1ad85f5591e", // Encedo EPA Custody CA
}

// DeviceCertOpts tunes VerifyDeviceCertificate.
type DeviceCertOpts struct {
	// CAs are the CA certificates to build the chain from (DER, PEM or base64
	// DER): AttestService.PKI gives them, AttestService.VerifyDevice fetches
	// them itself. Trust comes from the pinned fingerprints, not from these.
	CAs [][]byte
	// RootSHA256 is the hex SHA-256 of the root; "" is EncedoRootSHA256.
	RootSHA256 string
	// DeviceCASHA256 are the CAs allowed to issue the device certificate;
	// nil is EncedoDeviceCASHA256.
	DeviceCASHA256 []string
}

// DeviceCertResult is what VerifyDeviceCertificate found.
type DeviceCertResult struct {
	OK bool
	// Chain: the common names from the device up to where the check ended.
	Chain []string
	// Reason when not OK: "certificate" (not a certificate), "key" (its key is
	// not the device key of the token), "issuer" (no issuer among the CAs),
	// "signature", "not_device" (not issued by a device CA), "root" (ends at a
	// root that is not the pinned one).
	Reason string
}

// VerifyDeviceCertificate checks, as the JS SDK's verifyDevice, that the
// device certificate crt (DeviceAttestation.Crt: DER, PEM or base64 DER)
// carries the device key point (AttestResult.Point, 04||X||Y), is issued by a
// device CA (its SHA-256 pinned) and chains to the Encedo Root CA (its SHA-256
// pinned), each signature checked (ECDSA P-256/384/521 or RSA PKCS#1 v1.5,
// SHA-256/384/512).
//
// Certificate dates and revocation are not checked: a HEM cannot renew its
// own certificate, and the revocation lists are attest.encedo.com's work
// (AttestService.Validate). An EPA's HEM certificate is issued by its module
// (the board certificate, not a CA - the X.509 path is broken on purpose) and
// gives "issuer" here; attest.encedo.com checks that path.
//
// The error is nil exactly when the result is OK.
func VerifyDeviceCertificate(point, crt []byte, opts DeviceCertOpts) (DeviceCertResult, error) {
	r := verifyDeviceCert(point, crt, opts)
	if r.OK {
		return r, nil
	}
	return r, &HemError{Message: fmt.Sprintf("device certificate: %s (chain %s)", r.Reason, strings.Join(r.Chain, " <- ")), Code: "device_invalid"}
}

func verifyDeviceCert(point, crt []byte, opts DeviceCertOpts) DeviceCertResult {
	rootFP := strings.ToLower(opts.RootSHA256)
	if rootFP == "" {
		rootFP = EncedoRootSHA256
	}
	deviceCAs := opts.DeviceCASHA256
	if deviceCAs == nil {
		deviceCAs = EncedoDeviceCASHA256
	}
	cert, err := parseRawCert(certDER(crt))
	if err != nil {
		return DeviceCertResult{Reason: "certificate"}
	}
	chain := []string{cert.commonName()}
	key, ok := cert.publicKey().(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return DeviceCertResult{Chain: chain, Reason: "key"}
	}
	if k, err := key.ECDH(); err != nil || !bytes.Equal(k.Bytes(), point) {
		return DeviceCertResult{Chain: chain, Reason: "key"}
	}

	var pool []*rawCert
	for _, c := range opts.CAs {
		if p, err := parseRawCert(certDER(c)); err == nil {
			pool = append(pool, p)
		}
	}
	for depth := 0; depth < 6; depth++ {
		var parent *rawCert
		for _, p := range pool {
			if bytes.Equal(p.subject, cert.issuer) {
				parent = p
				break
			}
		}
		if parent == nil {
			return DeviceCertResult{Chain: chain, Reason: "issuer"}
		}
		if !cert.signedBy(parent) {
			return DeviceCertResult{Chain: chain, Reason: "signature"}
		}
		// The device certificate itself must come from a device CA, not from another branch of the root.
		if depth == 0 && !containsFold(deviceCAs, parent.sha256()) {
			return DeviceCertResult{Chain: chain, Reason: "not_device"}
		}
		if parent == cert {
			// Self-signed: the end of the chain, and it must be the pinned root.
			if parent.sha256() == rootFP {
				return DeviceCertResult{OK: true, Chain: chain}
			}
			return DeviceCertResult{Chain: chain, Reason: "root"}
		}
		chain = append(chain, parent.commonName())
		cert = parent
	}
	return DeviceCertResult{Chain: chain, Reason: "issuer"}
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// certDER is a certificate given as DER, PEM or base64 DER, as DER.
func certDER(c []byte) []byte {
	t := bytes.TrimSpace(c)
	if b, _ := pem.Decode(t); b != nil && b.Type == "CERTIFICATE" {
		return b.Bytes
	}
	if len(t) > 0 && t[0] == 0x30 {
		return t
	}
	if d, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(t)), "")); err == nil {
		return d
	}
	return t
}

// rawCert is as much of a certificate as the chain check needs, read with a
// lenient DER reader (as the JS SDK does) rather than crypto/x509, which
// refuses certificates a device may carry (e.g. a negative serial).
type rawCert struct {
	raw, tbs        []byte
	sigAlg          asn1.ObjectIdentifier
	sig             []byte
	issuer, subject []byte // DER Names
	spki            []byte
}

func parseRawCert(der []byte) (*rawCert, error) {
	bad := fmt.Errorf("not a DER certificate")
	in := cryptobyte.String(der)
	var cert, tbsFull, sigAlg cryptobyte.String
	c := &rawCert{raw: der}
	var sig asn1.BitString
	if !in.ReadASN1(&cert, cbasn1.SEQUENCE) || !in.Empty() ||
		!cert.ReadASN1Element(&tbsFull, cbasn1.SEQUENCE) ||
		!cert.ReadASN1(&sigAlg, cbasn1.SEQUENCE) || !sigAlg.ReadASN1ObjectIdentifier(&c.sigAlg) ||
		!cert.ReadASN1BitString(&sig) {
		return nil, bad
	}
	c.tbs, c.sig = tbsFull, sig.RightAlign()
	var tbs, issuer, subject, spki cryptobyte.String
	if !tbsFull.ReadASN1(&tbs, cbasn1.SEQUENCE) ||
		!tbs.SkipOptionalASN1(cbasn1.Tag(0).Constructed().ContextSpecific()) || // version
		!tbs.SkipASN1(cbasn1.INTEGER) || // serial
		!tbs.SkipASN1(cbasn1.SEQUENCE) || // signature algorithm
		!tbs.ReadASN1Element(&issuer, cbasn1.SEQUENCE) ||
		!tbs.SkipASN1(cbasn1.SEQUENCE) || // validity
		!tbs.ReadASN1Element(&subject, cbasn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&spki, cbasn1.SEQUENCE) {
		return nil, bad
	}
	c.issuer, c.subject, c.spki = issuer, subject, spki
	return c, nil
}

func (c *rawCert) sha256() string {
	h := sha256.Sum256(c.raw)
	return hex.EncodeToString(h[:])
}

func (c *rawCert) publicKey() crypto.PublicKey {
	k, err := x509.ParsePKIXPublicKey(c.spki)
	if err != nil {
		return nil
	}
	return k
}

// commonName is the CN of the subject, for showing a chain.
func (c *rawCert) commonName() string {
	var rdn pkix.RDNSequence
	if rest, err := asn1.Unmarshal(c.subject, &rdn); err != nil || len(rest) > 0 {
		return ""
	}
	var name pkix.Name
	name.FillFromRDNSequence(&rdn)
	return name.CommonName
}

var certSigAlgs = map[string]struct {
	ecdsa bool
	hash  crypto.Hash
}{
	"1.2.840.10045.4.3.2":   {true, crypto.SHA256},
	"1.2.840.10045.4.3.3":   {true, crypto.SHA384},
	"1.2.840.10045.4.3.4":   {true, crypto.SHA512},
	"1.2.840.113549.1.1.11": {false, crypto.SHA256},
	"1.2.840.113549.1.1.12": {false, crypto.SHA384},
	"1.2.840.113549.1.1.13": {false, crypto.SHA512},
}

// signedBy: did parent's key sign c? ECDSA (P-256/384/521) or RSA PKCS#1 v1.5.
func (c *rawCert) signedBy(parent *rawCert) bool {
	alg, ok := certSigAlgs[c.sigAlg.String()]
	if !ok {
		return false
	}
	h := alg.hash.New()
	h.Write(c.tbs)
	digest := h.Sum(nil)
	switch k := parent.publicKey().(type) {
	case *ecdsa.PublicKey:
		return alg.ecdsa && ecdsa.VerifyASN1(k, digest, c.sig)
	case *rsa.PublicKey:
		return !alg.ecdsa && rsa.VerifyPKCS1v15(k, alg.hash, digest, c.sig) == nil
	}
	return false
}
