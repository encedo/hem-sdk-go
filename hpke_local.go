package hem

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
)

// -- Local HPKE (RFC 9180), Base mode -----------------------------------------
//
// The verifier side of the attestation PoP "hpke" (PrepareAttestation): the
// verifier is an HPKE sender with an export-only context (AEAD 0xFFFF). This
// is not the HEM HPKE API (hpke.go): nothing here talks to a device.
//
// KEMs: DHKEM(P-256 / P-384 / P-521, X25519) over crypto/ecdh, ML-KEM-768 /
// ML-KEM-1024 over crypto/mlkem (draft-ietf-hpke-pq: the shared secret is the
// ML-KEM shared secret, enc the ML-KEM ciphertext). X448 and ML-KEM-512 have
// no implementation in the Go standard library and are not offered.
// KDFs: HKDF-SHA256 / SHA384 / SHA512. AEADs: only their sizes (Nk, Nn), so
// the key schedule gives key and base_nonce; sealing is not implemented.
//
// Go 1.26 has crypto/hpke. It is not used: it would raise the go directive to
// 1.26 and adds no KEM the PoP needs (no X448, no ML-KEM-512 either). The
// tests cross-check this code against it when built with go1.26.
//
// Keys are in the RFC serialized form: pk NIST 04||X||Y, X25519 raw, ML-KEM
// encapsulation key; sk NIST big-endian scalar, X25519 raw, ML-KEM 64 B seed d||z.

const (
	hpkeKEMP256      uint16 = 0x0010
	hpkeKEMP384      uint16 = 0x0011
	hpkeKEMP521      uint16 = 0x0012
	hpkeKEMX25519    uint16 = 0x0020
	hpkeKEMX448      uint16 = 0x0021
	hpkeKEMMLKEM512  uint16 = 0x0040
	hpkeKEMMLKEM768  uint16 = 0x0041
	hpkeKEMMLKEM1024 uint16 = 0x0042

	hpkeKDFSHA256 uint16 = 0x0001
	hpkeKDFSHA384 uint16 = 0x0002
	hpkeKDFSHA512 uint16 = 0x0003

	hpkeAEADExportOnly uint16 = 0xFFFF
)

// hpkeKEM is one KEM: a DHKEM over an ecdh curve or ML-KEM.
type hpkeKEM struct {
	id      uint16
	curve   ecdh.Curve       // DHKEM; nil for ML-KEM
	hash    func() hash.Hash // the DHKEM's own KDF
	mlkem   int              // 768 / 1024; 0 for a DHKEM
	nSecret int
	nEnc    int
	nPk     int
	nSk     int
	bitmask byte // DeriveKeyPair of a NIST curve: mask of the first candidate byte
}

func hpkeKEMByID(id uint16) (*hpkeKEM, error) {
	switch id {
	case hpkeKEMP256:
		return &hpkeKEM{id: id, curve: ecdh.P256(), hash: sha256.New, nSecret: 32, nEnc: 65, nPk: 65, nSk: 32, bitmask: 0xff}, nil
	case hpkeKEMP384:
		return &hpkeKEM{id: id, curve: ecdh.P384(), hash: sha512.New384, nSecret: 48, nEnc: 97, nPk: 97, nSk: 48, bitmask: 0xff}, nil
	case hpkeKEMP521:
		return &hpkeKEM{id: id, curve: ecdh.P521(), hash: sha512.New, nSecret: 64, nEnc: 133, nPk: 133, nSk: 66, bitmask: 0x01}, nil
	case hpkeKEMX25519:
		return &hpkeKEM{id: id, curve: ecdh.X25519(), hash: sha256.New, nSecret: 32, nEnc: 32, nPk: 32, nSk: 32}, nil
	case hpkeKEMMLKEM768:
		return &hpkeKEM{id: id, mlkem: 768, nSecret: 32, nEnc: mlkem.CiphertextSize768, nPk: mlkem.EncapsulationKeySize768, nSk: mlkem.SeedSize}, nil
	case hpkeKEMMLKEM1024:
		return &hpkeKEM{id: id, mlkem: 1024, nSecret: 32, nEnc: mlkem.CiphertextSize1024, nPk: mlkem.EncapsulationKeySize1024, nSk: mlkem.SeedSize}, nil
	case hpkeKEMX448, hpkeKEMMLKEM512:
		return nil, fmt.Errorf("HPKE KEM 0x%04x: not available in the Go standard library", id)
	}
	return nil, fmt.Errorf("HPKE KEM 0x%04x: unknown", id)
}

func hpkeKDFByID(id uint16) (func() hash.Hash, int, error) {
	switch id {
	case hpkeKDFSHA256:
		return sha256.New, 32, nil
	case hpkeKDFSHA384:
		return sha512.New384, 48, nil
	case hpkeKDFSHA512:
		return sha512.New, 64, nil
	}
	return nil, 0, fmt.Errorf("HPKE KDF 0x%04x: unknown", id)
}

// hpkeAEADSizes is Nk, Nn of an AEAD (0, 0 for export only).
func hpkeAEADSizes(id uint16) (int, int, error) {
	switch id {
	case 0x0001:
		return 16, 12, nil
	case 0x0002, 0x0003:
		return 32, 12, nil
	case hpkeAEADExportOnly:
		return 0, 0, nil
	}
	return 0, 0, fmt.Errorf("HPKE AEAD 0x%04x: unknown", id)
}

func i2osp2(n int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(n)) }

func concatBytes(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// hkdfExpand is HKDF-Expand (RFC 5869) with binary info.
func hkdfExpand(h func() hash.Hash, prk, info []byte, length int) []byte {
	mac := hmac.New(h, prk)
	var out, t []byte
	for i := byte(1); len(out) < length; i++ {
		mac.Reset()
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{i})
		t = mac.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

// LabeledExtract(salt, label, ikm) = HKDF-Extract(salt, "HPKE-v1" || suite_id || label || ikm)
func hpkeLabeledExtract(h func() hash.Hash, suiteID, salt []byte, label string, ikm []byte) []byte {
	mac := hmac.New(h, salt)
	mac.Write([]byte("HPKE-v1"))
	mac.Write(suiteID)
	mac.Write([]byte(label))
	mac.Write(ikm)
	return mac.Sum(nil)
}

// LabeledExpand(prk, label, info, L) = HKDF-Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info, L)
func hpkeLabeledExpand(h func() hash.Hash, suiteID, prk []byte, label string, info []byte, length int) []byte {
	return hkdfExpand(h, prk, concatBytes(i2osp2(length), []byte("HPKE-v1"), suiteID, []byte(label), info), length)
}

func (k *hpkeKEM) suiteID() []byte { return append([]byte("KEM"), i2osp2(int(k.id))...) }

// extractAndExpand is the DHKEM shared secret of dh and kem_context.
func (k *hpkeKEM) extractAndExpand(dh, kemContext []byte) []byte {
	prk := hpkeLabeledExtract(k.hash, k.suiteID(), nil, "eae_prk", dh)
	return hpkeLabeledExpand(k.hash, k.suiteID(), prk, "shared_secret", kemContext, k.nSecret)
}

// deriveKeyPair is DeriveKeyPair(ikm): RFC 9180 7.1.3 for a DHKEM,
// SHAKE256.LabeledDerive of draft-ietf-hpke-pq for ML-KEM.
func (k *hpkeKEM) deriveKeyPair(ikm []byte) (sk, pk []byte, err error) {
	if k.mlkem != 0 {
		label := "DeriveKeyPair"
		sk = sha3.SumSHAKE256(concatBytes(ikm, []byte("HPKE-v1"), k.suiteID(), i2osp2(len(label)), []byte(label), i2osp2(k.nSk)), k.nSk)
		pk, err = k.publicKey(sk)
		return sk, pk, err
	}
	prk := hpkeLabeledExtract(k.hash, k.suiteID(), nil, "dkp_prk", ikm)
	if k.curve == ecdh.X25519() {
		sk = hpkeLabeledExpand(k.hash, k.suiteID(), prk, "sk", nil, k.nSk)
		pk, err = k.publicKey(sk)
		return sk, pk, err
	}
	for counter := 0; counter < 256; counter++ {
		b := hpkeLabeledExpand(k.hash, k.suiteID(), prk, "candidate", []byte{byte(counter)}, k.nSk)
		b[0] &= k.bitmask
		if priv, err := k.curve.NewPrivateKey(b); err == nil { // 0 < sk < order
			return b, priv.PublicKey().Bytes(), nil
		}
	}
	return nil, nil, fmt.Errorf("HPKE KEM 0x%04x: DeriveKeyPair found no key", k.id)
}

// publicKey is the serialized public key of a serialized private key.
func (k *hpkeKEM) publicKey(sk []byte) ([]byte, error) {
	switch k.mlkem {
	case 768:
		dk, err := mlkem.NewDecapsulationKey768(sk)
		if err != nil {
			return nil, err
		}
		return dk.EncapsulationKey().Bytes(), nil
	case 1024:
		dk, err := mlkem.NewDecapsulationKey1024(sk)
		if err != nil {
			return nil, err
		}
		return dk.EncapsulationKey().Bytes(), nil
	}
	priv, err := k.curve.NewPrivateKey(sk)
	if err != nil {
		return nil, err
	}
	return priv.PublicKey().Bytes(), nil
}

// encap is Encap(pkR) -> (shared_secret, enc). skE fixes the ephemeral key of
// a DHKEM (tests only); nil draws a fresh one. ML-KEM is always randomized.
func (k *hpkeKEM) encap(pkR, skE []byte) (ss, enc []byte, err error) {
	if len(pkR) != k.nPk {
		return nil, nil, fmt.Errorf("HPKE KEM 0x%04x: public key is %d bytes, want %d", k.id, len(pkR), k.nPk)
	}
	switch k.mlkem {
	case 768:
		ek, err := mlkem.NewEncapsulationKey768(pkR)
		if err != nil {
			return nil, nil, err
		}
		ss, enc = ek.Encapsulate()
		return ss, enc, nil
	case 1024:
		ek, err := mlkem.NewEncapsulationKey1024(pkR)
		if err != nil {
			return nil, nil, err
		}
		ss, enc = ek.Encapsulate()
		return ss, enc, nil
	}
	pub, err := k.curve.NewPublicKey(pkR)
	if err != nil {
		return nil, nil, err
	}
	var eph *ecdh.PrivateKey
	if skE != nil {
		eph, err = k.curve.NewPrivateKey(skE)
	} else {
		eph, err = k.curve.GenerateKey(rand.Reader)
	}
	if err != nil {
		return nil, nil, err
	}
	dh, err := eph.ECDH(pub) // X25519: an all-zero result is an error
	if err != nil {
		return nil, nil, err
	}
	enc = eph.PublicKey().Bytes()
	return k.extractAndExpand(dh, concatBytes(enc, pkR)), enc, nil
}

// decap is Decap(enc, skR) -> shared_secret.
func (k *hpkeKEM) decap(enc, skR []byte) ([]byte, error) {
	if len(enc) != k.nEnc {
		return nil, fmt.Errorf("HPKE KEM 0x%04x: enc is %d bytes, want %d", k.id, len(enc), k.nEnc)
	}
	switch k.mlkem {
	case 768:
		dk, err := mlkem.NewDecapsulationKey768(skR)
		if err != nil {
			return nil, err
		}
		return dk.Decapsulate(enc)
	case 1024:
		dk, err := mlkem.NewDecapsulationKey1024(skR)
		if err != nil {
			return nil, err
		}
		return dk.Decapsulate(enc)
	}
	priv, err := k.curve.NewPrivateKey(skR)
	if err != nil {
		return nil, err
	}
	pubE, err := k.curve.NewPublicKey(enc)
	if err != nil {
		return nil, err
	}
	dh, err := priv.ECDH(pubE)
	if err != nil {
		return nil, err
	}
	return k.extractAndExpand(dh, concatBytes(enc, priv.PublicKey().Bytes())), nil
}

// hpkeContext is the outcome of the key schedule (mode_base: psk = psk_id = "").
type hpkeContext struct {
	kdf                func() hash.Hash
	nh                 int
	suiteID            []byte
	sharedSecret       []byte
	keyScheduleContext []byte
	secret             []byte
	key, baseNonce     []byte // empty for export only
	exporterSecret     []byte
}

func hpkeKeySchedule(kemID, kdfID, aeadID uint16, sharedSecret, info []byte) (*hpkeContext, error) {
	h, nh, err := hpkeKDFByID(kdfID)
	if err != nil {
		return nil, err
	}
	nk, nn, err := hpkeAEADSizes(aeadID)
	if err != nil {
		return nil, err
	}
	sid := concatBytes([]byte("HPKE"), i2osp2(int(kemID)), i2osp2(int(kdfID)), i2osp2(int(aeadID)))
	ksc := concatBytes([]byte{0x00},
		hpkeLabeledExtract(h, sid, nil, "psk_id_hash", nil),
		hpkeLabeledExtract(h, sid, nil, "info_hash", info))
	secret := hpkeLabeledExtract(h, sid, sharedSecret, "secret", nil)
	c := &hpkeContext{kdf: h, nh: nh, suiteID: sid, sharedSecret: sharedSecret, keyScheduleContext: ksc, secret: secret,
		exporterSecret: hpkeLabeledExpand(h, sid, secret, "exp", ksc, nh)}
	if nk > 0 {
		c.key = hpkeLabeledExpand(h, sid, secret, "key", ksc, nk)
		c.baseNonce = hpkeLabeledExpand(h, sid, secret, "base_nonce", ksc, nn)
	}
	return c, nil
}

// hpkeSetupBaseS is SetupBaseS(pkR, info) -> (enc, context). skE: see encap.
func hpkeSetupBaseS(kemID, kdfID, aeadID uint16, pkR, info, skE []byte) ([]byte, *hpkeContext, error) {
	k, err := hpkeKEMByID(kemID)
	if err != nil {
		return nil, nil, err
	}
	if _, _, err := hpkeKDFByID(kdfID); err != nil {
		return nil, nil, err
	}
	ss, enc, err := k.encap(pkR, skE)
	if err != nil {
		return nil, nil, err
	}
	c, err := hpkeKeySchedule(kemID, kdfID, aeadID, ss, info)
	return enc, c, err
}

// hpkeSetupBaseR is SetupBaseR(enc, skR, info) -> context.
func hpkeSetupBaseR(kemID, kdfID, aeadID uint16, skR, enc, info []byte) (*hpkeContext, error) {
	k, err := hpkeKEMByID(kemID)
	if err != nil {
		return nil, err
	}
	if _, _, err := hpkeKDFByID(kdfID); err != nil {
		return nil, err
	}
	ss, err := k.decap(enc, skR)
	if err != nil {
		return nil, err
	}
	return hpkeKeySchedule(kemID, kdfID, aeadID, ss, info)
}

// export is Context.Export(exporter_context, L).
func (c *hpkeContext) export(exporterContext []byte, length int) ([]byte, error) {
	if length < 1 || length > 255*c.nh {
		return nil, fmt.Errorf("HPKE export: length %d out of range", length)
	}
	return hpkeLabeledExpand(c.kdf, c.suiteID, c.exporterSecret, "sec", exporterContext, length), nil
}
