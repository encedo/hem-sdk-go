package hem

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// The official vectors, as hem-api-tester checks its PHP HPKE with them
// (tools/hpke_selftest.php, libs/hpke_vectors.json - copied to testdata/):
// RFC 9180 Appendix A (mode 0) and draft-ietf-hpke-pq-05 Appendix A.

type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := hex.DecodeString(s)
	*h = v
	return err
}

type hpkeVector struct {
	KEM                uint16   `json:"kem_id"`
	KDF                uint16   `json:"kdf_id"`
	AEAD               uint16   `json:"aead_id"`
	Info               hexBytes `json:"info"`
	IkmR               hexBytes `json:"ikmR"`
	IkmE               hexBytes `json:"ikmE"`
	SkRm               hexBytes `json:"skRm"`
	SkEm               hexBytes `json:"skEm"`
	PkRm               hexBytes `json:"pkRm"`
	Enc                hexBytes `json:"enc"`
	SharedSecret       hexBytes `json:"shared_secret"`
	KeyScheduleContext hexBytes `json:"key_schedule_context"`
	Secret             hexBytes `json:"secret"`
	Key                hexBytes `json:"key"`
	BaseNonce          hexBytes `json:"base_nonce"`
	ExporterSecret     hexBytes `json:"exporter_secret"`
	KEMOnly            bool     `json:"kem_only"`
	Encryptions        []struct {
		AAD   hexBytes `json:"aad"`
		PT    hexBytes `json:"pt"`
		CT    hexBytes `json:"ct"`
		Nonce hexBytes `json:"nonce"`
	} `json:"encryptions"`
	Exports []struct {
		Context hexBytes `json:"exporter_context"`
		L       int      `json:"L"`
		Value   hexBytes `json:"exported_value"`
	} `json:"exports"`
}

func (v hpkeVector) name() string {
	return fmt.Sprintf("kem%04x-kdf%04x-aead%04x", v.KEM, v.KDF, v.AEAD)
}

func loadHpkeVectors(t *testing.T) (rfc, pq []hpkeVector) {
	t.Helper()
	data, err := os.ReadFile("testdata/hpke_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var all struct {
		RFC9180 []hpkeVector `json:"rfc9180"`
		HpkePQ  []hpkeVector `json:"hpke_pq"`
	}
	if err := json.Unmarshal(data, &all); err != nil {
		t.Fatal(err)
	}
	return all.RFC9180, all.HpkePQ
}

func eqHex(t *testing.T, what string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Errorf("%s = %x, want %x", what, got, want)
	}
}

// aeadOpen opens a vector message with the key schedule's key and nonce, to
// show key / base_nonce are right (the SDK itself does not seal).
func aeadOpen(t *testing.T, id uint16, key, nonce, aad, ct []byte) []byte {
	t.Helper()
	var a cipher.AEAD
	var err error
	switch id {
	case 0x0001, 0x0002:
		var b cipher.Block
		if b, err = aes.NewCipher(key); err == nil {
			a, err = cipher.NewGCM(b)
		}
	case 0x0003:
		a, err = chacha20poly1305.New(key)
	}
	if err != nil || a == nil {
		t.Fatalf("aead %04x: %v", id, err)
	}
	pt, err := a.Open(nil, nonce, ct, aad)
	if err != nil {
		t.Errorf("aead %04x open: %v", id, err)
	}
	return pt
}

func checkHpkeContext(t *testing.T, v hpkeVector, c *hpkeContext, full bool) {
	t.Helper()
	eqHex(t, "shared_secret", c.sharedSecret, v.SharedSecret)
	if full {
		eqHex(t, "key_schedule_context", c.keyScheduleContext, v.KeyScheduleContext)
		eqHex(t, "secret", c.secret, v.Secret)
	}
	eqHex(t, "key", c.key, v.Key)
	eqHex(t, "base_nonce", c.baseNonce, v.BaseNonce)
	eqHex(t, "exporter_secret", c.exporterSecret, v.ExporterSecret)
	for i, e := range v.Encryptions {
		nonce := append([]byte(nil), c.baseNonce...)
		nonce[len(nonce)-1] ^= byte(i) // seq < 256
		eqHex(t, fmt.Sprintf("nonce %d", i), nonce, e.Nonce)
		eqHex(t, fmt.Sprintf("open %d", i), aeadOpen(t, v.AEAD, c.key, nonce, e.AAD, e.CT), e.PT)
	}
	for i, x := range v.Exports {
		got, err := c.export(x.Context, x.L)
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, fmt.Sprintf("export %d", i), got, x.Value)
	}
}

// RFC 9180: both sides - DeriveKeyPair of ikmR / ikmE, SetupBaseS with the
// vector's ephemeral key, SetupBaseR, every field of the context, the messages
// and the exports. X448 (0x0021) is skipped: not in the Go standard library.
func TestHpkeRFC9180Vectors(t *testing.T) {
	rfc, _ := loadHpkeVectors(t)
	ran := 0
	for _, v := range rfc {
		v := v
		t.Run(v.name(), func(t *testing.T) {
			k, err := hpkeKEMByID(v.KEM)
			if v.KEM == hpkeKEMX448 {
				if err == nil {
					t.Fatal("X448 offered")
				}
				t.Skip("X448: not in the Go standard library")
			}
			if err != nil {
				t.Fatal(err)
			}
			skR, pkR, err := k.deriveKeyPair(v.IkmR)
			if err != nil {
				t.Fatal(err)
			}
			eqHex(t, "skRm", skR, v.SkRm)
			eqHex(t, "pkRm", pkR, v.PkRm)
			skE, pkE, err := k.deriveKeyPair(v.IkmE)
			if err != nil {
				t.Fatal(err)
			}
			eqHex(t, "skEm", skE, v.SkEm)
			eqHex(t, "pkEm", pkE, v.Enc)

			enc, cs, err := hpkeSetupBaseS(v.KEM, v.KDF, v.AEAD, v.PkRm, v.Info, v.SkEm)
			if err != nil {
				t.Fatal(err)
			}
			eqHex(t, "enc", enc, v.Enc)
			checkHpkeContext(t, v, cs, true)
			cr, err := hpkeSetupBaseR(v.KEM, v.KDF, v.AEAD, v.SkRm, v.Enc, v.Info)
			if err != nil {
				t.Fatal(err)
			}
			checkHpkeContext(t, v, cr, true)
			ran++
		})
	}
	if ran != 24 {
		t.Errorf("%d RFC 9180 vectors ran, want 24 (P-256, P-521, X25519 x 2 KDFs x 4 AEADs)", ran)
	}
}

// draft-ietf-hpke-pq: the recipient side of ML-KEM-768 / 1024 (the sender
// encapsulation is randomized; the go1.26 test checks it deterministically),
// and the KEM part of DHKEM(P-384) (its vector's KDF is SHAKE256).
// ML-KEM-512 and X-Wing are skipped: not in the Go standard library / not a PoP KEM.
func TestHpkePQVectors(t *testing.T) {
	_, pq := loadHpkeVectors(t)
	ran := 0
	for _, v := range pq {
		v := v
		t.Run(v.name(), func(t *testing.T) {
			k, err := hpkeKEMByID(v.KEM)
			if err != nil {
				t.Skipf("%v", err)
			}
			skR, pkR, err := k.deriveKeyPair(v.IkmR)
			if err != nil {
				t.Fatal(err)
			}
			eqHex(t, "skRm", skR, v.SkRm)
			eqHex(t, "pkRm", pkR, v.PkRm)
			ss, err := k.decap(v.Enc, v.SkRm)
			if err != nil {
				t.Fatal(err)
			}
			eqHex(t, "decap", ss, v.SharedSecret)
			if v.KEMOnly {
				skE, _, err := k.deriveKeyPair(v.IkmE)
				if err != nil {
					t.Fatal(err)
				}
				ss, enc, err := k.encap(v.PkRm, skE)
				if err != nil {
					t.Fatal(err)
				}
				eqHex(t, "encap.enc", enc, v.Enc)
				eqHex(t, "encap.shared_secret", ss, v.SharedSecret)
				ran++
				return
			}
			c, err := hpkeSetupBaseR(v.KEM, v.KDF, v.AEAD, v.SkRm, v.Enc, v.Info)
			if err != nil {
				t.Fatal(err)
			}
			checkHpkeContext(t, v, c, false)
			ran++
		})
	}
	if ran != 3 {
		t.Errorf("%d hpke-pq vectors ran, want 3 (ML-KEM-768, ML-KEM-1024, P-384 KEM part)", ran)
	}
}

// Every KEM the PoP uses, both sides with random keys, export only.
func TestHpkeExportRoundTrip(t *testing.T) {
	for _, kem := range []uint16{hpkeKEMP256, hpkeKEMP384, hpkeKEMP521, hpkeKEMX25519, hpkeKEMMLKEM768, hpkeKEMMLKEM1024} {
		for _, kdf := range []uint16{hpkeKDFSHA256, hpkeKDFSHA384, hpkeKDFSHA512} {
			k, _ := hpkeKEMByID(kem)
			sk, pk, err := k.deriveKeyPair(randomBytes(t, 64))
			if err != nil {
				t.Fatal(err)
			}
			enc, cs, err := hpkeSetupBaseS(kem, kdf, hpkeAEADExportOnly, pk, []byte("info"), nil)
			if err != nil {
				t.Fatalf("kem %04x kdf %04x: %v", kem, kdf, err)
			}
			cr, err := hpkeSetupBaseR(kem, kdf, hpkeAEADExportOnly, sk, enc, []byte("info"))
			if err != nil {
				t.Fatal(err)
			}
			a, _ := cs.export([]byte("pop"), 32)
			b, _ := cr.export([]byte("pop"), 32)
			c, _ := cr.export([]byte("pop2"), 32)
			if !bytes.Equal(a, b) || bytes.Equal(a, c) || len(a) != 32 {
				t.Errorf("kem %04x kdf %04x: export %x / %x / %x", kem, kdf, a, b, c)
			}
			if cs.key != nil || cs.baseNonce != nil {
				t.Errorf("export only has a key")
			}
			cr2, err := hpkeSetupBaseR(kem, kdf, hpkeAEADExportOnly, sk, enc, []byte("other info"))
			if err != nil {
				t.Fatal(err)
			}
			if d, _ := cr2.export([]byte("pop"), 32); bytes.Equal(a, d) {
				t.Errorf("kem %04x: another info gives the same export", kem)
			}
		}
	}
}

func TestHpkeRefusesBadKeys(t *testing.T) {
	k, _ := hpkeKEMByID(hpkeKEMP256)
	_, pk, _ := k.deriveKeyPair([]byte("ikm"))
	bad := append([]byte(nil), pk...)
	bad[64] ^= 1
	if _, _, err := hpkeSetupBaseS(hpkeKEMP256, 1, hpkeAEADExportOnly, bad, nil, nil); err == nil {
		t.Error("P-256 point off the curve accepted")
	}
	if _, _, err := hpkeSetupBaseS(hpkeKEMP256, 1, hpkeAEADExportOnly, append([]byte{2}, pk[1:33]...), nil, nil); err == nil {
		t.Error("P-256 compressed point accepted")
	}
	if _, _, err := hpkeSetupBaseS(hpkeKEMX25519, 1, hpkeAEADExportOnly, make([]byte, 32), nil, nil); err == nil {
		t.Error("X25519 all-zero DH accepted")
	}
	if _, _, err := hpkeSetupBaseS(hpkeKEMMLKEM768, 1, hpkeAEADExportOnly, bytes.Repeat([]byte{0xff}, 1184), nil, nil); err == nil {
		t.Error("ML-KEM-768 encapsulation key check skipped")
	}
	if _, _, err := hpkeSetupBaseS(hpkeKEMMLKEM768, 1, hpkeAEADExportOnly, make([]byte, 1183), nil, nil); err == nil {
		t.Error("ML-KEM-768 short key accepted")
	}
	for _, id := range []uint16{hpkeKEMX448, hpkeKEMMLKEM512, 0x647a} {
		if _, err := hpkeKEMByID(id); err == nil {
			t.Errorf("KEM %04x offered", id)
		}
	}
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}
