//go:build go1.26

package hem

import (
	"bytes"
	"crypto/hpke"
	"testing"
)

// Built with go1.26 or later only: the local HPKE against crypto/hpke of the
// standard library, both ways, for every KEM x KDF the PoP can use.
func TestHpkeAgainstStdlib(t *testing.T) {
	info := []byte("encedo-attest-pop:v1:hpke cross-check")
	for _, kemID := range []uint16{hpkeKEMP256, hpkeKEMP384, hpkeKEMP521, hpkeKEMX25519, hpkeKEMMLKEM768, hpkeKEMMLKEM1024} {
		for _, kdfID := range []uint16{hpkeKDFSHA256, hpkeKDFSHA384, hpkeKDFSHA512} {
			k, _ := hpkeKEMByID(kemID)
			sk, pk, err := k.deriveKeyPair(randomBytes(t, 48))
			if err != nil {
				t.Fatal(err)
			}
			std, err := hpke.NewKEM(kemID)
			if err != nil {
				t.Fatal(err)
			}
			kdf, err := hpke.NewKDF(kdfID)
			if err != nil {
				t.Fatal(err)
			}
			// The same DeriveKeyPair.
			ikm := randomBytes(t, 64)
			stdPriv, err := std.DeriveKeyPair(ikm)
			if err != nil {
				t.Fatal(err)
			}
			_, myPk, _ := k.deriveKeyPair(ikm)
			if !bytes.Equal(stdPriv.PublicKey().Bytes(), myPk) {
				t.Errorf("kem %04x: DeriveKeyPair differs from crypto/hpke", kemID)
			}

			// crypto/hpke sends, the SDK receives.
			pub, err := std.NewPublicKey(pk)
			if err != nil {
				t.Fatal(err)
			}
			enc, s, err := hpke.NewSender(pub, kdf, hpke.ExportOnly(), info)
			if err != nil {
				t.Fatal(err)
			}
			want, _ := s.Export("pop", 32)
			c, err := hpkeSetupBaseR(kemID, kdfID, hpkeAEADExportOnly, sk, enc, info)
			if err != nil {
				t.Fatal(err)
			}
			if got, _ := c.export([]byte("pop"), 32); !bytes.Equal(got, want) {
				t.Errorf("kem %04x kdf %04x: SDK recipient export differs from crypto/hpke", kemID, kdfID)
			}

			// The SDK sends (as the PoP verifier does), crypto/hpke receives.
			enc, cs, err := hpkeSetupBaseS(kemID, kdfID, hpkeAEADExportOnly, pk, info, nil)
			if err != nil {
				t.Fatal(err)
			}
			priv, err := std.NewPrivateKey(sk)
			if err != nil {
				t.Fatal(err)
			}
			r, err := hpke.NewRecipient(enc, priv, kdf, hpke.ExportOnly(), info)
			if err != nil {
				t.Fatal(err)
			}
			want, _ = r.Export("pop", 32)
			if got, _ := cs.export([]byte("pop"), 32); !bytes.Equal(got, want) {
				t.Errorf("kem %04x kdf %04x: SDK sender export differs from crypto/hpke", kemID, kdfID)
			}
		}
	}
}
