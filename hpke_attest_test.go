package hem

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func b64raw(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func TestHpkeSealWireFormat(t *testing.T) {
	c, rec := serve(t, `{"mode":"base","suite":"0041-0001-0002","kem":"MLKEM768","kdf":"HKDF-SHA256","aead":"AES256-GCM","enc":"`+b64("ENC")+`","ct":"`+b64("CIPHERTEXT")+`"}`)
	got, err := c.HpkeSeal(context.Background(), "tok", "kid1", []byte("secret"), HpkeOpts{Info: []byte("purpose"), AAD: []byte("bound")})
	if err != nil {
		t.Fatalf("HpkeSeal: %v", err)
	}
	if rec.method != "POST" || rec.path != "/api/crypto/hpke/seal" || rec.auth != "Bearer tok" {
		t.Fatalf("%s %s auth %q", rec.method, rec.path, rec.auth)
	}
	want := map[string]interface{}{"kid": "kid1", "msg": b64("secret"), "info": b64("purpose"), "aad": b64("bound")}
	if !reflect.DeepEqual(rec.body, want) {
		t.Errorf("body = %v, want %v", rec.body, want)
	}
	if string(got.Enc) != "ENC" || string(got.Ct) != "CIPHERTEXT" || got.Suite != "0041-0001-0002" || got.KEM != "MLKEM768" || got.AEAD != "AES256-GCM" {
		t.Errorf("result = %+v", got)
	}
}

// The device refuses an empty info / aad, so the zero options send neither; the suite and X-Wing key go as named.
func TestHpkeSealOptions(t *testing.T) {
	c, rec := serve(t, `{"enc":"`+b64("E")+`","ct":"`+b64("C")+`"}`)
	if _, err := c.HpkeSeal(context.Background(), "tok", "kid1", []byte("m"), HpkeOpts{}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rec.body, map[string]interface{}{"kid": "kid1", "msg": b64("m")}) {
		t.Errorf("zero options: body = %v", rec.body)
	}
	if _, err := c.HpkeSeal(context.Background(), "tok", "kid1", []byte("m"), HpkeOpts{ExtKID: "kid2", KDF: "HKDF-SHA512", AEAD: "CHACHA20-POLY1305"}); err != nil {
		t.Fatal(err)
	}
	if rec.body["ext_kid"] != "kid2" || rec.body["kdf"] != "HKDF-SHA512" || rec.body["aead"] != "CHACHA20-POLY1305" {
		t.Errorf("body = %v", rec.body)
	}
}

func TestHpkeSealToWireFormat(t *testing.T) {
	c, rec := serve(t, `{"enc":"`+b64("E")+`","ct":"`+b64("C")+`"}`)
	pub := bytes.Repeat([]byte{7}, 32)
	if _, err := c.HpkeSealTo(context.Background(), "tok", "DHKEM-X25519", pub, []byte("m"), HpkeOpts{}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rec.body, map[string]interface{}{"kem": "DHKEM-X25519", "pubkey": b64raw(pub), "msg": b64("m")}) {
		t.Errorf("body = %v", rec.body)
	}
}

func TestHpkeOpenWireFormat(t *testing.T) {
	c, rec := serve(t, `{"mode":"base","suite":"0041-0001-0002","plaintext":"`+b64("secret")+`"}`)
	plain, err := c.HpkeOpen(context.Background(), "tok", "kid1", []byte("ENC"), []byte("CIPHERTEXT"), HpkeOpts{Info: []byte("purpose"), AAD: []byte("bound")})
	if err != nil {
		t.Fatalf("HpkeOpen: %v", err)
	}
	if rec.path != "/api/crypto/hpke/open" {
		t.Fatalf("path = %s", rec.path)
	}
	want := map[string]interface{}{"kid": "kid1", "enc": b64("ENC"), "ct": b64("CIPHERTEXT"), "info": b64("purpose"), "aad": b64("bound")}
	if !reflect.DeepEqual(rec.body, want) {
		t.Errorf("body = %v, want %v", rec.body, want)
	}
	if string(plain) != "secret" {
		t.Errorf("plaintext = %q", plain)
	}
}

// What the device would answer with an opaque 400 is refused before anything is sent.
func TestHpkeRefusesWhatTheDeviceWould(t *testing.T) {
	c, rec := serve(t, `{}`)
	ctx := context.Background()
	cases := map[string]func() error{
		"empty message": func() error { _, err := c.HpkeSeal(ctx, "tok", "k", nil, HpkeOpts{}); return err },
		"long message":  func() error { _, err := c.HpkeSeal(ctx, "tok", "k", make([]byte, 2049), HpkeOpts{}); return err },
		"long info": func() error {
			_, err := c.HpkeSeal(ctx, "tok", "k", []byte("m"), HpkeOpts{Info: make([]byte, 129)})
			return err
		},
		"long aad": func() error {
			_, err := c.HpkeOpen(ctx, "tok", "k", []byte("e"), []byte("c"), HpkeOpts{AAD: make([]byte, 257)})
			return err
		},
		"no enc": func() error { _, err := c.HpkeOpen(ctx, "tok", "k", nil, []byte("c"), HpkeOpts{}); return err },
		"sealTo extkid": func() error {
			_, err := c.HpkeSealTo(ctx, "tok", "X-Wing", []byte("p"), []byte("m"), HpkeOpts{ExtKID: "k2"})
			return err
		},
		"sealTo auto": func() error {
			_, err := c.HpkeSealTo(ctx, AutoToken, "MLKEM768", []byte("p"), []byte("m"), HpkeOpts{})
			return err
		},
	}
	for name, call := range cases {
		var he *HemError
		if err := call(); !errors.As(err, &he) || he.Code != "invalid_arg" {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if rec.path != "" {
		t.Errorf("a request was sent: %s", rec.path)
	}
	// A reply without the result is an error, not an empty success.
	if _, err := c.HpkeSeal(ctx, "tok", "k", []byte("m"), HpkeOpts{}); err == nil {
		t.Error("a seal reply without enc / ct was accepted")
	}
	if _, err := c.HpkeOpen(ctx, "tok", "k", []byte("e"), []byte("c"), HpkeOpts{}); err == nil {
		t.Error("an open reply without plaintext was accepted")
	}
}

func TestGetAttestation(t *testing.T) {
	c, rec := serve(t, `{"crt":"`+b64("CERT")+`","genuine":"n.s.t.sig"}`)
	nonce := bytes.Repeat([]byte{0xfb}, 32) // base64url differs from base64 for these bytes
	got, err := c.GetAttestation(context.Background(), "tok", nonce)
	if err != nil {
		t.Fatal(err)
	}
	if rec.method != "GET" || rec.path != "/api/system/config/attestation/"+base64.RawURLEncoding.EncodeToString(nonce) {
		t.Errorf("%s %s", rec.method, rec.path)
	}
	if strings.ContainsAny(rec.path[len("/api/system/config/attestation/"):], "+/=") {
		t.Errorf("the nonce is not base64url: %s", rec.path)
	}
	if string(got.Crt) != "CERT" || got.Genuine != "n.s.t.sig" || got.Csr != nil {
		t.Errorf("result = %+v", got)
	}
	if _, err := c.GetAttestation(context.Background(), "tok", nil); err != nil || rec.path != "/api/system/config/attestation" {
		t.Errorf("without a nonce: %v, path %s", err, rec.path)
	}
	if _, err := c.GetAttestation(context.Background(), "tok", make([]byte, 16)); err == nil {
		t.Error("a 16-byte nonce was accepted")
	}
}

func TestAttestWireFormat(t *testing.T) {
	c, rec := serve(t, `{"attestation":"h.b.s"}`)
	nonce := bytes.Repeat([]byte{1}, 32)
	enc := []byte("hpke-enc")
	jwt, err := c.Attest(context.Background(), "tok", AttestOpts{
		Nonce: nonce, Aud: "wg2.ence.do", Scope: []string{"host", "device", "key"}, KID: "kid1", Pop: &AttestPop{Enc: enc},
	})
	if err != nil || jwt != "h.b.s" {
		t.Fatalf("Attest: %q, %v", jwt, err)
	}
	if rec.method != "POST" || rec.path != "/api/system/config/attestation" {
		t.Fatalf("%s %s", rec.method, rec.path)
	}
	want := map[string]interface{}{
		"nonce": b64raw(nonce), "aud": "wg2.ence.do", "kid": "kid1",
		"scope":    []interface{}{"host", "device", "key"},
		"pop_args": map[string]interface{}{"enc": b64raw(enc)},
	}
	if !reflect.DeepEqual(rec.body, want) {
		t.Errorf("body = %v, want %v", rec.body, want)
	}

	// Device only, as firmware 1.3 knows it: nothing but the nonce and the verifier.
	rec.body = nil // the recorder decodes into the map it already has
	if _, err := c.Attest(context.Background(), "tok", AttestOpts{Nonce: nonce, Aud: "v"}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rec.body, map[string]interface{}{"nonce": b64raw(nonce), "aud": "v"}) {
		t.Errorf("device only: body = %v", rec.body)
	}
	// A signature proof is an empty pop_args object.
	rec.body = nil
	if _, err := c.Attest(context.Background(), "tok", AttestOpts{Nonce: nonce, Aud: "v", KID: "k", Pop: &AttestPop{}, IncludeMetadata: true}); err != nil {
		t.Fatal(err)
	}
	if args, ok := rec.body["pop_args"].(map[string]interface{}); !ok || len(args) != 0 || rec.body["include_metadata"] != true {
		t.Errorf("signature proof: body = %v", rec.body)
	}
}

func TestAttestRefusesBadRequests(t *testing.T) {
	c, rec := serve(t, `{"attestation":"h.b.s"}`)
	ctx := context.Background()
	nonce := make([]byte, 32)
	for name, o := range map[string]AttestOpts{
		"short nonce":    {Nonce: make([]byte, 31), Aud: "v"},
		"long nonce":     {Nonce: make([]byte, 65), Aud: "v"},
		"no aud":         {Nonce: nonce},
		"pop, no kid":    {Nonce: nonce, Aud: "v", Pop: &AttestPop{}},
		"two proofs":     {Nonce: nonce, Aud: "v", KID: "k", Pop: &AttestPop{Enc: []byte("e"), Ciphertext: []byte("c")}},
		"too many items": {Nonce: nonce, Aud: "v", Scope: make([]string, 9)},
	} {
		var he *HemError
		if _, err := c.Attest(ctx, "tok", o); !errors.As(err, &he) || he.Code != "invalid_arg" {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := c.Attest(ctx, AutoToken, AttestOpts{Nonce: nonce, Aud: "v"}); err == nil {
		t.Error("AutoToken without a KID was accepted")
	}
	if rec.path != "" {
		t.Errorf("a request was sent: %s", rec.path)
	}
}

func TestParseAttestation(t *testing.T) {
	body := `{"iss":"https://attest.encedo.com","aud":"wg2.ence.do","iat":10,"exp":310,"nonce":"N","scope":["host","device"],` +
		`"host":{"hostname":"krzysztof.ence.do","allow_bridge":true,"bridge":"krzysztof.go.ence.do","tls":{"names":["krzysztof.ence.do","krzysztof.go.ence.do"],"spki_sha256":"S"}},` +
		`"device":{"fwv":"1.4.0"}}`
	jwt := "e30." + base64.RawURLEncoding.EncodeToString([]byte(body)) + ".sig"
	got, ok := ParseAttestation(jwt)
	if !ok {
		t.Fatal("not parsed")
	}
	if got.Aud != "wg2.ence.do" || got.Exp != 310 || got.Nonce != "N" || len(got.Scope) != 2 {
		t.Errorf("claims = %+v", got)
	}
	h := got.Host
	if h == nil || h.Hostname != "krzysztof.ence.do" || !h.AllowBridge || h.Bridge != "krzysztof.go.ence.do" || h.TLS == nil || len(h.TLS.Names) != 2 || h.TLS.SpkiSHA256 != "S" {
		t.Errorf("host = %+v", h)
	}
	if dev, _ := got.Raw["device"].(map[string]interface{}); dev["fwv"] != "1.4.0" {
		t.Errorf("raw = %v", got.Raw)
	}
	// A token without the block (plain HTTP has no tls; firmware 1.3 has no host).
	if got, ok := ParseAttestation("e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"aud":"v"}`)) + ".sig"); !ok || got.Host != nil {
		t.Errorf("without host: %+v %v", got, ok)
	}
	if _, ok := ParseAttestation("not a token"); ok {
		t.Error("garbage was parsed")
	}
}
