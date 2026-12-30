package hem

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// -- A simulated HEM: what the firmware does for POST /api/system/config/attestation

type simDevice struct {
	key     *ecdsa.PrivateKey
	kidHash string // "sha1" (default) or "sha256"
	now     time.Time
}

func newSimDevice(t *testing.T) *simDevice {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &simDevice{key: k, now: time.Now()}
}

func (d *simDevice) point() []byte {
	p, _ := d.key.PublicKey.ECDH()
	return p.Bytes()
}

func (d *simDevice) header() map[string]interface{} {
	p := d.point()
	kid := sha1.Sum(p)
	kidHex := hex.EncodeToString(kid[:])
	if d.kidHash == "sha256" {
		k := sha256.Sum256(p)
		kidHex = hex.EncodeToString(k[:])
	}
	return map[string]interface{}{"alg": "ES256", "typ": AttestTyp, "kid": kidHex, "jwk": map[string]interface{}{
		"kty": "EC", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(p[1:33]), "y": base64.RawURLEncoding.EncodeToString(p[33:]),
	}}
}

func (d *simDevice) sign(t *testing.T, hdr, body map[string]interface{}) string {
	t.Helper()
	hb, _ := json.Marshal(hdr)
	bb, _ := json.Marshal(body)
	in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(bb)
	h := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, d.key, h[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (d *simDevice) body(req AttestOpts) map[string]interface{} {
	return map[string]interface{}{
		"iss": AttestIssuer, "aud": req.Aud, "iat": d.now.Unix(), "exp": d.now.Unix() + 300,
		"nonce": base64.StdEncoding.EncodeToString(req.Nonce),
		"jti":   "65df616f-d6b7-48a9-9069-940b59a74bfc",
		"device": map[string]interface{}{"hwv": "PPA rev 2.2", "fwv": "Encedo nGINE FW v1.4.0", "blv": "Encedo Secure Bootloader v2.0.2",
			"assurance": "hard", "cc_mode": 0, "policy": []string{"raw_ecdh_enabled"}},
		"auth": map[string]interface{}{"v": 1, "iat": d.now.Unix() - 2, "age": 2, "mth": "pwd", "tts": true},
	}
}

// attest answers req as the firmware would, for the stored key k (nil: no key).
func (d *simDevice) attest(t *testing.T, req AttestOpts, k *simKey) string {
	t.Helper()
	body := d.body(req)
	if req.KID != "" && k != nil {
		body["key"] = k.block(req.KID)
		if req.Pop != nil {
			body["pop"] = k.pop(t, req)
		}
	}
	return d.sign(t, d.header(), body)
}

// simKey is a key stored in the simulated HEM, with what the device side of
// each PoP needs. The device side is written here from the firmware
// documentation, not with the SDK's verifier code (HPKE excepted: its
// recipient is the local HPKE, checked by the RFC vectors and crypto/hpke).
type simKey struct {
	typ     string
	modes   []string
	pub     []byte // key.pubkey.primary
	sigNIST *ecdsa.PrivateKey
	sigEd   ed25519.PrivateKey
	dh      *ecdh.PrivateKey
	kem768  *mlkem.DecapsulationKey768
	kem1024 *mlkem.DecapsulationKey1024
	hpkeSK  []byte
}

func newSimKey(t *testing.T, typ string, pop PopMethod) *simKey {
	t.Helper()
	k := &simKey{typ: typ}
	var err error
	switch {
	case pop == PopHPKE:
		suite := attestHPKESuite[typ]
		kem, err := hpkeKEMByID(suite[0])
		if err != nil {
			t.Fatal(err)
		}
		var pk []byte
		if k.hpkeSK, pk, err = kem.deriveKeyPair(randomBytes(t, 32)); err != nil {
			t.Fatal(err)
		}
		k.pub, k.modes = pk, []string{"HPKE"}
		if _, nist := attestNIST[typ]; nist {
			k.pub = nistCompressed(pk)
		}
	case pop == PopSig && typ == "ED25519":
		var pub ed25519.PublicKey
		pub, k.sigEd, err = ed25519.GenerateKey(rand.Reader)
		k.pub, k.modes = pub, []string{"ExDSA"}
	case pop == PopSig:
		c := attestNIST[typ]
		k.sigNIST, err = ecdsa.GenerateKey(c.curve, rand.Reader)
		k.pub, k.modes = elliptic.MarshalCompressed(c.curve, k.sigNIST.X, k.sigNIST.Y), []string{"ExDSA"}
	case pop == PopECDH && typ == "CURVE25519":
		k.dh, err = ecdh.X25519().GenerateKey(rand.Reader)
		k.pub, k.modes = k.dh.PublicKey().Bytes(), []string{"ECDH"}
	case pop == PopECDH:
		k.dh, err = attestNIST[typ].ecdh.GenerateKey(rand.Reader)
		k.pub, k.modes = nistCompressed(k.dh.PublicKey().Bytes()), []string{"ECDH"}
	case typ == "MLKEM768":
		k.kem768, err = mlkem.GenerateKey768()
		k.pub, k.modes = k.kem768.EncapsulationKey().Bytes(), []string{"MLKEM"}
	case typ == "MLKEM1024":
		k.kem1024, err = mlkem.GenerateKey1024()
		k.pub, k.modes = k.kem1024.EncapsulationKey().Bytes(), []string{"MLKEM"}
	default:
		t.Fatalf("simKey %s / %s", typ, pop)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (k *simKey) block(kid string) map[string]interface{} {
	return map[string]interface{}{"kid": strings.ToLower(kid), "type": k.typ, "modes": k.modes,
		"pubkey":     map[string]interface{}{"primary": base64.StdEncoding.EncodeToString(k.pub)},
		"properties": map[string]interface{}{"privatekey": true, "derived": false}, "created": 1794576000, "updated": 1794576000}
}

func cnT(b []byte) []byte { return append([]byte{byte(len(b) >> 8), byte(len(b))}, b...) }

// deviceMac: mac_key = HKDF-SHA256(IKM = ss, salt = nonce, info = prefix|aud|pubkey), HMAC over the whole sequence.
func deviceMac(t *testing.T, prefix string, ss []byte, aud string, pub, nonce, last []byte) []byte {
	t.Helper()
	info := append(append(cnT([]byte(prefix)), cnT([]byte(aud))...), cnT(pub)...)
	key, err := hkdf.Key(sha256.New, ss, nonce, string(info), 32)
	if err != nil {
		t.Fatal(err)
	}
	m := hmac.New(sha256.New, key)
	m.Write(info)
	m.Write(cnT(nonce))
	m.Write(cnT(last))
	return m.Sum(nil)
}

func (k *simKey) pop(t *testing.T, req AttestOpts) map[string]interface{} {
	t.Helper()
	b64 := base64.StdEncoding.EncodeToString
	p := req.Pop
	switch {
	case len(p.Enc) > 0:
		suite := attestHPKESuite[k.typ]
		pk, _ := hpkePublicKey(k.typ, k.pub)
		info := append(append(append(cnT([]byte("encedo-attest-pop:v1:hpke")), cnT([]byte(req.Aud))...), cnT(pk)...), cnT(req.Nonce)...)
		c, err := hpkeSetupBaseR(suite[0], suite[1], hpkeAEADExportOnly, k.hpkeSK, p.Enc, info)
		if err != nil {
			t.Fatalf("device HPKE: %v", err)
		}
		x, _ := c.export([]byte("pop"), 32)
		return map[string]interface{}{"export": b64(x)}
	case len(p.VerifierEphPub) > 0:
		raw := p.VerifierEphPub
		if k.typ != "CURVE25519" {
			x, y := elliptic.UnmarshalCompressed(attestNIST[k.typ].curve, raw)
			if x == nil {
				t.Fatal("verifier_eph_pub is not a compressed point")
			}
			raw = elliptic.Marshal(attestNIST[k.typ].curve, x, y) //nolint:staticcheck // test only
		}
		peer, err := k.dh.Curve().NewPublicKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		ss, err := k.dh.ECDH(peer)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]interface{}{"mac": b64(deviceMac(t, "encedo-attest-pop:v1:ecdh", ss, req.Aud, k.pub, req.Nonce, p.VerifierEphPub))}
	case len(p.Ciphertext) > 0:
		var ss []byte
		var err error
		if k.kem768 != nil {
			ss, err = k.kem768.Decapsulate(p.Ciphertext)
		} else {
			ss, err = k.kem1024.Decapsulate(p.Ciphertext)
		}
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(p.Ciphertext)
		return map[string]interface{}{"mac": b64(deviceMac(t, "encedo-attest-pop:v1:kem", ss, req.Aud, k.pub, req.Nonce, h[:]))}
	}
	msg := append(append(append(cnT([]byte("encedo-attest-pop:v1:sig")), cnT([]byte(req.Aud))...), cnT(k.pub)...), cnT(req.Nonce)...)
	if k.sigEd != nil {
		return map[string]interface{}{"signature": b64(ed25519.Sign(k.sigEd, msg))}
	}
	c := attestNIST[k.typ]
	h := c.hash()
	h.Write(msg)
	r, s, err := ecdsa.Sign(rand.Reader, k.sigNIST, h.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 2*c.size)
	r.FillBytes(sig[:c.size])
	s.FillBytes(sig[c.size:])
	return map[string]interface{}{"signature": b64(sig)}
}

const testKID = "65d73cc0f9e79dfaf2371f97fc5799e4"

// -- PoP round trips ------------------------------------------------------------

// Every PoP method and key type the SDK supports: PrepareAttestation, the
// simulated device answers, VerifyAttestation accepts; a device that does
// not hold the key (another key of the same type answers) is refused.
func TestAttestPopRoundTrips(t *testing.T) {
	cases := []struct {
		pop PopMethod
		typ string
	}{
		{PopSig, "SECP256R1"}, {PopSig, "SECP384R1"}, {PopSig, "SECP521R1"}, {PopSig, "ED25519"},
		{PopECDH, "SECP256R1"}, {PopECDH, "SECP384R1"}, {PopECDH, "SECP521R1"}, {PopECDH, "CURVE25519"},
		{PopKEM, "MLKEM768"}, {PopKEM, "MLKEM1024"},
		{PopHPKE, "SECP256R1"}, {PopHPKE, "SECP384R1"}, {PopHPKE, "SECP521R1"}, {PopHPKE, "CURVE25519"},
		{PopHPKE, "MLKEM768"}, {PopHPKE, "MLKEM1024"},
	}
	dev := newSimDevice(t)
	for _, c := range cases {
		t.Run(string(c.pop)+"/"+c.typ, func(t *testing.T) {
			k := newSimKey(t, c.typ, c.pop)
			opts := AttestPrepareOpts{Aud: "wg2.ence.do", KID: strings.ToUpper(testKID), Pop: c.pop, KeyType: c.typ}
			if c.pop == PopKEM || c.pop == PopHPKE {
				opts.PubKey = k.pub
			}
			req, st, err := PrepareAttestation(opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(req.Nonce) != 32 || req.Aud != "wg2.ence.do" || req.KID != opts.KID || req.Pop == nil {
				t.Fatalf("request = %+v", req)
			}
			jwt := dev.attest(t, req, k)
			res, err := VerifyAttestation(jwt, st, AttestVerifyOpts{})
			want := map[PopMethod]string{PopSig: "signature", PopECDH: "mac", PopKEM: "mac", PopHPKE: "export"}[c.pop]
			if err != nil || !res.OK || res.Pop.Method != want || res.Pop.Result != "ok" {
				t.Fatalf("verify: %v, %+v", err, res)
			}
			if !bytes.Equal(res.Point, dev.point()) || res.SKID == "" || res.Claims.Key == nil || res.Claims.Key.Type != c.typ {
				t.Errorf("result = %+v", res)
			}

			// Another key of the same type answers: the PoP fails.
			other := newSimKey(t, c.typ, c.pop)
			other.pub = k.pub // it claims the attested public key
			bad, err := VerifyAttestation(dev.attest(t, req, other), st, AttestVerifyOpts{})
			var he *HemError
			if bad.OK || bad.Pop.Result != "fail" || !errors.As(err, &he) || he.Code != "attest_invalid" {
				t.Errorf("a PoP by another key: %v, %+v", err, bad.Pop)
			}

			// After Wipe the state has no secret to check a MAC / export with.
			if c.pop != PopSig {
				st.Wipe()
				if res, _ := VerifyAttestation(jwt, st, AttestVerifyOpts{}); res.OK {
					t.Error("a wiped state verified the PoP")
				}
			}
		})
	}
}

// Without the state a MAC or export cannot be checked; a signature can.
func TestAttestPopWithoutState(t *testing.T) {
	dev := newSimDevice(t)
	for _, pop := range []PopMethod{PopSig, PopECDH, PopHPKE} {
		k := newSimKey(t, "SECP256R1", pop)
		req, _, err := PrepareAttestation(AttestPrepareOpts{Aud: "v", KID: testKID, Pop: pop, KeyType: "SECP256R1", PubKey: k.pub})
		if err != nil {
			t.Fatal(err)
		}
		res, err := VerifyAttestation(dev.attest(t, req, k), nil, AttestVerifyOpts{})
		want := map[PopMethod]string{PopSig: "ok", PopECDH: "unchecked", PopHPKE: "unchecked"}[pop]
		if err != nil || res.Pop.Result != want {
			t.Errorf("%s without state: %v, %+v", pop, err, res.Pop)
		}
	}
}

// The algorithms the SDK cannot handle fail with Code "unsupported", which
// names the challenge mode of attest.encedo.com.
func TestAttestPopUnsupported(t *testing.T) {
	for _, o := range []AttestPrepareOpts{
		{Pop: PopECDH, KeyType: "SECP256K1"},
		{Pop: PopECDH, KeyType: "CURVE448"},
		{Pop: PopKEM, KeyType: "MLKEM512", PubKey: make([]byte, 800)},
		{Pop: PopHPKE, KeyType: "CURVE448", PubKey: make([]byte, 56)},
		{Pop: PopHPKE, KeyType: "MLKEM512", PubKey: make([]byte, 800)},
	} {
		o.Aud, o.KID = "v", testKID
		_, _, err := PrepareAttestation(o)
		var he *HemError
		if !errors.As(err, &he) || he.Code != "unsupported" || !strings.Contains(he.Message, "AttestService.Challenge") {
			t.Errorf("%s %s: err = %v", o.Pop, o.KeyType, err)
		}
	}

	// A signature PoP is told by the token's key type.
	dev := newSimDevice(t)
	for _, typ := range []string{"SECP256K1", "ED448", "MLDSA65"} {
		req, st, err := PrepareAttestation(AttestPrepareOpts{Aud: "v", KID: testKID, Pop: PopSig})
		if err != nil {
			t.Fatal(err)
		}
		body := dev.body(req)
		body["key"] = map[string]interface{}{"kid": testKID, "type": typ, "modes": []string{"ExDSA"}, "pubkey": map[string]interface{}{"primary": b64("PUB")}}
		body["pop"] = map[string]interface{}{"signature": b64("SIG")}
		jwt := dev.sign(t, dev.header(), body)
		res, err := VerifyAttestation(jwt, st, AttestVerifyOpts{})
		var he *HemError
		if res.OK || res.Pop.Result != "unsupported" || !errors.As(err, &he) || he.Code != "unsupported" || !strings.Contains(he.Message, "challenge mode") {
			t.Errorf("%s: %v, %+v", typ, err, res)
		}
		// Not asked for (no state): reported, not failed - as attest.encedo.com takes an unchecked pop.mac.
		if res, err := VerifyAttestation(jwt, nil, AttestVerifyOpts{}); err != nil || res.Pop.Result != "unsupported" {
			t.Errorf("%s without state: %v, %+v", typ, err, res.Pop)
		}
	}
}

func TestPrepareAttestationRefusesBadRequests(t *testing.T) {
	k := newSimKey(t, "MLKEM768", PopKEM)
	for name, o := range map[string]AttestPrepareOpts{
		"no aud":          {},
		"long aud":        {Aud: strings.Repeat("a", 65)},
		"aud not ascii":   {Aud: "zażółć"},
		"pop without kid": {Aud: "v", Pop: PopSig},
		"unknown pop":     {Aud: "v", KID: testKID, Pop: "mac"},
		"ecdh no type":    {Aud: "v", KID: testKID, Pop: PopECDH},
		"ecdh on ed25519": {Aud: "v", KID: testKID, Pop: PopECDH, KeyType: "ED25519"},
		"kem no pubkey":   {Aud: "v", KID: testKID, Pop: PopKEM, KeyType: "MLKEM768"},
		"kem wrong level": {Aud: "v", KID: testKID, Pop: PopKEM, KeyType: "MLKEM1024", PubKey: k.pub},
		"hpke bad point":  {Aud: "v", KID: testKID, Pop: PopHPKE, KeyType: "SECP256R1", PubKey: append([]byte{2}, bytes.Repeat([]byte{0xff}, 32)...)},
		"hpke on ed25519": {Aud: "v", KID: testKID, Pop: PopHPKE, KeyType: "ED25519", PubKey: make([]byte, 32)},
		"bind too long":   {Aud: "v", Bind: make([]byte, 65)},
	} {
		var he *HemError
		if _, _, err := PrepareAttestation(o); !errors.As(err, &he) || he.Code != "invalid_arg" {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// The request PrepareAttestation makes goes out as Client.Attest sends it.
func TestPrepareAttestationFeedsAttest(t *testing.T) {
	c, rec := serve(t, `{"attestation":"h.b.s"}`)
	k := newSimKey(t, "CURVE25519", PopHPKE)
	req, _, err := PrepareAttestation(AttestPrepareOpts{Aud: "wg2.ence.do", KID: testKID, Pop: PopHPKE, KeyType: "CURVE25519", PubKey: k.pub,
		Scope: []string{"key", "host"}, IncludeMetadata: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Attest(t.Context(), "tok", req); err != nil {
		t.Fatal(err)
	}
	args, _ := rec.body["pop_args"].(map[string]interface{})
	if rec.body["kid"] != testKID || rec.body["include_metadata"] != true || len(args) != 1 || args["enc"] != b64raw(req.Pop.Enc) || len(req.Pop.Enc) != 32 {
		t.Errorf("body = %v", rec.body)
	}
}

// Bind: the nonce is the one attest.encedo.com would make, recomputable from r and bind.
func TestPrepareAttestationBind(t *testing.T) {
	bind := []byte("wireguard public key 32 bytes...")
	req, st, err := PrepareAttestation(AttestPrepareOpts{Aud: "v", Bind: bind})
	if err != nil {
		t.Fatal(err)
	}
	if len(st.BindRandom) != 32 || !bytes.Equal(req.Nonce, BindNonce(st.BindRandom, bind)) || !bytes.Equal(st.Bind, bind) {
		t.Errorf("state = %+v", st)
	}
	h := sha256.New()
	h.Write([]byte{0, 26})
	h.Write([]byte("encedo-attest-challenge:v1"))
	h.Write([]byte{0, 32})
	h.Write(st.BindRandom)
	h.Write([]byte{0, byte(len(bind))})
	h.Write(bind)
	if !bytes.Equal(h.Sum(nil), req.Nonce) {
		t.Error("BindNonce is not SHA-256(cn(prefix) || cn(r) || cn(bind))")
	}
}

// -- The PoP against the PHP reference ----------------------------------------
//
// testdata/pop_vectors.json was made with hem-api-tester's PHP (libs/hpke.php,
// the test_13.php PoP MAC), which passes against real devices.

type popVector struct {
	Type       string   `json:"type"`
	Aud        string   `json:"aud"`
	Nonce      hexBytes `json:"nonce"`
	DevSK      hexBytes `json:"dev_sk"`
	DevSeed    hexBytes `json:"dev_seed"`
	Pub        hexBytes `json:"pub"`
	EphSK      hexBytes `json:"eph_sk"`
	EphPub     hexBytes `json:"eph_pub"`
	Ciphertext hexBytes `json:"ciphertext"`
	Enc        hexBytes `json:"enc"`
	Mac        hexBytes `json:"mac"`
	Export     hexBytes `json:"export"`
}

func TestAttestPopAgainstPHPReference(t *testing.T) {
	data, err := os.ReadFile("testdata/pop_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		ECDH []popVector `json:"ecdh"`
		KEM  []popVector `json:"kem"`
		HPKE []popVector `json:"hpke"`
	}
	if err := json.Unmarshal(data, &vec); err != nil {
		t.Fatal(err)
	}
	if len(vec.ECDH) != 4 || len(vec.KEM) != 2 || len(vec.HPKE) != 6 {
		t.Fatalf("vectors: %d / %d / %d", len(vec.ECDH), len(vec.KEM), len(vec.HPKE))
	}
	for _, v := range vec.ECDH {
		curve := ecdh.X25519()
		if c, ok := attestNIST[v.Type]; ok {
			curve = c.ecdh
		}
		eph, err := curve.NewPrivateKey(v.EphSK)
		if err != nil {
			t.Fatal(err)
		}
		st := &AttestState{Aud: v.Aud, Nonce: v.Nonce, KeyType: v.Type, ephPriv: eph, ephPub: eph.PublicKey().Bytes()}
		if curve != ecdh.X25519() {
			st.ephPub = nistCompressed(st.ephPub)
		}
		eqHex(t, v.Type+" verifier_eph_pub", st.ephPub, v.EphPub)
		mac, err := st.ecdhMac(v.Pub)
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, v.Type+" ecdh mac", mac, v.Mac)
	}
	for _, v := range vec.KEM {
		var ss []byte
		if v.Type == "MLKEM768" {
			dk, _ := mlkem.NewDecapsulationKey768(v.DevSeed)
			ss, err = dk.Decapsulate(v.Ciphertext)
		} else {
			dk, _ := mlkem.NewDecapsulationKey1024(v.DevSeed)
			ss, err = dk.Decapsulate(v.Ciphertext)
		}
		if err != nil {
			t.Fatal(err)
		}
		st := &AttestState{Aud: v.Aud, Nonce: v.Nonce, KeyType: v.Type, kemSS: ss, kemCT: v.Ciphertext}
		mac, err := st.kemMac(v.Pub)
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, v.Type+" kem mac", mac, v.Mac)
	}
	for _, v := range vec.HPKE {
		suite := attestHPKESuite[v.Type]
		pk, err := hpkePublicKey(v.Type, v.Pub) // decompresses key.pubkey.primary
		if err != nil {
			t.Fatal(err)
		}
		info := concatBytes(canonField([]byte(popPrefixHPKE)), canonField([]byte(v.Aud)), canonField(pk), canonField(v.Nonce))
		if len(v.EphSK) > 0 { // the DHKEMs: the verifier side with the PHP ephemeral key
			enc, c, err := hpkeSetupBaseS(suite[0], suite[1], hpkeAEADExportOnly, pk, info, v.EphSK)
			if err != nil {
				t.Fatal(err)
			}
			eqHex(t, v.Type+" hpke enc", enc, v.Enc)
			x, _ := c.export([]byte("pop"), 32)
			eqHex(t, v.Type+" hpke export (sender)", x, v.Export)
		}
		c, err := hpkeSetupBaseR(suite[0], suite[1], hpkeAEADExportOnly, v.DevSK, v.Enc, info)
		if err != nil {
			t.Fatal(err)
		}
		x, _ := c.export([]byte("pop"), 32)
		eqHex(t, v.Type+" hpke export (recipient)", x, v.Export)
	}
}

// -- The token checks -------------------------------------------------------------

func wantFailed(t *testing.T, name string, res AttestResult, err error, checks ...string) {
	t.Helper()
	if res.OK || err == nil {
		t.Errorf("%s: accepted", name)
		return
	}
	for _, c := range checks {
		found := false
		for _, f := range res.Failed {
			found = found || f == c
		}
		if !found {
			t.Errorf("%s: failed %v, want %s (%v)", name, res.Failed, c, err)
		}
	}
}

func TestVerifyAttestationTokenChecks(t *testing.T) {
	dev := newSimDevice(t)
	req, st, err := PrepareAttestation(AttestPrepareOpts{Aud: "wg2.ence.do"})
	if err != nil {
		t.Fatal(err)
	}
	good := dev.attest(t, req, nil)
	res, err := VerifyAttestation(good, st, AttestVerifyOpts{})
	if err != nil || !res.OK || res.Expired || res.Auth == nil || res.Auth.Mth != "pwd" || res.AuthTime != dev.now.Unix()-2 {
		t.Fatalf("good token: %v, %+v", err, res)
	}
	if res.Claims.Device == nil || res.Claims.Device.Assurance != "hard" || res.Claims.Jti == "" {
		t.Errorf("claims = %+v", res.Claims)
	}
	// The device's reply as it is, and the SHA-256 kid of firmware 1.4.
	if _, err := VerifyAttestation(` {"attestation": "`+good+`"} `, st, AttestVerifyOpts{}); err != nil {
		t.Errorf("reply JSON: %v", err)
	}
	dev256 := *dev
	dev256.kidHash = "sha256"
	if _, err := VerifyAttestation(dev256.attest(t, req, nil), st, AttestVerifyOpts{}); err != nil {
		t.Errorf("SHA-256 kid: %v", err)
	}

	// Tampering: one character of the body changes, the signature fails.
	p := strings.Split(good, ".")
	body, _ := base64.RawURLEncoding.DecodeString(p[1])
	tampered := strings.Replace(string(body), `"wg2.ence.do"`, `"wg3.ence.do"`, 1)
	r, err := VerifyAttestation(p[0]+"."+base64.RawURLEncoding.EncodeToString([]byte(tampered))+"."+p[2], nil, AttestVerifyOpts{})
	wantFailed(t, "tampered body", r, err, "signature")
	sig, _ := base64.RawURLEncoding.DecodeString(p[2])
	sig[10] ^= 1
	r, err = VerifyAttestation(p[0]+"."+p[1]+"."+base64.RawURLEncoding.EncodeToString(sig), nil, AttestVerifyOpts{})
	wantFailed(t, "tampered signature", r, err, "signature")

	// Another challenge: aud and nonce.
	_, other, _ := PrepareAttestation(AttestPrepareOpts{Aud: "wg2.ence.do"})
	r, err = VerifyAttestation(good, other, AttestVerifyOpts{})
	wantFailed(t, "other nonce", r, err, "nonce")
	other.Nonce, other.Aud = st.Nonce, "wg3.ence.do"
	r, err = VerifyAttestation(good, other, AttestVerifyOpts{})
	wantFailed(t, "other aud", r, err, "aud")

	// Time: reported; failed only with StrictTime.
	later := AttestVerifyOpts{Now: dev.now.Add(11 * time.Minute)}
	if r, err := VerifyAttestation(good, st, later); err != nil || !r.Expired {
		t.Errorf("11 min later: %v, expired %v", err, r.Expired)
	}
	if r, _ := VerifyAttestation(good, st, AttestVerifyOpts{Now: dev.now.Add(7 * time.Minute)}); r.Expired {
		t.Error("7 min later is within exp + 300 s leeway")
	}
	if r, _ := VerifyAttestation(good, st, AttestVerifyOpts{Now: dev.now.Add(7 * time.Minute), Leeway: -1}); !r.Expired {
		t.Error("7 min later without leeway is expired")
	}
	later.StrictTime = true
	r, err = VerifyAttestation(good, st, later)
	wantFailed(t, "expired, strict", r, err, "expired")
	r, err = VerifyAttestation(good, st, AttestVerifyOpts{Now: dev.now.Add(-time.Hour), StrictTime: true})
	wantFailed(t, "from the future, strict", r, err, "not_yet_valid")
	if !r.NotYetValid {
		t.Error("NotYetValid not reported")
	}

	// The header and the claims, one at a time.
	edits := map[string]struct {
		hdr   func(map[string]interface{})
		body  func(map[string]interface{})
		check string
	}{
		"alg":         {hdr: func(h map[string]interface{}) { h["alg"] = "ES384" }, check: "alg"},
		"typ":         {hdr: func(h map[string]interface{}) { h["typ"] = "JWT" }, check: "typ"},
		"kid":         {hdr: func(h map[string]interface{}) { h["kid"] = strings.Repeat("0", 40) }, check: "kid"},
		"jwk crv":     {hdr: func(h map[string]interface{}) { h["jwk"].(map[string]interface{})["crv"] = "P-384" }, check: "jwk"},
		"jwk off":     {hdr: func(h map[string]interface{}) { h["jwk"].(map[string]interface{})["y"] = strings.Repeat("A", 43) }, check: "jwk"},
		"iss":         {body: func(b map[string]interface{}) { b["iss"] = "https://example.com" }, check: "iss"},
		"jti":         {body: func(b map[string]interface{}) { b["jti"] = "65DF616F-D6B7-48A9-9069-940B59A74BFC" }, check: "jti"},
		"exp <= iat":  {body: func(b map[string]interface{}) { b["exp"] = b["iat"] }, check: "times"},
		"iat float":   {body: func(b map[string]interface{}) { b["iat"] = 1.5 }, check: "times"},
		"short nonce": {body: func(b map[string]interface{}) { b["nonce"] = b64("short") }, check: "nonce"},
		"no device":   {body: func(b map[string]interface{}) { delete(b, "device") }, check: "scope"},
		"bad auth":    {body: func(b map[string]interface{}) { b["auth"] = map[string]interface{}{"v": 1, "mth": "pwd"} }, check: "auth"},
		"pop, no key": {body: func(b map[string]interface{}) { b["pop"] = map[string]interface{}{"mac": b64(strings.Repeat("m", 32))} }, check: "pop"},
		"key bad kid": {body: func(b map[string]interface{}) {
			b["key"] = map[string]interface{}{"kid": "XYZ", "type": "AES256", "modes": []string{"AES"}}
		}, check: "key"},
		"aud too long": {body: func(b map[string]interface{}) { b["aud"] = strings.Repeat("a", 65) }, check: "aud"},
	}
	for name, e := range edits {
		hdr, body := dev.header(), dev.body(req)
		if e.hdr != nil {
			e.hdr(hdr)
		}
		if e.body != nil {
			e.body(body)
		}
		r, err := VerifyAttestation(dev.sign(t, hdr, body), nil, AttestVerifyOpts{})
		wantFailed(t, name, r, err, e.check)
	}
	for _, garbage := range []string{"", "a.b", "a.b.c", "e30.e30", `{"attestation":5}`} {
		r, err := VerifyAttestation(garbage, nil, AttestVerifyOpts{})
		wantFailed(t, fmt.Sprintf("garbage %q", garbage), r, err, "format")
	}
}

// The key and the PoP against the challenge.
func TestVerifyAttestationKeyChecks(t *testing.T) {
	dev := newSimDevice(t)
	k := newSimKey(t, "MLKEM768", PopKEM)
	req, st, err := PrepareAttestation(AttestPrepareOpts{Aud: "v", KID: testKID, Pop: PopKEM, KeyType: "MLKEM768", PubKey: k.pub})
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, jwt string, checks ...string) {
		t.Helper()
		r, err := VerifyAttestation(jwt, st, AttestVerifyOpts{})
		wantFailed(t, name, r, err, checks...)
	}
	// A token for another key.
	other := req
	other.KID = "00000000000000000000000000000000"
	check("other kid", dev.attest(t, other, k), "key")
	// The device left the key out (unknown kid), or the PoP.
	check("no key block", dev.attest(t, AttestOpts{Nonce: req.Nonce, Aud: req.Aud}, nil), "key", "pop")
	noPop := req
	noPop.Pop = nil
	check("no pop", dev.attest(t, noPop, k), "pop")
	// Another key of the type, answering for itself (its own public key).
	k2 := newSimKey(t, "MLKEM768", PopKEM)
	check("other public key", dev.attest(t, req, k2), "key")
	// The MAC flipped.
	body := dev.body(req)
	body["key"] = k.block(testKID)
	pop := k.pop(t, req)
	mac, _ := base64.StdEncoding.DecodeString(pop["mac"].(string))
	mac[0] ^= 1
	body["pop"] = map[string]interface{}{"mac": base64.StdEncoding.EncodeToString(mac)}
	check("flipped mac", dev.sign(t, dev.header(), body), "pop")
	// A PoP of another method.
	body["pop"] = map[string]interface{}{"export": base64.StdEncoding.EncodeToString(mac)}
	check("export for kem", dev.sign(t, dev.header(), body), "pop")
	// Another key type than asked.
	sigKey := newSimKey(t, "SECP256R1", PopSig)
	_, sigState, _ := PrepareAttestation(AttestPrepareOpts{Aud: "v", KID: testKID, Pop: PopSig, KeyType: "ED25519"})
	r, err := VerifyAttestation(dev.attest(t, AttestOpts{Nonce: sigState.Nonce, Aud: "v", KID: testKID, Pop: &AttestPop{}}, sigKey), sigState, AttestVerifyOpts{})
	wantFailed(t, "other type", r, err, "key")
}

func TestVerifyAttestationAuthOptions(t *testing.T) {
	dev := newSimDevice(t)
	req, st, _ := PrepareAttestation(AttestPrepareOpts{Aud: "v"})
	body := dev.body(req)
	body["auth"] = map[string]interface{}{"v": 1, "iat": dev.now.Unix() - 40, "age": 40, "mth": "ext", "akid": strings.Repeat("AB", 20),
		"actx": map[string]interface{}{"app": "Encedo Manager"}, "org": "https://my.ence.do", "tts": false}
	jwt := dev.sign(t, dev.header(), body)
	r, err := VerifyAttestation(jwt, st, AttestVerifyOpts{RequireAuth: true, Org: "https://my.ence.do", MaxAge: time.Minute})
	if err != nil || r.Auth == nil || r.Auth.AKID != strings.Repeat("ab", 20) || r.Auth.Actx["app"] != "Encedo Manager" || r.AuthTime != dev.now.Unix()-40 {
		t.Fatalf("ext login: %v, %+v", err, r.Auth)
	}
	r, err = VerifyAttestation(jwt, st, AttestVerifyOpts{Org: "https://evil.example"})
	wantFailed(t, "org", r, err, "org")
	r, err = VerifyAttestation(jwt, st, AttestVerifyOpts{MaxAge: 30 * time.Second})
	wantFailed(t, "age", r, err, "age")
	delete(body, "auth")
	r, err = VerifyAttestation(dev.sign(t, dev.header(), body), st, AttestVerifyOpts{RequireAuth: true})
	wantFailed(t, "no auth", r, err, "auth")
	for name, a := range map[string]map[string]interface{}{
		"ext without akid": {"v": 1, "iat": 1, "age": 0, "mth": "ext", "tts": true},
		"pwd with akid":    {"v": 1, "iat": 1, "age": 0, "mth": "pwd", "tts": true, "akid": strings.Repeat("a", 32)},
		"v 2":              {"v": 2, "iat": 1, "age": 0, "mth": "pwd", "tts": true},
		"negative age":     {"v": 1, "iat": 1, "age": -1, "mth": "pwd", "tts": true},
		"tts a string":     {"v": 1, "iat": 1, "age": 0, "mth": "pwd", "tts": "yes"},
	} {
		body["auth"] = a
		r, err := VerifyAttestation(dev.sign(t, dev.header(), body), st, AttestVerifyOpts{})
		wantFailed(t, name, r, err, "auth")
	}
}

// -- The scope rules: the same verdict as attest.encedo.com -----------------------
//
// testdata/scope_cases.json: bodies and what scope_check() of lib/verify.php
// says of each (generated by running the PHP).
func TestAttestScopeCheckMatchesPHP(t *testing.T) {
	data, err := os.ReadFile("testdata/scope_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Name string          `json:"name"`
			Body json.RawMessage `json:"body"`
			Want string          `json:"want"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) < 80 {
		t.Fatalf("%d cases", len(file.Cases))
	}
	for _, c := range file.Cases {
		if string(c.Body) == "[]" { // PHP's json_encode of an empty array
			c.Body = json.RawMessage("{}")
		}
		body, ok := decodeJSONObject(c.Body)
		if !ok {
			t.Fatalf("%s: body", c.Name)
		}
		if got := attestScopeCheck(body); got != c.Want {
			t.Errorf("%s: %q, PHP says %q", c.Name, got, c.Want)
		}
	}
}

// A reduced token of firmware 1.4 (scope assurance + host) verifies, and a
// block the scope does not grant fails "scope" with the reason.
func TestVerifyAttestationScopedToken(t *testing.T) {
	dev := newSimDevice(t)
	req, st, _ := PrepareAttestation(AttestPrepareOpts{Aud: "bridge.ence.do", Scope: []string{"assurance", "host"}})
	body := dev.body(req)
	delete(body, "auth")
	body["scope"] = []string{"assurance", "host"}
	body["device"] = map[string]interface{}{"assurance": "hard"}
	body["host"] = map[string]interface{}{"hostname": "krzysztof.ence.do", "allow_bridge": true, "bridge": "krzysztof.go.ence.do",
		"tls": map[string]interface{}{"names": []string{"krzysztof.ence.do"}, "spki_sha256": base64.StdEncoding.EncodeToString(make([]byte, 32))}}
	r, err := VerifyAttestation(dev.sign(t, dev.header(), body), st, AttestVerifyOpts{})
	if err != nil || r.Claims.Host == nil || r.Claims.Host.Bridge != "krzysztof.go.ence.do" {
		t.Fatalf("scoped token: %v, %+v", err, r)
	}
	body["host"].(map[string]interface{})["bridge"] = "evil.go.ence.do"
	r, err = VerifyAttestation(dev.sign(t, dev.header(), body), st, AttestVerifyOpts{})
	wantFailed(t, "wrong bridge", r, err, "scope")
	if r.Details["scope"] != "host.bridge" || !strings.Contains(err.Error(), "host.bridge") {
		t.Errorf("details = %v, err = %v", r.Details, err)
	}
}

// A token of a real PPA (firmware 1.4.0, scope assurance + host over HTTPS),
// as attest.encedo.com tests/run.php checks it.
func TestVerifyAttestationRealDevice(t *testing.T) {
	data, err := os.ReadFile("testdata/real_ppa_token_fw140.jwt")
	if err != nil {
		t.Fatal(err)
	}
	jwt := strings.TrimSpace(string(data))
	r, err := VerifyAttestation(jwt, nil, AttestVerifyOpts{})
	if err != nil || !r.OK || !r.Expired || r.SKID != "16019ba7c75d920e498f12a5b77ea950d1ca2904" {
		t.Fatalf("real token: %v, %+v", err, r)
	}
	h := r.Claims.Host
	if len(r.Claims.Scope) != 2 || h == nil || h.Bridge != "krzysztof.go.ence.do" || h.TLS == nil || h.TLS.SpkiSHA256 != "uDjX2lJcgI6N7h1lm59TQhMXe/4WtFp1i5ZK4UhpJO0=" {
		t.Errorf("claims = %+v", r.Claims)
	}
	// It answers its own challenge (the nonce and aud it carries) and no other.
	nonce, _ := base64.StdEncoding.DecodeString(r.Claims.Nonce)
	if _, err := VerifyAttestation(jwt, &AttestState{Aud: "bridge-test:v1", Nonce: nonce}, AttestVerifyOpts{}); err != nil {
		t.Errorf("own challenge: %v", err)
	}
	if _, err := VerifyAttestation(jwt, &AttestState{Aud: "bridge-test:v2", Nonce: nonce}, AttestVerifyOpts{}); err == nil {
		t.Error("another aud accepted")
	}
	if _, err := VerifyAttestation(jwt, nil, AttestVerifyOpts{Now: time.Unix(1797783289, 0), StrictTime: true}); err != nil {
		t.Errorf("at its iat, strict: %v", err)
	}
}
