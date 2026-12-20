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
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"math/big"
	"regexp"
	"strings"
	"time"
)

// -- Attestation: the local verifier ------------------------------------------
//
// A HEM attests itself, and optionally one of its keys, with a JWT signed by
// its device key (Client.Attest). Checking it has three levels, as in the JS
// SDK (class Attest):
//
//	1      PrepareAttestation + VerifyAttestation: the token itself - ES256 by
//	       the key in its header, the header kid = hash of that key, the claims
//	       and the scope rules (firmware 1.4), and the proof of possession of the
//	       attested key against the challenge PrepareAttestation made. No network.
//	1_ext  VerifyDeviceCertificate: the device certificate (DeviceAttestation.Crt)
//	       carries the same key and chains to the pinned Encedo Root CA through a
//	       pinned device CA. The CA certificates from AttestService.PKI.
//	2      AttestService.Validate: attest.encedo.com checks token and device
//	       against its registry of issued certificates and the revocation lists;
//	       with AttestService.Challenge it also holds the verifier secret of the
//	       PoP, so it checks what the SDK cannot (secp256k1, Ed448, ML-DSA,
//	       X448, ML-KEM-512).
//
// PoP methods (firmware: POST /api/system/config/attestation, "PoP method by
// key type"), and what the SDK checks here:
//
//	sig   SECP256R1 / 384R1 / 521R1 (ECDSA SHA-256 / 384 / 512), ED25519.
//	      SECP256K1, ED448, MLDSA44/65/87: "unsupported".
//	ecdh  SECP256R1 / 384R1 / 521R1, CURVE25519. SECP256K1, CURVE448: "unsupported".
//	kem   MLKEM768, MLKEM1024. MLKEM512: "unsupported".
//	hpke  SECP256R1 / 384R1 / 521R1, CURVE25519, MLKEM768, MLKEM1024.
//	      CURVE448, MLKEM512: "unsupported".
//
// "unsupported" is an error with Code "unsupported" naming the challenge mode
// of attest.encedo.com, which checks every method.

const (
	// AttestIssuer is the iss of every attestation token.
	AttestIssuer = "https://attest.encedo.com"
	// AttestTyp is the typ of the header of an attestation token.
	AttestTyp = "encedo-attest+jwt"
	// DefaultAttestLeeway is the clock leeway of VerifyAttestation.
	DefaultAttestLeeway = 300 * time.Second
)

// PopMethod is a proof of possession of the attested key.
type PopMethod string

const (
	PopSig  PopMethod = "sig"  // a signature (keys that sign)
	PopECDH PopMethod = "ecdh" // ECDH-MAC (NIST keys with ECDH, X25519, X448)
	PopKEM  PopMethod = "kem"  // KEM-MAC (ML-KEM keys)
	PopHPKE PopMethod = "hpke" // HPKE export (keys with mode HPKE)
)

const (
	popPrefixSig  = "encedo-attest-pop:v1:sig"
	popPrefixECDH = "encedo-attest-pop:v1:ecdh"
	popPrefixKEM  = "encedo-attest-pop:v1:kem"
	popPrefixHPKE = "encedo-attest-pop:v1:hpke"
	bindPrefix    = "encedo-attest-challenge:v1"
)

// canonField is one field of the PoP canonical input: uint16 big-endian
// length, then the bytes.
func canonField(b []byte) []byte { return append(i2osp2(len(b)), b...) }

// attestNIST: the NIST curves of the PoP by the HEM key type.
var attestNIST = map[string]struct {
	curve elliptic.Curve
	ecdh  ecdh.Curve
	size  int
	hash  func() hash.Hash
}{
	"SECP256R1": {elliptic.P256(), ecdh.P256(), 32, sha256.New},
	"SECP384R1": {elliptic.P384(), ecdh.P384(), 48, sha512.New384},
	"SECP521R1": {elliptic.P521(), ecdh.P521(), 66, sha512.New},
}

// attestHPKESuite: HPKE KEM and the KEM's default KDF by the HEM key type
// (firmware DEV-503, hem-api-tester test_13).
var attestHPKESuite = map[string][2]uint16{
	"SECP256R1":  {hpkeKEMP256, hpkeKDFSHA256},
	"SECP384R1":  {hpkeKEMP384, hpkeKDFSHA384},
	"SECP521R1":  {hpkeKEMP521, hpkeKDFSHA512},
	"CURVE25519": {hpkeKEMX25519, hpkeKDFSHA256},
	"CURVE448":   {hpkeKEMX448, hpkeKDFSHA512},
	"MLKEM512":   {hpkeKEMMLKEM512, hpkeKDFSHA256},
	"MLKEM768":   {hpkeKEMMLKEM768, hpkeKDFSHA256},
	"MLKEM1024":  {hpkeKEMMLKEM1024, hpkeKDFSHA512},
}

// Key types the firmware gives a signature PoP that Go cannot verify without a
// new dependency.
var attestSigUnsupported = map[string]bool{"SECP256K1": true, "ED448": true, "MLDSA44": true, "MLDSA65": true, "MLDSA87": true}

func errPopUnsupported(op string, what string) error {
	return &HemError{
		Message: fmt.Sprintf("%s: %s cannot be checked by the Go SDK (no implementation in the Go standard library); "+
			"use the challenge mode of attest.encedo.com instead: AttestService.Challenge, Client.Attest, AttestService.Validate", op, what),
		Code: "unsupported",
	}
}

func printableASCII(s string, max int) bool {
	if len(s) < 1 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// nistUncompressed is a NIST point of the key type as 04||X||Y; a compressed
// one (02/03||X, the form key.pubkey.primary has) is decompressed. The point
// must be on the curve.
func nistUncompressed(keyType string, pub []byte) ([]byte, error) {
	c, ok := attestNIST[keyType]
	if !ok {
		return nil, fmt.Errorf("%s is not a NIST curve", keyType)
	}
	switch {
	case len(pub) == 1+2*c.size && pub[0] == 4:
		if _, err := c.ecdh.NewPublicKey(pub); err != nil {
			return nil, fmt.Errorf("%s: point not on the curve", keyType)
		}
		return pub, nil
	case len(pub) == 1+c.size && (pub[0] == 2 || pub[0] == 3):
		x, y := elliptic.UnmarshalCompressed(c.curve, pub)
		if x == nil {
			return nil, fmt.Errorf("%s: point not on the curve", keyType)
		}
		out := make([]byte, 1+2*c.size)
		out[0] = 4
		x.FillBytes(out[1 : 1+c.size])
		y.FillBytes(out[1+c.size:])
		return out, nil
	}
	return nil, fmt.Errorf("%s: public key of %d bytes", keyType, len(pub))
}

// nistCompressed is 02/03||X of an uncompressed point - the form the firmware
// takes verifier_eph_pub in.
func nistCompressed(u []byte) []byte {
	n := (len(u) - 1) / 2
	return append([]byte{2 | u[len(u)-1]&1}, u[1:1+n]...)
}

// hpkePublicKey is key.pubkey.primary in the HPKE serialized form: NIST
// 04||X||Y, X25519 / ML-KEM as they are.
func hpkePublicKey(keyType string, pub []byte) ([]byte, error) {
	if _, ok := attestNIST[keyType]; ok {
		return nistUncompressed(keyType, pub)
	}
	return pub, nil
}

// BindNonce is the nonce of attest.encedo.com's challenge with "bind":
// SHA-256(cn("encedo-attest-challenge:v1") || cn(r) || cn(bind)), cn(x) =
// uint16 big-endian length || x. PrepareAttestation uses the same, so whoever
// is given r and bind can recompute the nonce of the token.
func BindNonce(r, bind []byte) []byte {
	h := sha256.New()
	h.Write(canonField([]byte(bindPrefix)))
	h.Write(canonField(r))
	h.Write(canonField(bind))
	return h.Sum(nil)
}

// AttestPrepareOpts asks PrepareAttestation for a challenge.
type AttestPrepareOpts struct {
	Aud string // required: who is asking, 1..64 printable ASCII; goes into the token
	// KID adds the attestation of one stored key (the token then needs
	// keymgmt:use:<KID>, see Client.Attest).
	KID             string
	IncludeMetadata bool     // the key's label and descr (firmware 1.3)
	Scope           []string // firmware 1.4 scope items, passed to AttestOpts
	// Pop asks for a proof of possession of KID; "" asks for none.
	Pop PopMethod
	// KeyType is the HEM key type of KID ("SECP256R1", "CURVE25519",
	// "MLKEM768", ...). Required for PopECDH, PopKEM and PopHPKE; for PopSig
	// optional (when set, the token's key type must match).
	KeyType string
	// PubKey is the key's public key as key.pubkey.primary has it (keymgmt/get
	// or an earlier attestation; NIST compressed SEC1). Required for PopKEM and
	// PopHPKE; optional otherwise. When set, the token must carry this key.
	PubKey []byte
	// Bind is caller data bound into the nonce (1..64 B, for example a
	// WireGuard public key): the nonce is BindNonce(r, Bind) for 32 random
	// bytes r, kept in AttestState.BindRandom. nil: 32 random bytes.
	Bind []byte
}

// AttestState is what PrepareAttestation keeps for VerifyAttestation: the
// challenge and, for the MAC and HPKE proofs, the verifier secret (an
// ephemeral ECDH key, an ML-KEM shared secret, an HPKE export). It is not
// serialized; keep it in memory and Wipe it when done.
type AttestState struct {
	Aud        string
	Nonce      []byte
	KID        string
	Pop        PopMethod
	KeyType    string
	PubKey     []byte
	Bind       []byte
	BindRandom []byte

	ephPriv    *ecdh.PrivateKey // ecdh
	ephPub     []byte           // ecdh: firmware form (NIST compressed, X25519 raw)
	kemSS      []byte           // kem
	kemCT      []byte           // kem
	hpkeExport []byte           // hpke: the expected pop.export
}

// Wipe forgets the verifier secret. The state verifies no PoP afterwards.
func (s *AttestState) Wipe() {
	if s == nil {
		return
	}
	s.ephPriv = nil
	zeroBytes(s.kemSS)
	zeroBytes(s.hpkeExport)
	s.kemSS, s.hpkeExport = nil, nil
}

// PrepareAttestation makes a fresh challenge: a 32-byte nonce and, for a PoP,
// the verifier side of the proof. Pass the AttestOpts to Client.Attest and
// keep the state for VerifyAttestation.
//
// An algorithm the Go SDK cannot handle (ECDH SECP256K1 / CURVE448, KEM
// MLKEM512, HPKE CURVE448 / MLKEM512) gives an error with Code "unsupported":
// AttestService.Challenge makes the same challenge on attest.encedo.com.
func PrepareAttestation(opts AttestPrepareOpts) (AttestOpts, *AttestState, error) {
	const op = "PrepareAttestation"
	bad := func(format string, v ...interface{}) (AttestOpts, *AttestState, error) {
		return AttestOpts{}, nil, &HemError{Message: op + ": " + fmt.Sprintf(format, v...), Code: "invalid_arg"}
	}
	if !printableASCII(opts.Aud, 64) {
		return bad("aud is required, 1..64 printable ASCII")
	}
	if opts.Pop != "" && opts.KID == "" {
		return bad("a proof of possession needs a KID")
	}
	if opts.Bind != nil && (len(opts.Bind) < 1 || len(opts.Bind) > 64) {
		return bad("bind is 1..64 bytes")
	}
	st := &AttestState{Aud: opts.Aud, KID: strings.ToLower(opts.KID), Pop: opts.Pop, KeyType: opts.KeyType,
		PubKey: append([]byte(nil), opts.PubKey...), Bind: append([]byte(nil), opts.Bind...)}
	if len(st.PubKey) == 0 {
		st.PubKey = nil
	}
	if len(st.Bind) == 0 {
		st.Bind = nil
	}
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return AttestOpts{}, nil, &HemError{Message: op + ": " + err.Error(), Code: "rng_error"}
	}
	if st.Bind != nil {
		st.BindRandom, st.Nonce = random, BindNonce(random, st.Bind)
	} else {
		st.Nonce = random
	}
	req := AttestOpts{Nonce: st.Nonce, Aud: opts.Aud, KID: opts.KID, IncludeMetadata: opts.IncludeMetadata,
		Scope: append([]string(nil), opts.Scope...)}
	if len(req.Scope) == 0 {
		req.Scope = nil
	}

	switch opts.Pop {
	case "":
	case PopSig:
		req.Pop = &AttestPop{}
	case PopECDH:
		var curve ecdh.Curve
		switch {
		case opts.KeyType == "CURVE25519":
			curve = ecdh.X25519()
		case attestNIST[opts.KeyType].ecdh != nil:
			curve = attestNIST[opts.KeyType].ecdh
		case opts.KeyType == "SECP256K1" || opts.KeyType == "CURVE448":
			return AttestOpts{}, nil, errPopUnsupported(op, "an ECDH PoP of "+opts.KeyType)
		default:
			return bad("an ECDH PoP needs KeyType SECP256R1, SECP384R1, SECP521R1 or CURVE25519, got %q", opts.KeyType)
		}
		eph, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return AttestOpts{}, nil, &HemError{Message: op + ": " + err.Error(), Code: "rng_error"}
		}
		st.ephPriv, st.ephPub = eph, eph.PublicKey().Bytes()
		if curve != ecdh.X25519() {
			st.ephPub = nistCompressed(st.ephPub)
		}
		req.Pop = &AttestPop{VerifierEphPub: st.ephPub}
	case PopKEM:
		if opts.KeyType == "MLKEM512" {
			return AttestOpts{}, nil, errPopUnsupported(op, "a KEM PoP of MLKEM512")
		}
		if opts.KeyType != "MLKEM768" && opts.KeyType != "MLKEM1024" {
			return bad("a KEM PoP needs KeyType MLKEM768 or MLKEM1024, got %q", opts.KeyType)
		}
		var err error
		if opts.KeyType == "MLKEM768" {
			var ek *mlkem.EncapsulationKey768
			if ek, err = mlkem.NewEncapsulationKey768(opts.PubKey); err == nil {
				st.kemSS, st.kemCT = ek.Encapsulate()
			}
		} else {
			var ek *mlkem.EncapsulationKey1024
			if ek, err = mlkem.NewEncapsulationKey1024(opts.PubKey); err == nil {
				st.kemSS, st.kemCT = ek.Encapsulate()
			}
		}
		if err != nil {
			return bad("PubKey is not an %s public key: %v", opts.KeyType, err)
		}
		req.Pop = &AttestPop{Ciphertext: st.kemCT}
	case PopHPKE:
		suite, ok := attestHPKESuite[opts.KeyType]
		if !ok {
			return bad("an HPKE PoP needs KeyType SECP256R1, SECP384R1, SECP521R1, CURVE25519, MLKEM768 or MLKEM1024, got %q", opts.KeyType)
		}
		if _, err := hpkeKEMByID(suite[0]); err != nil {
			return AttestOpts{}, nil, errPopUnsupported(op, "an HPKE PoP of "+opts.KeyType)
		}
		pk, err := hpkePublicKey(opts.KeyType, opts.PubKey)
		if err != nil {
			return bad("PubKey: %v", err)
		}
		info := concatBytes(canonField([]byte(popPrefixHPKE)), canonField([]byte(opts.Aud)), canonField(pk), canonField(st.Nonce))
		enc, ctx, err := hpkeSetupBaseS(suite[0], suite[1], hpkeAEADExportOnly, pk, info, nil)
		if err != nil {
			return bad("PubKey is not an %s public key: %v", opts.KeyType, err)
		}
		if st.hpkeExport, err = ctx.export([]byte("pop"), 32); err != nil {
			return bad("%v", err)
		}
		req.Pop = &AttestPop{Enc: enc}
	default:
		return bad("pop is sig, ecdh, kem or hpke, got %q", opts.Pop)
	}
	return req, st, nil
}

// AttestVerifyOpts tunes VerifyAttestation.
type AttestVerifyOpts struct {
	Now time.Time // zero: the local clock
	// Leeway for iat / exp: 0 is DefaultAttestLeeway (300 s), negative none.
	Leeway time.Duration
	// StrictTime fails "expired" (now past exp + leeway) and "not_yet_valid"
	// (iat past now + leeway). Without it both are only reported: the nonce of
	// PrepareAttestation already binds a token to its request, and a device
	// whose clock was never set counts iat from power-up.
	StrictTime bool
	// The login context (DEV-511): RequireAuth fails "auth" without an auth
	// block; Org fails "org" unless the login came from this Origin (compared
	// exactly); MaxAge fails "age" when the login started longer ago. Zero
	// values check nothing.
	RequireAuth bool
	Org         string
	MaxAge      time.Duration
}

// AttestPopResult says what came of the proof of possession.
type AttestPopResult struct {
	Method string // "signature", "mac", "export"; "" when the token has none
	// Result: "ok", "fail", "unsupported" (an algorithm the SDK cannot check),
	// "unchecked" (a MAC or export without the state that asked for it - no
	// verifier secret to check it with), "none".
	Result string
}

// AttestResult is what VerifyAttestation found. The checks that failed are
// named in Failed: format, alg, typ, jwk, kid, signature, iss, aud, nonce,
// times, jti, scope, key, pop, pop_unsupported, auth, org, age, and with
// StrictTime expired, not_yet_valid. Details holds the reason where there is
// more to say (scope: the rule of the firmware 1.4 scope claim that broke).
type AttestResult struct {
	OK          bool
	Failed      []string
	Details     map[string]string
	Expired     bool   // past exp + leeway
	NotYetValid bool   // iat past now + leeway
	SKID        string // hex SHA-1 of the device key 04||X||Y: what the registry is keyed by
	SKID256     string // hex SHA-256 of the same
	Point       []byte // the device key, 04||X||Y, for VerifyDeviceCertificate
	Header      map[string]interface{}
	Claims      AttestationClaims
	Pop         AttestPopResult
	Auth        *AttestationAuth // the auth block, when present and well formed
	AuthTime    int64            // iat - auth.age: when the login started (device clock)
}

var (
	uuid4Re  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	keyKidRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	akidRe   = regexp.MustCompile(`^(?i)([0-9a-f]{32}|[0-9a-f]{40})$`)
)

// attestationText is the token of a bare JWT or of the device's reply
// {"attestation": "..."} pasted as it is.
func attestationText(jwt string) string {
	s := strings.TrimSpace(jwt)
	if strings.HasPrefix(s, "{") {
		var reply struct {
			Attestation string `json:"attestation"`
		}
		if json.Unmarshal([]byte(s), &reply) == nil {
			return strings.TrimSpace(reply.Attestation)
		}
		return ""
	}
	return s
}

func decodeJSONObject(b []byte) (map[string]interface{}, bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]interface{}
	if dec.Decode(&m) != nil || m == nil || dec.More() {
		return nil, false
	}
	return m, true
}

// jsonInt is a JSON integer literal (PHP is_int, JS Number.isInteger).
func jsonInt(v interface{}) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok || strings.ContainsAny(string(n), ".eE") {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

func b64Std(v interface{}) ([]byte, bool) {
	s, ok := v.(string)
	if !ok || s == "" {
		return nil, false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	return b, err == nil
}

// VerifyAttestation checks an attestation token on its own - no network.
// Without state the token is checked for itself (signature, kid, issuer,
// claims, scope rules, a signature PoP against the token's own aud and nonce);
// with the state from PrepareAttestation also that it answers that challenge:
// aud, nonce, the key, and its proof of possession.
//
// jwt is the token or the device's reply {"attestation": "..."}. The result is
// filled as far as the token could be read; the error is nil exactly when
// result.OK, else a *HemError naming the failed checks - Code "unsupported"
// when the asked PoP uses an algorithm the SDK cannot check (see
// PrepareAttestation), "attest_invalid" otherwise.
//
// The device key is only as good as its certificate: VerifyDeviceCertificate
// (or AttestService.Validate) ties result.Point to Encedo.
func VerifyAttestation(jwt string, state *AttestState, opts AttestVerifyOpts) (AttestResult, error) {
	v := &attestVerifier{r: AttestResult{Details: map[string]string{}, Pop: AttestPopResult{Result: "none"}}, st: state, opts: opts}
	v.run(jwt)
	return v.finish()
}

type attestVerifier struct {
	r    AttestResult
	st   *AttestState
	opts AttestVerifyOpts
	body map[string]interface{}
}

func (v *attestVerifier) fail(name, detail string) {
	for _, f := range v.r.Failed {
		if f == name {
			return
		}
	}
	v.r.Failed = append(v.r.Failed, name)
	if detail != "" {
		v.r.Details[name] = detail
	}
}

func (v *attestVerifier) check(name string, pass bool, detail string) bool {
	if !pass {
		v.fail(name, detail)
	}
	return pass
}

func (v *attestVerifier) finish() (AttestResult, error) {
	r := v.r
	r.OK = len(r.Failed) == 0
	if r.OK {
		return r, nil
	}
	parts := make([]string, 0, len(r.Failed))
	for _, f := range r.Failed {
		if d := r.Details[f]; d != "" && f != "pop_unsupported" {
			parts = append(parts, f+" ("+d+")")
		} else {
			parts = append(parts, f)
		}
	}
	if d, ok := r.Details["pop_unsupported"]; ok {
		return r, &HemError{Message: "attestation: " + d + "; failed: " + strings.Join(parts, ", "), Code: "unsupported"}
	}
	return r, &HemError{Message: "attestation: failed: " + strings.Join(parts, ", "), Code: "attest_invalid"}
}

func (v *attestVerifier) run(jwt string) {
	parts := strings.Split(attestationText(jwt), ".")
	if !v.check("format", len(parts) == 3, "not three segments") {
		return
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	bb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	hdr, ok1 := decodeJSONObject(hb)
	body, ok2 := decodeJSONObject(bb)
	if !v.check("format", err1 == nil && err2 == nil && err3 == nil && ok1 && ok2, "segments not base64url JSON") {
		return
	}
	v.r.Header, v.body = hdr, body
	_ = json.Unmarshal(bb, &v.r.Claims) // best effort: the checks below read body
	_ = json.Unmarshal(bb, &v.r.Claims.Raw)
	v.r.Claims.fillBlocks()

	// The device key: header jwk, kid = its hash, ES256 over header.body.
	v.check("alg", hdr["alg"] == "ES256", "")
	v.check("typ", hdr["typ"] == AttestTyp, "")
	jwk, _ := hdr["jwk"].(map[string]interface{})
	xs, _ := jwk["x"].(string)
	ys, _ := jwk["y"].(string)
	x, errX := base64.RawURLEncoding.DecodeString(xs)
	y, errY := base64.RawURLEncoding.DecodeString(ys)
	if !v.check("jwk", jwk != nil && jwk["kty"] == "EC" && jwk["crv"] == "P-256" && errX == nil && errY == nil && len(x) == 32 && len(y) == 32, "") {
		return
	}
	point := concatBytes([]byte{4}, x, y)
	if _, err := ecdh.P256().NewPublicKey(point); !v.check("jwk", err == nil, "point not on P-256") {
		return
	}
	s1, s256 := sha1.Sum(point), sha256.Sum256(point)
	v.r.Point, v.r.SKID, v.r.SKID256 = point, hex.EncodeToString(s1[:]), hex.EncodeToString(s256[:])
	kid, _ := hdr["kid"].(string)
	kid = strings.ToLower(kid)
	v.check("kid", kid == v.r.SKID || kid == v.r.SKID256, "header kid is not the hash of jwk")
	v.check("signature", verifyECDSARaw(attestNIST["SECP256R1"].curve, sha256.New, point, []byte(parts[0]+"."+parts[1]), sig), "")

	// The claims (attest.encedo.com lib/verify.php attest_check).
	v.check("iss", body["iss"] == AttestIssuer, "")
	aud, _ := body["aud"].(string)
	v.check("aud", printableASCII(aud, 64), "not 1..64 printable ASCII")
	nonce, ok := b64Std(body["nonce"])
	v.check("nonce", ok && len(nonce) >= 32 && len(nonce) <= 64, "not base64 of 32..64 bytes")
	iat, okI := jsonInt(body["iat"])
	exp, okE := jsonInt(body["exp"])
	v.check("times", okI && okE && exp > iat, "iat / exp")
	jti, _ := body["jti"].(string)
	v.check("jti", uuid4Re.MatchString(jti), "not a UUID v4")
	if why := attestScopeCheck(body); why != "" {
		v.fail("scope", why)
	}
	key, keyIsMap := body["key"].(map[string]interface{})
	if kv, present := body["key"]; present && kv != nil {
		kid, _ := key["kid"].(string)
		_, typeOK := key["type"].(string)
		v.check("key", keyIsMap && keyKidRe.MatchString(kid) && typeOK && phpIsArray(key["modes"]), "malformed key block")
	}

	// The challenge.
	if st := v.st; st != nil {
		v.check("aud", aud == st.Aud, "not the challenge's")
		v.check("nonce", ok && subtle.ConstantTimeCompare(nonce, st.Nonce) == 1, "not the challenge's")
		if st.KID != "" {
			kid, _ := key["kid"].(string)
			v.check("key", keyIsMap && strings.ToLower(kid) == st.KID, "not the key asked for")
			if typ, _ := key["type"].(string); st.KeyType != "" {
				v.check("key", typ == st.KeyType, fmt.Sprintf("type %s, asked %s", typ, st.KeyType))
			}
			if pub, _ := b64Std(mapPath(key, "pubkey", "primary")); st.PubKey != nil {
				v.check("key", bytes.Equal(pub, st.PubKey), "not the public key asked for")
			}
		}
	}
	v.checkPop(key, aud, nonce)

	// The login context (DEV-511).
	if a, present := body["auth"]; present {
		if v.check("auth", attestAuthValid(a), "malformed auth block") && v.r.Claims.Auth != nil {
			v.r.Auth = v.r.Claims.Auth
			v.r.Auth.AKID = strings.ToLower(v.r.Auth.AKID)
			v.r.AuthTime = iat - v.r.Auth.Age
		}
	} else if v.opts.RequireAuth {
		v.fail("auth", "no auth block")
	}
	if v.opts.Org != "" {
		v.check("org", v.r.Auth != nil && v.r.Auth.Org == v.opts.Org, "")
	}
	if v.opts.MaxAge > 0 {
		v.check("age", v.r.Auth != nil && v.r.Auth.Age <= int64(v.opts.MaxAge/time.Second), "")
	}

	// Time: reported; failed only with StrictTime.
	now := v.opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	leeway := v.opts.Leeway
	if leeway == 0 {
		leeway = DefaultAttestLeeway
	} else if leeway < 0 {
		leeway = 0
	}
	lw := int64(leeway / time.Second)
	if okI && okE {
		v.r.Expired = now.Unix() > exp+lw
		v.r.NotYetValid = iat > now.Unix()+lw
		if v.opts.StrictTime {
			v.check("expired", !v.r.Expired, "")
			v.check("not_yet_valid", !v.r.NotYetValid, "")
		}
	}
}

func mapPath(m map[string]interface{}, path ...string) interface{} {
	var cur interface{} = m
	for _, p := range path {
		mm, ok := cur.(map[string]interface{})
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}

// checkPop checks the pop block: without a state what the token alone allows
// (a signature against its own aud and nonce, a MAC / export by its length);
// with the state that asked for a PoP, that proof against the verifier secret.
func (v *attestVerifier) checkPop(key map[string]interface{}, aud string, nonce []byte) {
	asked := PopMethod("")
	if v.st != nil && v.st.KID != "" {
		asked = v.st.Pop
	}
	want := map[PopMethod]string{PopSig: "signature", PopECDH: "mac", PopKEM: "mac", PopHPKE: "export"}[asked]
	raw, present := v.body["pop"]
	if !present || raw == nil {
		if asked != "" {
			v.r.Pop = AttestPopResult{Method: want, Result: "fail"}
			v.fail("pop", "the token has no pop")
		}
		return
	}
	pop, isMap := raw.(map[string]interface{})
	if !isMap || key == nil {
		v.r.Pop.Result = "fail"
		v.fail("pop", "pop without key")
		return
	}
	// The order of lib/verify.php: signature, mac, export.
	method := ""
	for _, m := range []string{"signature", "mac", "export"} {
		if p, ok := pop[m]; ok && p != nil {
			method = m
			break
		}
	}
	v.r.Pop.Method = method
	failPop := func(why string) {
		v.r.Pop.Result = "fail"
		v.fail("pop", why)
	}
	if method == "" {
		failPop("empty pop block")
		return
	}
	if asked != "" && method != want {
		failPop(fmt.Sprintf("pop.%s, asked %s", method, asked))
		return
	}
	value, ok := b64Std(pop[method])
	if !ok {
		failPop("pop." + method + " is not base64")
		return
	}
	typ, _ := key["type"].(string)
	pub, okPub := b64Std(mapPath(key, "pubkey", "primary"))
	if v.st != nil && asked != "" {
		aud, nonce = v.st.Aud, v.st.Nonce // the challenge's (the claims were compared above)
	}

	switch method {
	case "signature":
		if !okPub {
			failPop("no key.pubkey.primary")
			return
		}
		msg := concatBytes(canonField([]byte(popPrefixSig)), canonField([]byte(aud)), canonField(pub), canonField(nonce))
		var good bool
		switch {
		case attestNIST[typ].curve != nil:
			u, err := nistUncompressed(typ, pub)
			good = err == nil && verifyECDSARaw(attestNIST[typ].curve, attestNIST[typ].hash, u, msg, value)
		case typ == "ED25519":
			good = len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, msg, value)
		case attestSigUnsupported[typ]:
			v.r.Pop.Result = "unsupported"
			if asked != "" {
				v.fail("pop_unsupported", errPopUnsupported("VerifyAttestation", "a signature PoP of "+typ).(*HemError).Message)
			} else {
				v.r.Details["pop"] = "a signature PoP of " + typ + ": not checked (unsupported)"
			}
			return
		default:
			failPop("a signature PoP of key type " + typ)
			return
		}
		if !good {
			failPop("pop.signature does not verify")
			return
		}
		v.r.Pop.Result = "ok"
	case "mac", "export":
		if len(value) != 32 {
			failPop("pop." + method + " is not 32 bytes")
			return
		}
		if asked == "" {
			v.r.Pop.Result = "unchecked"
			return
		}
		if !okPub {
			failPop("no key.pubkey.primary")
			return
		}
		var expect []byte
		var err error
		switch asked {
		case PopECDH:
			expect, err = v.st.ecdhMac(pub)
		case PopKEM:
			expect, err = v.st.kemMac(pub)
		case PopHPKE:
			expect, err = v.st.hpkeExport, nil
			if expect == nil {
				err = fmt.Errorf("no verifier secret (wiped?)")
			}
		}
		if err != nil {
			failPop(err.Error())
			return
		}
		if !hmac.Equal(expect, value) {
			failPop("pop." + method + " differs")
			return
		}
		v.r.Pop.Result = "ok"
	}
}

// ecdhMac is the expected pop.mac of an ECDH-MAC PoP: ss = ECDH(eph, pub),
// mac_key = HKDF-SHA256(ss, salt = nonce, info = cn(prefix)||cn(aud)||cn(pub)),
// mac = HMAC-SHA256(mac_key, info || cn(nonce) || cn(verifier_eph_pub)).
func (s *AttestState) ecdhMac(pub []byte) ([]byte, error) {
	if s.ephPriv == nil {
		return nil, fmt.Errorf("no verifier secret (wiped?)")
	}
	raw := pub
	if s.ephPriv.Curve() != ecdh.X25519() {
		var err error
		if raw, err = nistUncompressed(s.KeyType, pub); err != nil {
			return nil, err
		}
	}
	peer, err := s.ephPriv.Curve().NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("key.pubkey.primary is not a %s key", s.KeyType)
	}
	ss, err := s.ephPriv.ECDH(peer)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(ss)
	return popMac(popPrefixECDH, ss, s.Aud, pub, s.Nonce, s.ephPub)
}

// kemMac is the expected pop.mac of a KEM-MAC PoP: as ecdhMac with the ML-KEM
// shared secret, prefix "...:kem" and cn(SHA-256(ciphertext)) last.
func (s *AttestState) kemMac(pub []byte) ([]byte, error) {
	if s.kemSS == nil {
		return nil, fmt.Errorf("no verifier secret (wiped?)")
	}
	h := sha256.Sum256(s.kemCT)
	return popMac(popPrefixKEM, s.kemSS, s.Aud, pub, s.Nonce, h[:])
}

func popMac(prefix string, ss []byte, aud string, pub, nonce, last []byte) ([]byte, error) {
	info := concatBytes(canonField([]byte(prefix)), canonField([]byte(aud)), canonField(pub))
	macKey, err := hkdf.Key(sha256.New, ss, nonce, string(info), 32)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(macKey)
	m := hmac.New(sha256.New, macKey)
	m.Write(info)
	m.Write(canonField(nonce))
	m.Write(canonField(last))
	return m.Sum(nil), nil
}

// verifyECDSARaw verifies a raw r||s ECDSA signature by the point 04||X||Y.
func verifyECDSARaw(curve elliptic.Curve, h func() hash.Hash, point, msg, sig []byte) bool {
	size := (curve.Params().BitSize + 7) / 8
	if len(sig) != 2*size || len(point) != 1+2*size || point[0] != 4 {
		return false
	}
	pub := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(point[1 : 1+size]), Y: new(big.Int).SetBytes(point[1+size:])}
	d := h()
	d.Write(msg)
	return ecdsa.Verify(pub, d.Sum(nil), new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:]))
}

// attestAuthValid: the auth block (DEV-511) as the JS SDK checks it - v 1,
// iat, age >= 0, mth pwd | ext, tts bool, org a string, actx an object;
// ext: akid 32 / 40 hex; pwd: no akid, no actx.
func attestAuthValid(raw interface{}) bool {
	a, ok := raw.(map[string]interface{})
	if !ok {
		return false
	}
	ver, okV := jsonInt(a["v"])
	_, okI := jsonInt(a["iat"])
	age, okA := jsonInt(a["age"])
	if !okV || ver != 1 || !okI || !okA || age < 0 {
		return false
	}
	mth := a["mth"]
	if mth != "pwd" && mth != "ext" {
		return false
	}
	if _, ok := a["tts"].(bool); !ok {
		return false
	}
	if org, present := a["org"]; present {
		if _, ok := org.(string); !ok {
			return false
		}
	}
	actx, hasActx := a["actx"]
	if hasActx {
		if _, ok := actx.(map[string]interface{}); !ok {
			return false
		}
	}
	akid, hasAkid := a["akid"]
	if mth == "ext" {
		s, ok := akid.(string)
		return ok && akidRe.MatchString(s)
	}
	return !hasAkid && !hasActx
}

// -- The scope rules (firmware 1.4: DEV-542, DEV-544) --------------------------
//
// Ported from attest.encedo.com lib/verify.php scope_check / host_check, rule
// for rule and with the same reasons. PHP's arrays are both JSON arrays and
// objects; phpIsArray / phpList follow json_decode(..., true): an empty JSON
// object is an empty list there.

var scopeItems = map[string]bool{"key": true, "assurance": true, "device": true, "auth": true, "metadata": true, "host": true}

func phpIsArray(v interface{}) bool {
	switch v.(type) {
	case map[string]interface{}, []interface{}:
		return true
	}
	return false
}

func phpList(v interface{}) ([]interface{}, bool) {
	switch x := v.(type) {
	case []interface{}:
		return x, true
	case map[string]interface{}:
		if len(x) == 0 {
			return nil, true
		}
	}
	return nil, false
}

// attestScopeCheck: the blocks of the body against its "scope" claim (the
// items the HEM granted); "" if they agree, else why not.
//
// No scope claim: a full token (FW 1.3, or 1.4 asked without scope) - device
// block with hwv / fwv. With scope: "device" = the full device block;
// "assurance" = device {"assurance": "hard"|"soft"} and nothing else (never
// both); neither = no device block. A block, or key.label / key.descr
// ("metadata"), present but not granted makes the token invalid. "key" may be
// granted without a key block; "auth" is listed only when the block was
// given. "host" listed = the host block present (attestHostCheck); a host
// block needs a scope claim.
func attestScopeCheck(body map[string]interface{}) string {
	dev, _ := body["device"].(map[string]interface{})
	_, okH := dev["hwv"].(string)
	_, okF := dev["fwv"].(string)
	full := dev != nil && okH && okF
	_, hasHost := body["host"]
	rawScope, hasScope := body["scope"]
	if !hasScope {
		if !full {
			return "device"
		}
		if hasHost {
			return "host without scope"
		}
		return ""
	}
	list, ok := phpList(rawScope)
	if !ok || len(list) < 1 || len(list) > 8 {
		return "scope"
	}
	granted := map[string]bool{}
	for _, it := range list {
		s, ok := it.(string)
		if !ok || !scopeItems[s] {
			return "scope: unknown item"
		}
		if granted[s] {
			return "scope: repeated item"
		}
		granted[s] = true
	}
	if granted["assurance"] && granted["device"] {
		return "scope: assurance with device"
	}
	_, hasDevice := body["device"]
	switch {
	case granted["device"]:
		if !full {
			return "device"
		}
	case granted["assurance"]:
		a, _ := dev["assurance"].(string)
		if dev == nil || len(dev) != 1 || (a != "hard" && a != "soft") {
			return "device: assurance only"
		}
	case hasDevice:
		return "device not in scope"
	}
	auth, hasAuth := body["auth"]
	if granted["auth"] != hasAuth {
		if granted["auth"] {
			return "auth in scope, no auth block"
		}
		return "auth not in scope"
	}
	if granted["auth"] && !phpIsArray(auth) {
		return "auth"
	}
	if _, hasKey := body["key"]; hasKey && !granted["key"] {
		return "key not in scope"
	}
	if key, ok := body["key"].(map[string]interface{}); ok {
		_, l := key["label"]
		_, d := key["descr"]
		if (l || d) && !granted["metadata"] {
			return "key metadata not in scope"
		}
	}
	if granted["host"] != hasHost {
		if granted["host"] {
			return "host in scope, no host block"
		}
		return "host not in scope"
	}
	if granted["host"] {
		return attestHostCheck(body["host"])
	}
	return ""
}

var hostLabelRe = regexp.MustCompile(`(?i)^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.ence\.do$`)

// attestHostCheck: the host block (DEV-544) - the module's hostname, its
// bridge (only with allow_bridge: true; hostname <label>.ence.do -> bridge
// <label>.go.ence.do) and, when the attestation was asked over TLS, the
// certificate served on that connection (SAN DNS names, at most 8; SHA-256 of
// the SPKI DER).
func attestHostCheck(raw interface{}) string {
	h, ok := raw.(map[string]interface{})
	if !ok || len(h) == 0 {
		return "host"
	}
	hostname, ok := h["hostname"].(string)
	if !ok || hostname == "" {
		return "host.hostname"
	}
	allow, ok := h["allow_bridge"].(bool)
	if !ok {
		return "host.allow_bridge"
	}
	bridge, hasBridge := h["bridge"]
	if allow != hasBridge {
		if allow {
			return "host: allow_bridge, no bridge"
		}
		return "host: bridge, not allowed"
	}
	if allow {
		m := hostLabelRe.FindStringSubmatch(hostname)
		if m == nil {
			return "host: bridge, hostname not <label>.ence.do"
		}
		if b, ok := bridge.(string); !ok || b != m[1]+".go.ence.do" {
			return "host.bridge"
		}
	}
	rawTLS, hasTLS := h["tls"]
	if !hasTLS {
		return ""
	}
	t, _ := rawTLS.(map[string]interface{})
	names, ok := phpList(t["names"])
	if t == nil || !ok || len(names) > 8 {
		return "host.tls.names"
	}
	for _, n := range names {
		if s, ok := n.(string); !ok || s == "" {
			return "host.tls.names"
		}
	}
	if spki, present := t["spki_sha256"]; present {
		s, _ := spki.(string)
		d, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(d) != 32 || base64.StdEncoding.EncodeToString(d) != s {
			return "host.tls.spki_sha256"
		}
	}
	return ""
}
