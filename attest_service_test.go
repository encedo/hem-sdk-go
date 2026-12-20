package hem

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeAttest is attest.encedo.com as the challenge API spec describes it,
// its verifier being the SDK's own (PrepareAttestation / VerifyAttestation).
type fakeAttest struct {
	t          *testing.T
	mu         sync.Mutex
	challenges map[string]*AttestState
	bodies     map[string]map[string]interface{} // the last body per path
	hits       map[string]int
	pki        []AttestCACert
	status     int    // a forced HTTP status for the next request (429, 503)
	errBody    string // its body
}

func newFakeAttest(t *testing.T) (*fakeAttest, *AttestService) {
	f := &fakeAttest{t: t, challenges: map[string]*AttestState{}, bodies: map[string]map[string]interface{}{}, hits: map[string]int{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, NewAttestService(srv.URL+"/", AttestServiceConfig{HTTPClient: srv.Client()})
}

func (f *fakeAttest) reply(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeAttest) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits[r.Method+" "+r.URL.Path]++
	var body map[string]interface{}
	if r.Method == "POST" {
		if r.Header.Get("Content-Type") != "application/json" {
			f.t.Errorf("Content-Type %q", r.Header.Get("Content-Type"))
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			f.reply(w, 400, map[string]string{"error": "expected a JSON object"})
			return
		}
		f.bodies[r.URL.Path] = body
	}
	if f.status != 0 {
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(f.errBody))
		f.status = 0
		return
	}
	switch {
	case r.URL.Path == "/v1/device/challenge":
		f.challenge(w, body)
	case r.URL.Path == "/v1/device/validate":
		f.validate(w, body)
	case r.URL.Path == "/v1/device/pki":
		f.reply(w, 200, map[string]interface{}{"certificates": f.pki})
	case strings.HasPrefix(r.URL.Path, "/v1/device/skid/"):
		f.reply(w, 200, map[string]bool{"known": strings.HasSuffix(r.URL.Path, "/"+strings.Repeat("ab", 20))})
	default:
		f.reply(w, 404, map[string]string{"error": "not found"})
	}
}

func (f *fakeAttest) challenge(w http.ResponseWriter, in map[string]interface{}) {
	str := func(k string) string { s, _ := in[k].(string); return s }
	dec := func(k string) []byte {
		if str(k) == "" {
			return nil
		}
		b, _ := base64.StdEncoding.DecodeString(str(k))
		return b
	}
	opts := AttestPrepareOpts{Aud: str("aud"), KID: str("kid"), Pop: PopMethod(str("pop")), KeyType: str("type"), PubKey: dec("pubkey"), Bind: dec("bind")}
	req, st, err := PrepareAttestation(opts)
	if err != nil {
		f.reply(w, 400, map[string]string{"error": err.Error()})
		return
	}
	id := hex.EncodeToString(randomBytes(f.t, 16))
	f.challenges[id] = st
	out := map[string]interface{}{"nonce": base64.StdEncoding.EncodeToString(req.Nonce), "aud": req.Aud}
	if req.KID != "" {
		out["kid"] = strings.ToLower(req.KID)
	}
	if p := req.Pop; p != nil {
		args := map[string]string{}
		for name, v := range map[string][]byte{"verifier_eph_pub": p.VerifierEphPub, "ciphertext": p.Ciphertext, "enc": p.Enc} {
			if len(v) > 0 {
				args[name] = base64.StdEncoding.EncodeToString(v)
			}
		}
		out["pop_args"] = args
	}
	f.reply(w, 200, map[string]interface{}{"challenge": id, "expires": time.Now().Unix() + 300, "request": out})
}

func (f *fakeAttest) validate(w http.ResponseWriter, in map[string]interface{}) {
	jwt, _ := in["jwt"].(string)
	id, hasChallenge := in["challenge"].(string)
	st := f.challenges[id]
	delete(f.challenges, id) // used once, whatever the outcome
	if hasChallenge && st == nil {
		f.reply(w, 200, map[string]string{"status": "invalid", "challenge": "unknown"})
		return
	}
	res, err := VerifyAttestation(jwt, st, AttestVerifyOpts{})
	if err != nil {
		f.reply(w, 200, map[string]string{"status": "invalid"})
		return
	}
	out := map[string]interface{}{"status": "valid_unverified", "expired": res.Expired}
	if res.Claims.Scope != nil {
		out["scope"] = res.Claims.Scope
	}
	if hasChallenge {
		out["pop"], out["skid"] = map[string]string{"": "none"}[res.Pop.Method]+res.Pop.Method, res.SKID
		if k := res.Claims.Raw["key"]; k != nil {
			km := k.(map[string]interface{})
			out["key"] = map[string]interface{}{"kid": km["kid"], "type": km["type"], "pubkey": km["pubkey"]}
		}
		if st.Bind != nil {
			out["bind"] = base64.StdEncoding.EncodeToString(st.Bind)
		}
	}
	f.reply(w, 200, out)
}

// The challenge mode end to end: Challenge, the device answers the request,
// Validate with the challenge; the challenge serves once.
func TestAttestServiceChallengeFlow(t *testing.T) {
	f, svc := newFakeAttest(t)
	ctx := context.Background()
	dev := newSimDevice(t)
	k := newSimKey(t, "MLKEM768", PopKEM)
	bind := []byte("wg public key")
	ch, err := svc.Challenge(ctx, AttestChallengeOpts{Aud: "wg2.ence.do", KID: strings.ToUpper(testKID), Pop: PopKEM, KeyType: "MLKEM768", PubKey: k.pub, Bind: bind})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]interface{}{"aud": "wg2.ence.do", "kid": strings.ToUpper(testKID), "pop": "kem", "type": "MLKEM768",
		"pubkey": base64.StdEncoding.EncodeToString(k.pub), "bind": base64.StdEncoding.EncodeToString(bind)}
	if !reflect.DeepEqual(f.bodies["/v1/device/challenge"], want) {
		t.Errorf("challenge body = %v", f.bodies["/v1/device/challenge"])
	}
	if len(ch.ID) != 32 || time.Until(ch.Expires) < 290*time.Second || len(ch.Request.Nonce) != 32 || ch.Request.KID != testKID ||
		ch.Request.Pop == nil || len(ch.Request.Pop.Ciphertext) != 1088 {
		t.Fatalf("challenge = %+v", ch)
	}

	// The request goes to the HEM as it is (Client.Attest), the answer to Validate.
	c, rec := serve(t, `{"attestation":"h.b.s"}`)
	if _, err := c.Attest(ctx, "tok", ch.Request); err != nil {
		t.Fatal(err)
	}
	if rec.body["kid"] != testKID || rec.body["pop_args"].(map[string]interface{})["ciphertext"] != b64raw(ch.Request.Pop.Ciphertext) {
		t.Errorf("HEM request = %v", rec.body)
	}
	jwt := dev.attest(t, ch.Request, k)
	v, err := svc.Validate(ctx, `{"attestation":"`+jwt+`"}`, nil, strings.ToUpper(ch.ID))
	if err != nil {
		t.Fatal(err)
	}
	if !v.Valid() || v.Status != "valid_unverified" || v.Pop != "mac" || v.SKID == "" || v.Key == nil || v.Key.Type != "MLKEM768" ||
		string(v.Key.PubKey.Primary) != string(k.pub) || string(v.Bind) != string(bind) || v.Raw["status"] != "valid_unverified" {
		t.Errorf("verdict = %+v", v)
	}
	if body := f.bodies["/v1/device/validate"]; body["jwt"] != jwt || body["challenge"] != ch.ID || body["crt"] != nil {
		t.Errorf("validate body = %v", body)
	}
	// Used up.
	v, err = svc.Validate(ctx, jwt, nil, ch.ID)
	if err != nil || v.Valid() || v.Challenge != "unknown" {
		t.Errorf("second use: %v, %+v", err, v)
	}

	// An unsupported algorithm locally is a challenge like any other here.
	if _, _, err := PrepareAttestation(AttestPrepareOpts{Aud: "v", KID: testKID, Pop: PopECDH, KeyType: "CURVE448"}); err == nil {
		t.Error("CURVE448 prepared locally")
	}
	if _, err := svc.Challenge(ctx, AttestChallengeOpts{Aud: "v", KID: testKID, Pop: PopSig}); err != nil {
		t.Errorf("sig challenge: %v", err)
	}
	if body := f.bodies["/v1/device/challenge"]; body["type"] != nil || body["pubkey"] != nil {
		t.Errorf("sig challenge body = %v", body)
	}
	ch, err = svc.Challenge(ctx, AttestChallengeOpts{Aud: "v"})
	if err != nil || ch.Request.Pop != nil || ch.Request.KID != "" {
		t.Errorf("device-only challenge: %v, %+v", err, ch)
	}
}

func TestAttestServiceValidateWithoutChallenge(t *testing.T) {
	f, svc := newFakeAttest(t)
	dev := newSimDevice(t)
	req, _, _ := PrepareAttestation(AttestPrepareOpts{Aud: "v"})
	crt := []byte{0x30, 0x03, 0x02, 0x01, 0x01} // sent as base64 DER
	v, err := svc.Validate(context.Background(), dev.attest(t, req, nil), crt, "")
	if err != nil || !v.Valid() || v.Pop != "" {
		t.Fatalf("%v, %+v", err, v)
	}
	if body := f.bodies["/v1/device/validate"]; body["crt"] != base64.StdEncoding.EncodeToString(crt) || body["challenge"] != nil {
		t.Errorf("body = %v", body)
	}
	if v, err := svc.Validate(context.Background(), "garbage", nil, ""); err != nil || v.Valid() {
		t.Errorf("garbage: %v, %+v", err, v)
	}
}

func TestAttestServiceChallengeRefusesBadRequests(t *testing.T) {
	f, svc := newFakeAttest(t)
	for name, o := range map[string]AttestChallengeOpts{
		"no aud":          {},
		"aud not ascii":   {Aud: "ząb"},
		"bad kid":         {Aud: "v", KID: "xyz"},
		"pop without kid": {Aud: "v", Pop: PopSig},
		"unknown pop":     {Aud: "v", KID: testKID, Pop: "mac"},
		"ecdh no type":    {Aud: "v", KID: testKID, Pop: PopECDH},
		"ecdh ed25519":    {Aud: "v", KID: testKID, Pop: PopECDH, KeyType: "ED25519"},
		"kem p256":        {Aud: "v", KID: testKID, Pop: PopKEM, KeyType: "SECP256R1", PubKey: []byte{1}},
		"hpke no pubkey":  {Aud: "v", KID: testKID, Pop: PopHPKE, KeyType: "CURVE448"},
		"long bind":       {Aud: "v", Bind: make([]byte, 65)},
		"empty bind":      {Aud: "v", Bind: []byte{}},
	} {
		var he *HemError
		if _, err := svc.Challenge(context.Background(), o); !errors.As(err, &he) || he.Code != "invalid_arg" {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if len(f.hits) != 0 {
		t.Errorf("requests were sent: %v", f.hits)
	}
}

// What the service refuses comes back with its status and its words.
func TestAttestServiceErrors(t *testing.T) {
	f, svc := newFakeAttest(t)
	ctx := context.Background()
	for _, c := range []struct {
		status int
		body   string
		code   string
		says   string
	}{
		{429, "", "http_429", ""},
		{503, `{"error":"busy"}`, "http_503", "busy"},
		{400, `{"error":"pubkey: not an MLKEM768 public key"}`, "http_400", "not an MLKEM768 public key"},
	} {
		f.status, f.errBody = c.status, c.body
		_, err := svc.Challenge(ctx, AttestChallengeOpts{Aud: "v"})
		var he *HemError
		if !errors.As(err, &he) || he.Code != c.code || he.Status != c.status || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%d: %v", c.status, err)
		}
	}
	// A reply that is not a challenge.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"challenge":"x","request":{"nonce":"short","aud":"v"}}`))
	}))
	defer srv.Close()
	if _, err := NewAttestService(srv.URL, AttestServiceConfig{}).Challenge(ctx, AttestChallengeOpts{Aud: "v"}); err == nil {
		t.Error("a malformed challenge was accepted")
	}
	if _, err := NewAttestService(srv.URL, AttestServiceConfig{}).Validate(ctx, "a.b.c", nil, ""); err == nil {
		t.Error("a reply without status was accepted")
	}
	// Unreachable.
	if _, err := NewAttestService("http://127.0.0.1:1", AttestServiceConfig{Timeout: time.Second}).PKI(ctx); err == nil {
		t.Error("no error from an unreachable service")
	}
}

// PKI is fetched once; VerifyDevice uses it.
func TestAttestServicePKIAndVerifyDevice(t *testing.T) {
	f, svc := newFakeAttest(t)
	p := newTestPKI(t)
	for _, c := range []*x509.Certificate{p.root, p.attestation, p.custody} {
		f.pki = append(f.pki, AttestCACert{Subject: c.Subject.String(), PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))})
	}
	devKey := ecKey(t)
	dev := p.issue("#0123TESTDEVICE", p.custody, devKey, false)
	opts := DeviceCertOpts{RootSHA256: fp(p.root), DeviceCASHA256: []string{fp(p.custody)}}
	for i := 0; i < 2; i++ {
		r, err := svc.VerifyDevice(context.Background(), pointOf(devKey), dev.Raw, opts)
		if err != nil || !r.OK || len(r.Chain) != 4 {
			t.Fatalf("VerifyDevice: %v, %+v", err, r)
		}
	}
	if f.hits["GET /v1/device/pki"] != 1 {
		t.Errorf("pki fetched %d times", f.hits["GET /v1/device/pki"])
	}
	// Against the pinned Encedo root the test chain fails at the root.
	if r, err := svc.VerifyDevice(context.Background(), pointOf(devKey), dev.Raw, DeviceCertOpts{DeviceCASHA256: opts.DeviceCASHA256}); err == nil || r.Reason != "root" {
		t.Errorf("pinned root: %v, %+v", err, r)
	}
	known, err := svc.SKIDKnown(context.Background(), strings.Repeat("AB", 20))
	if err != nil || !known || f.hits["GET /v1/device/skid/"+strings.Repeat("ab", 20)] != 1 {
		t.Errorf("SKIDKnown: %v %v %v", known, err, f.hits)
	}
	if _, err := svc.SKIDKnown(context.Background(), "abc"); err == nil {
		t.Error("a short skid was sent")
	}
}
