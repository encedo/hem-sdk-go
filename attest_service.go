package hem

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// -- Attestation level 2: attest.encedo.com ------------------------------------

// DefaultAttestURL is attest.encedo.com, the Encedo attestation service.
const DefaultAttestURL = "https://attest.encedo.com"

// AttestServiceConfig configures an AttestService. The zero value is usable.
type AttestServiceConfig struct {
	// HTTPClient sends the requests; nil is a client of its own.
	HTTPClient *http.Client
	// Timeout bounds one request: 0 is DefaultTimeout, negative none.
	Timeout time.Duration
	// Logf receives a line per request, as Config.Logf of the Client.
	Logf func(format string, v ...interface{})
}

// AttestService is a client of attest.encedo.com: the verdict on a token
// (Validate), the challenge mode in which the service holds the verifier
// secret of the proof of possession (Challenge), the Encedo CA certificates
// for checking a device certificate offline (PKI, VerifyDevice) and the
// registry of issued device keys (SKIDKnown). It is safe for concurrent use.
type AttestService struct {
	url     string
	hc      *http.Client
	timeout time.Duration
	logf    func(format string, v ...interface{})

	mu  sync.Mutex
	cas []AttestCACert
}

// NewAttestService makes a client of the service at url ("" is
// DefaultAttestURL).
func NewAttestService(url string, cfg AttestServiceConfig) *AttestService {
	if url == "" {
		url = DefaultAttestURL
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 {
		timeout = 0
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{}
	}
	return &AttestService{url: strings.TrimRight(url, "/"), hc: hc, timeout: timeout, logf: cfg.Logf}
}

// URL is the service's base URL.
func (a *AttestService) URL() string { return a.url }

func (a *AttestService) req(ctx context.Context, method, path string, body, out interface{}) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if a.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, a.timeout)
		defer cancel()
	}
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return &HemError{Message: fmt.Sprintf("marshal request body: %v", err), Code: "encode_error"}
		}
		rd = bytes.NewReader(data)
	}
	url := a.url + path
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return &HemError{Message: fmt.Sprintf("create request: %v", err), Code: "request_error"}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if a.logf != nil {
		a.logf("attest -> %s %s", method, url)
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		code := "network"
		switch ctx.Err() {
		case context.DeadlineExceeded:
			code = "timeout"
		case context.Canceled:
			code = "aborted"
		}
		return &HemError{Message: fmt.Sprintf("%s %s: %v", method, url, err), Code: code}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return &HemError{Message: fmt.Sprintf("read response: %v", err), Code: "read_error"}
	}
	if a.logf != nil {
		a.logf("attest <- %d (%d B)", resp.StatusCode, len(data))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var detail interface{}
		_ = json.Unmarshal(data, &detail)
		return &HemError{Message: fmt.Sprintf("attest %s %s -> HTTP %d", method, url, resp.StatusCode),
			Code: fmt.Sprintf("http_%d", resp.StatusCode), Status: resp.StatusCode, Data: detail}
	}
	if err := json.Unmarshal(data, out); err != nil {
		return &HemError{Message: fmt.Sprintf("unmarshal response: %v", err), Code: "decode_error"}
	}
	return nil
}

// AttestVerdict is attest.encedo.com's answer to Validate.
type AttestVerdict struct {
	// Status: "valid" (token and device check out, the device is known to
	// Encedo), "valid_unverified" (the token checks out, the device key is
	// not in the registry - an EPA, or a device not yet registered),
	// "invalid". The service never says why.
	Status    string           `json:"status"`
	Expired   bool             `json:"expired"`   // past exp; with a challenge not a failure
	Assurance string           `json:"assurance"` // "hard" (PPA) / "soft" (EPA), when known
	Scope     []string         `json:"scope"`     // the token's scope claim (firmware 1.4)
	Host      *AttestationHost `json:"host"`      // the token's host block, checked
	// Challenge is "unknown" when the challenge passed to Validate was
	// unknown, expired or already used.
	Challenge string `json:"challenge"`
	// With a challenge only:
	Pop  string                 `json:"pop"`  // "signature", "mac", "export" or "none": the proof that checked out
	SKID string                 `json:"skid"` // hex SHA-1 of the device key 04||X||Y
	Key  *AttestVerdictKey      `json:"key"`  // the token's key block, when it has one
	Bind []byte                 `json:"bind"` // the challenge's bind, echoed
	Raw  map[string]interface{} `json:"-"`
}

// AttestVerdictKey is the key part of a verdict.
type AttestVerdictKey struct {
	KID    string            `json:"kid"`
	Type   string            `json:"type"`
	PubKey AttestationPubKey `json:"pubkey"`
}

// Valid is Status "valid" or "valid_unverified".
func (v AttestVerdict) Valid() bool { return v.Status == "valid" || v.Status == "valid_unverified" }

// Validate asks attest.encedo.com for its verdict on an attestation token
// (POST /v1/device/validate). jwt is the token or the device's reply
// {"attestation": "..."}. crt, optional (nil), is the device certificate
// (DeviceAttestation.Crt): the service then checks it - its chain, the
// revocation lists, its key = the token's - instead of looking the key up in
// its registry. challenge, optional (""), is AttestChallenge.ID: the token
// must answer that challenge, PoP included, and the challenge is used up by
// this call whatever the outcome.
//
// The error reports the request (network, HTTP status); an invalid token is a
// verdict, not an error: check Valid().
func (a *AttestService) Validate(ctx context.Context, jwt string, crt []byte, challenge string) (AttestVerdict, error) {
	body := map[string]interface{}{"jwt": attestationText(jwt)}
	if len(crt) > 0 {
		body["crt"] = base64.StdEncoding.EncodeToString(certDER(crt))
	}
	if challenge != "" {
		body["challenge"] = strings.ToLower(challenge)
	}
	var raw map[string]interface{}
	if err := a.req(ctx, "POST", "/v1/device/validate", body, &raw); err != nil {
		return AttestVerdict{}, err
	}
	var v AttestVerdict
	data, _ := json.Marshal(raw)
	if err := json.Unmarshal(data, &v); err != nil || v.Status == "" {
		return AttestVerdict{}, &HemError{Message: "no verdict in the validate response", Code: "decode_error", Data: raw}
	}
	v.Raw = raw
	return v, nil
}

// AttestChallengeOpts asks attest.encedo.com for a challenge.
type AttestChallengeOpts struct {
	Aud string    // required: who asks, 1..64 printable ASCII; goes into the token
	KID string    // the key to attest (32 hex); required with Pop
	Pop PopMethod // "" (none), PopSig, PopECDH, PopKEM, PopHPKE
	// KeyType is the key type as the HEM names it; required for PopECDH
	// (SECP256R1, SECP384R1, SECP521R1, SECP256K1, CURVE25519, CURVE448),
	// PopKEM (MLKEM512, MLKEM768, MLKEM1024) and PopHPKE (SECP256R1,
	// SECP384R1, SECP521R1, CURVE25519, CURVE448, MLKEM512, MLKEM768, MLKEM1024).
	KeyType string
	// PubKey is the key's key.pubkey.primary (keymgmt/get or an earlier
	// attestation); required for PopKEM and PopHPKE.
	PubKey []byte
	// Bind, optional, 1..64 B of caller data bound into the nonce
	// (BindNonce); the verdict echoes it.
	Bind []byte
}

// AttestChallenge is a challenge of attest.encedo.com.
type AttestChallenge struct {
	ID      string    // 32 hex: pass it to Validate with the token
	Expires time.Time // the challenge lives 300 s and serves once
	// Request is what to send to the HEM: pass it to Client.Attest, adding
	// Scope or IncludeMetadata if wanted.
	Request AttestOpts
}

var (
	challengeKIDRe = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	challengeIDRe  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	challengeTypes = map[PopMethod]map[string]bool{
		PopECDH: {"SECP256R1": true, "SECP384R1": true, "SECP521R1": true, "SECP256K1": true, "CURVE25519": true, "CURVE448": true},
		PopKEM:  {"MLKEM512": true, "MLKEM768": true, "MLKEM1024": true},
		PopHPKE: {"SECP256R1": true, "SECP384R1": true, "SECP521R1": true, "CURVE25519": true, "CURVE448": true, "MLKEM512": true, "MLKEM768": true, "MLKEM1024": true},
	}
)

// Challenge asks attest.encedo.com for a challenge (POST /v1/device/challenge):
// the service builds the HEM request - nonce, aud, kid, and for a PoP its
// verifier side - and keeps the secret, so Validate with the challenge checks
// every PoP method, those the SDK cannot check locally too. The service is
// then a trusted third party.
//
// The service limits the rate (HTTP 429, about 10 a minute per IP) and the
// open challenges (503 "busy"); both come back as a *HemError with that status.
func (a *AttestService) Challenge(ctx context.Context, opts AttestChallengeOpts) (AttestChallenge, error) {
	bad := func(format string, v ...interface{}) (AttestChallenge, error) {
		return AttestChallenge{}, &HemError{Message: "Challenge: " + fmt.Sprintf(format, v...), Code: "invalid_arg"}
	}
	if !printableASCII(opts.Aud, 64) {
		return bad("aud is required, 1..64 printable ASCII")
	}
	if opts.KID != "" && !challengeKIDRe.MatchString(opts.KID) {
		return bad("kid is 32 hex characters")
	}
	body := map[string]interface{}{"aud": opts.Aud}
	if opts.KID != "" {
		body["kid"] = opts.KID
	}
	switch opts.Pop {
	case "":
	case PopSig, PopECDH, PopKEM, PopHPKE:
		if opts.KID == "" {
			return bad("a proof of possession needs a kid")
		}
		body["pop"] = string(opts.Pop)
		if types := challengeTypes[opts.Pop]; types != nil {
			if !types[opts.KeyType] {
				return bad("pop %s needs a KeyType of %v, got %q", opts.Pop, sortedTypes(types), opts.KeyType)
			}
			body["type"] = opts.KeyType
		}
		if opts.Pop == PopKEM || opts.Pop == PopHPKE {
			if len(opts.PubKey) == 0 {
				return bad("pop %s needs the PubKey (key.pubkey.primary)", opts.Pop)
			}
			body["pubkey"] = base64.StdEncoding.EncodeToString(opts.PubKey)
		}
	default:
		return bad("pop is sig, ecdh, kem or hpke, got %q", opts.Pop)
	}
	if opts.Bind != nil {
		if len(opts.Bind) < 1 || len(opts.Bind) > 64 {
			return bad("bind is 1..64 bytes")
		}
		body["bind"] = base64.StdEncoding.EncodeToString(opts.Bind)
	}

	var resp struct {
		Challenge string `json:"challenge"`
		Expires   int64  `json:"expires"`
		Request   struct {
			Nonce   string                     `json:"nonce"`
			Aud     string                     `json:"aud"`
			KID     string                     `json:"kid"`
			PopArgs map[string]json.RawMessage `json:"pop_args"`
		} `json:"request"`
	}
	if err := a.req(ctx, "POST", "/v1/device/challenge", body, &resp); err != nil {
		return AttestChallenge{}, err
	}
	malformed := func(what string) (AttestChallenge, error) {
		return AttestChallenge{}, &HemError{Message: "challenge response: " + what, Code: "decode_error"}
	}
	nonce, err := base64.StdEncoding.DecodeString(resp.Request.Nonce)
	if !challengeIDRe.MatchString(resp.Challenge) || err != nil || len(nonce) < 32 || len(nonce) > 64 || resp.Request.Aud == "" {
		return malformed("no challenge, nonce or aud")
	}
	out := AttestChallenge{ID: resp.Challenge, Expires: time.Unix(resp.Expires, 0),
		Request: AttestOpts{Nonce: nonce, Aud: resp.Request.Aud, KID: resp.Request.KID}}
	if resp.Request.PopArgs != nil {
		p := &AttestPop{}
		for name, v := range resp.Request.PopArgs {
			var s string
			if json.Unmarshal(v, &s) != nil {
				return malformed("pop_args." + name)
			}
			b, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				return malformed("pop_args." + name)
			}
			switch name {
			case "verifier_eph_pub":
				p.VerifierEphPub = b
			case "ciphertext":
				p.Ciphertext = b
			case "enc":
				p.Enc = b
			default:
				return malformed("pop_args." + name)
			}
		}
		out.Request.Pop = p
	}
	if opts.Pop != "" && out.Request.Pop == nil {
		return malformed("no pop_args for a proof of possession")
	}
	return out, nil
}

func sortedTypes(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// AttestCACert is one Encedo CA certificate of the device branch.
type AttestCACert struct {
	Subject  string `json:"subject"`
	Issuer   string `json:"issuer"`
	NotAfter int64  `json:"not_after"`
	SHA256   string `json:"sha256"` // hex SHA-256 of the DER
	PEM      string `json:"pem"`
}

// PKI returns the Encedo CA certificates of the device branch (root,
// Attestation CA, Custody CAs; GET /v1/device/pki), fetched once and kept.
// Trust comes from the pinned fingerprints (EncedoRootSHA256,
// EncedoDeviceCASHA256), not from where they were fetched.
func (a *AttestService) PKI(ctx context.Context) ([]AttestCACert, error) {
	a.mu.Lock()
	cas := a.cas
	a.mu.Unlock()
	if cas != nil {
		return cas, nil
	}
	var resp struct {
		Certificates []AttestCACert `json:"certificates"`
	}
	if err := a.req(ctx, "GET", "/v1/device/pki", nil, &resp); err != nil {
		return nil, err
	}
	if resp.Certificates == nil {
		resp.Certificates = []AttestCACert{}
	}
	a.mu.Lock()
	a.cas = resp.Certificates
	a.mu.Unlock()
	return resp.Certificates, nil
}

// VerifyDevice is VerifyDeviceCertificate with the CA certificates from PKI
// when opts.CAs is nil. After the first fetch it runs offline. The error is
// the fetch's, or VerifyDeviceCertificate's when the certificate fails.
func (a *AttestService) VerifyDevice(ctx context.Context, point, crt []byte, opts DeviceCertOpts) (DeviceCertResult, error) {
	if opts.CAs == nil {
		cas, err := a.PKI(ctx)
		if err != nil {
			return DeviceCertResult{}, err
		}
		for _, c := range cas {
			opts.CAs = append(opts.CAs, []byte(c.PEM))
		}
	}
	return VerifyDeviceCertificate(point, crt, opts)
}

var skidRe = regexp.MustCompile(`^([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)

// SKIDKnown asks whether Encedo issued a certificate, not revoked, for this
// device key (GET /v1/device/skid/<skid>). Only the SKID leaves the caller.
// skid is AttestResult.SKID (SHA-1, 40 hex) or SKID256 (64 hex).
func (a *AttestService) SKIDKnown(ctx context.Context, skid string) (bool, error) {
	if !skidRe.MatchString(skid) {
		return false, &HemError{Message: "SKIDKnown: 40 or 64 hex characters", Code: "invalid_arg"}
	}
	var resp struct {
		Known bool `json:"known"`
	}
	if err := a.req(ctx, "GET", "/v1/device/skid/"+strings.ToLower(skid), nil, &resp); err != nil {
		return false, err
	}
	return resp.Known, nil
}
