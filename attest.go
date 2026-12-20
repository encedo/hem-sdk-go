package hem

import (
	"context"
	"encoding/base64"
	"fmt"
)

// -- Attestation --------------------------------------------------------------

// DeviceAttestation is what GET /api/system/config/attestation returns: the
// device certificate (or, on a module not provisioned yet, its CSR and key)
// and a fresh genuineness token signed by the device key.
type DeviceAttestation struct {
	Crt     []byte // device certificate, DER; nil when the module is not provisioned
	Csr     []byte // CSR of the device key, DER; nil on a provisioned release build
	Key     []byte // attestation public key (SubjectPublicKeyInfo DER), PPA not provisioned only
	Genuine string // "<SKID>.<TS>.<SIG>", or "<nonce>.<SKID>.<TS>.<SIG>" with a nonce
}

// GetAttestation reads the device certificate and a fresh genuineness token.
// nonce, when given, is 32..64 bytes of the caller's choosing bound into the
// token. Any valid token serves; AutoToken is not accepted.
func (c *Client) GetAttestation(ctx context.Context, token string, nonce []byte) (DeviceAttestation, error) {
	if token == AutoToken {
		return DeviceAttestation{}, &HemError{Message: "GetAttestation takes no AutoToken", Code: "invalid_arg"}
	}
	url := c.baseURL + "/api/system/config/attestation"
	if len(nonce) > 0 {
		if err := checkNonce("GetAttestation", nonce); err != nil {
			return DeviceAttestation{}, err
		}
		url += "/" + base64.RawURLEncoding.EncodeToString(nonce)
	}
	var resp struct {
		Crt     string `json:"crt"`
		Csr     string `json:"csr"`
		Key     string `json:"key"`
		Genuine string `json:"genuine"`
	}
	if err := c.req(ctx, "GET", url, nil, token, &resp); err != nil {
		return DeviceAttestation{}, err
	}
	return DeviceAttestation{Crt: b64OrNil(resp.Crt), Csr: b64OrNil(resp.Csr), Key: b64OrNil(resp.Key), Genuine: resp.Genuine}, nil
}

// AttestPop asks for a proof of possession of the attested key. The zero value
// asks for a signature (signing keys); one of the fields selects the proof a
// key-agreement key can give.
type AttestPop struct {
	VerifierEphPub []byte // ECDH keys: the verifier's ephemeral public key, on the curve of the key
	Ciphertext     []byte // ML-KEM keys: a ciphertext encapsulated to the key
	Enc            []byte // keys with mode HPKE: enc of an export-only HPKE context set up to the key
}

// AttestOpts is a request for an attestation token (a JWT signed by the device
// key, typ "encedo-attest+jwt", valid 5 minutes).
type AttestOpts struct {
	Nonce []byte // required, 32..64 bytes, copied into the token: binds it to the caller's request
	Aud   string // required, the verifier the token is for, 1..64 printable ASCII
	// Scope lists the blocks the token carries (firmware 1.4, DEV-542): "key",
	// "assurance", "device", "auth", "metadata", "host". Empty asks for the
	// token of firmware 1.3: device and auth, plus key with KID.
	Scope []string
	// KID adds the attestation of one stored key. The token then needs the
	// scope keymgmt:use:<KID> of a user (not the master) and TLS.
	KID string
	// IncludeMetadata adds the key's label and descr (firmware 1.3; with Scope
	// use the item "metadata").
	IncludeMetadata bool
	// Pop asks for a proof of possession of KID; nil asks for none.
	Pop *AttestPop
}

func checkNonce(op string, nonce []byte) error {
	if len(nonce) < 32 || len(nonce) > 64 {
		return &HemError{Message: fmt.Sprintf("%s: nonce is %d bytes, must be 32..64", op, len(nonce)), Code: "invalid_arg"}
	}
	return nil
}

// Attest asks the device for an attestation token. Without KID any valid token
// serves; with KID the token must hold keymgmt:use:<KID>. AutoToken is accepted
// with KID only, where there is a scope to pick.
//
// The token is returned as it is: checking its signature and chain is the
// verifier's work, not the SDK's. ParseAttestation reads what it says.
func (c *Client) Attest(ctx context.Context, token string, opts AttestOpts) (string, error) {
	if err := checkNonce("Attest", opts.Nonce); err != nil {
		return "", err
	}
	if opts.Aud == "" || len(opts.Aud) > 64 {
		return "", &HemError{Message: "Attest: aud is required, at most 64 characters", Code: "invalid_arg"}
	}
	if len(opts.Scope) > 8 {
		return "", &HemError{Message: "Attest: at most 8 scope items", Code: "invalid_arg"}
	}
	if opts.KID == "" && (opts.Pop != nil || opts.IncludeMetadata) {
		return "", &HemError{Message: "Attest: Pop and IncludeMetadata need KID", Code: "invalid_arg"}
	}
	if opts.KID != "" {
		var err error
		if token, err = c.auto(ctx, token, "Attest", opts.KID); err != nil {
			return "", err
		}
	} else if token == AutoToken {
		return "", &HemError{Message: "Attest without KID takes no AutoToken", Code: "invalid_arg"}
	}
	body := map[string]interface{}{
		"nonce": base64.StdEncoding.EncodeToString(opts.Nonce),
		"aud":   opts.Aud,
	}
	if len(opts.Scope) > 0 {
		body["scope"] = opts.Scope
	}
	if opts.KID != "" {
		body["kid"] = opts.KID
	}
	if opts.IncludeMetadata {
		body["include_metadata"] = true
	}
	if p := opts.Pop; p != nil {
		set := 0
		args := map[string]interface{}{}
		for name, v := range map[string][]byte{"verifier_eph_pub": p.VerifierEphPub, "ciphertext": p.Ciphertext, "enc": p.Enc} {
			if len(v) > 0 {
				args[name] = base64.StdEncoding.EncodeToString(v)
				set++
			}
		}
		if set > 1 {
			return "", &HemError{Message: "Attest: one proof of possession at a time", Code: "invalid_arg"}
		}
		body["pop_args"] = args
	}
	var resp struct {
		Attestation string `json:"attestation"`
	}
	if err := c.req(ctx, "POST", c.baseURL+"/api/system/config/attestation", body, token, &resp); err != nil {
		return "", err
	}
	if resp.Attestation == "" {
		return "", &HemError{Message: "no attestation in response", Code: "attest_error"}
	}
	return resp.Attestation, nil
}

// AttestationHost is the "host" block of an attestation token (firmware 1.4,
// scope item "host"): the names the module answers at.
type AttestationHost struct {
	Hostname    string `json:"hostname"`
	AllowBridge bool   `json:"allow_bridge"`
	Bridge      string `json:"bridge"` // the name through the Encedo bridge; "" unless AllowBridge
	// TLS describes the certificate of the connection the request came over;
	// nil when it came over plain HTTP.
	TLS *struct {
		Names      []string `json:"names"`       // DNS names of the certificate
		SpkiSHA256 string   `json:"spki_sha256"` // base64 SHA-256 of its SubjectPublicKeyInfo
	} `json:"tls"`
}

// AttestationClaims is the body of an attestation token, as far as the SDK
// names it; Raw holds everything.
type AttestationClaims struct {
	Iss   string           `json:"iss"`
	Aud   string           `json:"aud"`
	Iat   int64            `json:"iat"`
	Exp   int64            `json:"exp"`
	Nonce string           `json:"nonce"`
	Scope []string         `json:"scope"`
	Host  *AttestationHost `json:"host"`
	Raw   map[string]interface{}
}

// ParseAttestation reads the body of an attestation token WITHOUT checking
// its signature: it tells a program what the device said, not whether to
// believe it. false when token is not a JWT.
func ParseAttestation(token string) (AttestationClaims, bool) {
	var out AttestationClaims
	if !jwtClaims(token, &out) || !jwtClaims(token, &out.Raw) {
		return AttestationClaims{}, false
	}
	return out, true
}
