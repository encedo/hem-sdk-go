package hem

import (
	"context"
	"encoding/base64"
	"fmt"
)

// -- HPKE (firmware 1.3, DEV-503) ---------------------------------------------

// Limits of /api/crypto/hpke/*: the device answers a longer field with an
// opaque HTTP 400.
const (
	maxHpkeInfo = 128
	maxHpkeAAD  = 256
)

// HpkeOpts carries the optional fields of the HPKE endpoints (RFC 9180, Base
// mode, one message per context). The zero value uses the default KDF and AEAD
// of the key's KEM. What was used to seal must be given again to open.
type HpkeOpts struct {
	ExtKID string // X-Wing: the CURVE25519 key that goes with the MLKEM768 key at kid
	KDF    string // HKDF-SHA256, HKDF-SHA384, HKDF-SHA512; "" = the KEM default
	AEAD   string // AES128-GCM, AES256-GCM, CHACHA20-POLY1305; "" = the KEM default
	Info   []byte // HPKE info, max 128 bytes: binds the message to its purpose
	AAD    []byte // additional authenticated data, max 256 bytes
}

// HpkeSealed is a message sealed to a public key: Enc and Ct are both needed
// to open it, together with the Info and AAD it was sealed with.
type HpkeSealed struct {
	Enc   []byte // encapsulated key
	Ct    []byte // ciphertext with the 16-byte tag
	Suite string // IANA ids kem-kdf-aead in hex, e.g. "0041-0001-0002"
	KEM   string
	KDF   string
	AEAD  string
}

func (o HpkeOpts) apply(op string, body map[string]interface{}) error {
	if len(o.Info) > maxHpkeInfo {
		return &HemError{Message: fmt.Sprintf("%s: info is %d bytes, max %d", op, len(o.Info), maxHpkeInfo), Code: "invalid_arg"}
	}
	if len(o.AAD) > maxHpkeAAD {
		return &HemError{Message: fmt.Sprintf("%s: aad is %d bytes, max %d", op, len(o.AAD), maxHpkeAAD), Code: "invalid_arg"}
	}
	if o.ExtKID != "" {
		body["ext_kid"] = o.ExtKID
	}
	if o.KDF != "" {
		body["kdf"] = o.KDF
	}
	if o.AEAD != "" {
		body["aead"] = o.AEAD
	}
	// The device refuses an empty string, so an empty field is left out.
	if len(o.Info) > 0 {
		body["info"] = base64.StdEncoding.EncodeToString(o.Info)
	}
	if len(o.AAD) > 0 {
		body["aad"] = base64.StdEncoding.EncodeToString(o.AAD)
	}
	return nil
}

type hpkeResp struct {
	Suite     string `json:"suite"`
	KEM       string `json:"kem"`
	KDF       string `json:"kdf"`
	AEAD      string `json:"aead"`
	Enc       string `json:"enc"`
	Ct        string `json:"ct"`
	Plaintext string `json:"plaintext"`
}

func (c *Client) hpkeSeal(ctx context.Context, op, token string, body map[string]interface{}, msg []byte, opts HpkeOpts) (*HpkeSealed, error) {
	if len(msg) == 0 {
		return nil, &HemError{Message: op + ": empty message", Code: "invalid_arg"}
	}
	if err := checkMsgSize(op, msg); err != nil {
		return nil, err
	}
	if err := opts.apply(op, body); err != nil {
		return nil, err
	}
	body["msg"] = base64.StdEncoding.EncodeToString(msg)
	var resp hpkeResp
	if err := c.req(ctx, "POST", c.baseURL+"/api/crypto/hpke/seal", body, token, &resp); err != nil {
		return nil, err
	}
	enc, errEnc := base64.StdEncoding.DecodeString(resp.Enc)
	ct, errCt := base64.StdEncoding.DecodeString(resp.Ct)
	if errEnc != nil || errCt != nil || len(enc) == 0 || len(ct) == 0 {
		return nil, &HemError{Message: "no enc / ct in seal response", Code: "hpke_error"}
	}
	return &HpkeSealed{Enc: enc, Ct: ct, Suite: resp.Suite, KEM: resp.KEM, KDF: resp.KDF, AEAD: resp.AEAD}, nil
}

// HpkeSeal seals msg (max 2048 bytes) to a key stored in the HEM: a key pair
// made with mode "HPKE" (the HEM is then the only one who can open it), or an
// imported public key. The KEM follows from the key type: CURVE25519, CURVE448,
// SECP256R1/384R1/521R1, MLKEM512/768/1024, or X-Wing with opts.ExtKID.
// Larger data: seal a data key and encrypt the data with it.
// Scope: keymgmt:use:<KID>
func (c *Client) HpkeSeal(ctx context.Context, token, kid string, msg []byte, opts HpkeOpts) (*HpkeSealed, error) {
	token, err := c.auto(ctx, token, "HpkeSeal", kid)
	if err != nil {
		return nil, err
	}
	return c.hpkeSeal(ctx, "HpkeSeal", token, map[string]interface{}{"kid": kid}, msg, opts)
}

// HpkeSealTo seals msg to a public key that is not stored in the HEM. kem
// names its KEM (DHKEM-X25519, DHKEM-P256, MLKEM768, X-Wing, …) and pubkey is
// the HPKE serialized public key. No key of the HEM is used, so any valid
// token serves; AutoToken is not accepted, because there is no scope to pick.
func (c *Client) HpkeSealTo(ctx context.Context, token, kem string, pubkey, msg []byte, opts HpkeOpts) (*HpkeSealed, error) {
	if token == AutoToken {
		return nil, &HemError{Message: "HpkeSealTo takes no AutoToken", Code: "invalid_arg"}
	}
	if opts.ExtKID != "" {
		return nil, &HemError{Message: "HpkeSealTo does not accept ExtKID", Code: "invalid_arg"}
	}
	if kem == "" || len(pubkey) == 0 {
		return nil, &HemError{Message: "HpkeSealTo: kem and pubkey are required", Code: "invalid_arg"}
	}
	body := map[string]interface{}{"kem": kem, "pubkey": base64.StdEncoding.EncodeToString(pubkey)}
	return c.hpkeSeal(ctx, "HpkeSealTo", token, body, msg, opts)
}

// HpkeOpen opens a message sealed to a key pair of the HEM made with mode
// "HPKE" - by HpkeSeal or by any RFC 9180 implementation with the same suite.
// opts must repeat the KDF, AEAD, Info and AAD the message was sealed with; a
// message that does not open is HTTP 406.
// Scope: keymgmt:use:<KID>
func (c *Client) HpkeOpen(ctx context.Context, token, kid string, enc, ct []byte, opts HpkeOpts) ([]byte, error) {
	if len(enc) == 0 || len(ct) == 0 {
		return nil, &HemError{Message: "HpkeOpen: enc and ct are required", Code: "invalid_arg"}
	}
	token, err := c.auto(ctx, token, "HpkeOpen", kid)
	if err != nil {
		return nil, err
	}
	body := map[string]interface{}{
		"kid": kid,
		"enc": base64.StdEncoding.EncodeToString(enc),
		"ct":  base64.StdEncoding.EncodeToString(ct),
	}
	if err := opts.apply("HpkeOpen", body); err != nil {
		return nil, err
	}
	var resp hpkeResp
	if err := c.req(ctx, "POST", c.baseURL+"/api/crypto/hpke/open", body, token, &resp); err != nil {
		return nil, err
	}
	plain, err := base64.StdEncoding.DecodeString(resp.Plaintext)
	if err != nil || len(plain) == 0 {
		return nil, &HemError{Message: "no plaintext in open response", Code: "hpke_error"}
	}
	return plain, nil
}
