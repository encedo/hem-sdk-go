// Package hem is a dependency-light Go client for the Encedo HEM (Hardware
// Encryption Module) REST API. Key material never leaves the device — the SDK
// only sends challenges and receives signatures, public keys or shared secrets.
//
// Binary in, binary out: every parameter and return value that carries key
// material, plaintext, ciphertext or a MAC is a []byte. Base64 encoding is an
// implementation detail of the wire format and is handled inside the methods.
//
// The optional fields shared by the /api/crypto/* endpoints (alg, ext_kid,
// pubkey, aad, ctx, iv, tag) are passed as a single CryptoOpts value. Each
// method documents which fields it honours and rejects the rest, so a field
// that the endpoint would ignore is reported instead of silently dropped.
//
// Every method that takes a token also takes AutoToken, and the SDK then picks
// the token itself (DEV-535): a cached one holding a scope the method accepts
// (RequiredScopes), else a new one from the password remembered for the
// device's current boot, else from Config.Authorize. A token passed is used as
// it is, and "" means no token. Tokens and the remembered password of a
// previous device boot are dropped: before a cached one is used, at most every
// 10 s, the SDK reads the spk of a login challenge, which the device makes
// anew at every power-up.
//
// Attestation: Client.Attest asks the device for a token signed by its device
// key. PrepareAttestation / VerifyAttestation check it locally, with the
// proof of possession of the attested key; VerifyDeviceCertificate ties the
// device key to the Encedo PKI; AttestService asks attest.encedo.com, whose
// challenge mode (AttestService.Challenge) checks the PoP algorithms the Go
// standard library lacks.
package hem

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/pbkdf2"
)

const (
	pbkdf2Iterations = 600_000

	// DefaultBroker is the Encedo notification broker used for checkin and
	// mobile-push authentication.
	DefaultBroker = "https://api.encedo.com"

	// DefaultTimeout bounds a single HTTP request to the device.
	DefaultTimeout = 10 * time.Second

	// maxCryptoMsg is the largest msg the device accepts on /api/crypto/*.
	maxCryptoMsg = 2048

	// maxCtx is the largest HKDF context, and salt, the device accepts
	// (hkdf_ctx / hkdf_salt, decoded, firmware 1.3).
	maxCtx = 128

	// tokenSkew keeps a cached token from being handed out moments before the
	// device would reject it as expired.
	tokenSkew = 5 * time.Second

	// bootCheckEvery is how often, at most, the boot is checked before a
	// cached token or the remembered password is used (DEV-535): the spk of a
	// login challenge, which the device makes anew at every power-up.
	bootCheckEvery = 10 * time.Second
)

// HemError represents an error returned by the Encedo HEM API.
type HemError struct {
	Message string
	Code    string
	Status  int
	Data    interface{}
	Err     error // the cause of a network / timeout / aborted error, for errors.Is
}

func (e *HemError) Unwrap() error { return e.Err }

func (e *HemError) Error() string {
	// The device explains itself in the response body — which argument it did
	// not like, which state it is in. Dropping that leaves a caller staring at
	// "HTTP 400" with nothing to act on, so it goes in the message.
	if detail := e.detail(); detail != "" {
		return e.Message + ": " + detail
	}
	return e.Message
}

// detail renders the device's response body compactly, preferring the fields it
// uses for error text over a dump of the whole object.
func (e *HemError) detail() string {
	switch v := e.Data.(type) {
	case nil:
		return ""
	case string:
		return v
	case map[string]interface{}:
		for _, key := range []string{"error", "message", "msg", "reason", "status"} {
			if s, ok := v[key].(string); ok && s != "" {
				return s
			}
		}
		out, err := json.Marshal(v)
		if err != nil || len(out) > 512 {
			return ""
		}
		return string(out)
	default:
		return ""
	}
}

// Config configures a Client. The zero value is valid: it selects the public
// broker, a 10 s request timeout, verified TLS and caching enabled.
type Config struct {
	// Broker is the notification broker URL. Empty selects DefaultBroker.
	Broker string

	// Timeout bounds a single HTTP request. Zero selects DefaultTimeout;
	// a negative value disables the timeout (the caller's context still applies).
	Timeout time.Duration

	// InsecureSkipVerify disables TLS certificate verification. Current PPA and
	// EPA firmware presents a certificate that verifies normally, so this is for
	// a device whose certificate has not been provisioned yet, or a test rig
	// standing in for one — not for ordinary use.
	InsecureSkipVerify bool

	// DisableTokenCache turns off JWT caching entirely.
	DisableTokenCache bool

	// NoCacheScopes lists scopes whose tokens are never cached. An entry ending
	// in ':' matches by prefix, so "keymgmt:use:" covers every per-key scope.
	NoCacheScopes []string

	// DisableKeyCache turns off caching of the per-boot session secret
	// (DEV-532). With caching on, a password login keeps
	// K_s = X25519(user_sk, spk), the HMAC key of the auth eJWT for the
	// device's current boot, and AuthPassword(ctx, nil, …) issues further
	// tokens with it - without the password and without a second PBKDF2 pass.
	// The password-derived seed itself is never kept. K_s is still a
	// credential: until the device reboots (new spk), KeyCacheTTL passes or
	// ClearKeys is called it mints tokens for any scope the password could.
	DisableKeyCache bool

	// KeyCacheTTL bounds the cached session secret to an absolute lifetime,
	// counted from the password login that created it (DEV-532). Zero or
	// negative sets no SDK limit: the secret lasts until the device's next boot
	// or ClearKeys.
	KeyCacheTTL time.Duration

	// AllowPlainHTTPLogin permits password login - with the password or with a
	// cached session secret - against an http:// base URL (DEV-532). By
	// default it is refused with code "plain_http_login" before any request is
	// sent. A token already in the JWT cache is still returned; remote auth
	// and bearer calls are not affected.
	AllowPlainHTTPLogin bool

	// Authorize, when set, gives the SDK a token for scope when a method was
	// called with AutoToken and has nothing else to use (DEV-535): no cached
	// token holds a scope the method accepts and no password is remembered
	// for the device's current boot - or the device refused the login
	// challenge with 403, which it does after a boot until its clock is set
	// by a check-in (a broker call, so the application's to make: check in
	// here, then log in). A UI asks the person here - AuthPassword with the
	// password, or AuthRemote - and returns the token. Without it such a call
	// fails with "auth_password_required"; so does an empty token.
	Authorize func(ctx context.Context, scope string) (string, error)

	// Logf, when set, receives a line per request and response. It is the only
	// output the SDK produces — nothing is ever written to stdout or stderr.
	Logf func(format string, v ...interface{})
}

// Client is an Encedo HEM API client. It is safe for concurrent use.
type Client struct {
	baseURL    string
	broker     string
	timeout    time.Duration
	noCache    []string
	cacheOff   bool
	keyCache   bool
	keyTTL     time.Duration // DEV-532
	plainHTTP  bool          // DEV-532: AllowPlainHTTPLogin
	logf       func(format string, v ...interface{})
	httpClient *http.Client
	authorize  func(ctx context.Context, scope string) (string, error) // DEV-535: Config.Authorize

	mu     sync.Mutex
	tokens []cachedToken
	sess   *sessionKey // DEV-532: per-boot session secret, replaces the cached seed
	// DEV-535: the tokens the SDK picks itself.
	picked  map[string][]string // token the SDK picked -> the scopes it was for (a 401 asks again)
	renewed map[string]string   // token refused with 401 -> its replacement, for the same call's next request
	seenAt  time.Time           // the device last showed its boot: a challenge's spk, or a token it issued
	bootSpk string              // the spk of the boot the cached tokens belong to (another one = a reboot)
}

// sessionKey is the cached per-boot session secret (DEV-532):
// ks = X25519(user_sk, spk), the HMAC key of the auth eJWT. It is valid only
// for the device boot that issued spk and does not reveal user_sk.
type sessionKey struct {
	eid   string    // device eid of the challenge
	spk   string    // device session public key (base64) of the challenge
	iss   string    // user public key (base64), the eJWT iss claim
	ks    []byte    // 32 B session secret
	until time.Time // end of KeyCacheTTL; zero: no SDK limit
}

// wipe zeroes an entry that was never remembered (nil-safe). DEV-532
func (s *sessionKey) wipe() {
	if s != nil {
		zeroBytes(s.ks)
	}
}

// A cached token answers for every scope it holds (DEV-436): the device grants
// a call when any value of the token's scope matches, so one token for
// [keymgmt:use:<kid>, keymgmt:get] also serves a later keymgmt:get. What it
// holds is read from the token itself - a phone may approve less than was
// asked.
//
// ctx is the token's context (AuthRemote's ttl=<s>): a token is served only to
// a call asking with the same one, so a call with none never gets it.
type cachedToken struct {
	scopes []string
	jwt    string
	exp    time.Time
	ctx    string
}

// NewClient creates a client for the HEM at hsmURL.
func NewClient(hsmURL string, cfg Config) *Client {
	broker := cfg.Broker
	if broker == "" {
		broker = DefaultBroker
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 {
		timeout = 0
	}
	return &Client{
		baseURL:   strings.TrimRight(hsmURL, "/"),
		broker:    strings.TrimRight(broker, "/"),
		timeout:   timeout,
		noCache:   append([]string(nil), cfg.NoCacheScopes...),
		cacheOff:  cfg.DisableTokenCache,
		keyCache:  !cfg.DisableKeyCache,
		keyTTL:    cfg.KeyCacheTTL,         // DEV-532
		plainHTTP: cfg.AllowPlainHTTPLogin, // DEV-532
		authorize: cfg.Authorize,           // DEV-535
		logf:      cfg.Logf,
		httpClient: &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.InsecureSkipVerify},
				// The embedded device closes the connection after every
				// response; keep-alive would only produce stale sockets.
				DisableKeepAlives: true,
			},
		},
	}
}

func (c *Client) debugf(format string, v ...interface{}) {
	if c.logf != nil {
		c.logf(format, v...)
	}
}

// req performs an HTTP request and unmarshals the JSON response into out.
func (c *Client) req(ctx context.Context, method, url string, body interface{}, token string, out interface{}) error {
	_, err := c.do(ctx, method, url, body, token, out)
	return err
}

// do is req plus the HTTP status code, which the broker polling loop needs:
// an unanswered request comes back as 202, a success code that nonetheless
// means "keep waiting".
//
// DEV-535: a token the SDK picked (AutoToken) that the device refuses with
// 401 - it rebooted, or the token ran out on the way - is dropped and the
// request sent once more with a new one. A token the caller passed is the
// caller's to renew.
func (c *Client) do(ctx context.Context, method, url string, body interface{}, token string, out interface{}) (int, error) {
	if token == AutoToken {
		return 0, &HemError{Message: "AutoToken reached a request the SDK picks no token for", Code: "invalid_arg"}
	}
	c.mu.Lock()
	if fresh, ok := c.renewed[token]; ok && token != "" { // replaced earlier in the same call
		token = fresh
	}
	alternatives := c.picked[token]
	c.mu.Unlock()

	status, err := c.send(ctx, method, url, body, token, out)
	var he *HemError
	if token == "" || alternatives == nil || !errors.As(err, &he) || he.Code != "http_401" {
		return status, err
	}
	c.mu.Lock()
	delete(c.picked, token)
	c.dropToken(token)
	c.mu.Unlock()
	fresh, err := c.obtain(ctx, alternatives[0])
	if err != nil {
		return status, err
	}
	c.mu.Lock()
	c.pick(fresh, alternatives)
	c.renewed[token] = fresh
	c.mu.Unlock()
	return c.send(ctx, method, url, body, fresh, out)
}

// send is one HTTP request, as do describes it, without the renewal.
func (c *Client) send(ctx context.Context, method, url string, body interface{}, token string, out interface{}) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}

	var bodyReader io.Reader
	var bodyLen int
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, &HemError{Message: fmt.Sprintf("marshal request body: %v", err), Code: "encode_error"}
		}
		bodyReader = bytes.NewReader(data)
		bodyLen = len(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return 0, &HemError{Message: fmt.Sprintf("create request: %v", err), Code: "request_error"}
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	// The embedded HTTP server rejects chunked bodies with 411; an explicit
	// length is required even when the body is empty.
	if bodyReader != nil {
		req.ContentLength = int64(bodyLen)
	}
	c.debugf("HEM -> %s %s (%d B)", method, url, bodyLen)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		code := "network"
		switch ctx.Err() {
		case context.DeadlineExceeded:
			code = "timeout"
		case context.Canceled:
			code = "aborted"
		}
		return 0, &HemError{Message: fmt.Sprintf("%s %s: %v", method, url, err), Code: code, Err: err}
	}
	defer resp.Body.Close()

	respData, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, &HemError{Message: fmt.Sprintf("read response: %v", err), Code: "read_error"}
	}
	c.debugf("HEM <- %d (%d B)", resp.StatusCode, len(respData))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var data interface{}
		_ = json.Unmarshal(respData, &data)
		return resp.StatusCode, &HemError{
			Message: fmt.Sprintf("HEM %s %s -> HTTP %d", method, url, resp.StatusCode),
			Code:    fmt.Sprintf("http_%d", resp.StatusCode),
			Status:  resp.StatusCode,
			Data:    data,
		}
	}

	// A 2xx with no body is a valid answer for the endpoints that only signal
	// success (key update); decoding it would fail on EOF. hmac/verify is not
	// one of them: its verdict is in the body (see HmacVerify).
	if out != nil && len(respData) > 0 {
		dec := json.NewDecoder(bytes.NewReader(respData))
		dec.UseNumber()
		if err := dec.Decode(out); err != nil {
			return resp.StatusCode, &HemError{Message: fmt.Sprintf("unmarshal response: %v", err), Code: "decode_error"}
		}
	}
	return resp.StatusCode, nil
}

// -- Token and key cache -----------------------------------------------------

func (c *Client) cacheable(scopes []string) bool {
	if c.cacheOff {
		return false
	}
	for _, scope := range scopes {
		for _, s := range c.noCache {
			if s == scope || (strings.HasSuffix(s, ":") && strings.HasPrefix(scope, s)) {
				return false
			}
		}
	}
	return true
}

// cacheFind returns a cached token holding every wanted scope, issued with
// the same ctx ("" for none).
func (c *Client) cacheFind(wanted []string, ctx string) (string, bool) {
	if !c.cacheable(wanted) {
		return "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cachePurge()
	for _, t := range c.tokens {
		if t.ctx == ctx && coversAll(t.scopes, wanted) {
			return t.jwt, true
		}
	}
	return "", false
}

func (c *Client) cacheStore(requested []string, jwt, ctx string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// DEV-535: a token just issued shows the device's current boot as well as
	// a challenge does - cached or not.
	c.seenAt = time.Now()
	granted := TokenScopes(jwt)
	if granted == nil {
		granted = requested
	}
	if !c.cacheable(granted) {
		return
	}
	c.cachePurge()
	c.tokens = append(c.tokens, cachedToken{scopes: granted, jwt: jwt, exp: jwtExp(jwt), ctx: ctx})
}

// dropToken removes one token from the cache. The caller holds c.mu.
func (c *Client) dropToken(jwt string) {
	kept := c.tokens[:0]
	for _, t := range c.tokens {
		if t.jwt != jwt {
			kept = append(kept, t)
		}
	}
	for i := len(kept); i < len(c.tokens); i++ {
		c.tokens[i] = cachedToken{}
	}
	c.tokens = kept
}

// cachePurge drops expired tokens. The caller holds c.mu.
func (c *Client) cachePurge() {
	now := time.Now()
	kept := c.tokens[:0]
	for _, t := range c.tokens {
		if t.exp.IsZero() || now.Before(t.exp.Add(-tokenSkew)) {
			kept = append(kept, t)
		}
	}
	for i := len(kept); i < len(c.tokens); i++ {
		c.tokens[i] = cachedToken{}
	}
	c.tokens = kept
}

func coversAll(have, wanted []string) bool {
	for _, w := range wanted {
		found := false
		for _, h := range have {
			if h == w {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// MaxScopes is the most values one token can carry (DEV-436).
const MaxScopes = 8

// checkScopes catches the shape the device answers with a bare 400: 1..8
// distinct non-empty values of at most 44 characters, at most one storage:*.
func checkScopes(scopes []string) error {
	bad := len(scopes) < 1 || len(scopes) > MaxScopes
	storage := 0
	seen := make(map[string]bool, len(scopes))
	for _, s := range scopes {
		if s == "" || len(s) > 44 || seen[s] {
			bad = true
		}
		seen[s] = true
		if strings.HasPrefix(s, "storage:") {
			storage++
		}
	}
	if bad || storage > 1 {
		return &HemError{Message: "a scope is 1..8 distinct values of at most 44 characters, with at most one storage:*", Code: "invalid_arg"}
	}
	return nil
}

// ClearCache drops every cached JWT. The cached per-boot session secret, if
// any, is kept (DEV-532).
func (c *Client) ClearCache() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tokens = nil
}

// ClearKeys zeroes and drops the cached per-boot session secret (DEV-532) and
// every cached JWT, and forgets which tokens the SDK picked (DEV-535). Call it
// on logout, or once a long-running process holds the tokens it needs.
func (c *Client) ClearKeys() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tokens = nil
	c.dropSession()
	c.picked, c.renewed = nil, nil
}

// dropSession zeroes and drops the cached session secret (DEV-532). The
// caller holds c.mu.
func (c *Client) dropSession() {
	if c.sess != nil {
		zeroBytes(c.sess.ks)
		c.sess = nil
	}
}

// TokenExpiry returns the exp claim of a scoped token, or the zero time if it
// carries none.
//
// Callers need this rather than the lifetime they asked for. A device may issue
// a token shorter than the request, and its clock is its own: a run on
// 2026-08-11 asked for eight hours and the session ended after seven and a half.
// Anything counting down towards the end of a session — a status line, a
// countdown in an interface — has to read the token rather than the request, or
// it will be confidently wrong in the direction that strands somebody.
func TokenExpiry(token string) time.Time { return jwtExp(token) }

// TokenScopes returns the scope values a token holds - one for a string scope,
// several for an array - or nil if it cannot be read. After AuthRemoteScopes it
// is how a caller learns what the phone actually approved, which may be less
// than was asked.
func TokenScopes(token string) []string {
	var claims struct {
		Scope json.RawMessage `json:"scope"`
	}
	if !jwtClaims(token, &claims) || len(claims.Scope) == 0 {
		return nil
	}
	var one string
	if json.Unmarshal(claims.Scope, &one) == nil {
		if one == "" {
			return nil
		}
		return []string{one}
	}
	var many []string
	if json.Unmarshal(claims.Scope, &many) == nil && len(many) > 0 {
		return many
	}
	return nil
}

// jwtExp returns the exp claim of a JWT, or the zero time if it has none.
func jwtExp(token string) time.Time {
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if !jwtClaims(token, &claims) || claims.Exp == 0 {
		return time.Time{}
	}
	return time.Unix(claims.Exp, 0)
}

// jwtClaims decodes the payload of a JWT into out, without checking anything.
func jwtClaims(token string, out interface{}) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	return json.Unmarshal(payload, out) == nil
}

// -- Tokens the SDK picks (DEV-535) -----------------------------------------

// AutoToken, passed as the token of a method, lets the SDK pick the token
// itself (DEV-535): any cached token holding a scope the method accepts
// (RequiredScopes), otherwise a new one for the first of them - with the
// password remembered for the device's current boot (AuthPassword with a nil
// password), otherwise from Config.Authorize. Without either the call fails
// with "auth_password_required". A token the SDK picked that the device
// refuses with 401 is dropped and the request sent once more with a new one.
//
// A token passed is used as it is, and "" still means no token at all (an
// anonymous search). AutoToken is a marker, never sent to the device.
const AutoToken = "hem-sdk:auto"

// useScope is the per-key scope; RequiredScopes appends the kid.
const useScope = "keymgmt:use:"

// requiredScopes lists the scopes the device accepts for each method that
// takes a token (firmware API reference 1.3, the scope column). Any cached
// token holding one of them serves the call; with none cached the FIRST is
// asked for. useScope stands for keymgmt:use:<kid>.
var requiredScopes = map[string][]string{
	"TestExtAuth":   {"system:config", "auth:ext:pair"},
	"CreateKey":     {"keymgmt:gen"},
	"ImportKey":     {"keymgmt:imp"},
	"UpdateKey":     {"keymgmt:upd"},
	"GetPubKey":     {"keymgmt:get", "keymgmt:gen", useScope},
	"ListKeys":      {"keymgmt:list"},
	"ListKeysAll":   {"keymgmt:list"},
	"SearchKeys":    {"keymgmt:search", "keymgmt:list", "auth:ext:pair"},
	"SearchKeysAll": {"keymgmt:search", "keymgmt:list", "auth:ext:pair"},
	"DeleteKey":     {"keymgmt:del"},
	"ECDH":          {useScope}, // a stored peer ExtKID needs no scope of its own
	"HmacHash":      {useScope},
	"HmacVerify":    {useScope},
	"CipherEncrypt": {useScope},
	"CipherDecrypt": {useScope},
	"CipherWrap":    {useScope},
	"CipherUnwrap":  {useScope},
	"HpkeSeal":      {useScope},
	"HpkeOpen":      {useScope},
	"Attest":        {useScope}, // with a KID only; without one any token serves
}

// RequiredScopes returns the scopes the device accepts for the Client method
// named method (e.g. "ListKeys", "ECDH") called for key kid, in the order the
// SDK tries them with AutoToken: any one of them serves the call, and the
// first is the one asked for when none is cached (DEV-535). kid matters only
// for the methods that accept keymgmt:use:<kid>. nil for a method that takes
// no token.
func RequiredScopes(method, kid string) []string {
	entry := requiredScopes[method]
	if entry == nil {
		return nil
	}
	out := make([]string, len(entry))
	for i, s := range entry {
		if s == useScope {
			s += kid
		}
		out[i] = s
	}
	return out
}

// auto resolves the token of a call to method: token itself unless it is
// AutoToken, otherwise a cached token holding any scope the call accepts,
// otherwise one obtained for the first of them.
func (c *Client) auto(ctx context.Context, token, method, kid string) (string, error) {
	if token != AutoToken {
		return token, nil
	}
	alternatives := RequiredScopes(method, kid)
	if alternatives == nil {
		return "", &HemError{Message: method + " takes no AutoToken", Code: "invalid_arg"}
	}
	c.bootCheck(ctx)
	for _, scope := range alternatives {
		if hit, ok := c.cacheFind([]string{scope}, ""); ok {
			c.mu.Lock()
			c.pick(hit, alternatives)
			c.mu.Unlock()
			return hit, nil
		}
	}
	fresh, err := c.obtain(ctx, alternatives[0])
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	c.pick(fresh, alternatives)
	c.mu.Unlock()
	return fresh, nil
}

// pick records a token the SDK chose and the scopes it was for, so a 401 can
// ask again. Entries of tokens past their exp go, so a process calling with
// AutoToken and the token cache off does not collect them forever. The caller
// holds c.mu.
func (c *Client) pick(jwt string, alternatives []string) {
	if c.picked == nil {
		c.picked = make(map[string][]string)
	}
	if c.renewed == nil {
		c.renewed = make(map[string]string)
	}
	now := time.Now()
	for t := range c.picked {
		if exp := jwtExp(t); !exp.IsZero() && now.After(exp) {
			delete(c.picked, t)
		}
	}
	for old, t := range c.renewed {
		if exp := jwtExp(t); !exp.IsZero() && now.After(exp) {
			delete(c.renewed, old)
		}
	}
	c.picked[jwt] = alternatives
}

// obtain gets a new token for scope: with the password remembered for this
// device boot, else from Config.Authorize - also when the device refused the
// login challenge with 403 (no clock after a boot until the check-in, which
// is the application's to make).
func (c *Client) obtain(ctx context.Context, scope string) (string, error) {
	token, err := c.AuthPassword(ctx, nil, scope, 300)
	if err == nil {
		return token, nil
	}
	var he *HemError
	handOver := errors.As(err, &he) && (he.Code == "auth_password_required" || he.Code == "http_403")
	if !handOver || c.authorize == nil {
		return "", err
	}
	token, err = c.authorize(ctx, scope)
	if err != nil {
		return "", err
	}
	if token == "" {
		return "", &HemError{Message: "no token for " + scope, Code: "auth_password_required"}
	}
	return token, nil
}

// bootCheck asks whether the device rebooted since the cached tokens were
// issued: when it has shown nothing of its boot for bootCheckEvery and there
// is something to lose, it fetches the login challenge (GET /api/auth/token,
// no token, nothing kept on the device: its jti is an HMAC of the time) and
// hands its spk to seeSpk. A device that does not answer leaves the cache
// alone; the request that follows reports what is wrong.
func (c *Client) bootCheck(ctx context.Context) {
	c.mu.Lock()
	idle := len(c.tokens) == 0 && c.sess == nil
	recent := time.Since(c.seenAt) < bootCheckEvery
	c.mu.Unlock()
	if idle || recent {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var challenge struct {
		SPK string `json:"spk"`
	}
	if err := c.req(ctx, "GET", c.baseURL+"/api/auth/token", nil, "", &challenge); err == nil {
		c.seeSpk(challenge.SPK)
	}
}

// seeSpk takes the device's spk from a login challenge: the X25519 key it
// makes at power-up, so another one than the cached tokens were issued under
// means it rebooted - they, the tokens the SDK picked and the password
// remembered for the old boot are dropped. The boot is told by the spk alone,
// no uptime (owner, 2026-11-25).
func (c *Client) seeSpk(spk string) {
	if spk == "" {
		return
	}
	c.mu.Lock()
	c.seenAt = time.Now()
	dropped := 0
	if c.bootSpk != "" && spk != c.bootSpk {
		dropped = len(c.tokens)
		c.tokens = nil
		c.picked, c.renewed = nil, nil
		if c.sess != nil && c.sess.spk != spk {
			c.dropSession()
		}
	}
	c.bootSpk = spk
	c.mu.Unlock()
	if dropped > 0 {
		c.debugf("HEM: the device rebooted (a new spk): tokens of the previous boot dropped")
	}
}

// -- Checkin -----------------------------------------------------------------

// Checkin performs the 3-step clock synchronisation between the device and the
// Encedo backend. Call it once, before anything else. No authorization needed.
func (c *Client) Checkin(ctx context.Context) error {
	var step1 map[string]interface{}
	if err := c.req(ctx, "GET", c.baseURL+"/api/system/checkin", nil, "", &step1); err != nil {
		return err
	}
	if _, ok := step1["check"]; !ok {
		return &HemError{Message: "HEM checkin failed (no check field)", Code: "checkin_error"}
	}

	var step2 map[string]interface{}
	if err := c.req(ctx, "POST", c.broker+"/checkin", step1, "", &step2); err != nil {
		return err
	}
	if _, ok := step2["checked"]; !ok {
		return &HemError{Message: "broker checkin failed (no checked field)", Code: "broker_error"}
	}

	var step3 map[string]interface{}
	if err := c.req(ctx, "POST", c.baseURL+"/api/system/checkin", step2, "", &step3); err != nil {
		return err
	}
	if _, ok := step3["status"]; !ok {
		return &HemError{Message: "HEM checkin step 3 failed (no status field)", Code: "checkin_error"}
	}
	return nil
}

// -- Authentication ----------------------------------------------------------

// zeroBytes overwrites a byte slice with zeros to remove sensitive data from memory.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// deriveX25519 runs PBKDF2-SHA256 over password with salt=eid and returns the
// seed together with the derived X25519 public key in standard base64.
func deriveX25519(password []byte, eid string) (seed []byte, pubKeyB64 string, err error) {
	seed = pbkdf2.Key(password, []byte(eid), pbkdf2Iterations, 32, sha256.New)
	pubKeyBytes, err := curve25519.X25519(seed, curve25519.Basepoint)
	if err != nil {
		zeroBytes(seed)
		return nil, "", fmt.Errorf("X25519 public key derivation: %w", err)
	}
	return seed, base64.StdEncoding.EncodeToString(pubKeyBytes), nil
}

// sessionSecret computes the per-boot session secret K_s = X25519(seed, spk),
// the HMAC key of the auth eJWT (DEV-532).
func sessionSecret(seed []byte, devicePubKeyB64 string) ([]byte, error) {
	spkBytes, err := base64.StdEncoding.DecodeString(devicePubKeyB64)
	if err != nil {
		return nil, fmt.Errorf("decode device public key: %w", err)
	}
	ks, err := curve25519.X25519(seed, spkBytes)
	if err != nil {
		return nil, fmt.Errorf("X25519 shared secret: %w", err)
	}
	return ks, nil
}

// buildEjwt constructs the eJWT used for password authentication.
// Header: {"ecdh":"x25519","alg":"HS256","typ":"JWT"}
// Signature: HMAC-SHA256(header.payload, K_s), K_s = X25519(seed, devicePubKey)
// DEV-532: takes K_s, so the same code signs with a fresh or a cached secret.
func buildEjwt(ks []byte, payload map[string]interface{}) (string, error) {
	hdrJSON, err := json.Marshal(map[string]string{"ecdh": "x25519", "alg": "HS256", "typ": "JWT"})
	if err != nil {
		return "", err
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	hdr := base64.RawURLEncoding.EncodeToString(hdrJSON)
	bdy := base64.RawURLEncoding.EncodeToString(payloadJSON)
	input := hdr + "." + bdy

	mac := hmac.New(sha256.New, ks)
	mac.Write([]byte(input))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return input + "." + sig, nil
}

// AuthPassword authenticates with the local password and returns a scoped JWT.
//
// Pass password=nil to reuse the per-boot session secret cached by an earlier
// call (DEV-532) — the second and further scopes then need neither the
// password nor another PBKDF2 pass. This requires Config.DisableKeyCache to be
// false (the default) and an earlier call with the password against the same
// device in its current boot (same eid and spk), within Config.KeyCacheTTL;
// otherwise the cached secret is dropped and the call fails with code
// "auth_password_required". A call with a password always derives afresh and
// replaces the cached secret.
//
// Against an http:// base URL a login is refused with code "plain_http_login"
// unless Config.AllowPlainHTTPLogin is set (DEV-532); a token already in the
// JWT cache is still returned.
//
// The caller owns password and is responsible for zeroing it; the SDK does not,
// precisely so that it can be passed to several AuthPassword calls in a row.
//
// DEV-535: before a cached token is returned - also with a password given - the
// device's boot is checked, at most every 10 s, by the spk of a login
// challenge; a new spk drops every token and the remembered secret of the old
// boot, so the call logs in afresh instead of returning a token the device
// will refuse.
//
// The token carries scope as a string. AuthPasswordScopes asks for several.
func (c *Client) AuthPassword(ctx context.Context, password []byte, scope string, expSeconds int) (string, error) {
	return c.authPassword(ctx, password, scope, []string{scope}, expSeconds)
}

// AuthPasswordScopes is AuthPassword for a token holding up to MaxScopes
// values (DEV-436), sent as an array even when there is one. A cached token
// holding all of them is returned without asking the device.
func (c *Client) AuthPasswordScopes(ctx context.Context, password []byte, scopes []string, expSeconds int) (string, error) {
	return c.authPassword(ctx, password, append([]string(nil), scopes...), scopes, expSeconds)
}

// wire is what goes into the scope claim: a string or a []string, as given.
func (c *Client) authPassword(ctx context.Context, password []byte, wire interface{}, scopes []string, expSeconds int) (string, error) {
	if err := checkScopes(scopes); err != nil {
		return "", err
	}
	c.bootCheck(ctx) // DEV-535: never a token of the device's previous boot
	if jwt, ok := c.cacheFind(scopes, ""); ok {
		return jwt, nil
	}
	// DEV-532: neither the password's eJWT nor the cached secret's goes over
	// plain http unless the caller opted in; refused before any request.
	if !c.plainHTTP && strings.HasPrefix(strings.ToLower(c.baseURL), "http://") {
		return "", &HemError{
			Message: "password login over plain http is refused (Config.AllowPlainHTTPLogin)",
			Code:    "plain_http_login",
		}
	}
	// Without a password only a remembered secret will do; one that is gone or
	// past KeyCacheTTL is known without asking the device (as in the JS SDK).
	if password == nil && !c.remembered() {
		return "", errPasswordRequired()
	}

	var challenge struct {
		EID string `json:"eid"`
		SPK string `json:"spk"`
		JTI string `json:"jti"`
		Exp int64  `json:"exp"`
		Lbl string `json:"lbl"`
	}
	if err := c.req(ctx, "GET", c.baseURL+"/api/auth/token", nil, "", &challenge); err != nil {
		return "", err
	}
	c.seeSpk(challenge.SPK) // DEV-535: a new spk drops the tokens of the old boot

	ks, pubKeyB64, fresh, err := c.sessionFor(password, challenge.EID, challenge.SPK) // DEV-532
	if err != nil {
		return "", err
	}
	// DEV-532: wipes it unless remembered below (fresh is nil then; a closure,
	// so the variable is read at return, not now).
	defer func() { fresh.wipe() }()
	defer zeroBytes(ks)

	iat := time.Now().Unix() - 5
	payload := map[string]interface{}{
		"jti":   challenge.JTI,
		"aud":   challenge.SPK,
		"exp":   iat + int64(expSeconds),
		"iat":   iat,
		"iss":   pubKeyB64,
		"scope": wire,
	}

	ejwt, err := buildEjwt(ks, payload) // DEV-532
	if err != nil {
		return "", err
	}

	var resp struct {
		Token string `json:"token"`
	}
	if err := c.req(ctx, "POST", c.baseURL+"/api/auth/token", map[string]string{"auth": ejwt}, "", &resp); err != nil {
		return "", err
	}
	if resp.Token == "" {
		return "", &HemError{Message: "no token in auth response", Code: "auth_failed"}
	}
	if fresh != nil { // DEV-532: remembered only once the device took it - a wrong password is not kept
		c.mu.Lock()
		c.dropSession()
		c.sess, fresh = fresh, nil
		c.mu.Unlock()
	}
	c.cacheStore(scopes, resp.Token, "")
	return resp.Token, nil
}

// sessionFor returns a private copy of the per-boot session secret
// K_s = X25519(seed, spk) for the challenge (eid, spk) and the user public key
// (base64) that goes into iss (DEV-532).
//
// With a password the seed is derived, used for K_s and the public key, and
// zeroed at once; when caching is on, fresh is the entry to remember - the
// caller stores it only after the device accepted the login. Without one the
// cached entry is used only for the same eid and spk (the same device boot)
// within KeyCacheTTL; otherwise it is zeroed and dropped.
//
// The copy is what makes ClearKeys safe to call while a request is in flight:
// it wipes the cached secret without touching the one the request is signing
// with.
func (c *Client) sessionFor(password []byte, eid, spk string) (ks []byte, iss string, fresh *sessionKey, err error) {
	if password == nil {
		if c.keyCache {
			c.mu.Lock()
			s := c.sess
			if s != nil && s.eid == eid && s.spk == spk && (s.until.IsZero() || time.Now().Before(s.until)) {
				ks, iss = append([]byte(nil), s.ks...), s.iss
			} else {
				c.dropSession() // another device, a reboot or TTL over
			}
			c.mu.Unlock()
			if ks != nil {
				return ks, iss, nil, nil
			}
		}
		return nil, "", nil, errPasswordRequired()
	}

	seed, iss, err := deriveX25519(password, eid)
	if err != nil {
		return nil, "", nil, err
	}
	ks, err = sessionSecret(seed, spk)
	zeroBytes(seed) // the seed is never kept
	if err != nil {
		return nil, "", nil, err
	}
	if c.keyCache {
		fresh = &sessionKey{eid: eid, spk: spk, iss: iss, ks: append([]byte(nil), ks...)}
		if c.keyTTL > 0 {
			fresh.until = time.Now().Add(c.keyTTL)
		}
	}
	return ks, iss, fresh, nil
}

func errPasswordRequired() error {
	return &HemError{
		Message: "no cached key for this device: a password is required",
		Code:    "auth_password_required",
	}
}

// remembered reports whether a session secret is cached and within
// KeyCacheTTL; one past it is zeroed and dropped. Whether it is of the
// device's current boot only the challenge tells (sessionFor).
func (c *Client) remembered() bool {
	if !c.keyCache {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess != nil && (c.sess.until.IsZero() || time.Now().Before(c.sess.until)) {
		return true
	}
	c.dropSession()
	return false
}

// RemoteOpts tunes the mobile-push authentication flow.
type RemoteOpts struct {
	// PollInterval is the delay between broker polls. Zero selects 2 s.
	PollInterval time.Duration
	// PollTimeout gives up on an unanswered request. Zero selects 60 s.
	PollTimeout time.Duration
	// OnPending, when set, is called before every poll. The SDK writes nothing
	// itself — this is where a CLI prints "waiting for confirmation".
	OnPending func()
	// TTL is how long the token should live, whole seconds from 60 s to 12 h,
	// sent as ttl=<s> in the request's ctx: the Authenticator starts its
	// period choice there (15 min without it) and the person may choose
	// another. The device has no field for it and cuts any token at 12 h.
	// Zero sends none. A token asked for with a TTL is cached for calls with
	// the same TTL only - the ctx is part of the token.
	TTL time.Duration
	// Note is shown with the request on the phone (auth/ext/request note,
	// 1..128 bytes of UTF-8; one-way, the device does not check it).
	// Empty sends none.
	Note string
}

// remoteNoteMax: auth/ext/request note, 1..128 bytes of UTF-8.
const remoteNoteMax = 128

// remoteCtx is the ctx of a remote request: ttl=<s> when a TTL is asked for,
// else "" (nothing sent).
func remoteCtx(ttl time.Duration) (string, error) {
	if ttl == 0 {
		return "", nil
	}
	if ttl%time.Second != 0 || ttl < time.Minute || ttl > 12*time.Hour {
		return "", &HemError{Message: "AuthRemote: TTL is a whole number of seconds, 60..43200", Code: "invalid_arg"}
	}
	return "ttl=" + strconv.FormatInt(int64(ttl/time.Second), 10), nil
}

// AuthRemote authenticates via a mobile push notification and returns a scoped
// JWT. The user approves the request in the Encedo authenticator app.
// Cancelling ctx aborts the wait and returns ctx.Err().
func (c *Client) AuthRemote(ctx context.Context, scope string, opts RemoteOpts) (string, error) {
	return c.authRemote(ctx, scope, []string{scope}, opts)
}

// AuthRemoteScopes is AuthRemote for a token holding up to MaxScopes values,
// shown together in one approval. The app may approve fewer than were asked:
// TokenScopes on the result says which. Put keymgmt:use:<kid> first - the
// device attaches the key's label to the first such value, and the phone shows
// it.
func (c *Client) AuthRemoteScopes(ctx context.Context, scopes []string, opts RemoteOpts) (string, error) {
	return c.authRemote(ctx, append([]string(nil), scopes...), scopes, opts)
}

func (c *Client) authRemote(ctx context.Context, wire interface{}, scopes []string, opts RemoteOpts) (string, error) {
	if err := checkScopes(scopes); err != nil {
		return "", err
	}
	reqCtx, err := remoteCtx(opts.TTL)
	if err != nil {
		return "", err
	}
	if len(opts.Note) > remoteNoteMax || !utf8.ValidString(opts.Note) {
		return "", &HemError{Message: fmt.Sprintf("AuthRemote: note is 1..%d bytes of UTF-8", remoteNoteMax), Code: "invalid_arg"}
	}
	c.bootCheck(ctx) // DEV-535
	if jwt, ok := c.cacheFind(scopes, reqCtx); ok {
		return jwt, nil
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	pollTimeout := opts.PollTimeout
	if pollTimeout <= 0 {
		pollTimeout = 60 * time.Second
	}

	// Step 1: broker session
	var session map[string]interface{}
	if err := c.req(ctx, "GET", c.broker+"/notify/session", nil, "", &session); err != nil {
		return "", err
	}

	// Step 2: request auth from the device (full session data + scope)
	session["scope"] = wire
	if reqCtx != "" {
		session["ctx"] = reqCtx
	}
	if opts.Note != "" {
		session["note"] = opts.Note
	}
	var challenge map[string]interface{}
	if err := c.req(ctx, "POST", c.baseURL+"/api/auth/ext/request", session, "", &challenge); err != nil {
		return "", err
	}

	// Step 3: forward the challenge to the broker
	var event struct {
		EventID string `json:"eventid"`
	}
	if err := c.req(ctx, "POST", c.broker+"/notify/event/new", challenge, "", &event); err != nil {
		return "", err
	}
	if event.EventID == "" {
		return "", &HemError{Message: "no eventid from broker", Code: "broker_error"}
	}

	// Step 4: poll until the user approves, denies, or the deadline passes
	deadline := time.Now().Add(pollTimeout)
	var result map[string]interface{}

	for time.Now().Before(deadline) {
		if opts.OnPending != nil {
			opts.OnPending()
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(pollInterval):
		}

		var polled map[string]interface{}
		status, err := c.do(ctx, "GET", c.broker+"/notify/event/check/"+event.EventID, nil, "", &polled)
		if err != nil {
			return "", err
		}
		if status == http.StatusAccepted {
			continue // the user has not answered yet
		}
		result = polled
		break
	}

	if result == nil {
		return "", &HemError{Message: "remote auth timed out", Code: "timeout"}
	}

	if deny, _ := result["deny"].(bool); deny {
		return "", &HemError{Message: "auth denied by user", Code: "denied"}
	}
	authreply, _ := result["authreply"].(string)
	if authreply == "" {
		return "", &HemError{Message: "missing authreply", Code: "broker_error"}
	}

	var tokenResp struct {
		Token string `json:"token"`
	}
	if err := c.req(ctx, "POST", c.baseURL+"/api/auth/ext/token",
		map[string]string{"authreply": authreply}, "", &tokenResp); err != nil {
		return "", err
	}
	if tokenResp.Token == "" {
		return "", &HemError{Message: "no token in ext/token response", Code: "auth_failed"}
	}
	c.cacheStore(scopes, tokenResp.Token, reqCtx)
	return tokenResp.Token, nil
}

// -- Mobile authenticators ---------------------------------------------------

// extAuthMac is what authenticates this device to the broker for the
// subscriber calls: the device's eid, a broker session for an ephemeral key,
// and POST /api/auth/ext/mac over that key - {nonce, mac, eid, epk}. It proves
// that whoever asks holds a system:config (or auth:ext:pair) token, and the
// broker answers for that device only.
func (c *Client) extAuthMac(ctx context.Context, token string) (map[string]interface{}, error) {
	var config struct {
		EID string `json:"eid"`
	}
	if err := c.req(ctx, "GET", c.baseURL+"/api/system/config", nil, token, &config); err != nil {
		return nil, err
	}
	if config.EID == "" {
		return nil, &HemError{Message: "no eid in device config", Code: "ext_register_error"}
	}
	var session struct {
		EPK string `json:"epk"`
	}
	if err := c.req(ctx, "POST", c.broker+"/notify/session", map[string]string{"eid": config.EID}, "", &session); err != nil {
		return nil, err
	}
	if session.EPK == "" {
		return nil, &HemError{Message: "no epk from broker", Code: "broker_error"}
	}
	mac := map[string]interface{}{}
	if err := c.req(ctx, "POST", c.baseURL+"/api/auth/ext/mac", map[string]string{"epk": session.EPK}, token, &mac); err != nil {
		return nil, err
	}
	mac["epk"] = session.EPK
	return mac, nil
}

// TestExtAuth is a connection test: the broker pushes eight digits to one
// paired phone (pid, as the broker lists it) and the Authenticator shows
// them, so a person can compare the two screens. Nothing is asked of the
// phone and nothing changes. code is the eight digits; "" draws them at
// random. It returns the code sent and whether the broker handed it to FCM.
//
// Errors: "bad_input" for a code that is not eight digits; http_409 when FCM
// no longer knows the phone (pair it again), http_429 for a second test of
// the same phone within a minute, http_502 when FCM failed.
// Scope: system:config or auth:ext:pair
func (c *Client) TestExtAuth(ctx context.Context, token, pid, code string) (string, bool, error) {
	if code == "" {
		n, err := rand.Int(rand.Reader, big.NewInt(100_000_000))
		if err != nil {
			return "", false, err
		}
		code = fmt.Sprintf("%08d", n.Int64())
	}
	if !eightDigits(code) {
		return "", false, &HemError{Message: "the test code is eight digits", Code: "bad_input"}
	}
	token, err := c.auto(ctx, token, "TestExtAuth", "") // DEV-535
	if err != nil {
		return "", false, err
	}
	mac, err := c.extAuthMac(ctx, token)
	if err != nil {
		return "", false, err
	}
	mac["pid"] = pid
	mac["code"] = code
	var resp struct {
		Sent bool `json:"sent"`
	}
	if err := c.req(ctx, "POST", c.broker+"/notify/subscribers/test", mac, "", &resp); err != nil {
		return "", false, err
	}
	return code, resp.Sent, nil
}

func eightDigits(s string) bool {
	if len(s) != 8 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// -- Key management ----------------------------------------------------------

// KeyEntry is one key of a list or search page.
type KeyEntry struct {
	KID   string
	Label string
	// Type is the key type, e.g. CURVE25519; the device reports usage flags in
	// front of it ("ECDH,ExDSA,SECP256R1"), and those are in Flags.
	Type    string
	Flags   []string
	Created int64
	Updated int64
	Descr   []byte // raw binary, nil if not set
	// PubKey is set only when the page was asked for public keys and the
	// device allows it (pubkey_in_search / pubkey_in_list); never on an
	// anonymous search.
	PubKey []byte
	Der    []byte // a GENERIC_DER record's content, when the device sends it
}

// KeyPage is one page of a list or search.
//
// The next page starts at Offset+Listed. For a list Listed can exceed
// len(Keys): a record failing its CRC takes a slot (Invalid) and is not in
// Keys. For a search Listed equals len(Keys) and Total counts every record,
// not the matches, so a search ends on a page that lists nothing.
type KeyPage struct {
	Keys    []KeyEntry
	Offset  int
	Total   int
	Listed  int
	Deleted int
	Invalid int
}

// PageSize is the most entries the device returns in one page. A page asked
// for public keys ends earlier, after 3 post-quantum keys.
const PageSize = 15

// listResp is the shared response shape for the list and search endpoints.
type listResp struct {
	Offset  *int `json:"offset"`
	Total   *int `json:"total"`
	Listed  *int `json:"listed"`
	Deleted int  `json:"deleted"`
	Invalid int  `json:"invalid"`
	List    []struct {
		KID     string `json:"kid"`
		Label   string `json:"label"`
		Type    string `json:"type"`
		Created int64  `json:"created"`
		Updated int64  `json:"updated"`
		Descr   string `json:"descr"`  // base64
		PubKey  string `json:"pubkey"` // base64
		Der     string `json:"der"`    // base64
	} `json:"list"`
}

func keyPage(resp listResp, offset int) KeyPage {
	page := KeyPage{Keys: make([]KeyEntry, 0, len(resp.List)), Offset: offset,
		Deleted: resp.Deleted, Invalid: resp.Invalid}
	for _, e := range resp.List {
		entry := KeyEntry{KID: e.KID, Label: e.Label, Created: e.Created, Updated: e.Updated}
		if parts := splitNonEmpty(e.Type); len(parts) > 0 {
			entry.Type = parts[len(parts)-1]
			entry.Flags = parts[:len(parts)-1]
		}
		entry.Descr = b64OrNil(e.Descr)
		entry.PubKey = b64OrNil(e.PubKey)
		entry.Der = b64OrNil(e.Der)
		page.Keys = append(page.Keys, entry)
	}
	page.Total, page.Listed = len(page.Keys), len(page.Keys)
	if resp.Offset != nil {
		page.Offset = *resp.Offset
	}
	if resp.Total != nil {
		page.Total = *resp.Total
	}
	if resp.Listed != nil {
		page.Listed = *resp.Listed
	}
	return page
}

func splitNonEmpty(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func b64OrNil(s string) []byte {
	if s == "" {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

// ListOpts selects a page of ListKeys.
type ListOpts struct {
	Offset int
	Limit  int // 0 selects PageSize; the device caps it there
	// ReturnPubkey adds public keys - only on a device personalised with the
	// pubkey_in_list policy, ignored without it.
	ReturnPubkey bool
}

// ListKeys returns one page of the key repository, in storage order (a
// changed key moves to the end).
// Scope: keymgmt:list
func (c *Client) ListKeys(ctx context.Context, token string, opts ListOpts) (KeyPage, error) {
	token, err := c.auto(ctx, token, "ListKeys", "") // DEV-535
	if err != nil {
		return KeyPage{}, err
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = PageSize
	}
	url := fmt.Sprintf("%s/api/keymgmt/list/%d/%d", c.baseURL, opts.Offset, limit)
	if opts.ReturnPubkey {
		url += "/pubkey"
	}
	var resp listResp
	if err := c.req(ctx, "GET", url, nil, token, &resp); err != nil {
		return KeyPage{}, err
	}
	return keyPage(resp, opts.Offset), nil
}

// ListKeysAll pages through the whole repository: on from Offset+Listed until
// that reaches Total. A page that lists nothing ends the walk too, so a device
// that answered short cannot spin it forever.
// Scope: keymgmt:list
func (c *Client) ListKeysAll(ctx context.Context, token string, returnPubkey bool) ([]KeyEntry, error) {
	token, err := c.auto(ctx, token, "ListKeysAll", "") // DEV-535: one token for every page
	if err != nil {
		return nil, err
	}
	var all []KeyEntry
	for offset := 0; ; {
		page, err := c.ListKeys(ctx, token, ListOpts{Offset: offset, ReturnPubkey: returnPubkey})
		if err != nil {
			return nil, err
		}
		all = append(all, page.Keys...)
		if page.Listed <= 0 {
			return all, nil
		}
		offset += page.Listed
		if offset >= page.Total || offset > 0xffff {
			return all, nil
		}
	}
}

// Match is where a search pattern has to sit in a key's descr.
type Match int

const (
	MatchPrefix   Match = iota // descr starts with the pattern (the zero value)
	MatchSuffix                // descr ends with it
	MatchContains              // anywhere
)

// SearchOpts narrows a search. The zero value is a prefix search of the first
// page.
type SearchOpts struct {
	Match  Match
	Offset int // matches to skip
	Limit  int // 0 selects PageSize; the device caps it there
	Type   string
	// Mode keeps keys with all of these flags: ECDH, ExDSA, "ECDH,ExDSA", HPKE.
	Mode string
	// ReturnPubkey adds public keys - only with the pubkey_in_search policy,
	// and never on an anonymous search.
	ReturnPubkey bool
}

// SearchKeys returns one page of the keys whose descr matches pattern (raw
// bytes, 1..128; the anchor is applied to the base64 form).
//
// Pass token="" for an anonymous search, which the device answers only for a
// prefix of at least 6 bytes and only when allow_keysearch is on; public keys
// are then left out.
// Scope: keymgmt:search, keymgmt:list or auth:ext:pair
func (c *Client) SearchKeys(ctx context.Context, token string, pattern []byte, opts SearchOpts) (KeyPage, error) {
	token, err := c.auto(ctx, token, "SearchKeys", "") // DEV-535; "" stays anonymous
	if err != nil {
		return KeyPage{}, err
	}
	b := base64.StdEncoding.EncodeToString(pattern)
	switch opts.Match {
	case MatchPrefix:
		b = "^" + b
	case MatchSuffix:
		b += "$"
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = PageSize
	}
	body := map[string]interface{}{"descr": b, "offset": opts.Offset, "limit": limit}
	if opts.Type != "" {
		body["type"] = opts.Type
	}
	if opts.Mode != "" {
		body["mode"] = opts.Mode
	}
	if opts.ReturnPubkey {
		body["return_pubkey"] = true
	}
	var resp listResp
	if err := c.req(ctx, "POST", c.baseURL+"/api/keymgmt/search", body, token, &resp); err != nil {
		return KeyPage{}, err
	}
	return keyPage(resp, opts.Offset), nil
}

// SearchKeysAll returns every key SearchKeys would find, across pages. A
// search page can end early (after 3 post-quantum keys with public keys) and
// its Total counts every record, not the matches, so the walk goes on from
// Offset+Listed until a page lists nothing - the device's rule, at the price
// of one request that finds nothing. opts.Offset and opts.Limit are ignored.
// Scope: as SearchKeys
func (c *Client) SearchKeysAll(ctx context.Context, token string, pattern []byte, opts SearchOpts) ([]KeyEntry, error) {
	token, err := c.auto(ctx, token, "SearchKeysAll", "") // DEV-535: one token for every page; "" stays anonymous
	if err != nil {
		return nil, err
	}
	var all []KeyEntry
	opts.Limit = PageSize
	for opts.Offset = 0; ; {
		page, err := c.SearchKeys(ctx, token, pattern, opts)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Keys...)
		if page.Listed <= 0 {
			return all, nil
		}
		opts.Offset += page.Listed
		if opts.Offset > 0xffff {
			return all, nil
		}
	}
}

// CreateKey generates a new key in the repository and returns its KID.
// keyType is CURVE25519, ED25519, AES256, … ; mode is the usage mode required
// by NIST ECC keys ("ECDH", "ExDSA", "ECDH,ExDSA") and may be empty.
// descr is raw binary, up to 128 bytes, and may be nil.
// Scope: keymgmt:gen
func (c *Client) CreateKey(ctx context.Context, token, label, keyType string, descr []byte, mode string) (kid string, err error) {
	if token, err = c.auto(ctx, token, "CreateKey", ""); err != nil { // DEV-535
		return "", err
	}
	body := map[string]interface{}{
		"label": label,
		"type":  keyType,
	}
	if len(descr) > 0 {
		body["descr"] = base64.StdEncoding.EncodeToString(descr)
	}
	if mode != "" {
		body["mode"] = mode
	}
	var resp struct {
		KID string `json:"kid"`
	}
	if err := c.req(ctx, "POST", c.baseURL+"/api/keymgmt/create", body, token, &resp); err != nil {
		return "", err
	}
	if resp.KID == "" {
		return "", &HemError{Message: "no kid in create response", Code: "create_error"}
	}
	return resp.KID, nil
}

// ImportKey imports an external public key and returns its KID.
// pubkey is raw binary — for NIST ECC keys a compressed SEC1 point (0x02/0x03||X),
// which also requires mode to be set.
// Scope: keymgmt:imp
func (c *Client) ImportKey(ctx context.Context, token, label, keyType string, pubkey, descr []byte, mode string) (kid string, err error) {
	if token, err = c.auto(ctx, token, "ImportKey", ""); err != nil { // DEV-535
		return "", err
	}
	body := map[string]interface{}{
		"label":  label,
		"type":   keyType,
		"pubkey": base64.StdEncoding.EncodeToString(pubkey),
	}
	if len(descr) > 0 {
		body["descr"] = base64.StdEncoding.EncodeToString(descr)
	}
	if mode != "" {
		body["mode"] = mode
	}
	var resp struct {
		KID string `json:"kid"`
	}
	if err := c.req(ctx, "POST", c.baseURL+"/api/keymgmt/import", body, token, &resp); err != nil {
		return "", err
	}
	if resp.KID == "" {
		return "", &HemError{Message: "no kid in import response", Code: "import_error"}
	}
	return resp.KID, nil
}

// UpdateKey updates a key's label and/or description.
// An empty label omits the field, a nil descr omits it likewise, and at least
// one of the two must be set.
//
// Note that the reference test suite always sends both (hem-api-tester,
// test_10.php), and a device may reject an update that carries only a
// description. Passing the key's current label alongside a new description is
// the safe shape.
// Scope: keymgmt:upd
func (c *Client) UpdateKey(ctx context.Context, token, kid, label string, descr []byte) error {
	if label == "" && descr == nil {
		return &HemError{Message: "UpdateKey: label or descr must be set", Code: "invalid_arg"}
	}
	token, err := c.auto(ctx, token, "UpdateKey", kid) // DEV-535
	if err != nil {
		return err
	}
	body := map[string]interface{}{"kid": kid}
	if label != "" {
		body["label"] = label
	}
	if descr != nil {
		body["descr"] = base64.StdEncoding.EncodeToString(descr)
	}
	return c.req(ctx, "POST", c.baseURL+"/api/keymgmt/update", body, token, nil)
}

// DeleteKey removes a key from the repository. The operation is irreversible:
// a private key deleted here cannot be recovered from anywhere else.
// Scope: keymgmt:del
func (c *Client) DeleteKey(ctx context.Context, token, kid string) error {
	token, err := c.auto(ctx, token, "DeleteKey", kid) // DEV-535
	if err != nil {
		return err
	}
	return c.req(ctx, "DELETE", c.baseURL+"/api/keymgmt/delete/"+kid, nil, token, nil)
}

// PubKeyInfo is the public half of a key stored in the HEM.
type PubKeyInfo struct {
	PubKey  []byte // raw binary
	Type    string
	Updated int64
}

// GetPubKey retrieves the public key and metadata for a key ID.
//
// Scope: keymgmt:get reads any key's public part; keymgmt:use:<KID> covers that
// one key and serves as well. A key id the device cannot resolve comes back as
// HTTP 406, not 404 — the status describes existence here, not permission, and
// a caller checking whether a key is present has to read it that way.
func (c *Client) GetPubKey(ctx context.Context, token, kid string) (PubKeyInfo, error) {
	token, err := c.auto(ctx, token, "GetPubKey", kid) // DEV-535
	if err != nil {
		return PubKeyInfo{}, err
	}
	var resp struct {
		PubKey  string `json:"pubkey"`
		Type    string `json:"type"`
		Updated int64  `json:"updated"`
	}
	if err := c.req(ctx, "GET", c.baseURL+"/api/keymgmt/get/"+kid, nil, token, &resp); err != nil {
		return PubKeyInfo{}, err
	}
	raw, err := base64.StdEncoding.DecodeString(resp.PubKey)
	if err != nil {
		return PubKeyInfo{}, &HemError{Message: fmt.Sprintf("decode pubkey: %v", err), Code: "decode_error"}
	}
	return PubKeyInfo{PubKey: raw, Type: resp.Type, Updated: resp.Updated}, nil
}

// -- Cryptography ------------------------------------------------------------

// CryptoOpts carries the optional fields shared by the /api/crypto/* endpoints.
// The zero value uses the key at kid directly and lets the device pick its
// default algorithm.
//
// ExtKID and PubKey both name a peer public key, which turns the operation into
// an indirect one: the device runs ECDH between kid and the peer key and uses
// the shared secret as the operation's key. The peer key must be of the same
// type as kid. Naming kid's own public key is legal and yields a self-ECDH key
// that exists only inside the device.
//
// Each method rejects the fields its endpoint does not accept, so an option
// that would be ignored on the wire is reported as "invalid_arg" instead.
type CryptoOpts struct {
	Alg    string // ECDH: hash over the shared secret, "" for raw. HMAC: SHA2-256/384/512, SHA3-256/384/512. Cipher: AES256-GCM, AES256-CBC, … Wrap: AES128/AES192/AES256
	ExtKID string // peer public key already stored in the HEM
	PubKey []byte // raw peer public key; must not be combined with ExtKID
	AAD    []byte // cipher encrypt/decrypt, GCM modes only
	Ctx    []byte // HKDF context (hkdf_ctx), max 128 bytes — cipher and wrap/unwrap, modes 1/2
	Salt   []byte // HKDF salt (hkdf_salt), max 128 bytes — cipher and wrap/unwrap, modes 1/2
	IV     []byte // explicit IV — cipher decrypt and wrap/unwrap
	Tag    []byte // GCM authentication tag — cipher decrypt only
}

// applyPeer writes the ext_kid/pubkey selector into body.
func (o CryptoOpts) applyPeer(body map[string]interface{}) error {
	if o.ExtKID != "" && len(o.PubKey) > 0 {
		return &HemError{Message: "set ExtKID or PubKey, not both", Code: "invalid_arg"}
	}
	if o.ExtKID != "" {
		body["ext_kid"] = o.ExtKID
	} else if len(o.PubKey) > 0 {
		body["pubkey"] = base64.StdEncoding.EncodeToString(o.PubKey)
	}
	return nil
}

// applyHKDF writes hkdf_ctx and hkdf_salt into body. Firmware 1.3 reads only
// these names; the `ctx` field older builds of this SDK sent is ignored by the
// device, so a key derived "with" it was derived without any context.
func (o CryptoOpts) applyHKDF(body map[string]interface{}) {
	if len(o.Ctx) > 0 {
		body["hkdf_ctx"] = base64.StdEncoding.EncodeToString(o.Ctx)
	}
	if len(o.Salt) > 0 {
		body["hkdf_salt"] = base64.StdEncoding.EncodeToString(o.Salt)
	}
}

// reject reports the options set by the caller that the endpoint does not accept.
func (o CryptoOpts) reject(op string, allowed ...string) error {
	ok := func(name string) bool {
		for _, a := range allowed {
			if a == name {
				return true
			}
		}
		return false
	}
	var bad []string
	if o.Alg != "" && !ok("alg") {
		bad = append(bad, "Alg")
	}
	if len(o.AAD) > 0 && !ok("aad") {
		bad = append(bad, "AAD")
	}
	if len(o.Ctx) > 0 && !ok("ctx") {
		bad = append(bad, "Ctx")
	}
	if len(o.Salt) > 0 && !ok("ctx") {
		bad = append(bad, "Salt")
	}
	if len(o.IV) > 0 && !ok("iv") {
		bad = append(bad, "IV")
	}
	if len(o.Tag) > 0 && !ok("tag") {
		bad = append(bad, "Tag")
	}
	if len(bad) > 0 {
		return &HemError{
			Message: fmt.Sprintf("%s does not accept %s", op, strings.Join(bad, ", ")),
			Code:    "invalid_arg",
		}
	}
	if len(o.Ctx) > maxCtx {
		return &HemError{
			Message: fmt.Sprintf("%s: ctx is %d bytes, max %d", op, len(o.Ctx), maxCtx),
			Code:    "invalid_arg",
		}
	}
	if len(o.Salt) > maxCtx {
		return &HemError{
			Message: fmt.Sprintf("%s: salt is %d bytes, max %d", op, len(o.Salt), maxCtx),
			Code:    "invalid_arg",
		}
	}
	return nil
}

// checkMsgSize guards the device's 2048-byte limit on /api/crypto/* payloads,
// which otherwise surfaces as an opaque HTTP 400.
func checkMsgSize(op string, msg []byte) error {
	if len(msg) > maxCryptoMsg {
		return &HemError{
			Message: fmt.Sprintf("%s: message is %d bytes, max %d", op, len(msg), maxCryptoMsg),
			Code:    "invalid_arg",
		}
	}
	return nil
}

// ECDH runs a Curve25519 (or NIST ECC) ECDH on the device and returns the
// shared secret. Set opts.PubKey for a peer key held in software, opts.ExtKID
// for one already imported into the HEM — the latter keeps both operands inside
// the device. opts.Alg hashes the result; leave it empty for the raw secret,
// which is what the WireGuard Noise handshake needs.
// Honours: Alg, ExtKID, PubKey. Scope: keymgmt:use:<KID>
func (c *Client) ECDH(ctx context.Context, token, kid string, opts CryptoOpts) ([]byte, error) {
	if err := opts.reject("ECDH", "alg"); err != nil {
		return nil, err
	}
	token, err := c.auto(ctx, token, "ECDH", kid) // DEV-535
	if err != nil {
		return nil, err
	}
	body := map[string]interface{}{"kid": kid}
	if err := opts.applyPeer(body); err != nil {
		return nil, err
	}
	if opts.Alg != "" {
		body["alg"] = opts.Alg
	}
	var resp struct {
		ECDH string `json:"ecdh"`
	}
	if err := c.req(ctx, "POST", c.baseURL+"/api/crypto/ecdh", body, token, &resp); err != nil {
		return nil, err
	}
	if resp.ECDH == "" {
		return nil, &HemError{Message: "no ecdh in response", Code: "ecdh_error"}
	}
	raw, err := base64.StdEncoding.DecodeString(resp.ECDH)
	if err != nil {
		return nil, &HemError{Message: fmt.Sprintf("decode ECDH result: %v", err), Code: "decode_error"}
	}
	return raw, nil
}

// HmacHash computes an HMAC over msg (max 2048 bytes) with a key in the HEM.
// With opts.ExtKID or opts.PubKey the MAC key is the ECDH shared secret rather
// than the key at kid, so pointing at kid's own public key produces a MAC key
// that never exists outside the device.
// Honours: Alg, ExtKID, PubKey. Scope: keymgmt:use:<KID>
func (c *Client) HmacHash(ctx context.Context, token, kid string, msg []byte, opts CryptoOpts) ([]byte, error) {
	if err := opts.reject("HmacHash", "alg"); err != nil {
		return nil, err
	}
	if err := checkMsgSize("HmacHash", msg); err != nil {
		return nil, err
	}
	token, err := c.auto(ctx, token, "HmacHash", kid) // DEV-535
	if err != nil {
		return nil, err
	}
	body := map[string]interface{}{
		"kid": kid,
		"msg": base64.StdEncoding.EncodeToString(msg),
	}
	if err := opts.applyPeer(body); err != nil {
		return nil, err
	}
	if opts.Alg != "" {
		body["alg"] = opts.Alg
	}
	var resp struct {
		MAC string `json:"mac"`
	}
	if err := c.req(ctx, "POST", c.baseURL+"/api/crypto/hmac/hash", body, token, &resp); err != nil {
		return nil, err
	}
	if resp.MAC == "" {
		return nil, &HemError{Message: "no mac in hmac/hash response", Code: "hmac_error"}
	}
	raw, err := base64.StdEncoding.DecodeString(resp.MAC)
	if err != nil {
		return nil, &HemError{Message: fmt.Sprintf("decode mac: %v", err), Code: "decode_error"}
	}
	return raw, nil
}

// HmacVerify checks a MAC on the device. It returns nil when the MAC is valid
// and a *HemError otherwise — the comparison happens inside the HEM, so a
// caller never has to write a constant-time compare of its own.
//
// Firmware 1.3 answers a MAC that does not match with 200 and
// {"verified":false}, not with an HTTP error, so the body is the verdict: a
// false or a missing `verified` is Code "not_verified". Anything else from the
// device is an error as before.
// opts must match the HmacHash call that produced the MAC.
// Honours: Alg, ExtKID, PubKey. Scope: keymgmt:use:<KID>
func (c *Client) HmacVerify(ctx context.Context, token, kid string, msg, mac []byte, opts CryptoOpts) error {
	if err := opts.reject("HmacVerify", "alg"); err != nil {
		return err
	}
	if err := checkMsgSize("HmacVerify", msg); err != nil {
		return err
	}
	token, err := c.auto(ctx, token, "HmacVerify", kid) // DEV-535
	if err != nil {
		return err
	}
	body := map[string]interface{}{
		"kid": kid,
		"msg": base64.StdEncoding.EncodeToString(msg),
		"mac": base64.StdEncoding.EncodeToString(mac),
	}
	if err := opts.applyPeer(body); err != nil {
		return err
	}
	if opts.Alg != "" {
		body["alg"] = opts.Alg
	}
	var resp struct {
		Verified *bool `json:"verified"`
	}
	if err := c.req(ctx, "POST", c.baseURL+"/api/crypto/hmac/verify", body, token, &resp); err != nil {
		return err
	}
	if resp.Verified == nil || !*resp.Verified {
		return &HemError{Message: "HEM: the MAC does not verify", Code: "not_verified"}
	}
	return nil
}

// CipherResult holds the output of CipherEncrypt.
type CipherResult struct {
	Ciphertext []byte
	IV         []byte // generated by the device
	Tag        []byte // GCM modes only, nil otherwise
}

// CipherEncrypt encrypts plaintext (max 2048 bytes) with a key in the HEM.
// The IV is generated by the device. For ECB the plaintext length must be a
// multiple of 16 bytes.
// Honours: Alg, ExtKID, PubKey, AAD, Ctx. Scope: keymgmt:use:<KID>
func (c *Client) CipherEncrypt(ctx context.Context, token, kid string, plaintext []byte, opts CryptoOpts) (*CipherResult, error) {
	if err := opts.reject("CipherEncrypt", "alg", "aad", "ctx"); err != nil {
		return nil, err
	}
	if err := checkMsgSize("CipherEncrypt", plaintext); err != nil {
		return nil, err
	}
	token, err := c.auto(ctx, token, "CipherEncrypt", kid) // DEV-535
	if err != nil {
		return nil, err
	}
	body := map[string]interface{}{
		"kid": kid,
		"msg": base64.StdEncoding.EncodeToString(plaintext),
	}
	if err := opts.applyPeer(body); err != nil {
		return nil, err
	}
	if opts.Alg != "" {
		body["alg"] = opts.Alg
	}
	if len(opts.AAD) > 0 {
		body["aad"] = base64.StdEncoding.EncodeToString(opts.AAD)
	}
	opts.applyHKDF(body)
	var resp struct {
		Ciphertext string `json:"ciphertext"`
		IV         string `json:"iv"`
		Tag        string `json:"tag"`
	}
	if err := c.req(ctx, "POST", c.baseURL+"/api/crypto/cipher/encrypt", body, token, &resp); err != nil {
		return nil, err
	}
	if resp.Ciphertext == "" {
		return nil, &HemError{Message: "no ciphertext in encrypt response", Code: "cipher_error"}
	}
	out := &CipherResult{}
	out.Ciphertext, _ = base64.StdEncoding.DecodeString(resp.Ciphertext)
	out.IV, _ = base64.StdEncoding.DecodeString(resp.IV)
	if resp.Tag != "" {
		out.Tag, _ = base64.StdEncoding.DecodeString(resp.Tag)
	}
	return out, nil
}

// CipherDecrypt decrypts ciphertext with a key in the HEM. opts.IV is required
// for CBC and GCM, opts.Tag for GCM; the remaining options must match the
// CipherEncrypt call.
// Honours: Alg, ExtKID, PubKey, AAD, Ctx, IV, Tag. Scope: keymgmt:use:<KID>
func (c *Client) CipherDecrypt(ctx context.Context, token, kid string, ciphertext []byte, opts CryptoOpts) ([]byte, error) {
	if err := opts.reject("CipherDecrypt", "alg", "aad", "ctx", "iv", "tag"); err != nil {
		return nil, err
	}
	if err := checkMsgSize("CipherDecrypt", ciphertext); err != nil {
		return nil, err
	}
	token, err := c.auto(ctx, token, "CipherDecrypt", kid) // DEV-535
	if err != nil {
		return nil, err
	}
	body := map[string]interface{}{
		"kid": kid,
		"msg": base64.StdEncoding.EncodeToString(ciphertext),
	}
	if err := opts.applyPeer(body); err != nil {
		return nil, err
	}
	if opts.Alg != "" {
		body["alg"] = opts.Alg
	}
	if len(opts.IV) > 0 {
		body["iv"] = base64.StdEncoding.EncodeToString(opts.IV)
	}
	if len(opts.Tag) > 0 {
		body["tag"] = base64.StdEncoding.EncodeToString(opts.Tag)
	}
	if len(opts.AAD) > 0 {
		body["aad"] = base64.StdEncoding.EncodeToString(opts.AAD)
	}
	opts.applyHKDF(body)
	var resp struct {
		Plaintext string `json:"plaintext"`
	}
	if err := c.req(ctx, "POST", c.baseURL+"/api/crypto/cipher/decrypt", body, token, &resp); err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(resp.Plaintext)
	if err != nil {
		return nil, &HemError{Message: fmt.Sprintf("decode plaintext: %v", err), Code: "decode_error"}
	}
	return raw, nil
}

// CipherWrap wraps key material with a key-encryption key held in the HEM
// (NIST AES key wrap — 32 bytes in, 40 bytes out, deterministic).
// With opts.ExtKID or opts.PubKey the KEK is the ECDH shared secret; opts.Ctx
// then domain-separates it from other wrap uses of the same key, and must be
// repeated verbatim on unwrap.
// Honours: Alg, ExtKID, PubKey, Ctx, IV. Scope: keymgmt:use:<KID>
func (c *Client) CipherWrap(ctx context.Context, token, kid string, data []byte, opts CryptoOpts) ([]byte, error) {
	if err := opts.reject("CipherWrap", "alg", "ctx", "iv"); err != nil {
		return nil, err
	}
	if err := checkMsgSize("CipherWrap", data); err != nil {
		return nil, err
	}
	token, err := c.auto(ctx, token, "CipherWrap", kid) // DEV-535
	if err != nil {
		return nil, err
	}
	body := map[string]interface{}{
		"kid": kid,
		"msg": base64.StdEncoding.EncodeToString(data),
	}
	if err := opts.applyPeer(body); err != nil {
		return nil, err
	}
	if opts.Alg != "" {
		body["alg"] = opts.Alg
	}
	opts.applyHKDF(body)
	if len(opts.IV) > 0 {
		body["iv"] = base64.StdEncoding.EncodeToString(opts.IV)
	}
	var resp struct {
		Wrapped string `json:"wrapped"`
	}
	if err := c.req(ctx, "POST", c.baseURL+"/api/crypto/cipher/wrap", body, token, &resp); err != nil {
		return nil, err
	}
	if resp.Wrapped == "" {
		return nil, &HemError{Message: "no wrapped in wrap response", Code: "cipher_error"}
	}
	raw, err := base64.StdEncoding.DecodeString(resp.Wrapped)
	if err != nil {
		return nil, &HemError{Message: fmt.Sprintf("decode wrapped: %v", err), Code: "decode_error"}
	}
	return raw, nil
}

// CipherUnwrap reverses CipherWrap. opts must match the wrap call exactly —
// a differing Ctx yields a different KEK and the unwrap fails.
// Honours: Alg, ExtKID, PubKey, Ctx, IV. Scope: keymgmt:use:<KID>
func (c *Client) CipherUnwrap(ctx context.Context, token, kid string, wrapped []byte, opts CryptoOpts) ([]byte, error) {
	if err := opts.reject("CipherUnwrap", "alg", "ctx", "iv"); err != nil {
		return nil, err
	}
	if err := checkMsgSize("CipherUnwrap", wrapped); err != nil {
		return nil, err
	}
	token, err := c.auto(ctx, token, "CipherUnwrap", kid) // DEV-535
	if err != nil {
		return nil, err
	}
	body := map[string]interface{}{
		"kid": kid,
		"msg": base64.StdEncoding.EncodeToString(wrapped),
	}
	if err := opts.applyPeer(body); err != nil {
		return nil, err
	}
	if opts.Alg != "" {
		body["alg"] = opts.Alg
	}
	opts.applyHKDF(body)
	if len(opts.IV) > 0 {
		body["iv"] = base64.StdEncoding.EncodeToString(opts.IV)
	}
	var resp struct {
		Unwrapped string `json:"unwrapped"`
	}
	if err := c.req(ctx, "POST", c.baseURL+"/api/crypto/cipher/unwrap", body, token, &resp); err != nil {
		return nil, err
	}
	if resp.Unwrapped == "" {
		return nil, &HemError{Message: "no unwrapped in unwrap response", Code: "cipher_error"}
	}
	raw, err := base64.StdEncoding.DecodeString(resp.Unwrapped)
	if err != nil {
		return nil, &HemError{Message: fmt.Sprintf("decode unwrapped: %v", err), Code: "decode_error"}
	}
	return raw, nil
}

// -- System ------------------------------------------------------------------

// Version describes the device hardware, bootloader and firmware.
type Version struct {
	HWV  string `json:"hwv"`
	BLV  string `json:"blv"`
	FWV  string `json:"fwv"`
	FWS  string `json:"fws"`
	Conf string `json:"conf"`
}

// GetVersion reads the device version. No authorization required, which makes
// it the natural probe for "is a device reachable at this address".
func (c *Client) GetVersion(ctx context.Context) (Version, error) {
	var v Version
	if err := c.req(ctx, "GET", c.baseURL+"/api/system/version", nil, "", &v); err != nil {
		return Version{}, err
	}
	return v, nil
}

// GetStatus reads the device runtime status, including the failure-state flag
// (fls_state) that gates every cryptographic operation. No authorization required.
func (c *Client) GetStatus(ctx context.Context) (map[string]interface{}, error) {
	var s map[string]interface{}
	if err := c.req(ctx, "GET", c.baseURL+"/api/system/status", nil, "", &s); err != nil {
		return nil, err
	}
	return s, nil
}
