# hem-sdk-go

Go client for the Encedo HEM (Hardware Encryption Module) REST API, and the
verifier side of HEM attestation.

```
go get github.com/encedo/hem-sdk-go
```

Go 1.24 or later (`crypto/mlkem`, `crypto/hkdf`, `crypto/sha3`). The only
dependency is `golang.org/x/crypto`.

The package documentation (`go doc github.com/encedo/hem-sdk-go`) covers the
client: tokens and `AutoToken`, keys, the crypto endpoints, HPKE on the device.

## Attestation

A HEM attests itself, and optionally one of its keys with a proof of
possession (PoP), with a JWT signed by its device key
(`POST /api/system/config/attestation`). The SDK checks it on three levels:

| Level | API | Needs |
|---|---|---|
| 1 | `PrepareAttestation`, `VerifyAttestation`: ES256 by the header key, kid, claims, firmware 1.4 scope rules, the PoP against your challenge | nothing |
| 1_ext | `VerifyDeviceCertificate` / `AttestService.VerifyDevice`: the device certificate carries the same key and chains to the pinned Encedo Root CA through a pinned device CA | the CA certificates (`AttestService.PKI`, once) |
| 2 | `AttestService.Validate`: attest.encedo.com checks token and device against its registry and the revocation lists | network |

### Locally

```go
req, state, err := hem.PrepareAttestation(hem.AttestPrepareOpts{
	Aud: "my-verifier", KID: kid, Pop: hem.PopHPKE,
	KeyType: "MLKEM768", PubKey: pub, // key.pubkey.primary from GetPubKey
})
if err != nil { ... }              // Code "unsupported": use the challenge mode
defer state.Wipe()

jwt, err := client.Attest(ctx, hem.AutoToken, req)
res, err := hem.VerifyAttestation(jwt, state, hem.AttestVerifyOpts{})
if err != nil { ... }              // res.Failed names the checks

att, _ := client.GetAttestation(ctx, token, nil)
svc := hem.NewAttestService("", hem.AttestServiceConfig{})
if _, err := svc.VerifyDevice(ctx, res.Point, att.Crt, hem.DeviceCertOpts{}); err != nil { ... }
```

### Challenge mode (attest.encedo.com as a trusted third party)

attest.encedo.com builds the HEM request, keeps the verifier secret and
checks every PoP method:

```go
ch, err := svc.Challenge(ctx, hem.AttestChallengeOpts{
	Aud: "my-verifier", KID: kid, Pop: hem.PopECDH, KeyType: "CURVE448",
})
jwt, err := client.Attest(ctx, hem.AutoToken, ch.Request)
verdict, err := svc.Validate(ctx, jwt, nil, ch.ID)  // err: the request; verdict.Valid(): the token
```

A challenge lives 300 s and serves once; the service limits the rate (HTTP 429).

### PoP methods checked locally

| PoP | Supported | `unsupported` (use the challenge mode) |
|---|---|---|
| `sig` | SECP256R1 / 384R1 / 521R1 (ECDSA SHA-256 / 384 / 512), ED25519 | SECP256K1, ED448, MLDSA44 / 65 / 87 |
| `ecdh` | SECP256R1 / 384R1 / 521R1, CURVE25519 | SECP256K1, CURVE448 |
| `kem` | MLKEM768, MLKEM1024 | MLKEM512 |
| `hpke` | SECP256R1 / 384R1 / 521R1, CURVE25519, MLKEM768, MLKEM1024 | CURVE448, MLKEM512 |

The unsupported ones have no implementation in the Go standard library; the
SDK adds no dependency for them.

The HPKE PoP uses a local RFC 9180 Base-mode sender (export only) over
`crypto/ecdh` and `crypto/mlkem`; Go 1.26's `crypto/hpke` is not used, to keep
Go 1.24.

## Tests

```
go test ./...
```

The attestation tests check the local HPKE against the RFC 9180 and
draft-ietf-hpke-pq vectors (and against `crypto/hpke` when built with Go
1.26), the PoP against vectors made with hem-api-tester's PHP reference, the
scope rules against attest.encedo.com's `scope_check` verdicts, and a token of
a real PPA. They also run every PoP method against a simulated device. The
attest.encedo.com client is tested against an `httptest` server.
