# zjwt

`zjwt` signs ES256 JWTs with a private key held in a PKCS#11 token. The private key never enters the Go process. `Open` returns a `crypto.Signer`, and `ES256` adapts it to `golang-jwt/jwt/v5`.

| Platform | File | PKCS#11 access |
|----------|------|----------------|
| z/OS (`zos`) | `open_zos.go` | ICSF PKCS#11 (`CSNPCA64`) through `internal/zospkcs` |
| other | `open_other.go` | any PKCS#11 module through `crypto11` (SoftHSM for tests, HSMs) |

SoftHSM and `crypto11` exist only on the non-z/OS build. z/OS has no SoftHSM and no `libsofthsm2.so`. The z/OS build does not use `crypto11` or cgo.

## Why

A JWT signing key is a secret that the application must use but never needs to read. AT-TLS removes the TLS key from the application. It does not protect a JWT key. `zjwt` keeps the JWT key in ICSF, so the Go process holds a handle to the key and not the key itself.

## Requirements

- Go 1.27.4 or later. On z/OS, the IBM z/OS Go port, because the z/OS layer uses `runtime.CallLeFuncByPtr`, `runtime.ZosSafeLoad`, and `runtime.XplinkLibvec`.
- z/OS: ICSF with PKCS#11 enabled, the DLL `CSNPCA64` in the search path, and a token in the TKDS for persistent keys.
- Other platforms: a PKCS#11 module and a C toolchain, because `crypto11` uses cgo.

## Install

```sh
go get github.com/ccw-1/zjwt
```

## Use

```go
import (
	"github.com/ccw-1/zjwt"
	"github.com/golang-jwt/jwt/v5"
)

// module is the path of a PKCS#11 library on non-z/OS platforms.
// On z/OS pass an empty string: the library is always CSNPCA64.
signer, closer, err := zjwt.Open(module, "JWT.TOKEN", "", "jwt-es256")
if err != nil { log.Fatal(err) }
defer closer.Close()

tok, err := zjwt.Issue(signer, "jwt-es256", jwt.RegisteredClaims{Subject: "alice"})
```

- Call `Open` once per process.
- Publish `signer.Public()` as a JWKS entry with the same `kid`.
- `ES256.Sign` converts the ASN.1 DER signature from `crypto.Signer` into the raw `r||s` form that JWS requires.

### z/OS

- `module` and `pin` are ignored. The library is always `CSNPCA64`, and the `CRYPTOZ` SAF class (`USER.<token>`) authorises access.
- `Open` finds the slot by token name, opens a session, and looks up the private and public key by label. Labels and token names are EBCDIC inside PKCS#11; `internal/zospkcs` converts them.
- `Generate(token, label)` creates a token-resident P-256 key pair (sensitive, not extractable). `Delete(token, label)` removes it.
- Token-resident keys need a token in the TKDS. A session-only token (for example `SYSTOK-SESSION-ONLY`) returns `CKR_TOKEN_NOT_PRESENT`. See [docs/TKDS.md](docs/TKDS.md). Other limits are listed in [docs/CAVEATS.md](docs/CAVEATS.md).

## Tests

The shared tests (`common_test.go`) issue 200 tokens and verify each one with the standard `golang-jwt` ES256 method and the public key only. They also check a tampered token, signing and verifying through `ES256`, and a missing key.

Non-z/OS, with SoftHSM. SoftHSM is a test tool for this build only and is not available on z/OS:

```sh
export ZJWT_PKCS11_MODULE=/path/to/libsofthsm2.so
export ZJWT_SOFTHSM_UTIL=/path/to/softhsm2-util   # optional
go test -v ./...
```

z/OS, against ICSF. No SoftHSM is involved and `ZJWT_PKCS11_MODULE` is not used:

```sh
export ZJWT_TOKEN=SYSTOK-SESSION-ONLY   # optional, default: token in the first slot
go test -v ./...
```

The z/OS tests try a token-resident key first. If the token has no TKDS, they fall back to session keys in one session.

## Status

Version 0.1.0. See [CHANGELOG.md](CHANGELOG.md).

- Linux: verified against SoftHSM 2.6.1 (a Linux test fixture; there is no SoftHSM on z/OS).
- z/OS: signing verified against ICSF on a test system, with session keys. The token-resident path (`Generate`, `Open` by label, `Delete`) compiles but has not run, because the test system has no TKDS.

## Documentation

| Document | Content |
|----------|---------|
| [docs/TKDS.md](docs/TKDS.md) | The TKDS, persistent and session objects, token setup, what the test system showed |
| [docs/CAVEATS.md](docs/CAVEATS.md) | Known limits, z/OS platform notes, build and sync notes |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |

## Versioning

`zjwt` follows Semantic Versioning. `zjwt.Version` holds the version string, and each release has a Git tag `vX.Y.Z`.

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 CW Cheung.
