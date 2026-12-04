# Changelog

This file follows [Keep a Changelog](https://keepachangelog.com/) and [Semantic Versioning](https://semver.org/).

## 0.1.0

First release.

### Added

- `Open(module, token, pin, label)` returns a `crypto.Signer` for an EC P-256 key pair held in a PKCS#11 token. The signature is the same on every platform.
- `ES256` adapts a `crypto.Signer` to `golang-jwt/jwt/v5` and converts the ASN.1 DER signature to the raw `r||s` form that JWS requires.
- `Issue(signer, kid, claims)` signs claims and sets the `kid` header.
- Non-z/OS build (`open_other.go`): any PKCS#11 module through `crypto11`, tested on Linux with SoftHSM 2.6.1 (SoftHSM is not available on z/OS). `FromContext` loads further keys from one `crypto11` context.
- z/OS build (`open_zos.go`): ICSF PKCS#11 through the DLL `CSNPCA64`. `Generate` and `Delete` manage token-resident key pairs.
- `internal/zospkcs`: the z/OS PKCS#11 call layer, taken from an earlier prototype. It calls the DLL through `runtime.CallLeFuncByPtr` and `runtime.ZosSafeLoad`, converts labels and token names to EBCDIC, and adds token info, object search, attribute read, sign, and verify.
- Tests: 200 signed tokens verified with the standard `golang-jwt` ES256 method and the public key only, a tampered token, own `Sign` and `Verify`, and a missing key. The z/OS tests fall back to session keys when the token has no TKDS.
- Documentation: `README.md`, `docs/TKDS.md`, `docs/CAVEATS.md`.

### Known limits

- Only ES256 (ECDSA P-256 with SHA-256) is supported.
- The token-resident path on z/OS (`Generate`, `Open` by label, `Delete`) has not run, because the test system has no TKDS. Signing is verified with session keys.
- See `docs/CAVEATS.md` for the full list.
