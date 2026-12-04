# Caveats

This document lists the known limits of `zjwt`. Each item states what happens and what to do about it. Items marked *unverified* have not been tested on a system that can test them.

## Scope

- **ES256 only.** `zjwt` signs with ECDSA on P-256 and SHA-256. It does not implement RS256, ES384, EdDSA, or HMAC algorithms.
- **SHA-256 digests only.** `Sign` rejects any other hash. The hash runs in Go, so ICSF signs a 32-byte digest and never sees the token content.
- **Signing only.** `zjwt` does not build a JWKS document, derive a `kid`, rotate keys, or validate claims. `Issue` signs whatever claims the caller passes.

## Sessions and concurrency

- **Call `Open` once per process.** On z/OS, `C_Initialize` runs once and the library is never finalized. On Linux only, SoftHSM fails with `CKR_GENERAL_ERROR` when the module is initialized again after a close. Keep the closer until shutdown.
- **The closer ends the session only.** On z/OS it calls `C_CloseSession`. It does not call `C_Finalize`.
- **One signature at a time per signer.** A PKCS#11 session runs one operation at a time, so `Sign` holds a mutex. Throughput is limited by one ICSF call at a time. Open more signers for more parallelism; this is not tested.
- **No reconnect.** If ICSF restarts or the session becomes invalid, `Sign` returns errors until the process restarts. *Unverified.*

## z/OS platform

- **The process fails at start if `CSNPCA64` cannot be loaded.** `internal/zospkcs` loads the DLL and builds the function table in package initialization. If the DLL is not in the search path of the job, the program panics or exits before `main` runs. Any binary that imports `zjwt` on z/OS has this behavior, even if it never calls `Open`.
- **`module` and `pin` are ignored.** The library is always `CSNPCA64`. SAF authorizes access through the `CRYPTOZ` class.
- **Persistent keys need a TKDS.** Without one, only session keys work. See [TKDS.md](TKDS.md).
- **Token-resident keys are unverified.** `Generate`, `Open` by label, and `Delete` compile but have not run, because the test system has no TKDS. The tests exercise session keys only.
- **Key labels must be unique per class.** `Open` returns an error if two private keys or two public keys carry the same label.
- **Token names match case-insensitively.** `Open` compares the trimmed token label with `strings.EqualFold`.
- **Labels are converted to EBCDIC.** `internal/zospkcs` converts labels and token names with the LE conversion routines. Other attribute values, such as `CKA_EC_PARAMS`, are binary and stay unchanged.
- **The key is not a secure key by default.** `Generate` sets `CKA_SENSITIVE=true` and `CKA_EXTRACTABLE=false`. It does not set `CKA_IBM_SECURE`. Whether the private key lives only inside a Crypto Express coprocessor or is wrapped under the master key and used by ICSF software depends on the ICSF configuration. Treat "the key never leaves ICSF" as "the application never sees the key". *General knowledge, unverified.*
- **ICSF-specific return codes print as decimal numbers.** `processReturn` names only the standard `CKR_*` codes. A code such as `CKR_IBM_ICSF_SERV_NOTAVAIL` (`0xC00C0008`) appears as `Unknown Errror <decimal>`. Convert the number to hex and look it up in the ICSF documentation.
- **Go 1.27 on z/OS only.** The code uses `runtime.CallLeFuncByPtr`, `runtime.ZosSafeLoad`, and `runtime.XplinkLibvec` from the IBM z/OS Go port. Upstream Go has none of them. Other Go versions of the port are not tested.

## `internal/zospkcs`

- **It is prototype code.** The layer started as an earlier prototype, which implemented 14 of 68 PKCS#11 functions. `zjwt` added token info, object search, attribute reads, sign, and verify. Every other function in the table is unavailable.
- **`go vet` reports `unsafe.Pointer` warnings.** The conversions are the way the layer passes memory to the DLL. `go test` passes because its vet subset does not include that check.
- **Arguments travel as `uintptr`.** Go does not track the pointers during the call. The layer relies on the call gate `runtime.CallLeFuncByPtr`, which keeps the goroutine from running Go code, so the stack does not move. Large buffers in `Z_Sign` and `Z_GetAttribute` are heap slices.
- **The package is internal.** Its API can change without notice, and Go does not let other modules import it.

## Linux and other platforms

- **The non-z/OS build needs a PKCS#11 module.** `Open` uses `crypto11` and a module path such as `libsofthsm2.so`. Only SoftHSM 2.6.1 on Linux is tested. SoftHSM does not exist on z/OS, where `Open` ignores `module`.
- **The `crypto11` module path has a typo upstream.** It is `github.com/eclipse-keypont/crypto11`, with `keypont`. The old `github.com/ThalesIgnite/crypto11` path no longer resolves.
- **`crypto11` needs cgo.** The non-z/OS build requires a C toolchain.

## Build and test

- **Modules download from `proxy.golang.org`.** A z/OS system without internet access needs a vendored module tree or a proxy. Only `golang-jwt/jwt/v5` is needed on z/OS.
- **The z/OS tests skip when they cannot create keys.** A missing token, or missing `CRYPTOZ` access, produces a skip message and not a failure. Read the skip message when you expect a real run.
- **The 200-token loop checks the DER to raw conversion.** DER integers vary in length. A wrong conversion fails sporadically, so the loop length matters.
- **The Go toolchain for z/OS needs its C driver on `PATH`.** The z/OS Go port calls the linker through a wrapper. Set up the port's environment before you run `go`, or the build fails at link time.

## Copying source to z/OS

- **Untagged files break the build.** The Go tool reports `invalid UTF-8 encoding` for a source file that arrives as EBCDIC without a tag. Transfer source with a tool that tags text files ISO8859-1, or run `chtag -tc ISO8859-1` on the files. Check with `ls -T`.
