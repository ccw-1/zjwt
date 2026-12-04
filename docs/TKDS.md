# TKDS and ICSF PKCS#11 tokens

This document explains the Token Key Data Set (TKDS) and what `zjwt` needs from it on z/OS.

**Status of the facts.** No IBM documentation library for ICSF was available when this was written. Sections marked *observed* come from runs on a z/OS test system. Sections marked *general knowledge* come from memory of ICSF and have not been checked against IBM documentation. Check the ICSF System Programmer's Guide and ICSF Administrator's Guide before you rely on them.

## What the TKDS is

*General knowledge.*

- The TKDS is the ICSF key data set for PKCS#11. It stores tokens and the objects in them: keys, certificates, and data objects.
- It is a VSAM key-sequenced data set (KSDS). ICSF reads and writes it when an application calls the PKCS#11 API.
- ICSF has two other key data sets. The CKDS holds symmetric keys and the PKDS holds asymmetric keys for the ICSF callable services. The TKDS is separate and serves only the PKCS#11 API.
- ICSF finds the TKDS through the `TKDSN` installation option. Without it, ICSF starts without TKDS support.
- ICSF protects sensitive key material in the TKDS under the ICSF master keys. Secure keys additionally depend on the Crypto Express coprocessor.

## Persistent and session objects

An application chooses where a PKCS#11 object lives with the `CKA_TOKEN` attribute.

| `CKA_TOKEN` | Object type | Lifetime | Needs TKDS |
|-------------|-------------|----------|------------|
| `true` | token object | survives restarts and sessions | yes |
| `false` | session object | ends when the session closes | no |

A JWT signing key must outlive the process, so it must be a token object. A session object is useful only for tests.

## Observed on the test system

- `C_GetSlotList` returns two slots. The token in the first slot is `SYSTOK-SESSION-ONLY`.
- Generating an EC P-256 key pair with `CKA_TOKEN=false` in that token works. ICSF signs with the private key and the signature verifies with the public key.
- Generating the same key pair with `CKA_TOKEN=true` fails with `CKR_TOKEN_NOT_PRESENT`. The text in `internal/zospkcs` for this code says ICSF is not active or not configured for TKDS operations.
- `C_InitToken` for a new token named `ABC` fails with `CKR_TOKEN_NOT_RECOGNIZED`. The text in `internal/zospkcs` says the user is not authorized for the token operation.

The conclusion is that the test system has a session-only token and no TKDS. The `zjwt` tests detect this and use session keys.

## What `zjwt` needs

- A token in a TKDS. The token name is the `token` argument of `Open`, `Generate`, and `Delete`.
- A key pair in that token with one label shared by the private and the public key. The label is the `label` argument.
- SAF access for the user ID that runs the application.

## Setting up a token

*General knowledge. Names, access levels, and commands here are examples to check against the ICSF documentation.*

1. Define the TKDS as a VSAM data set. ICSF ships a sample job for this.
2. Set `TKDSN` in the ICSF installation options data set, then restart ICSF. The ICSF master keys must be loaded.
3. Activate the `CRYPTOZ` RACF class and define two profiles per token:
   - `SO.<token>` for the security officer, who initializes and manages the token.
   - `USER.<token>` for the application, which uses the keys.
4. Permit the application user ID on `USER.<token>`. The access level controls what the application may do. Read-only use of existing keys needs a lower level than creating or deleting objects.
5. Create the token. The ISPF panels of ICSF can do this. An application with `SO.<token>` access can also call `C_InitToken`.
6. Create the key pair, either with a PKCS#11 tool or with `zjwt.Generate(token, label)`.

Example RACF commands:

```
SETROPTS CLASSACT(CRYPTOZ) RACLIST(CRYPTOZ)
RDEFINE CRYPTOZ SO.JWT.TOKEN   UACC(NONE)
RDEFINE CRYPTOZ USER.JWT.TOKEN UACC(NONE)
PERMIT USER.JWT.TOKEN CLASS(CRYPTOZ) ID(JWTSVC) ACCESS(READ)
SETROPTS RACLIST(CRYPTOZ) REFRESH
```

Token names follow ICSF naming rules. The sample of the earlier prototype states them as alphanumeric characters, nationals (`@`, `#`, `$`), and periods, with no digit or period in the first position.

## Using the token from `zjwt`

```go
// One time, by an administrator with SO access:
err := zjwt.Generate("JWT.TOKEN", "jwt-es256")

// In the application:
signer, closer, err := zjwt.Open("", "JWT.TOKEN", "", "jwt-es256")
```

- `Generate` creates a sensitive, non-extractable EC P-256 key pair with `CKA_TOKEN=true`.
- `Open` needs no PIN. SAF decides access.
- `Delete(token, label)` removes both keys.

## Open items

- The token-resident path of `zjwt` (`Generate`, `Open` by label, `Delete`) compiles but has not run. It needs a system with a TKDS.
- The exact `CRYPTOZ` access levels for signing only, for key creation, and for deletion are not verified.
- Whether `CKM_ECDSA` on P-256 works for token keys on your hardware level is not verified. It works for session keys on the test system.
