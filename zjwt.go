// Package zjwt signs JWTs with a private key held in a PKCS#11 token
// (ICSF PKCS#11 on z/OS, any PKCS#11 module elsewhere). The key never enters
// the process.
//
// Open has the same signature on every platform. Platform files:
//
//	open_other.go  !zos  PKCS#11 module via crypto11 (SoftHSM, HSMs)
//	open_zos.go    zos   ICSF PKCS#11 (CSNPCA64) via internal/zospkcs
//
// See README.md, docs/TKDS.md, and docs/CAVEATS.md.
package zjwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"math/big"

	"github.com/golang-jwt/jwt/v5"
)

// Version is the release version of zjwt.
const Version = "0.1.0"

// ES256 adapts a crypto.Signer holding a P-256 key to golang-jwt.
type ES256 struct{ Signer crypto.Signer }

// Alg returns the JWS algorithm name, "ES256".
func (ES256) Alg() string { return "ES256" }

// Sign hashes signingString with SHA-256, signs the digest with the signer,
// and returns the raw r||s form that JWS requires (64 bytes). crypto.Signer
// returns ASN.1 DER for ECDSA, so Sign converts it. The key argument is unused.
func (m ES256) Sign(signingString string, _ any) ([]byte, error) {
	digest := sha256.Sum256([]byte(signingString))
	der, err := m.Signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	var sig struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 || sig.R.Sign() <= 0 || sig.S.Sign() <= 0 ||
		sig.R.BitLen() > 256 || sig.S.BitLen() > 256 {
		return nil, errors.New("zjwt: malformed ECDSA signature")
	}
	out := make([]byte, 64)
	sig.R.FillBytes(out[:32])
	sig.S.FillBytes(out[32:])
	return out, nil
}

// Verify checks a raw r||s signature against the public key of the signer.
// The key argument is unused.
func (m ES256) Verify(signingString string, sig []byte, _ any) error {
	pub, ok := m.Signer.Public().(*ecdsa.PublicKey)
	if !ok || len(sig) != 64 {
		return errors.New("zjwt: bad key or signature length")
	}
	digest := sha256.Sum256([]byte(signingString))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return errors.New("zjwt: invalid signature")
	}
	return nil
}

// Issue signs claims with the token-held key and sets the kid header.
func Issue(s crypto.Signer, kid string, claims jwt.Claims) (string, error) {
	t := jwt.NewWithClaims(ES256{s}, claims)
	t.Header["kid"] = kid
	return t.SignedString(nil) // the key argument is unused; the signer holds it
}
