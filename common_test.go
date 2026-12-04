package zjwt

import (
	"crypto/ecdsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Platform files provide testSigner and missingKeyErr.

func TestIssueVerifiesWithStandardES256(t *testing.T) {
	s := testSigner(t)
	pub := s.Public().(*ecdsa.PublicKey)

	// Many iterations: DER r/s lengths vary, a wrong conversion fails sporadically.
	for i := 0; i < 200; i++ {
		raw, err := Issue(s, "k1", jwt.RegisteredClaims{
			Subject:   "alice",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		})
		if err != nil {
			t.Fatal(err)
		}
		// Independent verification with golang-jwt's own ES256 and the public key only.
		var claims jwt.RegisteredClaims
		tok, err := jwt.ParseWithClaims(raw, &claims, func(tk *jwt.Token) (any, error) {
			if tk.Header["kid"] != "k1" {
				t.Errorf("kid = %v", tk.Header["kid"])
			}
			return pub, nil
		}, jwt.WithValidMethods([]string{"ES256"}))
		if err != nil || !tok.Valid || claims.Subject != "alice" {
			t.Fatalf("iteration %d: %v valid=%v", i, err, tok != nil && tok.Valid)
		}
	}
}

func TestTamperedTokenRejected(t *testing.T) {
	s := testSigner(t)
	raw, err := Issue(s, "k1", jwt.RegisteredClaims{Subject: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	bad := raw[:len(raw)-2] + "AA"
	if raw[len(raw)-2:] == "AA" {
		bad = raw[:len(raw)-2] + "BB"
	}
	if _, err = jwt.Parse(bad, func(*jwt.Token) (any, error) { return s.Public(), nil }); err == nil {
		t.Fatal("tampered token accepted")
	}
}

func TestOwnVerify(t *testing.T) {
	s := testSigner(t)
	m := ES256{s}
	sig, err := m.Sign("a.b", nil)
	if err != nil || len(sig) != 64 {
		t.Fatalf("sign: %v len=%d", err, len(sig))
	}
	if err := m.Verify("a.b", sig, nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Verify("a.c", sig, nil); err == nil {
		t.Fatal("wrong message accepted")
	}
}

func TestMissingKey(t *testing.T) {
	if err := missingKeyErr(t); err == nil {
		t.Fatal("expected error for missing key")
	}
}
