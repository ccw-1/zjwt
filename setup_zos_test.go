//go:build zos

package zjwt

import (
	"crypto"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	pkcs "github.com/ccw-1/zjwt/internal/zospkcs"
)

// The z/OS tests create a token-resident P-256 key pair in an existing ICSF
// PKCS#11 token, sign with it, and delete it again. Set ZJWT_TOKEN to the
// token name; the default is the token in the first slot. They skip when the
// user lacks CRYPTOZ access to create keys.

var (
	setupOnce   sync.Once
	setupSigner crypto.Signer
	setupToken  string
	setupLabel  string
	setupSkip   string
	setupInSess bool // keys are session objects (token has no TKDS)
)

func firstTokenLabel() (string, error) {
	if err := initialize(); err != nil {
		return "", err
	}
	count, err := pkcs.Z_GetSlotCount()
	if err != nil || count == 0 {
		return "", fmt.Errorf("no slots: %v", err)
	}
	slots, err := pkcs.Z_GetSlotList(count)
	if err != nil {
		return "", err
	}
	var ti pkcs.Ck_token_info
	if _, err := pkcs.Z_GetTokenInfo(slots[0], &ti); err != nil {
		return "", err
	}
	return strings.TrimRight(string(ti.Label[:]), " \x00"), nil
}

func TestMain(m *testing.M) {
	code := m.Run()
	if setupSigner != nil {
		setupSigner.(*zosSigner).Close()
		if !setupInSess {
			if err := Delete(setupToken, setupLabel); err != nil {
				fmt.Fprintln(os.Stderr, "cleanup:", err)
			}
		}
	}
	os.Exit(code)
}

func testSigner(t *testing.T) crypto.Signer {
	setupOnce.Do(func() {
		tok := os.Getenv("ZJWT_TOKEN")
		if tok == "" {
			var err error
			if tok, err = firstTokenLabel(); err != nil {
				setupSkip = "no token: " + err.Error()
				return
			}
		}
		label := fmt.Sprintf("ZJWT.T%d", time.Now().UnixNano()%1000000000)
		if err := Generate(tok, label); err == nil {
			s, _, err := Open("", tok, "", label)
			if err != nil {
				Delete(tok, label)
				setupSkip = "cannot open key: " + err.Error()
				return
			}
			setupSigner, setupToken, setupLabel = s, tok, label
			return
		} else {
			t.Logf("token-resident keys unavailable (%v); using session keys", err)
		}
		// Session-only token: the key pair lives as long as this session.
		session, err := openSession(tok, true)
		if err != nil {
			setupSkip = "cannot open session: " + err.Error()
			return
		}
		if err := generate(session, label, false); err != nil {
			setupSkip = "cannot generate key in token " + tok + ": " + err.Error()
			return
		}
		s, err := fromSession(session, label)
		if err != nil {
			setupSkip = "cannot open key: " + err.Error()
			return
		}
		setupSigner, setupToken, setupLabel, setupInSess = s, tok, label, true
	})
	if setupSigner == nil {
		t.Skip(setupSkip)
	}
	return setupSigner
}

func missingKeyErr(t *testing.T) error {
	s := testSigner(t).(*zosSigner)
	_, err := fromSession(s.session, "ZJWT.NOSUCHKEY")
	return err
}
