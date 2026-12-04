//go:build !zos

package zjwt

import (
	"crypto"
	"crypto/elliptic"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/eclipse-keypont/crypto11"
)

const (
	tokenLabel = "zjwt-test"
	keyLabel   = "jwt-es256"
	pin        = "1234"
)

// SoftHSM reads its config once per process and does not survive repeated
// initialisation, so one token and one Open are shared by all tests.
// Set ZJWT_PKCS11_MODULE to the libsofthsm2.so path (and optionally
// ZJWT_SOFTHSM_UTIL to softhsm2-util) to run them.
var (
	setupOnce   sync.Once
	setupCloser io.Closer
	setupSign   crypto.Signer
	setupDir    string
)

func TestMain(m *testing.M) {
	code := m.Run()
	if setupCloser != nil {
		setupCloser.Close()
	}
	if setupDir != "" {
		os.RemoveAll(setupDir)
	}
	os.Exit(code)
}

func setup(t *testing.T) (*crypto11.Context, crypto.Signer) {
	module := os.Getenv("ZJWT_PKCS11_MODULE")
	if module == "" {
		t.Skip("ZJWT_PKCS11_MODULE not set")
	}
	setupOnce.Do(func() { createToken(t, module) })
	if setupSign == nil {
		t.Fatal("setup failed")
	}
	return setupCloser.(*crypto11.Context), setupSign
}

func createToken(t *testing.T, module string) {
	util := os.Getenv("ZJWT_SOFTHSM_UTIL")
	if util == "" {
		util = "softhsm2-util"
	}
	dir, err := os.MkdirTemp("", "zjwt")
	if err != nil {
		t.Fatal(err)
	}
	setupDir = dir
	conf := filepath.Join(dir, "softhsm2.conf")
	tokens := filepath.Join(dir, "tokens")
	if err := os.Mkdir(tokens, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+tokens+"\nobjectstore.backend = file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Setenv("SOFTHSM2_CONF", conf)
	out, err := exec.Command(util, "--module", module, "--init-token", "--free", "--label", tokenLabel,
		"--so-pin", "5678", "--pin", pin).CombinedOutput()
	if err != nil {
		t.Fatalf("init-token: %v\n%s", err, out)
	}
	gen, err := crypto11.Configure(&crypto11.Config{Path: module, TokenLabel: tokenLabel, Pin: pin})
	if err != nil {
		t.Fatal(err)
	}
	_, err = gen.GenerateECDSAKeyPairWithLabel([]byte{1}, []byte(keyLabel), elliptic.P256())
	gen.Close()
	if err != nil {
		t.Fatal(err)
	}
	// This is the one Open of the process; it exercises the public entry point.
	setupSign, setupCloser, err = Open(module, tokenLabel, pin, keyLabel)
	if err != nil {
		t.Fatal(err)
	}
}

func testSigner(t *testing.T) crypto.Signer {
	_, s := setup(t)
	return s
}

func missingKeyErr(t *testing.T) error {
	ctx, _ := setup(t)
	_, err := FromContext(ctx, "nope")
	return err
}
