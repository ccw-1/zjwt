//go:build !zos

package zjwt

import (
	"crypto"
	"errors"
	"io"

	"github.com/eclipse-keypont/crypto11"
)

// Open configures the PKCS#11 module and returns a crypto.Signer for the key
// pair with the given label. Call Open once per process and keep the closer until
// shutdown; use FromContext to load further keys from the same context.
func Open(module, token, pin, label string) (crypto.Signer, io.Closer, error) {
	ctx, err := crypto11.Configure(&crypto11.Config{
		Path:       module,
		TokenLabel: token,
		Pin:        pin,
	})
	if err != nil {
		return nil, nil, err
	}
	s, err := FromContext(ctx, label)
	if err != nil {
		ctx.Close()
		return nil, nil, err
	}
	return s, ctx, nil
}

// FromContext finds the key pair with the given label.
func FromContext(ctx *crypto11.Context, label string) (crypto.Signer, error) {
	s, err := ctx.FindKeyPair(nil, []byte(label))
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, errors.New("zjwt: key pair not found: " + label)
	}
	return s, nil
}
