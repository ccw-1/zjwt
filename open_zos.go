//go:build zos

package zjwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"runtime"
	"strings"
	"sync"

	pkcs "github.com/ccw-1/zjwt/internal/zospkcs"
)

// p256OID is the DER encoding of the prime256v1 object identifier, used as CKA_EC_PARAMS.
var p256OID = []byte{0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}

var (
	initOnce sync.Once
	initErr  error
)

func initialize() error {
	initOnce.Do(func() {
		args := &pkcs.Ck_c_initialize_args{Flags: pkcs.CKF_OS_LOCKING_OK}
		rc, err := pkcs.C_Initialize(args)
		if rc != pkcs.CKR_OK && rc != pkcs.CKR_CRYPTOKI_ALREADY_INITIALIZED {
			initErr = err
		}
	})
	return initErr
}

// findSlot returns the slot whose token label equals token (case-insensitive).
func findSlot(token string) (pkcs.Ck_slot_id, error) {
	if err := initialize(); err != nil {
		return 0, err
	}
	count, err := pkcs.Z_GetSlotCount()
	if err != nil {
		return 0, err
	}
	if count == 0 {
		return 0, errors.New("zjwt: no PKCS#11 slots")
	}
	slots, err := pkcs.Z_GetSlotList(count)
	if err != nil {
		return 0, err
	}
	for _, sl := range slots {
		var ti pkcs.Ck_token_info
		if _, err := pkcs.Z_GetTokenInfo(sl, &ti); err != nil {
			continue
		}
		if strings.EqualFold(strings.TrimRight(string(ti.Label[:]), " \x00"), token) {
			return sl, nil
		}
	}
	return 0, fmt.Errorf("zjwt: token %q not found", token)
}

func openSession(token string, rw bool) (pkcs.Ck_session_handle, error) {
	slot, err := findSlot(token)
	if err != nil {
		return 0, err
	}
	flags := pkcs.Ck_flags(pkcs.CKF_SERIAL_SESSION)
	if rw {
		flags |= pkcs.CKF_RW_SESSION
	}
	var session pkcs.Ck_session_handle
	if _, err := pkcs.C_OpenSession(slot, flags, pkcs.Ck_void_ptr(nil), 0, &session); err != nil {
		return 0, err
	}
	return session, nil
}

func findKey(session pkcs.Ck_session_handle, class uint64, label string) (pkcs.Ck_object_handle, error) {
	lb := pkcs.ToEBCDIC(label)
	tmpl := []pkcs.Ck_attribute{
		pkcs.AttrULong(pkcs.CKA_CLASS, class),
		pkcs.AttrBytes(pkcs.CKA_LABEL, lb),
	}
	hs, err := pkcs.Z_FindObjects(session, tmpl, 2)
	runtime.KeepAlive(lb)
	if err != nil {
		return 0, err
	}
	switch len(hs) {
	case 0:
		return 0, errors.New("zjwt: key not found: " + label)
	case 1:
		return hs[0], nil
	}
	return 0, errors.New("zjwt: label is not unique: " + label)
}

// Open returns a crypto.Signer for the EC P-256 key pair labelled label in
// the ICSF PKCS#11 token named token. module and pin are ignored on z/OS: the
// library is always CSNPCA64 and the CRYPTOZ SAF class authorises access.
// The closer ends the session.
func Open(module, token, pin, label string) (crypto.Signer, io.Closer, error) {
	session, err := openSession(token, false)
	if err != nil {
		return nil, nil, err
	}
	s, err := fromSession(session, label)
	if err != nil {
		pkcs.C_CloseSession(session)
		return nil, nil, err
	}
	return s, s, nil
}

func fromSession(session pkcs.Ck_session_handle, label string) (*zosSigner, error) {
	priv, err := findKey(session, pkcs.CKO_PRIVATE_KEY, label)
	if err != nil {
		return nil, err
	}
	pubh, err := findKey(session, pkcs.CKO_PUBLIC_KEY, label)
	if err != nil {
		return nil, err
	}
	// CKA_EC_POINT is a DER OCTET STRING holding the uncompressed point.
	der, err := pkcs.Z_GetAttribute(session, pubh, pkcs.CKA_EC_POINT)
	if err != nil {
		return nil, err
	}
	var point []byte
	if rest, err := asn1.Unmarshal(der, &point); err != nil || len(rest) != 0 {
		return nil, errors.New("zjwt: bad CKA_EC_POINT")
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, fmt.Errorf("zjwt: key is not P-256: %w", err)
	}
	return &zosSigner{session: session, priv: priv, pub: pub}, nil
}

// zosSigner signs with a private key that stays inside ICSF.
type zosSigner struct {
	mu      sync.Mutex // a PKCS#11 session runs one operation at a time
	session pkcs.Ck_session_handle
	priv    pkcs.Ck_object_handle
	pub     *ecdsa.PublicKey
}

func (s *zosSigner) Public() crypto.PublicKey { return s.pub }

// Sign signs a SHA-256 digest with CKM_ECDSA and returns the signature as
// ASN.1 DER, as crypto.Signer requires for ECDSA.
func (s *zosSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != 32 {
		return nil, errors.New("zjwt: only SHA-256 digests are supported")
	}
	mech := &pkcs.Ck_mechanism{Mechanism: pkcs.CKM_ECDSA}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := pkcs.C_SignInit(s.session, mech, s.priv); err != nil {
		return nil, err
	}
	raw, err := pkcs.Z_Sign(s.session, append([]byte(nil), digest...), make([]byte, 132))
	if err != nil {
		return nil, err
	}
	if len(raw) != 64 {
		return nil, fmt.Errorf("zjwt: unexpected signature length %d", len(raw))
	}
	return asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:]),
	})
}

func (s *zosSigner) Close() error {
	_, err := pkcs.C_CloseSession(s.session)
	return err
}

// Generate creates a token-resident EC P-256 key pair labelled label in the
// named token. The private key is sensitive and not extractable. It needs a
// token in the TKDS; a session-only token fails with CKR_TOKEN_NOT_PRESENT.
func Generate(token, label string) error {
	session, err := openSession(token, true)
	if err != nil {
		return err
	}
	defer pkcs.C_CloseSession(session)
	return generate(session, label, true)
}

// generate creates the key pair in session. With persistent false the keys
// are session objects and vanish when the session closes.
func generate(session pkcs.Ck_session_handle, label string, persistent bool) error {
	lb := pkcs.ToEBCDIC(label)
	mech := &pkcs.Ck_mechanism{Mechanism: pkcs.CKM_EC_KEY_PAIR_GEN}
	pubT := []pkcs.Ck_attribute{
		pkcs.AttrBytes(pkcs.CKA_EC_PARAMS, p256OID),
		pkcs.AttrBool(pkcs.CKA_VERIFY, true),
		pkcs.AttrBool(pkcs.CKA_TOKEN, persistent),
		pkcs.AttrBytes(pkcs.CKA_LABEL, lb),
	}
	privT := []pkcs.Ck_attribute{
		pkcs.AttrBool(pkcs.CKA_SIGN, true),
		pkcs.AttrBool(pkcs.CKA_TOKEN, persistent),
		pkcs.AttrBool(pkcs.CKA_SENSITIVE, true),
		pkcs.AttrBool(pkcs.CKA_EXTRACTABLE, false),
		pkcs.AttrBytes(pkcs.CKA_LABEL, lb),
	}
	var pubH, privH pkcs.Ck_object_handle
	_, err := pkcs.Z_GenerateKeyPair(session, mech, pubT, privT, &pubH, &privH)
	runtime.KeepAlive(lb)
	return err
}

// Delete removes the key pair labelled label from the named token.
func Delete(token, label string) error {
	session, err := openSession(token, true)
	if err != nil {
		return err
	}
	defer pkcs.C_CloseSession(session)
	for _, class := range []uint64{pkcs.CKO_PRIVATE_KEY, pkcs.CKO_PUBLIC_KEY} {
		h, err := findKey(session, class, label)
		if err != nil {
			return err
		}
		if _, err := pkcs.C_DestroyObject(session, h); err != nil {
			return err
		}
	}
	return nil
}
