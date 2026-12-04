//go:build zos
// +build zos

package zospkcs

import (
	"fmt"
	"log"
	"runtime"
	"strings"
	"unsafe"
)

// zos pkcs functions prototype in /usr/include/csnpdefs.h

// safeload reads 8 bytes at ptr; error is non-zero when ptr is not readable.
func safeload(ptr uintptr) (value uintptr, error uintptr) {
	return runtime.ZosSafeLoad(ptr)
}

// xplinkFunc calls the XPLINK function descriptor funcdesc with parms.
// It uses the runtime's LE call gate, which handles the stack switch and
// entersyscall/exitsyscall bookkeeping of the current Go runtime.
func xplinkFunc(funcdesc uintptr, parms ...uintptr) (ret uintptr) {
	return runtime.CallLeFuncByPtr(funcdesc, parms)
}

type CkFuncList struct {
	Version [2]byte
	Fp      [69][8]byte // there are 68 functions in V2R5, one extra slot for size confirmation detection
}

var Verbose bool
var Version [2]byte

var funclist = make(map[string]uintptr)

type DllLoad struct {
	handle uintptr
}

func Dlopen(dllname string) (*DllLoad, error) {
	var dll DllLoad
	ret := xplinkFunc(runtime.XplinkLibvec+0x8d0<<4, uintptr(unsafe.Pointer(&([]byte(dllname + "\x00")[0]))), uintptr(0x00010002))
	if ret != 0 {
		dll.handle = ret
		return &dll, nil // escape
	}

	return nil, dll.Dlerror()
}
func (dll DllLoad) Dlclose() error {
	ret := xplinkFunc(runtime.XplinkLibvec+0x8df<<4, dll.handle)
	if ret == 0 {
		return nil
	}
	return dll.Dlerror()
}

// doesn't need DllLoad, but we tie them together so package name is not needed to call it.
func (dll DllLoad) Dlerror() error {
	strptr := xplinkFunc(runtime.XplinkLibvec + 0x8d2<<4)
	if strptr == 0 {
		return nil
	}
	var buffer [200]byte
	b := *(*byte)(unsafe.Pointer(strptr))
	var i int
	for b != 0 && i < 200 {
		buffer[i] = b
		strptr++
		i++
		b = *(*byte)(unsafe.Pointer(strptr))

	}
	return fmt.Errorf("%s", string(buffer[:i]))
}
func (dll DllLoad) Dlsym(funcname string) (uintptr, error) {
	ret := xplinkFunc(runtime.XplinkLibvec+0x8d1<<4, dll.handle, uintptr(unsafe.Pointer(&([]byte(funcname + "\x00")[0]))))
	if ret != 0 {
		return ret, nil
	}
	return 0, dll.Dlerror()
}

var pkcsdll, pkcserr = Dlopen("CSNPCA64")

const (
	CKR_OK                               = 0x00000000
	CKR_CANCEL                           = 0x00000001
	CKR_HOST_MEMORY                      = 0x00000002
	CKR_SLOT_ID_INVALID                  = 0x00000003
	CKR_GENERAL_ERROR                    = 0x00000005
	CKR_FUNCTION_FAILED                  = 0x00000006
	CKR_ARGUMENTS_BAD                    = 0x00000007
	CKR_NO_EVENT                         = 0x00000008
	CKR_NEED_TO_CREATE_THREADS           = 0x00000009
	CKR_CANT_LOCK                        = 0x0000000A
	CKR_ATTRIBUTE_READ_ONLY              = 0x00000010
	CKR_ATTRIBUTE_SENSITIVE              = 0x00000011
	CKR_ATTRIBUTE_TYPE_INVALID           = 0x00000012
	CKR_ATTRIBUTE_VALUE_INVALID          = 0x00000013
	CKR_DATA_INVALID                     = 0x00000020
	CKR_DATA_LEN_RANGE                   = 0x00000021
	CKR_DEVICE_ERROR                     = 0x00000030
	CKR_DEVICE_MEMORY                    = 0x00000031
	CKR_DEVICE_REMOVED                   = 0x00000032
	CKR_ENCRYPTED_DATA_INVALID           = 0x00000040
	CKR_ENCRYPTED_DATA_LEN_RANGE         = 0x00000041
	CKR_FUNCTION_CANCELED                = 0x00000050
	CKR_FUNCTION_NOT_PARALLEL            = 0x00000051
	CKR_FUNCTION_NOT_SUPPORTED           = 0x00000054
	CKR_KEY_HANDLE_INVALID               = 0x00000060
	CKR_KEY_SIZE_RANGE                   = 0x00000062
	CKR_KEY_TYPE_INCONSISTENT            = 0x00000063
	CKR_KEY_NOT_NEEDED                   = 0x00000064
	CKR_KEY_CHANGED                      = 0x00000065
	CKR_KEY_NEEDED                       = 0x00000066
	CKR_KEY_INDIGESTIBLE                 = 0x00000067
	CKR_KEY_FUNCTION_NOT_PERMITTED       = 0x00000068
	CKR_KEY_NOT_WRAPPABLE                = 0x00000069
	CKR_KEY_UNEXTRACTABLE                = 0x0000006A
	CKR_MECHANISM_INVALID                = 0x00000070
	CKR_MECHANISM_PARAM_INVALID          = 0x00000071
	CKR_OBJECT_HANDLE_INVALID            = 0x00000082
	CKR_OPERATION_ACTIVE                 = 0x00000090
	CKR_OPERATION_NOT_INITIALIZED        = 0x00000091
	CKR_PIN_INCORRECT                    = 0x000000A0
	CKR_PIN_INVALID                      = 0x000000A1
	CKR_PIN_LEN_RANGE                    = 0x000000A2
	CKR_PIN_EXPIRED                      = 0x000000A3
	CKR_PIN_LOCKED                       = 0x000000A4
	CKR_SESSION_CLOSED                   = 0x000000B0
	CKR_SESSION_COUNT                    = 0x000000B1
	CKR_SESSION_HANDLE_INVALID           = 0x000000B3
	CKR_SESSION_PARALLEL_NOT_SUPPORTED   = 0x000000B4
	CKR_SESSION_READ_ONLY                = 0x000000B5
	CKR_SESSION_EXISTS                   = 0x000000B6
	CKR_SESSION_READ_ONLY_EXISTS         = 0x000000B7
	CKR_SESSION_READ_WRITE_SO_EXISTS     = 0x000000B8
	CKR_SIGNATURE_INVALID                = 0x000000C0
	CKR_SIGNATURE_LEN_RANGE              = 0x000000C1
	CKR_TEMPLATE_INCOMPLETE              = 0x000000D0
	CKR_TEMPLATE_INCONSISTENT            = 0x000000D1
	CKR_TOKEN_NOT_PRESENT                = 0x000000E0
	CKR_TOKEN_NOT_RECOGNIZED             = 0x000000E1
	CKR_TOKEN_WRITE_PROTECTED            = 0x000000E2
	CKR_UNWRAPPING_KEY_HANDLE_INVALID    = 0x000000F0
	CKR_UNWRAPPING_KEY_SIZE_RANGE        = 0x000000F1
	CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT = 0x000000F2
	CKR_USER_ALREADY_LOGGED_IN           = 0x00000100
	CKR_USER_NOT_LOGGED_IN               = 0x00000101
	CKR_USER_PIN_NOT_INITIALIZED         = 0x00000102
	CKR_USER_TYPE_INVALID                = 0x00000103
	CKR_USER_ANOTHER_ALREADY_LOGGED_IN   = 0x00000104
	CKR_USER_TOO_MANY_TYPES              = 0x00000105
	CKR_WRAPPED_KEY_INVALID              = 0x00000110
	CKR_WRAPPED_KEY_LEN_RANGE            = 0x00000112
	CKR_WRAPPING_KEY_HANDLE_INVALID      = 0x00000113
	CKR_WRAPPING_KEY_SIZE_RANGE          = 0x00000114
	CKR_WRAPPING_KEY_TYPE_INCONSISTENT   = 0x00000115
	CKR_RANDOM_SEED_NOT_SUPPORTED        = 0x00000120
	CKR_RANDOM_NO_RNG                    = 0x00000121
	CKR_DOMAIN_PARAMS_INVALID            = 0x00000130
	CKR_BUFFER_TOO_SMALL                 = 0x00000150
	CKR_SAVED_STATE_INVALID              = 0x00000160
	CKR_INFORMATION_SENSITIVE            = 0x00000170
	CKR_STATE_UNSAVEABLE                 = 0x00000180
	CKR_CRYPTOKI_NOT_INITIALIZED         = 0x00000190
	CKR_CRYPTOKI_ALREADY_INITIALIZED     = 0x00000191
	CKR_MUTEX_BAD                        = 0x000001A0
	CKR_MUTEX_NOT_LOCKED                 = 0x000001A1
	CKR_NEW_PIN_MODE                     = 0x000001B0
	CKR_NEXT_OTP                         = 0x000001B1
	CKR_FUNCTION_REJECTED                = 0x00000200
	CKR_VENDOR_DEFINED                   = 0x80000000
	CKR_IBM_ICSF_ERROR                   = 0xC0000000
	CKR_IBM_ICSF_ERROR_RET               = 0x00FF0000
	CKR_IBM_ICSF_ERROR_RSN               = 0x0000FFFF
	CKR_IBM_ICSF_NOT_FIPS_MODE           = 0xC0080BFD
	CKR_IBM_ICSF_NOT_VALID_FIPS          = 0xC0080BFE
	CKR_IBM_CLEAR_KEY_REQ                = 0xC0080C81
	CKR_IBM_DENIED_BY_POLICY             = 0xC0083E88
	CKR_IBM_KEY_MODE_ERROR               = 0xC00C0C80
	CKR_IBM_ICSF_FIPS_KAT_FAILED         = 0xC00C8D3C
	CKR_IBM_ICSF_SERV_NOTAVAIL           = 0xC00C0008

	CK_UNAVAILABLE_INFORMATION = 0xFFFFFFFFFFFFFFFF
	CK_EFFECTIVELY_INFINITE    = 0

	CKF_TOKEN_PRESENT                  = 0x00000001
	CKF_REMOVABLE_DEVICE               = 0x00000002
	CKF_HW_SLOT                        = 0x00000004
	CKF_RNG                            = 0x00000001
	CKF_WRITE_PROTECTED                = 0x00000002
	CKF_LOGIN_REQUIRED                 = 0x00000004
	CKF_USER_PIN_INITIALIZED           = 0x00000008
	CKF_RESTORE_KEY_NOT_NEEDED         = 0x00000020
	CKF_CLOCK_ON_TOKEN                 = 0x00000040
	CKF_PROTECTED_AUTHENTICATION_PATH  = 0x00000100
	CKF_DUAL_CRYPTO_OPERATIONS         = 0x00000200
	CKF_TOKEN_INITIALIZED              = 0x00000400
	CKF_SECONDARY_AUTHENTICATION       = 0x00000800
	CKF_USER_PIN_COUNT_LOW             = 0x00010000
	CKF_USER_PIN_FINAL_TRY             = 0x00020000
	CKF_USER_PIN_LOCKED                = 0x00040000
	CKF_USER_PIN_TO_BE_CHANGED         = 0x00080000
	CKF_SO_PIN_COUNT_LOW               = 0x00100000
	CKF_SO_PIN_FINAL_TRY               = 0x00200000
	CKF_SO_PIN_LOCKED                  = 0x00400000
	CKF_SO_PIN_TO_BE_CHANGED           = 0x00800000
	CKF_RW_SESSION                     = 0x00000002
	CKF_SERIAL_SESSION                 = 0x00000004
	CKF_IBM_REV_SEARCH                 = 0x80000000
	CKF_HW                             = 0x00000001
	CKF_ENCRYPT                        = 0x00000100
	CKF_DECRYPT                        = 0x00000200
	CKF_DIGEST                         = 0x00000400
	CKF_SIGN                           = 0x00000800
	CKF_SIGN_RECOVER                   = 0x00001000
	CKF_VERIFY                         = 0x00002000
	CKF_VERIFY_RECOVER                 = 0x00004000
	CKF_GENERATE                       = 0x00008000
	CKF_GENERATE_KEY_PAIR              = 0x00010000
	CKF_WRAP                           = 0x00020000
	CKF_UNWRAP                         = 0x00040000
	CKF_DERIVE                         = 0x00080000
	CKF_EC_F_P                         = 0x00100000
	CKF_EC_F_2M                        = 0x00200000
	CKF_EC_ECPARAMETERS                = 0x00400000
	CKF_EC_NAMEDCURVE                  = 0x00800000
	CKF_EC_UNCOMPRESS                  = 0x01000000
	CKF_EC_COMPRESS                    = 0x02000000
	CKF_EXTENSION                      = 0x80000000
	CKF_LIBRARY_CANT_CREATE_OS_THREADS = 0x00000001
	CKF_OS_LOCKING_OK                  = 0x00000002
	CKF_DONT_BLOCK                     = 1
	CKF_ARRAY_ATTRIBUTE                = 0x40000000
	CKF_NEXT_OTP                       = 0x00000001
	CKF_EXCLUDE_TIME                   = 0x00000002
	CKF_EXCLUDE_COUNTER                = 0x00000004
	CKF_EXCLUDE_CHALLENGE              = 0x00000008
	CKF_EXCLUDE_PIN                    = 0x00000010
	CKF_USER_FRIENDLY_OTP              = 0x00000020
	CKM_RSA_PKCS_KEY_PAIR_GEN          = 0x00000000
	CKM_RSA_PKCS                       = 0x00000001
	CKM_RSA_9796                       = 0x00000002
	CKM_RSA_X_509                      = 0x00000003
	CKM_MD2_RSA_PKCS                   = 0x00000004
	CKM_MD5_RSA_PKCS                   = 0x00000005
	CKM_SHA1_RSA_PKCS                  = 0x00000006
	CKM_RIPEMD128_RSA_PKCS             = 0x00000007
	CKM_RIPEMD160_RSA_PKCS             = 0x00000008
	CKM_RSA_PKCS_OAEP                  = 0x00000009
	CKM_RSA_X9_31_KEY_PAIR_GEN         = 0x0000000A
	CKM_RSA_X9_31                      = 0x0000000B
	CKM_SHA1_RSA_X9_31                 = 0x0000000C
	CKM_RSA_PKCS_PSS                   = 0x0000000D
	CKM_SHA1_RSA_PKCS_PSS              = 0x0000000E
	CKM_DSA_KEY_PAIR_GEN               = 0x00000010
	CKM_DSA                            = 0x00000011
	CKM_DSA_SHA1                       = 0x00000012
	CKM_DH_PKCS_KEY_PAIR_GEN           = 0x00000020
	CKM_DH_PKCS_DERIVE                 = 0x00000021
	CKM_X9_42_DH_KEY_PAIR_GEN          = 0x00000030
	CKM_X9_42_DH_DERIVE                = 0x00000031
	CKM_X9_42_DH_HYBRID_DERIVE         = 0x00000032
	CKM_X9_42_MQV_DERIVE               = 0x00000033
	CKM_SHA256_RSA_PKCS                = 0x00000040
	CKM_SHA384_RSA_PKCS                = 0x00000041
	CKM_SHA512_RSA_PKCS                = 0x00000042
	CKM_SHA256_RSA_PKCS_PSS            = 0x00000043
	CKM_SHA384_RSA_PKCS_PSS            = 0x00000044
	CKM_SHA512_RSA_PKCS_PSS            = 0x00000045
	CKM_RC2_KEY_GEN                    = 0x00000100
	CKM_RC2_ECB                        = 0x00000101
	CKM_RC2_CBC                        = 0x00000102
	CKM_RC2_MAC                        = 0x00000103
	CKM_RC2_MAC_GENERAL                = 0x00000104
	CKM_RC2_CBC_PAD                    = 0x00000105
	CKM_RC4_KEY_GEN                    = 0x00000110
	CKM_RC4                            = 0x00000111
	CKM_DES_KEY_GEN                    = 0x00000120
	CKM_DES_ECB                        = 0x00000121
	CKM_DES_CBC                        = 0x00000122
	CKM_DES_MAC                        = 0x00000123
	CKM_DES_MAC_GENERAL                = 0x00000124
	CKM_DES_CBC_PAD                    = 0x00000125
	CKM_DES2_KEY_GEN                   = 0x00000130
	CKM_DES3_KEY_GEN                   = 0x00000131
	CKM_DES3_ECB                       = 0x00000132
	CKM_DES3_CBC                       = 0x00000133
	CKM_DES3_MAC                       = 0x00000134
	CKM_DES3_MAC_GENERAL               = 0x00000135
	CKM_DES3_CBC_PAD                   = 0x00000136
	CKM_CDMF_KEY_GEN                   = 0x00000140
	CKM_CDMF_ECB                       = 0x00000141
	CKM_CDMF_CBC                       = 0x00000142
	CKM_CDMF_MAC                       = 0x00000143
	CKM_CDMF_MAC_GENERAL               = 0x00000144
	CKM_CDMF_CBC_PAD                   = 0x00000145
	CKM_DES_OFB64                      = 0x00000150
	CKM_DES_OFB8                       = 0x00000151
	CKM_DES_CFB64                      = 0x00000152
	CKM_DES_CFB8                       = 0x00000153
	CKM_MD2                            = 0x00000200
	CKM_MD2_HMAC                       = 0x00000201
	CKM_MD2_HMAC_GENERAL               = 0x00000202
	CKM_MD5                            = 0x00000210
	CKM_MD5_HMAC                       = 0x00000211
	CKM_MD5_HMAC_GENERAL               = 0x00000212
	CKM_SHA_1                          = 0x00000220
	CKM_SHA_1_HMAC                     = 0x00000221
	CKM_SHA_1_HMAC_GENERAL             = 0x00000222
	CKM_RIPEMD128                      = 0x00000230
	CKM_RIPEMD128_HMAC                 = 0x00000231
	CKM_RIPEMD128_HMAC_GENERAL         = 0x00000232
	CKM_RIPEMD160                      = 0x00000240
	CKM_RIPEMD160_HMAC                 = 0x00000241
	CKM_RIPEMD160_HMAC_GENERAL         = 0x00000242
	CKM_SHA224                         = 0x00000255
	CKM_SHA224_HMAC                    = 0x00000256
	CKM_SHA224_HMAC_GENERAL            = 0x00000257
	CKM_SHA224_RSA_PKCS                = 0x00000046
	CKM_SHA224_RSA_PKCS_PSS            = 0x00000047
	CKM_SHA224_KEY_DERIVATION          = 0x00000396
	CKM_SHA256                         = 0x00000250
	CKM_SHA256_HMAC                    = 0x00000251
	CKM_SHA256_HMAC_GENERAL            = 0x00000252
	CKM_SHA384                         = 0x00000260
	CKM_SHA384_HMAC                    = 0x00000261
	CKM_SHA384_HMAC_GENERAL            = 0x00000262
	CKM_SHA512                         = 0x00000270
	CKM_SHA512_HMAC                    = 0x00000271
	CKM_SHA512_HMAC_GENERAL            = 0x00000272
	CKM_SECURID_KEY_GEN                = 0x00000280
	CKM_SECURID                        = 0x00000282
	CKM_HOTP_KEY_GEN                   = 0x00000290
	CKM_HOTP                           = 0x00000291
	CKM_ACTI                           = 0x000002A0
	CKM_ACTI_KEY_GEN                   = 0x000002A1
	CKM_CAST_KEY_GEN                   = 0x00000300
	CKM_CAST_ECB                       = 0x00000301
	CKM_CAST_CBC                       = 0x00000302
	CKM_CAST_MAC                       = 0x00000303
	CKM_CAST_MAC_GENERAL               = 0x00000304
	CKM_CAST_CBC_PAD                   = 0x00000305
	CKM_CAST3_KEY_GEN                  = 0x00000310
	CKM_CAST3_ECB                      = 0x00000311
	CKM_CAST3_CBC                      = 0x00000312
	CKM_CAST3_MAC                      = 0x00000313
	CKM_CAST3_MAC_GENERAL              = 0x00000314
	CKM_CAST3_CBC_PAD                  = 0x00000315
	CKM_CAST5_KEY_GEN                  = 0x00000320
	CKM_CAST128_KEY_GEN                = 0x00000320
	CKM_CAST5_ECB                      = 0x00000321
	CKM_CAST128_ECB                    = 0x00000321
	CKM_CAST5_CBC                      = 0x00000322
	CKM_CAST128_CBC                    = 0x00000322
	CKM_CAST5_MAC                      = 0x00000323
	CKM_CAST128_MAC                    = 0x00000323
	CKM_CAST5_MAC_GENERAL              = 0x00000324
	CKM_CAST128_MAC_GENERAL            = 0x00000324
	CKM_CAST5_CBC_PAD                  = 0x00000325
	CKM_CAST128_CBC_PAD                = 0x00000325
	CKM_RC5_KEY_GEN                    = 0x00000330
	CKM_RC5_ECB                        = 0x00000331
	CKM_RC5_CBC                        = 0x00000332
	CKM_RC5_MAC                        = 0x00000333
	CKM_RC5_MAC_GENERAL                = 0x00000334
	CKM_RC5_CBC_PAD                    = 0x00000335
	CKM_IDEA_KEY_GEN                   = 0x00000340
	CKM_IDEA_ECB                       = 0x00000341
	CKM_IDEA_CBC                       = 0x00000342
	CKM_IDEA_MAC                       = 0x00000343
	CKM_IDEA_MAC_GENERAL               = 0x00000344
	CKM_IDEA_CBC_PAD                   = 0x00000345
	CKM_GENERIC_SECRET_KEY_GEN         = 0x00000350
	CKM_CONCATENATE_BASE_AND_KEY       = 0x00000360
	CKM_CONCATENATE_BASE_AND_DATA      = 0x00000362
	CKM_CONCATENATE_DATA_AND_BASE      = 0x00000363
	CKM_XOR_BASE_AND_DATA              = 0x00000364
	CKM_EXTRACT_KEY_FROM_KEY           = 0x00000365
	CKM_SSL3_PRE_MASTER_KEY_GEN        = 0x00000370
	CKM_SSL3_MASTER_KEY_DERIVE         = 0x00000371
	CKM_SSL3_KEY_AND_MAC_DERIVE        = 0x00000372
	CKM_SSL3_MASTER_KEY_DERIVE_DH      = 0x00000373
	CKM_TLS_PRE_MASTER_KEY_GEN         = 0x00000374
	CKM_TLS_MASTER_KEY_DERIVE          = 0x00000375
	CKM_TLS_KEY_AND_MAC_DERIVE         = 0x00000376
	CKM_TLS_MASTER_KEY_DERIVE_DH       = 0x00000377
	CKM_TLS_PRF                        = 0x00000378
	CKM_SSL3_MD5_MAC                   = 0x00000380
	CKM_SSL3_SHA1_MAC                  = 0x00000381
	CKM_MD5_KEY_DERIVATION             = 0x00000390
	CKM_MD2_KEY_DERIVATION             = 0x00000391
	CKM_SHA1_KEY_DERIVATION            = 0x00000392
	CKM_SHA256_KEY_DERIVATION          = 0x00000393
	CKM_SHA384_KEY_DERIVATION          = 0x00000394
	CKM_SHA512_KEY_DERIVATION          = 0x00000395
	CKM_PBE_MD2_DES_CBC                = 0x000003A0
	CKM_PBE_MD5_DES_CBC                = 0x000003A1
	CKM_PBE_MD5_CAST_CBC               = 0x000003A2
	CKM_PBE_MD5_CAST3_CBC              = 0x000003A3
	CKM_PBE_MD5_CAST5_CBC              = 0x000003A4
	CKM_PBE_MD5_CAST128_CBC            = 0x000003A4
	CKM_PBE_SHA1_CAST5_CBC             = 0x000003A5
	CKM_PBE_SHA1_CAST128_CBC           = 0x000003A5
	CKM_PBE_SHA1_RC4_128               = 0x000003A6
	CKM_PBE_SHA1_RC4_40                = 0x000003A7
	CKM_PBE_SHA1_DES3_EDE_CBC          = 0x000003A8
	CKM_PBE_SHA1_DES2_EDE_CBC          = 0x000003A9
	CKM_PBE_SHA1_RC2_128_CBC           = 0x000003AA
	CKM_PBE_SHA1_RC2_40_CBC            = 0x000003AB
	CKM_PKCS5_PBKD2                    = 0x000003B0
	CKM_PBA_SHA1_WITH_SHA1_HMAC        = 0x000003C0
	CKM_WTLS_PRE_MASTER_KEY_GEN        = 0x000003D0
	CKM_WTLS_MASTER_KEY_DERIVE         = 0x000003D1
	CKM_WTLS_MASTER_KEY_DERVIE_DH_ECC  = 0x000003D2
	CKM_WTLS_MASTER_KEY_DERIVE_DH_ECC  = 0x000003D2
	CKM_WTLS_PRF                       = 0x000003D3
	CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE = 0x000003D4
	CKM_WTLS_CLIENT_KEY_AND_MAC_DERIVE = 0x000003D5
	CKM_KEY_WRAP_LYNKS                 = 0x00000400
	CKM_KEY_WRAP_SET_OAEP              = 0x00000401
	CKM_CMS_SIG                        = 0x00000500
	CKM_KIP_DERIVE                     = 0x00000510
	CKM_KIP_WRAP                       = 0x00000511
	CKM_KIP_MAC                        = 0x00000512
	CKM_CAMELLIA_KEY_GEN               = 0x00000550
	CKM_CAMELLIA_ECB                   = 0x00000551
	CKM_CAMELLIA_CBC                   = 0x00000552
	CKM_CAMELLIA_MAC                   = 0x00000553
	CKM_CAMELLIA_MAC_GENERAL           = 0x00000554
	CKM_CAMELLIA_CBC_PAD               = 0x00000555
	CKM_CAMELLIA_ECB_ENCRYPT_DATA      = 0x00000556
	CKM_CAMELLIA_CBC_ENCRYPT_DATA      = 0x00000557
	CKM_CAMELLIA_CTR                   = 0x00000558
	CKM_ARIA_KEY_GEN                   = 0x00000560
	CKM_ARIA_ECB                       = 0x00000561
	CKM_ARIA_CBC                       = 0x00000562
	CKM_ARIA_MAC                       = 0x00000563
	CKM_ARIA_MAC_GENERAL               = 0x00000564
	CKM_ARIA_CBC_PAD                   = 0x00000565
	CKM_ARIA_ECB_ENCRYPT_DATA          = 0x00000566
	CKM_ARIA_CBC_ENCRYPT_DATA          = 0x00000567
	CKM_SKIPJACK_KEY_GEN               = 0x00001000
	CKM_SKIPJACK_ECB64                 = 0x00001001
	CKM_SKIPJACK_CBC64                 = 0x00001002
	CKM_SKIPJACK_OFB64                 = 0x00001003
	CKM_SKIPJACK_CFB64                 = 0x00001004
	CKM_SKIPJACK_CFB32                 = 0x00001005
	CKM_SKIPJACK_CFB16                 = 0x00001006
	CKM_SKIPJACK_CFB8                  = 0x00001007
	CKM_SKIPJACK_WRAP                  = 0x00001008
	CKM_SKIPJACK_PRIVATE_WRAP          = 0x00001009
	CKM_SKIPJACK_RELAYX                = 0x0000100A
	CKM_KEA_KEY_PAIR_GEN               = 0x00001010
	CKM_KEA_KEY_DERIVE                 = 0x00001011
	CKM_FORTEZZA_TIMESTAMP             = 0x00001020
	CKM_BATON_KEY_GEN                  = 0x00001030
	CKM_BATON_ECB128                   = 0x00001031
	CKM_BATON_ECB96                    = 0x00001032
	CKM_BATON_CBC128                   = 0x00001033
	CKM_BATON_COUNTER                  = 0x00001034
	CKM_BATON_SHUFFLE                  = 0x00001035
	CKM_BATON_WRAP                     = 0x00001036
	CKM_ECDSA_KEY_PAIR_GEN             = 0x00001040
	CKM_EC_KEY_PAIR_GEN                = 0x00001040
	CKM_ECDSA                          = 0x00001041
	CKM_ECDSA_SHA1                     = 0x00001042
	CKM_ECDH1_DERIVE                   = 0x00001050
	CKM_ECDH1_COFACTOR_DERIVE          = 0x00001051
	CKM_ECMQV_DERIVE                   = 0x00001052
	CKM_JUNIPER_KEY_GEN                = 0x00001060
	CKM_JUNIPER_ECB128                 = 0x00001061
	CKM_JUNIPER_CBC128                 = 0x00001062
	CKM_JUNIPER_COUNTER                = 0x00001063
	CKM_JUNIPER_SHUFFLE                = 0x00001064
	CKM_JUNIPER_WRAP                   = 0x00001065
	CKM_FASTHASH                       = 0x00001070
	CKM_AES_KEY_GEN                    = 0x00001080
	CKM_AES_ECB                        = 0x00001081
	CKM_AES_CBC                        = 0x00001082
	CKM_AES_MAC                        = 0x00001083
	CKM_AES_MAC_GENERAL                = 0x00001084
	CKM_AES_CBC_PAD                    = 0x00001085
	CKM_AES_CTR                        = 0x00001086
	CKM_AES_GCM                        = 0x00001087
	CKM_AES_CCM                        = 0x00001088
	CKM_AES_CTS                        = 0x00001089
	CKM_BLOWFISH_KEY_GEN               = 0x00001090
	CKM_BLOWFISH_CBC                   = 0x00001091
	CKM_TWOFISH_KEY_GEN                = 0x00001092
	CKM_TWOFISH_CBC                    = 0x00001093
	CKM_DES_ECB_ENCRYPT_DATA           = 0x00001100
	CKM_DES_CBC_ENCRYPT_DATA           = 0x00001101
	CKM_DES3_ECB_ENCRYPT_DATA          = 0x00001102
	CKM_DES3_CBC_ENCRYPT_DATA          = 0x00001103
	CKM_AES_ECB_ENCRYPT_DATA           = 0x00001104
	CKM_AES_CBC_ENCRYPT_DATA           = 0x00001105
	CKM_DSA_PARAMETER_GEN              = 0x00002000
	CKM_DH_PKCS_PARAMETER_GEN          = 0x00002001
	CKM_X9_42_DH_PARAMETER_GEN         = 0x00002002
	CKM_VENDOR_DEFINED                 = 0x80000000
	CKM_IBM_ATTRIBUTEBOUND_WRAP        = 0x80020004
	CKM_IBM_SM4_KEY_GEN                = 0x80050001
	CKM_IBM_SM4_CBC                    = 0x80050002
	CKM_IBM_SM4_ECB                    = 0x80050004
	CKM_IBM_SM4_MAC_GENERAL            = 0x80050007
	CKM_IBM_SM4_MAC                    = 0x80058007
	CKM_IBM_ISO2_SM4_MAC_GENERAL       = 0x80050008
	CKM_IBM_ISO2_SM4_MAC               = 0x80058008
	CKM_IBM_SM4_ECB_ENCRYPT_DATA       = 0x80050009
	CKM_IBM_SM2_KEY_PAIR_GEN           = 0x8005000A
	CKM_IBM_SM2                        = 0x8005000B
	CKM_IBM_SM2_SM3                    = 0x8005000C
	CKM_IBM_SM2_ENCRYPT                = 0x8005000D
	CKM_IBM_SM3                        = 0x8005000E
	CKA_CLASS                          = 0x00000000
	CKA_TOKEN                          = 0x00000001
	CKA_PRIVATE                        = 0x00000002
	CKA_LABEL                          = 0x00000003
	CKA_APPLICATION                    = 0x00000010
	CKA_VALUE                          = 0x00000011
	CKA_OBJECT_ID                      = 0x00000012
	CKA_CERTIFICATE_TYPE               = 0x00000080
	CKA_ISSUER                         = 0x00000081
	CKA_SERIAL_NUMBER                  = 0x00000082
	CKA_AC_ISSUER                      = 0x00000083
	CKA_OWNER                          = 0x00000084
	CKA_ATTR_TYPES                     = 0x00000085
	CKA_TRUSTED                        = 0x00000086
	CKA_CERTIFICATE_CATEGORY           = 0x00000087
	CKA_JAVA_MIDP_SECURITY_DOMAIN      = 0x00000088
	CKA_URL                            = 0x00000089
	CKA_HASH_OF_SUBJECT_PUBLIC_KEY     = 0x0000008A
	CKA_HASH_OF_ISSUER_PUBLIC_KEY      = 0x0000008B
	CKA_CHECK_VALUE                    = 0x00000090
	CKA_KEY_TYPE                       = 0x00000100
	CKA_SUBJECT                        = 0x00000101
	CKA_ID                             = 0x00000102
	CKA_SENSITIVE                      = 0x00000103
	CKA_ENCRYPT                        = 0x00000104
	CKA_DECRYPT                        = 0x00000105
	CKA_WRAP                           = 0x00000106
	CKA_UNWRAP                         = 0x00000107
	CKA_SIGN                           = 0x00000108
	CKA_SIGN_RECOVER                   = 0x00000109
	CKA_VERIFY                         = 0x0000010A
	CKA_VERIFY_RECOVER                 = 0x0000010B
	CKA_DERIVE                         = 0x0000010C
	CKA_START_DATE                     = 0x00000110
	CKA_END_DATE                       = 0x00000111
	CKA_MODULUS                        = 0x00000120
	CKA_MODULUS_BITS                   = 0x00000121
	CKA_PUBLIC_EXPONENT                = 0x00000122
	CKA_PRIVATE_EXPONENT               = 0x00000123
	CKA_PRIME_1                        = 0x00000124
	CKA_PRIME_2                        = 0x00000125
	CKA_EXPONENT_1                     = 0x00000126
	CKA_EXPONENT_2                     = 0x00000127
	CKA_COEFFICIENT                    = 0x00000128
	CKA_PRIME                          = 0x00000130
	CKA_SUBPRIME                       = 0x00000131
	CKA_BASE                           = 0x00000132
	CKA_PRIME_BITS                     = 0x00000133
	CKA_SUBPRIME_BITS                  = 0x00000134
	CKA_SUB_PRIME_BITS                 = CKA_SUBPRIME_BITS
	CKA_VALUE_BITS                     = 0x00000160
	CKA_VALUE_LEN                      = 0x00000161
	CKA_EXTRACTABLE                    = 0x00000162
	CKA_LOCAL                          = 0x00000163
	CKA_NEVER_EXTRACTABLE              = 0x00000164
	CKA_ALWAYS_SENSITIVE               = 0x00000165
	CKA_KEY_GEN_MECHANISM              = 0x00000166
	CKA_MODIFIABLE                     = 0x00000170
	CKA_ECDSA_PARAMS                   = 0x00000180
	CKA_EC_PARAMS                      = 0x00000180
	CKA_EC_POINT                       = 0x00000181
	CKA_SECONDARY_AUTH                 = 0x00000200
	CKA_AUTH_PIN_FLAGS                 = 0x00000201
	CKA_ALWAYS_AUTHENTICATE            = 0x00000202
	CKA_WRAP_WITH_TRUSTED              = 0x00000210
	CKA_WRAP_TEMPLATE                  = (CKF_ARRAY_ATTRIBUTE | 0x00000211)
	CKA_UNWRAP_TEMPLATE                = (CKF_ARRAY_ATTRIBUTE | 0x00000212)
	CKA_OTP_FORMAT                     = 0x00000220
	CKA_OTP_LENGTH                     = 0x00000221
	CKA_OTP_TIME_INTERVAL              = 0x00000222
	CKA_OTP_USER_FRIENDLY_MODE         = 0x00000223
	CKA_OTP_CHALLENGE_REQUIREMENT      = 0x00000224
	CKA_OTP_TIME_REQUIREMENT           = 0x00000225
	CKA_OTP_COUNTER_REQUIREMENT        = 0x00000226
	CKA_OTP_PIN_REQUIREMENT            = 0x00000227
	CKA_OTP_COUNTER                    = 0x0000022E
	CKA_OTP_TIME                       = 0x0000022F
	CKA_OTP_USER_IDENTIFIER            = 0x0000022A
	CKA_OTP_SERVICE_IDENTIFIER         = 0x0000022B
	CKA_OTP_SERVICE_LOGO               = 0x0000022C
	CKA_OTP_SERVICE_LOGO_TYPE          = 0x0000022D
	CKA_HW_FEATURE_TYPE                = 0x00000300
	CKA_RESET_ON_INIT                  = 0x00000301
	CKA_HAS_RESET                      = 0x00000302
	CKA_PIXEL_X                        = 0x00000400
	CKA_PIXEL_Y                        = 0x00000401
	CKA_RESOLUTION                     = 0x00000402
	CKA_CHAR_ROWS                      = 0x00000403
	CKA_CHAR_COLUMNS                   = 0x00000404
	CKA_COLOR                          = 0x00000405
	CKA_BITS_PER_PIXEL                 = 0x00000406
	CKA_CHAR_SETS                      = 0x00000480
	CKA_ENCODING_METHODS               = 0x00000481
	CKA_MIME_TYPES                     = 0x00000482
	CKA_MECHANISM_TYPE                 = 0x00000500
	CKA_REQUIRED_CMS_ATTRIBUTES        = 0x00000501
	CKA_DEFAULT_CMS_ATTRIBUTES         = 0x00000502
	CKA_SUPPORTED_CMS_ATTRIBUTES       = 0x00000503
	CKA_ALLOWED_MECHANISMS             = (CKF_ARRAY_ATTRIBUTE | 0x00000600)
	CKA_VENDOR_DEFINED                 = 0x80000000
	CKA_IBM_DEFAULT                    = 0x80000002
	CKA_IBM_FIPS140                    = 0x80000005
	CKA_IBM_SECURE                     = 0x80000006
	CKA_IBM_CARD_COMPLIANCE            = 0x80000007
	CKA_IBM_ALWAYS_SECURE              = 0x80000008
	CKA_IBM_ICSF_HANDLE                = 0x80000009
	CKA_IBM_DILITHIUM_MODE             = 0x80000010
	CKA_IBM_ATTRBOUND                  = 0x80010004
	CKA_IBM_REGIONAL                   = 0x80050000
	CKA_IBM_OPEN_CRYPTO                = CKA_IBM_REGIONAL
	CKK_RSA                            = 0x00000000
	CKK_DSA                            = 0x00000001
	CKK_DH                             = 0x00000002
	CKK_ECDSA                          = 0x00000003
	CKK_EC                             = 0x00000003
	CKK_X9_42_DH                       = 0x00000004
	CKK_KEA                            = 0x00000005
	CKK_GENERIC_SECRET                 = 0x00000010
	CKK_RC2                            = 0x00000011
	CKK_RC4                            = 0x00000012
	CKK_DES                            = 0x00000013
	CKK_DES2                           = 0x00000014
	CKK_DES3                           = 0x00000015
	CKK_CAST                           = 0x00000016
	CKK_CAST3                          = 0x00000017
	CKK_CAST5                          = 0x00000018
	CKK_CAST128                        = 0x00000018
	CKK_RC5                            = 0x00000019
	CKK_IDEA                           = 0x0000001A
	CKK_SKIPJACK                       = 0x0000001B
	CKK_BATON                          = 0x0000001C
	CKK_JUNIPER                        = 0x0000001D
	CKK_CDMF                           = 0x0000001E
	CKK_AES                            = 0x0000001F
	CKK_BLOWFISH                       = 0x00000020
	CKK_TWOFISH                        = 0x00000021
	CKK_SECURID                        = 0x00000022
	CKK_HOTP                           = 0x00000023
	CKK_ACTI                           = 0x00000024
	CKK_CAMELLIA                       = 0x00000025
	CKK_ARIA                           = 0x00000026
	CKK_VENDOR_DEFINED                 = 0x80000000
	CKK_IBM_SM4                        = 0x80050001
	CKK_IBM_SM2                        = 0x80050002
	CKK_IBM_CHACHA20                   = 0x80000033
	CKK_IBM_DILITHIUM                  = 0x80010023
	CKO_DATA                           = 0x00000000
	CKO_CERTIFICATE                    = 0x00000001
	CKO_PUBLIC_KEY                     = 0x00000002
	CKO_PRIVATE_KEY                    = 0x00000003
	CKO_SECRET_KEY                     = 0x00000004
	CKO_HW_FEATURE                     = 0x00000005
	CKO_DOMAIN_PARAMETERS              = 0x00000006
	CKO_MECHANISM                      = 0x00000007
	CKO_OTP_KEY                        = 0x00000008
	CKO_VENDOR_DEFINED                 = 0x80000000
)

type Ck_byte byte
type Ck_char Ck_byte
type Ck_utf8char Ck_byte
type Ck_bbool Ck_byte
type Ck_ulong uint64
type Ck_long int64
type Ck_flags Ck_long
type Ck_byte_ptr *Ck_byte
type Ck_char_ptr *Ck_char
type Ck_utf8char_ptr *Ck_utf8char
type Ck_ulong_ptr Ck_ulong
type Ck_void_ptr unsafe.Pointer
type Ck_void_ptr_ptr unsafe.Pointer
type Ck_rv Ck_ulong
type Ck_notification Ck_ulong
type Ck_slot_id Ck_ulong
type Ck_slot_id_ptr *Ck_slot_id
type Ck_session_handle Ck_ulong
type Ck_session_handle_ptr *Ck_session_handle
type Ck_mechanism_type Ck_ulong
type Ck_attribute_type Ck_ulong
type Ck_object_handle Ck_ulong
type Ck_object_handle_ptr *Ck_object_handle
type Ck_object_class Ck_ulong
type Ck_key_type Ck_ulong

type Ck_attribute struct {
	Type       Ck_attribute_type
	PValue     Ck_void_ptr
	UlValueLen Ck_ulong
}
type Ck_attribute_ptr *Ck_attribute

type Ck_mechanism struct {
	Mechanism      Ck_mechanism_type
	PParameter     Ck_void_ptr
	UlParameterLen Ck_long
}

type Ck_mechanism_ptr *Ck_mechanism

type Ck_mechanism_info struct {
	MinKeySize Ck_ulong
	MaxKeySize Ck_ulong
	Flags      Ck_flags
}

type Ck_version struct {
	Major Ck_byte
	Minor Ck_byte
}

type FuncPtr uintptr
type Ck_notify uintptr // xplink function pointer

type Ck_slot_info struct {
	SlotDescription [64]byte
	ManufacturerID  [32]byte
	Flags           Ck_flags
	HardwareVersion Ck_version
	FirmwareVersion Ck_version
}

type Ck_c_initialize_args struct {
	CreateMutex  FuncPtr
	DestroyMutex FuncPtr
	LockMutex    FuncPtr
	UnlockMutex  FuncPtr
	Flags        Ck_flags
	_            Ck_void_ptr
}

var errString = map[int]string{
	CKR_OK:                               "CKR_OK",
	CKR_CANCEL:                           "CKR_CANCEL",
	CKR_HOST_MEMORY:                      "CKR_HOST_MEMORY",
	CKR_SLOT_ID_INVALID:                  "CKR_SLOT_ID_INVALID",
	CKR_GENERAL_ERROR:                    "CKR_GENERAL_ERROR",
	CKR_FUNCTION_FAILED:                  "CKR_FUNCTION_FAILED",
	CKR_ARGUMENTS_BAD:                    "CKR_ARGUMENTS_BAD",
	CKR_NO_EVENT:                         "CKR_NO_EVENT",
	CKR_NEED_TO_CREATE_THREADS:           "CKR_NEED_TO_CREATE_THREADS",
	CKR_CANT_LOCK:                        "CKR_CANT_LOCK",
	CKR_ATTRIBUTE_READ_ONLY:              "CKR_ATTRIBUTE_READ_ONLY",
	CKR_ATTRIBUTE_SENSITIVE:              "CKR_ATTRIBUTE_SENSITIVE",
	CKR_ATTRIBUTE_TYPE_INVALID:           "CKR_ATTRIBUTE_TYPE_INVALID",
	CKR_ATTRIBUTE_VALUE_INVALID:          "CKR_ATTRIBUTE_VALUE_INVALID",
	CKR_DATA_INVALID:                     "CKR_DATA_INVALID",
	CKR_DATA_LEN_RANGE:                   "CKR_DATA_LEN_RANGE",
	CKR_DEVICE_ERROR:                     "CKR_DEVICE_ERROR",
	CKR_DEVICE_MEMORY:                    "CKR_DEVICE_MEMORY",
	CKR_DEVICE_REMOVED:                   "CKR_DEVICE_REMOVED",
	CKR_ENCRYPTED_DATA_INVALID:           "CKR_ENCRYPTED_DATA_INVALID",
	CKR_ENCRYPTED_DATA_LEN_RANGE:         "CKR_ENCRYPTED_DATA_LEN_RANGE",
	CKR_FUNCTION_CANCELED:                "CKR_FUNCTION_CANCELED",
	CKR_FUNCTION_NOT_PARALLEL:            "CKR_FUNCTION_NOT_PARALLEL",
	CKR_FUNCTION_NOT_SUPPORTED:           "CKR_FUNCTION_NOT_SUPPORTED",
	CKR_KEY_HANDLE_INVALID:               "CKR_KEY_HANDLE_INVALID",
	CKR_KEY_SIZE_RANGE:                   "CKR_KEY_SIZE_RANGE",
	CKR_KEY_TYPE_INCONSISTENT:            "CKR_KEY_TYPE_INCONSISTENT",
	CKR_KEY_NOT_NEEDED:                   "CKR_KEY_NOT_NEEDED",
	CKR_KEY_CHANGED:                      "CKR_KEY_CHANGED",
	CKR_KEY_NEEDED:                       "CKR_KEY_NEEDED",
	CKR_KEY_INDIGESTIBLE:                 "CKR_KEY_INDIGESTIBLE",
	CKR_KEY_FUNCTION_NOT_PERMITTED:       "CKR_KEY_FUNCTION_NOT_PERMITTED",
	CKR_KEY_NOT_WRAPPABLE:                "CKR_KEY_NOT_WRAPPABLE",
	CKR_KEY_UNEXTRACTABLE:                "CKR_KEY_UNEXTRACTABLE",
	CKR_MECHANISM_INVALID:                "CKR_MECHANISM_INVALID",
	CKR_MECHANISM_PARAM_INVALID:          "CKR_MECHANISM_PARAM_INVALID",
	CKR_OBJECT_HANDLE_INVALID:            "CKR_OBJECT_HANDLE_INVALID",
	CKR_OPERATION_ACTIVE:                 "CKR_OPERATION_ACTIVE",
	CKR_OPERATION_NOT_INITIALIZED:        "CKR_OPERATION_NOT_INITIALIZED",
	CKR_PIN_INCORRECT:                    "CKR_PIN_INCORRECT",
	CKR_PIN_INVALID:                      "CKR_PIN_INVALID",
	CKR_PIN_LEN_RANGE:                    "CKR_PIN_LEN_RANGE",
	CKR_PIN_EXPIRED:                      "CKR_PIN_EXPIRED",
	CKR_PIN_LOCKED:                       "CKR_PIN_LOCKED",
	CKR_SESSION_CLOSED:                   "CKR_SESSION_CLOSED",
	CKR_SESSION_COUNT:                    "CKR_SESSION_COUNT",
	CKR_SESSION_HANDLE_INVALID:           "CKR_SESSION_HANDLE_INVALID",
	CKR_SESSION_PARALLEL_NOT_SUPPORTED:   "CKR_SESSION_PARALLEL_NOT_SUPPORTED",
	CKR_SESSION_READ_ONLY:                "CKR_SESSION_READ_ONLY",
	CKR_SESSION_EXISTS:                   "CKR_SESSION_EXISTS",
	CKR_SESSION_READ_ONLY_EXISTS:         "CKR_SESSION_READ_ONLY_EXISTS",
	CKR_SESSION_READ_WRITE_SO_EXISTS:     "CKR_SESSION_READ_WRITE_SO_EXISTS",
	CKR_SIGNATURE_INVALID:                "CKR_SIGNATURE_INVALID",
	CKR_SIGNATURE_LEN_RANGE:              "CKR_SIGNATURE_LEN_RANGE",
	CKR_TEMPLATE_INCOMPLETE:              "CKR_TEMPLATE_INCOMPLETE",
	CKR_TEMPLATE_INCONSISTENT:            "CKR_TEMPLATE_INCONSISTENT",
	CKR_TOKEN_NOT_PRESENT:                "CKR_TOKEN_NOT_PRESENT - ICSF is not active or not configured for TKDS operations",
	CKR_TOKEN_NOT_RECOGNIZED:             "CKR_TOKEN_NOT_RECOGNIZED - You are not authorized to perform the token operation",
	CKR_TOKEN_WRITE_PROTECTED:            "CKR_TOKEN_WRITE_PROTECTED",
	CKR_UNWRAPPING_KEY_HANDLE_INVALID:    "CKR_UNWRAPPING_KEY_HANDLE_INVALID",
	CKR_UNWRAPPING_KEY_SIZE_RANGE:        "CKR_UNWRAPPING_KEY_SIZE_RANGE",
	CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT: "CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT",
	CKR_USER_ALREADY_LOGGED_IN:           "CKR_USER_ALREADY_LOGGED_IN",
	CKR_USER_NOT_LOGGED_IN:               "CKR_USER_NOT_LOGGED_IN",
	CKR_USER_PIN_NOT_INITIALIZED:         "CKR_USER_PIN_NOT_INITIALIZED",
	CKR_USER_TYPE_INVALID:                "CKR_USER_TYPE_INVALID",
	CKR_USER_ANOTHER_ALREADY_LOGGED_IN:   "CKR_USER_ANOTHER_ALREADY_LOGGED_IN",
	CKR_USER_TOO_MANY_TYPES:              "CKR_USER_TOO_MANY_TYPES",
	CKR_WRAPPED_KEY_INVALID:              "CKR_WRAPPED_KEY_INVALID",
	CKR_WRAPPED_KEY_LEN_RANGE:            "CKR_WRAPPED_KEY_LEN_RANGE",
	CKR_WRAPPING_KEY_HANDLE_INVALID:      "CKR_WRAPPING_KEY_HANDLE_INVALID",
	CKR_WRAPPING_KEY_SIZE_RANGE:          "CKR_WRAPPING_KEY_SIZE_RANGE",
	CKR_WRAPPING_KEY_TYPE_INCONSISTENT:   "CKR_WRAPPING_KEY_TYPE_INCONSISTENT",
	CKR_RANDOM_SEED_NOT_SUPPORTED:        "CKR_RANDOM_SEED_NOT_SUPPORTED",
	CKR_RANDOM_NO_RNG:                    "CKR_RANDOM_NO_RNG",
	CKR_BUFFER_TOO_SMALL:                 "CKR_BUFFER_TOO_SMALL",
	CKR_SAVED_STATE_INVALID:              "CKR_SAVED_STATE_INVALID",
	CKR_INFORMATION_SENSITIVE:            "CKR_INFORMATION_SENSITIVE",
	CKR_STATE_UNSAVEABLE:                 "CKR_STATE_UNSAVEABLE",
	CKR_CRYPTOKI_NOT_INITIALIZED:         "CKR_CRYPTOKI_NOT_INITIALIZED",
	CKR_CRYPTOKI_ALREADY_INITIALIZED:     "CKR_CRYPTOKI_ALREADY_INITIALIZED",
	CKR_MUTEX_BAD:                        "CKR_MUTEX_BAD",
	CKR_MUTEX_NOT_LOCKED:                 "CKR_MUTEX_NOT_LOCKED"}

func processReturn(rc Ck_rv) (rcOut Ck_rv, err error) {
	if rc != CKR_OK {
		if val, ok := errString[int(rc)]; ok {
			err = fmt.Errorf("%s", val)
		} else {
			err = fmt.Errorf("Unknown Errror %d", rc)
		}
	}
	rcOut = rc
	return
}

var c_initialize uintptr

func C_Initialize(cinit_ptr *Ck_c_initialize_args) (rc Ck_rv, err error) {
	if c_initialize == 0 {
		c_initialize = funclist["C_Initialize"]
		if c_initialize == 0 {
			return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("Failed to initialize c_initialize")
		}
	}
	rc, err = processReturn(Ck_rv(xplinkFunc(c_initialize, uintptr(unsafe.Pointer(cinit_ptr)))))
	return
}

var c_waitforslotevent uintptr

func C_WaitForSlotEvent(flags Ck_flags, pSlot Ck_slot_id_ptr, pReserved Ck_void_ptr) (rc Ck_rv, err error) {
	if c_waitforslotevent == 0 {
		c_waitforslotevent = funclist["C_WaitForSlotEvent"]
		if c_waitforslotevent == 0 {
			return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("Failed to initialize c_waitforslotevent")
		}
	}
	rc, err = processReturn(Ck_rv(xplinkFunc(c_waitforslotevent, uintptr(flags), uintptr(unsafe.Pointer(pSlot)), uintptr(unsafe.Pointer(pReserved)))))
	return
}

var c_inittoken uintptr

func C_InitToken(slotID Ck_slot_id, pPin Ck_utf8char_ptr, ulPenLen Ck_ulong, pLabel Ck_utf8char_ptr) (rc Ck_rv, err error) {
	if c_inittoken == 0 {
		c_inittoken = funclist["C_InitToken"]
		if c_inittoken == 0 {
			return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("Failed to initialize c_inittoken")
		}
	}
	rc, err = processReturn(Ck_rv(xplinkFunc(c_inittoken, uintptr(slotID), uintptr(unsafe.Pointer(pPin)), uintptr(ulPenLen), uintptr(unsafe.Pointer(pLabel)))))
	return
}
func Z_InitToken(slotID Ck_slot_id, pin string, label string) (rc Ck_rv, err error) {
	var p unsafe.Pointer
	var plen uintptr
	var tokenname [32]byte
	if len(pin) > 0 {
		p2 := make([]byte, len(pin))
		copy(p2, []byte(pin))
		aToE(p2[:])
		p = unsafe.Pointer(&p2[0])
		plen = uintptr(len(pin))
	}
	ln := len(label)
	if ln < 32 {
		nlabel := label + strings.Repeat(" ", 32-ln)
		copy(tokenname[:], []byte(nlabel[:32]))
	} else {
		copy(tokenname[:], []byte(label[:32]))
	}
	aToE(tokenname[:])
	rc, err = C_InitToken(slotID, Ck_utf8char_ptr(p), Ck_ulong(plen), Ck_utf8char_ptr(unsafe.Pointer(&tokenname[0])))
	return
}

var c_getslotlist uintptr

func C_GetSlotList(tokenPresent bool, pSlotList *Ck_slot_id, pulCount *Ck_ulong) (rc Ck_rv, err error) {
	if c_getslotlist == 0 {
		c_getslotlist = funclist["C_GetSlotList"]
		if c_getslotlist == 0 {
			return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("Failed to initialize c_getslotlist")
		}
	}
	var present uintptr
	if tokenPresent {
		present = 1
	}
	rc, err = processReturn(Ck_rv(xplinkFunc(c_getslotlist, present, uintptr(unsafe.Pointer(pSlotList)), uintptr(unsafe.Pointer(pulCount)))))
	return
}

var c_getslotinfo uintptr

func C_GetSlotInfo(slotID Ck_slot_id, pInfo *Ck_slot_info) (rc Ck_rv, err error) {
	if c_getslotinfo == 0 {
		c_getslotinfo = funclist["C_GetSlotInfo"]
		if c_getslotinfo == 0 {
			return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("Failed to initialize c_getslotinfo")
		}
	}
	rc, err = processReturn(Ck_rv(xplinkFunc(c_getslotinfo, uintptr(slotID), uintptr(unsafe.Pointer(pInfo)))))
	return
}
func Z_GetSlotInfo(slotID Ck_slot_id, pInfo *Ck_slot_info) (rc Ck_rv, err error) {
	rc, err = C_GetSlotInfo(slotID, pInfo)
	if rc == 0 {
		eToA(pInfo.ManufacturerID[:])
		eToA(pInfo.SlotDescription[:])
	}
	return
}

func Z_GetSlotCount() (count Ck_ulong, err error) {
	// Special case for C_GetSlotLlist(0, null-ptr, & slotcount) to get slot count
	// by convention
	_, err = C_GetSlotList(false, (*Ck_slot_id)(unsafe.Pointer(uintptr(0))), &count)
	if err != nil {
		return 0, err
	}
	return count, nil
}
func Z_GetSlotList(count Ck_ulong) (list []Ck_slot_id, err error) {
	cnt := count
	list = make([]Ck_slot_id, count)
	_, err = C_GetSlotList(true, &(list[0]), &cnt)
	return
}

var c_opensession uintptr

func C_OpenSession(slotID Ck_slot_id, flags Ck_flags, pApplication Ck_void_ptr, notify Ck_notify, phSession *Ck_session_handle) (rc Ck_rv, err error) {
	if c_opensession == 0 {
		c_opensession = funclist["C_OpenSession"]
		if c_opensession == 0 {
			return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("Failed to initialize c_opensession")
		}
	}
	rc, err = processReturn(Ck_rv(xplinkFunc(c_opensession, uintptr(slotID), uintptr(flags), uintptr(unsafe.Pointer(pApplication)), uintptr(notify), uintptr(unsafe.Pointer(phSession)))))
	return
}

var c_generatekeypair uintptr

func C_GenerateKeyPair(hSession Ck_session_handle, pMechanism Ck_mechanism_ptr,
	pPublicKeyTemplate Ck_attribute_ptr, ulPublicKeyAttributeCount Ck_ulong,
	pPrivateKeyTemplate Ck_attribute_ptr, ulPrivateKeyAttributeCount Ck_ulong,
	phPublicKey Ck_object_handle_ptr, phPrivateKey Ck_object_handle_ptr) (rc Ck_rv, err error) {

	if c_generatekeypair == 0 {
		c_generatekeypair = funclist["C_GenerateKeyPair"]
		if c_generatekeypair == 0 {
			return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("Failed to initialize c_generatekeypair")
		}
	}
	rc, err = processReturn(Ck_rv(xplinkFunc(c_generatekeypair, uintptr(hSession),
		uintptr(unsafe.Pointer(pMechanism)),
		uintptr(unsafe.Pointer(pPublicKeyTemplate)),
		uintptr(ulPublicKeyAttributeCount),
		uintptr(unsafe.Pointer(pPrivateKeyTemplate)),
		uintptr(ulPrivateKeyAttributeCount),
		uintptr(unsafe.Pointer(phPublicKey)),
		uintptr(unsafe.Pointer(phPrivateKey)))))

	return
}
func Z_GenerateKeyPair(hSession Ck_session_handle, pMechanism Ck_mechanism_ptr,
	pubKeyTemplate []Ck_attribute,
	privKeyTemplate []Ck_attribute,
	phPublicKey *Ck_object_handle, phPrivateKey *Ck_object_handle) (rc Ck_rv, err error) {
	return C_GenerateKeyPair(hSession, pMechanism, &pubKeyTemplate[0], Ck_ulong(len(pubKeyTemplate)), &privKeyTemplate[0], Ck_ulong(len(privKeyTemplate)), phPublicKey, phPrivateKey)
}

var c_encryptinit uintptr

func C_EncryptInit(hSession Ck_session_handle, pMechanism Ck_mechanism_ptr, hKey Ck_object_handle) (rc Ck_rv, err error) {
	if c_encryptinit == 0 {
		c_encryptinit = funclist["C_EncryptInit"]
		if c_encryptinit == 0 {
			return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("Failed to initialize c_encryptinit")
		}
	}
	rc, err = processReturn(Ck_rv(xplinkFunc(c_encryptinit, uintptr(hSession), uintptr(unsafe.Pointer(pMechanism)), uintptr(hKey))))
	return
}

var c_decryptinit uintptr

func C_DecryptInit(hSession Ck_session_handle, pMechanism Ck_mechanism_ptr, hKey Ck_object_handle) (rc Ck_rv, err error) {
	if c_decryptinit == 0 {
		c_decryptinit = funclist["C_DecryptInit"]
		if c_decryptinit == 0 {
			return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("Failed to initialize c_decryptinit")
		}
	}
	rc, err = processReturn(Ck_rv(xplinkFunc(c_decryptinit, uintptr(hSession), uintptr(unsafe.Pointer(pMechanism)), uintptr(hKey))))
	return
}

var c_closesession uintptr

func C_CloseSession(hSession Ck_session_handle) (rc Ck_rv, err error) {
	if c_closesession == 0 {
		c_closesession = funclist["C_CloseSession"]
		if c_closesession == 0 {
			return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("Failed to initialize c_closesession")
		}
	}
	rc, err = processReturn(Ck_rv(xplinkFunc(c_closesession, uintptr(hSession))))
	return
}

var c_encrypt uintptr

func C_Encrypt(hSession Ck_session_handle, pData Ck_byte_ptr, ulDataLen Ck_ulong, pEncryptedData Ck_byte_ptr, pulEncryptedDataLen *Ck_ulong) (rc Ck_rv, err error) {
	if c_encrypt == 0 {
		c_encrypt = funclist["C_Encrypt"]
		if c_encrypt == 0 {
			return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("Failed to initialize c_encrypt")
		}
	}
	rc, err = processReturn(Ck_rv(xplinkFunc(c_encrypt, uintptr(hSession), uintptr(unsafe.Pointer(pData)), uintptr(ulDataLen), uintptr(unsafe.Pointer(pEncryptedData)), uintptr(unsafe.Pointer(pulEncryptedDataLen)))))
	return
}
func Z_Encrypt(hSession Ck_session_handle, Data []Ck_byte, EncryptedData []Ck_byte) (Result []Ck_byte, rc Ck_rv, err error) {
	outlen := Ck_ulong(len(EncryptedData))
	rc, err = C_Encrypt(hSession, &Data[0], Ck_ulong(len(Data)), &EncryptedData[0], &outlen)
	if err == nil {
		Result = EncryptedData[:outlen]
	}
	return
}

var c_decrypt uintptr

func C_Decrypt(hSession Ck_session_handle, pEncryptedData Ck_byte_ptr, ulEncryptedDataLen Ck_ulong, pData Ck_byte_ptr, pulDataLen *Ck_ulong) (rc Ck_rv, err error) {
	if c_decrypt == 0 {
		c_decrypt = funclist["C_Decrypt"]
		if c_decrypt == 0 {
			return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("Failed to initialize c_decrypt")
		}
	}
	rc, err = processReturn(Ck_rv(xplinkFunc(c_decrypt, uintptr(hSession), uintptr(unsafe.Pointer(pEncryptedData)), uintptr(ulEncryptedDataLen), uintptr(unsafe.Pointer(pData)), uintptr(unsafe.Pointer(pulDataLen)))))
	return
}
func Z_Decrypt(hSession Ck_session_handle, EncryptedData []Ck_byte, Data []Ck_byte) (Result []Ck_byte, rc Ck_rv, err error) {
	outlen := Ck_ulong(len(Data))
	rc, err = C_Decrypt(hSession, &EncryptedData[0], Ck_ulong(len(EncryptedData)), &Data[0], &outlen)
	if err == nil {
		Result = Data[:outlen]
	}
	return
}

var c_destroyobject uintptr

func C_DestroyObject(hSession Ck_session_handle, hObject Ck_object_handle) (rc Ck_rv, err error) {
	if c_destroyobject == 0 {
		c_destroyobject = funclist["C_DestroyObject"]
		if c_destroyobject == 0 {
			return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("Failed to initialize c_destroyobject")
		}
	}
	rc, err = processReturn(Ck_rv(xplinkFunc(c_destroyobject, uintptr(hSession), uintptr(hObject))))
	return
}

var c_finalize uintptr

func C_Finalize(pReserved Ck_void_ptr) (rc Ck_rv, err error) {
	if c_finalize == 0 {
		c_finalize = funclist["C_Finalize"]
		if c_finalize == 0 {
			return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("Failed to initialize c_finalize")
		}
	}
	rc, err = processReturn(Ck_rv(xplinkFunc(c_finalize, uintptr(unsafe.Pointer(pReserved)))))
	return
}

var c_getfunctionlist uintptr

func C_GetFunctionList(list *CkFuncList) (rc Ck_rv, err error) {
	if c_getfunctionlist == 0 {
		c_getfunctionlist = funclist["C_GetFunctionList"]
		if c_getfunctionlist == 0 {
			return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("Failed to initialized c_getfunctionlist")
		}
	}
	rc, err = processReturn(Ck_rv(xplinkFunc(c_getfunctionlist, uintptr(unsafe.Pointer(list)))))
	return
}

// -------------------------------- start next above
func init() {
	var listp *CkFuncList
	f, err := pkcsdll.Dlsym("C_GetFunctionList")
	if err != nil {
		log.Fatal("Error ", err)
	}
	ret := xplinkFunc(f, uintptr(unsafe.Pointer(&listp)))
	if ret != 0 {
		log.Fatal("C_GetFunctionList rc ", ret)
	}
	Version = listp.Version
	for i, fn := range listp.Fp {
		name, err := verifyXplinkFunc(*(*uintptr)(unsafe.Pointer(&fn[0])))
		if err == nil {
			u, err := pkcsdll.Dlsym(name)
			if err != nil {
				log.Fatal("Error ", err)
			}
			funclist[name] = u
		} else {
			if i == 68 {
				break
			}
			log.Fatal("func ", i, " ", *(*uintptr)(unsafe.Pointer(&fn[0])), err)
		}
	}

}
func Proof() {
	for k, v := range funclist {
		fmt.Printf("Func %s \t\t0x%x\n", k, v)
	}
}
func verifyXplinkFunc(f uintptr) (string, error) {
	entry, err := safeload(f + 8)
	if err != 0 {
		return "", fmt.Errorf("Pointer not valid 0x%x", f)
	}
	n, err := safeload(entry - 16)
	if err != 0 {
		return "", fmt.Errorf("Pointer not valid 0x%x", f)
	}
	if n != 0x00c300c500c500f1 {
		return "", fmt.Errorf("Not an xplink function signature 0x%x\n", n)
	}
	preamp := ((*[4]uint32)(unsafe.Pointer(entry - 16)))
	offsetPpa1 := preamp[2]
	if offsetPpa1 > 0x0ffff {
		return "", fmt.Errorf("PPA1 offset seems too big 0x%x\n", offsetPpa1)
	}
	ppa1 := uintptr(unsafe.Pointer(preamp)) + uintptr(offsetPpa1)
	_, err = safeload(ppa1)
	if err != 0 {
		return "", fmt.Errorf("PPA1 address not valid")
	}
	size := *(*uint16)(unsafe.Pointer(ppa1 + 0x14))
	if size > 128 {
		return "", fmt.Errorf("Function name seems too long, length=%d\n", size)
	}
	var name [128]byte
	funcname := (*[128]byte)(unsafe.Pointer(ppa1 + 0x16))
	copy(name[0:size], funcname[0:size])
	eToA(name[0:size])
	return string(name[:size]), nil
}
func eToA(str []byte) {
	xplinkFunc(runtime.XplinkLibvec+0x6e3<<4, uintptr(unsafe.Pointer(&str[0])), uintptr(len(str)))
}
func aToE(str []byte) {
	xplinkFunc(runtime.XplinkLibvec+0x741<<4, uintptr(unsafe.Pointer(&str[0])), uintptr(len(str)))
}
