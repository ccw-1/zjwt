//go:build zos
// +build zos

package zospkcs

import (
	"fmt"
	"unsafe"
)

// Additional PKCS#11 entry points: token info, object search, attribute
// reads, sign and verify. All calls go through the function list that init()
// builds from C_GetFunctionList.

// Ck_token_info is CK_TOKEN_INFO. csnpdefs.h packs structures to 1 byte;
// every field before the trailing versions is a multiple of 8 bytes, so the
// natural Go layout reads the same bytes.
type Ck_token_info struct {
	Label              [32]byte
	ManufacturerID     [32]byte
	Model              [16]byte
	SerialNumber       [16]byte
	Flags              Ck_flags
	MaxSessionCount    Ck_ulong
	SessionCount       Ck_ulong
	MaxRwSessionCount  Ck_ulong
	RwSessionCount     Ck_ulong
	MaxPinLen          Ck_ulong
	MinPinLen          Ck_ulong
	TotalPublicMemory  Ck_ulong
	FreePublicMemory   Ck_ulong
	TotalPrivateMemory Ck_ulong
	FreePrivateMemory  Ck_ulong
	HardwareVersion    Ck_version
	FirmwareVersion    Ck_version
	UtcTime            [16]byte
}

// callByName calls a PKCS#11 function by its name in the function list.
func callByName(name string, args ...uintptr) (Ck_rv, error) {
	fp := funclist[name]
	if fp == 0 {
		return CK_UNAVAILABLE_INFORMATION, fmt.Errorf("%s is not available", name)
	}
	return processReturn(Ck_rv(xplinkFunc(fp, args...)))
}

// ToEBCDIC returns s as IBM-1047 bytes. PKCS#11 labels on z/OS are EBCDIC.
func ToEBCDIC(s string) []byte {
	b := []byte(s)
	if len(b) > 0 {
		aToE(b)
	}
	return b
}

// FromEBCDIC returns IBM-1047 bytes as a Go string.
func FromEBCDIC(b []byte) string {
	c := append([]byte(nil), b...)
	if len(c) > 0 {
		eToA(c)
	}
	return string(c)
}

func C_GetTokenInfo(slotID Ck_slot_id, pInfo *Ck_token_info) (Ck_rv, error) {
	return callByName("C_GetTokenInfo", uintptr(slotID), uintptr(unsafe.Pointer(pInfo)))
}

// Z_GetTokenInfo reads the token info and converts the text fields to ASCII.
func Z_GetTokenInfo(slotID Ck_slot_id, pInfo *Ck_token_info) (Ck_rv, error) {
	rc, err := C_GetTokenInfo(slotID, pInfo)
	if err == nil {
		eToA(pInfo.Label[:])
		eToA(pInfo.ManufacturerID[:])
		eToA(pInfo.Model[:])
		eToA(pInfo.SerialNumber[:])
	}
	return rc, err
}

func C_FindObjectsInit(hSession Ck_session_handle, pTemplate Ck_attribute_ptr, ulCount Ck_ulong) (Ck_rv, error) {
	return callByName("C_FindObjectsInit", uintptr(hSession), uintptr(unsafe.Pointer(pTemplate)), uintptr(ulCount))
}

func C_FindObjects(hSession Ck_session_handle, phObject Ck_object_handle_ptr, ulMax Ck_ulong, pulCount *Ck_ulong) (Ck_rv, error) {
	return callByName("C_FindObjects", uintptr(hSession), uintptr(unsafe.Pointer(phObject)), uintptr(ulMax), uintptr(unsafe.Pointer(pulCount)))
}

func C_FindObjectsFinal(hSession Ck_session_handle) (Ck_rv, error) {
	return callByName("C_FindObjectsFinal", uintptr(hSession))
}

// Z_FindObjects returns up to maxCount handles matching template.
func Z_FindObjects(hSession Ck_session_handle, template []Ck_attribute, maxCount int) ([]Ck_object_handle, error) {
	var tp Ck_attribute_ptr
	if len(template) > 0 {
		tp = &template[0]
	}
	if _, err := C_FindObjectsInit(hSession, tp, Ck_ulong(len(template))); err != nil {
		return nil, err
	}
	handles := make([]Ck_object_handle, maxCount)
	var count Ck_ulong
	_, err := C_FindObjects(hSession, &handles[0], Ck_ulong(maxCount), &count)
	C_FindObjectsFinal(hSession)
	if err != nil {
		return nil, err
	}
	return handles[:count], nil
}

func C_GetAttributeValue(hSession Ck_session_handle, hObject Ck_object_handle, pTemplate Ck_attribute_ptr, ulCount Ck_ulong) (Ck_rv, error) {
	return callByName("C_GetAttributeValue", uintptr(hSession), uintptr(hObject), uintptr(unsafe.Pointer(pTemplate)), uintptr(ulCount))
}

// Z_GetAttribute reads one attribute value: first the length, then the data.
func Z_GetAttribute(hSession Ck_session_handle, hObject Ck_object_handle, attr Ck_attribute_type) ([]byte, error) {
	t := []Ck_attribute{{Type: attr}}
	if _, err := C_GetAttributeValue(hSession, hObject, &t[0], 1); err != nil {
		return nil, err
	}
	if t[0].UlValueLen == Ck_ulong(CK_UNAVAILABLE_INFORMATION) {
		return nil, fmt.Errorf("attribute 0x%x is not available", uint64(attr))
	}
	buf := make([]byte, t[0].UlValueLen+1)
	t[0].PValue = Ck_void_ptr(unsafe.Pointer(&buf[0]))
	if _, err := C_GetAttributeValue(hSession, hObject, &t[0], 1); err != nil {
		return nil, err
	}
	return buf[:t[0].UlValueLen], nil
}

func C_SignInit(hSession Ck_session_handle, pMechanism Ck_mechanism_ptr, hKey Ck_object_handle) (Ck_rv, error) {
	return callByName("C_SignInit", uintptr(hSession), uintptr(unsafe.Pointer(pMechanism)), uintptr(hKey))
}

func C_Sign(hSession Ck_session_handle, pData Ck_byte_ptr, ulDataLen Ck_ulong, pSignature Ck_byte_ptr, pulSignatureLen *Ck_ulong) (Ck_rv, error) {
	return callByName("C_Sign", uintptr(hSession), uintptr(unsafe.Pointer(pData)), uintptr(ulDataLen), uintptr(unsafe.Pointer(pSignature)), uintptr(unsafe.Pointer(pulSignatureLen)))
}

// Z_Sign signs data (C_SignInit must have been called) into sig and returns the used part.
func Z_Sign(hSession Ck_session_handle, data []byte, sig []byte) ([]byte, error) {
	if len(data) == 0 || len(sig) == 0 {
		return nil, fmt.Errorf("empty data or signature buffer")
	}
	outlen := Ck_ulong(len(sig))
	_, err := C_Sign(hSession, (*Ck_byte)(unsafe.Pointer(&data[0])), Ck_ulong(len(data)), (*Ck_byte)(unsafe.Pointer(&sig[0])), &outlen)
	if err != nil {
		return nil, err
	}
	return sig[:outlen], nil
}

func C_VerifyInit(hSession Ck_session_handle, pMechanism Ck_mechanism_ptr, hKey Ck_object_handle) (Ck_rv, error) {
	return callByName("C_VerifyInit", uintptr(hSession), uintptr(unsafe.Pointer(pMechanism)), uintptr(hKey))
}

func C_Verify(hSession Ck_session_handle, pData Ck_byte_ptr, ulDataLen Ck_ulong, pSignature Ck_byte_ptr, ulSignatureLen Ck_ulong) (Ck_rv, error) {
	return callByName("C_Verify", uintptr(hSession), uintptr(unsafe.Pointer(pData)), uintptr(ulDataLen), uintptr(unsafe.Pointer(pSignature)), uintptr(ulSignatureLen))
}

// Z_Verify verifies sig over data (C_VerifyInit must have been called).
func Z_Verify(hSession Ck_session_handle, data, sig []byte) (Ck_rv, error) {
	if len(data) == 0 || len(sig) == 0 {
		return CKR_ARGUMENTS_BAD, fmt.Errorf("empty data or signature")
	}
	return C_Verify(hSession, (*Ck_byte)(unsafe.Pointer(&data[0])), Ck_ulong(len(data)), (*Ck_byte)(unsafe.Pointer(&sig[0])), Ck_ulong(len(sig)))
}

// Attribute template helpers. They return values that point into b, so b must
// stay reachable until the PKCS#11 call returns.

func AttrBytes(t Ck_attribute_type, b []byte) Ck_attribute {
	if len(b) == 0 {
		return Ck_attribute{Type: t}
	}
	return Ck_attribute{Type: t, PValue: Ck_void_ptr(unsafe.Pointer(&b[0])), UlValueLen: Ck_ulong(len(b))}
}

func AttrBool(t Ck_attribute_type, v bool) Ck_attribute {
	b := new(Ck_bbool)
	if v {
		*b = 1
	}
	return Ck_attribute{Type: t, PValue: Ck_void_ptr(unsafe.Pointer(b)), UlValueLen: 1}
}

func AttrULong(t Ck_attribute_type, v uint64) Ck_attribute {
	u := new(Ck_ulong)
	*u = Ck_ulong(v)
	return Ck_attribute{Type: t, PValue: Ck_void_ptr(unsafe.Pointer(u)), UlValueLen: 8}
}
