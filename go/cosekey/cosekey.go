// SPDX-License-Identifier: BSD-3-Clause

// Package cosekey reads the COSE_Key public keys a Producer Envelope or a
// Re-anchor Statement receipt is verified under, and computes their COSE Key
// Thumbprints (RFC 9679). It knows two key types: OKP with crv Ed25519
// (RFC 9053) and AKP for ML-DSA-65 and ML-DSA-87 (RFC 9964).
package cosekey

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"github.com/action-state-group/agent-action-capsule/go/internal/ed25519strict"
)

// COSE key types, curves and algorithms this package handles.
const (
	KtyOKP     = int64(1)
	KtyAKP     = int64(7)
	CrvEd25519 = int64(6)

	AlgEdDSA = int64(-8)
	// AlgEd25519 is the fully specified Ed25519 alg (RFC 9864). A receipt may
	// carry it beside AlgEdDSA; a Producer Envelope still carries only -8.
	AlgEd25519  = int64(-19)
	AlgMLDSA65  = int64(-49)
	AlgMLDSA87  = int64(-50)
	maxKeyBytes = 8192
)

// COSE_Key labels (RFC 9052 section 7, RFC 9053 section 7.2, RFC 9964
// section 3). Label -1 is crv for OKP and pub for AKP; -2 is x for OKP and
// priv for AKP; -4 is d for OKP.
const (
	labelKty = 1
	labelAlg = 3
	labelM1  = -1
	labelM2  = -2
	labelD   = -4
)

// Key is one public COSE_Key. Pub is the OKP x coordinate or the AKP pub
// parameter. Alg is zero when an OKP key carries none; an AKP key always
// carries one (RFC 9964 section 3).
type Key struct {
	Kty int64
	Alg int64
	Crv int64
	Pub []byte
}

var decoding = func() cbor.DecMode {
	mode, err := cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		IntDec:           cbor.IntDecConvertSigned,
		MaxNestedLevels:  4,
		MaxMapPairs:      16,
		MaxArrayElements: 16,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

// Parse decodes one public COSE_Key: a CBOR map with integer labels, kty OKP
// (crv Ed25519, a 32-byte x) or AKP (alg -49 or -50, pub of the length the
// alg fixes). A key carrying private material is refused.
func Parse(data []byte) (Key, error) {
	if len(data) == 0 || len(data) > maxKeyBytes {
		return Key{}, errors.New("COSE_Key size is invalid")
	}
	var raw map[int64]interface{}
	if err := decoding.Unmarshal(data, &raw); err != nil {
		return Key{}, fmt.Errorf("COSE_Key is not a map with integer labels: %w", err)
	}
	kty, ok := raw[labelKty].(int64)
	if !ok {
		return Key{}, errors.New("COSE_Key kty (1) is missing or not an integer")
	}
	key := Key{Kty: kty}
	if alg, present := raw[labelAlg]; present {
		if key.Alg, ok = alg.(int64); !ok {
			return Key{}, errors.New("COSE_Key alg (3) is not an integer")
		}
	}
	switch kty {
	case KtyOKP:
		if _, private := raw[labelD]; private {
			return Key{}, errors.New("COSE_Key carries private key material (d)")
		}
		if key.Crv, ok = raw[labelM1].(int64); !ok || key.Crv != CrvEd25519 {
			return Key{}, errors.New("OKP COSE_Key crv (-1) is not Ed25519 (6)")
		}
		if key.Pub, ok = raw[labelM2].([]byte); !ok || len(key.Pub) != ed25519.PublicKeySize {
			return Key{}, errors.New("OKP COSE_Key x (-2) is not 32 bytes")
		}
		if key.Alg != 0 && key.Alg != AlgEdDSA && key.Alg != AlgEd25519 {
			return Key{}, errors.New("OKP COSE_Key alg is not EdDSA (-8) or Ed25519 (-19)")
		}
	case KtyAKP:
		if _, private := raw[labelM2]; private {
			return Key{}, errors.New("COSE_Key carries private key material (priv)")
		}
		size := PublicKeySize(key.Alg)
		if size == 0 {
			return Key{}, errors.New("AKP COSE_Key alg (3) is not ML-DSA-65 (-49) or ML-DSA-87 (-50)")
		}
		if key.Pub, ok = raw[labelM1].([]byte); !ok || len(key.Pub) != size {
			return Key{}, fmt.Errorf("AKP COSE_Key pub (-1) is not %d bytes", size)
		}
	default:
		return Key{}, fmt.Errorf("COSE_Key kty %d is not OKP (1) or AKP (7)", kty)
	}
	return key, nil
}

// PublicKeySize is the ML-DSA public key length alg fixes, or zero.
func PublicKeySize(alg int64) int {
	switch alg {
	case AlgMLDSA65:
		return mldsa.MLDSA65PublicKeySize
	case AlgMLDSA87:
		return mldsa.MLDSA87PublicKeySize
	}
	return 0
}

// SignatureSize is the signature length alg fixes, or zero.
func SignatureSize(alg int64) int {
	switch alg {
	case AlgEdDSA, AlgEd25519:
		return ed25519.SignatureSize
	case AlgMLDSA65:
		return mldsa.MLDSA65SignatureSize
	case AlgMLDSA87:
		return mldsa.MLDSA87SignatureSize
	}
	return 0
}

// ThumbprintHash is the hash a thumbprint kid of this length was computed
// with: SHA-256 for 32 bytes, SHA-384 for 48 (the CNSA 2.0 profile), else 0.
func ThumbprintHash(kid []byte) crypto.Hash {
	switch len(kid) {
	case sha256.Size:
		return crypto.SHA256
	case sha512.Size384:
		return crypto.SHA384
	}
	return 0
}

// Thumbprint is the RFC 9679 COSE Key Thumbprint of key under h (SHA-256 or
// SHA-384): the hash of the deterministically encoded map of the key type's
// required parameters, kty, crv and x for OKP and kty, alg and pub for AKP
// (RFC 9964 section 6). Keys are written in bytewise order of their
// encodings: 1, 3, -1, -2.
func Thumbprint(key Key, h crypto.Hash) []byte {
	var input []byte
	switch key.Kty {
	case KtyOKP:
		input = append(input, 0xa3)
		input = appendInt(append(input, 0x01), KtyOKP)
		input = appendInt(append(input, 0x20), key.Crv)
		input = appendBytes(append(input, 0x21), key.Pub)
	case KtyAKP:
		input = append(input, 0xa3)
		input = appendInt(append(input, 0x01), KtyAKP)
		input = appendInt(append(input, 0x03), key.Alg)
		input = appendBytes(append(input, 0x20), key.Pub)
	default:
		return nil
	}
	switch h {
	case crypto.SHA256:
		sum := sha256.Sum256(input)
		return sum[:]
	case crypto.SHA384:
		sum := sha512.Sum384(input)
		return sum[:]
	}
	return nil
}

// Select returns the candidate whose thumbprint, under the hash the kid
// length selects, equals kid. found is false when no candidate matches or
// the kid length selects no hash.
func Select(kid []byte, candidates []Key) (key Key, found bool) {
	h := ThumbprintHash(kid)
	if h == 0 {
		return Key{}, false
	}
	for _, candidate := range candidates {
		if bytes.Equal(Thumbprint(candidate, h), kid) {
			return candidate, true
		}
	}
	return Key{}, false
}

// Verify checks signature over message under key for alg. It returns false,
// never an error, when alg does not fit the key: an OKP key verifies only
// EdDSA (-8) or Ed25519 (-19) and an AKP key only its own alg. ML-DSA uses the empty context.
// A key or signature of the wrong length for alg is false, never a panic.
func Verify(key Key, alg int64, message, signature []byte) bool {
	switch {
	case key.Kty == KtyOKP && (alg == AlgEdDSA || alg == AlgEd25519) && len(key.Pub) == ed25519.PublicKeySize:
		// A small-order key verifies a forged signature over any message
		// under the cofactorless equation (#322).
		if ed25519strict.SmallOrderKey(key.Pub) {
			return false
		}
		return ed25519.Verify(ed25519.PublicKey(key.Pub), message, signature)
	case key.Kty == KtyAKP && key.Alg == alg:
		params := mldsa.MLDSA65()
		if alg == AlgMLDSA87 {
			params = mldsa.MLDSA87()
		}
		public, err := mldsa.NewPublicKey(params, key.Pub)
		if err != nil {
			return false
		}
		return mldsa.Verify(public, message, signature, nil) == nil
	}
	return false
}

func appendHead(out []byte, major byte, n uint64) []byte {
	switch {
	case n < 24:
		return append(out, major|byte(n))
	case n <= 0xff:
		return append(out, major|24, byte(n))
	case n <= 0xffff:
		return append(out, major|25, byte(n>>8), byte(n))
	case n <= 0xffffffff:
		return append(out, major|26, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	out = append(out, major|27)
	for shift := 56; shift >= 0; shift -= 8 {
		out = append(out, byte(n>>uint(shift)))
	}
	return out
}

func appendInt(out []byte, v int64) []byte {
	if v < 0 {
		return appendHead(out, 0x20, uint64(-1-v))
	}
	return appendHead(out, 0x00, uint64(v))
}

func appendBytes(out []byte, b []byte) []byte {
	return append(appendHead(out, 0x40, uint64(len(b))), b...)
}
