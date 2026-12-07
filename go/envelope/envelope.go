// SPDX-License-Identifier: BSD-3-Clause
// Package envelope verifies AAC producer envelopes over signer-independent
// Capsule IDs. Signer authorization is intentionally outside this package.
package envelope

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
)

const (
	// ContentType is the media type of the producer envelope's raw 32-byte
	// SHA-256 Capsule ID payload.
	ContentType = "application/agent-action-capsule-id"
	// ContentTypeSHA384 is the media type of a raw 48-byte SHA-384 Capsule
	// ID payload, the CNSA 2.0 profile.
	ContentTypeSHA384 = "application/agent-action-capsule-id-sha384"
	// COSEAlgorithmEdDSA is the COSE algorithm code point for EdDSA.
	COSEAlgorithmEdDSA = int64(-8)
	// COSEAlgorithmMLDSA65 and COSEAlgorithmMLDSA87 are the COSE algorithm
	// code points for ML-DSA-65 and ML-DSA-87 (RFC 9964).
	COSEAlgorithmMLDSA65 = int64(-49)
	COSEAlgorithmMLDSA87 = int64(-50)

	// An ML-DSA-87 envelope is 4746 bytes, 4762 with a SHA-384 kid
	// (vectors/pq-mldsa/envelope).
	maxEnvelopeBytes = 8192
	// Decoder bounds. A conforming envelope nests two levels deep and its
	// largest container has four elements, so these only cap the work spent
	// on input that is invalid anyway.
	maxNestedLevels  = 8
	maxArrayElements = 16
	maxMapPairs      = 16
)

// Finding is one structured producer-envelope verification failure.
type Finding struct {
	Code   string
	Detail string
}

// VerificationResult is the never-panicking result of Verify.
type VerificationResult struct {
	OK        bool
	Findings  []Finding
	CapsuleID string
	// Alg is the envelope's verified COSE algorithm.
	Alg int64
	// PublicKey is the authenticated key: the raw Ed25519 key for -8, the
	// AKP pub of the selected candidate for -49 and -50.
	PublicKey []byte
}

// Verify authenticates one producer envelope against a carried lowercase-hex
// Capsule ID. It checks the exact AAC wire profile, including its CBOR encoding
// rules, and verifies the Ed25519 signature under the raw public key carried in
// the protected kid header.
// Authorization of that key for an operator or developer is a separate policy.
// An ML-DSA envelope names its key by thumbprint and needs candidate keys:
// Verify reports it envelope_key_unresolved; use VerifyWithKeys.
func Verify(capsuleID string, data []byte) VerificationResult {
	return VerifyWithKeys(capsuleID, data, nil)
}

// VerifyWithKeys is Verify for every algorithm of the Producer Envelope
// profile (draft-mih-scitt-agent-action-capsule-07, Signature algorithms):
// EdDSA (-8) under the raw key in kid, and ML-DSA-65 (-49) and ML-DSA-87
// (-50) under the candidate whose COSE Key Thumbprint equals kid, SHA-256
// for a 32-byte kid and SHA-384 (the CNSA 2.0 profile, -50 only) for a
// 48-byte one. The caller supplies the candidates out of band.
func VerifyWithKeys(capsuleID string, data []byte, candidates []cosekey.Key) VerificationResult {
	return VerifyUnder(capsuleID, canonical.DigestAlgSHA256, data, candidates)
}

// VerifyUnder is VerifyWithKeys for a Capsule ID of the digest algorithm
// digestAlg, the Capsule's digest_alg (canonical.DigestAlg). A SHA-384
// Capsule ID (the CNSA 2.0 profile) is a 48-byte payload under
// ContentTypeSHA384, signed with ML-DSA-87 (-50) under a 48-byte SHA-384
// thumbprint kid; the content type, never the payload length alone, says
// which digest the payload is.
func VerifyUnder(capsuleID, digestAlg string, data []byte, candidates []cosekey.Key) VerificationResult {
	result := VerificationResult{CapsuleID: capsuleID}
	payload, err := decodeCapsuleID(capsuleID, digestAlg)
	if err != nil {
		return failed(result, "capsule_id_malformed", err.Error())
	}
	if len(data) > maxEnvelopeBytes {
		return failed(result, "envelope_too_large", fmt.Sprintf("producer envelope is %d bytes; maximum is %d", len(data), maxEnvelopeBytes))
	}

	protected, carriedPayload, signature, err := decodeEnvelope(data)
	if err != nil {
		return failed(result, "envelope_malformed", err.Error())
	}

	alg, known := envelopeAlgorithm(protected.get(1))
	if !known {
		return failed(result, "envelope_algorithm_mismatch", "protected alg (label 1) MUST be EdDSA (-8), ML-DSA-65 (-49) or ML-DSA-87 (-50)")
	}
	contentType := ContentType
	if digestAlg == canonical.DigestAlgSHA384 {
		contentType = ContentTypeSHA384
	}
	if protected.get(3).kind != kindText || string(protected.get(3).bytes) != contentType {
		return failed(result, "envelope_content_type_mismatch", fmt.Sprintf("protected content type (label 3) MUST be %q for a %s Capsule ID", contentType, digestAlg))
	}
	kid := protected.get(4).bytes
	if protected.get(4).kind != kindBytes || !kidLengthValid(alg, len(kid)) {
		return failed(result, "envelope_kid_invalid", kidRule(alg))
	}
	if digestAlg == canonical.DigestAlgSHA384 && (alg != COSEAlgorithmMLDSA87 || len(kid) != sha512.Size384) {
		return failed(result, "envelope_profile_mismatch", "an envelope over a SHA-384 Capsule ID MUST be ML-DSA-87 (-50) with a 48-byte SHA-384 thumbprint kid (CNSA 2.0 profile)")
	}
	if len(protected.pairs) != 3 {
		return failed(result, "envelope_protected_headers_invalid", "protected header MUST contain exactly alg, content type, and kid")
	}
	if len(carriedPayload) != len(payload) || !equalBytes(carriedPayload, payload) {
		return failed(result, "envelope_payload_mismatch", fmt.Sprintf("attached payload MUST equal the raw %d-byte Capsule ID", len(payload)))
	}
	if len(signature) != cosekey.SignatureSize(alg) {
		return failed(result, "envelope_signature_invalid", fmt.Sprintf("signature MUST be %d bytes for alg %d", cosekey.SignatureSize(alg), alg))
	}

	key := cosekey.Key{Kty: cosekey.KtyOKP, Crv: cosekey.CrvEd25519, Pub: kid}
	if alg != COSEAlgorithmEdDSA {
		selected, found := cosekey.Select(kid, candidates)
		if !found {
			return failed(result, "envelope_key_unresolved", "no candidate key has the COSE Key Thumbprint in kid")
		}
		if selected.Kty != cosekey.KtyAKP || selected.Alg != alg {
			return failed(result, "envelope_key_mismatch", fmt.Sprintf("the key kid selects is kty %d alg %d; alg %d needs an AKP key with that alg", selected.Kty, selected.Alg, alg))
		}
		key = selected
	}
	if !cosekey.Verify(key, alg, sigStructure(protected.raw, carriedPayload), signature) {
		return failed(result, "envelope_signature_invalid", fmt.Sprintf("signature verification failed for alg %d", alg))
	}

	result.OK = true
	result.Alg = alg
	result.PublicKey = append([]byte(nil), key.Pub...)
	return result
}

// envelopeAlgorithm reports the profile algorithm an alg header item names.
func envelopeAlgorithm(header item) (int64, bool) {
	for _, alg := range []int64{COSEAlgorithmEdDSA, COSEAlgorithmMLDSA65, COSEAlgorithmMLDSA87} {
		if header.isInt(alg) {
			return alg, true
		}
	}
	return 0, false
}

// kidLengthValid holds kid to the length alg fixes: the raw 32-byte key for
// EdDSA, a 32-byte SHA-256 thumbprint for ML-DSA-65, and a 32-byte SHA-256
// or 48-byte SHA-384 (CNSA 2.0 profile) thumbprint for ML-DSA-87.
func kidLengthValid(alg int64, length int) bool {
	switch alg {
	case COSEAlgorithmEdDSA:
		return length == ed25519.PublicKeySize
	case COSEAlgorithmMLDSA65:
		return length == 32
	case COSEAlgorithmMLDSA87:
		return length == 32 || length == sha512.Size384
	}
	return false
}

func kidRule(alg int64) string {
	switch alg {
	case COSEAlgorithmMLDSA65:
		return "protected kid (label 4) MUST be the 32-byte SHA-256 COSE Key Thumbprint of the ML-DSA-65 key"
	case COSEAlgorithmMLDSA87:
		return "protected kid (label 4) MUST be the 32-byte SHA-256 or 48-byte SHA-384 COSE Key Thumbprint of the ML-DSA-87 key"
	}
	return "protected kid (label 4) MUST be the raw 32-byte Ed25519 public key"
}

// item is one decoded CBOR data item, typed only as far as the profile checks
// need. Floats and simple values are never valid header values, so they
// decode to kindOther and keep only their encoded bytes, for map-key equality.
type item struct {
	kind     itemKind
	negative bool   // kindInt: the value is -1 - magnitude
	value    uint64 // kindInt: magnitude; kindTag: tag number
	bytes    []byte // kindBytes, kindText; the encoding for kindOther
	items    []item // kindArray, kindTag (one content item)
	pairs    []pair // kindMap
}

type itemKind int

const (
	kindOther itemKind = iota
	kindInt
	kindBytes
	kindText
	kindArray
	kindMap
	kindTag
)

type pair struct{ key, value item }

// isInt reports whether the item is the CBOR integer want.
func (i item) isInt(want int64) bool {
	if i.kind != kindInt {
		return false
	}
	if want < 0 {
		return i.negative && i.value == uint64(-1-want)
	}
	return !i.negative && i.value == uint64(want)
}

func (i item) equal(other item) bool {
	if i.kind != other.kind || i.negative != other.negative || i.value != other.value || !bytes.Equal(i.bytes, other.bytes) ||
		len(i.items) != len(other.items) || len(i.pairs) != len(other.pairs) {
		return false
	}
	for index := range i.items {
		if !i.items[index].equal(other.items[index]) {
			return false
		}
	}
	// Map equality ignores entry order. Keys are unique within each map, so
	// equal lengths and a match for every entry make the maps equal.
	for _, entry := range i.pairs {
		matched := false
		for _, candidate := range other.pairs {
			if entry.key.equal(candidate.key) && entry.value.equal(candidate.value) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

type protectedHeader struct {
	pairs []pair
	raw   []byte
}

// get returns the value under an integer label; the zero item when absent.
func (h protectedHeader) get(label int64) item {
	for _, entry := range h.pairs {
		if entry.key.isInt(label) {
			return entry.value
		}
	}
	return item{}
}

func decodeEnvelope(data []byte) (protectedHeader, []byte, []byte, error) {
	top, err := decodeAll(data)
	if err != nil {
		return protectedHeader{}, nil, nil, fmt.Errorf("decoding COSE_Sign1: %w", err)
	}
	if top.kind != kindTag || top.value != 18 {
		return protectedHeader{}, nil, nil, errors.New("top-level CBOR tag MUST be COSE_Sign1 tag 18")
	}
	content := top.items[0]
	if content.kind != kindArray || len(content.items) != 4 {
		return protectedHeader{}, nil, nil, errors.New("COSE_Sign1 MUST contain four array elements")
	}
	protectedItem, unprotected, payload, signature := content.items[0], content.items[1], content.items[2], content.items[3]
	if protectedItem.kind != kindBytes || len(protectedItem.bytes) == 0 {
		return protectedHeader{}, nil, nil, errors.New("protected header MUST be a non-empty byte string")
	}
	protected, err := decodeAll(protectedItem.bytes)
	if err != nil {
		return protectedHeader{}, nil, nil, fmt.Errorf("decoding protected header: %w", err)
	}
	if protected.kind != kindMap {
		return protectedHeader{}, nil, nil, errors.New("protected header MUST be a map")
	}
	for _, entry := range protected.pairs {
		if entry.key.kind != kindInt {
			return protectedHeader{}, nil, nil, errors.New("protected header labels MUST be integers")
		}
	}
	if unprotected.kind != kindMap {
		return protectedHeader{}, nil, nil, errors.New("unprotected header MUST be a map")
	}
	if len(unprotected.pairs) != 0 {
		return protectedHeader{}, nil, nil, errors.New("unprotected header MUST be an empty map")
	}
	if payload.kind != kindBytes {
		return protectedHeader{}, nil, nil, errors.New("attached payload MUST be a byte string")
	}
	if signature.kind != kindBytes {
		return protectedHeader{}, nil, nil, errors.New("signature MUST be a byte string")
	}
	return protectedHeader{pairs: protected.pairs, raw: protectedItem.bytes}, payload.bytes, signature.bytes, nil
}

// decodeAll decodes exactly one CBOR data item under the profile's encoding
// rules: definite lengths, the shortest form of every argument and float,
// unique map keys, no trailing bytes, and a tag only on the outermost item.
func decodeAll(data []byte) (item, error) {
	r := reader{data: data}
	value, err := r.item(0)
	if err != nil {
		return item{}, err
	}
	if r.offset != len(data) {
		return item{}, errors.New("trailing CBOR data")
	}
	return value, nil
}

type reader struct {
	data   []byte
	offset int
}

func (r *reader) take(n uint64) ([]byte, error) {
	if n > uint64(len(r.data)-r.offset) {
		return nil, errors.New("truncated CBOR")
	}
	value := r.data[r.offset : r.offset+int(n)]
	r.offset += int(n)
	return value, nil
}

// head reads one initial byte and its argument, rejecting any argument not in
// its shortest form. For major type 7 it validates the simple value or float
// and returns a zero argument.
func (r *reader) head() (byte, uint64, error) {
	first, err := r.take(1)
	if err != nil {
		return 0, 0, err
	}
	major, info := first[0]>>5, first[0]&31
	if info < 24 {
		return major, uint64(info), nil
	}
	if info > 27 {
		if info == 31 {
			return 0, 0, errors.New("indefinite-length CBOR is not allowed")
		}
		return 0, 0, errors.New("reserved CBOR additional information")
	}
	raw, err := r.take(1 << (info - 24))
	if err != nil {
		return 0, 0, err
	}
	var argument uint64
	for _, b := range raw {
		argument = argument<<8 | uint64(b)
	}
	if major == 7 {
		switch info {
		case 24:
			if argument < 32 {
				return 0, 0, errors.New("CBOR simple value below 32 in the two-byte form")
			}
		case 26:
			value := float64(math.Float32frombits(binary.BigEndian.Uint32(raw)))
			if math.IsNaN(value) || fitsHalf(value) {
				return 0, 0, errors.New("CBOR float is not in its shortest form")
			}
		case 27:
			value := math.Float64frombits(argument)
			if math.IsNaN(value) || float64(float32(value)) == value {
				return 0, 0, errors.New("CBOR float is not in its shortest form")
			}
		}
		return major, 0, nil
	}
	if argument < [...]uint64{24, 1 << 8, 1 << 16, 1 << 32}[info-24] {
		return 0, 0, errors.New("CBOR argument is not in its shortest form")
	}
	return major, argument, nil
}

// fitsHalf reports whether value is exactly representable as an IEEE 754
// half-precision float, so that a wider encoding of it is not the shortest.
func fitsHalf(value float64) bool {
	magnitude := math.Abs(value)
	if math.IsInf(value, 0) || magnitude == 0 {
		return true
	}
	if magnitude > 65504 {
		return false
	}
	fraction, exponent := math.Frexp(magnitude)
	if exponent >= -13 { // normal: 11 significant bits
		scaled := fraction * (1 << 11)
		return scaled == math.Trunc(scaled)
	}
	scaled := magnitude * (1 << 24) // subnormal: multiples of 2^-24
	return scaled == math.Trunc(scaled)
}

func (r *reader) item(depth int) (item, error) {
	if depth > maxNestedLevels {
		return item{}, errors.New("CBOR nesting exceeds the limit")
	}
	start := r.offset
	major, argument, err := r.head()
	if err != nil {
		return item{}, err
	}
	switch major {
	case 0, 1:
		return item{kind: kindInt, negative: major == 1, value: argument}, nil
	case 2, 3:
		value, err := r.take(argument)
		if err != nil {
			return item{}, err
		}
		if major == 3 {
			if !utf8.Valid(value) {
				return item{}, errors.New("CBOR text is not UTF-8")
			}
			return item{kind: kindText, bytes: value}, nil
		}
		return item{kind: kindBytes, bytes: value}, nil
	case 4:
		if argument > maxArrayElements {
			return item{}, errors.New("CBOR array exceeds the element limit")
		}
		items := make([]item, 0, argument)
		for range argument {
			value, err := r.item(depth + 1)
			if err != nil {
				return item{}, err
			}
			items = append(items, value)
		}
		return item{kind: kindArray, items: items}, nil
	case 5:
		if argument > maxMapPairs {
			return item{}, errors.New("CBOR map exceeds the pair limit")
		}
		pairs := make([]pair, 0, argument)
		for range argument {
			key, err := r.item(depth + 1)
			if err != nil {
				return item{}, err
			}
			for _, existing := range pairs {
				if existing.key.equal(key) {
					return item{}, errors.New("duplicate CBOR map key")
				}
			}
			value, err := r.item(depth + 1)
			if err != nil {
				return item{}, err
			}
			pairs = append(pairs, pair{key: key, value: value})
		}
		return item{kind: kindMap, pairs: pairs}, nil
	case 6:
		if depth > 0 {
			return item{}, errors.New("only the outer COSE_Sign1 may carry a CBOR tag")
		}
		content, err := r.item(depth + 1)
		if err != nil {
			return item{}, err
		}
		return item{kind: kindTag, value: argument, items: []item{content}}, nil
	}
	return item{kind: kindOther, bytes: r.data[start:r.offset]}, nil
}

// sigStructure is the RFC 9052 Sig_structure for COSE_Sign1 with an empty
// external AAD, in deterministic encoding.
func sigStructure(protected, payload []byte) []byte {
	out := []byte{0x84}
	out = appendHead(out, 3, uint64(len("Signature1")))
	out = append(out, "Signature1"...)
	out = appendHead(out, 2, uint64(len(protected)))
	out = append(out, protected...)
	out = append(out, 0x40)
	out = appendHead(out, 2, uint64(len(payload)))
	return append(out, payload...)
}

func appendHead(out []byte, major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return append(out, m|byte(n))
	case n <= math.MaxUint8:
		return append(out, m|24, byte(n))
	case n <= math.MaxUint16:
		return binary.BigEndian.AppendUint16(append(out, m|25), uint16(n))
	case n <= math.MaxUint32:
		return binary.BigEndian.AppendUint32(append(out, m|26), uint32(n))
	default:
		return binary.BigEndian.AppendUint64(append(out, m|27), n)
	}
}

func decodeCapsuleID(value, digestAlg string) ([]byte, error) {
	if canonical.HexLength(digestAlg) == 0 {
		return nil, fmt.Errorf("digest_alg %q is not SHA-256 or SHA-384", digestAlg)
	}
	if !canonical.IsHexDigest(value, digestAlg) {
		return nil, fmt.Errorf("capsule_id MUST be %d lowercase hexadecimal characters for %s", canonical.HexLength(digestAlg), digestAlg)
	}
	return hex.DecodeString(value)
}

func failed(result VerificationResult, code, detail string) VerificationResult {
	result.Findings = append(result.Findings, Finding{Code: code, Detail: detail})
	return result
}

func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for i := range left {
		difference |= left[i] ^ right[i]
	}
	return difference == 0
}
