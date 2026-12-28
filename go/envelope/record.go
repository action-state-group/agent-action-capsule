// SPDX-License-Identifier: BSD-3-Clause
package envelope

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"fmt"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
)

// A record's producer-signature verdicts (VerifyRecordSignature).
const (
	// Authored: the envelope verifies under key_id over the record's own
	// Capsule ID.
	Authored = "authored"
	// Unclaimed: the record carries neither signature nor key_id. An unsigned
	// record, not a forgery.
	Unclaimed = "unclaimed"
	// Invalid: only one of them is present, or the envelope does not verify.
	Invalid = "invalid"
	// Unchecked: the envelope is well formed and key_id could name its key,
	// but no candidate key matches its kid (envelope_key_unresolved), so the
	// signature could not be checked. Never a pass, and not a forgery.
	Unchecked = "unchecked"
)

// VerifyRecordSignature is VerifyRecordSignatureWithKeys with no candidate
// keys, so only an EdDSA (-8) record can be Authored.
func VerifyRecordSignature(value interface{}) (string, []string) {
	return VerifyRecordSignatureWithKeys(value, nil)
}

// VerifyRecordSignatureWithKeys grades a record's producer signature:
// Authored, Unclaimed, Invalid or Unchecked. record["signature"] is the hex Producer
// Envelope and record["key_id"] the hex of the key it names: the raw Ed25519
// public key for -8, and for -49 and -50 the RFC 9679 COSE Key Thumbprint of
// the verified AKP key, 32 bytes (SHA-256) or, for -50, 48 bytes (SHA-384,
// the CNSA 2.0 profile). The caller supplies ML-DSA candidate keys out of
// band. The envelope must verify over the
// Capsule ID recomputed from the record's own content as its
// canonicalization_id (jcs; the withdrawn jcs-n and an absent or null member
// are invalid) and its digest_alg declare; the carried capsule_id is not read.
// A record that declares digest_alg "SHA-384" (the CNSA 2.0 profile) is
// checked as VerifyUnder checks its SHA-384 Capsule ID, so only -50 with a
// 48-byte kid can author it; any other declared digest_alg is Invalid.
// An ML-DSA envelope whose kid no candidate matches is Unchecked when key_id
// could name that key; a candidate of the wrong kty or alg
// (envelope_key_mismatch) is Invalid.
// It returns the verdict and messages, which are empty unless Invalid or
// Unchecked.
// It never panics.
func VerifyRecordSignatureWithKeys(value interface{}, candidates []cosekey.Key) (string, []string) {
	verdict, messages, _ := gradeRecord(value, candidates)
	return verdict, messages
}

// RecordSigner returns the verification of an Authored record's envelope,
// whose Alg and PublicKey are the key that signed it, whichever form the
// record's key_id names it in. ok is false for any other verdict of
// VerifyRecordSignatureWithKeys.
func RecordSigner(value interface{}, candidates []cosekey.Key) (signer VerificationResult, ok bool) {
	verdict, _, result := gradeRecord(value, candidates)
	if verdict != Authored {
		return VerificationResult{}, false
	}
	return result, true
}

// ProtectedKID returns the protected kid header of a producer envelope, or
// nil for bytes that are not one. It verifies nothing: after VerifyWithKeys
// succeeds on the same bytes, it is the key_id a record carrying them states
// (the raw key for -8, the signer's choice of thumbprint for -49 and -50).
func ProtectedKID(data []byte) []byte {
	if len(data) > maxEnvelopeBytes {
		return nil
	}
	protected, _, _, err := decodeEnvelope(data)
	if err != nil || protected.get(4).kind != kindBytes {
		return nil
	}
	return append([]byte(nil), protected.get(4).bytes...)
}

// gradeRecord is VerifyRecordSignatureWithKeys with the envelope's
// verification, which is set only for an Authored record.
func gradeRecord(value interface{}, candidates []cosekey.Key) (string, []string, VerificationResult) {
	var none VerificationResult
	record, isObject := value.(map[string]interface{})
	if !isObject {
		return Invalid, []string{"not a mapping"}, none
	}
	// Recomputing the Capsule ID recurses; a record nested more than
	// canonical.MaxNestingDepth levels deep is refused before it runs.
	if canonical.TooDeep(record) {
		return Invalid, []string{"record is nested too deeply"}, none
	}
	carried := "<none>"
	if id, present := record["capsule_id"]; present {
		carried = fmt.Sprint(id)
	}
	_, hasSignature := record["signature"]
	_, hasKeyID := record["key_id"]
	if !hasSignature && !hasKeyID {
		return Unclaimed, nil, none
	}
	if hasSignature != hasKeyID {
		return Invalid, []string{fmt.Sprintf("capsule_id=%s: only one of signature/key_id present -- malformed producer envelope", carried)}, none
	}
	malformed := func(err error) (string, []string, VerificationResult) {
		return Invalid, []string{fmt.Sprintf("capsule_id=%s: producer envelope malformed: %v", carried, err)}, none
	}
	capsuleID, digestAlg, err := recordCapsuleID(record)
	if err != nil {
		return malformed(err)
	}
	signatureHex, isString := record["signature"].(string)
	if !isString {
		return malformed(fmt.Errorf("signature is not a string"))
	}
	data, err := hex.DecodeString(signatureHex)
	if err != nil {
		return malformed(err)
	}
	keyHex, isString := record["key_id"].(string)
	if !isString {
		return malformed(fmt.Errorf("key_id is not a string"))
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return malformed(err)
	}
	result := VerifyUnder(capsuleID, digestAlg, data, candidates)
	if result.OK && keyIDBinds(key, result) {
		return Authored, nil, result
	}
	if len(result.Findings) > 0 {
		switch finding := result.Findings[0]; finding.Code {
		case "envelope_key_unresolved":
			// No candidate key: the signature could not be checked, which
			// AAC -07 Key discovery reports apart from an invalid one.
			if keyIDCouldBind(key, data) {
				return Unchecked, []string{fmt.Sprintf("capsule_id=%s: producer envelope key not resolved (%s): %s", carried, finding.Code, finding.Detail)}, none
			}
		case "envelope_key_mismatch":
			return Invalid, []string{fmt.Sprintf("capsule_id=%s: producer envelope key error (%s): %s", carried, finding.Code, finding.Detail)}, none
		}
	}
	kind := "Ed25519"
	if namesMLDSA(data) {
		kind = "ML-DSA"
	}
	return Invalid, []string{fmt.Sprintf("capsule_id=%s: self-attested %s signature does not verify against key_id -- "+
		"content, signature, or key_id was tampered or forged", carried, kind)}, none
}

// keyIDCouldBind reports whether keyID could name the key an unresolved
// envelope's kid names, with no key to check: a thumbprint length its alg
// allows (SHA-384 for -50 only), equal to kid under kid's own hash. Under the
// other hash (ML-DSA-87 only) it cannot be told apart without the key.
func keyIDCouldBind(keyID, data []byte) bool {
	alg, known := protectedAlg(data)
	kid := ProtectedKID(data)
	hash := cosekey.ThumbprintHash(keyID)
	if !known || kid == nil || hash == 0 || (hash == crypto.SHA384 && alg != COSEAlgorithmMLDSA87) {
		return false
	}
	return len(keyID) != len(kid) || bytes.Equal(keyID, kid)
}

// keyIDBinds reports whether keyID names the key a verified envelope was
// checked under: the raw key for -8; for -49 and -50 the AKP thumbprint, in
// the hash keyID's length selects (SHA-384 for -50 only). That hash need not
// be the one the envelope's kid used.
func keyIDBinds(keyID []byte, result VerificationResult) bool {
	if result.Alg == COSEAlgorithmEdDSA {
		return bytes.Equal(result.PublicKey, keyID)
	}
	hash := cosekey.ThumbprintHash(keyID)
	if hash == 0 || (hash == crypto.SHA384 && result.Alg != COSEAlgorithmMLDSA87) {
		return false
	}
	akp := cosekey.Key{Kty: cosekey.KtyAKP, Alg: result.Alg, Pub: result.PublicKey}
	return bytes.Equal(cosekey.Thumbprint(akp, hash), keyID)
}

// namesMLDSA reports whether an envelope's protected alg is -49 or -50, to
// word a failure; VerificationResult.Alg is set only for a verified one.
func namesMLDSA(data []byte) bool {
	alg, known := protectedAlg(data)
	return known && alg != COSEAlgorithmEdDSA
}

// ProtectedAlg returns the protected alg header of a producer envelope, when
// it is one this package knows. It verifies nothing.
func ProtectedAlg(data []byte) (int64, bool) {
	return protectedAlg(data)
}

// protectedAlg is an envelope's protected alg, when it is one this profile
// knows; it verifies nothing.
func protectedAlg(data []byte) (int64, bool) {
	if len(data) > maxEnvelopeBytes {
		return 0, false
	}
	protected, _, _, err := decodeEnvelope(data)
	if err != nil {
		return 0, false
	}
	return envelopeAlgorithm(protected.get(1))
}

// recordCapsuleID recomputes the Capsule ID a record declares by its
// canonicalization_id and digest_alg, and returns it with that digest
// algorithm. Only jcs is supported; it commits every member but capsule_id and
// the local-only envelope fields.
func recordCapsuleID(record map[string]interface{}) (capsuleID, digestAlg string, err error) {
	if algorithm := record["canonicalization_id"]; algorithm != canonical.CanonicalizationJCS {
		return "", "", fmt.Errorf("cannot compute capsule_id with canonicalization_id %v", algorithm)
	}
	digestAlg, err = canonical.DigestAlg(record)
	if err != nil {
		return "", "", err
	}
	preimage := make(map[string]interface{}, len(record))
	for name, member := range record {
		if name != "capsule_id" && !canonical.LocalOnlyFields[name] {
			preimage[name] = member
		}
	}
	capsuleID, err = canonical.JSONDigestUnder(preimage, digestAlg)
	return capsuleID, digestAlg, err
}
