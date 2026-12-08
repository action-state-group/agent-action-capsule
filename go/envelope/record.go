// SPDX-License-Identifier: BSD-3-Clause
package envelope

import (
	"bytes"
	"crypto"
	"crypto/sha256"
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
)

// VerifyRecordSignature is VerifyRecordSignatureWithKeys with no candidate
// keys, so only an EdDSA (-8) record can be Authored.
func VerifyRecordSignature(value interface{}) (string, []string) {
	return VerifyRecordSignatureWithKeys(value, nil)
}

// VerifyRecordSignatureWithKeys grades a record's producer signature:
// Authored, Unclaimed or Invalid. record["signature"] is the hex Producer
// Envelope and record["key_id"] the hex of the key it names: the raw Ed25519
// public key for -8, and for -49 and -50 the RFC 9679 COSE Key Thumbprint of
// the verified AKP key, 32 bytes (SHA-256) or, for -50, 48 bytes (SHA-384,
// the CNSA 2.0 profile). The caller supplies ML-DSA candidate keys out of
// band. The envelope must verify
// over the Capsule ID recomputed from the record's own content as its
// canonicalization_id declares (jcs; the withdrawn jcs-n and an absent or
// null member are invalid); the carried capsule_id is not read.
// It returns the verdict and messages, which are empty unless Invalid.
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
	capsuleID, err := recordCapsuleID(record)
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
	result := VerifyWithKeys(capsuleID, data, candidates)
	ok := result.OK
	if ok {
		keyHex, isString := record["key_id"].(string)
		if !isString {
			return malformed(fmt.Errorf("key_id is not a string"))
		}
		key, err := hex.DecodeString(keyHex)
		if err != nil {
			return malformed(err)
		}
		ok = keyIDBinds(key, result)
	}
	if ok {
		return Authored, nil, result
	}
	if len(result.Findings) > 0 {
		switch finding := result.Findings[0]; finding.Code {
		case "envelope_key_unresolved", "envelope_key_mismatch":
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
	if len(data) > maxEnvelopeBytes {
		return false
	}
	protected, _, _, err := decodeEnvelope(data)
	if err != nil {
		return false
	}
	alg, known := envelopeAlgorithm(protected.get(1))
	return known && alg != COSEAlgorithmEdDSA
}

// recordCapsuleID recomputes the Capsule ID a record declares by its
// canonicalization_id. Only jcs is supported; it commits every member but
// capsule_id and the local-only envelope fields.
func recordCapsuleID(record map[string]interface{}) (string, error) {
	if algorithm := record["canonicalization_id"]; algorithm != canonical.CanonicalizationJCS {
		return "", fmt.Errorf("cannot compute capsule_id with canonicalization_id %v", algorithm)
	}
	preimage := make(map[string]interface{}, len(record))
	for name, member := range record {
		if name != "capsule_id" && !canonical.LocalOnlyFields[name] {
			preimage[name] = member
		}
	}
	data, err := canonical.JCS(preimage)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}
