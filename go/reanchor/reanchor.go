// SPDX-License-Identifier: BSD-3-Clause

// Package reanchor verifies a re-anchor chain: an anchored Capsule, its
// original registration receipt, and the Re-anchor Statements that extend it
// across an algorithm boundary, each with its own registration receipt
// (draft-mih-scitt-agent-action-capsule-07, Cross-algorithm re-anchoring).
//
// A receipt's leaf entry is the 32 octets of the digest registered: the raw
// Capsule ID for the Capsule, the SHA-256 of the statement's JCS bytes for a
// Re-anchor Statement. That is the convention of the vectors in
// vectors/pq-mldsa/reanchor; how a Transparency Service forms its leaf is a
// substrate concern the draft leaves to the receipt profile.
package reanchor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/witness"
)

// Finding codes, one per way a hop can break.
const (
	CodeCapsuleMalformed      = "capsule_malformed"
	CodeStatementMalformed    = "statement_malformed"
	CodeReceiptMalformed      = "receipt_malformed"
	CodeReceiptKidMissing     = "receipt_kid_missing"
	CodeReceiptKidInvalid     = "receipt_kid_invalid"
	CodeReceiptKeyUnresolved  = "receipt_key_unresolved"
	CodeReceiptKeyMismatch    = "receipt_key_mismatch"
	CodeReceiptInvalid        = "receipt_invalid"
	CodeSubjectDigestMismatch = "subject_digest_mismatch"
)

// CapsuleType is the typed-digest-reference type naming a Capsule.
const CapsuleType = "agent-action-capsule"

// Statement is one Re-anchor Statement, its JSON text, and its registration
// receipt.
type Statement struct {
	JSON    []byte
	Receipt []byte
}

// Chain is the evidence a stranger holds: the Capsule's JSON text and
// original receipt, the Re-anchor Statements newest first, and the
// Transparency Service keys the verifier trusts.
type Chain struct {
	Capsule        []byte
	CapsuleReceipt []byte
	Statements     []Statement
	Trusted        []cosekey.Key
}

// Hop is one verified receipt: Kind is "reanchor_statement" or "capsule",
// Digest the lowercase-hex digest its receipt covers, Alg the receipt's alg.
type Hop struct {
	Kind   string
	Digest string
	Alg    int64
}

// Finding is the break that truncated the chain, at hop Hop (0 is the newest
// statement; len(Statements) is the Capsule).
type Finding struct {
	Code   string
	Hop    int
	Detail string
}

// Result reports the hops verified from the newest backward, up to the
// first break. OK is true only when every hop through the Capsule verified.
type Result struct {
	OK       bool
	Hops     []Hop
	Findings []Finding
}

// Verify walks the chain's receipts and digest links as the draft's steps
// describe: verify the newest statement's receipt, check its subject digest
// against the next older artifact, recurse, and end at the Capsule's
// original receipt. At the Capsule it recomputes the Capsule ID only; the
// Class 1 checks of the Capsule itself (go/verify) are the caller's.
// A Re-anchor Statement's receipt must name its key by a protected
// thumbprint kid of the length its alg allows; the original receipt may
// lack kid, or carry one that is not a thumbprint length for its alg (a
// text key id), and is then tried under each trusted key of the type its
// alg fixes. A thumbprint-length kid on it is resolved as usual.
func Verify(chain Chain) Result {
	var result Result
	for index, statement := range chain.Statements {
		digest, subject, err := readStatement(statement.JSON)
		if err != nil {
			return broken(result, CodeStatementMalformed, index, err.Error())
		}
		alg, code, detail := verifyReceipt(statement.Receipt, digest, chain.Trusted, true)
		if code != "" {
			return broken(result, code, index, detail)
		}
		result.Hops = append(result.Hops, Hop{Kind: "reanchor_statement", Digest: hex.EncodeToString(digest), Alg: alg})

		next, kind, err := olderDigest(chain, index+1)
		if err != nil {
			return broken(result, CodeCapsuleMalformed, index+1, err.Error())
		}
		// No type is registered yet for a subject naming a statement, so
		// only the Capsule type is checked, and a statement subject may not
		// claim it.
		if subject.DigestAlg != "SHA-256" || subject.Digest != hex.EncodeToString(next) ||
			(kind == "capsule") != (subject.Type == CapsuleType) {
			return broken(result, CodeSubjectDigestMismatch, index,
				fmt.Sprintf("subject {%s, %s, %s} does not name the next older %s", subject.Type, subject.DigestAlg, subject.Digest, kind))
		}
	}
	capsuleHop := len(chain.Statements)
	id, _, err := olderDigest(chain, capsuleHop)
	if err != nil {
		return broken(result, CodeCapsuleMalformed, capsuleHop, err.Error())
	}
	alg, code, detail := verifyReceipt(chain.CapsuleReceipt, id, chain.Trusted, false)
	if code != "" {
		return broken(result, code, capsuleHop, detail)
	}
	result.Hops = append(result.Hops, Hop{Kind: "capsule", Digest: hex.EncodeToString(id), Alg: alg})
	result.OK = true
	return result
}

type typedDigest struct {
	Type      string `json:"type"`
	DigestAlg string `json:"digest_alg"`
	Digest    string `json:"digest"`
}

// readStatement checks a Re-anchor Statement's three members and returns
// the SHA-256 of its JCS bytes and its subject.
func readStatement(text []byte) ([]byte, typedDigest, error) {
	value, err := parseJSON(text)
	if err != nil {
		return nil, typedDigest{}, err
	}
	object, isObject := value.(map[string]interface{})
	if !isObject {
		return nil, typedDigest{}, fmt.Errorf("a Re-anchor Statement is a JSON object")
	}
	var subject typedDigest
	raw, isSubject := object["subject"].(map[string]interface{})
	if isSubject {
		subject.Type, _ = raw["type"].(string)
		subject.DigestAlg, _ = raw["digest_alg"].(string)
		subject.Digest, _ = raw["digest"].(string)
	}
	if !isSubject || subject.Type == "" || subject.DigestAlg == "" || subject.Digest == "" {
		return nil, typedDigest{}, fmt.Errorf("subject must be a typed digest reference {type, digest_alg, digest}")
	}
	for _, member := range []string{"issuer", "issued_at"} {
		if text, isText := object[member].(string); !isText || text == "" {
			return nil, typedDigest{}, fmt.Errorf("%s must be a non-empty string", member)
		}
	}
	digest, err := canonical.JSONDigest(value)
	if err != nil {
		return nil, typedDigest{}, err
	}
	raw32, _ := hex.DecodeString(digest)
	return raw32, subject, nil
}

// olderDigest is the digest of the artifact at hop index: a statement's JCS
// SHA-256, or, past the last statement, the recomputed Capsule ID.
func olderDigest(chain Chain, index int) ([]byte, string, error) {
	if index < len(chain.Statements) {
		value, err := parseJSON(chain.Statements[index].JSON)
		if err != nil {
			return nil, "reanchor_statement", err
		}
		digest, err := canonical.JSONDigest(value)
		if err != nil {
			return nil, "reanchor_statement", err
		}
		raw, _ := hex.DecodeString(digest)
		return raw, "reanchor_statement", nil
	}
	value, err := parseJSON(chain.Capsule)
	capsule, isObject := value.(map[string]interface{})
	if err != nil || !isObject {
		return nil, "capsule", fmt.Errorf("the Capsule is not a JSON object")
	}
	id, err := canonical.ComputeCapsuleID(capsule)
	if err != nil {
		return nil, "capsule", err
	}
	if carried, present := capsule["capsule_id"]; present && carried != id {
		return nil, "capsule", fmt.Errorf("carried capsule_id does not match the recomputed %s", id)
	}
	raw, _ := hex.DecodeString(id)
	return raw, "capsule", nil
}

// verifyReceipt selects the receipt's key and verifies it over leaf. It
// returns the receipt's alg, or a finding code and detail.
func verifyReceipt(receipt, leaf []byte, trusted []cosekey.Key, kidRequired bool) (int64, string, string) {
	alg, kid, err := witness.ReceiptHeader(receipt)
	if err != nil {
		return 0, CodeReceiptMalformed, err.Error()
	}
	// The original receipt's kid is optional and its form is the Transparency
	// Service's own (AAC -07, Receipt key identification): one that is not a
	// thumbprint length for alg, such as a text key id, is treated as absent
	// and every trusted key of the alg's type is tried. A statement receipt
	// keeps the strict rule.
	if kid != nil && !kidRequired && !thumbprintLength(kid, alg) {
		kid = nil
	}
	if kid == nil {
		if kidRequired {
			return 0, CodeReceiptKidMissing, "a Re-anchor Statement's receipt must carry a protected thumbprint kid"
		}
		for _, key := range trusted {
			if keyFits(key, alg) {
				if _, err := witness.VerifyCOSEReceiptUnder(receipt, leaf, key); err == nil {
					return alg, "", ""
				}
			}
		}
		return 0, CodeReceiptInvalid, "no trusted key of the type the receipt's alg fixes verifies it"
	}
	if !thumbprintLength(kid, alg) {
		return 0, CodeReceiptKidInvalid, fmt.Sprintf("a %d-byte kid is not a thumbprint for alg %d: SHA-256 (32), or SHA-384 (48) with -50 only", len(kid), alg)
	}
	key, found := cosekey.Select(kid, trusted)
	if !found {
		return 0, CodeReceiptKeyUnresolved, "no trusted key has the COSE Key Thumbprint in kid"
	}
	if !keyFits(key, alg) {
		return 0, CodeReceiptKeyMismatch, fmt.Sprintf("receipt alg %d does not fit the selected key, kty %d alg %d", alg, key.Kty, key.Alg)
	}
	if _, err := witness.VerifyCOSEReceiptUnder(receipt, leaf, key); err != nil {
		return 0, CodeReceiptInvalid, err.Error()
	}
	return alg, "", ""
}

// thumbprintLength reports whether kid has a COSE Key Thumbprint length for
// alg: SHA-256 (32 bytes), or SHA-384 (48) with -50 only.
func thumbprintLength(kid []byte, alg int64) bool {
	return len(kid) == 32 || len(kid) == 48 && alg == cosekey.AlgMLDSA87
}

func keyFits(key cosekey.Key, alg int64) bool {
	if alg == cosekey.AlgEdDSA || alg == cosekey.AlgEd25519 {
		return key.Kty == cosekey.KtyOKP
	}
	return key.Kty == cosekey.KtyAKP && key.Alg == alg
}

func parseJSON(text []byte) (interface{}, error) {
	if err := canonical.CheckJSONText(text); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.UseNumber()
	var value interface{}
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if decoder.More() {
		return nil, fmt.Errorf("trailing data after the JSON value")
	}
	return value, nil
}

func broken(result Result, code string, hop int, detail string) Result {
	result.Findings = append(result.Findings, Finding{Code: code, Hop: hop, Detail: detail})
	return result
}
