// SPDX-License-Identifier: BSD-3-Clause

// Package reanchor verifies a re-anchor chain: an anchored Capsule, its
// original registration receipt, and the Re-anchor Statements that extend it
// across an algorithm boundary, each with its own registration receipt
// (draft-mih-scitt-agent-action-capsule-07, Cross-algorithm re-anchoring).
//
// A receipt's leaf entry is the raw octets of the digest registered: the raw
// Capsule ID for the Capsule, the digest of the statement's JCS bytes for a
// Re-anchor Statement, each under the artifact's own digest_alg (32 octets
// for SHA-256, 48 for SHA-384, the CNSA 2.0 profile). That is the convention of the vectors in
// vectors/pq-mldsa/reanchor; how a Transparency Service forms its leaf is a
// substrate concern the draft leaves to the receipt profile.
package reanchor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/internal/rfc3339"
	"github.com/action-state-group/agent-action-capsule/go/verify"
	"github.com/action-state-group/agent-action-capsule/go/witness"
)

// Finding codes, one per way a hop can break. CodeCapsuleMalformed also covers
// a Capsule that fails verification; the finding's detail names the checks.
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

// CapsuleType and StatementType are the typed-digest-reference types naming
// a Capsule and a Re-anchor Statement.
const (
	CapsuleType   = "agent-action-capsule"
	StatementType = "agent-action-capsule-reanchor"
)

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
// Digest the lowercase-hex digest its receipt covers under DigestAlg, the
// artifact's declared digest algorithm, and Alg the receipt's alg.
type Hop struct {
	Kind      string
	Digest    string
	DigestAlg string
	Alg       int64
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
// original receipt. The Capsule itself must pass verify.Verify, run without a
// store: whether its chain parents exist is not checked.
// A Re-anchor Statement's receipt must name its key by a protected
// thumbprint kid of the length its alg allows; the original receipt may
// lack kid, or carry one that is not a thumbprint length for its alg (a
// text key id), and is then tried under each trusted key of the type its
// alg fixes. A thumbprint-length kid on it is resolved as usual.
func Verify(chain Chain) Result {
	var result Result
	for index, statement := range chain.Statements {
		digest, digestAlg, subject, err := readStatement(statement.JSON)
		if err != nil {
			return broken(result, CodeStatementMalformed, index, err.Error())
		}
		alg, code, detail := verifyReceipt(statement.Receipt, digest, chain.Trusted, true)
		if code != "" {
			return broken(result, code, index, detail)
		}
		result.Hops = append(result.Hops, Hop{Kind: "reanchor_statement", Digest: hex.EncodeToString(digest), DigestAlg: digestAlg, Alg: alg})

		older, err := olderArtifact(chain, index+1)
		if err != nil {
			return broken(result, older.malformed, index+1, err.Error())
		}
		// The subject names the older artifact by its type and its own
		// declared digest algorithm, which may differ from this statement's.
		if subject.Type != older.typ || subject.DigestAlg != older.digestAlg || subject.Digest != hex.EncodeToString(older.digest) {
			return broken(result, CodeSubjectDigestMismatch, index,
				fmt.Sprintf("subject {%s, %s, %s} does not name the next older %s {%s, %s, %x}", subject.Type, subject.DigestAlg, subject.Digest, older.kind, older.typ, older.digestAlg, older.digest))
		}
	}
	capsuleHop := len(chain.Statements)
	capsule, err := olderArtifact(chain, capsuleHop)
	if err != nil {
		return broken(result, CodeCapsuleMalformed, capsuleHop, err.Error())
	}
	if err := verifyCapsule(chain.Capsule); err != nil {
		return broken(result, CodeCapsuleMalformed, capsuleHop, err.Error())
	}
	alg, code, detail := verifyReceipt(chain.CapsuleReceipt, capsule.digest, chain.Trusted, false)
	if code != "" {
		return broken(result, code, capsuleHop, detail)
	}
	result.Hops = append(result.Hops, Hop{Kind: "capsule", Digest: hex.EncodeToString(capsule.digest), DigestAlg: capsule.digestAlg, Alg: alg})
	result.OK = true
	return result
}

type typedDigest struct {
	Type      string `json:"type"`
	DigestAlg string `json:"digest_alg"`
	Digest    string `json:"digest"`
}

// readStatement checks a Re-anchor Statement's members and returns the
// digest of its JCS bytes under its declared digest_alg, that algorithm, and
// its subject.
func readStatement(text []byte) ([]byte, string, typedDigest, error) {
	value, err := parseJSON(text)
	if err != nil {
		return nil, "", typedDigest{}, err
	}
	object, isObject := value.(map[string]interface{})
	if !isObject {
		return nil, "", typedDigest{}, fmt.Errorf("a Re-anchor Statement is a JSON object")
	}
	var subject typedDigest
	raw, isSubject := object["subject"].(map[string]interface{})
	if isSubject {
		subject.Type, _ = raw["type"].(string)
		subject.DigestAlg, _ = raw["digest_alg"].(string)
		subject.Digest, _ = raw["digest"].(string)
	}
	if !isSubject || subject.Type == "" || subject.DigestAlg == "" || subject.Digest == "" {
		return nil, "", typedDigest{}, fmt.Errorf("subject must be a typed digest reference {type, digest_alg, digest}")
	}
	if issuer, _ := object["issuer"].(string); issuer == "" {
		return nil, "", typedDigest{}, fmt.Errorf("issuer must be a non-empty string")
	}
	if issuedAt, _ := object["issued_at"].(string); !isUTCTime(issuedAt) {
		return nil, "", typedDigest{}, fmt.Errorf("issued_at must be an RFC 3339 date-time in UTC")
	}
	digestAlg, err := canonical.DigestAlg(object)
	if err != nil {
		return nil, "", typedDigest{}, err
	}
	digest, err := canonical.JSONDigestUnder(value, digestAlg)
	if err != nil {
		return nil, "", typedDigest{}, err
	}
	octets, _ := hex.DecodeString(digest)
	return octets, digestAlg, subject, nil
}

// isUTCTime reports whether value is an RFC 3339 date-time with a zero offset.
func isUTCTime(value string) bool {
	if !rfc3339.IsDateTime(value) {
		return false
	}
	return strings.HasSuffix(value, "Z") || strings.HasSuffix(value, "z") ||
		strings.HasSuffix(value, "+00:00") || strings.HasSuffix(value, "-00:00")
}

// verifyCapsule runs the Class 1 checks and names the errors they found.
func verifyCapsule(text []byte) error {
	capsule, err := verify.DecodeCapsuleJSON(text)
	if err != nil {
		return err
	}
	checked := verify.Verify(capsule, nil, nil)
	if checked.OK {
		return nil
	}
	var failed []string
	for _, finding := range checked.Findings {
		if finding.Severity == "error" {
			failed = append(failed, finding.Code)
		}
	}
	return fmt.Errorf("the Capsule fails verification: %s", strings.Join(failed, ", "))
}

// artifact is the typed digest of the artifact at one hop, and the finding
// code its malformation is reported under.
type artifact struct {
	kind      string
	typ       string
	digestAlg string
	digest    []byte
	malformed string
}

// olderArtifact is the artifact at hop index: a Re-anchor Statement named by
// the digest of its JCS bytes, or, past the last statement, the Capsule
// named by its recomputed Capsule ID, each under its own digest_alg.
func olderArtifact(chain Chain, index int) (artifact, error) {
	if index < len(chain.Statements) {
		older := artifact{kind: "reanchor_statement", typ: StatementType, malformed: CodeStatementMalformed}
		var err error
		older.digest, older.digestAlg, _, err = readStatement(chain.Statements[index].JSON)
		return older, err
	}
	older := artifact{kind: "capsule", typ: CapsuleType, malformed: CodeCapsuleMalformed}
	value, err := parseJSON(chain.Capsule)
	capsule, isObject := value.(map[string]interface{})
	if err != nil || !isObject {
		return older, fmt.Errorf("the Capsule is not a JSON object")
	}
	if older.digestAlg, err = canonical.DigestAlg(capsule); err != nil {
		return older, err
	}
	id, err := canonical.ComputeCapsuleID(capsule)
	if err != nil {
		return older, err
	}
	if carried, present := capsule["capsule_id"]; present && carried != id {
		return older, fmt.Errorf("carried capsule_id does not match the recomputed %s", id)
	}
	older.digest, _ = hex.DecodeString(id)
	return older, nil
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
