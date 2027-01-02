// SPDX-License-Identifier: BSD-3-Clause
package bundle

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"sort"
	"strings"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/disclosure"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/action-state-group/agent-action-capsule/go/verify"
	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/veraison/go-cose"
)

// SelectionProducerSelected is completeness.selection of a producer-selected
// Bundle: records the producer picked from its log, each proven on its own,
// with no claim about the records between them (Bundle -02).
const SelectionProducerSelected = "producer-selected"

// CertificateModeUnsupported is the finding for a completeness.selection value
// naming a certificate mode this verifier does not implement (Bundle -02):
// interval coverage and per-record membership are withheld, never failed.
const CertificateModeUnsupported = "certificate_mode_unsupported"

// Strict-mode verdicts.
const (
	VerdictValid      = "VALID"
	VerdictIncomplete = "INCOMPLETE"
	VerdictInvalid    = "INVALID"
)

const bundleKind = "evidence-bundle/v2"

// StrictOptions configures VerifyStrict.
type StrictOptions struct {
	// RequireSignature makes an unsigned record fail the signatures claim
	// instead of withholding it.
	RequireSignature bool
	// WitnessDirectory supplies the witness keys; nil trusts no witness.
	WitnessDirectory *witness.Directory
	// Options are the plain verifier's deployment options.
	Options Options
}

// NamedClaim is one strict-mode claim in report order.
type NamedClaim struct {
	Name string
	ClaimResult
}

// RecordResult is one object of the Bundle's records list in strict mode.
// Signature is envelope.Authored, Unclaimed, Invalid or Unchecked; KeyID is the record's
// key_id when it is a string; Seq is the record's log position as its
// membership states it.
type RecordResult struct {
	CapsuleID  string
	IdentityOK bool
	Signature  string
	KeyID      *string
	Seq        *int64
	Messages   []string
	// KeySource is KeyFromCaller or KeyFromBundle for a record Authored under
	// an ML-DSA key, and empty otherwise. A key from the Bundle shows only
	// that the key the record names signed it, never whose key it is.
	KeySource string
}

// StrictResult is the result of VerifyStrict. The embedded VerificationResult
// is the plain verifier's, except that IntervalCoverage and
// PerRecordMembership hold the strict readings.
type StrictResult struct {
	VerificationResult
	// KindOK is false for a value that is not an evidence-bundle/v2 object;
	// its only claim is records (not_an_evidence_bundle_v2).
	KindOK bool
	// Claims are the gating claims in report order: records, signatures,
	// graph_closure, checkpoint, interval_coverage, per_record_membership,
	// then disclosures when the Bundle carries a disclosures member.
	Claims []NamedClaim
	// Witnesses is reported beside the claims and gates only when it fails;
	// nil when the kind check failed.
	Witnesses       *ClaimResult
	WitnessReceipts []witness.ReceiptResult
	// ParentWitness is the parent-log-witness/v1 extension's result (Bundle
	// -03), reported beside the claims; nil when the Bundle's extensions do
	// not carry that kind. Its status is also that extension's Status in
	// Extensions, and a fail makes the verdict INVALID.
	ParentWitness *ParentWitnessResult
	Records       []RecordResult
	// RecordKeys reports the record-keys/v1 block; nil when there is none.
	RecordKeys *RecordKeys
	// SignedCheckpoint is the checkpoint as its COSE statement states it,
	// when the checkpoint claim passed (the checkpoint is authenticated).
	SignedCheckpoint *witness.SignedCheckpoint
	// SignerMatchesCheckpoint states, for an authenticated checkpoint and at
	// least one record, whether every record's key_id is the checkpoint's
	// key_id. It is reported and never gates.
	SignerMatchesCheckpoint *bool
	// Verdict is VALID when every claim passed, INVALID when a claim, the
	// witnesses, the parent witness or a gating category_coverage property failed, and
	// INCOMPLETE otherwise.
	Verdict string
}

// Claim returns the named claim, or nil.
func (r StrictResult) Claim(name string) *ClaimResult {
	for i := range r.Claims {
		if r.Claims[i].Name == name {
			return &r.Claims[i].ClaimResult
		}
	}
	return nil
}

// VerifyStrict runs VerifyBundleWithOptions and adds the checks a verifier
// handing a verdict to a person needs (vectors/bundle/strict/README.md):
//
//   - each record's producer signature (signatures; an unsigned record is
//     withheld unless RequireSignature);
//   - the checkpoint read only from its signed COSE form (checkpoint):
//     withheld without one, fail when it does not verify or the JSON copy,
//     or the completeness certificate's log_id, differs from it. Without a
//     signed checkpoint the interval and membership claims are not shown, so
//     the Bundle is never VALID;
//   - a producer-selected Bundle (completeness.selection producer-selected):
//     interval coverage is withheld and each record's own inclusion proof is
//     checked against the signed checkpoint;
//   - a category_coverage member: a FAIL of its form, signature or
//     consistency makes the verdict INVALID;
//   - the disclosures overlay as one claim, when the Bundle carries one;
//   - the witness receipts in checkpoint.witnesses under the keys of
//     WitnessDirectory;
//   - a parent-log-witness/v1 extension (VerifyParentLogWitness), whose
//     fail makes the verdict INVALID.
//
// A well-formed empty-history Bundle (the result carries History) has nothing
// for records, signatures, interval coverage or per-record membership to
// check: each is withheld as no_records, also under RequireSignature, and the
// verdict is INCOMPLETE unless another check fails (Bundle -03,
// "Empty-History Bundles").
func VerifyStrict(value interface{}, opts StrictOptions) StrictResult {
	return verifyStrict(value, opts, VerifyBundleWithOptions(value, opts.Options))
}

// verifyStrict is VerifyStrict over plain, which is VerifyBundleWithOptions'
// result for value under opts.Options. It does not modify plain.
func verifyStrict(value interface{}, opts StrictOptions, plain VerificationResult) StrictResult {
	// A value nested more than canonical.MaxNestingDepth levels deep is
	// refused before any recursive check runs: bundle_malformed on every claim, as the plain verifier reports a
	// value that is not a Bundle.
	if canonical.TooDeep(value) {
		malformed := ClaimResult{Status: "fail", Findings: []string{"bundle_malformed"}}
		return StrictResult{
			VerificationResult: VerificationResult{GraphClosure: malformed, IntervalCoverage: malformed, PerRecordMembership: malformed, StrictFailures: []string{"records"}},
			Claims:             []NamedClaim{{"records", malformed}},
			Verdict:            VerdictInvalid,
		}
	}
	result := StrictResult{VerificationResult: plain}
	bundle, isObject := value.(map[string]interface{})
	if !isObject || bundle["bundle_kind"] != bundleKind || bundle["bundle_version"] != "2" {
		result.Claims = []NamedClaim{{"records", ClaimResult{Status: "fail", Findings: []string{"not_an_evidence_bundle_v2"}}}}
		result.Verdict = VerdictInvalid
		result.StrictFailures = []string{"records"}
		return result
	}
	result.KindOK = true

	rawRecords, _ := bundle["records"].([]interface{})
	seqs := membershipSeqs(bundleObject{bundle}.certificate().memberships)
	seen := map[string]bool{}
	carried, report := recordKeys(bundleObject{bundle})
	result.RecordKeys = report
	for _, raw := range rawRecords {
		record, isObject := raw.(map[string]interface{})
		if !isObject {
			continue
		}
		id, _ := record["capsule_id"].(string)
		verdict, messages, source := gradeWithRecordKeys(record, opts.Options.CandidateKeys, carried)
		// A repeated capsule_id is a second record the plain verifier skipped.
		plain, verified := result.CapsuleResults[id]
		verified = verified && !seen[id]
		seen[id] = true
		entry := RecordResult{
			CapsuleID:  id,
			IdentityOK: verified && plain.OK && plain.CapsuleID != nil && *plain.CapsuleID == id,
			Signature:  verdict,
			Messages:   messages,
			KeySource:  source,
		}
		if keyID, isString := record["key_id"].(string); isString {
			entry.KeyID = &keyID
		}
		if seq, found := seqs[id]; found {
			entry.Seq = &seq
		}
		result.Records = append(result.Records, entry)
	}
	records := ClaimResult{Status: "pass"}
	for _, record := range result.Records {
		if !record.IdentityOK {
			records.Findings = append(records.Findings, "record_identity_invalid:"+record.CapsuleID)
		}
	}
	// History is set only for the empty-history shape that passed its form
	// check; any other Bundle with no records still fails.
	emptyHistory := result.History != nil
	noRecords := ClaimResult{Status: "withheld", Findings: []string{"no_records"}}
	if len(result.Records) == 0 {
		records.Findings = []string{"no_records"}
	}
	if len(records.Findings) != 0 {
		records.Status = "fail"
	}

	signatures := ClaimResult{}
	// Findings run invalid, then unchecked, then unclaimed, as in Python and
	// TypeScript. An unchecked signature (no candidate key matched) is never
	// a pass.
	count := map[string]int{}
	for _, grade := range []struct{ verdict, finding string }{
		{envelope.Invalid, "producer_signature_invalid:"},
		{envelope.Unchecked, "producer_signature_unchecked:"},
		{envelope.Unclaimed, "producer_signature_unclaimed:"},
	} {
		for _, record := range result.Records {
			if record.Signature == grade.verdict {
				count[grade.verdict]++
				signatures.Findings = append(signatures.Findings, grade.finding+record.CapsuleID)
			}
		}
	}
	invalid, withheld := count[envelope.Invalid], count[envelope.Unclaimed]+count[envelope.Unchecked]
	switch {
	case emptyHistory:
		records, signatures = noRecords, noRecords
	case invalid != 0 || (withheld != 0 && opts.RequireSignature) || len(result.Records) == 0:
		signatures.Status = "fail"
	case withheld != 0:
		signatures.Status = "withheld"
	default:
		signatures.Status = "pass"
	}

	stated, _ := bundle["checkpoint"].(map[string]interface{})
	checkpointClaim, signed, cose := VerifyCheckpointWithKeys(bundle, opts.Options.CheckpointKeys)
	authenticated := checkpointClaim.Status == "pass"

	// An empty history keeps the plain no_records reading of both proof
	// claims: there is no certificate to read and nothing to anchor.
	if complete, _ := bundle["completeness"].(map[string]interface{}); !emptyHistory && complete["selection"] == SelectionProducerSelected {
		// The certificate binds the producer's selection, not an interval: the
		// interval proof cannot be read, each record's own proof still can.
		result.IntervalCoverage = ClaimResult{Status: "withheld", Findings: []string{"selection_not_checkable"}}
		switch {
		case authenticated:
			result.PerRecordMembership = selectedMembership(bundleObject{bundle}, signed.Root, signed.MMRSize, signed.LogID)
		case checkpointClaim.Status == "fail":
			// A signed checkpoint the stated copies contradict anchors nothing
			// (vectors/bundle/strict neg-producer-selected-*-log-id*).
			certificate, _ := bundle["completeness_certificate"].(map[string]interface{})
			if _, carriesLeaves := certificate["non_record_leaves"]; carriesLeaves {
				result.PerRecordMembership = ClaimResult{Status: "fail", Findings: []string{"completeness_certificate_invalid"}}
			} else {
				result.PerRecordMembership = ClaimResult{Status: "withheld", Findings: []string{"checkpoint_unverified"}}
			}
		}
		// Without a signed checkpoint the plain reading stands: each proof
		// against the stated checkpoint, withheld below unless it failed, as
		// for a range Bundle.
	}
	if !authenticated && !emptyHistory {
		result.IntervalCoverage = unanchored(result.IntervalCoverage)
		result.PerRecordMembership = unanchored(result.PerRecordMembership)
	}
	ownLaterForm := statedLaterForm(bundle["checkpoint"], opts.Options.CheckpointKeys)
	if ownLaterForm {
		labelLaterForm(&result.IntervalCoverage)
		labelLaterForm(&result.PerRecordMembership)
	}

	ownEarlierForm := statedEarlierForm(bundle["checkpoint"], opts.Options.CheckpointKeys)
	if ownEarlierForm {
		labelEarlierForm(&checkpointClaim)
		labelEarlierForm(&result.IntervalCoverage)
		labelEarlierForm(&result.PerRecordMembership)
	}

	result.Claims = []NamedClaim{
		{"records", records},
		{"signatures", signatures},
		{"graph_closure", result.GraphClosure},
		{"checkpoint", checkpointClaim},
		{"interval_coverage", result.IntervalCoverage},
		{"per_record_membership", result.PerRecordMembership},
	}
	if _, present := bundle["disclosures"]; present {
		claim := ClaimResult{Status: "pass"}
		for _, d := range result.Disclosures {
			if d.Status != disclosure.Match && d.Status != "withheld" {
				claim.Findings = append(claim.Findings, d.Status+":"+d.CapsuleID+":"+d.Member)
			}
		}
		if len(claim.Findings) != 0 {
			claim.Status = "fail"
			// A value under a commitment mark this reader does not know was
			// not compared: something not shown, unless something also failed.
			if !slices.ContainsFunc(result.Disclosures, disclosureFails) {
				claim.Status = "withheld"
			}
		}
		result.Claims = append(result.Claims, NamedClaim{"disclosures", claim})
	}

	var directory witness.Directory
	if opts.WitnessDirectory != nil {
		directory = *opts.WitnessDirectory
	}
	var anchor *witness.SignedCheckpoint
	if authenticated {
		anchor = signed
	} else {
		cose = nil
	}
	status, findings, receipts := witness.VerifyReceipts(stated["witnesses"], anchor, cose, directory)
	if malformed := malformedReceipts(stated["witnesses"]); ownLaterForm && len(malformed) != 0 {
		status, findings = witness.StatusFail, malformed
	}
	result.Witnesses = &ClaimResult{Status: status, Findings: findings}
	// Witness receipts rest on the checkpoint only when some verified.
	if ownEarlierForm && status == witness.StatusPass {
		labelEarlierForm(result.Witnesses)
	}
	// Receipts that are carried rest on the checkpoint; with none there is
	// nothing to label.
	if ownLaterForm && slices.Contains(result.Witnesses.Findings, "checkpoint_unverified") {
		labelLaterForm(result.Witnesses)
	}
	if ownLaterForm {
		// The block's checks that need no claim of this statement still run.
		cose = laterFormOctets(bundle["checkpoint"], opts.Options.CheckpointKeys)
	}
	result.WitnessReceipts = receipts
	if extensionValues, isObject := bundle["extensions"].(map[string]interface{}); isObject {
		if block, present := extensionValues[ParentLogWitnessKind]; present {
			parentWitness := VerifyParentLogWitnessWithKeys(block, anchor, cose, directory, opts.Options.CheckpointKeys)
			result.ParentWitness = &parentWitness
			result.Extensions = slices.Clone(result.Extensions)
			for i := range result.Extensions {
				if result.Extensions[i].Kind == ParentLogWitnessKind {
					result.Extensions[i].Status = parentWitness.Status
				}
			}
		}
	}

	// This reading applies a well-formed record-keys/v1 block.
	if result.RecordKeys != nil && !result.RecordKeys.MalformedBlock {
		result.Extensions = slices.Clone(result.Extensions)
		for i := range result.Extensions {
			if result.Extensions[i].Kind == RecordKeysKind {
				result.Extensions[i].Status = "interpreted"
			}
		}
	}

	if authenticated {
		result.SignedCheckpoint = signed
		if signed.KeyID != "" && len(result.Records) != 0 {
			matches := true
			for _, record := range result.Records {
				if record.KeyID == nil || *record.KeyID != signed.KeyID {
					matches = false
				}
			}
			result.SignerMatchesCheckpoint = &matches
		}
	}
	result.Verdict = strictVerdict(result.Claims, *result.Witnesses)
	// A parent-log-witness checkpoint that no key covers is also something
	// not shown.
	if result.Verdict == VerdictValid && result.ParentWitness != nil &&
		slices.Contains(result.ParentWitness.Findings, "checkpoint_unverified") {
		result.Verdict = VerdictIncomplete
	}
	if coverageFails(result.CategoryCoverage) || (result.ParentWitness != nil && result.ParentWitness.Status == witness.StatusFail) {
		result.Verdict = VerdictInvalid
	}
	result.StrictFailures = strictFailures(result)
	notYetCheckpointed := slices.Equal(result.StrictFailures, []string{"per_record_membership"}) &&
		(authenticated || slices.Contains(checkpointClaim.Findings, "checkpoint_signature_absent")) &&
		claimNoPosition(bundleObject{bundle}, result.PerRecordMembership.Findings)
	if notYetCheckpointed {
		result.StrictFailures = nil
	}
	return result
}

// disclosureFails reports whether a disclosure result is a failed check: not
// a match, not withheld and not merely unchecked.
func disclosureFails(d DisclosureResult) bool {
	return d.Status != disclosure.Match && d.Status != "withheld" && d.Status != disclosure.Unchecked
}

// strictFailures names every check of result that makes its verdict INVALID.
func strictFailures(result StrictResult) []string {
	var failed []string
	for _, claim := range result.Claims {
		if claim.Status == "fail" {
			failed = append(failed, claim.Name)
		}
	}
	if result.Witnesses != nil && result.Witnesses.Status == "fail" {
		failed = append(failed, "witnesses")
	}
	if result.ParentWitness != nil && result.ParentWitness.Status == witness.StatusFail {
		failed = append(failed, "parent_witness")
	}
	if coverageFails(result.CategoryCoverage) {
		failed = append(failed, "category_coverage")
	}
	return failed
}

// claimNoPosition reports whether every finding is a record bound to no log
// position that also has no membership entry: one with an entry, however
// malformed, claims a position.
func claimNoPosition(b bundleObject, findings []string) bool {
	members, isObject := b.certificate().memberships.(map[string]interface{})
	if !isObject || len(findings) == 0 {
		return false
	}
	for _, finding := range findings {
		id, unbound := strings.CutPrefix(finding, unboundPrefix)
		if _, claimed := members[id]; !unbound || claimed {
			return false
		}
	}
	return true
}

func strictVerdict(claims []NamedClaim, witnesses ClaimResult) string {
	verdict := VerdictValid
	for _, claim := range claims {
		switch claim.Status {
		case "fail":
			return VerdictInvalid
		case "pass":
		default:
			verdict = VerdictIncomplete
		}
	}
	if witnesses.Status == "fail" {
		return VerdictInvalid
	}
	return verdict
}

// VerifyCheckpoint is VerifyStrict's checkpoint claim on its own: it verifies
// the Bundle's checkpoint.cose and holds the JSON copy, and the completeness
// certificate's log_id when stated, to the signed statement. It returns the
// claim and, when it passed, the signed fields and the COSE bytes, for a
// caller that checks something further against the authenticated
// checkpoint. As for VerifyStrict, the Bundle must be decoded with
// json.Decoder.UseNumber: a float64 never equals a signed integer, so a
// Bundle decoded without it fails on mmr_size.
func VerifyCheckpoint(bundle map[string]interface{}) (ClaimResult, *witness.SignedCheckpoint, []byte) { //nolint:antislop // exported signature; callers pass the Bundle as decoded
	return VerifyCheckpointWithKeys(bundle, nil)
}

// VerifyCheckpointWithKeys is VerifyCheckpoint under the signers the caller
// trusts (see Options.CheckpointKeys).
func VerifyCheckpointWithKeys(bundle map[string]interface{}, trusted []checkpoint.TrustedSigner) (ClaimResult, *witness.SignedCheckpoint, []byte) { //nolint:antislop // exported signature; callers pass the Bundle as decoded
	claim, signed, cose := verifyCheckpointWithKeys(bundleObject{bundle}, trusted)
	if len(cose) != 0 && isEarlierForm(cose, trusted) {
		labelEarlierForm(&claim)
	}
	return claim, signed, cose
}

// verifyCheckpointWithKeys is VerifyCheckpointWithKeys before the draft -01
// label.
func verifyCheckpointWithKeys(b bundleObject, trusted []checkpoint.TrustedSigner) (ClaimResult, *witness.SignedCheckpoint, []byte) {
	// The object stated now is the one compared after the parse, even if a
	// trusted signer's code puts another in its place.
	object := b.raw["checkpoint"]
	signature := statedCheckpointOf(object).cose
	if !signature.present {
		return ClaimResult{Status: "withheld", Findings: []string{"checkpoint_signature_absent"}}, nil, nil
	}
	if signature.value == nil {
		// A present null states a signature and supplies none: malformed, as
		// the plain checks read it, never an unsigned checkpoint.
		return ClaimResult{Status: "fail", Findings: []string{"checkpoint_signature_malformed"}}, nil, nil
	}
	encoded, isString := signature.value.(string)
	if !isString || !b64url.MatchString(encoded) {
		return ClaimResult{Status: "fail", Findings: []string{"checkpoint_signature_malformed"}}, nil, nil
	}
	cose, err := strictB64URL.DecodeString(encoded)
	if err != nil {
		return ClaimResult{Status: "fail", Findings: []string{"checkpoint_signature_malformed"}}, nil, nil
	}
	signed, err := parseCheckpoint(cose, trusted)
	// Read after the parse, which runs the trusted signers' code.
	stated := statedCheckpointOf(object)
	if err != nil {
		// Asked only after a refusal, so signed fields never come from
		// anything but the parse above.
		outcome := checkpoint.StatementOutcome(cose, trusted)
		if errors.Is(err, witness.ErrCheckpointUnprotectedHeader) {
			outcome = checkpoint.OutcomeMalformed
		}
		switch outcome {
		case checkpoint.OutcomeNoCoveringKey, outcomeLaterForm:
			// A missing member is wrong whether or not the statement could be
			// read, and so are two stated log_ids that are not the same
			// string. A Bundle with no certificate (an empty History) states
			// only one.
			var wrong []string
			certificate := b.certificate()
			if stated.logID.present && !certificate.empty {
				ours, oursOK := stated.logID.value.(string)
				theirs, theirsOK := certificate.logID.value.(string)
				if !oursOK || !theirsOK || ours != theirs {
					wrong = append(wrong, "checkpoint_field_mismatch:log_id")
				}
			}
			if known := laterFormIdentity(cose, trusted); known != nil {
				// The signed header of a later form names its log and key.
				sameLog, sameKey := sameString(known.logID), sameString(known.keyID)
				if len(wrong) == 0 && (stated.logID.present && !sameLog(stated.logID.value) ||
					certificate.logID.present && !sameLog(certificate.logID.value)) {
					wrong = append(wrong, "checkpoint_field_mismatch:log_id")
				}
				if stated.keyID.present && !sameKey(stated.keyID.value) {
					wrong = append(wrong, "checkpoint_field_mismatch:key_id")
				}
			}
			if wrong = append(wrong, missingCheckpointFields(stated)...); len(wrong) != 0 {
				return ClaimResult{Status: "fail", Findings: wrong}, nil, nil
			}
			if outcome == outcomeLaterForm {
				return ClaimResult{Status: "withheld", Findings: []string{findingLaterForm}}, nil, nil
			}
			return ClaimResult{Status: "withheld", Findings: []string{"checkpoint_unverified"}}, nil, nil
		case checkpoint.OutcomeMalformed:
			return ClaimResult{Status: "fail", Findings: []string{"checkpoint_signature_malformed"}}, nil, nil
		case checkpoint.OutcomeClaimsNotDeterministic:
			// The signature holds; only the claims' CBOR key order is wrong
			// (written by checkpointed-local-log (Rust) 0.2.0 and earlier).
			// The copies are still held to the claims CLL read from it, so a
			// changed or missing copy is named as such; only when they all
			// match is it the encoding, not damage, that is reported. It is
			// never a passing statement: no signed fields or COSE are returned.
			var wrong []string
			if detail := checkpoint.StatementOutcomeDetail(cose, trusted); detail.Claims != nil {
				claims := witness.SignedCheckpoint{
					LogID: detail.Claims.LogID, MMRSize: detail.Claims.MMRSize, Root: detail.Claims.Root,
					KeyID: detail.Claims.KeyID, Timestamp: detail.ClaimsIssuedAt,
					PrevSize: detail.Claims.PrevSize, PrevRoot: detail.Claims.PrevRoot,
				}
				wrong = checkpointCopyFindings(b, stated, claims)
			}
			if wrong = append(wrong, missingCheckpointFields(stated)...); len(wrong) != 0 {
				return ClaimResult{Status: "fail", Findings: wrong}, nil, nil
			}
			return ClaimResult{Status: "fail", Findings: []string{"checkpoint_claims_not_deterministic"}}, nil, nil
		}
		return ClaimResult{Status: "fail", Findings: []string{"checkpoint_signature_invalid"}}, nil, nil
	}
	findings := checkpointCopyFindings(b, stated, signed)
	findings = append(findings, missingCheckpointFields(stated)...)
	if len(findings) != 0 {
		return ClaimResult{Status: "fail", Findings: findings}, nil, nil
	}
	return ClaimResult{Status: "pass"}, &signed, cose
}

// checkpointCopyFindings names each stated copy that differs from the signed
// claims, and the certificate's log_id when it does.
func checkpointCopyFindings(b bundleObject, stated statedCheckpoint, signed witness.SignedCheckpoint) []string {
	fields := []struct {
		name string
		copy member
		same func(interface{}) bool
	}{
		{"log_id", stated.logID, sameString(signed.LogID)},
		{"mmr_size", stated.mmrSize, sameInteger(signed.MMRSize)},
		{"root", stated.root, sameString(signed.Root)},
		{"key_id", stated.keyID, sameString(signed.KeyID)},
		{"timestamp", stated.timestamp, sameString(signed.Timestamp)},
		{"prev_size", stated.prevSize, sameInteger(signed.PrevSize)},
		{"prev_root", stated.prevRoot, sameString(signed.PrevRoot)},
	}
	// The certificate's log_id is a second stated copy of the signed one
	// (bundle -01 §Completeness): either copy differing is one mismatch.
	certificateLogID := b.certificate().logID
	var findings []string
	for _, field := range fields {
		mismatch := field.copy.present && !field.same(field.copy.value)
		if field.name == "log_id" && certificateLogID.present && !field.same(certificateLogID.value) {
			mismatch = true
		}
		if mismatch {
			findings = append(findings, "checkpoint_field_mismatch:"+field.name)
		}
	}
	return findings
}

// missingCheckpointFields names the members a stated checkpoint must carry
// and does not.
func missingCheckpointFields(stated statedCheckpoint) []string {
	var findings []string
	for _, required := range []struct {
		name string
		copy member
	}{{"log_id", stated.logID}, {"mmr_size", stated.mmrSize}, {"root", stated.root}} {
		if !required.copy.present {
			findings = append(findings, "checkpoint_field_missing:"+required.name)
		}
	}
	return findings
}

func sameString(want string) func(interface{}) bool {
	return func(value interface{}) bool {
		text, isString := value.(string)
		return isString && text == want
	}
}

// sameInteger holds JSON types apart: only an integer equals the signed
// integer, never a boolean, a float or a string. A json.Number with a
// fraction or an exponent ("0.0", "0e0") is a float, and so is any Go float:
// encoding/json without UseNumber decodes every number, 0 and 0.0 alike, to
// float64, which cannot tell them apart, so such a copy never matches.
func sameInteger(want uint64) func(interface{}) bool {
	return func(value interface{}) bool {
		switch number := value.(type) { //nolint:antislop // tells an integer from the other kinds a stated copy can hold
		case json.Number:
			if canonical.IsFloat(number) {
				return false
			}
			parsed, ok := new(big.Int).SetString(number.String(), 10)
			return ok && parsed.Cmp(new(big.Int).SetUint64(want)) == 0
		case float32, float64:
			return false
		}
		parsed, ok := integer(value)
		return ok && parsed >= 0 && uint64(parsed) == want
	}
}

// A checkpoint that states a later form's content type, under a signature that
// holds, was not read: what rests on it is withheld with findingLaterForm,
// never verified and never failed for its form.
const findingLaterForm = "checkpoint_later_form"

// outcomeLaterForm is CLL's outcome for such a checkpoint, spelled out because
// a release without it has no constant. That release calls the same checkpoint
// malformed.
const outcomeLaterForm = checkpoint.Outcome("later-form")

// notRead reports an outcome that says nothing about the statement's claims:
// no key covers it, or this version does not know its form.
func notRead(outcome checkpoint.Outcome) bool {
	return outcome == checkpoint.OutcomeNoCoveringKey || outcome == outcomeLaterForm
}

// isLaterForm reports CLL's outcome later-form.
func isLaterForm(statement []byte, trusted []checkpoint.TrustedSigner) bool {
	return checkpoint.StatementOutcome(statement, trusted) == outcomeLaterForm
}

// checkpointIdentity is the log and the key a verified signature names.
type checkpointIdentity struct{ logID, keyID string }

// differs reports that both are known and not the same.
func (i *checkpointIdentity) differs(other *checkpointIdentity) bool {
	return i != nil && other != nil && *i != *other
}

// laterFormIdentity is the identity in the protected header of a checkpoint of
// a later form, which its signature covers; nil for any other statement. CLL
// has checked that a key given for that log verifies it.
func laterFormIdentity(statement []byte, trusted []checkpoint.TrustedSigner) *checkpointIdentity {
	if !isLaterForm(statement, trusted) {
		return nil
	}
	var message cose.Sign1Message
	if message.UnmarshalCBOR(statement) != nil {
		return nil
	}
	kid, kidOK := message.Headers.Protected[cose.HeaderLabelKeyID].([]byte)
	claims, claimsOK := message.Headers.Protected[cose.HeaderLabelCWTClaims].(map[interface{}]interface{})
	if !kidOK || !claimsOK {
		return nil
	}
	issuer, _ := claims[int64(cose.CWTClaimIssuer)].(string)
	subject, _ := claims[int64(cose.CWTClaimSubject)].(string)
	logID := issuer
	if subject != issuer {
		// How CLL names another log of the same issuer.
		logID += "\x1f" + subject
	}
	return &checkpointIdentity{logID: logID, keyID: hex.EncodeToString(kid)}
}

// statedLaterForm reports whether a stated checkpoint object's cose is of a
// later form.
func statedLaterForm(stated interface{}, trusted []checkpoint.TrustedSigner) bool {
	return laterFormOctets(stated, trusted) != nil
}

// laterFormOctets returns a stated checkpoint object's COSE octets when they
// are of a later form, else nil.
func laterFormOctets(stated interface{}, trusted []checkpoint.TrustedSigner) []byte {
	object, _ := stated.(map[string]interface{})
	encoded, ok := object["cose"].(string)
	if !ok || !b64url.MatchString(encoded) {
		return nil
	}
	statement, err := strictB64URL.DecodeString(encoded)
	if err != nil || !isLaterForm(statement, trusted) {
		return nil
	}
	return statement
}

// malformedReceipts names the entries of a checkpoint's witnesses that are no
// receipt at all, which needs nothing from the checkpoint. With no directory
// row no receipt is checked against the empty fields given here.
func malformedReceipts(receipts interface{}) []string {
	_, findings, _ := witness.VerifyReceipts(receipts, &witness.SignedCheckpoint{}, []byte{}, witness.Directory{})
	return slices.DeleteFunc(findings, func(finding string) bool {
		return !strings.HasPrefix(finding, "witness_receipt_malformed:")
	})
}

// labelLaterForm withholds a claim that rests on a checkpoint of a later form
// and labels it. A failed claim, and one that had no record to run on, is left
// as it is.
func labelLaterForm(claim *ClaimResult) {
	if claim.Status == "fail" || slices.Equal(claim.Findings, []string{"no_records"}) ||
		slices.Contains(claim.Findings, findingLaterForm) {
		return
	}
	*claim = unanchored(*claim)
	claim.Findings = append(claim.Findings, findingLaterForm)
}

// unanchored is a proof claim with no signed checkpoint behind it: a failure
// stays a failure; anything else is not shown.
func unanchored(claim ClaimResult) ClaimResult {
	if claim.Status == "fail" {
		return claim
	}
	findings := append([]string(nil), claim.Findings...)
	present := false
	for _, finding := range findings {
		present = present || finding == "checkpoint_unverified"
	}
	if !present {
		findings = append(findings, "checkpoint_unverified")
	}
	return ClaimResult{Status: "withheld", Findings: findings}
}

// selectedMembership checks each record's inclusion proof against rootHex
// and size, for a producer-selected Bundle. A non_record_leaves member makes
// the certificate invalid: with no range there is no interval for it to
// cover.
func selectedMembership(b bundleObject, rootHex, sizeValue, logID interface{}) ClaimResult {
	invalid := ClaimResult{Status: "fail", Findings: []string{"completeness_certificate_invalid"}}
	certificate := b.certificate()
	members, isObject := certificate.memberships.(map[string]interface{})
	rootText, rootOK := rootHex.(string)
	logText, logOK := logID.(string)
	size, sizeOK := integer(sizeValue)
	if !isObject || certificate.nonRecordLeaves.present || !logOK || !rootOK || certificate.rangeRoot != rootText ||
		certificate.logID.value != logText || !hex64RE.MatchString(rootText) || !sizeOK {
		return invalid
	}
	format, known := leafFormatOf(certificate.leaf)
	if !known {
		return ClaimResult{Status: "fail", Findings: []string{leafFormatInvalid}}
	}
	root, _ := hex.DecodeString(rootText)
	rawRecords, _ := b.raw["records"].([]interface{})
	var ids []string
	inBundle := map[string]bool{}
	for _, raw := range rawRecords {
		if record, isObject := raw.(map[string]interface{}); isObject {
			id, _ := record["capsule_id"].(string)
			ids = append(ids, id)
			inBundle[id] = true
		}
	}
	var findings []string
	seen := map[int64]bool{}
	for _, id := range ids {
		entry := membershipOf(members[id])
		if !entry.located {
			findings = append(findings, "membership_record_unbound:"+id)
			continue
		}
		seq, seqOK := integer(entry.seq)
		index, indexOK := integer(entry.leafIndex)
		if entry.logID != logText || !seqOK || !indexOK || seq < 1 || index != seq-1 || seen[seq] {
			findings = append(findings, "membership_coordinates_invalid:"+id)
			continue
		}
		seen[seq] = true
		proof, err := parseInclusionProof(entry.inclusionProof)
		if err != nil || size < 0 || proof.Size != uint64(size) || !mmr.VerifyHexInclusionWithLeafFormat(format, root, proof.Size, uint64(index), id, proof) {
			findings = append(findings, "membership_proof_invalid:"+id)
		}
	}
	unknown := make([]string, 0, len(members))
	for id := range members {
		if !inBundle[id] {
			unknown = append(unknown, id)
		}
	}
	sort.Strings(unknown)
	for _, id := range unknown {
		findings = append(findings, "membership_record_unknown:"+id)
	}
	if len(findings) != 0 {
		return ClaimResult{Status: "fail", Findings: findings}
	}
	return ClaimResult{Status: "pass"}
}

// membershipSeqs maps each Capsule ID of certificate.memberships to its
// entry's log_coordinates.seq.
func membershipSeqs(memberships interface{}) map[string]int64 {
	out := map[string]int64{}
	members, _ := memberships.(map[string]interface{})
	for id, raw := range members {
		if seq, ok := integer(membershipOf(raw).seq); ok {
			out[id] = seq
		}
	}
	return out
}

// RecordLoggedUnderCheckpoint returns the Bundle's signed checkpoint when the
// record capsuleID is carried, its identity holds (its capsule_id recomputes
// from its content) and its own membership entry proves it under that signed
// checkpoint: the entry names the checkpoint's log_id, has leaf_index = seq-1
// and the checkpoint's mmr_size, and its proof verifies against the signed
// root, not a stated one. It answers for this one record only: a failure
// elsewhere in the Bundle does not change it (bundle -03 "Joins", Member
// keys, for an unsigned root record).
func RecordLoggedUnderCheckpoint(bundle map[string]interface{}, capsuleID string) *witness.SignedCheckpoint { //nolint:antislop // exported signature; callers pass the Bundle as decoded
	return RecordLoggedUnderCheckpointWithKeys(bundle, capsuleID, nil)
}

// RecordLoggedUnderCheckpointWithKeys is RecordLoggedUnderCheckpoint under the
// signers the caller trusts (see Options.CheckpointKeys).
func RecordLoggedUnderCheckpointWithKeys(bundle map[string]interface{}, capsuleID string, trusted []checkpoint.TrustedSigner) *witness.SignedCheckpoint { //nolint:antislop // exported signature; callers pass the Bundle as decoded
	certificate, ok := bundle["completeness_certificate"].(map[string]interface{})
	if !ok {
		return nil
	}
	claim, signed, _ := VerifyCheckpointWithKeys(bundle, trusted)
	if claim.Status != "pass" || signed == nil {
		return nil
	}
	var record map[string]interface{}
	rawRecords, _ := bundle["records"].([]interface{})
	for _, raw := range rawRecords {
		if r, isObject := raw.(map[string]interface{}); isObject && r["capsule_id"] == capsuleID {
			record = r
			break
		}
	}
	if record == nil {
		return nil
	}
	identity := verify.Verify(record, nil, nil)
	if !identity.OK || identity.CapsuleID == nil || *identity.CapsuleID != capsuleID {
		return nil
	}
	// Read after the checkpoint, whose check runs the trusted signers' code.
	stated := certificateOf(certificate)
	members, _ := stated.memberships.(map[string]interface{})
	entry := membershipOf(members[capsuleID])
	if !entry.located {
		return nil
	}
	seq, seqOK := integer(entry.seq)
	leaf, leafOK := integer(entry.leafIndex)
	if entry.logID != signed.LogID || !seqOK || !leafOK || seq < 1 || leaf != seq-1 {
		return nil
	}
	root, err := hex.DecodeString(signed.Root)
	if err != nil || !hex64RE.MatchString(signed.Root) {
		return nil
	}
	format, known := leafFormatOf(stated.leaf)
	proof, err := parseInclusionProof(entry.inclusionProof)
	if !known || err != nil || proof.Size != signed.MMRSize || proof.LeafIndex != uint64(leaf) || !mmr.VerifyHexInclusionWithLeafFormat(format, root, signed.MMRSize, uint64(leaf), capsuleID, proof) {
		return nil
	}
	return signed
}
