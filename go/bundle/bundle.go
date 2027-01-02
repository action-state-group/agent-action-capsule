// SPDX-License-Identifier: BSD-3-Clause
// Package bundle implements the AAC Evidence Bundle v2 codec and verifier.
package bundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/disclosure"
	"github.com/action-state-group/agent-action-capsule/go/registries"
	"github.com/action-state-group/agent-action-capsule/go/verify"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
)

var (
	hex64RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	b64url  = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)
)

// ClaimResult reports one independent completeness claim.
type ClaimResult struct {
	Status   string
	Findings []string
}

// DisclosureResult reports one Bundle-level disclosure overlay member.
type DisclosureResult struct {
	CapsuleID string
	Member    string
	Status    string
}

// ExtensionResult reports an integrity-covered extension whose semantics were
// deliberately not interpreted by the neutral core.
// For composed/v1, which this verifier implements, Status is the block's own
// result ("pass", "withheld" or "fail") and Composed carries the details.
type ExtensionResult struct {
	Kind             string
	Status           string
	IntegrityCovered bool
	Composed         *ComposedResult
}

// CountersignatureResult makes the reserved countersignature slot explicit:
// this neutral verifier does not yet verify countersignatures.
type CountersignatureResult struct {
	Value  interface{}
	Status string
}

// ProducerSelfReport preserves the producer's verification member without
// treating it as independently verified evidence.
type ProducerSelfReport struct {
	Value  interface{}
	Status string
}

// VerificationResult is the structured result of VerifyBundle.
type VerificationResult struct {
	BundleDigest        *string
	GraphClosure        ClaimResult
	IntervalCoverage    ClaimResult
	PerRecordMembership ClaimResult
	Disclosures         []DisclosureResult
	Extensions          []ExtensionResult
	Countersignatures   []CountersignatureResult
	Verification        *ProducerSelfReport
	CapsuleResults      map[string]verify.VerificationResult
	// CategoryCoverage is the category_coverage member's five properties in
	// report order, or nil when the Bundle carries no such member.
	CategoryCoverage []CategoryProperty
	// History is set only for a well-formed empty-history Bundle (draft -02,
	// "Empty-History Bundles"): the member shows no history.
	History *HistoryResult
	// StrictFailures names the checks that make a page refuse the Bundle:
	// each failed claim by its VerifyStrict name, "witnesses",
	// "parent_witness" and "category_coverage". Only VerifyStrict and
	// VerifyBundleForPage* set it; Verified and Drawable are false while it
	// names anything. It is empty unless the strict verdict is INVALID, and
	// empty too for the one INVALID a page still shows: nothing failed but
	// per-record membership, only for records that claim no log position
	// (not yet checkpointed), under a checkpoint that was authenticated or
	// carries no signature.
	StrictFailures []string
	// historyCheckpointFails is set for an empty history whose checkpoint
	// does not verify: no other member of the plain result says so, and
	// Drawable is false for it.
	historyCheckpointFails bool
}

// HistoryResult reports an empty-history Bundle. State is "none". Since is
// the timestamp of the Bundle's signed checkpoint when checkpoint.cose
// verifies, and nil otherwise (a stream never started has no checkpoint).
type HistoryResult struct {
	State string
	Since *string
}

// EncodeFragment returns unpadded RFC 4648 base64url over UTF-8 JCS bytes.
func EncodeFragment(value interface{}) (string, error) {
	encoded, err := canonical.JCS(value)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(encoded), nil
}

// strictB64URL rejects non-zero trailing bits, so each byte string has exactly
// one unpadded base64url spelling, as the Rust verifier's decoder requires.
var strictB64URL = base64.RawURLEncoding.Strict()

// DecodeFragment decodes an unpadded Evidence Bundle URL fragment. It only
// decodes transport; VerifyBundle applies the Bundle semantic checks.
func DecodeFragment(fragment string) (interface{}, error) { //nolint:antislop // exported signature; the fragment holds any JSON value, which VerifyBundle then checks
	if !b64url.MatchString(fragment) {
		return nil, fmt.Errorf("fragment must be unpadded base64url")
	}
	raw, err := strictB64URL.DecodeString(fragment)
	if err != nil {
		return nil, fmt.Errorf("fragment is not UTF-8 JSON: %w", err)
	}
	value, err := decodeJSONText(raw)
	if err != nil {
		return nil, fmt.Errorf("fragment is not UTF-8 JSON: %w", err)
	}
	return value, nil
}

// Decode reads one Evidence Bundle from its JSON text: one JSON object, with
// numbers kept as json.Number (VerifyBundle, BundleDigest and the JCS
// canonicalizer refuse float64), refusing invalid UTF-8, unpaired surrogate
// escapes and trailing data, as DecodeFragment does. It checks transport
// only; VerifyBundle applies the Bundle checks. It does not bound input
// size: callers reading untrusted input should limit it.
func Decode(raw []byte) (map[string]interface{}, error) { //nolint:antislop // exported signature; the Bundle as decoded, unknown members included
	value, err := decodeJSONText(raw)
	if err != nil {
		return nil, fmt.Errorf("bundle is not one JSON text: %w", err)
	}
	bundle, ok := value.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("bundle must be a JSON object")
	}
	return bundle, nil
}

// decodeJSONText decodes one JSON text with integers kept as json.Number,
// refusing invalid UTF-8, unpaired surrogate escapes, trailing data and
// nesting deeper than canonical.MaxNestingDepth.
func decodeJSONText(raw []byte) (interface{}, error) { //nolint:antislop // any JSON value, as encoding/json decodes it
	if err := canonical.CheckJSONText(raw); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value interface{}
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("trailing data after the JSON value")
	}
	// encoding/json reads 10000 levels; every implementation stops at
	// canonical.MaxNestingDepth (vectors/json-nesting/).
	if canonical.TooDeep(value) {
		return nil, fmt.Errorf("nested more than %d levels deep", canonical.MaxNestingDepth)
	}
	return value, nil
}

// BundleDigest returns SHA-256(JCS(bundle without countersignatures)).
func BundleDigest(value interface{}) (string, error) {
	bundle, ok := value.(map[string]interface{})
	if !ok {
		return "", fmt.Errorf("bundle must be a JSON object")
	}
	canonicalBundle := make(map[string]interface{}, len(bundle))
	for key, member := range bundle {
		if key != "countersignatures" {
			canonicalBundle[key] = member
		}
	}
	data, err := canonical.JCS(canonicalBundle)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyBundle checks the Bundle's independent claims using only its supplied
// evidence. Unknown extension blocks remain integrity-covered and uninterpreted.
func VerifyBundle(value interface{}) VerificationResult {
	return VerifyBundleWithOptions(value, Options{})
}

// VerifyBundleWithOptions is VerifyBundle with deployment options, such as a
// refusal signature profile for composed/v1 refusal members.
func VerifyBundleWithOptions(value interface{}, opts Options) VerificationResult {
	invalid := ClaimResult{Status: "fail", Findings: []string{"bundle_malformed"}}
	bundle, ok := value.(map[string]interface{})
	// A Bundle nested more than canonical.MaxNestingDepth levels deep is
	// malformed, as in Python, TypeScript and Rust (vectors/json-nesting/).
	if !ok || canonical.TooDeep(bundle) {
		return VerificationResult{GraphClosure: invalid, IntervalCoverage: invalid, PerRecordMembership: invalid}
	}

	result := VerificationResult{CapsuleResults: make(map[string]verify.VerificationResult)}
	if digest, err := BundleDigest(bundle); err == nil {
		result.BundleDigest = &digest
	}
	records, order, recordFindings := records(bundle["records"], result.CapsuleResults)
	if EmptyHistory(bundle) {
		result.GraphClosure = emptyHistoryForm(bundleObject{bundle})
		noRecords := ClaimResult{Status: "withheld", Findings: []string{"no_records"}}
		result.IntervalCoverage, result.PerRecordMembership = noRecords, noRecords
		if result.GraphClosure.Status == "pass" {
			result.History = &HistoryResult{State: "none"}
			claim, signed, _ := VerifyCheckpointWithKeys(bundle, opts.CheckpointKeys)
			if claim.Status == "pass" {
				since := signed.Timestamp
				result.History.Since = &since
			}
			result.historyCheckpointFails = claim.Status == "fail"
		}
	} else {
		result.GraphClosure = graph(bundleObject{bundle}, records, recordFindings)
		result.IntervalCoverage, result.PerRecordMembership = completeness(bundleObject{bundle}, records, order, opts.CheckpointKeys)
	}
	if raw, present := bundle["disclosures"]; present {
		result.Disclosures = disclosures(raw, records)
	} else {
		result.Disclosures = disclosures(map[string]interface{}{}, records)
	}
	result.Extensions = extensions(bundle["extensions"], opts)
	result.CategoryCoverage = CheckCategoryCoverage(bundle, opts.CategorySets, opts.CategoryRequest, opts.RecordCategories)
	if signatures, ok := bundle["countersignatures"].([]interface{}); ok {
		result.Countersignatures = make([]CountersignatureResult, len(signatures))
		for i, signature := range signatures {
			result.Countersignatures[i] = CountersignatureResult{Value: signature, Status: "unverified"}
		}
	}
	if report, ok := bundle["verification"]; ok {
		result.Verification = &ProducerSelfReport{Value: report, Status: "producer_self_report"}
	}
	if statedEarlierForm(bundle["checkpoint"], opts.CheckpointKeys) {
		labelEarlierForm(&result.IntervalCoverage)
		labelEarlierForm(&result.PerRecordMembership)
	}
	if statedLaterForm(bundle["checkpoint"], opts.CheckpointKeys) {
		labelLaterForm(&result.IntervalCoverage)
		labelLaterForm(&result.PerRecordMembership)
	}
	return result
}

// EmptyHistory reports whether bundle has the shape of an empty-history
// Bundle: an empty records array and no root member. Whether it is well
// formed is emptyHistoryForm's question.
func EmptyHistory(bundle map[string]interface{}) bool { //nolint:antislop // exported signature; callers pass the Bundle as decoded
	list, ok := bundle["records"].([]interface{})
	_, rooted := bundle["root"]
	return ok && len(list) == 0 && !rooted
}

// emptyHistoryForm is graph closure for an empty-history Bundle: nothing to
// close, so it passes when the Bundle is well formed. records_mode is
// complete, payloads_mode none, no certificate, disclosures or disclosure
// record is carried, and a checkpoint, when present, is an object that does
// not state its cose as null.
func emptyHistoryForm(b bundleObject) ClaimResult {
	var findings []string
	if !b.isV2() {
		findings = append(findings, "bundle_version_or_kind_invalid")
	}
	complete := b.completeness()
	missing, listed := complete.missing.value.([]interface{})
	if !complete.object || complete.recordsMode != "complete" || complete.payloadsMode != "none" ||
		(complete.missing.present && (!listed || len(missing) != 0)) {
		findings = append(findings, "empty_history_completeness_invalid")
	}
	for _, name := range []string{"completeness_certificate", "disclosures", "disclosure_record"} {
		if _, present := b.raw[name]; present {
			findings = append(findings, "empty_history_carries:"+name)
		}
	}
	// A stated null is not an absent signature: with no record and no
	// certificate, nothing else would read the checkpoint as wrong.
	// A present checkpoint that is not an object (draft-mih-zhang-agent-
	// disclosure-bundle-03 s3.1, s6.4) is malformed, not an absent one.
	stated, isObject := b.raw["checkpoint"].(map[string]interface{})
	_, checkpointPresent := b.raw["checkpoint"]
	if cose, present := stated["cose"]; (checkpointPresent && !isObject) || (present && cose == nil) {
		findings = append(findings, "checkpoint_authentication_invalid")
	}
	if len(findings) != 0 {
		return ClaimResult{Status: "fail", Findings: findings}
	}
	return ClaimResult{Status: "pass"}
}

// records returns the accepted records by id, their ids in the order the
// array lists the accepted instances (a rejected copy listed earlier does not
// move its id up), and what is wrong with the others.
func records(raw interface{}, results map[string]verify.VerificationResult) (map[string]map[string]interface{}, []string, []string) {
	records := make(map[string]map[string]interface{})
	list, ok := raw.([]interface{})
	if !ok {
		return records, nil, []string{"records_malformed"}
	}
	var order, findings []string
	for index, rawRecord := range list {
		record, ok := rawRecord.(map[string]interface{})
		if !ok {
			findings = append(findings, fmt.Sprintf("record_malformed:%d", index))
			continue
		}
		id, ok := record["capsule_id"].(string)
		if !ok || !hex64RE.MatchString(id) {
			findings = append(findings, fmt.Sprintf("record_identity_invalid:%d", index))
			continue
		}
		if _, duplicate := records[id]; duplicate {
			findings = append(findings, "record_duplicate:"+id)
			continue
		}
		verification := verify.Verify(record, nil, nil)
		results[id] = verification
		if !verification.OK || verification.CapsuleID == nil || *verification.CapsuleID != id {
			findings = append(findings, "record_identity_invalid:"+id)
			continue
		}
		records[id] = record
		order = append(order, id)
	}
	return records, order, findings
}

func graph(b bundleObject, records map[string]map[string]interface{}, recordFindings []string) ClaimResult {
	findings := append([]string(nil), recordFindings...)
	if !b.isV2() {
		findings = append(findings, "bundle_version_or_kind_invalid")
	}
	root, ok := b.raw["root"].(string)
	if !ok || records[root] == nil {
		return ClaimResult{Status: "fail", Findings: append(findings, "root_not_supplied_with_matching_identity")}
	}
	complete := b.completeness()
	if !complete.object {
		return ClaimResult{Status: "fail", Findings: append(findings, "completeness_malformed")}
	}
	depthValue := complete.closureDepth.value
	if !complete.closureDepth.present {
		depthValue = 2
	}
	depth, ok := integer(depthValue)
	if !ok || depth < 0 {
		return ClaimResult{Status: "fail", Findings: append(findings, "closure_depth_invalid")}
	}
	missingValue := complete.missing.value
	if !complete.missing.present {
		missingValue = []interface{}{}
	}
	missingList, ok := missingValue.([]interface{})
	if !ok {
		return ClaimResult{Status: "fail", Findings: append(findings, "missing_malformed")}
	}
	missing := make(map[string]bool, len(missingList))
	for _, item := range missingList {
		id, valid := item.(string)
		if !valid || !hex64RE.MatchString(id) {
			return ClaimResult{Status: "fail", Findings: append(findings, "missing_malformed")}
		}
		if missing[id] {
			findings = append(findings, "missing_duplicate")
		}
		missing[id] = true
	}
	expectedMode := "complete"
	if len(missing) != 0 {
		expectedMode = "declared_incomplete"
	}
	if complete.recordsMode != expectedMode {
		findings = append(findings, "records_mode_mismatch")
	}
	// Breadth-first, each target once: a record first reached at its shortest
	// distance already carries the most remaining depth, so revisiting it adds
	// nothing, and the walk stops when no new record is reached. Both bound the
	// work by the records supplied rather than by the declared depth.
	frontier := []string{root}
	visited := map[string]bool{root: true}
	dangling := map[string]bool{}
	for i := int64(0); i < depth && len(frontier) != 0; i++ {
		var next []string
		for _, sourceID := range frontier {
			for _, target := range citationTargets(records[sourceID]) {
				switch {
				case records[target] != nil:
					if !visited[target] {
						visited[target] = true
						next = append(next, target)
					}
				case !missing[target] && !dangling[target]:
					dangling[target] = true
					findings = append(findings, "citation_dangling:"+target)
				}
			}
		}
		frontier = next
	}
	if len(findings) != 0 {
		return ClaimResult{Status: "fail", Findings: findings}
	}
	if len(missing) != 0 {
		return ClaimResult{Status: "withheld", Findings: []string{"declared_incomplete"}}
	}
	return ClaimResult{Status: "pass"}
}

func citationTargets(record map[string]interface{}) []string { //nolint:antislop // a Capsule as decoded, whose members vary by record type; only its two citation members are read
	var targets []string
	if chain, ok := record["chain"].(map[string]interface{}); ok {
		if parent, ok := chain["parent_capsule_id"].(string); ok {
			targets = append(targets, parent)
		}
	}
	if references, ok := record["references"].([]interface{}); ok {
		for _, raw := range references {
			if reference, ok := raw.(map[string]interface{}); ok && reference["type"] == "agent-action-capsule" && reference["digest_alg"] == "SHA-256" {
				if digest, ok := reference["digest"].(string); ok {
					targets = append(targets, digest)
				}
			}
		}
	}
	return targets
}

func completeness(b bundleObject, records map[string]map[string]interface{}, order []string, trusted []checkpoint.TrustedSigner) (ClaimResult, ClaimResult) {
	certificate, stated := b.certificate(), b.checkpoint()
	if !certificate.object || !stated.object {
		absent := ClaimResult{Status: "withheld", Findings: []string{"completeness_evidence_absent"}}
		return absent, absent
	}
	if selection := b.completeness().selection; selection.present {
		if selection.value == SelectionProducerSelected {
			return plainSelected(b, stated, trusted)
		}
		// A certificate mode this verifier does not implement: not shown, and
		// never a failure (Bundle -02).
		unsupported := ClaimResult{Status: "withheld", Findings: []string{CertificateModeUnsupported}}
		return unsupported, unsupported
	}
	root, logID, first, last, rangeProof, ok := certificateData(certificate, stated)
	if !ok {
		failure := ClaimResult{Status: "fail", Findings: []string{"completeness_certificate_invalid"}}
		return failure, failure
	}
	format, known := leafFormatOf(certificate.leaf)
	if !known {
		failure := ClaimResult{Status: "fail", Findings: []string{leafFormatInvalid}}
		return failure, failure
	}
	if !verifyRange(format, root, first, last, certificate.bodyDigests, rangeProof) {
		failure := ClaimResult{Status: "fail", Findings: []string{"range_proof_invalid"}}
		return failure, failure
	}
	authentication := authenticateCheckpoint(stated.cose, logID, root, rangeProof.Size, trusted)
	if authentication == "invalid" {
		failure := ClaimResult{Status: "fail", Findings: []string{"checkpoint_authentication_invalid"}}
		return failure, failure
	}
	findings, failed := verifyMemberships(format, root, logID, first, last, b.certificate(), order, records, b.completeness())
	interval := checkpointClaim(authentication)
	switch {
	case failed:
		return interval, ClaimResult{Status: "fail", Findings: findings}
	case len(findings) != 0:
		return interval, ClaimResult{Status: "withheld", Findings: append(findings, interval.Findings...)}
	}
	return interval, checkpointClaim(authentication)
}

// checkpointClaim is what a proof that holds says, by whether its checkpoint
// was checked. One that was not, signed or not, shows nothing, so a caller
// that reads only the status does not take it as passed.
func checkpointClaim(authentication string) ClaimResult {
	if authentication == "verified" {
		return ClaimResult{Status: "pass"}
	}
	return ClaimResult{Status: "withheld", Findings: []string{"checkpoint_unverified"}}
}

// plainSelected reads a producer-selected Bundle without strict mode: no
// interval to check; each record's own proof against the stated checkpoint,
// reported as a range Bundle's is when the checkpoint is unchecked. Interval
// coverage also carries checkpoint_unverified unless the checkpoint was
// authenticated, whatever the proofs give, as in strict mode.
func plainSelected(b bundleObject, stated statedCheckpoint, trusted []checkpoint.TrustedSigner) (ClaimResult, ClaimResult) {
	interval := ClaimResult{Status: "withheld", Findings: []string{"selection_not_checkable"}}
	membership := selectedMembership(b, stated.root.value, stated.mmrSize.value, stated.logID.value)
	authentication := selectedAuthentication(stated, trusted)
	if authentication != "verified" {
		interval.Findings = append(interval.Findings, "checkpoint_unverified")
	}
	if membership.Status != "pass" {
		return interval, membership
	}
	if authentication == "invalid" {
		return interval, ClaimResult{Status: "fail", Findings: []string{"checkpoint_authentication_invalid"}}
	}
	return interval, checkpointClaim(authentication)
}

// selectedAuthentication authenticates the stated checkpoint of a
// producer-selected Bundle; one stating no usable root, log_id or mmr_size
// cannot be what its signature covers.
func selectedAuthentication(stated statedCheckpoint, trusted []checkpoint.TrustedSigner) string {
	if !stated.cose.present {
		return "unchecked"
	}
	encoded, _ := stated.root.value.(string)
	root, err := hex.DecodeString(encoded)
	logID, isString := stated.logID.value.(string)
	size, isInteger := integer(stated.mmrSize.value)
	if err != nil || len(root) != 32 || !isString || !isInteger || size < 0 {
		return "invalid"
	}
	return authenticateCheckpoint(stated.cose, logID, root, uint64(size), trusted)
}

func authenticateCheckpoint(signature member, logID string, root []byte, size uint64, trusted []checkpoint.TrustedSigner) string {
	if !signature.present {
		return "unchecked"
	}
	encoded, ok := signature.value.(string)
	if !ok || !b64url.MatchString(encoded) {
		return "invalid"
	}
	cose, err := strictB64URL.DecodeString(encoded)
	if err != nil {
		return "invalid"
	}
	record, err := checkpoint.ParseRecord(cose)
	if err != nil || verifyRecord(record, trusted) != nil {
		// A checkpoint no key covers, or of a later form, was not checked; the
		// signed header of the second still names its log.
		if known := laterFormIdentity(cose, trusted); known != nil && known.logID != logID {
			return "invalid"
		}
		if notRead(checkpoint.StatementOutcome(cose, trusted)) {
			return "unchecked"
		}
		return "invalid"
	}
	payload := record.Payload()
	if payload.LogID != logID || payload.MMRSize != size || payload.Root != hex.EncodeToString(root) {
		return "invalid"
	}
	return "verified"
}

func certificateData(certificate certificateMembers, stated statedCheckpoint) ([]byte, string, int64, int64, rangeProof, bool) {
	logID, logOK := certificate.logID.value.(string)
	rootHex, rootOK := certificate.rangeRoot.(string)
	first, firstOK := integer(certificate.firstSeq)
	last, lastOK := integer(certificate.lastSeq)
	if !logOK || !rootOK || !firstOK || !lastOK || first < 1 || last < first || !hex64RE.MatchString(rootHex) || stated.root.value != rootHex {
		return nil, "", 0, 0, rangeProof{}, false
	}
	root, err := hex.DecodeString(rootHex)
	proof, errProof := parseRangeProof(certificate.rangeProof)
	checkpointSize, checkpointSizeOK := integer(stated.mmrSize.value)
	if err != nil || errProof != nil || len(root) != sha256.Size || !checkpointSizeOK || checkpointSize < 0 || uint64(checkpointSize) != proof.Size {
		return nil, "", 0, 0, rangeProof{}, false
	}
	return root, logID, first, last, proof, true
}

type rangeProof struct {
	FromSeq, ToSeq int64
	Size           uint64
	Proof          mmr.RangeProof
}

// verifyRange checks CLL #13 per-record range membership: every leaf in
// [first, last] participates (via the ordered body_digests plus the flat
// witness), so an altered/deleted/replaced interior leaf is caught here, not
// only at the two endpoints.
func verifyRange(format mmr.LeafFormat, root []byte, first, last int64, bodyDigests interface{}, proof rangeProof) bool {
	if proof.FromSeq != first || proof.ToSeq != last ||
		proof.Proof.FromIndex != uint64(first-1) || proof.Proof.ToIndex != uint64(last-1) {
		return false
	}
	// The interval must end at the checkpointed tip: leaf_count(size) == last.
	// CLL's index-level verify_range enforces this (the Python bundle verifier
	// uses it); the core verify_range does not, so bind it here — otherwise a
	// sub-tip range would let records after `last` be silently omitted.
	if leaves, okLeaves := mmr.LeafCount(proof.Size); !okLeaves || leaves != uint64(last) {
		return false
	}
	raw, ok := bodyDigests.([]interface{})
	if !ok || int64(len(raw)) != last-first+1 {
		return false
	}
	digests, err := hashes(bodyDigests)
	if err != nil {
		return false
	}
	return mmr.VerifyRangeWithLeafFormat(format, root, proof.Size, proof.Proof.FromIndex, proof.Proof.ToIndex, digests, proof.Proof)
}

// verifyMemberships checks per-record membership over [first, last]. It
// returns every finding in report order and whether any of them fails the
// claim; the others are non_record_leaf_type_unsupported, which withhold it.
// Every seq of the interval is a record's membership, a non-record leaf, or
// membership_record_missing.
//
// Memberships are read in the order of the records array (order), so of two
// that state one seq the later record's is the duplicate; entries naming no
// supplied record follow, sorted by id. Unbound records are listed in records
// array order too.
func verifyMemberships(format mmr.LeafFormat, root []byte, logID string, first, last int64, certificate certificateMembers, order []string, records map[string]map[string]interface{}, complete completenessMembers) ([]string, bool) {
	members, ok := certificate.memberships.(map[string]interface{})
	if !ok {
		return []string{"memberships_absent"}, true
	}
	bySeq := make(map[int64]string)
	boundRecords := make(map[string]bool)
	var findings []string
	ids := make([]string, 0, len(members))
	for _, id := range order {
		if _, present := members[id]; present {
			ids = append(ids, id)
		}
	}
	var unknown []string
	for id := range members {
		if records[id] == nil {
			unknown = append(unknown, id)
		}
	}
	sort.Strings(unknown)
	for _, id := range append(ids, unknown...) {
		entry := membershipOf(members[id])
		if records[id] == nil || !entry.object {
			findings = append(findings, "membership_record_unknown:"+id)
			continue
		}
		if !entry.located {
			findings = append(findings, "membership_coordinates_missing:"+id)
			continue
		}
		seq, seqOK := integer(entry.seq)
		leaf, leafOK := integer(entry.leafIndex)
		if entry.logID != logID || !seqOK || !leafOK || seq < first || seq > last || leaf != seq-1 {
			findings = append(findings, "membership_coordinates_invalid:"+id)
			continue
		}
		if _, duplicate := bySeq[seq]; duplicate {
			findings = append(findings, fmt.Sprintf("membership_seq_duplicate:%d", seq))
			continue
		}
		bySeq[seq] = id
		boundRecords[id] = true
		proof, err := parseInclusionProof(entry.inclusionProof)
		if err != nil || !mmr.VerifyHexInclusionWithLeafFormat(format, root, proof.Size, uint64(leaf), id, proof) {
			findings = append(findings, "membership_proof_invalid:"+id)
		}
	}
	leafSeqs := map[int64]bool{}
	unsupported := 0
	if certificate.nonRecordLeaves.present {
		// Every seq a memberships entry states, whatever else is wrong with the
		// entry: a non-record leaf may not claim one.
		stated := map[int64]bool{}
		for _, seq := range membershipSeqs(certificate.memberships) {
			stated[seq] = true
		}
		var leafFindings []string
		leafFindings, leafSeqs = nonRecordLeaves(certificate.nonRecordLeaves.value, first, last, certificate.bodyDigests, stated)
		findings = append(findings, leafFindings...)
		for _, finding := range leafFindings {
			if strings.HasPrefix(finding, unsupportedLeaf) {
				unsupported++
			}
		}
	}
	for seq := first; seq <= last; seq++ {
		if _, ok := bySeq[seq]; !ok && !leafSeqs[seq] {
			findings = append(findings, fmt.Sprintf("membership_record_missing:%d", seq))
		}
	}
	declaredMissing := make(map[string]bool)
	if missing, ok := complete.missing.value.([]interface{}); ok {
		for _, value := range missing {
			if id, ok := value.(string); ok {
				declaredMissing[id] = true
			}
		}
	}
	for _, id := range order {
		if !boundRecords[id] && !declaredMissing[id] {
			findings = append(findings, "membership_record_unbound:"+id)
		}
	}
	return findings, len(findings) > unsupported
}

const unsupportedLeaf = "non_record_leaf_type_unsupported:"

// nonRecordLeaves checks completeness_certificate.non_record_leaves (Bundle
// -02). It returns the findings in element order and the seqs the member
// accounts for. Every finding fails the claim except
// non_record_leaf_type_unsupported:<seq>. An element whose seq is valid
// accounts for that seq whatever else it fails, so the seq is never also
// reported missing. bodyDigests has already been checked by the range proof.
func nonRecordLeaves(raw interface{}, first, last int64, bodyDigests interface{}, recordSeqs map[int64]bool) ([]string, map[int64]bool) {
	accounted := map[int64]bool{}
	elements, ok := raw.([]interface{})
	if !ok {
		return []string{"non_record_leaves_malformed"}, accounted
	}
	digests, _ := bodyDigests.([]interface{})
	var findings []string
	for index, rawElement := range elements {
		element, ok := rawElement.(map[string]interface{})
		if !ok {
			findings = append(findings, fmt.Sprintf("non_record_leaf_element_invalid:%d", index))
			continue
		}
		seq, ok := integer(element["seq"])
		if !ok || seq < first || seq > last || recordSeqs[seq] || accounted[seq] {
			findings = append(findings, fmt.Sprintf("non_record_leaf_seq_invalid:%d", index))
			continue
		}
		accounted[seq] = true
		content, _ := element["content"].(map[string]interface{})
		recordType, ok := content["record_type"].(string)
		switch {
		case !ok:
			// Includes an element that carries a digest in place of content.
			findings = append(findings, fmt.Sprintf("non_record_leaf_malformed:%d", seq))
		case recordType != paddingType:
			findings = append(findings, fmt.Sprintf("%s%d", unsupportedLeaf, seq))
		case !paddingShaped(content):
			findings = append(findings, fmt.Sprintf("non_record_leaf_malformed:%d", seq))
		default:
			if leaf, err := paddingLeaf(content); err != nil || leaf != content["capsule_id"] || leaf != digests[seq-first] {
				findings = append(findings, fmt.Sprintf("non_record_leaf_mismatch:%d", seq))
			}
		}
	}
	return findings, accounted
}

// paddingType is the one non-record leaf type a range can carry (Bundle -02,
// Evidence Layer padding).
const paddingType = "padding"

// paddingShaped reports whether content has exactly the four padding
// members, in their closed shape.
func paddingShaped(content map[string]interface{}) bool { //nolint:antislop // the closed-shape check counts every member the content carries
	if len(content) != 4 {
		return false
	}
	for _, name := range []string{"capsule_id", "record_type", "epistemic_type", "store_nonce"} {
		if _, present := content[name]; !present {
			return false
		}
	}
	nonce, nonceOK := content["store_nonce"].(string)
	id, idOK := content["capsule_id"].(string)
	return content["epistemic_type"] == "producer_claim" && nonceOK && hex64RE.MatchString(nonce) && idOK && hex64RE.MatchString(id)
}

// paddingLeaf recomputes a padding record's leaf: JSON-DIGEST of its content
// without capsule_id.
func paddingLeaf(content map[string]interface{}) (string, error) { //nolint:antislop // the leaf preimage: every member of the content but capsule_id is hashed as carried
	preimage := make(map[string]interface{}, len(content))
	for name, value := range content {
		if name != "capsule_id" {
			preimage[name] = value
		}
	}
	return canonical.JSONDigest(preimage)
}

func parseRangeProof(raw interface{}) (rangeProof, error) {
	m, ok := raw.(map[string]interface{})
	if !ok {
		return rangeProof{}, fmt.Errorf("range proof must be an object")
	}
	fromSeq, fromOK := integer(m["from_seq"])
	toSeq, toOK := integer(m["to_seq"])
	size, sizeOK := integer(m["size"])
	fromIndex, fiOK := integer(m["from_index"])
	toIndex, tiOK := integer(m["to_index"])
	witness, werr := hashes(m["witness"])
	if !fromOK || !toOK || !sizeOK || !fiOK || !tiOK || fromSeq < 1 || toSeq < fromSeq ||
		size < 0 || fromIndex < 0 || toIndex < fromIndex || werr != nil {
		return rangeProof{}, fmt.Errorf("invalid range proof")
	}
	// The cert carries the index-shaped range proof (no v/kind); construct the
	// core mmr.RangeProof (v=1, kind="range") the verifier consumes.
	return rangeProof{
		FromSeq: fromSeq, ToSeq: toSeq, Size: uint64(size),
		Proof: mmr.RangeProof{V: 1, Kind: "range", Size: uint64(size), FromIndex: uint64(fromIndex), ToIndex: uint64(toIndex), Witness: witness},
	}, nil
}

func parseInclusionProof(raw interface{}) (mmr.InclusionProof, error) {
	m, ok := raw.(map[string]interface{})
	if !ok {
		return mmr.InclusionProof{}, fmt.Errorf("inclusion proof must be an object")
	}
	v, vok := integer(m["v"])
	size, sok := integer(m["size"])
	index, iok := integer(m["leaf_index"])
	kind, kok := m["kind"].(string)
	witness, werr := hashes(m["witness"])
	left, lerr := hashes(m["peaks_left"])
	right, rerr := hashes(m["peaks_right"])
	if !vok || !sok || !iok || !kok || v != 1 || kind != "inclusion" || size < 0 || index < 0 || werr != nil || lerr != nil || rerr != nil {
		return mmr.InclusionProof{}, fmt.Errorf("invalid inclusion proof")
	}
	return mmr.InclusionProof{V: uint64(v), Kind: kind, Size: uint64(size), LeafIndex: uint64(index), Witness: witness, PeaksLeft: left, PeaksRight: right}, nil
}

func hashes(raw interface{}) ([][]byte, error) {
	list, ok := raw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("hash list must be an array")
	}
	result := make([][]byte, len(list))
	for i, rawHash := range list {
		encoded, ok := rawHash.(string)
		if !ok {
			return nil, fmt.Errorf("hash must be a string")
		}
		// Require canonical lowercase hex (the drafts define every digest field
		// as lowercase-hex): hex.DecodeString is case-insensitive, so without
		// this an uppercase digest would decode here and verify, while the TS
		// verifier's lowercase gate rejects it — a cross-language verdict split.
		if !hex64RE.MatchString(encoded) {
			return nil, fmt.Errorf("invalid hash")
		}
		decoded, err := hex.DecodeString(encoded)
		if err != nil || len(decoded) != sha256.Size {
			return nil, fmt.Errorf("invalid hash")
		}
		result[i] = decoded
	}
	return result, nil
}

// eligibleMembers is registries.DisclosureEligibleFields' names, sorted.
var eligibleMembers = func() []string {
	names := make([]string, 0, len(registries.DisclosureEligibleFields))
	for name := range registries.DisclosureEligibleFields {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}()

func disclosures(raw interface{}, records map[string]map[string]interface{}) []DisclosureResult {
	overlay, ok := raw.(map[string]interface{})
	if !ok {
		return []DisclosureResult{{Status: disclosure.Mismatch}}
	}
	var result []DisclosureResult
	ids := sortedRecordIDs(records)
	for _, id := range ids {
		rawSupplied, present := overlay[id]
		supplied, suppliedOK := rawSupplied.(map[string]interface{})
		if present && !suppliedOK {
			continue
		}
		if !present {
			supplied = map[string]interface{}{}
		}
		// Sorted, not map order, so withheld findings come out in the same order
		// on every run and in every language.
		for _, member := range eligibleMembers {
			if _, exists := supplied[member]; !exists {
				if _, committed := committedDigest(records[id], registries.DisclosureEligibleFields[member]); committed {
					result = append(result, DisclosureResult{CapsuleID: id, Member: member, Status: "withheld"})
				}
			}
		}
	}
	keys := make([]string, 0, len(overlay))
	for id := range overlay {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	for _, id := range keys {
		members, membersOK := overlay[id].(map[string]interface{})
		record := records[id]
		if !membersOK || record == nil {
			result = append(result, DisclosureResult{CapsuleID: id, Status: disclosure.Mismatch})
			continue
		}
		memberNames := make([]string, 0, len(members))
		for member := range members {
			memberNames = append(memberNames, member)
		}
		sort.Strings(memberNames)
		for _, member := range memberNames {
			path, eligible := registries.DisclosureEligibleFields[member]
			if !eligible {
				result = append(result, DisclosureResult{id, member, disclosure.Ineligible})
				continue
			}
			stored, committed := committedDigest(record, path)
			if !committed || !hex64RE.MatchString(stored) {
				result = append(result, DisclosureResult{id, member, disclosure.NoCommittedDigest})
				continue
			}
			if refused := disclosure.CommitmentFinding(record, member, members[member]); refused != "" {
				result = append(result, DisclosureResult{id, member, refused})
				continue
			}
			computed, err := canonical.JSONDigest(members[member])
			status := disclosure.Mismatch
			if err == nil && computed == stored {
				status = disclosure.Match
			}
			result = append(result, DisclosureResult{id, member, status})
		}
	}
	return result
}

func committedDigest(value map[string]interface{}, path string) (string, bool) { //nolint:antislop // walks a registry-named path through a record, whose shape the path decides
	current := value
	parts := strings.Split(path, ".")
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part].(map[string]interface{})
		if !ok {
			return "", false
		}
		current = next
	}
	digest, ok := current[parts[len(parts)-1]].(string)
	return digest, ok
}

func sortedRecordIDs(records map[string]map[string]interface{}) []string {
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
func extensions(raw interface{}, opts Options) []ExtensionResult {
	values, ok := raw.(map[string]interface{})
	if !ok {
		return nil
	}
	kinds := make([]string, 0, len(values))
	for kind := range values {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	result := make([]ExtensionResult, len(kinds))
	for i, kind := range kinds {
		result[i] = ExtensionResult{Kind: kind, Status: "uninterpreted", IntegrityCovered: true}
		if kind == ComposedKind {
			composed := VerifyComposed(values[kind], opts)
			result[i].Status = composed.Status
			result[i].Composed = &composed
		}
	}
	return result
}
func integer(value interface{}) (int64, bool) {
	// Native numeric inputs must reject values outside ±MaxSafeInteger just as the
	// json.Number path does, so a natively-constructed bundle cannot be accepted
	// with an integer that the JSON wire form (and the Python/TS verifiers) reject.
	safe := func(v int64) (int64, bool) {
		if v > canonical.MaxSafeInteger || v < -canonical.MaxSafeInteger {
			return 0, false
		}
		return v, true
	}
	switch value := value.(type) { //nolint:antislop // accepts every number kind a decoded or natively built Bundle holds
	case json.Number:
		if canonical.IsFloat(value) || canonical.IsUnsafeInt(value) {
			return 0, false
		}
		parsed, err := value.Int64()
		if err != nil {
			return 0, false
		}
		return parsed, true
	case int:
		return safe(int64(value))
	case int8:
		return safe(int64(value))
	case int16:
		return safe(int64(value))
	case int32:
		return safe(int64(value))
	case int64:
		return safe(value)
	case uint:
		if uint64(value) > math.MaxInt64 {
			return 0, false
		}
		return safe(int64(value))
	case uint8:
		return safe(int64(value))
	case uint16:
		return safe(int64(value))
	case uint32:
		return safe(int64(value))
	case uint64:
		if value > math.MaxInt64 {
			return 0, false
		}
		return safe(int64(value))
	case float64:
		if math.IsNaN(value) || math.IsInf(value, 0) || math.Trunc(value) != value || value < math.MinInt64 || value > math.MaxInt64 {
			return 0, false
		}
		return safe(int64(value))
	default:
		return 0, false
	}
}
