// SPDX-License-Identifier: BSD-3-Clause
package bundle

import (
	"regexp"
	"slices"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/disclosure"
)

// The verification a page states (the company copy of verification-display-v0.md): the
// reading of a Bundle a page is drawn from, and its gate. The TypeScript
// twins are bundle.ts buildVerifiedBundleContext and verification-page.ts
// bundleVerified, so both languages give the same Bundle the same page.

var invalidMembershipRE = regexp.MustCompile(`^membership_(?:proof_invalid|coordinates_missing|coordinates_invalid|record_unknown):(.+)$`)

const unboundPrefix = "membership_record_unbound:"

// unboundRecords counts the per-record membership findings that are a
// supplied record bound to no log position, leaving out one whose supplied
// entry was rejected (that record is named by the rejecting finding).
func unboundRecords(result VerificationResult) int {
	invalid := map[string]bool{}
	for _, finding := range result.PerRecordMembership.Findings {
		if match := invalidMembershipRE.FindStringSubmatch(finding); match != nil {
			invalid[match[1]] = true
		}
	}
	count := 0
	for _, finding := range result.PerRecordMembership.Findings {
		if id, ok := strings.CutPrefix(finding, unboundPrefix); ok && !invalid[id] {
			count++
		}
	}
	return count
}

// Verified is the viewer's verification gate: what "verified" means for a
// page (the company copy of verification-display-v0.md section 1). Every completeness claim
// passes (per-record membership may fail solely because some supplied
// records sit outside any checkpoint), every record's identity verifies, and
// every disclosure matches or is withheld. A result whose strict checks
// refuse the Bundle (StrictFailures) is never verified.
//
// A producer-selected Bundle, as VerifyBundleForPage reads it, has no
// interval to check, so its interval coverage is exempt unless it says the
// checkpoint was not authenticated; each record's own inclusion proof is gated
// like any Bundle's membership. This is the
// TypeScript gate (bundleVerified), so both languages decide the same Bundle
// the same way.
func Verified(result VerificationResult) bool {
	membership := result.PerRecordMembership
	if len(result.StrictFailures) != 0 || coverageFails(result.CategoryCoverage) || result.GraphClosure.Status != "pass" ||
		(result.IntervalCoverage.Status != "pass" && !producerSelection(result)) ||
		(producerSelection(result) && slices.Contains(result.IntervalCoverage.Findings, "checkpoint_unverified")) {
		return false
	}
	if membership.Status != "pass" &&
		!(membership.Status == "fail" && len(membership.Findings) > 0 && len(membership.Findings) == unboundRecords(result)) {
		return false
	}
	for _, capsule := range result.CapsuleResults {
		if !capsule.OK {
			return false
		}
	}
	for _, d := range result.Disclosures {
		if d.Status != disclosure.Match && d.Status != "withheld" {
			return false
		}
	}
	return true
}

// Drawable reports whether a page may show result's records: Verified, or
// nothing failed and the only shortfall is a checkpoint that was not checked
// or a disclosed value under an unknown commitment mark.
// A page shows such a Bundle as incomplete. A well-formed empty-history Bundle
// with nothing failed is drawable too, as no history: it has no records to
// show. Drawable accepts nothing: a caller deciding whether to rely on a
// Bundle uses Verified. It is the TypeScript bundleDrawable.
func Drawable(result VerificationResult) bool {
	// A checkpoint of a later form was not checked either.
	for _, claim := range []*ClaimResult{&result.IntervalCoverage, &result.PerRecordMembership} {
		*claim = withoutLaterForm(*claim)
	}
	empty := result.History != nil
	// An unchecked value is never returned; the records are still shown.
	result.Disclosures = slices.DeleteFunc(slices.Clone(result.Disclosures),
		func(d DisclosureResult) bool { return d.Status == disclosure.Unchecked })
	// An empty history has no record to cover or prove; any other Bundle may
	// be short only of a checked checkpoint.
	shortfall := "checkpoint_unverified"
	if empty {
		shortfall = "no_records"
	}
	if withheldOnlyFor(result.IntervalCoverage, shortfall) {
		result.IntervalCoverage = ClaimResult{Status: "pass"}
	}
	if producerSelection(result) {
		result.IntervalCoverage.Findings = slices.DeleteFunc(slices.Clone(result.IntervalCoverage.Findings),
			func(finding string) bool { return finding == "checkpoint_unverified" })
	}
	if withheldOnlyFor(result.PerRecordMembership, shortfall) {
		result.PerRecordMembership = ClaimResult{Status: "pass"}
	}
	// What can fail an empty history and Verified does not read: its
	// checkpoint, the extension results of a plain reading, and a Bundle with no
	// digest.
	if empty && (result.historyCheckpointFails || result.BundleDigest == nil ||
		slices.ContainsFunc(result.Extensions, func(e ExtensionResult) bool { return e.Status == "fail" })) {
		return false
	}
	return Verified(result)
}

// uncheckedCheckpoint reports whether claim is withheld for its checkpoint
// alone.
func uncheckedCheckpoint(claim ClaimResult) bool {
	return withheldOnlyFor(withoutLaterForm(claim), "checkpoint_unverified")
}

// withoutLaterForm is claim without the label that says why its checkpoint was
// not checked; such a claim also carries checkpoint_unverified.
func withoutLaterForm(claim ClaimResult) ClaimResult {
	claim.Findings = slices.DeleteFunc(slices.Clone(claim.Findings),
		func(finding string) bool { return finding == findingLaterForm })
	return claim
}

func withheldOnlyFor(claim ClaimResult, finding string) bool {
	return claim.Status == "withheld" && len(claim.Findings) == 1 && claim.Findings[0] == finding
}

// VerifyBundleForPage is VerifyBundleForPageWithOptions with no options. It
// takes no candidate keys, so it is Ed25519-only: an ML-DSA record signature
// is not checked (see Options.CandidateKeys).
func VerifyBundleForPage(value interface{}) VerificationResult {
	return VerifyBundleForPageWithOptions(value, Options{})
}

// VerifyBundleForPageWithOptions verifies value as the TypeScript context does
// (bundle.ts buildVerifiedBundleContext, readSelection): the plain result of
// VerifyBundleWithOptions with the strict checks' StrictFailures, so Verified
// and Drawable are false for a Bundle they refuse. For a producer selection
// they do not refuse, interval coverage and per-record membership are the
// strict readings (VerifyStrict, under the same options). Since Bundle -02 the
// plain checks also read a selection, against the stated checkpoint; a
// selection the strict checks refuse keeps its plain claims, and
// StrictFailures keeps Verified and Drawable false for it; so does a refused
// Bundle whose checkpoint was not checked. Per-record membership in those two
// is reported as the plain checks read it when its proofs hold, and as a
// failure with no findings when they do not.
//
// The result carries no record signature verdicts (VerifyStrict's Records do).
// Options.CandidateKeys, the caller's own, decide composed/v1 joins and
// whether a producer selection holding an ML-DSA record is refused; a key the
// Bundle carries in record-keys/v1 counts for that refusal too. Without a
// matching key from either, a well formed envelope whose key_id could name the
// key its kid names is unchecked and refuses nothing. Any other envelope is
// invalid, with or without a key.
func VerifyBundleForPageWithOptions(value interface{}, opts Options) VerificationResult {
	result := VerifyBundleWithOptions(value, opts)
	// Given the plain result, so the caller's verification callbacks run once.
	strict := verifyStrict(value, StrictOptions{Options: opts}, result)
	result.StrictFailures = strict.StrictFailures
	// A refusal in StrictFailures closes both gates by itself, so membership
	// proofs that hold are not reported as failed beside it.
	proofsHold := len(strict.StrictFailures) != 0 &&
		!slices.Contains(strict.StrictFailures, "per_record_membership") &&
		result.PerRecordMembership.Status != "fail"
	switch {
	case len(strict.StrictFailures) == 0 && producerSelection(strict.VerificationResult):
		result.IntervalCoverage = strict.IntervalCoverage
		result.PerRecordMembership = strict.PerRecordMembership
	case proofsHold:
	case producerSelection(result),
		// A signed checkpoint nobody checked is shown only when nothing else
		// failed, whatever the failure is. An unsigned one keeps what its
		// proofs gave; a refusal closes both gates by itself.
		len(strict.StrictFailures) != 0 && signed(value) && uncheckedCheckpoint(result.IntervalCoverage):
		// No findings: Verified never reads this failure as records the
		// certificate left unbound.
		result.PerRecordMembership = ClaimResult{Status: "fail", Findings: []string{}}
	}
	return result
}

// signed reports whether value's checkpoint carries a cose member.
func signed(value interface{}) bool {
	bundle, _ := value.(map[string]interface{})
	stated, _ := bundle["checkpoint"].(map[string]interface{})
	_, present := stated["cose"]
	return present
}

// producerSelection reports whether result reads its Bundle as a producer
// selection: interval coverage is withheld as not checkable (TypeScript
// isProducerSelection).
func producerSelection(result VerificationResult) bool {
	if result.IntervalCoverage.Status != "withheld" {
		return false
	}
	for _, finding := range result.IntervalCoverage.Findings {
		if finding == "selection_not_checkable" {
			return true
		}
	}
	return false
}
