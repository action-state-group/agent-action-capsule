// SPDX-License-Identifier: BSD-3-Clause

package verify

import (
	"fmt"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
)

// Artifact types this document declares (§5.5.5 Shape): a Capsule, named by
// its Capsule ID, and a Re-anchor Statement, named by its JCS digest. Each
// is named under its own digest algorithm, SHA-256 or SHA-384.
const (
	capsuleType  = "agent-action-capsule"
	reanchorType = "agent-action-capsule-reanchor"
)

// referenceFindings checks draft-04 §5.5.5 without resolving cited artifacts.
// CPB owns digest representation and comparison context, so a foreign reference
// must not be constrained to AAC's SHA-256 hex encoding. Log coordinates are
// recorded claims only; Class 1 never authenticates their inclusion proofs.
// retentionStringMembers are the string-typed members of a references[]
// entry's retention object (§5.5.5), checked in this order within each entry.
var retentionStringMembers = []string{"declarant", "retained_until", "not_retained_after"}

// retentionFindings adds the check-1 findings for a references[] entry's
// retention (§5.5.5), in order: the object itself, its REQUIRED declarant
// (absent or null is missing, as for disposition.approver), the type of each
// member, and at least one bound.
func retentionFindings(raw interface{}, path string, add func(code, detail string, check int, severity string)) {
	retention, _ := raw.(map[string]interface{})
	if retention == nil {
		add("field_not_object", path+" MUST be a JSON object when present (§5.5.5)", 1, "error")
		return
	}
	for _, field := range retentionStringMembers {
		v, present := retention[field]
		if field == "declarant" && v == nil {
			add("missing_required_field", path+".declarant is REQUIRED (§5.5.5)", 1, "error")
		} else if _, isString := v.(string); present && !isString {
			add("field_not_string", path+"."+field+" MUST be a string when present (§5.5.5)", 1, "error")
		}
	}
	_, hasFloor := retention["retained_until"]
	_, hasCeiling := retention["not_retained_after"]
	if !hasFloor && !hasCeiling {
		add("retention_empty", path+" MUST carry retained_until or not_retained_after (§5.5.5)", 1, "error")
	}
}

// declaredRetention is VerificationResult.DeclaredRetention of capsule.
func declaredRetention(capsule map[string]interface{}) []DeclaredRetention {
	if capsule["format_version"] != "4" {
		return nil
	}
	var declared []DeclaredRetention
	refs, _ := capsule["references"].([]interface{})
	for i, rawRef := range refs {
		ref, _ := rawRef.(map[string]interface{})
		retention, _ := ref["retention"].(map[string]interface{})
		if retention == nil {
			continue
		}
		wellFormed := true
		retentionFindings(retention, "", func(string, string, int, string) { wellFormed = false })
		if !wellFormed {
			continue
		}
		bound := func(name string) *string {
			if value, present := retention[name].(string); present {
				return &value
			}
			return nil
		}
		declarant, _ := retention["declarant"].(string)
		declared = append(declared, DeclaredRetention{
			Reference: i, Declarant: declarant,
			RetainedUntil: bound("retained_until"), NotRetainedAfter: bound("not_retained_after"),
		})
	}
	return declared
}

// digestFormError says what a typed digest of an artifact type this document
// declares lacks: the length its digest_alg fixes, in lower-case hex. It is
// empty for a foreign type, and for a digest_alg this document does not
// define, which names a different target (Digest as identity), not a malformed
// entry.
func digestFormError(ref digestRef) string {
	refType, refAlg, digest := ref.refType, ref.digestAlg, ref.digest
	length := canonical.HexLength(refAlg)
	if refType != capsuleType && refType != reanchorType || length == 0 || digest == "" || canonical.IsHexDigest(digest, refAlg) {
		return ""
	}
	return fmt.Sprintf("digest MUST be %d lowercase hex for %s/%s", length, refType, refAlg)
}

func referenceFindings(decoded interface{}, known map[string]map[string]bool, digestAlg string) []Finding {
	capsule, _ := decoded.(map[string]interface{})
	if capsule["format_version"] != "4" {
		return nil
	}
	raw, present := capsule["references"]
	if !present {
		return nil
	}
	var findings []Finding
	add := func(code, detail string, check int, severity string) {
		findings = append(findings, Finding{Code: code, Detail: detail, Check: mkCheck(check), Severity: severity})
	}
	refs, ok := raw.([]interface{})
	if !ok {
		add("references_malformed", "references MUST be an array (§5.5.5)", 1, "error")
		return findings
	}
	chain, _ := capsule["chain"].(map[string]interface{})
	parent, _ := chain["parent_capsule_id"].(string)
	for i, rawRef := range refs {
		path := fmt.Sprintf("references[%d]", i)
		ref, _ := rawRef.(map[string]interface{})
		if ref == nil {
			add("reference_malformed", path+" MUST be an object (§5.5.5)", 1, "error")
			continue
		}
		wellFormed := true
		for _, field := range []string{"type", "digest_alg", "digest"} {
			if value, ok := ref[field].(string); !ok || value == "" {
				wellFormed = false
				add("reference_malformed", path+"."+field+" MUST be a non-empty string (§5.5.5)", 1, "error")
			}
		}
		// Compare only a known AAC identity context, never equal-looking digests
		// belonging to a different artifact type or hash algorithm (CPB §7).
		typed := digestRefOf(rawRef)
		digest, refType, refAlg := typed.digest, typed.refType, typed.digestAlg
		if formError := digestFormError(typed); formError != "" {
			add("reference_malformed", path+"."+formError+" (§5.5.5)", 1, "error")
		}
		if refType == capsuleType && refAlg == digestAlg && parent != "" && digest == parent {
			add("reference_duplicates_chain_parent", path+" duplicates chain.parent_capsule_id (§5.5.5)", 6, "error")
		}
		// This verifier accepts only AAC's own artifact types and never
		// discovers one from a registry snapshot (CPB Cross-Profile
		// Comparability). Only a well-formed reference is Unresolved; a
		// malformed one is check 1's.
		if wellFormed && refType != capsuleType && refType != reanchorType {
			add("reference_type_unresolved", path+".type is not agent-action-capsule or agent-action-capsule-reanchor, the artifact types this verifier accepts; Unresolved (cause: context), informational, not rejected (§5.5.5)", 8, "info")
		}
		if rawPurpose, present := ref["citation_purpose"]; present {
			purpose, ok := rawPurpose.(string)
			if !ok || purpose == "" {
				add("reference_malformed", path+".citation_purpose MUST be a non-empty string (§5.5.5)", 1, "error")
			} else if !known["citation_purpose"][purpose] {
				add("unknown_registry_value", path+".citation_purpose is not seeded; informational, not rejected (§12)", 8, "info")
			}
		}
		if rawRetention, present := ref["retention"]; present {
			retentionFindings(rawRetention, path+".retention", add)
		}
		if rawCoordinates, present := ref["log_coordinates"]; present {
			coordinates, _ := rawCoordinates.(map[string]interface{})
			if coordinates == nil {
				add("reference_log_coordinates_malformed", path+".log_coordinates MUST be an object (§5.5.5)", 1, "error")
				continue
			}
			for _, field := range []string{"log_id", "leaf_index", "inclusion_proof"} {
				if value, ok := coordinates[field]; !ok || value == nil {
					add("reference_log_coordinates_malformed", path+".log_coordinates requires "+field+" (§5.5.5)", 1, "error")
				}
			}
		}
	}
	return findings
}
