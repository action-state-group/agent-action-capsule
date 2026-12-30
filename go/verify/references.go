// SPDX-License-Identifier: BSD-3-Clause

package verify

import (
	"fmt"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/internal/rfc3339"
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
// member, the RFC 3339 form of each bound, and at least one bound. For a
// well-formed one it returns what the object declares, else nil.
func retentionFindings(raw interface{}, path string, add func(code, detail string, check int, severity string)) *DeclaredRetention {
	retention, _ := raw.(map[string]interface{})
	if retention == nil {
		add("field_not_object", path+" MUST be a JSON object when present (§5.5.5)", 1, "error")
		return nil
	}
	wellFormed := true
	fail := func(code, detail string) {
		wellFormed = false
		add(code, detail, 1, "error")
	}
	var given [3]*string // in the order of retentionStringMembers
	for i, field := range retentionStringMembers {
		v, present := retention[field]
		if field == "declarant" && v == nil {
			fail("missing_required_field", path+".declarant is REQUIRED (§5.5.5)")
		} else if value, isString := v.(string); isString {
			given[i] = &value
			if field != "declarant" && !rfc3339.IsDateTime(value) {
				fail("field_not_rfc3339", path+"."+field+" MUST be an RFC 3339 date-time (§5.5.5)")
			}
		} else if present {
			fail("field_not_string", path+"."+field+" MUST be a string when present (§5.5.5)")
		}
	}
	_, hasFloor := retention["retained_until"]
	_, hasCeiling := retention["not_retained_after"]
	if !hasFloor && !hasCeiling {
		fail("retention_empty", path+" MUST carry retained_until or not_retained_after (§5.5.5)")
	}
	if !wellFormed {
		return nil
	}
	return &DeclaredRetention{Declarant: *given[0], RetainedUntil: given[1], NotRetainedAfter: given[2]}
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

func referenceFindings(decoded interface{}, known map[string]map[string]bool, digestAlg string) ([]Finding, []DeclaredRetention) {
	capsule, _ := decoded.(map[string]interface{})
	if capsule["format_version"] != "4" {
		return nil, nil
	}
	raw, present := capsule["references"]
	if !present {
		return nil, nil
	}
	var findings []Finding
	var declared []DeclaredRetention
	add := func(code, detail string, check int, severity string) {
		findings = append(findings, Finding{Code: code, Detail: detail, Check: mkCheck(check), Severity: severity})
	}
	refs, ok := raw.([]interface{})
	if !ok {
		add("references_malformed", "references MUST be an array (§5.5.5)", 1, "error")
		return findings, nil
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
			if retention := retentionFindings(rawRetention, path+".retention", add); retention != nil {
				retention.Reference = i
				declared = append(declared, *retention)
			}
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
				} else if field == "leaf_index" && !kindInteger.is(value) {
					add("reference_log_coordinates_malformed", path+".log_coordinates.leaf_index MUST be a JSON integer (§5.5.5)", 1, "error")
				}
			}
		}
	}
	return findings, declared
}
