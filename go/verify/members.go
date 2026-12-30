// SPDX-License-Identifier: BSD-3-Clause

package verify

import (
	"encoding/json"
	"fmt"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
)

// The members of a Capsule that one rule reads from another function, or from
// an earlier Capsule of the store. Each is built from the decoded value, which
// itself goes to canonicalization and digests unchanged; a member of another
// JSON type reads as absent here, and check 1 reports it from the decoded value.

// textMember is a member that holds a string; ok is false for any other value.
type textMember struct {
	value string
	ok    bool
}

func textOf(v interface{}) textMember {
	s, ok := v.(string)
	return textMember{value: s, ok: ok}
}

// effectRecord is the Effect Record (§5.2); object is false, and every other
// field zero, when the Capsule has no effect object.
type effectRecord struct {
	object         bool
	status         textMember
	effectType     textMember
	requestDigest  textMember
	responseDigest textMember
	attestation    interface{} // any JSON value: check 5 asks only whether it is there
}

func effectRecordOf(v interface{}) effectRecord {
	m, _ := v.(map[string]interface{})
	return effectRecord{
		object:         m != nil,
		status:         textOf(m["status"]),
		effectType:     textOf(m["type"]),
		requestDigest:  textOf(m["request_digest"]),
		responseDigest: textOf(m["response_digest"]),
		attestation:    m["effect_attestation"],
	}
}

// crossPartyEvidence is the cross_party block (§5.3 Cross-party assurance).
type crossPartyEvidence struct {
	object          bool
	counterpartyRef textMember
	correlator      textMember
	substantive     bool
}

func crossPartyEvidenceOf(v interface{}) crossPartyEvidence {
	m, _ := v.(map[string]interface{})
	substantive, _ := m["substantive"].(bool)
	return crossPartyEvidence{
		object:          m != nil,
		counterpartyRef: textOf(m["counterparty_ref"]),
		correlator:      textOf(m["correlator"]),
		substantive:     substantive,
	}
}

// digestRef is the typed digest of a references[] entry or of
// provenance_mode.source_ref; a member that is not a string is empty.
type digestRef struct {
	refType   string
	digestAlg string
	digest    string
}

func digestRefOf(v interface{}) digestRef {
	m, _ := v.(map[string]interface{})
	return digestRef{
		refType:   textOf(m["type"]).value,
		digestAlg: textOf(m["digest_alg"]).value,
		digest:    textOf(m["digest"]).value,
	}
}

// boundRecord is what the chain rules read of a Capsule (§5.4.4).
type boundRecord struct {
	actionID       textMember
	verdictClass   string // disposition.verdict_class
	relation       string // chain.relation
	parentID       textMember
	effect         effectRecord
	provenanceMode string // provenance_mode.mode
}

func boundRecordOf(v interface{}) boundRecord {
	m, _ := v.(map[string]interface{})
	disposition, _ := m["disposition"].(map[string]interface{})
	chain, _ := m["chain"].(map[string]interface{})
	provenance, _ := m["provenance_mode"].(map[string]interface{})
	return boundRecord{
		actionID:       textOf(m["action_id"]),
		verdictClass:   textOf(disposition["verdict_class"]).value,
		relation:       textOf(chain["relation"]).value,
		parentID:       textOf(chain["parent_capsule_id"]),
		effect:         effectRecordOf(m["effect"]),
		provenanceMode: textOf(provenance["mode"]).value,
	}
}

// jsonKind is a JSON type check 1 asks of a member: its finding code, how the
// detail names it, and whether a decoded value has it.
type jsonKind struct {
	code string
	what string
	is   func(v interface{}) bool
}

var (
	kindString = jsonKind{"field_not_string", "a string", func(v interface{}) bool {
		_, ok := v.(string)
		return ok
	}}
	kindBool = jsonKind{"field_not_bool", "a boolean", func(v interface{}) bool {
		_, ok := v.(bool)
		return ok
	}}
	kindObject = jsonKind{"field_not_object", "a JSON object", func(v interface{}) bool {
		m, _ := v.(map[string]interface{})
		return m != nil
	}}
	kindInteger = jsonKind{"field_not_integer", "a JSON integer", func(v interface{}) bool {
		n, ok := v.(json.Number)
		return ok && !canonical.IsFloat(n)
	}}
)

// typedMemberFindings are check 1's findings for the typed members that are
// not strings directly in a block: cross_party.substantive,
// disposition.expiry_policy and each constraints[] entry, in this order. An
// absent member is not reported.
func typedMemberFindings(decoded interface{}) []Finding {
	var findings []Finding
	add := func(code, detail string) {
		findings = append(findings, Finding{Code: code, Detail: detail, Severity: "error", Check: mkCheck(1)})
	}
	check := func(holder interface{}, path, member string, kind jsonKind, section string) {
		m, _ := holder.(map[string]interface{})
		if v, present := m[member]; present && !kind.is(v) {
			add(kind.code, fmt.Sprintf("%s.%s MUST be %s when present (%s)", path, member, kind.what, section))
		}
	}
	capsule, _ := decoded.(map[string]interface{})
	check(capsule["cross_party"], "cross_party", "substantive", kindBool, "§5.3")
	check(capsule["disposition"], "disposition", "expiry_policy", kindObject, "§5.4")
	disposition, _ := capsule["disposition"].(map[string]interface{})
	check(disposition["expiry_policy"], "disposition.expiry_policy", "ttl_seconds", kindInteger, "§5.4")
	check(disposition["expiry_policy"], "disposition.expiry_policy", "on_expiry", kindString, "§5.4")
	constraints, _ := capsule["constraints"].([]interface{})
	for i, entry := range constraints {
		path := fmt.Sprintf("constraints[%d]", i)
		if !kindObject.is(entry) {
			add(kindObject.code, path+" MUST be a JSON object (§8.1)")
			continue
		}
		for _, member := range []string{"id", "check_type", "method", "evidence_digest"} {
			check(entry, path, member, kindString, "§8.1")
		}
		check(entry, path, "blocking", kindBool, "§8.1")
	}
	return findings
}
