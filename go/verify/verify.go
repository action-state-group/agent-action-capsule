// SPDX-License-Identifier: BSD-3-Clause
// Class 1 verifier (§6).
//
// A verifier validates a Capsule from its own bytes without trusting the producer.
// It MUST return a structured result and NEVER raise/panic (§6). A single ok boolean
// gates trust in every other reported field; findings are reported in a fixed order.
// Unknown registry values are informational and never a rejection (§4, §12).
//
// This is the Class 1 surface only. Substrate verification (COSE_Sign1 signature,
// registration, Receipt inclusion proof) is the SCITT/COSE substrate's responsibility
// by reference (§6) and is not performed here. Class 2 / manifest-aware verification
// (§8.2) is out of scope.
package verify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/internal/rfc3339"
	"github.com/action-state-group/agent-action-capsule/go/registries"
)

// otherDigestAlg is the digest algorithm a Capsule under alg must not mix
// with: a well-formed digest of it is a mixed chain, not a malformed one.
func otherDigestAlg(alg string) string {
	if alg == canonical.DigestAlgSHA384 {
		return canonical.DigestAlgSHA256
	}
	return canonical.DigestAlgSHA384
}

// requiredFields is the fixed-order list of top-level REQUIRED string fields (§5.1).
var requiredFields = []string{
	"spec_version",
	"format_version",
	"capsule_id",
	"action_id",
	"action_type",
	"operator",
	"developer",
	"timestamp",
}

// neverDispatchVerdictClasses are verdict_class values that by their kind never
// dispatch an effect (§5.4.2); each REQUIRES derived effect_mode "not_applicable".
var neverDispatchVerdictClasses = map[string]bool{
	"blocked":         true,
	"hitl_dispatched": true,
	"denied":          true,
	"engine_failure":  true,
	"deferred":        true,
	"needs_decision":  true,
	"expired":         true,
	"escalated":       true,
	"resolved":        true,
}

// validApprovers is the closed enum for disposition.approver (§5.4).
var validApprovers = map[string]bool{
	"human":        true,
	"policy":       true,
	"counterparty": true,
}

// effectModeRank for overclaim detection (§5.3).
var effectModeRank = map[string]int{
	"not_applicable":         0,
	"dispatched_unconfirmed": 0,
	"confirmed":              1,
}

// attestationRank for overclaim detection.
var attestationRank = map[string]int{
	"self_attested": 0,
	"anchored":      1,
}

// ledgerModeRank for overclaim detection.
var ledgerModeRank = map[string]int{
	"standalone": 0,
	"chained":    1,
	"anchored":   2,
}

// crossPartyRungRank for overclaim detection (§5.3 Cross-party assurance).
var crossPartyRungRank = map[string]int{
	"unilateral_fallback":  0,
	"acknowledged_receipt": 1,
	"full_bilateral":       2,
}

// provenanceModes is the closed enum for provenance_mode.mode (§5.3(bis) Provenance mode).
var provenanceModes = map[string]bool{
	"contemporaneous": true,
	"backfilled":      true,
}

// timeRungs is the closed enum for provenance_mode.time_rung (§5.3(bis) Provenance mode).
var timeRungs = map[string]bool{
	"self_attested": true,
	"witnessed":     true,
}

// provenanceModeBackfilledFields are the REQUIRED companion fields when
// provenance_mode.mode="backfilled" (§5.3(bis) Provenance mode).
var provenanceModeBackfilledFields = []string{"source_ref", "source_asserted_at", "import_batch", "imported_at"}

// registryFields maps (registry_name, block_key, member_key) in check-8 emission order.
var registryFields = []struct{ reg, block, member string }{
	{"verdict_class", "disposition", "verdict_class"},
	{"disposition.decision", "disposition", "decision"},
	{"effect.type", "effect", "type"},
	{"irreversibility_class", "effect", "irreversibility_class"},
	{"effect_attestation", "effect", "effect_attestation"},
	{"chain.relation", "chain", "relation"},
}

// stringMembers are the string-typed members of the blocks, in check-1
// emission order. A value of any other JSON type (a number, a boolean, null, a
// list, an object) fails check 1 ("REQUIRED fields present and typed", §6).
// The never-reject rule for unregistered values (§4, §12) covers well-typed
// strings only: a list where a string belongs is a type error, not an unknown
// value. The top-level epoch_id and decision_id are checked the same way, just
// before these.
// disposition.authority is not here: §5.4 types it only as "an opaque
// reference", not as a string.
var stringMembers = []struct{ block, member string }{
	{"disposition", "decision"},
	{"disposition", "verdict_class"},
	{"disposition", "reason_digest"},
	{"effect", "status"},
	{"effect", "type"},
	{"effect", "irreversibility_class"},
	{"effect", "effect_attestation"},
	{"effect", "external_ref"},
	{"effect", "request_digest"},
	{"effect", "response_digest"},
	{"chain", "relation"},
	{"cross_party", "correlator"},
	{"assurance", "effect_mode"},
	{"assurance", "attestation_mode"},
	{"assurance", "ledger_mode"},
	{"assurance", "cross_party_rung"},
	{"provenance_mode", "source_asserted_at"},
	{"provenance_mode", "import_batch"},
	{"provenance_mode", "imported_at"},
}

// Finding is one structured verification finding.
// Check is nil for findings not belonging to a numbered §6 check.
// Severity "error" gates ok; "warning" and "info" are non-gating.
//
// Detail can repeat text from the record as it is, control characters
// included: escape them before you print it.
type Finding struct {
	Code     string
	Detail   string
	Severity string
	Check    *int
}

func mkCheck(n int) *int { return &n }

// VerificationResult is the never-throwing return value of Verify.
type VerificationResult struct {
	OK        bool
	Findings  []Finding
	Assurance map[string]string // derived assurance (effect_mode, attestation_mode, ledger_mode)
	CapsuleID *string           // recomputed capsule_id, nil if not computable
	// DeclaredRetention is what the record says a named party undertakes about
	// how long a cited item is kept, as carried (§5.5.5). The verifier checked
	// only that each value is a string and each bound an RFC 3339 date-time,
	// never that the promise is or will be kept. One per references entry with a well-formed retention object; a
	// malformed one is in Findings instead.
	DeclaredRetention []DeclaredRetention
}

// DeclaredRetention is one references entry's retention object. A bound the
// record does not have is nil, and a member the draft does not name is left
// out. The strings are the record's own, control characters included: escape
// them before you print them.
type DeclaredRetention struct {
	Reference        int     `json:"reference"` // the entry's position in references, from 0
	Declarant        string  `json:"declarant"`
	RetainedUntil    *string `json:"retained_until,omitempty"`
	NotRetainedAfter *string `json:"not_retained_after,omitempty"`
}

// deriveEffectMode derives assurance.effect_mode from the Effect Record (§5.2).
func deriveEffectMode(effect effectRecord, digestAlg string) string {
	if !effect.object {
		return "not_applicable"
	}
	status := effect.status.value
	if status == "planned" {
		return "not_applicable"
	}
	if status == "confirmed" {
		if canonical.IsHexDigest(effect.responseDigest.value, digestAlg) {
			return "confirmed"
		}
		return "dispatched_unconfirmed"
	}
	return "dispatched_unconfirmed"
}

// deriveCrossPartyRung derives assurance.cross_party_rung (§5.3 Cross-party
// assurance) from the top-level cross_party evidence block alone — a
// structural check over the block's own bytes, never a dereference of the
// digests it cites. Returns "" (with ok=false) when the capsule carries no
// cross-party evidence block at all.
func deriveCrossPartyRung(crossParty crossPartyEvidence, digestAlg string) (string, bool) {
	if !crossParty.object {
		return "", false
	}
	correlator := crossParty.correlator
	if !canonical.IsHexDigest(crossParty.counterpartyRef.value, digestAlg) || !correlator.ok || correlator.value == "" {
		return "unilateral_fallback", true
	}
	if crossParty.substantive {
		return "full_bilateral", true
	}
	return "acknowledged_receipt", true
}

// At most maxPathFindings float_in_digest_field (and, separately,
// unsafe_integer_in_digest_field) findings are reported; the verdict needs
// only one. Each quotes at most maxPathChars characters of its path, then
// "...". The Python, Rust and TS verifiers use the same limits.
const (
	maxPathFindings = 64
	maxPathChars    = 256
)

func isUnsafeIntNumber(n json.Number) bool {
	return !canonical.IsFloat(n) && canonical.IsUnsafeInt(n)
}

// pathStep is how one open array or object was reached from its parent.
type pathStep struct {
	key   string
	index int
	isKey bool
}

// pathFrame is one open array or object of the walk and its next child.
type pathFrame struct {
	obj  map[string]interface{} //nolint:antislop // the walk visits an arbitrary JSON object
	keys []string
	arr  []interface{}
	next int
}

func newPathFrame(v interface{}) (pathFrame, bool) {
	switch tv := v.(type) { //nolint:antislop // the walk visits an arbitrary JSON value
	case map[string]interface{}:
		// Byte order of the keys, so the paths come out the same every time.
		return pathFrame{obj: tv, keys: slices.Sorted(maps.Keys(tv))}, true
	case []interface{}:
		return pathFrame{arr: tv}, true
	}
	return pathFrame{}, false
}

// numberPaths returns the first limit JSON paths in v at which a json.Number
// satisfies matches, object members in byte order of their keys, each cut to
// maxChars characters followed by "...". The walk is depth-first without
// recursion and keeps only each open container's step, so a path is written
// only for a number that matches and the work is linear in the input plus the
// paths returned.
func numberPaths(v interface{}, matches func(json.Number) bool, limit, maxChars int) []string {
	var out []string
	if limit <= 0 {
		return out
	}
	root, ok := newPathFrame(v)
	if !ok {
		if n, isNum := v.(json.Number); isNum && matches(n) {
			out = append(out, joinPath(nil, maxChars))
		}
		return out
	}
	stack := []pathFrame{root}
	var steps []pathStep // steps[i] reached stack[i+1]
	for len(stack) > 0 {
		f := &stack[len(stack)-1]
		var child interface{}
		var step pathStep
		switch {
		case f.obj != nil && f.next < len(f.keys):
			k := f.keys[f.next]
			child, step = f.obj[k], pathStep{key: k, isKey: true}
		case f.obj == nil && f.next < len(f.arr):
			child, step = f.arr[f.next], pathStep{index: f.next}
		default:
			stack = stack[:len(stack)-1]
			if len(steps) > 0 {
				steps = steps[:len(steps)-1]
			}
			continue
		}
		f.next++
		if frame, isContainer := newPathFrame(child); isContainer {
			stack = append(stack, frame)
			steps = append(steps, step)
		} else if n, isNum := child.(json.Number); isNum && matches(n) {
			out = append(out, joinPath(append(steps, step), maxChars))
			if len(out) >= limit {
				break
			}
		}
	}
	return out
}

// joinPath writes "a.b[0]" from its steps. Past maxChars characters the rest
// is dropped and "..." marks the cut.
func joinPath(steps []pathStep, maxChars int) string {
	var b strings.Builder
	room := maxChars
	// write appends what fits of s and reports whether all of it did.
	write := func(s string) bool {
		for i := range s {
			if room == 0 {
				b.WriteString(s[:i])
				b.WriteString("...")
				return false
			}
			room--
		}
		b.WriteString(s)
		return true
	}
	for _, s := range steps {
		fits := true
		switch {
		case !s.isKey:
			fits = write("[" + strconv.Itoa(s.index) + "]")
		case b.Len() > 0:
			fits = write(".") && write(s.key)
		default:
			fits = write(s.key)
		}
		if !fits {
			return b.String()
		}
	}
	if b.Len() == 0 {
		return "<root>"
	}
	return b.String()
}

// deferralBindingParentClasses are the parent verdict classes whose supersedes
// child is bound to the parent's action (§5.4.4 deferral binding rule): the
// open-item classes plus expired.
var deferralBindingParentClasses = map[string]bool{
	"deferred": true, "needs_decision": true, "hitl_dispatched": true,
	"escalated": true, "blocked": true, "expired": true,
}

// deferralBindingCodes are the check-6 error codes of the deferral binding
// rule; a child carrying any of them does not close its parent (§5.4.4).
var deferralBindingCodes = map[string]bool{
	"supersedes_action_mismatch":         true,
	"supersedes_effect_type_mismatch":    true,
	"supersedes_request_digest_mismatch": true,
}

// storeCapsule returns the first Capsule in store that recomputes to id under
// check 2's profile and digest. A carried capsule_id alone never selects a
// Capsule, so a forged copy cannot stand in for the real one (§5.4.4).
func storeCapsule(store []interface{}, id string) *boundRecord {
	for _, item := range store {
		m, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if cid, _ := m["capsule_id"].(string); cid != id {
			continue
		}
		if fv, _ := m["format_version"].(string); fv != "4" {
			continue
		}
		if c14n, _ := m["canonicalization_id"].(string); c14n != "jcs" {
			continue
		}
		// A value that contains itself would never finish canonicalizing.
		if canonical.TooDeep(m) {
			continue
		}
		if computed, err := canonical.ComputeCapsuleID(m); err == nil && computed == id {
			record := boundRecordOf(m)
			return &record
		}
	}
	return nil
}

// effectAnchor returns the Effect Record farthest up the bound path from parent
// (§5.4.4), and whether the walk reached the end of that path. The walk is
// incomplete when an earlier Capsule is known only by an identifier or does not
// recompute.
func effectAnchor(parent boundRecord, parents *parentIndex) (effectRecord, bool) {
	seen := make(map[string]bool)
	var anchor effectRecord
	node := parent
	for deferralBindingParentClasses[node.verdictClass] {
		if node.effect.object {
			anchor = node.effect
		}
		if node.relation != "supersedes" {
			break
		}
		up := node.parentID
		if !up.ok || seen[up.value] {
			break
		}
		seen[up.value] = true
		upper := parents.valid(up.value)
		if upper == nil {
			return anchor, false
		}
		node = *upper
	}
	return anchor, true
}

// deferralBindingFindings applies the §5.4.4 deferral binding rule to a
// supersedes child over parent. It runs only when the parent's verdict_class is
// an open-item class or expired, and compares only string values; a mistyped
// field is already a check-1 failure on the Capsule that carries it.
func deferralBindingFindings(capsule, parent boundRecord, parents *parentIndex) []Finding {
	parentClass := parent.verdictClass
	if !deferralBindingParentClasses[parentClass] {
		return nil
	}
	var findings []Finding
	if parent.actionID.ok {
		parentAction := parent.actionID.value
		if !capsule.actionID.ok || capsule.actionID.value != parentAction {
			findings = append(findings, Finding{
				Code: "supersedes_action_mismatch",
				Detail: fmt.Sprintf(
					"supersedes over a %s parent MUST carry the parent's action_id %q (§5.4.4 deferral binding rule)",
					parentClass, parentAction,
				),
				Severity: "error", Check: mkCheck(6),
			})
		}
	}
	childEffect := capsule.effect
	if capsule.verdictClass != "executed" && !childEffect.object {
		return findings
	}
	anchor, complete := effectAnchor(parent, parents)
	if !complete {
		return append(findings, Finding{
			Code:     "deferral_binding_not_evaluated",
			Detail:   "an earlier Capsule on the bound supersedes path is in the store only as an identifier or does not recompute; the effect binding was not evaluated (§5.4.4)",
			Severity: "info", Check: mkCheck(6),
		})
	}
	if !anchor.object {
		return findings
	}
	if anchor.effectType.ok {
		anchorType := anchor.effectType.value
		if !childEffect.effectType.ok || childEffect.effectType.value != anchorType {
			findings = append(findings, Finding{
				Code: "supersedes_effect_type_mismatch",
				Detail: fmt.Sprintf(
					"effect.type MUST equal %q, the first Effect Record up the supersedes chain (§5.4.4 deferral binding rule)",
					anchorType,
				),
				Severity: "error", Check: mkCheck(6),
			})
		}
	}
	if anchor.requestDigest.ok {
		anchorRequest := anchor.requestDigest.value
		if !childEffect.requestDigest.ok || childEffect.requestDigest.value != anchorRequest {
			findings = append(findings, Finding{
				Code: "supersedes_request_digest_mismatch",
				Detail: fmt.Sprintf(
					"effect.request_digest MUST equal %s, the first Effect Record up the supersedes chain (§5.4.4 deferral binding rule)",
					anchorRequest,
				),
				Severity: "error", Check: mkCheck(6),
			})
		}
	}
	return findings
}

// parentIndex is a store read by capsule_id for check 6, built once per call.
type parentIndex struct {
	objects  map[string][]interface{} // by carried capsule_id, in store order
	asserted map[string]bool          // bare id strings
	checked  map[string]*boundRecord  // valid's answers
}

// newParentIndex indexes store; a nil store has no index.
func newParentIndex(store []interface{}) *parentIndex {
	if store == nil {
		return nil
	}
	index := &parentIndex{
		objects:  map[string][]interface{}{},
		asserted: map[string]bool{},
		checked:  map[string]*boundRecord{},
	}
	for _, item := range store {
		if id, isID := item.(string); isID {
			index.asserted[id] = true
		} else if capsule, isObject := item.(map[string]interface{}); isObject {
			if cid, ok := capsule["capsule_id"].(string); ok {
				index.objects[cid] = append(index.objects[cid], capsule)
			}
		}
	}
	return index
}

// located reports whether the store names id at all.
func (x *parentIndex) located(id string) bool {
	return x.asserted[id] || len(x.objects[id]) != 0
}

// valid returns the first object in the store carrying id that recomputes to
// it (storeCapsule), or nil. Each id is checked once.
func (x *parentIndex) valid(id string) *boundRecord {
	found, done := x.checked[id]
	if !done {
		found = storeCapsule(x.objects[id], id)
		x.checked[id] = found
	}
	return found
}

// invalid reports whether the store holds id only as objects that do not
// recompute to it: no valid object, and no bare string asserting it.
func (x *parentIndex) invalid(id string) bool {
	return !x.asserted[id] && len(x.objects[id]) != 0 && x.valid(id) == nil
}

func verify(capsule interface{}, store []interface{}, parents *parentIndex, regs map[string]map[string]bool) VerificationResult {
	var findings []Finding

	capsuleMap, isCapsule := capsule.(map[string]interface{})
	if !isCapsule {
		findings = append(findings, Finding{
			Code: "not_an_object", Detail: "Capsule is not a JSON object",
			Severity: "error", Check: mkCheck(1),
		})
		return VerificationResult{OK: false, Findings: findings, Assurance: map[string]string{}}
	}

	// The Capsule's digest algorithm types every digest it carries (§5.1
	// digest_alg). An unsupported declaration is reported at check 1 and
	// stops the identity recomputation; the remaining checks read digests
	// as SHA-256 so their findings stay defined.
	digestAlg, digestAlgErr := canonical.DigestAlg(capsuleMap)
	if digestAlgErr != nil {
		digestAlg = canonical.DigestAlgSHA256
	}
	effect := effectRecordOf(capsuleMap["effect"])
	disposition, _ := capsuleMap["disposition"].(map[string]interface{})
	chain, _ := capsuleMap["chain"].(map[string]interface{})
	crossParty := crossPartyEvidenceOf(capsuleMap["cross_party"])
	// References contribute to checks 1, 6 and 8; keep their findings in
	// the same check order as the rest of the verifier.
	referenceChecks := make(map[int][]Finding)
	refFindings, declared := referenceFindings(capsule, regs, digestAlg)
	for _, finding := range refFindings {
		if finding.Check != nil {
			referenceChecks[*finding.Check] = append(referenceChecks[*finding.Check], finding)
		}
	}

	// ---- Check 1: Structural ------------------------------------------------

	// Required fields in fixed order.
	for _, fld := range requiredFields {
		if _, present := capsuleMap[fld]; !present {
			findings = append(findings, Finding{
				Code:     "missing_required_field",
				Detail:   fmt.Sprintf("%s is REQUIRED (§5.1)", fld),
				Severity: "error", Check: mkCheck(1),
			})
		} else if _, ok := capsuleMap[fld].(string); !ok {
			findings = append(findings, Finding{
				Code:     "field_not_string",
				Detail:   fmt.Sprintf("%s MUST be a string (§5.1)", fld),
				Severity: "error", Check: mkCheck(1),
			})
		}
	}

	// capsule_id format.
	carriedID, carriesID := capsuleMap["capsule_id"]
	cid, cidIsString := carriedID.(string)
	if cidIsString && digestAlgErr == nil && !canonical.IsHexDigest(cid, digestAlg) {
		findings = append(findings, Finding{
			Code:     "capsule_id_malformed",
			Detail:   fmt.Sprintf("capsule_id MUST be %d lowercase hex for digest_alg %s (§5.1)", canonical.HexLength(digestAlg), digestAlg),
			Severity: "error", Check: mkCheck(1),
		})
	}

	// action_type enum.
	if at, ok := capsuleMap["action_type"].(string); ok {
		if at != "fyi" && at != "decide" {
			findings = append(findings, Finding{
				Code:     "action_type_invalid",
				Detail:   "action_type MUST be 'fyi' or 'decide' (§5.1)",
				Severity: "error", Check: mkCheck(1),
			})
		}
	}

	// Format 4 requires declared plain JCS.
	identityProfileValid := false
	if fv, ok := capsuleMap["format_version"].(string); ok {
		if fv != "4" {
			findings = append(findings, Finding{Code: "unsupported_format_version", Detail: fmt.Sprintf("format_version %q is not supported; expected \"4\" (§5.1)", fv), Severity: "error", Check: mkCheck(1)})
		} else {
			declared, present := capsuleMap["canonicalization_id"]
			if !present {
				findings = append(findings, Finding{Code: "canonicalization_id_missing", Detail: "format_version \"4\" REQUIRES canonicalization_id=\"jcs\" (§5.1)", Severity: "error", Check: mkCheck(1)})
			} else if algorithm, ok := declared.(string); !ok {
				findings = append(findings, Finding{Code: "canonicalization_id_not_string", Detail: "canonicalization_id MUST be a string (§5.1)", Severity: "error", Check: mkCheck(1)})
			} else if algorithm != canonical.CanonicalizationJCS {
				findings = append(findings, Finding{Code: "canonicalization_profile_mismatch", Detail: "format_version \"4\" REQUIRES canonicalization_id=\"jcs\" (§5.1)", Severity: "error", Check: mkCheck(1)})
			} else if digestAlgErr != nil {
				findings = append(findings, Finding{Code: "digest_alg_unsupported", Detail: digestAlgErr.Error() + " (§5.1, CNSA 2.0 profile)", Severity: "error", Check: mkCheck(1)})
			} else {
				identityProfileValid = true
			}
		}

	}

	// Sub-block type checks, in the Python reference's order. The §-02
	// addendum's self_reported_reasoning block and its scalar domain and
	// provenance members are typed the same way.
	for _, fld := range []string{"effect", "assurance", "disposition", "chain", "cross_party", "self_reported_reasoning", "provenance_mode"} {
		if v, ok := capsuleMap[fld]; ok {
			if _, isMap := v.(map[string]interface{}); !isMap {
				findings = append(findings, Finding{
					Code:     "block_not_object",
					Detail:   fmt.Sprintf("%s MUST be a JSON object when present", fld),
					Severity: "error", Check: mkCheck(1),
				})
			}
		}
	}
	for _, fld := range []string{"domain", "provenance"} {
		if v, ok := capsuleMap[fld]; ok {
			if _, isString := v.(string); !isString {
				findings = append(findings, Finding{
					Code:     fld + "_not_string",
					Detail:   fld + " MUST be a string when present (§-02)",
					Severity: "error", Check: mkCheck(1),
				})
			}
		}
	}

	// constraints array check.
	if cv, ok := capsuleMap["constraints"]; ok {
		if _, isList := cv.([]interface{}); !isList {
			findings = append(findings, Finding{
				Code:     "constraints_not_array",
				Detail:   "constraints MUST be an array when present (§8.1)",
				Severity: "error", Check: mkCheck(1),
			})
		}
	}

	// Float check. One finding fails the record; on hostile input the cap and
	// the quoted-path limit keep the result small.
	for _, p := range numberPaths(capsule, canonical.IsFloat, maxPathFindings, maxPathChars) {
		findings = append(findings, Finding{
			Code:     "float_in_digest_field",
			Detail:   fmt.Sprintf("floating-point value at %s; §5.1 forbids it", p),
			Severity: "error", Check: mkCheck(1),
		})
	}

	// Unsafe integer check.
	for _, p := range numberPaths(capsule, isUnsafeIntNumber, maxPathFindings, maxPathChars) {
		findings = append(findings, Finding{
			Code: "unsafe_integer_in_digest_field",
			Detail: fmt.Sprintf(
				"integer outside the JS-safe range (+/-%d) at %s; "+
					"large integers MUST be exact decimal strings for cross-impl digest "+
					"reproducibility (impl guard ahead of -00; see -01 flag)",
				canonical.MaxSafeInteger, p,
			),
			Severity: "error", Check: mkCheck(1),
		})
	}

	// Disposition structural checks + honesty assert (§6).
	if disposition != nil {
		approver, approverIsString := disposition["approver"].(string)
		if disposition["approver"] == nil {
			findings = append(findings, Finding{
				Code:     "missing_required_field",
				Detail:   "disposition.approver is REQUIRED (§5.4)",
				Severity: "error", Check: mkCheck(1),
			})
		} else if !approverIsString {
			findings = append(findings, Finding{
				Code:     "field_not_string",
				Detail:   "disposition.approver MUST be a string (§5.4)",
				Severity: "error", Check: mkCheck(1),
			})
		} else if !validApprovers[approver] {
			findings = append(findings, Finding{
				Code:     "approver_invalid",
				Detail:   fmt.Sprintf("disposition.approver MUST be human|policy|counterparty (§5.4); got %q", approver),
				Severity: "error", Check: mkCheck(1),
			})
		}
		if _, ok := disposition["decision"]; !ok {
			findings = append(findings, Finding{
				Code:     "missing_required_field",
				Detail:   "disposition.decision is REQUIRED (§5.4)",
				Severity: "error", Check: mkCheck(1),
			})
		}
		hd, hdBool := disposition["human_disposed"].(bool)
		if !hdBool {
			findings = append(findings, Finding{
				Code:     "field_not_bool",
				Detail:   "disposition.human_disposed is REQUIRED and boolean (§5.4)",
				Severity: "error", Check: mkCheck(1),
			})
		} else if hd && approver != "human" {
			// Defensive honesty check (§6): non-gating warning.
			findings = append(findings, Finding{
				Code: "dishonest_human_disposed",
				Detail: "human_disposed=true with a non-human approver (§5.4). Structurally " +
					"unconstructable by a conforming producer; reported as a non-gating " +
					"defensive warning, not a §6 gating check.",
				Severity: "warning",
				Check:    nil,
			})
		}
	}

	if v, present := capsuleMap["epoch_id"]; present {
		if _, isString := v.(string); !isString {
			findings = append(findings, Finding{
				Code:     "field_not_string",
				Detail:   "epoch_id MUST be a string when present (§5.1)",
				Severity: "error", Check: mkCheck(1),
			})
		}
	}
	if v, present := capsuleMap["decision_id"]; present {
		if _, isString := v.(string); !isString {
			findings = append(findings, Finding{
				Code:     "field_not_string",
				Detail:   "decision_id MUST be a string when present (§5.1)",
				Severity: "error", Check: mkCheck(1),
			})
		}
	}
	for _, sm := range stringMembers {
		blk, _ := capsuleMap[sm.block].(map[string]interface{})
		if blk == nil {
			continue
		}
		if v, present := blk[sm.member]; present {
			if _, isString := v.(string); !isString {
				findings = append(findings, Finding{
					Code:     "field_not_string",
					Detail:   fmt.Sprintf("%s.%s MUST be a string when present (§6 check 1)", sm.block, sm.member),
					Severity: "error", Check: mkCheck(1),
				})
			}
		}
	}
	findings = append(findings, typedMemberFindings(capsule)...)

	if chain != nil {
		parent := chain["parent_capsule_id"]
		if !canonical.IsHexDigest(parent, digestAlg) {
			if canonical.IsHexDigest(parent, otherDigestAlg(digestAlg)) {
				findings = append(findings, Finding{
					Code:     "chain_digest_alg_mixed",
					Detail:   fmt.Sprintf("chain.parent_capsule_id is a %s Capsule ID under a %s Capsule; a chain never mixes digest algorithms (§5.4.4)", otherDigestAlg(digestAlg), digestAlg),
					Severity: "error", Check: mkCheck(1),
				})
			} else {
				findings = append(findings, Finding{
					Code:     "chain_parent_malformed",
					Detail:   fmt.Sprintf("chain.parent_capsule_id MUST be a %d-hex capsule_id (§5.4.4)", canonical.HexLength(digestAlg)),
					Severity: "error", Check: mkCheck(1),
				})
			}
		}
		if _, ok := chain["relation"]; !ok {
			findings = append(findings, Finding{
				Code:     "missing_required_field",
				Detail:   "chain.relation is REQUIRED when a chain block is present (§5.4.4)",
				Severity: "error", Check: mkCheck(1),
			})
		}
	}

	findings = append(findings, referenceChecks[1]...)

	// ---- Check 2: Identity --------------------------------------------------
	var recomputedID *string
	// Only a format, canonicalization or digest algorithm declaration stops the
	// computation (§6 check 1); a malformed capsule_id does not. A nil
	// recomputed ID already records that no computation was attempted, so do not
	// add a derived capsule_id_uncomputable finding for the same cause.
	if identityProfileValid {
		computed, err := canonical.ComputeCapsuleID(capsuleMap)
		if err != nil {
			var floatErr *canonical.FloatError
			var unsafeErr *canonical.UnsafeIntError
			// A float or unsafe integer is already reported structurally (check 1).
			if !errors.As(err, &floatErr) && !errors.As(err, &unsafeErr) {
				findings = append(findings, Finding{
					Code:     "capsule_id_uncomputable",
					Detail:   err.Error(),
					Severity: "error", Check: mkCheck(2),
				})
			}
		} else {
			recomputedID = &computed
			if carriesID && (!cidIsString || computed != cid) {
				findings = append(findings, Finding{
					Code:     "capsule_id_mismatch",
					Detail:   fmt.Sprintf("recomputed %s != carried %v", computed, carriedID),
					Severity: "error", Check: mkCheck(2),
				})
			}
		}
	}

	// ---- Check 3: Confirmed-effect binding ----------------------------------
	if effect.object {
		if effect.status.value == "confirmed" && !canonical.IsHexDigest(effect.responseDigest.value, digestAlg) {
			findings = append(findings, Finding{
				Code:     "confirmed_without_response",
				Detail:   fmt.Sprintf("effect.status 'confirmed' requires a %d-hex %s response_digest (§5.2)", canonical.HexLength(digestAlg), digestAlg),
				Severity: "error", Check: mkCheck(3),
			})
		}
	}

	effectMode := deriveEffectMode(effect, digestAlg)

	// ---- Check 4: Verdict/effect orthogonality ------------------------------
	var verdictClass string
	if disposition != nil {
		verdictClass, _ = disposition["verdict_class"].(string)
	}
	if neverDispatchVerdictClasses[verdictClass] && effectMode != "not_applicable" {
		findings = append(findings, Finding{
			Code: "verdict_effect_conflict",
			Detail: fmt.Sprintf(
				"verdict_class %q never dispatches, but derived effect_mode is %q (§5.4.2)",
				verdictClass, effectMode,
			),
			Severity: "error", Check: mkCheck(4),
		})
	}

	// An errored Capsule that carries no "effect" member at all does not say what
	// happened. That is reported, not refused, and never read as "nothing
	// happened": the derived effect_mode is not "not_applicable".
	_, hasEffectMember := capsuleMap["effect"]
	erroredWithoutEffect := verdictClass == "errored" && !hasEffectMember
	if erroredWithoutEffect {
		findings = append(findings, Finding{
			Code:     "errored_effect_unknown",
			Detail:   "verdict_class 'errored' without an effect: whether the effect happened is not known, and it may have happened in part (§5.4.2)",
			Severity: "info", Check: mkCheck(4),
		})
	} else if verdictClass == "errored" && effectMode != "dispatched_unconfirmed" {
		findings = append(findings, Finding{
			Code:     "verdict_effect_conflict",
			Detail:   fmt.Sprintf("verdict_class \"errored\" requires effect_mode \"dispatched_unconfirmed\", but derived effect_mode is %q (§5.4.2)", effectMode),
			Severity: "error", Check: mkCheck(4),
		})
	}

	// ---- Check 5: Effect-attestation matrix ---------------------------------
	ea := effect.attestation
	if effectMode == "confirmed" || effectMode == "dispatched_unconfirmed" {
		if ea == nil {
			findings = append(findings, Finding{
				Code:     "effect_attestation_missing",
				Detail:   fmt.Sprintf("effect_attestation REQUIRED for effect_mode %q (§5.2)", effectMode),
				Severity: "error", Check: mkCheck(5),
			})
		}
	} else { // not_applicable
		if ea != nil {
			findings = append(findings, Finding{
				Code:     "effect_attestation_present",
				Detail:   "effect_attestation MUST be absent for effect_mode 'not_applicable' (§5.2)",
				Severity: "error", Check: mkCheck(5),
			})
		}
	}

	// ---- Check 6: Chain semantics -------------------------------------------
	// The parent must be located in the store and, when the store holds it as
	// an object, validate: its capsule_id recomputes from its content
	// (§5.4.4), else chain_parent_invalid. The parent's other findings are its
	// own result's. A bare id string in the store is accepted as asserted by
	// the caller.
	if chain != nil {
		parent := chain["parent_capsule_id"]
		if store == nil {
			findings = append(findings, Finding{
				Code:     "chain_check_store_level",
				Detail:   "chain parent-existence and concurrent-supersedes are store-level checks (§6); not run without a store",
				Severity: "info", Check: mkCheck(6),
			})
		} else {
			parentStr, parentIsString := parent.(string)
			relation, _ := chain["relation"].(string)
			switch {
			case parentIsString && !parents.located(parentStr):
				findings = append(findings, Finding{
					Code:     "chain_parent_missing",
					Detail:   fmt.Sprintf("chain parent %s not found in the store (§6)", parentStr),
					Severity: "error", Check: mkCheck(6),
				})
			case parentIsString && parents.invalid(parentStr):
				findings = append(findings, Finding{
					Code:     "chain_parent_invalid",
					Detail:   fmt.Sprintf("chain parent %s is in the store but its content does not match that id (§6)", parentStr),
					Severity: "error", Check: mkCheck(6),
				})
			case parentIsString && relation == "supersedes":
				if parentCapsule := parents.valid(parentStr); parentCapsule != nil {
					findings = append(findings, deferralBindingFindings(boundRecordOf(capsuleMap), *parentCapsule, parents)...)
				} else {
					findings = append(findings, Finding{
						Code: "deferral_binding_not_evaluated",
						Detail: fmt.Sprintf(
							"chain parent %s is in the store only as an identifier or does not recompute; the deferral binding rule was not evaluated (§5.4.4)",
							parentStr,
						),
						Severity: "info", Check: mkCheck(6),
					})
				}
			}
		}
	}

	findings = append(findings, referenceChecks[6]...)

	// ---- Check 7: Assurance reconciliation ----------------------------------
	ledgerMode := "standalone"
	if chain != nil {
		ledgerMode = "chained"
	}
	derived := map[string]string{
		"effect_mode":      effectMode,
		"attestation_mode": "self_attested",
		"ledger_mode":      ledgerMode,
	}
	if erroredWithoutEffect {
		derived["effect_mode"] = "dispatched_unconfirmed"
	}
	derivedCrossPartyRung, hasCrossPartyRung := deriveCrossPartyRung(crossParty, digestAlg)
	if crossParty.object {
		derived["cross_party_rung"] = derivedCrossPartyRung
	}

	stated, _ := capsuleMap["assurance"].(map[string]interface{})
	if stated != nil {
		if sm, ok := stated["effect_mode"].(string); ok {
			if r, known := effectModeRank[sm]; known {
				if derived_r, ok := effectModeRank[derived["effect_mode"]]; ok && r > derived_r {
					findings = append(findings, Finding{
						Code:     "assurance_overclaim",
						Detail:   fmt.Sprintf("claimed effect_mode %q but verifier derived %q (§5.3)", sm, derived["effect_mode"]),
						Severity: "error", Check: mkCheck(7),
					})
				}
			}
		}
		if sa, ok := stated["attestation_mode"].(string); ok {
			if r, known := attestationRank[sa]; known {
				if r > attestationRank[derived["attestation_mode"]] {
					findings = append(findings, Finding{
						Code:     "assurance_overclaim",
						Detail:   fmt.Sprintf("claimed attestation_mode %q but no Receipt verified at this layer (§5.3)", sa),
						Severity: "info", Check: mkCheck(7),
					})
				}
			}
		}
		if sl, ok := stated["ledger_mode"].(string); ok {
			if r, known := ledgerModeRank[sl]; known {
				if r > ledgerModeRank[derived["ledger_mode"]] {
					findings = append(findings, Finding{
						Code:     "assurance_overclaim",
						Detail:   fmt.Sprintf("claimed ledger_mode %q but verifier derived %q (§5.3)", sl, derived["ledger_mode"]),
						Severity: "info", Check: mkCheck(7),
					})
				}
			}
		}
		if sc, ok := stated["cross_party_rung"].(string); ok {
			if r, known := crossPartyRungRank[sc]; known {
				derivedRank := 0
				if hasCrossPartyRung {
					derivedRank = crossPartyRungRank[derivedCrossPartyRung]
				}
				if r > derivedRank {
					findings = append(findings, Finding{
						Code:     "assurance_overclaim",
						Detail:   fmt.Sprintf("claimed cross_party_rung %q but verifier derived %q (§5.3 Cross-party assurance)", sc, derivedCrossPartyRung),
						Severity: "info", Check: mkCheck(7),
					})
				}
			}
		}
	}

	// ---- Check 8: Unknown registry values -----------------------------------
	for _, rf := range registryFields {
		blk, _ := capsuleMap[rf.block].(map[string]interface{})
		if blk == nil {
			continue
		}
		val, ok := blk[rf.member]
		if !ok || val == nil {
			continue
		}
		valStr, isStr := val.(string)
		if !isStr {
			continue // a type error, reported by check 1
		}
		seeded := regs[rf.reg]
		if !seeded[valStr] {
			findings = append(findings, Finding{
				Code: "unknown_registry_value",
				Detail: fmt.Sprintf("%s.%s=%q is not a seeded %s value; informational, not rejected (§12)",
					rf.block, rf.member, valStr, rf.reg),
				Severity: "info", Check: mkCheck(8),
			})
			if rf.reg == "effect_attestation" {
				findings = append(findings, Finding{
					Code:     "effect_attestation_graded_floor",
					Detail:   "unknown effect_attestation graded no stronger than 'runtime_claimed' (§5.2)",
					Severity: "info", Check: mkCheck(8),
				})
			}
		}
	}

	findings = append(findings, referenceChecks[8]...)

	// ---- Check 9: Provenance mode -------------------------------------------
	// A backfilled record's occurrence-time claim is capped at self-attested
	// unless a witnessed reference is cited (§5.3(bis) Provenance mode). Unlike
	// the informational overclaim treatment check 7 gives attestation_mode /
	// ledger_mode / cross_party_rung, a provenance_mode time-assurance overclaim
	// and the imported_at==source_asserted_at laundering shape both gate ok —
	// this profile treats them as falsifiable dishonesty claims, not merely
	// unverifiable ones.
	if pm, _ := capsuleMap["provenance_mode"].(map[string]interface{}); pm != nil {
		mode, modeIsStr := pm["mode"].(string)
		if !modeIsStr || !provenanceModes[mode] {
			findings = append(findings, Finding{
				Code:     "provenance_mode_invalid",
				Detail:   fmt.Sprintf("provenance_mode.mode MUST be one of backfilled|contemporaneous (§5.3(bis) Provenance mode); got %v", pm["mode"]),
				Severity: "error", Check: mkCheck(9),
			})
		} else {
			derived["provenance_mode"] = mode
		}

		if mode == "backfilled" {
			for _, req := range provenanceModeBackfilledFields {
				v, present := pm[req]
				if !present || v == nil || v == "" {
					findings = append(findings, Finding{
						Code:     "provenance_mode_missing_required_field",
						Detail:   fmt.Sprintf("provenance_mode.%s is REQUIRED when mode='backfilled' (§5.3(bis) Provenance mode)", req),
						Severity: "error", Check: mkCheck(9),
					})
				}
			}

			sourceRefRaw, sourceRefPresent := pm["source_ref"]
			if sourceRef, _ := sourceRefRaw.(map[string]interface{}); sourceRef != nil {
				for _, req := range []string{"type", "digest_alg", "digest"} {
					if v, ok := sourceRef[req].(string); !ok || v == "" {
						findings = append(findings, Finding{
							Code:     "provenance_mode_source_ref_malformed",
							Detail:   fmt.Sprintf("provenance_mode.source_ref.%s MUST be a non-empty string (§5.3(bis) Provenance mode)", req),
							Severity: "error", Check: mkCheck(9),
						})
					}
				}
				if formError := digestFormError(digestRefOf(sourceRefRaw)); formError != "" {
					findings = append(findings, Finding{
						Code:     "provenance_mode_source_ref_malformed",
						Detail:   fmt.Sprintf("provenance_mode.source_ref.%s (§5.3(bis) Provenance mode)", formError),
						Severity: "error", Check: mkCheck(9),
					})
				}
			} else if sourceRefPresent {
				findings = append(findings, Finding{
					Code:     "provenance_mode_source_ref_malformed",
					Detail:   "provenance_mode.source_ref MUST be a JSON object when present (§5.3(bis) Provenance mode)",
					Severity: "error", Check: mkCheck(9),
				})
			}

			for _, field := range []string{"source_asserted_at", "imported_at"} {
				valid := rfc3339.IsDateTime
				if field == "source_asserted_at" {
					valid = rfc3339.IsSourceTime
				}
				if v, _ := pm[field].(string); v != "" && !valid(v) {
					findings = append(findings, Finding{
						Code:     "provenance_mode_time_malformed",
						Detail:   fmt.Sprintf("provenance_mode.%s MUST be an RFC 3339 date-time (§5.3(bis) Provenance mode)", field),
						Severity: "error", Check: mkCheck(9),
					})
				}
			}

			// Laundering shape: an equal imported_at/source_asserted_at is exactly
			// the byte pattern that would make a backfilled import look
			// contemporaneous. Never treated as corroboration (§5.3(bis)).
			importedAt, importedAtIsStr := pm["imported_at"].(string)
			sourceAssertedAt, sourceAssertedAtIsStr := pm["source_asserted_at"].(string)
			if importedAtIsStr && sourceAssertedAtIsStr && importedAt == sourceAssertedAt {
				findings = append(findings, Finding{
					Code: "provenance_time_laundering_shape",
					Detail: "provenance_mode.imported_at equals source_asserted_at on a " +
						"backfilled record; this is the shape a laundering producer " +
						"would construct to make an import look contemporaneous " +
						"(§5.3(bis) Provenance mode)",
					Severity: "error", Check: mkCheck(9),
				})
			}

			timeRungRaw, timeRungPresent := pm["time_rung"]
			timeRung, timeRungIsStr := timeRungRaw.(string)
			if timeRungPresent && timeRungRaw != nil {
				if !timeRungIsStr || !timeRungs[timeRung] {
					findings = append(findings, Finding{
						Code:     "provenance_mode_invalid",
						Detail:   fmt.Sprintf("provenance_mode.time_rung MUST be one of self_attested|witnessed (§5.3(bis) Provenance mode); got %v", timeRungRaw),
						Severity: "error", Check: mkCheck(9),
					})
					timeRung, timeRungIsStr = "", false // unrecognized; excluded from the derived cap below
				}
			}

			// time_rung="witnessed" REQUIRES a well-formed references[] entry
			// citing corroborates_source_time (§5.3(bis), REGISTRY.md §11): its
			// digest_alg is one the profile defines and its digest has that
			// algorithm's form. The derived cap is rederived from that evidence,
			// never from the claim.
			hasCorroboration := false
			if rawRefs, ok := capsuleMap["references"].([]interface{}); ok {
				for _, r := range rawRefs {
					ref, _ := r.(map[string]interface{})
					if ref == nil {
						continue
					}
					purpose, _ := ref["citation_purpose"].(string)
					refType, _ := ref["type"].(string)
					digestAlg, _ := ref["digest_alg"].(string)
					if purpose == "corroborates_source_time" && refType != "" && canonical.IsHexDigest(ref["digest"], digestAlg) {
						hasCorroboration = true
						break
					}
				}
			}

			if timeRungIsStr && timeRung == "witnessed" && !hasCorroboration {
				findings = append(findings, Finding{
					Code: "provenance_time_rung_overclaim",
					Detail: "provenance_mode.time_rung='witnessed' claimed without a " +
						"well-formed references[] entry citing citation_purpose=" +
						"'corroborates_source_time' (§5.3(bis) Provenance mode)",
					Severity: "error", Check: mkCheck(9),
				})
			}

			if hasCorroboration {
				derived["provenance_time_rung"] = "witnessed"
			} else {
				derived["provenance_time_rung"] = "self_attested"
			}
		} else if mode == "contemporaneous" {
			var orphaned []string
			for _, f := range append(append([]string{}, provenanceModeBackfilledFields...), "time_rung") {
				if v, present := pm[f]; present && v != nil {
					orphaned = append(orphaned, f)
				}
			}
			if len(orphaned) > 0 {
				findings = append(findings, Finding{
					Code:     "provenance_mode_invalid",
					Detail:   fmt.Sprintf("provenance_mode fields %v are meaningful only when mode='backfilled' (§5.3(bis) Provenance mode)", orphaned),
					Severity: "error", Check: mkCheck(9),
				})
			}
		}
	}

	// domain and provenance: a string outside the seeded registry is
	// informational, never a rejection (REGISTRY §8, §9); any other type is
	// reported above. No numbered check covers them.
	for _, open := range []struct {
		field   string
		seeded  []string
		section int
	}{{"domain", registries.DomainValues, 8}, {"provenance", registries.ProvenanceValues, 9}} {
		value, isString := capsuleMap[open.field].(string)
		if isString && !slices.Contains(open.seeded, value) && !strings.HasPrefix(value, "x-") {
			findings = append(findings, Finding{
				Code:     open.field + "_unknown_value",
				Detail:   fmt.Sprintf("%s=%q is not a seeded value; informational, not rejected (§-02 REGISTRY §%d)", open.field, value, open.section),
				Severity: "info",
			})
		}
	}

	ok := true
	for _, f := range findings {
		if f.Severity == "error" {
			ok = false
			break
		}
	}
	return VerificationResult{OK: ok, Findings: findings, Assurance: derived, CapsuleID: recomputedID, DeclaredRetention: declared}
}

// defaultRegistriesOnce loads verify's private copy of the authoritative
// registry once per process; verify only reads it and never returns or mutates it.
var defaultRegistriesOnce = sync.OnceValues(registries.LoadAuthoritative)

// Verify runs Class 1 verification (§6) over a single Capsule. Never panics.
// store is the ledger of capsules for chain-level checks; nil means store-level
// checks are skipped. Its entries are Capsules, each of which counts as a
// chain parent only when its capsule_id recomputes from its content
// (chain_parent_invalid otherwise), or bare capsule_id strings, accepted as
// asserted by the caller.
// regs is the loaded registry map; nil means the registries are loaded from REGISTRY.md.
func Verify(capsule interface{}, store []interface{}, regs map[string]map[string]bool) VerificationResult {
	if regs == nil {
		var err error
		regs, err = defaultRegistriesOnce()
		if err != nil {
			return VerificationResult{
				OK: false,
				Findings: []Finding{{
					Code: "verifier_internal_error", Detail: err.Error(), Severity: "error",
				}},
			}
		}
	}
	return verifyOne(capsule, store, newParentIndex(store), regs)
}

// verifyOne is Verify over a loaded registry and store's index.
func verifyOne(capsule interface{}, store []interface{}, parents *parentIndex, regs map[string]map[string]bool) (result VerificationResult) {
	// The number walk and the identity check visit every member; a value
	// nested more than canonical.MaxNestingDepth levels deep, or one that
	// contains itself (only a value built in Go can), is refused before they
	// run, since neither an endless walk nor a stack overflow can be
	// recovered.
	if canonical.TooDeep(capsule) {
		return VerificationResult{
			OK: false,
			Findings: []Finding{{
				Code:     "verifier_internal_error",
				Detail:   "Capsule is nested too deeply or contains itself",
				Severity: "error",
			}},
		}
	}
	defer func() {
		if r := recover(); r != nil {
			result = VerificationResult{
				OK: false,
				Findings: []Finding{{
					Code:     "verifier_internal_error",
					Detail:   fmt.Sprintf("%v", r),
					Severity: "error",
				}},
			}
		}
	}()
	return verify(capsule, store, parents, regs)
}

// VerifyStore verifies a ledger of Capsules in order, running the store-level chain
// checks of §6/§5.4.4 (parent existence + concurrent-supersedes).
func VerifyStore(capsules []interface{}, regs map[string]map[string]bool) []VerificationResult {
	if regs == nil {
		var err error
		regs, err = defaultRegistriesOnce()
		if err != nil {
			out := make([]VerificationResult, len(capsules))
			for i := range out {
				out[i] = VerificationResult{
					OK: false,
					Findings: []Finding{{
						Code: "verifier_internal_error", Detail: err.Error(), Severity: "error",
					}},
				}
			}
			return out
		}
	}

	// One index for every Capsule, so each parent is validated once.
	parents := newParentIndex(capsules)

	results := make([]VerificationResult, len(capsules))
	for i, c := range capsules {
		results[i] = verifyOne(c, capsules, parents, regs)
	}

	// Concurrent-supersedes (§5.4.4): earliest supersedes over a given parent is
	// authoritative; any later one surfaces as an (info) finding. A supersedes
	// that violates the deferral binding rule, or names a parent that does not
	// recompute, does not close its parent, so it is not a candidate for the
	// earliest authoritative one.
	seenParent := make(map[string]bool)
	for i, c := range capsules {
		record := boundRecordOf(c)
		if record.relation != "supersedes" {
			continue
		}
		if hasUnclosingFinding(results[i].Findings) {
			continue
		}
		parent := record.parentID.value
		if parent == "" {
			continue
		}
		if seenParent[parent] {
			results[i].Findings = append(results[i].Findings, Finding{
				Code: "concurrent_supersedes",
				Detail: fmt.Sprintf(
					"a later supersedes over parent %s; the earliest is authoritative (§5.4.4)",
					parent,
				),
				Severity: "info", Check: mkCheck(6),
			})
		} else {
			seenParent[parent] = true
		}
	}

	// Duplicates (§5.3(bis) Provenance mode; REGISTRY.md §6): a duplicates-linked
	// pair is counted once, the contemporaneous parent governing. Parent
	// existence is already checked generically by check 6 (chain_parent_missing);
	// this pass records the collapse and flags — informationally, since intent
	// cannot be verified structurally — a parent that is itself backfilled,
	// since "duplicates" is defined to cite the contemporaneous record. A
	// parent that is chain_parent_invalid collapses nothing.
	for i, c := range capsules {
		record := boundRecordOf(c)
		if record.relation != "duplicates" {
			continue
		}
		parentID := record.parentID.value
		if !record.parentID.ok || parents.invalid(parentID) {
			continue
		}
		results[i].Findings = append(results[i].Findings, Finding{
			Code: "duplicate_collapsed",
			Detail: fmt.Sprintf(
				"chain.relation='duplicates' over parent %s; verifiers and "+
					"downstream evidence evaluators MUST count this pair once, the "+
					"contemporaneous parent governing (§5.3(bis) Provenance mode)",
				parentID,
			),
			Severity: "info", Check: mkCheck(9),
		})
		if parent := parents.valid(parentID); parent != nil {
			if parent.provenanceMode == "backfilled" {
				results[i].Findings = append(results[i].Findings, Finding{
					Code: "duplicate_parent_not_contemporaneous",
					Detail: fmt.Sprintf(
						"chain.relation='duplicates' parent %s is itself "+
							"provenance_mode.mode='backfilled'; 'duplicates' is defined to "+
							"cite the contemporaneous record (§5.3(bis) Provenance mode)",
						parentID,
					),
					Severity: "info", Check: mkCheck(9),
				})
			}
		}
	}
	return results
}

// StringSet converts a string map key to a sorted slice, for display.
func StringSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// FindingKey returns (check, severity, code) as a tuple string for comparison.
func FindingKey(f Finding) string {
	check := "null"
	if f.Check != nil {
		check = fmt.Sprintf("%d", *f.Check)
	}
	return fmt.Sprintf("%s|%s|%s", check, f.Severity, f.Code)
}

// DecodeCapsuleJSON decodes one JSON value into an interface{} with json.Number
// for numbers (preserving integer/float distinction). It rejects trailing data
// after the value, invalid UTF-8, unpaired surrogate escapes and an object, at
// any depth, that holds one member name twice, which encoding/json would
// otherwise ignore, replace with U+FFFD or resolve to the last member.
func DecodeCapsuleJSON(data []byte) (interface{}, error) { //nolint:antislop // exported decoder of one arbitrary JSON value
	if err := canonical.CheckJSONText(data); err != nil {
		return nil, err
	}
	var v interface{}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data after JSON value")
	}
	if canonical.TooDeep(v) {
		return nil, fmt.Errorf("JSON nested more than %d levels deep", canonical.MaxNestingDepth)
	}
	if err := canonical.CheckMemberNames(data, v); err != nil {
		return nil, err
	}
	return v, nil
}

// hasUnclosingFinding reports whether a supersedes carrying findings leaves
// its parent open.
func hasUnclosingFinding(findings []Finding) bool {
	for _, f := range findings {
		if deferralBindingCodes[f.Code] || f.Code == "chain_parent_invalid" {
			return true
		}
	}
	return false
}
