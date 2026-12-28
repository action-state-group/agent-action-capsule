// SPDX-License-Identifier: BSD-3-Clause
// Package disclosure builds and verifies Agent Action Capsule Disclosure Envelopes.
package disclosure

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/agent-action-capsule/go/registries"
	"github.com/action-state-group/agent-action-capsule/go/verify"
)

// Disclosure finding codes, shared with the Python and TypeScript verifiers.
const (
	// Match: the disclosed preimage's JSON-DIGEST equals the committed digest.
	Match = "disclosure_match"
	// Mismatch: the digests differ, or the preimage cannot be digested.
	Mismatch = "disclosure_mismatch"
	// Unchecked is a member under a commitment mark this reader does not
	// know: it was not compared.
	Unchecked = "disclosure_unchecked"
	// Ineligible: the member name is not in the disclosure-eligible registry (DE-1).
	Ineligible = "disclosure_ineligible_field"
	// NoCommittedDigest: the Capsule carries no 64-hex digest at the member's
	// registered path (DE-2).
	NoCommittedDigest = "disclosure_no_committed_digest"
)

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Finding is one DE-1 through DE-3 result for a disclosed member.
type Finding struct {
	Member string `json:"member"`
	Code   string `json:"code"`
}

// Result keeps Class-1 and disclosure verification results independent.
type Result struct {
	CapsuleResult      verify.VerificationResult `json:"capsule_result"`
	DisclosureFindings []Finding                 `json:"disclosure_findings"`
}

// DisclosuresChecked returns the number of members presented for disclosure.
func (r Result) DisclosuresChecked() int { return len(r.DisclosureFindings) }

// DisclosuresMatched returns the number whose recomputed digest matched.
func (r Result) DisclosuresMatched() int {
	count := 0
	for _, finding := range r.DisclosureFindings {
		if finding.Code == Match {
			count++
		}
	}
	return count
}

// OK is true only when Class 1 passes and every presented disclosure matches.
func (r Result) OK() bool {
	if !r.CapsuleResult.OK {
		return false
	}
	for _, finding := range r.DisclosureFindings {
		if finding.Code != Match {
			return false
		}
	}
	return true
}

// Verify performs Class-1 verification over the embedded Capsule and DE-1
// through DE-3 over disclosures. It never panics for malformed input.
func Verify(envelope interface{}, regs map[string]map[string]bool) Result {
	top, ok := envelope.(map[string]interface{})
	if !ok {
		return Result{CapsuleResult: verify.Verify(envelope, nil, regs)}
	}
	capsule := top["capsule"]
	result := Result{CapsuleResult: verify.Verify(capsule, nil, regs)}
	disclosures, ok := top["disclosures"].(map[string]interface{})
	if !ok {
		return result
	}

	members := make([]string, 0, len(disclosures))
	for member := range disclosures {
		members = append(members, member)
	}
	sort.Strings(members)
	for _, member := range members {
		value := disclosures[member]
		path, eligible := registries.DisclosureEligibleFields[member]
		if !eligible {
			result.DisclosureFindings = append(result.DisclosureFindings, Finding{member, Ineligible})
			continue
		}
		stored, _ := committedDigest(capsule, path)
		if !hex64.MatchString(stored) {
			result.DisclosureFindings = append(result.DisclosureFindings, Finding{member, NoCommittedDigest})
			continue
		}
		if refused := CommitmentFinding(capsule, member, value); refused != "" {
			result.DisclosureFindings = append(result.DisclosureFindings, Finding{member, refused})
			continue
		}
		var computed string
		var err error
		computed, err = canonical.JSONDigest(value)
		code := Mismatch
		if err == nil && computed == stored {
			code = Match
		}
		result.DisclosureFindings = append(result.DisclosureFindings, Finding{member, code})
	}
	return result
}

// Build constructs a Disclosure Envelope from a Capsule and disclosed member
// preimages. It rejects DE-1-ineligible members, DE-2 missing commitments, and
// DE-3 digest mismatches using the verifier's finding codes, for the first
// failing member in sorted order. The envelope's own JSON text nests at most
// canonical.MaxNestingDepth levels (capsule draft, Conventions). The envelope
// adds two levels around a preimage (disclosures and the envelope object) and
// one around the Capsule, so a preimage nested more than MaxNestingDepth-2
// levels, or a Capsule more than MaxNestingDepth-1, is refused as Mismatch (for
// the Capsule with the detail "capsule") and no envelope is built that a
// strict reader of its text would refuse. It does not read stores, ledgers, or
// producer packages.
func Build(capsule map[string]interface{}, disclosures map[string]interface{}) (map[string]interface{}, error) {
	members := make([]string, 0, len(disclosures))
	for member := range disclosures {
		members = append(members, member)
	}
	sort.Strings(members)
	for _, member := range members {
		value := disclosures[member]
		path, eligible := registries.DisclosureEligibleFields[member]
		if !eligible {
			return nil, fmt.Errorf("%s: %s", Ineligible, member)
		}
		stored, ok := committedDigest(capsule, path)
		if !ok || !hex64.MatchString(stored) {
			return nil, fmt.Errorf("%s: %s", NoCommittedDigest, member)
		}
		if refused := CommitmentFinding(capsule, member, value); refused != "" {
			return nil, fmt.Errorf("%s: %s", refused, member)
		}
		computed, err := canonical.JSONDigest(value)
		if err != nil || computed != stored {
			return nil, fmt.Errorf("%s: %s", Mismatch, member)
		}
		// TooDeep first, as a bounded walk that stops a deep or self-containing
		// value before it is expanded to text; then the text a reader would get.
		wrapped := map[string]interface{}{"disclosures": map[string]interface{}{member: value}}
		if unsafeNesting(wrapped) || !serializesAndReadsBack(wrapped) {
			return nil, fmt.Errorf("%s: %s", Mismatch, member)
		}
	}
	wrappedCapsule := map[string]interface{}{"capsule": capsule}
	if unsafeNesting(wrappedCapsule) || !serializesAndReadsBack(wrappedCapsule) {
		return nil, fmt.Errorf("%s: capsule", Mismatch)
	}
	return map[string]interface{}{"capsule": capsule, "disclosures": disclosures}, nil
}

// unsafeNesting reports whether value nests more than canonical.MaxNestingDepth
// levels or holds anything but what a JSON decoder produces: nil, bool, string,
// json.Number, the plain predeclared numeric types, map[string]interface{} and
// []interface{}. Any other type is refused by its exact type, named types and
// types with their own MarshalJSON included, because encoding/json would call
// their methods or expand them in ways this walk cannot bound. It is one
// depth-first walk that stops at the first problem, so a value that contains
// itself, or shares a subtree that would expand to an exponential number of
// paths, is refused before json.Marshal sees it. An empty nil slice counts as
// a level although json writes null: at the exact limit that refuses an
// envelope a reader would accept, the safe side for a producer.
func unsafeNesting(value interface{}) bool {
	type item struct {
		node  interface{}
		depth int
	}
	stack := []item{{value, 0}}
	for len(stack) != 0 {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch typed := top.node.(type) {
		case map[string]interface{}:
			if top.depth >= canonical.MaxNestingDepth {
				return true
			}
			for _, member := range typed {
				stack = append(stack, item{member, top.depth + 1})
			}
		case []interface{}:
			if top.depth >= canonical.MaxNestingDepth {
				return true
			}
			for _, member := range typed {
				stack = append(stack, item{member, top.depth + 1})
			}
		case nil, bool, string, json.Number, float64, float32,
			int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		default:
			return true
		}
	}
	return false
}

// serializesAndReadsBack reports whether value has a JSON text and the strict
// reader (nesting limit included) accepts it. The judgement is of the text
// encoding/json writes, so an invalid json.Number is refused.
func serializesAndReadsBack(value interface{}) bool {
	text, err := json.Marshal(value)
	if err != nil {
		return false
	}
	_, err = evidencerequest.DecodeJSON(text)
	return err == nil
}

func committedDigest(value interface{}, path string) (string, bool) {
	current, ok := value.(map[string]interface{})
	if !ok {
		return "", false
	}
	parts := strings.Split(path, ".")
	for _, member := range parts[:len(parts)-1] {
		next, ok := current[member].(map[string]interface{})
		if !ok {
			return "", false
		}
		current = next
	}
	stored, ok := current[parts[len(parts)-1]].(string)
	return stored, ok
}
