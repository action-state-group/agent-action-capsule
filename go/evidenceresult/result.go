// SPDX-License-Identifier: BSD-3-Clause

// Package evidenceresult is the Go gate for an Evidence Result v0 document
// (spec/evidence-result-v0.md). It runs what the Python reference,
// schemas/check_evidence_result_examples.py, runs over the same document:
// the companion JSON Schema, then the cross-element rules the schema cannot
// express (sections 3, 4, 4.1 to 4.3 and 7.1), and returns the claims as a
// consumer reads them. The conformance cases are vectors/evidence-result/.
package evidenceresult

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"sync"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/internal/ecmaregexp"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The schema is schemas/evidence-result-v0.json of this repository, copied
// because go:embed cannot reach outside the module; TestSchemaIsTheRepositorys
// holds the copy byte-equal to it.
//
//go:embed evidence-result-v0.json
var schemaBytes []byte

const (
	// Version is the document's result_version.
	Version = "evidence-result-v0"
	// SchemaID is the schema's $id.
	SchemaID = "https://agentactioncapsule.org/schemas/evidence-result-v0.json"

	// The claim types of section 4.1. An absent type is a requirement claim.
	TypeRequirement = "requirement"
	TypeReconcile   = "reconcile"
	TypeClose       = "close"
	TypeCalibration = "calibration"
)

// Schema returns the embedded schema's bytes.
func Schema() []byte { return bytes.Clone(schemaBytes) }

var compiled struct {
	sync.Once
	schema *jsonschema.Schema
	err    error
}

// compiledSchema compiles the embedded schema once. Formats are annotations,
// as in the Python reference (draft 2020-12's default): generated_at is held
// to RFC 3339 by the applicability rule, when a claim is dated, not by the
// schema.
func compiledSchema() (*jsonschema.Schema, error) {
	compiled.Do(func() {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemaBytes))
		if err != nil {
			compiled.err = err
			return
		}
		compiler := jsonschema.NewCompiler()
		compiler.UseRegexpEngine(ecmaRegexp)
		if err = compiler.AddResource(SchemaID, doc); err != nil {
			compiled.err = err
			return
		}
		compiled.schema, compiled.err = compiler.Compile(SchemaID)
	})
	return compiled.schema, compiled.err
}

// ecmaRegexp reads schema patterns as ECMA-262 does; shared with
// go/evidenceplan.
var ecmaRegexp = ecmaregexp.Compile

// Decode reads one Result document from its JSON text: one JSON object, its
// numbers kept as json.Number, refusing invalid UTF-8, unpaired surrogate
// escapes and trailing data.
func Decode(raw []byte) (map[string]interface{}, error) {
	value, err := decodeJSONText(raw)
	if err != nil {
		return nil, fmt.Errorf("result is not one JSON text: %w", err)
	}
	doc, ok := value.(map[string]interface{})
	if !ok {
		return nil, errors.New("result must be a JSON object")
	}
	return doc, nil
}

// DecodeRecords reads the record headers a Result's close claims cite (the
// `.records.json` sidecar of vectors/evidence-result/, or the records a
// bundle carries): one JSON array of objects, decoded as Decode does.
func DecodeRecords(raw []byte) ([]map[string]interface{}, error) {
	value, err := decodeJSONText(raw)
	if err != nil {
		return nil, fmt.Errorf("records are not one JSON text: %w", err)
	}
	items, ok := value.([]interface{})
	if !ok {
		return nil, errors.New("records must be a JSON array")
	}
	records := make([]map[string]interface{}, len(items))
	for i, item := range items {
		if records[i], ok = item.(map[string]interface{}); !ok {
			return nil, fmt.Errorf("records[%d] must be a JSON object", i)
		}
	}
	return records, nil
}

func decodeJSONText(raw []byte) (interface{}, error) {
	if err := canonical.CheckJSONText(raw); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value interface{}
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("trailing data after the JSON value")
	}
	return value, nil
}

// Error is a refused Result: every finding, so a producer fixes the document
// once. Schema findings come alone, since the cross-element rules read a
// schema-valid document.
type Error struct {
	// Schema is true when the schema refused the document.
	Schema   bool
	Findings []string
	// Claims says which claim each finding is about: Claims[i] is the index
	// in the document's claims of the claim Findings[i] is about, or -1 for
	// a finding about no single claim, such as a count, a coverage_report
	// row or a supplied record. Findings quote text the document chose; an
	// index is safe to show without it.
	Claims []int
}

// noClaim is the claim index of a finding about no single claim.
const noClaim = -1

// finding is one line of Error.Findings and its entry in Error.Claims.
type finding struct {
	claim int
	text  string
}

// about is a finding about the claim at index claim, or noClaim.
func about(claim int, format string, args ...interface{}) finding {
	return finding{claim, fmt.Sprintf(format, args...)}
}

func refuse(schema bool, findings []finding) *Error {
	e := &Error{Schema: schema}
	for _, f := range findings {
		e.Findings = append(e.Findings, f.text)
		e.Claims = append(e.Claims, f.claim)
	}
	return e
}

func (e *Error) Error() string {
	if e.Schema {
		return "the Result does not satisfy " + Version + ": " + strings.Join(e.Findings, "; ")
	}
	return "the Result does not cross-check: " + strings.Join(e.Findings, "; ")
}

// Claim is one claim as the gate read it.
type Claim struct {
	Index          int
	ID             string
	Type           string // TypeRequirement when the document omits it
	ContractRef    string
	RequirementRef string
	Sufficiency    string
	Verdict        string
	// AppliesFrom is the claim's applies_from, or empty. InForce is false
	// for a later claim (section 4.3): its verdict is readiness, and it is
	// in no bucket and no coverage count.
	AppliesFrom string
	InForce     bool
	// OutOfScopeAllowed is the requirement's copied out_of_scope switch
	// (section 4.2): the fourth bucket is present exactly when a claim
	// carries it.
	OutOfScopeAllowed bool
	// Reason is the claim's reason token, or empty (section 4.4): the
	// producer's statement, display-only. No rule in this package reads it.
	Reason string
	// SubjectBundle is subject_bundle.digest, or empty (section 4.5): the
	// bundle digest of the Evidence Bundle the producer names as showing the
	// claim's subject. Display-only: no rule in this package reads it, and a
	// Result checks without the Bundle.
	SubjectBundle string
	// Evidence is evidence[].digest in order; CarrierEvidence is
	// presentation.evidence[].digest when the carrier is a disclosure.
	Evidence        []string
	CarrierEvidence []string
	Close           *Close     // when Type is TypeClose
	Reconcile       *Reconcile // when Type is TypeReconcile
}

// Close is a close claim's body. State has been recomputed from the records'
// links and equals the stated close_state.
type Close struct {
	State       string
	Ref         string // close_ref.digest
	Peer        string
	PeerRef     string // peer_close_ref.digest, or empty
	PeriodStart string
	PeriodEnd   string
}

// Reconcile is a reconcile claim's body.
type Reconcile struct {
	Peer        string
	Tallies     map[string]*big.Int
	PeriodStart string
	PeriodEnd   string
}

// Check is the whole gate. It validates doc (as Decode returns it) against
// the schema, then runs the cross-element rules: claim ids are unique;
// every in-force claim sits in the bucket of its verdict and a later one in
// none; the claims of one requirement agree on out_of_scope_allowed and
// applies_from; the coverage counts and not_yet_in_force recompute from the
// claims; every reconcile claim's sufficiency is the one its tallies give;
// requirements_covered lists every claimed requirement and no more
// unclaimed ones than excluded_not_applicable; a coverage_report's rows and
// summary recompute; every close claim's state is recomputed from the
// inbound links of the records it cites; and every calibration claim cites
// exactly one calibration-summary/v1 record and otherwise only
// human-rating/v1 records. records are the cited records as a bundle
// carries them directly, each keyed by its JSON digest (the reference
// checkers' input); a close or calibration claim citing a record not among
// them is refused, never skipped. A Result whose claims cite records by
// another digest, such as a Capsule ID, is checked with CheckRecords.
func Check(doc map[string]interface{}, records []map[string]interface{}) ([]Claim, error) {
	return check(doc, func() ([]Record, []finding) { return directRecords(records) })
}

// CheckRecords is Check over records keyed by the digest the Result cites
// them by, each with the payload it discloses or marked withheld (Record;
// section 4.1). It lets a caller check a Result whose claims cite Capsules
// by Capsule ID, or evidence-book records of published Capsules by the
// carried Capsule's ID. Two entries for one digest that disagree are
// refused.
func CheckRecords(doc map[string]interface{}, records []Record) ([]Claim, error) {
	return check(doc, func() ([]Record, []finding) { return records, nil })
}

// check runs the gate; records is called only when a close or calibration
// claim needs the cited records, so a Result without one never digests them.
func check(doc map[string]interface{}, records func() ([]Record, []finding)) ([]Claim, error) {
	schema, err := compiledSchema()
	if err != nil {
		return nil, fmt.Errorf("compiling the %s schema: %w", Version, err)
	}
	if err := schema.Validate(map[string]interface{}(doc)); err != nil {
		var invalid *jsonschema.ValidationError
		if !errors.As(err, &invalid) {
			return nil, err
		}
		return nil, refuse(true, schemaFindings(invalid))
	}
	claims, findings := readClaims(doc)
	findings = append(findings, revisionFindings(doc, claims)...)
	findings = append(findings, coverageFindings(doc)...)
	findings = append(findings, reconcileFindings(claims)...)
	for _, claim := range claims {
		if claim.Type == TypeClose || claim.Type == TypeCalibration {
			supplied, recordFindings := records()
			index, indexFindings := indexRecords(supplied)
			findings = append(findings, recordFindings...)
			findings = append(findings, indexFindings...)
			findings = append(findings, closeFindings(doc, claims, index)...)
			findings = append(findings, calibrationFindings(claims, index)...)
			break
		}
	}
	if len(findings) > 0 {
		return nil, refuse(false, findings)
	}
	return claims, nil
}

// schemaFindings is one line per failing keyword, at its instance location.
func schemaFindings(invalid *jsonschema.ValidationError) []finding {
	var out []finding
	seen := map[string]bool{}
	for _, unit := range invalid.BasicOutput().Errors {
		if unit.Error == nil {
			continue
		}
		line := "at " + unitLocation(unit.InstanceLocation) + ": " + unit.Error.String()
		if !seen[line] {
			seen[line] = true
			out = append(out, finding{claimAt(unit.InstanceLocation), line})
		}
	}
	if len(out) == 0 {
		out = append(out, finding{noClaim, invalid.Error()})
	}
	return out
}

// claimAt is the index of the claim a JSON Pointer points at or into, or
// noClaim.
func claimAt(location string) int {
	rest, ok := strings.CutPrefix(location, "/claims/")
	if !ok {
		return noClaim
	}
	token, _, _ := strings.Cut(rest, "/")
	index, err := strconv.Atoi(token)
	if err != nil {
		return noClaim
	}
	return index
}

func unitLocation(location string) string {
	if location == "" {
		return "/"
	}
	return location
}

// readClaims reads a schema-valid document's claims and checks claim id
// uniqueness (section 4: normative, not schema-enforced).
func readClaims(doc map[string]interface{}) ([]Claim, []finding) {
	raw, _ := doc["claims"].([]interface{})
	claims := make([]Claim, 0, len(raw))
	var findings []finding
	first := map[string]int{}
	for i, item := range raw {
		object, _ := item.(map[string]interface{})
		claim := Claim{Index: i, Type: TypeRequirement, InForce: true}
		claim.ID, _ = object["id"].(string)
		if typ, ok := object["type"].(string); ok {
			claim.Type = typ
		}
		claim.ContractRef, _ = object["contract_ref"].(string)
		claim.RequirementRef, _ = object["requirement_ref"].(string)
		claim.Sufficiency, _ = object["sufficiency"].(string)
		claim.Verdict, _ = object["verdict"].(string)
		claim.AppliesFrom, _ = object["applies_from"].(string)
		claim.OutOfScopeAllowed, _ = object["out_of_scope_allowed"].(bool)
		claim.Reason, _ = object["reason"].(string)
		if ref, ok := object["subject_bundle"].(map[string]interface{}); ok {
			claim.SubjectBundle, _ = ref["digest"].(string)
		}
		claim.Evidence = digests(object["evidence"])
		if presentation, ok := object["presentation"].(map[string]interface{}); ok && presentation["kind"] == "disclosure" {
			claim.CarrierEvidence = digests(presentation["evidence"])
		}
		if body, ok := object["close"].(map[string]interface{}); ok {
			c := &Close{}
			c.State, _ = body["close_state"].(string)
			c.Peer, _ = body["peer"].(string)
			c.Ref = digestOf(body["close_ref"])
			c.PeerRef = digestOf(body["peer_close_ref"])
			c.PeriodStart, c.PeriodEnd = period(body)
			claim.Close = c
		}
		if body, ok := object["reconcile"].(map[string]interface{}); ok {
			r := &Reconcile{Tallies: map[string]*big.Int{}}
			r.Peer, _ = body["peer"].(string)
			tallies, _ := body["tallies"].(map[string]interface{})
			for state, count := range tallies {
				// The schema admits any integer value (7, 7.0, 1e100), so a
				// tally is read exactly, never truncated to a machine word.
				if n, ok := number(count); ok && n.IsInt() {
					r.Tallies[state] = new(big.Int).Set(n.Num())
				}
			}
			r.PeriodStart, r.PeriodEnd = period(body)
			claim.Reconcile = r
		}
		if at, dup := first[claim.ID]; dup {
			findings = append(findings, about(i, "claims[%d].id %q duplicates claims[%d]; claim ids are unique within a Result", i, claim.ID, at))
		} else {
			first[claim.ID] = i
		}
		claims = append(claims, claim)
	}
	return claims, findings
}

func digestOf(ref interface{}) string {
	object, _ := ref.(map[string]interface{})
	digest, _ := object["digest"].(string)
	return digest
}

func digests(refs interface{}) []string {
	items, _ := refs.([]interface{})
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, digestOf(item))
	}
	return out
}

func period(body map[string]interface{}) (start, end string) {
	p, _ := body["period"].(map[string]interface{})
	start, _ = p["start"].(string)
	end, _ = p["end"].(string)
	return start, end
}
