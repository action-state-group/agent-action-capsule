// SPDX-License-Identifier: BSD-3-Clause

package evidenceresult

import (
	"fmt"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/disclosure"
	"github.com/action-state-group/agent-action-capsule/go/verify"
)

// The two forms a disclosed member carries a Result in (ts/docs/result-root.md,
// "Two carriers of the root").
const (
	// FormPayload: the member is the Result document itself, named by its
	// result_version.
	FormPayload = "payload"
	// FormBook: the member is an evidence-book record header of record_type
	// RecordTypeResult, and the document is its statement.
	FormBook = "book"
)

const (
	// RecordTypeResult is the record_type of an evidence-book record header
	// whose statement is a Result document.
	RecordTypeResult = "evidence_result"
	// RecordHeaderMember is one implementation's member, not an AAC member:
	// the top-level capsule member through which the evidencebook library
	// carries the record header of a record its caller sealed. Such a record
	// discloses its own agent_input, never a header, so only the payload form
	// applies to it.
	RecordHeaderMember = "evidence_record_header"
)

// Carrier is one disclosed member of a record that carries a Result.
type Carrier struct {
	CapsuleID string
	// Member is "agent_output" or "agent_input".
	Member string
	// Form is FormPayload or FormBook.
	Form string
	// Document is the Result as carried: the member itself in payload form,
	// the header's statement in book form, which may be absent (nil) or not a
	// JSON object.
	Document interface{}
}

// Root is the one Result a bundle is rooted on, as RootOf establishes it.
type Root struct {
	CapsuleID string
	Member    string
	Form      string
	// Document is the carried Result document. RootOf does not validate it;
	// Check does.
	Document map[string]interface{}
}

// RootErrorKind names why RootOf refused a bundle.
type RootErrorKind string

// The RootOf refusals, in the order RootOf checks them.
const (
	// RootBundleMalformed: the bundle is not an object with a records array
	// and a disclosures object.
	RootBundleMalformed RootErrorKind = "bundle_malformed"
	// RootNotSupplied: no record carries the bundle's root id.
	RootNotSupplied RootErrorKind = "root_not_supplied"
	// RootFailedVerification: the root's record is supplied but its identity
	// did not verify.
	RootFailedVerification RootErrorKind = "root_failed_verification"
	// RootNotResult: no verified member of the root carries a Result;
	// NotResult says what the root does carry.
	RootNotResult RootErrorKind = "not_result"
	// RootBothMembers: the root carries a Result in both agent_output and
	// agent_input; Carriers holds both.
	RootBothMembers RootErrorKind = "both_members"
	// RootSecondCarrier: another verified record carries a Result too;
	// Carriers holds every other carrier, in bundle record order.
	RootSecondCarrier RootErrorKind = "second_carrier"
	// RootStatementMissing: the root is a book-form Result whose header's
	// statement is not a JSON object.
	RootStatementMissing RootErrorKind = "statement_missing"
)

// NotResultReason says what a root that carries no Result carries instead.
type NotResultReason string

// The not_result reasons.
const (
	// NothingDisclosed: neither agent_output nor agent_input of the root is a
	// verified disclosure, and the root carries no inline header.
	NothingDisclosed NotResultReason = "nothing_disclosed"
	// OtherRecordType: the root's record header (HeaderMember) is of another
	// record_type (RecordType).
	OtherRecordType NotResultReason = "other_record_type"
	// OtherDocument: a disclosed member (Member) is a document with a string
	// spec_version (SpecVersion).
	OtherDocument NotResultReason = "other_document"
	// NoCarrier: something is disclosed, but nothing names itself a Result.
	NoCarrier NotResultReason = "no_carrier"
)

// NotResult describes a root that carries no Result, for a caller wording its
// own refusal.
type NotResult struct {
	Reason NotResultReason
	// HeaderMember is RecordHeaderMember or "agent_input" (OtherRecordType).
	HeaderMember string
	// RecordType is the header's record_type (OtherRecordType), "" when it
	// has none or an empty one.
	RecordType string
	// Member and SpecVersion name the document (OtherDocument).
	Member      string
	SpecVersion string
}

// RootError is RootOf's refusal. Its Error text is a default; callers word
// their own from the fields.
type RootError struct {
	Kind RootErrorKind
	// CapsuleID is the bundle's root id, "" when it has none.
	CapsuleID string
	// NotResult is set for RootNotResult.
	NotResult *NotResult
	// Carriers is set for RootBothMembers and RootSecondCarrier.
	Carriers []Carrier
}

func (e *RootError) Error() string {
	switch e.Kind {
	case RootBundleMalformed:
		return "bundle must contain a records array, and disclosures must be an object when present"
	case RootNotSupplied:
		return fmt.Sprintf("root record %s not supplied", e.CapsuleID)
	case RootFailedVerification:
		return fmt.Sprintf("root record %s failed verification", e.CapsuleID)
	case RootNotResult:
		return fmt.Sprintf("root %s is not a Result v0: %s", e.CapsuleID, e.NotResult.describe())
	case RootBothMembers:
		return fmt.Sprintf("root %s carries a Result v0 in both agent_output and agent_input; a bundle has exactly one headline document", e.CapsuleID)
	case RootSecondCarrier:
		others := make([]string, len(e.Carriers))
		for i, c := range e.Carriers {
			others[i] = c.CapsuleID + " (" + c.Member + ")"
		}
		return fmt.Sprintf("bundle carries %d Result v0 documents: root %s and %s; a bundle has exactly one headline document", len(e.Carriers)+1, e.CapsuleID, strings.Join(others, ", "))
	case RootStatementMissing:
		return fmt.Sprintf("root %s is not a Result v0: agent_input.statement is not an object on the %s record header", e.CapsuleID, RecordTypeResult)
	}
	return string(e.Kind)
}

func (n *NotResult) describe() string {
	if n == nil {
		return "no Result"
	}
	switch n.Reason {
	case NothingDisclosed:
		return "the bundle discloses nothing for it"
	case OtherRecordType:
		// An empty or missing record_type reads as none, in both languages.
		if n.RecordType == "" {
			return fmt.Sprintf("%s is a book record header with no record_type, not %q", n.HeaderMember, RecordTypeResult)
		}
		return fmt.Sprintf("%s is a book record header of record_type %q, not %q", n.HeaderMember, n.RecordType, RecordTypeResult)
	case OtherDocument:
		return fmt.Sprintf("its %s is a %s document", n.Member, n.SpecVersion)
	}
	return fmt.Sprintf("no disclosed member carries an %s document or an %s record header", Version, RecordTypeResult)
}

// view is the part of a verified bundle the gate reads: the record instance
// the verifier accepted for each id whose identity verified, and each
// member's payload only when its disclosure matched (the TypeScript
// VerifiedBundleContext).
type view struct {
	records map[string]map[string]interface{}
	order   []string
	overlay map[string]interface{}
	status  map[[2]string]string
}

func newView(top map[string]interface{}, result bundle.VerificationResult) view {
	v := view{records: map[string]map[string]interface{}{}, status: map[[2]string]string{}}
	v.overlay, _ = top["disclosures"].(map[string]interface{})
	list, _ := top["records"].([]interface{})
	count := map[string]int{}
	for _, raw := range list {
		if record, ok := raw.(map[string]interface{}); ok {
			if id, ok := record["capsule_id"].(string); ok {
				count[id]++
			}
		}
	}
	for _, raw := range list {
		record, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		id, ok := record["capsule_id"].(string)
		if !ok || v.records[id] != nil {
			continue
		}
		capsule, present := result.CapsuleResults[id]
		if !present || !capsule.OK || capsule.CapsuleID == nil || *capsule.CapsuleID != id {
			continue
		}
		// With a duplicated id the verifier keeps the first instance that
		// verifies on its own, but CapsuleResults holds only one result per
		// id; check this instance itself so a failed copy is never read.
		if count[id] > 1 {
			own := verify.Verify(record, nil, nil)
			if !own.OK || own.CapsuleID == nil || *own.CapsuleID != id {
				continue
			}
		}
		v.records[id] = record
		v.order = append(v.order, id)
	}
	for _, d := range result.Disclosures {
		v.status[[2]string{d.CapsuleID, d.Member}] = d.Status
	}
	return v
}

func (v view) payload(id, member string) (interface{}, bool) {
	if v.records[id] == nil || v.status[[2]string{id, member}] != disclosure.Match {
		return nil, false
	}
	entry, ok := v.overlay[id].(map[string]interface{})
	if !ok {
		return nil, false
	}
	value, present := entry[member]
	// A marked member is disclosed as its pair; what a reader reads is the
	// value inside, which the match has already checked.
	if present && disclosure.Marked(v.records[id], member) {
		pair, _ := value.(map[string]interface{})
		value, present = pair["value"]
	}
	return value, present
}

// carriers returns every verified member of record id that carries a Result,
// agent_output first.
func (v view) carriers(id string) []Carrier {
	_, inline := v.records[id][RecordHeaderMember]
	var found []Carrier
	for _, member := range []string{"agent_output", "agent_input"} {
		value, _ := v.payload(id, member)
		document, ok := value.(map[string]interface{})
		if !ok {
			continue
		}
		if document["result_version"] == Version {
			found = append(found, Carrier{CapsuleID: id, Member: member, Form: FormPayload, Document: document})
		} else if member == "agent_input" && !inline && document["record_type"] == RecordTypeResult {
			found = append(found, Carrier{CapsuleID: id, Member: member, Form: FormBook, Document: document["statement"]})
		}
	}
	return found
}

// notResult says what a root with no carrier carries.
func (v view) notResult(id string) *NotResult {
	// Presence, not shape, makes a record inline, as in carriers.
	if raw, inline := v.records[id][RecordHeaderMember]; inline {
		header, _ := raw.(map[string]interface{})
		recordType, _ := header["record_type"].(string)
		return &NotResult{Reason: OtherRecordType, HeaderMember: RecordHeaderMember, RecordType: recordType}
	}
	output, outputDisclosed := v.payload(id, "agent_output")
	input, inputDisclosed := v.payload(id, "agent_input")
	if !outputDisclosed && !inputDisclosed {
		return &NotResult{Reason: NothingDisclosed}
	}
	if document, ok := input.(map[string]interface{}); ok {
		if recordType, ok := document["record_type"].(string); ok {
			return &NotResult{Reason: OtherRecordType, HeaderMember: "agent_input", RecordType: recordType}
		}
	}
	for _, m := range []struct {
		name  string
		value interface{}
	}{{"agent_output", output}, {"agent_input", input}} {
		if document, ok := m.value.(map[string]interface{}); ok {
			if family, ok := document["spec_version"].(string); ok {
				return &NotResult{Reason: OtherDocument, Member: m.name, SpecVersion: family}
			}
		}
	}
	return &NotResult{Reason: NoCarrier}
}

// CarriesResult reports whether the bundle's verified root discloses a member
// carrying a Result, in either form: the descriptor's dispatch test. It holds
// whether or not the document is well-formed and whatever else the bundle
// carries, so dispatch reaches RootOf's precise refusal. value is the decoded
// bundle; result is the caller's verification of that same value.
func CarriesResult(value interface{}, result bundle.VerificationResult) bool {
	top, ok := value.(map[string]interface{})
	if !ok {
		return false
	}
	root, ok := top["root"].(string)
	if !ok {
		return false
	}
	return len(newView(top, result).carriers(root)) > 0
}

// RootOf establishes the one Result the bundle is rooted on: the root's
// record, the member and form that carry the Result, and the document. It
// reads only records whose identity verified and members whose disclosure
// matched, under result, the caller's verification of value. A second carrier,
// in the root's other member or on any other verified record, is refused,
// never chosen between. A refusal is a *RootError.
func RootOf(value interface{}, result bundle.VerificationResult) (Root, error) {
	top, ok := value.(map[string]interface{})
	if !ok {
		return Root{}, &RootError{Kind: RootBundleMalformed}
	}
	if _, ok := top["records"].([]interface{}); !ok {
		return Root{}, &RootError{Kind: RootBundleMalformed}
	}
	// An absent disclosures is an empty one, as the producer writes it and
	// the verifier reads it; a present one must be an object.
	if raw, present := top["disclosures"]; present {
		if _, ok := raw.(map[string]interface{}); !ok {
			return Root{}, &RootError{Kind: RootBundleMalformed}
		}
	}
	id, rooted := top["root"].(string)
	v := newView(top, result)
	if v.records[id] == nil {
		// Checked above: a bundle without a records array is refused.
		for _, raw := range top["records"].([]interface{}) {
			if record, ok := raw.(map[string]interface{}); ok && rooted && record["capsule_id"] == id {
				return Root{}, &RootError{Kind: RootFailedVerification, CapsuleID: id}
			}
		}
		return Root{}, &RootError{Kind: RootNotSupplied, CapsuleID: id}
	}
	found := v.carriers(id)
	switch {
	case len(found) == 0:
		return Root{}, &RootError{Kind: RootNotResult, CapsuleID: id, NotResult: v.notResult(id)}
	case len(found) > 1:
		return Root{}, &RootError{Kind: RootBothMembers, CapsuleID: id, Carriers: found}
	}
	var others []Carrier
	for _, other := range v.order {
		if other != id {
			others = append(others, v.carriers(other)...)
		}
	}
	if len(others) > 0 {
		return Root{}, &RootError{Kind: RootSecondCarrier, CapsuleID: id, Carriers: others}
	}
	carrier := found[0]
	document, ok := carrier.Document.(map[string]interface{})
	if !ok {
		return Root{}, &RootError{Kind: RootStatementMissing, CapsuleID: id}
	}
	return Root{CapsuleID: id, Member: carrier.Member, Form: carrier.Form, Document: document}, nil
}
