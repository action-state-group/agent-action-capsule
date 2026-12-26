// SPDX-License-Identifier: BSD-3-Clause

package evidenceresult

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const rootVectors = "../../vectors/result-root/cases.json"

type rootCase struct {
	Name   string          `json:"name"`
	Bundle json.RawMessage `json:"bundle"`
	Expect json.RawMessage `json:"expect"`
	// Verified is set when a claim of the carried Result fails.
	Verified json.RawMessage `json:"verified"`
}

func rootCases(t *testing.T) []rootCase {
	t.Helper()
	raw, err := os.ReadFile(rootVectors)
	require.NoError(t, err)
	var file struct {
		Cases []rootCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	require.NotEmpty(t, file.Cases)
	return file.Cases
}

// A case with `verified` carries a Result with one claim that fails: a verifier
// that keeps the page fails the claim, and this gate refuses the document for
// that claim alone.
func TestRootVectorsUncheckableClaims(t *testing.T) {
	seen := 0
	for _, tc := range rootCases(t) {
		if tc.Verified == nil {
			continue
		}
		seen++
		value, err := bundle.Decode(tc.Bundle)
		require.NoError(t, err, tc.Name)
		root, err := RootOf(value, bundle.VerifyBundleForPage(value))
		require.NoError(t, err, tc.Name)
		_, err = Check(root.Document, nil)
		refused := refusal(t, err)
		assert.True(t, refused.Schema, tc.Name)
		for _, claim := range refused.Claims {
			assert.Equal(t, 1, claim, "%s: %v", tc.Name, refused.Findings)
		}
	}
	assert.Equal(t, 2, seen)
}

// decide is the Go gate's answer for one bundle in the vectors' wire shape
// (ts/test/result-root-go-parity.test.ts decide).
func decide(value map[string]interface{}) map[string]interface{} {
	result := bundle.VerifyBundleForPage(value)
	out := map[string]interface{}{"carries": CarriesResult(value, result)}
	root, err := RootOf(value, result)
	if err == nil {
		out["root"] = map[string]interface{}{
			"capsule_id": root.CapsuleID,
			"member":     root.Member,
			"form":       root.Form,
			"document":   root.Document,
		}
		return out
	}
	var refusal *RootError
	if !errors.As(err, &refusal) {
		panic(err)
	}
	e := map[string]interface{}{"kind": string(refusal.Kind)}
	if refusal.CapsuleID != "" {
		e["capsule_id"] = refusal.CapsuleID
	}
	if n := refusal.NotResult; n != nil {
		reason := map[string]interface{}{"reason": string(n.Reason)}
		for key, value := range map[string]string{"header_member": n.HeaderMember, "record_type": n.RecordType, "member": n.Member, "spec_version": n.SpecVersion} {
			if value != "" {
				reason[key] = value
			}
		}
		e["not_result"] = reason
	}
	if refusal.Carriers != nil {
		carriers := make([]interface{}, len(refusal.Carriers))
		for i, c := range refusal.Carriers {
			carriers[i] = map[string]interface{}{"capsule_id": c.CapsuleID, "member": c.Member, "form": c.Form}
		}
		e["carriers"] = carriers
	}
	out["error"] = e
	return out
}

// normalized round-trips a value through JSON so both sides compare as
// generic JSON (json.Number on the decoded side).
func normalized(t *testing.T, value interface{}) interface{} {
	t.Helper()
	raw, err := json.Marshal(value)
	require.NoError(t, err)
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var out interface{}
	require.NoError(t, decoder.Decode(&out))
	return out
}

func TestRootVectors(t *testing.T) {
	for _, c := range rootCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			value, err := bundle.Decode(c.Bundle)
			require.NoError(t, err)
			var want interface{}
			decoder := json.NewDecoder(bytes.NewReader(c.Expect))
			decoder.UseNumber()
			require.NoError(t, decoder.Decode(&want))
			assert.Equal(t, want, normalized(t, decide(value)))
		})
	}
}

// TestRootVectorsCoverEveryKind keeps the corpus covering every refusal and
// every not_result reason.
func TestRootVectorsCoverEveryKind(t *testing.T) {
	kinds := map[string]bool{}
	reasons := map[string]bool{}
	for _, c := range rootCases(t) {
		var want struct {
			Error *struct {
				Kind      string `json:"kind"`
				NotResult *struct {
					Reason string `json:"reason"`
				} `json:"not_result"`
			} `json:"error"`
		}
		require.NoError(t, json.Unmarshal(c.Expect, &want))
		if want.Error != nil {
			kinds[want.Error.Kind] = true
			if want.Error.NotResult != nil {
				reasons[want.Error.NotResult.Reason] = true
			}
		}
	}
	for _, kind := range []RootErrorKind{RootBundleMalformed, RootNotSupplied, RootFailedVerification, RootNotResult, RootBothMembers, RootSecondCarrier, RootStatementMissing} {
		assert.True(t, kinds[string(kind)], kind)
	}
	for _, reason := range []NotResultReason{NothingDisclosed, OtherRecordType, OtherDocument, NoCarrier} {
		assert.True(t, reasons[string(reason)], reason)
	}
}

func TestRootErrorText(t *testing.T) {
	for _, tc := range []struct {
		err  *RootError
		want string
	}{
		{&RootError{Kind: RootBundleMalformed}, "bundle must contain a records array, and disclosures must be an object when present"},
		{&RootError{Kind: RootNotSupplied, CapsuleID: "r"}, "root record r not supplied"},
		{&RootError{Kind: RootFailedVerification, CapsuleID: "r"}, "root record r failed verification"},
		{&RootError{Kind: RootNotResult, CapsuleID: "r", NotResult: &NotResult{Reason: NothingDisclosed}}, "root r is not a Result v0: the bundle discloses nothing for it"},
		{&RootError{Kind: RootNotResult, CapsuleID: "r", NotResult: &NotResult{Reason: OtherRecordType, HeaderMember: "agent_input", RecordType: "daily"}}, `root r is not a Result v0: agent_input is a book record header of record_type "daily", not "evidence_result"`},
		{&RootError{Kind: RootNotResult, CapsuleID: "r", NotResult: &NotResult{Reason: OtherRecordType, HeaderMember: RecordHeaderMember}}, `root r is not a Result v0: evidence_record_header is a book record header with no record_type, not "evidence_result"`},
		{&RootError{Kind: RootNotResult, CapsuleID: "r", NotResult: &NotResult{Reason: OtherDocument, Member: "agent_output", SpecVersion: "x/1"}}, "root r is not a Result v0: its agent_output is a x/1 document"},
		{&RootError{Kind: RootNotResult, CapsuleID: "r", NotResult: &NotResult{Reason: NoCarrier}}, "root r is not a Result v0: no disclosed member carries an evidence-result-v0 document or an evidence_result record header"},
		{&RootError{Kind: RootBothMembers, CapsuleID: "r"}, "root r carries a Result v0 in both agent_output and agent_input; a bundle has exactly one headline document"},
		{&RootError{Kind: RootSecondCarrier, CapsuleID: "r", Carriers: []Carrier{{CapsuleID: "a", Member: "agent_output"}, {CapsuleID: "a", Member: "agent_input"}}}, "bundle carries 3 Result v0 documents: root r and a (agent_output), a (agent_input); a bundle has exactly one headline document"},
		{&RootError{Kind: RootStatementMissing, CapsuleID: "r"}, "root r is not a Result v0: agent_input.statement is not an object on the evidence_result record header"},
	} {
		assert.Equal(t, tc.want, tc.err.Error())
	}
}

func TestRootOfNotABundle(t *testing.T) {
	result := bundle.VerifyBundleForPage("not a bundle")
	assert.False(t, CarriesResult("not a bundle", result))
	_, err := RootOf("not a bundle", result)
	var refusal *RootError
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, RootBundleMalformed, refusal.Kind)
}

// A bundle with nothing to disclose carries no disclosures member: it reads as
// an empty one. A present value that is not an object is still malformed.
func TestRootOfAbsentDisclosures(t *testing.T) {
	var value map[string]interface{}
	for _, c := range rootCases(t) {
		decoded, err := bundle.Decode(c.Bundle)
		if err != nil {
			continue
		}
		if _, err := RootOf(decoded, bundle.VerifyBundleForPage(decoded)); err == nil {
			value = decoded
			break
		}
	}
	require.NotNil(t, value)
	refusal := func() *RootError {
		_, err := RootOf(value, bundle.VerifyBundleForPage(value))
		var refused *RootError
		require.ErrorAs(t, err, &refused)
		return refused
	}

	delete(value, "disclosures")
	absent := refusal()
	assert.Equal(t, RootNotResult, absent.Kind)
	require.NotNil(t, absent.NotResult)
	assert.Equal(t, NothingDisclosed, absent.NotResult.Reason)

	for _, malformed := range []interface{}{nil, "none", []interface{}{}} {
		value["disclosures"] = malformed
		assert.Equal(t, RootBundleMalformed, refusal().Kind, "%v", malformed)
	}
}
