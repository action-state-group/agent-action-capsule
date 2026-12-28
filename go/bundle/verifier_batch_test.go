// SPDX-License-Identifier: BSD-3-Clause

package bundle

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The cases vectors/bundle/verifier-batch/vectors.json shares with the Python,
// TypeScript and Rust tests. Its chain_parent section is read by package
// verify.

type verifierBatchCases struct {
	EmptyHistoryStrict []struct {
		ID               string                 `json:"id"`
		RequireSignature bool                   `json:"require_signature"`
		Bundle           map[string]interface{} `json:"bundle"`
		Expect           struct {
			Verdict      string  `json:"verdict"`
			HistoryState *string `json:"history_state"`
			// The plain graph-closure findings, where the case pins them.
			PlainGraphClosure []string `json:"plain_graph_closure_findings"`
			Since             *string  `json:"since"`
			Claims            map[string]struct {
				Status   string   `json:"status"`
				Findings []string `json:"findings"`
			} `json:"claims"`
		} `json:"expect"`
	} `json:"empty_history_strict"`
	RepeatedSeq []struct {
		ID     string                 `json:"id"`
		Bundle map[string]interface{} `json:"bundle"`
		Expect struct {
			Status   string   `json:"status"`
			Findings []string `json:"findings"`
		} `json:"expect_per_record_membership"`
	} `json:"repeated_seq"`
}

func loadVerifierBatchCases(t *testing.T) verifierBatchCases {
	t.Helper()
	data, err := os.ReadFile("../../vectors/bundle/verifier-batch/vectors.json")
	require.NoError(t, err)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var cases verifierBatchCases
	require.NoError(t, decoder.Decode(&cases))
	return cases
}

// A well-formed empty-history Bundle is not failed by the strict reading; one
// whose records are missing or stripped still is (#925).
func TestStrictEmptyHistoryCases(t *testing.T) {
	cases := loadVerifierBatchCases(t)
	require.NotEmpty(t, cases.EmptyHistoryStrict)
	for _, c := range cases.EmptyHistoryStrict {
		t.Run(c.ID, func(t *testing.T) {
			result := VerifyStrict(c.Bundle, StrictOptions{RequireSignature: c.RequireSignature})
			assert.Equal(t, c.Expect.Verdict, result.Verdict)
			if c.Expect.HistoryState == nil {
				assert.Nil(t, result.History)
				assert.NotEmpty(t, result.StrictFailures)
			} else {
				require.NotNil(t, result.History)
				assert.Equal(t, *c.Expect.HistoryState, result.History.State)
				assert.Equal(t, c.Expect.Since, result.History.Since)
				assert.Empty(t, result.StrictFailures)
				// The full claim list: the cases state every claim but the
				// checkpoint's, which none of them carries.
				assert.Len(t, result.Claims, len(c.Expect.Claims)+1)
				assert.Equal(t, &ClaimResult{Status: "withheld", Findings: []string{"checkpoint_signature_absent"}}, result.Claim("checkpoint"))
			}
			for name, want := range c.Expect.Claims {
				claim := result.Claim(name)
				require.NotNil(t, claim, name)
				assert.Equal(t, want.Status, claim.Status, name)
				assert.ElementsMatch(t, want.Findings, claim.Findings, name)
			}
			if c.Expect.PlainGraphClosure != nil {
				plain := VerifyBundle(c.Bundle)
				assert.Equal(t, "fail", plain.GraphClosure.Status)
				assert.Equal(t, c.Expect.PlainGraphClosure, plain.GraphClosure.Findings)
				assert.Nil(t, plain.History)
			}
			page := VerifyBundleForPage(c.Bundle)
			assert.False(t, Verified(page))
			// A page shows a well-formed empty history, as no history.
			assert.Equal(t, c.Expect.HistoryState != nil, Drawable(page))
		})
	}
}

// The signed checkpoint dates an empty history; one that does not verify
// fails the Bundle on its own claim.
func TestStrictEmptyHistoryWithACheckpoint(t *testing.T) {
	signed := emptyMemberBundle(t, "controller-binding-empty-member-linked")
	result := VerifyStrict(signed, StrictOptions{RequireSignature: true})
	assert.Equal(t, VerdictIncomplete, result.Verdict)
	assert.Empty(t, result.StrictFailures)
	require.NotNil(t, result.History)
	require.NotNil(t, result.History.Since)
	// SAFETY: the committed empty-history member states checkpoint as an object.
	assert.Equal(t, signed["checkpoint"].(map[string]interface{})["timestamp"], *result.History.Since)
	assert.Equal(t, "pass", result.Claim("checkpoint").Status)
	for _, name := range []string{"records", "signatures", "interval_coverage", "per_record_membership"} {
		assert.Equal(t, &ClaimResult{Status: "withheld", Findings: []string{"no_records"}}, result.Claim(name), name)
	}

	// A selection member changes nothing: there is no record to select.
	selected := emptyMemberBundle(t, "controller-binding-empty-member-linked")
	// SAFETY: the committed empty-history member states completeness as an object.
	selected["completeness"].(map[string]interface{})["selection"] = SelectionProducerSelected
	assert.Equal(t, []string{"no_records"}, VerifyStrict(selected, StrictOptions{}).PerRecordMembership.Findings)

	broken := emptyMemberBundle(t, "controller-binding-empty-member-linked")
	// SAFETY: the committed empty-history member states checkpoint as an object.
	stated := broken["checkpoint"].(map[string]interface{})
	// SAFETY: the committed checkpoint states cose as a string.
	cose := stated["cose"].(string)
	stated["cose"] = cose[:len(cose)-4] + "AAAA"
	refused := VerifyStrict(broken, StrictOptions{})
	assert.Equal(t, VerdictInvalid, refused.Verdict)
	assert.Equal(t, []string{"checkpoint"}, refused.StrictFailures)
	require.NotNil(t, refused.History)
	assert.Nil(t, refused.History.Since)
	assert.Equal(t, "withheld", refused.Claim("records").Status)
}

// Of two memberships stating one seq, the later record's is the duplicate,
// whatever order the memberships object lists them in (#399).
func TestRepeatedSeqIsAssignedInRecordsOrder(t *testing.T) {
	cases := loadVerifierBatchCases(t)
	require.NotEmpty(t, cases.RepeatedSeq)
	for _, c := range cases.RepeatedSeq {
		t.Run(c.ID, func(t *testing.T) {
			want := ClaimResult{Status: c.Expect.Status, Findings: c.Expect.Findings}
			// Map iteration order differs from run to run.
			for i := 0; i < 50; i++ {
				require.Equal(t, want, VerifyBundle(c.Bundle).PerRecordMembership)
			}
			assert.Equal(t, VerdictInvalid, VerifyStrict(c.Bundle, StrictOptions{}).Verdict)
		})
	}
}

// Entries naming no supplied record follow the records', sorted, and unbound
// records are listed in records array order (#399).
func TestMembershipFindingOrder(t *testing.T) {
	c := loadVerifierBatchCases(t).RepeatedSeq[0]
	// SAFETY: the committed repeated_seq Bundle states completeness_certificate as an object.
	certificate := c.Bundle["completeness_certificate"].(map[string]interface{})
	// SAFETY: the committed certificate states memberships as an object.
	members := certificate["memberships"].(map[string]interface{})
	var ids []string
	// SAFETY: the committed repeated_seq Bundle carries records as an array.
	for _, raw := range c.Bundle["records"].([]interface{}) {
		// SAFETY: the committed records are objects with a string capsule_id.
		ids = append(ids, raw.(map[string]interface{})["capsule_id"].(string))
		delete(members, ids[len(ids)-1])
	}
	unknown := []string{}
	for _, digit := range []string{"e", "a", "c", "b", "d"} {
		id := string(bytes.Repeat([]byte(digit), 64))
		members[id] = map[string]interface{}{}
		unknown = append(unknown, "membership_record_unknown:"+id)
	}
	slices.Sort(unknown)
	want := append(unknown,
		"membership_record_missing:1", "membership_record_missing:2", "membership_record_missing:3")
	for _, id := range ids {
		want = append(want, "membership_record_unbound:"+id)
	}
	for i := 0; i < 50; i++ {
		require.Equal(t, want, VerifyBundle(c.Bundle).PerRecordMembership.Findings)
	}
}

// A page draws a well-formed empty history, and accepts it as nothing; one
// with anything failed is not drawn.
func TestDrawableShowsNoHistory(t *testing.T) {
	signed := func() map[string]interface{} {
		return emptyMemberBundle(t, "controller-binding-empty-member-linked")
	}
	unsigned := signed()
	// SAFETY: the committed empty-history member states checkpoint as an object.
	delete(unsigned["checkpoint"].(map[string]interface{}), "cose")
	broken := signed()
	// SAFETY: the committed empty-history member states checkpoint as an object.
	stated := broken["checkpoint"].(map[string]interface{})
	// SAFETY: the committed checkpoint states cose as a string.
	cose := stated["cose"].(string)
	stated["cose"] = cose[:len(cose)-4] + "AAAA"
	null := signed()
	// SAFETY: the committed empty-history member states checkpoint as an object.
	null["checkpoint"].(map[string]interface{})["cose"] = nil
	composed := signed()
	composed["extensions"] = map[string]interface{}{ComposedKind: map[string]interface{}{}}
	undigestable := signed()
	undigestable["extensions"] = map[string]interface{}{"other/v1": 1.5}

	for _, c := range []struct {
		name     string
		bundle   map[string]interface{}
		drawable bool
	}{
		{"validly signed", signed(), true},
		{"unsigned", unsigned, true},
		{"no checkpoint", emptyMemberBundle(t, "controller-binding-empty-member-no-checkpoint"), true},
		{"broken signature", broken, false},
		{"null signature", null, false},
		{"a failed composed/v1 block", composed, false},
		{"no bundle digest", undigestable, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			// The page's reading, the strict one and the plain one agree.
			for _, result := range []VerificationResult{
				VerifyBundleForPage(c.bundle),
				VerifyStrict(c.bundle, StrictOptions{}).VerificationResult,
				VerifyBundle(c.bundle),
			} {
				assert.Equal(t, c.drawable, Drawable(result))
				assert.False(t, Verified(result))
			}
		})
	}
}

// A stated null cose fails an empty history only: a Bundle with records keeps
// reading it as the checkpoint claim does.
func TestNullCheckpointCoseFailsTheEmptyHistoryForm(t *testing.T) {
	value := emptyMemberBundle(t, "controller-binding-empty-member-linked")
	// SAFETY: the committed empty-history member states checkpoint as an object.
	value["checkpoint"].(map[string]interface{})["cose"] = nil
	result := VerifyStrict(value, StrictOptions{})
	assert.Equal(t, VerdictInvalid, result.Verdict)
	assert.Nil(t, result.History)
	assert.Equal(t, []string{"checkpoint_authentication_invalid"}, result.GraphClosure.Findings)
}

// Records are ordered by the instance accepted: a rejected copy of an id
// listed first does not put its membership ahead of an earlier accepted
// record's (#399).
func TestRepeatedSeqGoesToTheFirstAcceptedRecord(t *testing.T) {
	c := loadVerifierBatchCases(t).RepeatedSeq[0]
	// SAFETY: the committed repeated_seq Bundle carries records as an array.
	listed := c.Bundle["records"].([]interface{})
	// SAFETY: the committed records are objects.
	first, second := listed[0].(map[string]interface{}), listed[1].(map[string]interface{})
	rejected := map[string]interface{}{}
	for name, value := range first {
		rejected[name] = value
	}
	rejected["operator"] = "OTHER-CO"
	c.Bundle["records"] = []interface{}{rejected, second, first, listed[2]}
	// SAFETY: the committed records are objects with a string capsule_id.
	id := func(record map[string]interface{}) string { return record["capsule_id"].(string) }
	assert.Equal(t, []string{
		"membership_proof_invalid:" + id(second),
		"membership_seq_duplicate:1",
		"membership_record_missing:2",
		"membership_record_unbound:" + id(first),
	}, VerifyBundle(c.Bundle).PerRecordMembership.Findings)
}
