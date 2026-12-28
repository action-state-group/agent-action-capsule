// SPDX-License-Identifier: BSD-3-Clause

package bundle

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A page never draws the records of a Bundle the strict checks call INVALID,
// and a caller never accepts one (#913). One exception: records that are not
// yet checkpointed, when nothing else failed.

// vectorBundles reads a vector set's Bundles by case ID, as a verifier must
// (json.Decoder.UseNumber).
func vectorBundles(t *testing.T, path string) map[string]map[string]interface{} {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var vectors struct {
		Cases []struct {
			ID     string      `json:"id"`
			Bundle interface{} `json:"bundle"`
		} `json:"cases"`
	}
	require.NoError(t, decoder.Decode(&vectors))
	bundles := map[string]map[string]interface{}{}
	for _, c := range vectors.Cases {
		if value, isObject := c.Bundle.(map[string]interface{}); isObject {
			bundles[c.ID] = value
		}
	}
	return bundles
}

func vectorBundle(t *testing.T, set, id string) map[string]interface{} {
	t.Helper()
	value := vectorBundles(t, "../../vectors/bundle/"+set+"/vectors.json")[id]
	require.NotNil(t, value, "%s/%s", set, id)
	return value
}

func assertRefused(t *testing.T, value interface{}, failed string) {
	t.Helper()
	strict := VerifyStrict(value, StrictOptions{})
	assert.Equal(t, VerdictInvalid, strict.Verdict)
	page := VerifyBundleForPage(value)
	assert.Contains(t, page.StrictFailures, failed)
	assert.False(t, Verified(page))
	assert.False(t, Drawable(page))
	// A strict result passed straight to the gate reads the same.
	assert.False(t, Verified(strict.VerificationResult))
	assert.False(t, Drawable(strict.VerificationResult))
}

func TestPageRefusesEveryStrictFailure(t *testing.T) {
	for _, c := range []struct{ name, set, id, failed string }{
		{"a producer signature", "strict", "neg-record-signature-wrong-key", "signatures"},
		{"the signed checkpoint", "strict", "neg-checkpoint-field-differs-from-signed", "checkpoint"},
		{"a witness receipt", "strict", "neg-witness-malformed", "witnesses"},
		// The reproduction in #913: a good checkpoint, and a parent-log
		// witness block that does not name it.
		{"the parent-log witness", "parent-log-witness", "neg-leaf-size", "parent_witness"},
		{"a category coverage property", "category-coverage", "neg-signature-wrong-key", "category_coverage"},
	} {
		t.Run(c.name, func(t *testing.T) {
			assertRefused(t, vectorBundle(t, c.set, c.id), c.failed)
		})
	}
}

// withoutMembership returns the valid producer selection with the first of its
// membership entries replaced by entry, or removed when entry is nil.
func withoutMembership(t *testing.T, entry func(map[string]interface{}) interface{}) map[string]interface{} {
	t.Helper()
	value := vectorBundle(t, "strict", "incomplete-producer-selected")
	// SAFETY: the committed producer selection states completeness_certificate as an object.
	certificate := value["completeness_certificate"].(map[string]interface{})
	// SAFETY: the committed certificate states memberships as an object.
	members := certificate["memberships"].(map[string]interface{})
	// SAFETY: the committed Bundle's records are objects with a string capsule_id.
	id := value["records"].([]interface{})[0].(map[string]interface{})["capsule_id"].(string)
	require.Contains(t, members, id)
	if entry == nil {
		delete(members, id)
	} else {
		// SAFETY: each committed membership entry is an object.
		members[id] = entry(members[id].(map[string]interface{}))
	}
	return value
}

func TestPageShowsRecordsNotYetCheckpointed(t *testing.T) {
	unlogged := withoutMembership(t, nil)
	assert.Equal(t, VerdictInvalid, VerifyStrict(unlogged, StrictOptions{}).Verdict)
	page := VerifyBundleForPage(unlogged)
	assert.Empty(t, page.StrictFailures)
	assert.Equal(t, "fail", page.PerRecordMembership.Status)
	assert.True(t, Verified(page))
	assert.True(t, Drawable(page))

	// Beside any other failure it is refused.
	other := withoutMembership(t, nil)
	other["category_coverage"] = nil
	assertRefused(t, other, "category_coverage")

	// An entry, however malformed, claims a position.
	malformed := withoutMembership(t, func(member map[string]interface{}) interface{} {
		member["log_coordinates"] = "bad"
		return member
	})
	assertRefused(t, malformed, "per_record_membership")

	// So is one under a checkpoint no key covers.
	options := Options{CheckpointKeys: []checkpoint.TrustedSigner{}}
	uncovered := VerifyBundleForPageWithOptions(withoutMembership(t, nil), options)
	assert.Equal(t, []string{"per_record_membership"}, uncovered.StrictFailures)
	assert.False(t, Drawable(uncovered))
}

// Every shared Bundle: the gate is true only when the strict checks do not
// refuse it, and they refuse every INVALID but the one above.
func TestPageGateAgreesWithTheStrictVerdict(t *testing.T) {
	paths, err := filepath.Glob("../../vectors/bundle/*/vectors.json")
	require.NoError(t, err)
	checked := 0
	for _, path := range paths {
		for id, value := range vectorBundles(t, path) {
			checked++
			name := path + " " + id
			strict := VerifyStrict(value, StrictOptions{})
			page := VerifyBundleForPage(value)
			assert.Equal(t, strict.StrictFailures, page.StrictFailures, name)
			switch {
			case strict.Verdict != VerdictInvalid:
				assert.Empty(t, page.StrictFailures, name)
			case len(page.StrictFailures) == 0:
				assert.Equal(t, []string{"per_record_membership"}, strictFailures(strict), name)
			default:
				assert.False(t, Verified(page), name)
				assert.False(t, Drawable(page), name)
			}
		}
	}
	assert.Greater(t, checked, 80)
}

// A refused producer selection whose proofs hold does not report per-record
// membership as failed; the refusal alone keeps both gates closed (#917).
func TestRefusedSelectionKeepsAMembershipThatHolds(t *testing.T) {
	unsigned := vectorBundle(t, "strict", "incomplete-producer-selected")
	// SAFETY: the committed Bundle's records are objects.
	delete(unsigned["records"].([]interface{})[0].(map[string]interface{}), "signature")
	assertRefused(t, unsigned, "signatures")
	page := VerifyBundleForPage(unsigned)
	assert.Equal(t, []string{"signatures"}, page.StrictFailures)
	assert.Equal(t, VerifyBundle(unsigned).PerRecordMembership, page.PerRecordMembership)
	assert.Equal(t, "pass", page.PerRecordMembership.Status)

	// A proof that does not hold still reads failed.
	broken := vectorBundle(t, "strict", "incomplete-producer-selected")
	// SAFETY: the committed Bundle's records are objects.
	delete(broken["records"].([]interface{})[0].(map[string]interface{}), "signature")
	breakFirstProof(t, broken)
	assertRefused(t, broken, "per_record_membership")
	assert.Equal(t, "fail", VerifyBundleForPage(broken).PerRecordMembership.Status)
}

// breakFirstProof replaces one hash of the first record's inclusion proof.
func breakFirstProof(t *testing.T, value map[string]interface{}) {
	t.Helper()
	// SAFETY: the committed Bundle's records are objects with a string capsule_id.
	id := value["records"].([]interface{})[0].(map[string]interface{})["capsule_id"].(string)
	// SAFETY: the committed producer selection states completeness_certificate as an object.
	certificate := value["completeness_certificate"].(map[string]interface{})
	// SAFETY: the committed certificate holds an object per record under memberships.
	member := certificate["memberships"].(map[string]interface{})[id].(map[string]interface{})
	// SAFETY: the committed membership entry has an inclusion_proof object.
	proof := member["inclusion_proof"].(map[string]interface{})
	for _, name := range []string{"witness", "peaks_left", "peaks_right"} {
		if hashes, _ := proof[name].([]interface{}); len(hashes) != 0 {
			hashes[0] = strings.Repeat("0", 64)
			return
		}
	}
	t.Fatal("the proof carries no hash")
}

// A producer selection with no signed checkpoint has its proofs checked
// against the stated one: incomplete and shown when they hold, refused when
// one is broken (#367).
func TestUnsignedSelectionProofsAreCheckedAgainstTheStatedCheckpoint(t *testing.T) {
	unsigned := func() map[string]interface{} {
		value := vectorBundle(t, "strict", "incomplete-producer-selected")
		// SAFETY: the committed producer selection states checkpoint as an object.
		stated := value["checkpoint"].(map[string]interface{})
		require.Contains(t, stated, "cose")
		delete(stated, "cose")
		return value
	}
	strict := VerifyStrict(unsigned(), StrictOptions{})
	assert.Equal(t, VerdictIncomplete, strict.Verdict)
	assert.Equal(t, []string{"checkpoint_unverified"}, strict.PerRecordMembership.Findings)
	page := VerifyBundleForPage(unsigned())
	assert.True(t, Drawable(page))
	assert.False(t, Verified(page))

	broken := unsigned()
	breakFirstProof(t, broken)
	assertRefused(t, broken, "per_record_membership")
}
