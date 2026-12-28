// SPDX-License-Identifier: BSD-3-Clause

package verify_test

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/verify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type chainParentCase struct {
	ID     string        `json:"id"`
	Child  interface{}   `json:"child"`
	Store  []interface{} `json:"store"`
	Expect *string       `json:"expect"`
}

// chainParentCases are the cases the Go, Python, TypeScript and Rust tests
// share (#338).
func chainParentCases(t *testing.T) map[string]chainParentCase {
	t.Helper()
	data, err := os.ReadFile("../../vectors/bundle/verifier-batch/vectors.json")
	require.NoError(t, err)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var file struct {
		ChainParent []chainParentCase `json:"chain_parent"`
	}
	require.NoError(t, decoder.Decode(&file))
	require.NotEmpty(t, file.ChainParent)
	cases := map[string]chainParentCase{}
	for _, c := range file.ChainParent {
		cases[c.ID] = c
	}
	return cases
}

func parentCodes(result verify.VerificationResult) []string {
	codes := []string{}
	for _, f := range result.Findings {
		if strings.HasPrefix(f.Code, "chain_parent_") {
			codes = append(codes, f.Code)
		}
	}
	return codes
}

func codesOf(result verify.VerificationResult) []string {
	var codes []string
	for _, f := range result.Findings {
		codes = append(codes, f.Code)
	}
	return codes
}

func TestChainParentCases(t *testing.T) {
	for id, c := range chainParentCases(t) {
		t.Run(id, func(t *testing.T) {
			want := []string{}
			if c.Expect != nil {
				want = []string{*c.Expect}
			}
			alone := verify.Verify(c.Child, c.Store, nil)
			assert.Equal(t, want, parentCodes(alone))
			assert.Equal(t, c.Expect == nil, alone.OK, codesOf(alone))
			// The child is in every case's store.
			childID := c.Child.(map[string]interface{})["capsule_id"]
			found := false
			for i, result := range verify.VerifyStore(c.Store, nil) {
				if entry, ok := c.Store[i].(map[string]interface{}); ok && entry["capsule_id"] == childID {
					found = true
					assert.Equal(t, want, parentCodes(result))
				}
			}
			assert.True(t, found)
		})
	}
}

// resealed returns capsule with change applied and its capsule_id recomputed.
func resealed(t *testing.T, capsule interface{}, change func(map[string]interface{})) map[string]interface{} {
	t.Helper()
	out := map[string]interface{}{}
	// SAFETY: every caller passes a committed vector capsule or an earlier resealed one, each an object.
	for name, value := range capsule.(map[string]interface{}) {
		out[name] = value
	}
	change(out)
	id, err := canonical.ComputeCapsuleID(out)
	require.NoError(t, err)
	out["capsule_id"] = id
	return out
}

// A parent is judged by its identity alone: one that recomputes but fails
// another check is still the parent, and its own result says what it fails.
func TestChainParentIsJudgedByIdentity(t *testing.T) {
	c := chainParentCases(t)["parent-valid"]
	parent := resealed(t, c.Store[0], func(m map[string]interface{}) { m["action_type"] = "other" })
	child := resealed(t, c.Child, func(m map[string]interface{}) {
		m["chain"] = map[string]interface{}{"parent_capsule_id": parent["capsule_id"], "relation": "supersedes"}
	})
	results := verify.VerifyStore([]interface{}{parent, child}, nil)
	assert.False(t, results[0].OK)
	assert.Empty(t, parentCodes(results[1]))
	assert.True(t, results[1].OK, codesOf(results[1]))
}

// A store object that contains itself is not a parent, and does not hang.
func TestChainParentThatContainsItselfIsInvalid(t *testing.T) {
	c := chainParentCases(t)["parent-valid"]
	// SAFETY: the committed parent-valid store holds objects.
	id := c.Store[0].(map[string]interface{})["capsule_id"]
	cycle := map[string]interface{}{"capsule_id": id, "format_version": "4", "canonicalization_id": "jcs"}
	cycle["self"] = cycle
	result := verify.Verify(c.Child, []interface{}{cycle}, nil)
	assert.Equal(t, []string{"chain_parent_invalid"}, parentCodes(result))
}

// An invalid parent grants nothing: no supersedes closes it, and it does not
// speak for a duplicate's provenance.
func TestInvalidChainParentGrantsNothing(t *testing.T) {
	c := chainParentCases(t)["parent-altered"]
	first := c.Store[1]
	second := resealed(t, first, func(m map[string]interface{}) { m["timestamp"] = "2026-06-14T00:00:00Z" })
	results := verify.VerifyStore([]interface{}{c.Store[0], first, second}, nil)
	for _, result := range results[1:] {
		assert.Contains(t, codesOf(result), "chain_parent_invalid")
		assert.NotContains(t, codesOf(result), "concurrent_supersedes")
		assert.NotContains(t, codesOf(result), "deferral_binding_not_evaluated")
	}
	valid := chainParentCases(t)["parent-valid"]
	results = verify.VerifyStore([]interface{}{valid.Store[0], valid.Store[1], second}, nil)
	assert.Contains(t, codesOf(results[2]), "concurrent_supersedes")

	// A backfilled parent is reported only when it is the valid one.
	parent := resealed(t, valid.Store[0], func(m map[string]interface{}) {
		m["provenance_mode"] = map[string]interface{}{
			"mode": "backfilled", "import_batch": "b", "imported_at": "2026-06-14T00:00:00Z",
			"source_asserted_at": "2026-06-13T00:00:00Z",
			"source_ref":         map[string]interface{}{"type": "log", "digest_alg": "SHA-256", "digest": strings.Repeat("a", 64)},
		}
	})
	duplicate := resealed(t, valid.Child, func(m map[string]interface{}) {
		m["chain"] = map[string]interface{}{"parent_capsule_id": parent["capsule_id"], "relation": "duplicates"}
	})
	results = verify.VerifyStore([]interface{}{parent, duplicate}, nil)
	assert.Contains(t, codesOf(results[1]), "duplicate_parent_not_contemporaneous")

	forged := map[string]interface{}{}
	for name, value := range parent {
		forged[name] = value
	}
	forged["operator"] = "OTHER-CO"
	// The forged copy is last, where an index by carried id would pick it up.
	results = verify.VerifyStore([]interface{}{forged, duplicate}, nil)
	assert.Contains(t, codesOf(results[1]), "chain_parent_invalid")
	assert.NotContains(t, codesOf(results[1]), "duplicate_parent_not_contemporaneous")
	assert.NotContains(t, codesOf(results[1]), "duplicate_collapsed")

	// A parent the store does not name still collapses, as before.
	results = verify.VerifyStore([]interface{}{duplicate}, nil)
	assert.Contains(t, codesOf(results[0]), "chain_parent_missing")
	assert.Contains(t, codesOf(results[0]), "duplicate_collapsed")
}

// The deferral binding rule walks up the supersedes path through the same
// reading of the store: a forged copy of an ancestor is skipped, and one known
// only by its id leaves the rule not evaluated.
func TestDeferralBindingResolvesAncestors(t *testing.T) {
	base := chainParentCases(t)["parent-valid"]
	effect := func(kind string) map[string]interface{} {
		return map[string]interface{}{"type": kind, "status": "planned"}
	}
	deferred := map[string]interface{}{
		"approver": "human", "decision": "needs_input", "human_disposed": false, "verdict_class": "hitl_dispatched",
	}
	grandparent := resealed(t, base.Store[0], func(m map[string]interface{}) { m["effect"] = effect("payment") })
	parent := resealed(t, base.Store[0], func(m map[string]interface{}) {
		m["disposition"] = deferred
		m["chain"] = map[string]interface{}{"parent_capsule_id": grandparent["capsule_id"], "relation": "supersedes"}
	})
	child := resealed(t, base.Child, func(m map[string]interface{}) {
		m["effect"] = effect("refund")
		m["chain"] = map[string]interface{}{"parent_capsule_id": parent["capsule_id"], "relation": "supersedes"}
	})
	forged := map[string]interface{}{}
	for name, value := range grandparent {
		forged[name] = value
	}
	forged["effect"] = effect("refund")

	result := verify.Verify(child, []interface{}{forged, grandparent, parent}, nil)
	assert.Contains(t, codesOf(result), "supersedes_effect_type_mismatch")
	for _, store := range [][]interface{}{
		{forged, parent},
		{grandparent["capsule_id"], parent},
		{parent},
	} {
		codes := codesOf(verify.Verify(child, store, nil))
		assert.Contains(t, codes, "deferral_binding_not_evaluated")
		assert.NotContains(t, codes, "supersedes_effect_type_mismatch")
	}
}
