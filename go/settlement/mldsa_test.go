// SPDX-License-Identifier: BSD-3-Clause
package settlement_test

import (
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/settlement"
	"github.com/stretchr/testify/require"
)

type mldsaCase struct {
	ID        string                   `json:"id"`
	Capsules  []map[string]interface{} `json:"capsules"`
	Labels    map[string]string        `json:"labels"`
	Keys      []string                 `json:"keys"`
	KeyPolicy map[string][]string      `json:"key_policy"`
	Expect    map[string]interface{}   `json:"expect"`
}

// mldsaCases are the cases every implementation runs, written by
// python/tests/test_settlement_mldsa.py.
func mldsaCases(t *testing.T) []mldsaCase {
	var file struct {
		Cases []mldsaCase `json:"cases"`
	}
	decode(t, filepath.Join(vectorDir(), "..", "..", "python", "tests", "testdata", "settlement-mldsa-cases.json"), &file)
	require.NotEmpty(t, file.Cases)
	return file.Cases
}

func (c mldsaCase) input() settlement.Input {
	input := settlement.Input{KeyPolicy: c.KeyPolicy}
	for _, capsule := range c.Capsules {
		input.Capsules = append(input.Capsules, capsule)
	}
	return input
}

func (c mldsaCase) candidates(t *testing.T) []cosekey.Key {
	var keys []cosekey.Key
	for _, encoded := range c.Keys {
		data, err := hex.DecodeString(encoded)
		require.NoError(t, err)
		key, err := cosekey.Parse(data)
		require.NoError(t, err)
		keys = append(keys, key)
	}
	return keys
}

// observed is the report in the cases' form: Capsule IDs replaced by labels.
func (c mldsaCase) observed(t *testing.T, report settlement.Result) map[string]interface{} {
	failures := []map[string]interface{}{}
	for _, failure := range report.Failures {
		records := []string{}
		for _, id := range failure.Records {
			records = append(records, c.Labels[*id])
		}
		failures = append(failures, map[string]interface{}{"records": records, "code": failure.Code})
	}
	settlements := []settlement.Settlement{}
	for _, s := range report.Settlements {
		s.Terms = c.Labels[s.Terms]
		s.ISO20022 = nil
		settlements = append(settlements, s)
	}
	keys := []string{}
	for rid, key := range report.Keys {
		// The record id is "<capsule_id>:<key>"; callers look it up whole.
		cid, suffix, _ := strings.Cut(rid, ":")
		require.Equal(t, key, suffix)
		keys = append(keys, c.Labels[cid]+":"+suffix)
	}
	slices.Sort(keys)
	data, err := json.Marshal(map[string]interface{}{
		"conforming": report.Conforming, "failures": failures, "settlements": settlements, "keys": keys,
	})
	require.NoError(t, err)
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal(data, &out))
	return out
}

func TestMLDSACases(t *testing.T) {
	for _, c := range mldsaCases(t) {
		t.Run(c.ID, func(t *testing.T) {
			require.Equal(t, c.Expect, c.observed(t, settlement.VerifyWithKeys(c.input(), c.candidates(t))))
		})
	}
}

// Verify takes no candidate keys, so an ML-DSA leg is not checked and nothing
// is paid.
func TestVerifyLeavesMLDSALegsUnresolved(t *testing.T) {
	for _, c := range mldsaCases(t) {
		if c.ID != "mldsa65-agreed" {
			continue
		}
		report := settlement.Verify(c.input())
		require.Len(t, report.Failures, 3)
		for _, failure := range report.Failures {
			require.Equal(t, "envelope_key_unresolved", failure.Code)
		}
		require.Empty(t, report.Settlements)
		require.Empty(t, report.Keys)
		return
	}
	t.Fatal("mldsa65-agreed is missing")
}
