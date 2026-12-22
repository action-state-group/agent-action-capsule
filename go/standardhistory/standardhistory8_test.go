// SPDX-License-Identifier: Apache-2.0

package standardhistory_test

import (
	"encoding/json"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/standardhistory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testdata/vectors-8.json is copied unchanged from evidencebook
// testdata/standard-history-v0, at the commit that merged standard_history/8
// (SH §17), evidencebook 4101ee563 (sha256 66ffcda1...cd81137b, its
// SHA256SUMS line there).

func TestVectors8(t *testing.T) {
	cases := vectorsIn(t, "testdata/vectors-8.json")
	require.Len(t, cases, 29)
	runVectors(t, cases)
}

// case8 returns the named case of vectors-8.json, its card and deals as
// JSON objects so a test can edit them.
func case8(t *testing.T, id string) (map[string]any, []map[string]any, vectorCase7) {
	t.Helper()
	for _, c := range vectorsIn(t, "testdata/vectors-8.json") {
		if c.ID != id {
			continue
		}
		var card map[string]any
		require.NoError(t, json.Unmarshal(c.Inputs.Card, &card))
		raw, err := json.Marshal(c.Inputs.Deals)
		require.NoError(t, err)
		var deals []map[string]any
		require.NoError(t, json.Unmarshal(raw, &deals))
		return card, deals, c
	}
	require.Fail(t, "case not in vectors-8.json", id)
	return nil, nil, vectorCase7{}
}

func dealsOf(t *testing.T, deals []map[string]any) []standardhistory.Deal {
	t.Helper()
	raw, err := json.Marshal(deals)
	require.NoError(t, err)
	var out []standardhistory.Deal
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

func dealNamed(t *testing.T, deals []map[string]any, name string) map[string]any {
	t.Helper()
	for _, d := range deals {
		if d["deal"] == name {
			return d
		}
	}
	require.Fail(t, "deal not in case", name)
	return nil
}

// firstDispute is deal-308's first dispute, received and answered in
// seller-tallies.
func firstDispute(t *testing.T, deals []map[string]any) map[string]any {
	t.Helper()
	return dealNamed(t, deals, "deal-308")["disputes"].([]any)[0].(map[string]any)
}

// TestCheck8Card edits the seller-tallies card alone (no deals): the /7 rule
// /8 inherits and the members /8 adds (SH §16.3, §17.3).
func TestCheck8Card(t *testing.T) {
	tests := []struct {
		name  string
		token string
		edit  func(card map[string]any)
		prop  string
		want  string
	}{
		{"intact card", standardhistory.Derivation8, func(map[string]any) {}, "denominator", standardhistory.Pass},
		{"intact card form", standardhistory.Derivation8, func(map[string]any) {}, "card_form", standardhistory.Pass},
		// SH §16.3, inherited: lost is at most against_final, which is 0 here.
		{"lost above against_final", standardhistory.Derivation8, func(c map[string]any) {
			c["condition_claims"].(map[string]any)["lost"] = 1
		}, "denominator", standardhistory.Fail},
		// The card is counts only: a ruling's record digest is no member of it.
		{"a ruling digest on the card", standardhistory.Derivation8, func(c map[string]any) {
			c["ruling_digest"] = "6b267a98d3c4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccdd"
		}, "card_form", standardhistory.Fail},
		{"a digest inside unanswered", standardhistory.Derivation8, func(c map[string]any) {
			c["unanswered"].(map[string]any)["digest"] = "6b267a98"
		}, "card_form", standardhistory.Fail},
		{"unanswered without waiting", standardhistory.Derivation8, func(c map[string]any) {
			delete(c["unanswered"].(map[string]any), "waiting")
		}, "card_form", standardhistory.Fail},
		{"agreed_forums with a forum id", standardhistory.Derivation8, func(c map[string]any) {
			c["agreed_forums"].(map[string]any)["forum-7f3a"] = 1
		}, "card_form", standardhistory.Fail},
		{"agreed_forums missing", standardhistory.Derivation8, func(c map[string]any) {
			delete(c, "agreed_forums")
		}, "card_form", standardhistory.Fail},
		{"a /8 card for a /7 request", standardhistory.Derivation7, func(map[string]any) {}, "card_form", standardhistory.Fail},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			card, _, _ := case8(t, "seller-tallies")
			tc.edit(card)
			raw, err := json.Marshal(card)
			require.NoError(t, err)
			var p map[string]string
			require.NotPanics(t, func() {
				p, err = standardhistory.CheckAs(tc.token, raw, nil, nil, nil)
			})
			require.NoError(t, err)
			assert.Equal(t, tc.want, p[tc.prop])
		})
	}
}

// TestV8EntryErrors: a /8 entry whose forums is missing or not the sorted
// forum classes each once, or whose dispute has no answer of SH §17.1's
// values, withdrawn for a dispute not withdrawn, or waiting for one
// withdrawn, is the caller's error, never a count (SH §17.1, §17.2); /7
// refuses the /8 member forums. Ported from evidencebook
// internal/plugin/standardhistory/vectors_test.go TestV8EntryErrors.
func TestV8EntryErrors(t *testing.T) {
	derive := func(t *testing.T, token, id string, edit func(deals []map[string]any)) error {
		t.Helper()
		_, deals, tc := case8(t, id)
		edit(deals)
		_, err := standardhistory.DeriveAs(token, "person", "person_declared", *tc.Inputs.AsOf, *tc.Inputs.Policy, dealsOf(t, deals))
		return err
	}
	forumsOf := func(name string, v any, drop bool) func([]map[string]any) {
		return func(deals []map[string]any) {
			d := dealNamed(t, deals, name)
			if drop {
				delete(d, "forums")
				return
			}
			d["forums"] = v
		}
	}
	answerOf := func(v any, drop bool) func([]map[string]any) {
		return func(deals []map[string]any) {
			x := firstDispute(t, deals)
			if drop {
				delete(x, "answer")
				return
			}
			x["answer"] = v
		}
	}
	require.NoError(t, derive(t, standardhistory.Derivation8, "seller-tallies", func([]map[string]any) {}))
	for name, edit := range map[string]func([]map[string]any){
		"forums unsorted":     forumsOf("deal-305", []any{"external", "auto"}, false),
		"forums repeated":     forumsOf("deal-305", []any{"auto", "auto"}, false),
		"forums a forum id":   forumsOf("deal-306", []any{"forum-7f3a"}, false),
		"forums not an array": forumsOf("deal-306", "rail", false),
		"forums null":         forumsOf("deal-306", nil, false),
		"forums missing":      forumsOf("deal-306", nil, true),
		"answer missing":      answerOf(nil, true),
		"answer unknown":      answerOf("late", false),
		"answer a boolean":    answerOf(true, false),
		"answer null":         answerOf(nil, false),
		"answer another case": func(deals []map[string]any) {
			x := firstDispute(t, deals)
			delete(x, "answer")
			x["ANSWER"] = "answered"
		},
		"withdrawn not withdrawn": answerOf("withdrawn", false),
	} {
		t.Run(name, func(t *testing.T) {
			require.Error(t, derive(t, standardhistory.Derivation8, "seller-tallies", edit))
		})
	}
	t.Run("a withdrawn dispute waiting", func(t *testing.T) {
		require.NoError(t, derive(t, standardhistory.Derivation8, "withdrawn-within-window", func([]map[string]any) {}))
		require.Error(t, derive(t, standardhistory.Derivation8, "withdrawn-within-window", func(deals []map[string]any) {
			n := 0
			for _, d := range dealNamed(t, deals, "deal-308")["disputes"].([]any) {
				if x := d.(map[string]any); x["answer"] == "withdrawn" {
					x["answer"] = "waiting"
					n++
				}
			}
			require.Equal(t, 1, n, "one withdrawn dispute")
		}))
	})
	t.Run("/7 refuses forums", func(t *testing.T) {
		require.Error(t, derive(t, standardhistory.Derivation7, "seller-tallies", func([]map[string]any) {}))
	})
}

// TestCheck8Recount: the /7 rule /8 inherits holds in the recount: deal-602's
// raised condition loss is provisional, so reading it as final without the
// card's split changed fails counts_recompute (SH §16.3).
func TestCheck8Recount(t *testing.T) {
	card, deals, tc := case8(t, "seller-tallies")
	x := dealNamed(t, deals, "deal-602")["disputes"].([]any)[0].(map[string]any)
	require.Equal(t, "provisional", x["finality"])
	x["finality"] = "final"
	raw, err := json.Marshal(card)
	require.NoError(t, err)
	p, err := standardhistory.CheckAs(standardhistory.Derivation8, raw, tc.Inputs.Policy, tc.Inputs.AsOf, dealsOf(t, deals))
	require.NoError(t, err)
	assert.Equal(t, standardhistory.Fail, p["counts_recompute"])
}
