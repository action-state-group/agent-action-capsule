// SPDX-License-Identifier: Apache-2.0

package standardhistory_test

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/standardhistory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testdata/finality-7.json and vectors-7.json are copied unchanged from
// evidencebook testdata/standard-history-v0, at the commit that merged
// standard_history/7 (SH §16), evidencebook 962129bce (the same bytes as on
// its main b312155d: sha256 7645aee4...4584e6 for vectors-7.json).

// vectorCase7 is one case of vectors-7.json.
type vectorCase7 struct {
	ID     string `json:"id"`
	Inputs struct {
		Card       json.RawMessage         `json:"card"`
		Derivation string                  `json:"derivation"`
		Policy     *standardhistory.Policy `json:"policy"`
		AsOf       *standardhistory.AsOf   `json:"as_of"`
		Deals      []standardhistory.Deal  `json:"deals"`
	} `json:"inputs"`
	Expected struct {
		Properties map[string]string `json:"properties"`
		Standard   bool              `json:"standard"`
		Fails      []string          `json:"fails"`
	} `json:"expected"`
}

func vectors7(t *testing.T) []vectorCase7 {
	t.Helper()
	return vectorsIn(t, "testdata/vectors-7.json")
}

// vectorsIn reads a standard-history-v0 vector file of the vectors-7.json
// shape, which vectors-8.json shares.
func vectorsIn(t *testing.T, path string) []vectorCase7 {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var set struct {
		Count int           `json:"count"`
		Cases []vectorCase7 `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &set))
	require.Len(t, set.Cases, set.Count)
	return set.Cases
}

// TestVectors7 runs every case of vectors-7.json, negatives included, and
// rebuilds each fully checked standard card with DeriveAs.
func TestVectors7(t *testing.T) {
	runVectors(t, vectors7(t))
}

// runVectors checks each case under its token and rebuilds each fully
// checked standard card with DeriveAs.
func runVectors(t *testing.T, cases []vectorCase7) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			got, err := standardhistory.CheckAs(tc.Inputs.Derivation, tc.Inputs.Card, tc.Inputs.Policy, tc.Inputs.AsOf, tc.Inputs.Deals)
			require.NoError(t, err)
			assert.Equal(t, tc.Expected.Properties, got)
			assert.Equal(t, tc.Expected.Standard, standardhistory.IsStandard(got))
			var fails []string
			for _, k := range standardhistory.Properties {
				if got[k] == standardhistory.Fail {
					fails = append(fails, k)
				}
			}
			assert.ElementsMatch(t, tc.Expected.Fails, fails)
			if !tc.Expected.Standard || tc.Inputs.Policy == nil || tc.Inputs.AsOf == nil || tc.Inputs.Deals == nil {
				return
			}
			var card map[string]any
			require.NoError(t, json.Unmarshal(tc.Inputs.Card, &card))
			derived, err := standardhistory.DeriveAs(tc.Inputs.Derivation, card["holder_kind"].(string),
				card["controller_class"].(string), *tc.Inputs.AsOf, *tc.Inputs.Policy, tc.Inputs.Deals)
			require.NoError(t, err)
			assert.JSONEq(t, string(tc.Inputs.Card), string(derived))
		})
	}
}

func TestFinality7Vectors(t *testing.T) {
	data, err := os.ReadFile("testdata/finality-7.json")
	require.NoError(t, err)
	var set struct {
		Cases []struct {
			ID     string `json:"id"`
			Inputs struct {
				Ruling standardhistory.Ruling `json:"ruling"`
				At     string                 `json:"at"`
			} `json:"inputs"`
			Expected string `json:"expected"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &set))
	require.NotEmpty(t, set.Cases)
	for _, c := range set.Cases {
		t.Run(c.ID, func(t *testing.T) {
			at, err := time.Parse(time.RFC3339, c.Inputs.At)
			require.NoError(t, err)
			got, err := standardhistory.Finality(c.Inputs.Ruling, at)
			require.NoError(t, err)
			assert.Equal(t, c.Expected, got)
		})
	}
}

func TestFinalityMalformedTime(t *testing.T) {
	bad := "not a time"
	at := time.Date(2026, 10, 10, 12, 0, 0, 0, time.UTC)
	for name, r := range map[string]standardhistory.Ruling{
		"challenge_by": {Final: false, ChallengeBy: &bad},
		"challenge at": {Final: false, Challenges: []standardhistory.Challenge{{At: bad}}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := standardhistory.Finality(r, at)
			assert.Error(t, err, "a malformed time is an error whatever the ruling's mark")
		})
	}
}

// case7 is the inputs of the case provisional-and-final of vectors-7.json.
type case7 struct {
	Card   json.RawMessage        `json:"card"`
	Policy standardhistory.Policy `json:"policy"`
	AsOf   standardhistory.AsOf   `json:"as_of"`
	Deals  []map[string]any       `json:"deals"`
}

func load7(t *testing.T) case7 {
	t.Helper()
	data, err := os.ReadFile("testdata/vectors-7.json")
	require.NoError(t, err)
	var set struct {
		Cases []struct {
			ID     string `json:"id"`
			Inputs case7  `json:"inputs"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &set))
	for _, c := range set.Cases {
		if c.ID == "provisional-and-final" {
			return c.Inputs
		}
	}
	require.Fail(t, "case provisional-and-final not in vectors-7.json")
	return case7{}
}

func card7(t *testing.T, edit func(card map[string]any)) []byte {
	t.Helper()
	var card map[string]any
	require.NoError(t, json.Unmarshal(load7(t).Card, &card))
	edit(card)
	out, err := json.Marshal(card)
	require.NoError(t, err)
	return out
}

// deals7 returns the case's deals with edit applied to the dispute of the
// named deal at index i.
func deals7(t *testing.T, deal string, i int, edit func(d map[string]any)) []standardhistory.Deal {
	t.Helper()
	c := load7(t)
	for _, d := range c.Deals {
		if d["deal"] == deal {
			edit(d["disputes"].([]any)[i].(map[string]any))
		}
	}
	data, err := json.Marshal(c.Deals)
	require.NoError(t, err)
	var out []standardhistory.Deal
	require.NoError(t, json.Unmarshal(data, &out))
	return out
}

func TestCheck7Card(t *testing.T) {
	raised := func(card map[string]any) map[string]any {
		return card["disputes"].(map[string]any)["raised"].(map[string]any)
	}
	tests := []struct {
		name  string
		token string
		edit  func(card map[string]any)
		prop  string
		want  string
	}{
		{"intact card", standardhistory.Derivation7, func(map[string]any) {}, "denominator", standardhistory.Pass},
		{"intact card form", standardhistory.Derivation7, func(map[string]any) {}, "card_form", standardhistory.Pass},
		{"by_outcome parts do not add up to of", standardhistory.Derivation7, func(c map[string]any) {
			raised(c)["by_outcome"].(map[string]any)["for_final"] = 2
		}, "denominator", standardhistory.Fail},
		// SH §16.3: lost is at most against_final; the card has 0 final losses.
		{"lost above against_final", standardhistory.Derivation7, func(c map[string]any) {
			c["condition_claims"].(map[string]any)["lost"] = 1
		}, "denominator", standardhistory.Fail},
		{"a /6 by_outcome in a /7 card", standardhistory.Derivation7, func(c map[string]any) {
			raised(c)["by_outcome"] = map[string]any{"of": 4, "open": 2, "for": 1, "against": 1, "split": 0, "no_finding": 0, "withdrawn": 0}
		}, "card_form", standardhistory.Fail},
		{"a /7 card for a /6 request", standardhistory.Derivation6, func(map[string]any) {}, "card_form", standardhistory.Fail},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var p map[string]string
			require.NotPanics(t, func() {
				var err error
				p, err = standardhistory.CheckAs(tc.token, card7(t, tc.edit), nil, nil, nil)
				require.NoError(t, err)
			})
			assert.Equal(t, tc.want, p[tc.prop])
		})
	}
}

// The recount reads each dispute's finality (SH §16.2, §16.3): deal-308's
// received loss is provisional and deal-602's raised condition loss is
// provisional, so neither is a final loss.
func TestCheck7Recount(t *testing.T) {
	c := load7(t)
	check := func(deals []standardhistory.Deal) (map[string]string, error) {
		return standardhistory.CheckAs(standardhistory.Derivation7, c.Card, &c.Policy, &c.AsOf, deals)
	}
	t.Run("intact deals recount to the card", func(t *testing.T) {
		p, err := check(deals7(t, "deal-308", 0, func(map[string]any) {}))
		require.NoError(t, err)
		assert.True(t, standardhistory.IsStandard(p), "%v", p)
	})
	t.Run("derived card equals the vector card", func(t *testing.T) {
		var card map[string]any
		require.NoError(t, json.Unmarshal(c.Card, &card))
		derived, err := standardhistory.DeriveAs(standardhistory.Derivation7, card["holder_kind"].(string),
			card["controller_class"].(string), c.AsOf, c.Policy, deals7(t, "deal-308", 0, func(map[string]any) {}))
		require.NoError(t, err)
		assert.JSONEq(t, string(c.Card), string(derived))
	})
	// A raised condition claim lost with a final ruling is in lost (SH §16.3):
	// with deal-602's ruling final and the card's split updated, the recount
	// holds only if lost is 1.
	t.Run("a final raised condition loss counts in lost", func(t *testing.T) {
		deals := deals7(t, "deal-602", 0, func(d map[string]any) { d["finality"] = "final" })
		final := func(lost int) []byte {
			return card7(t, func(card map[string]any) {
				bo := card["disputes"].(map[string]any)["raised"].(map[string]any)["by_outcome"].(map[string]any)
				bo["against_provisional"] = 0
				bo["against_final"] = 1
				card["condition_claims"].(map[string]any)["lost"] = lost
			})
		}
		p, err := standardhistory.CheckAs(standardhistory.Derivation7, final(0), &c.Policy, &c.AsOf, deals)
		require.NoError(t, err)
		assert.Equal(t, standardhistory.Fail, p["counts_recompute"], "lost 0 for a final loss")
		p, err = standardhistory.CheckAs(standardhistory.Derivation7, final(1), &c.Policy, &c.AsOf, deals)
		require.NoError(t, err)
		assert.True(t, standardhistory.IsStandard(p), "%v", p)
	})
	for name, tc := range map[string]struct {
		deal string
		edit func(d map[string]any)
	}{
		"a provisional received loss counted final": {"deal-308", func(d map[string]any) { d["finality"] = "final" }},
		"a provisional raised condition loss counted final (lost)": {"deal-602", func(d map[string]any) {
			d["finality"] = "final"
		}},
		"a final ruling counted provisional": {"deal-302", func(d map[string]any) { d["finality"] = "provisional" }},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := check(deals7(t, tc.deal, 0, tc.edit))
			require.NoError(t, err)
			assert.Equal(t, standardhistory.Fail, p["counts_recompute"])
		})
	}
	for name, tc := range map[string]struct {
		deal string
		edit func(d map[string]any)
	}{
		"finality missing":                     {"deal-308", func(d map[string]any) { delete(d, "finality") }},
		"finality unknown":                     {"deal-308", func(d map[string]any) { d["finality"] = "later" }},
		"finality not a string":                {"deal-308", func(d map[string]any) { d["finality"] = 1 }},
		"finality none for a ruled dispute":    {"deal-308", func(d map[string]any) { d["finality"] = "none" }},
		"finality final for an open dispute":   {"deal-307", func(d map[string]any) { d["finality"] = "final" }},
		"finality provisional for an open one": {"deal-307", func(d map[string]any) { d["finality"] = "provisional" }},
		"finality in another case":             {"deal-308", func(d map[string]any) { delete(d, "finality"); d["Finality"] = "final" }},
	} {
		t.Run("input error: "+name, func(t *testing.T) {
			_, err := check(deals7(t, tc.deal, 0, tc.edit))
			assert.Error(t, err)
		})
	}
}

func TestCheck6CardForSeven(t *testing.T) {
	p, err := standardhistory.CheckAs(standardhistory.Derivation7, card6(t, func(map[string]any) {}), nil, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, standardhistory.Fail, p["card_form"], "a /6 card answering a /7 request fails card_form")
}
