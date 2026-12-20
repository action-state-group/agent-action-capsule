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

// testdata/finality-7.json and provisional-final-card.json are copied from
// evidencebook testdata/standard-history-v0 (finality-7.json, and the card of
// the case provisional-and-final-card-only in vectors-7.json), at the commit
// that merged standard_history/7 (SH §16): evidencebook 962129bce.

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

func card7(t *testing.T, edit func(card map[string]any)) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/provisional-final-card.json")
	require.NoError(t, err)
	var card map[string]any
	require.NoError(t, json.Unmarshal(data, &card))
	edit(card)
	out, err := json.Marshal(card)
	require.NoError(t, err)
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

func TestCheck6CardForSeven(t *testing.T) {
	p, err := standardhistory.CheckAs(standardhistory.Derivation7, card6(t, func(map[string]any) {}), nil, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, standardhistory.Fail, p["card_form"], "a /6 card answering a /7 request fails card_form")
}
