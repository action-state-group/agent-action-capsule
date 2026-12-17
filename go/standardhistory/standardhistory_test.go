// SPDX-License-Identifier: Apache-2.0

package standardhistory_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/standardhistory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The standard_history/6 card of the evidencebook corpus case counts-by-kind
// (testdata/standard-history-v0/vectors-6.json), checked under /6 from the
// card alone. AAC #1009: a card whose disputes.raised has no `of` is a
// denominator FAIL, not a panic.
func card6(t *testing.T, edit func(card map[string]any)) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/counts-by-kind-card.json")
	require.NoError(t, err)
	var card map[string]any
	require.NoError(t, json.Unmarshal(data, &card))
	edit(card)
	out, err := json.Marshal(card)
	require.NoError(t, err)
	return out
}

func check6(t *testing.T, edit func(card map[string]any)) map[string]string {
	t.Helper()
	p, err := standardhistory.CheckAs(standardhistory.Derivation6, card6(t, edit), nil, nil, nil)
	require.NoError(t, err)
	return p
}

func TestDenominator6(t *testing.T) {
	raised := func(card map[string]any) map[string]any {
		return card["disputes"].(map[string]any)["raised"].(map[string]any)
	}
	tests := []struct {
		name string
		edit func(card map[string]any)
		want string
	}{
		{"intact card", func(map[string]any) {}, standardhistory.Pass},
		{"disputes.raised.of missing", func(c map[string]any) { delete(raised(c), "of") }, standardhistory.Fail},
		// Only the SH §15.3 comparison rejects this: 5 condition claims against 4 raised disputes.
		{"condition_claims.of above disputes.raised.of", func(c map[string]any) {
			c["condition_claims"].(map[string]any)["of"] = 5
		}, standardhistory.Fail},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var p map[string]string
			require.NotPanics(t, func() { p = check6(t, tc.edit) })
			assert.Equal(t, standardhistory.Pass, p["card_form"])
			assert.Equal(t, standardhistory.Pass, p["counts_integral"])
			assert.Equal(t, tc.want, p["denominator"])
		})
	}
}
