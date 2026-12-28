// SPDX-License-Identifier: BSD-3-Clause

package evidenceplan

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// A plan a Go caller builds itself can hold an int where Decode gives a json.Number: the schema accepts both,
// so it is refused, not a panic.
func TestThroughSeqThatIsNotDecodedIsRefused(t *testing.T) {
	node := map[string]any{
		"id": "n1", "operator": OperatorPopulation, "inputs": []any{},
		"params": map[string]any{"book_id": "b", "through_seq": 5, "record_types": []any{"t"}},
	}
	_, err := population([]any{}, node["params"].(map[string]any))
	var refusal *Error
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, PlanInvalid, refusal.Reason)

	node["params"].(map[string]any)["through_seq"] = json.Number("5")
	_, err = population([]any{}, node["params"].(map[string]any))
	require.NoError(t, err)
}
