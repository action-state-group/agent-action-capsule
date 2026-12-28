// SPDX-License-Identifier: BSD-3-Clause

package bundle

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type earlierFormClaim struct {
	Status   string   `json:"status"`
	Findings []string `json:"findings"`
}

// The shared cases for a checkpoint in the draft -01 claims form: it still
// passes, and what rests on it is labelled.
func TestEarlierFormCheckpointCases(t *testing.T) {
	cases := earlierFormCases(t)
	claim := func(c ClaimResult) earlierFormClaim {
		return earlierFormClaim{c.Status, append([]string{}, c.Findings...)}
	}
	named := func(t *testing.T, strict StrictResult, name string) earlierFormClaim {
		t.Helper()
		for _, c := range strict.Claims {
			if c.Name == name {
				return claim(c.ClaimResult)
			}
		}
		t.Fatalf("no %s claim", name)
		return earlierFormClaim{}
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			var expect map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(c.Expect, &expect))
			want := func(name string) (out earlierFormClaim) {
				require.NoError(t, json.Unmarshal(expect[name], &out))
				return out
			}
			// Exactly the verdict of the current-form twin, which the shared case pins.
			var verdict string
			require.NoError(t, json.Unmarshal(expect["verdict"], &verdict))
			assert.Equal(t, verdict, string(VerifyStrict(c.Bundle, StrictOptions{}).Verdict))
			switch c.Kind {
			case "range":
				plain := VerifyBundle(c.Bundle)
				assert.Equal(t, want("interval_coverage"), claim(plain.IntervalCoverage))
				assert.Equal(t, want("per_record_membership"), claim(plain.PerRecordMembership))
				strict := VerifyStrict(c.Bundle, StrictOptions{})
				assert.Equal(t, want("strict_checkpoint"), named(t, strict, "checkpoint"))
				assert.Equal(t, want("strict_witnesses"), claim(*strict.Witnesses))
				standalone, _, _ := VerifyCheckpoint(c.Bundle)
				assert.Equal(t, want("strict_checkpoint"), claim(standalone))
			case "empty":
				strict := VerifyStrict(c.Bundle, StrictOptions{})
				assert.Equal(t, want("strict_checkpoint"), named(t, strict, "checkpoint"))
				assert.True(t, Drawable(VerifyBundle(c.Bundle)))
			case "parent":
				strict := VerifyStrict(c.Bundle, StrictOptions{})
				assert.Equal(t, want("strict_checkpoint"), named(t, strict, "checkpoint"))
				require.NotNil(t, strict.ParentWitness)
				assert.Equal(t, want("parent_witness"),
					earlierFormClaim{strict.ParentWitness.Status, strict.ParentWitness.Findings})
			case "composed":
				result := VerifyBundleWithOptions(c.Bundle, Options{
					ControllerBindings: c.ControllerBindings, BindingRevocations: c.BindingRevocations,
				})
				var composed *ComposedResult
				for _, extension := range result.Extensions {
					if extension.Kind == ComposedKind {
						composed = extension.Composed
					}
				}
				require.NotNil(t, composed)
				var want struct {
					Status string          `json:"status"`
					Anchor []string        `json:"anchor_checkpoint"`
					Joins  [][]interface{} `json:"joins"`
				}
				require.NoError(t, json.Unmarshal(c.Expect, &want))
				assert.Equal(t, want.Status, composed.Status, composed.Findings)
				anchors := []string{}
				for _, member := range composed.Members {
					if member.History != nil {
						anchors = append(anchors, member.History.AnchorCheckpoint)
					}
				}
				assert.Equal(t, want.Anchor, anchors)
				require.Len(t, composed.Joins, len(want.Joins))
				for i, join := range composed.Joins {
					findings := []interface{}{}
					for _, f := range join.Findings {
						findings = append(findings, f)
					}
					assert.Equal(t, want.Joins[i], []interface{}{join.Result, findings})
				}
			default:
				t.Fatalf("unknown kind %q", c.Kind)
			}
		})
	}
}

// Plain verification accepts content in the unprotected header, which the
// signature does not cover, so it labels that statement too; the strict
// reading refuses it.
func TestEarlierFormWithAnUnprotectedHeaderIsStillLabelled(t *testing.T) {
	cases := earlierFormCases(t)
	i := slices.IndexFunc(cases, func(c earlierFormCase) bool { return c.Kind == "range" })
	require.GreaterOrEqual(t, i, 0)
	bundle := cases[i].Bundle
	// SAFETY: the committed range case states checkpoint as an object.
	stated := bundle["checkpoint"].(map[string]interface{})
	// SAFETY: the committed checkpoint states cose as a string.
	raw, err := strictB64URL.DecodeString(stated["cose"].(string))
	require.NoError(t, err)
	var tagged cbor.Tag
	require.NoError(t, cbor.Unmarshal(raw, &tagged))
	// SAFETY: a COSE_Sign1 tag's content is an array.
	parts := tagged.Content.([]interface{})
	parts[1] = map[interface{}]interface{}{uint64(99): "x"}
	edited, err := cbor.Marshal(tagged)
	require.NoError(t, err)
	stated["cose"] = strictB64URL.EncodeToString(edited)
	assert.Contains(t, VerifyBundle(bundle).PerRecordMembership.Findings, findingEarlierForm)
	assert.Equal(t, VerdictInvalid, VerifyStrict(bundle, StrictOptions{}).Verdict)
}

type earlierFormCase struct {
	ID                 string                   `json:"id"`
	Kind               string                   `json:"kind"`
	Bundle             map[string]interface{}   `json:"bundle"`
	ControllerBindings []map[string]interface{} `json:"controller_bindings"`
	BindingRevocations []map[string]interface{} `json:"binding_revocations"`
	Expect             json.RawMessage          `json:"expect"`
}

func earlierFormCases(t *testing.T) []earlierFormCase {
	t.Helper()
	data, err := os.ReadFile("../../vectors/bundle/verifier-batch/vectors.json")
	require.NoError(t, err)
	var file struct {
		Cases []earlierFormCase `json:"earlier_form_checkpoint"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	require.NoError(t, decoder.Decode(&file))
	require.NotEmpty(t, file.Cases)
	return file.Cases
}

// swapping is an ErrEarlierForm that runs code when it is compared, which
// happens while the checkpoint statement is parsed.
type swapping struct{ compared func() }

func (s swapping) Error() string { return "earlier form" }

func (s swapping) Is(error) bool { s.compared(); return false }

// The checkpoint object stated when the parse began is the one compared after
// it: another put in its place is not read, and a change to it is.
func TestCheckpointObjectIsTheOneStatedBeforeTheParse(t *testing.T) {
	stated := earlierFormCases(t)[0].Bundle
	original := checkpoint.ErrEarlierForm
	t.Cleanup(func() { checkpoint.ErrEarlierForm = original })                       //nolint:antislop // the only code that runs during the parse is this error's Is
	verify := func(during func(bundle, object map[string]interface{})) ClaimResult { //nolint:antislop // a test edits the decoded Bundle
		bundle := cloneJSON(t, stated)
		object, ok := bundle["checkpoint"].(map[string]interface{})
		require.True(t, ok)
		ran := false
		checkpoint.ErrEarlierForm = swapping{func() { ran = true; during(bundle, object) }} //nolint:antislop // the only code that runs during the parse is this error's Is
		claim, _, _ := VerifyCheckpoint(bundle)
		require.True(t, ran, "the parse compared nothing")
		return claim
	}
	replaced := verify(func(bundle, _ map[string]interface{}) { bundle["checkpoint"] = map[string]interface{}{} }) //nolint:antislop // a test edits the decoded Bundle
	assert.Equal(t, "pass", replaced.Status, replaced.Findings)
	changed := verify(func(_, object map[string]interface{}) { delete(object, "root") }) //nolint:antislop // a test edits the decoded Bundle
	assert.Equal(t, []string{"checkpoint_field_missing:root"}, changed.Findings)
}
