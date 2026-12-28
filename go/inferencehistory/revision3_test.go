// SPDX-License-Identifier: Apache-2.0

package inferencehistory

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// realDefinition is the definition of testdata/real-history-card.json, a
// fresh copy, as a Profile (/0) definition.
func realDefinition(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile("testdata/real-history-card.json")
	require.NoError(t, err)
	var fx struct {
		Definition json.RawMessage `json:"definition"`
	}
	require.NoError(t, json.Unmarshal(data, &fx))
	v, err := evidencerequest.DecodeJSON(fx.Definition)
	require.NoError(t, err)
	// SAFETY: the committed fixture's definition is a JSON object.
	return v.(map[string]any)
}

func TestRevision3DefinitionForm(t *testing.T) {
	d := realDefinition(t)
	assert.True(t, definitionForm(d), "/0")

	with := func(profile string, mutate func(m map[string]any)) map[string]any {
		// SAFETY: jsonModel keeps a map a map.
		c := jsonModel(realDefinition(t)).(map[string]any)
		c["profile"] = profile
		if mutate != nil {
			mutate(c)
		}
		return c
	}
	// SAFETY: the committed definition has a reads array.
	addRead := func(m map[string]any) { m["reads"] = append(m["reads"].([]any), WitnessRead) }
	member := func(name string) func(m map[string]any) {
		return func(m map[string]any) {
			// SAFETY: the committed definition has a members array.
			m["members"] = append(m["members"].([]any), map[string]any{"name": name, "required": false,
				"reads": []any{"node: host flag"}, "units": []any{map[string]any{"where": name, "unit": "records"}}})
			// SAFETY: the committed definition has a reads array.
			m["reads"] = append(m["reads"].([]any), "node: host flag")
		}
	}

	assert.True(t, definitionForm(with(Profile2, nil)), "/2 reads end as /2's do")
	assert.False(t, definitionForm(with(Profile3, nil)), "/3 without the witness reads")
	assert.True(t, definitionForm(with(Profile3, addRead)), "/3 with the witness reads last")
	assert.False(t, definitionForm(with(Profile2, addRead)), "/2 never lists the witness reads")
	assert.False(t, definitionForm(with(Profile3, func(m map[string]any) {
		addRead(m)
		member("host_flag")(m)
	})), "the witness reads must be last")
	assert.True(t, definitionForm(with(Profile3, func(m map[string]any) {
		member("host_flag")(m)
		addRead(m)
	})), "a host member before the witness reads")
	assert.False(t, definitionForm(with(Profile3, func(m map[string]any) {
		member("witness_named")(m)
		addRead(m)
	})), "/3 reserves the member name witness_named")
	assert.True(t, definitionForm(with(Profile2, member("witness_named"))), "/2 allows a member of that name")
}

// artifactEnv is the real card's artifact as an envelope map whose anchor,
// derivation and subject match the artifact, so artifact_form reads only the
// artifact's members.
func artifactEnv(t *testing.T, d map[string]any, mutate func(a map[string]any)) map[string]any {
	t.Helper()
	_, env := realEnv(t)
	// SAFETY: the artifact of the committed real history card decodes to an object.
	a := env["artifact"].(map[string]any)
	a["witness_named"] = true
	if mutate != nil {
		mutate(a)
	}
	return map[string]any{"artifact": a, "anchor": map[string]any{"digest": a["anchor"]},
		"derivation": a["derivation"], "subject": a["subject"]}
}

func TestRevision3ArtifactForm(t *testing.T) {
	// SAFETY: jsonModel keeps a map a map.
	d3 := jsonModel(realDefinition(t)).(map[string]any)
	d3["profile"] = Profile3
	// SAFETY: jsonModel keeps a map a map.
	d2 := jsonModel(realDefinition(t)).(map[string]any)
	d2["profile"] = Profile2
	none := func(map[string]any) {}

	assert.True(t, artifactForm(d3, artifactEnv(t, d3, none)), "/3 with witness_named")
	assert.True(t, artifactForm(d3, artifactEnv(t, d3, func(a map[string]any) { a["witness_named"] = false })), "false")
	assert.False(t, artifactForm(d3, artifactEnv(t, d3, func(a map[string]any) { delete(a, "witness_named") })), "missing")
	assert.False(t, artifactForm(d3, artifactEnv(t, d3, func(a map[string]any) { a["witness_named"] = "yes" })), "not a boolean")
	assert.False(t, artifactForm(d3, artifactEnv(t, d3, func(a map[string]any) { a["witness_named"] = nil })), "null")
	assert.False(t, artifactForm(d3, artifactEnv(t, d3, func(a map[string]any) {
		// SAFETY: the committed artifact lists declared as an array.
		a["declared"] = append(a["declared"].([]any), "witness_named")
	})), "declared")
	assert.False(t, artifactForm(d2, artifactEnv(t, d2, none)), "a /2 artifact may not carry witness_named")
	assert.True(t, artifactForm(d2, artifactEnv(t, d2, func(a map[string]any) { delete(a, "witness_named") })), "/2 without")
}

// signedReceipt is a witness receipt over the checkpoint digest, signed by
// the key.
func signedReceipt(t *testing.T, key ed25519.PrivateKey, checkpoint any) map[string]any {
	t.Helper()
	// SAFETY: ed25519.PrivateKey.Public returns an ed25519.PublicKey.
	r := map[string]any{"checkpoint": checkpoint, "witness": hex.EncodeToString(key.Public().(ed25519.PublicKey))}
	r["sig"] = hex.EncodeToString(ed25519.Sign(key, jcs(r)))
	return r
}

func TestRevision3WitnessShown(t *testing.T) {
	_, pub := ed25519.PublicKey(nil), ed25519.PublicKey(nil)
	_ = pub
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	// SAFETY: ed25519.PrivateKey.Public returns an ed25519.PublicKey.
	pins := Pins{WitnessKeys: []string{hex.EncodeToString(key.Public().(ed25519.PublicKey))}}

	// A card of two JSON checkpoints (the vectors' form); witnessShown reads the
	// receipts and the digests, and cardContent is not asked.
	cp1 := map[string]any{"timestamp": "2026-10-02T00:00:00Z", "log_size": uint64(3)}
	cp2 := map[string]any{"timestamp": "2026-10-03T00:00:00Z", "log_size": uint64(4)}
	card := func(named any, receipts ...any) map[string]any {
		h := func(cp any, rs []any) any { return map[string]any{"checkpoint": cp, "receipts": rs} }
		first := []any{}
		first = append(first, receipts...)
		a := map[string]any{"witness_named": named,
			"history_card": map[string]any{"history": []any{h(cp1, first), h(cp2, []any{})}}}
		return map[string]any{"artifact": a}
	}
	d3 := map[string]any{"profile": Profile3}
	d2 := map[string]any{"profile": Profile2}
	r1, r2 := dig(cp1), dig(cp2)
	good1, good2 := signedReceipt(t, key, r1), signedReceipt(t, key, r2)
	forged := map[string]any{"checkpoint": r2, "witness": good2["witness"], "sig": "00"}
	unconfigured := signedReceipt(t, other, r2)
	nowhere := signedReceipt(t, key, dig("another checkpoint"))
	at := func(i int) *int { return &i }
	shown := func(d any, named any, beside []any, receipts ...any) WitnessShown {
		return witnessShown(pins, d, card(named, receipts...), beside)
	}

	t.Run("no receipt, witness named or not", func(t *testing.T) {
		s := shown(d3, true, nil)
		assert.Equal(t, WitnessPending, s.NoReceipt)
		assert.Equal(t, true, s.WitnessNamed)
		assert.Equal(t, NoWitness, shown(d3, false, nil).NoReceipt)
		assert.Equal(t, NoWitness, shown(d3, nil, nil).NoReceipt, "an absent witness_named names none")
	})
	t.Run("a card receipt carries and counts", func(t *testing.T) {
		s := shown(d3, true, nil, good1)
		assert.Equal(t, 1, s.ReceiptsCounted)
		assert.Empty(t, s.NoReceipt)
	})
	t.Run("a beside receipt counts", func(t *testing.T) {
		s := shown(d3, true, []any{good2})
		assert.Equal(t, 1, s.ReceiptsCounted)
		assert.Empty(t, s.ReceiptsNotCounted)
		assert.Empty(t, s.NoReceipt)
	})
	t.Run("a beside receipt over no checkpoint of the card is not carried", func(t *testing.T) {
		s := shown(d3, true, []any{nowhere})
		assert.Zero(t, s.ReceiptsCounted)
		assert.Equal(t, []NotCounted{{Reason: "covers no checkpoint of the card"}}, s.ReceiptsNotCounted)
		assert.Equal(t, WitnessPending, s.NoReceipt)
	})
	t.Run("a beside receipt that does not verify is carried and not counted", func(t *testing.T) {
		s := shown(d3, true, []any{forged})
		assert.Zero(t, s.ReceiptsCounted)
		assert.Equal(t, []NotCounted{{Checkpoint: at(1), Reason: "signature does not verify"}}, s.ReceiptsNotCounted)
		assert.Empty(t, s.NoReceipt)
	})
	t.Run("a beside receipt under an unconfigured key is carried and not counted", func(t *testing.T) {
		s := shown(d3, true, []any{unconfigured})
		assert.Equal(t, []NotCounted{{Checkpoint: at(1), Reason: "witness key not configured"}}, s.ReceiptsNotCounted)
		assert.Empty(t, s.NoReceipt)
	})
	t.Run("a receipt counts once per checkpoint and key, in either order", func(t *testing.T) {
		for _, beside := range [][]any{{good2, good2, good1}, {forged, good2}, {good2, forged}} {
			s := shown(d3, true, beside, good1)
			want := 2
			if len(beside) == 2 {
				want = 2 // the card's checkpoint 1 receipt and the checkpoint 2 one
			}
			assert.Equal(t, want, s.ReceiptsCounted)
		}
		assert.Equal(t, []NotCounted{{Checkpoint: at(1), Reason: "signature does not verify"}},
			shown(d3, true, []any{good2, forged}).ReceiptsNotCounted)
		assert.Equal(t, shown(d3, true, []any{good2, forged}).ReceiptsNotCounted,
			shown(d3, true, []any{forged, good2}).ReceiptsNotCounted)
	})
	t.Run("a /2 History reads no beside receipt and sets no /3 line", func(t *testing.T) {
		s := shown(d2, true, []any{good2}, good1)
		assert.Equal(t, 1, s.ReceiptsCounted)
		assert.Equal(t, 2, s.Revision)
		assert.Nil(t, s.WitnessNamed)
		assert.Empty(t, s.NoReceipt)
		assert.Equal(t, NoWitness, shown(d3, false, nil).NoReceipt)
	})
}

// A card of cll-checkpoint statements (ER §8.1) carries no receipts; a receipt
// beside the envelope names a checkpoint by the digest of the statement's
// octets, as the anchor does, and not by that of its hex text.
func TestRevision3BesideReceiptsOverACLLCard(t *testing.T) {
	_, env := realEnv(t)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	// SAFETY: ed25519.PrivateKey.Public returns an ed25519.PublicKey.
	pins := Pins{WitnessKeys: []string{hex.EncodeToString(key.Public().(ed25519.PublicKey))}}
	// SAFETY: the committed card's first entry is an object with a string checkpoint.
	statement := entries(env)[0].(map[string]any)["checkpoint"].(string)
	octets, err := hex.DecodeString(statement)
	require.NoError(t, err)
	// SAFETY: the artifact of the committed real history card decodes to an object.
	env["artifact"].(map[string]any)["witness_named"] = true
	d3 := map[string]any{"profile": Profile3}

	s := witnessShown(pins, d3, env, []any{signedReceipt(t, key, evidencerequest.Digest(octets))})
	assert.Equal(t, 1, s.ReceiptsCounted)
	assert.Empty(t, s.NoReceipt)

	s = witnessShown(pins, d3, env, []any{signedReceipt(t, key, dig(statement))})
	assert.Zero(t, s.ReceiptsCounted)
	assert.Equal(t, []NotCounted{{Reason: "covers no checkpoint of the card"}}, s.ReceiptsNotCounted)
	assert.Equal(t, WitnessPending, s.NoReceipt)
}

// Many unsigned receipts beside the envelope cost a lookup each, not a scan
// of the card (ISH §5.2: they are outside the signed envelope).
func TestRevision3BesideReceiptsManyAreCheap(t *testing.T) {
	_, env := realEnv(t)
	beside := make([]any, 20000)
	for i := range beside {
		beside[i] = map[string]any{"checkpoint": dig(i), "witness": "00", "sig": "00"}
	}
	s := witnessShown(Pins{}, map[string]any{"profile": Profile3}, env, beside)
	assert.Len(t, s.ReceiptsNotCounted, len(beside))
}

// The receipt audit counts are the Standard level's: a /4 Detailed definition
// may not list the member (ISH §4.3, §4.4, §5.4), where no period rule or floor
// would read its cells.
func TestRevision4ReceiptAuditCountsAreStandardOnly(t *testing.T) {
	detailed := func(audit bool) map[string]any {
		// SAFETY: jsonModel keeps a map a map.
		c := jsonModel(realDefinition(t)).(map[string]any)
		c["profile"] = Profile4
		c["level"] = Detailed
		c["recipient"] = "recipient-1"
		c["coverage_declaration"] = map[string]any{"kind": "holder_selected"}
		delete(c, "period_policy")
		// SAFETY: the committed definition has a reads array.
		c["reads"] = append(c["reads"].([]any), WitnessRead)
		if audit {
			// SAFETY: the committed definition has a members array.
			c["members"] = append(c["members"].([]any), map[string]any{"name": "receipt_audit_counts", "required": false,
				"reads": []any{"node: audits"}, "units": []any{map[string]any{"where": "periods[].cells[]", "unit": "receipt_audits"}}})
			// SAFETY: the committed definition has a reads array.
			reads := c["reads"].([]any)
			c["reads"] = append(reads[:len(reads)-1], "node: audits", WitnessRead)
		}
		return c
	}
	assert.True(t, definitionForm(detailed(false)), "a /4 Detailed definition")
	assert.False(t, definitionForm(detailed(true)), "with the audit counts")
}
