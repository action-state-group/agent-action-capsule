// SPDX-License-Identifier: Apache-2.0

package inferencehistory_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/agent-action-capsule/go/inferencehistory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type obj = map[string]any

func verdictCell(result, hash string, value any, why string) obj {
	dimension := obj{"result": result}
	if hash != "" {
		dimension["model_hash"] = hash
	}
	c := obj{"dimension": dimension, "label": "self_reported", "unit": "referee_verdicts", "value": value}
	if why != "" {
		c["suppressed"] = why
	}
	return c
}

// heldVerdicts is one period's cells that break no rule: the corroborated
// table given, then an empty table for each other result.
func heldVerdicts(corroborated ...any) []any {
	out := append([]any{}, corroborated...)
	for _, result := range []string{"contradicted", "inconclusive", "not_comparable"} {
		out = append(out, verdictCell(result, "", nil, "below_floor"))
	}
	return out
}

var hashA, hashB = strings.Repeat("a", 64), strings.Repeat("b", 64)

func publishedTable() []any {
	return []any{
		verdictCell("corroborated", hashA, uint64(6), ""),
		verdictCell("corroborated", hashB, uint64(7), ""),
		verdictCell("corroborated", "", uint64(13), ""),
	}
}

// withVerdicts evaluates testdata/real-history-card.json with a verdict_counts
// member over its periods, re-signed by a key of this test: cells is each
// period's, and change may alter the member before it is signed.
func withVerdicts(t *testing.T, profile string, cells []any, change func(member obj)) inferencehistory.Result {
	t.Helper()
	c := loadReal(t)
	object := func(data []byte) obj {
		v, err := evidencerequest.DecodeJSON(data)
		require.NoError(t, err)
		return v.(obj)
	}
	encode := func(v any) []byte {
		data, err := evidencerequest.EncodeJCS(v)
		require.NoError(t, err)
		return data
	}
	definition := object(c.Definition)
	definition["profile"] = profile
	reads := "record: referee verdict held by this node"
	definition["members"] = append(definition["members"].([]any), obj{"name": "verdict_counts", "required": true,
		"reads": []any{reads}, "units": []any{obj{"where": "periods[].cells[]", "unit": "referee_verdicts"}}})
	definition["reads"] = append(definition["reads"].([]any), reads)
	digest := evidencerequest.Digest(encode(definition))

	reply := object([]byte(c.Reply))
	octets, err := base64.RawURLEncoding.DecodeString(reply["artifact"].(string))
	require.NoError(t, err)
	artifact := object(octets)
	counts := artifact["period_counts"].(obj)
	var periods []any
	for _, p := range counts["periods"].([]any) {
		periods = append(periods, obj{"from": p.(obj)["from"], "to": p.(obj)["to"], "cells": cells})
	}
	require.NotEmpty(t, periods)
	member := obj{"check": "referee_verdict", "signed_by": "checker",
		"policy": evidencerequest.Digest(encode(definition["period_policy"])), "periods": periods}
	// A copy, so change cannot reach the caller's cells.
	member = object(encode(member))
	if change != nil {
		change(member)
	}
	artifact["verdict_counts"] = member
	artifact["declared"] = []any{"history_card", "period_counts", "verdict_counts"}
	artifact["derivation"] = digest

	request := object([]byte(c.Request))
	request["derivation"] = digest
	requestOctets := encode(request)
	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	reply["artifact"] = base64.RawURLEncoding.EncodeToString(encode(artifact))
	reply["artifact_digest"] = evidencerequest.Digest(encode(artifact))
	reply["derivation"] = digest
	reply["request_digest"] = evidencerequest.Digest(requestOctets)
	reply["responder"] = hex.EncodeToString(public)
	reply["sig"] = hex.EncodeToString(ed25519.Sign(private, evidencerequest.EnvelopeSigningInput(reply)))

	c.Definition = json.RawMessage(encode(definition))
	c.Request = string(requestOctets)
	c.ResponderKey = hex.EncodeToString(public)
	return c.evaluate(t, c.LogKey, encode(reply))
}

func failedProperties(r inferencehistory.Result) []string {
	failed := []string{}
	for name, status := range r.Properties {
		if status == evidencerequest.StatusFail {
			failed = append(failed, name)
		}
	}
	return failed
}

func firstCell(member obj) obj {
	return member["periods"].([]any)[0].(obj)["cells"].([]any)[0].(obj)
}

func TestVerdictCountsAreRead(t *testing.T) {
	for _, profile := range []string{inferencehistory.Profile, inferencehistory.Profile1, inferencehistory.Profile2} {
		r := withVerdicts(t, profile, heldVerdicts(publishedTable()...), nil)
		assert.Empty(t, failedProperties(r), profile)
		assert.True(t, r.Accepted, profile)
	}
}

// Each of the five checks reads verdict_counts (#723).
func TestVerdictCountsFailEachCheck(t *testing.T) {
	for _, c := range []struct {
		name, property string
		change         func(member obj)
	}{
		{"signed by the node", "artifact_form", func(m obj) { m["signed_by"] = "node" }},
		{"another check", "artifact_form", func(m obj) { m["check"] = "self_check" }},
		{"another member", "artifact_form", func(m obj) { m["total"] = uint64(1) }},
		{"a result's table dropped", "artifact_form", func(m obj) {
			p := m["periods"].([]any)[0].(obj)
			p["cells"] = p["cells"].([]any)[:len(p["cells"].([]any))-1]
		}},
		{"a cell of no result", "artifact_form", func(m obj) {
			p := m["periods"].([]any)[0].(obj)
			p["cells"] = append(p["cells"].([]any), obj{"dimension": obj{"result": "other"}})
		}},
		{"models out of order", "artifact_form", func(m obj) {
			cells := m["periods"].([]any)[0].(obj)["cells"].([]any)
			cells[0], cells[1] = cells[1], cells[0]
		}},
		{"another unit", "units", func(m obj) { firstCell(m)["unit"] = "exchanges_served" }},
		{"a stronger label", "labels", func(m obj) { firstCell(m)["label"] = "peer_confirmed" }},
		{"another policy", "period_alignment", func(m obj) { m["policy"] = strings.Repeat("0", 64) }},
		{"a period left out", "period_alignment", func(m obj) { m["periods"] = []any{} }},
		{"a period moved", "period_alignment", func(m obj) { m["periods"].([]any)[0].(obj)["from"] = "2026-01-05T00:00:00Z" }},
		{"a value under the floor", "period_floor", func(m obj) { firstCell(m)["value"] = uint64(4) }},
		{"a withheld cell with a value", "period_floor", func(m obj) { firstCell(m)["suppressed"] = "below_floor" }},
		{"an unknown reason", "period_floor", func(m obj) {
			firstCell(m)["suppressed"], firstCell(m)["value"] = "other", nil
		}},
		{"one withheld beside the total", "period_floor", func(m obj) {
			firstCell(m)["suppressed"], firstCell(m)["value"] = "below_floor", nil
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := withVerdicts(t, inferencehistory.Profile, heldVerdicts(publishedTable()...), c.change)
			assert.Equal(t, []string{c.property}, failedProperties(r))
			assert.False(t, r.Accepted)
			if c.property == "artifact_form" {
				// No property after it is reported (ISH §8.3).
				assert.Len(t, r.Properties, 3)
			}
		})
	}
}

// /0's rule for a verdict table asks more than its rule for period counts: the
// cells add up to the total, and the total never fixes the withheld ones.
func TestRevision0VerdictTable(t *testing.T) {
	hidden := func(hash string) obj { return verdictCell("corroborated", hash, nil, "below_floor") }
	total := func(n uint64) obj { return verdictCell("corroborated", "", n, "") }
	for _, c := range []struct {
		name  string
		table []any
		ok    bool
	}{
		{"a total unequal to its cells, none withheld", []any{
			verdictCell("corroborated", hashA, uint64(6), ""), verdictCell("corroborated", hashB, uint64(7), ""), total(14)}, false},
		{"a total short of its cells", []any{
			verdictCell("corroborated", hashA, uint64(6), ""), verdictCell("corroborated", hashB, uint64(7), ""), total(12)}, false},
		{"a positive total with no cells", []any{total(8)}, false},
		// Floor 5: two hashes of 4 each, or of 1 each, are the only way.
		{"two withheld at the most each holds", []any{hidden(hashA), hidden(hashB), total(8)}, false},
		{"two withheld at one each beside a published cell", []any{
			hidden(hashA), hidden(hashB), verdictCell("corroborated", strings.Repeat("c", 64), uint64(5), ""), total(7)}, false},
		{"two withheld the total leaves open", []any{hidden(hashA), hidden(hashB), total(6)}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := withVerdicts(t, inferencehistory.Profile, heldVerdicts(c.table...), nil)
			if c.ok {
				assert.Empty(t, failedProperties(r))
			} else {
				assert.Equal(t, []string{"period_floor"}, failedProperties(r))
			}
		})
	}
}

// Under /1 and /2 a verdict table is held to that revision's rule: /1 on, a
// total that pins the withheld cells is itself withheld as complementary.
func TestLaterRevisionVerdictTables(t *testing.T) {
	hidden := func(hash string) obj { return verdictCell("corroborated", hash, nil, "below_floor") }
	pinned := []any{hidden(hashA), hidden(hashB), verdictCell("corroborated", "", uint64(8), "")}
	withheld := []any{hidden(hashA), hidden(hashB), verdictCell("corroborated", "", nil, "complementary")}
	for _, profile := range []string{inferencehistory.Profile1, inferencehistory.Profile2} {
		assert.Equal(t, []string{"period_floor"}, failedProperties(withVerdicts(t, profile, heldVerdicts(pinned...), nil)), profile)
		assert.Empty(t, failedProperties(withVerdicts(t, profile, heldVerdicts(withheld...), nil)), profile)
	}
}
