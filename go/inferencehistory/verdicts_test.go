// SPDX-License-Identifier: Apache-2.0

package inferencehistory_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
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

// countMember is one count member a test adds to the real history: its name,
// unit, check and signer, each period's cells, and a change that may alter the
// member before it is signed.
type countMember struct {
	name, unit, check, signer string
	cells                     []any
	change                    func(member obj)
}

// withVerdicts evaluates testdata/real-history-card.json with a verdict_counts
// member over its periods, re-signed by a key of this test: cells is each
// period's, and change may alter the member before it is signed.
func withVerdicts(t *testing.T, profile string, cells []any, change func(member obj)) inferencehistory.Result {
	t.Helper()
	return withMembers(t, profile, countMember{"verdict_counts", "referee_verdicts", "referee_verdict", "checker", cells, change})
}

// withMembers is withVerdicts for any members of the closed list of check kinds.
func withMembers(t *testing.T, profile string, members ...countMember) inferencehistory.Result {
	t.Helper()
	c := loadReal(t)
	object := func(data []byte) obj {
		v, err := evidencerequest.DecodeJSON(data)
		require.NoError(t, err)
		// SAFETY: every document decoded here is a JSON object, from the committed fixture or encoded by the test.
		return v.(obj)
	}
	encode := func(v any) []byte {
		data, err := evidencerequest.EncodeJCS(v)
		require.NoError(t, err)
		return data
	}
	definition := object(c.Definition)
	definition["profile"] = profile
	declared := []string{"history_card", "period_counts"}
	for _, m := range members {
		reads := "record held by this node: " + m.check
		// SAFETY: the committed definition has a members array.
		definition["members"] = append(definition["members"].([]any), obj{"name": m.name, "required": true,
			"reads": []any{reads}, "units": []any{obj{"where": "periods[].cells[]", "unit": m.unit}}})
		// SAFETY: the committed definition has a reads array.
		definition["reads"] = append(definition["reads"].([]any), reads)
		declared = append(declared, m.name)
	}
	sort.Strings(declared)
	witnessed := profile == inferencehistory.Profile3 || profile == inferencehistory.Profile4
	if witnessed {
		// SAFETY: the committed definition has a reads array.
		definition["reads"] = append(definition["reads"].([]any), inferencehistory.WitnessRead)
	}
	digest := evidencerequest.Digest(encode(definition))

	reply := object([]byte(c.Reply))
	// SAFETY: the committed reply carries its artifact as a string.
	octets, err := base64.RawURLEncoding.DecodeString(reply["artifact"].(string))
	require.NoError(t, err)
	artifact := object(octets)
	// SAFETY: the committed artifact has a period_counts object.
	counts := artifact["period_counts"].(obj)
	for _, m := range members {
		var periods []any
		// SAFETY: the committed period_counts has a periods array.
		for _, p := range counts["periods"].([]any) {
			// SAFETY: the committed periods are objects.
			periods = append(periods, obj{"from": p.(obj)["from"], "to": p.(obj)["to"], "cells": m.cells})
		}
		require.NotEmpty(t, periods)
		member := obj{"check": m.check, "signed_by": m.signer,
			"policy": evidencerequest.Digest(encode(definition["period_policy"])), "periods": periods}
		// A copy, so change cannot reach the caller's cells.
		member = object(encode(member))
		if m.change != nil {
			m.change(member)
		}
		artifact[m.name] = member
	}
	artifact["declared"] = slices.Clone(toAny(declared))
	if witnessed {
		artifact["witness_named"] = true
	}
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
	// SAFETY: withMembers builds member.periods from objects, each with the test's array of object cells.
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
			// SAFETY: withMembers builds member.periods from objects, each with the test's array of object cells.
			p := m["periods"].([]any)[0].(obj)
			// SAFETY: withMembers builds each period with the test's cells array.
			p["cells"] = p["cells"].([]any)[:len(p["cells"].([]any))-1]
		}},
		{"a cell of no result", "artifact_form", func(m obj) {
			// SAFETY: withMembers builds member.periods from objects, each with the test's array of object cells.
			p := m["periods"].([]any)[0].(obj)
			// SAFETY: withMembers builds each period with the test's cells array.
			p["cells"] = append(p["cells"].([]any), obj{"dimension": obj{"result": "other"}})
		}},
		{"models out of order", "artifact_form", func(m obj) {
			// SAFETY: withMembers builds member.periods from objects, each with the test's array of object cells.
			cells := m["periods"].([]any)[0].(obj)["cells"].([]any)
			cells[0], cells[1] = cells[1], cells[0]
		}},
		{"another unit", "units", func(m obj) { firstCell(m)["unit"] = "exchanges_served" }},
		{"a stronger label", "labels", func(m obj) { firstCell(m)["label"] = "peer_confirmed" }},
		{"another policy", "period_alignment", func(m obj) { m["policy"] = strings.Repeat("0", 64) }},
		{"a period left out", "period_alignment", func(m obj) { m["periods"] = []any{} }},
		// SAFETY: withMembers builds member.periods from objects, each with the test's array of object cells.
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

func toAny(in []string) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}

// auditCell is one flat cell of a receipt audit table: the result alone is its
// dimension (ISH §5.4).
func auditCell(result string, value any, why string) obj {
	c := obj{"dimension": obj{"result": result}, "label": "self_reported", "unit": "receipt_audits", "value": value}
	if why != "" {
		c["suppressed"] = why
	}
	return c
}

// heldAudits is one period's cells that break no rule: passed published, failed
// withheld below the floor.
func heldAudits() []any {
	return []any{auditCell("passed", uint64(7), ""), auditCell("failed", nil, "below_floor")}
}

func refereeMember(change func(obj)) countMember {
	return countMember{"verdict_counts", "referee_verdicts", "referee_verdict", "checker", heldVerdicts(publishedTable()...), change}
}

func auditMember(change func(obj)) countMember {
	return countMember{"receipt_audit_counts", "receipt_audits", "receipt_audit", "requesting_node", heldAudits(), change}
}

// An audit-only history and an audit-plus-referee history are read under /4, and
// adding the audit counts leaves the referee count's checks as they were.
func TestReceiptAuditCountsAreRead(t *testing.T) {
	only := withMembers(t, inferencehistory.Profile4, auditMember(nil))
	assert.Empty(t, failedProperties(only))
	assert.True(t, only.Accepted)
	both := withMembers(t, inferencehistory.Profile4, refereeMember(nil), auditMember(nil))
	assert.Empty(t, failedProperties(both))
	assert.True(t, both.Accepted)
	referee := withMembers(t, inferencehistory.Profile4, refereeMember(nil))
	assert.Equal(t, referee.Properties, both.Properties)
	assert.Equal(t, 4, both.Witness.Revision)
}

// Before /4 a member named receipt_audit_counts is the host's own and is left
// unread, so nothing in it can fail a check, under a unit of the host's choice;
// the unit receipt_audits is /4's alone, and the member is the Standard level's.
func TestReceiptAuditCountsBeforeRevision4AreTheHostsOwn(t *testing.T) {
	own := func(change func(obj)) countMember {
		m := auditMember(change)
		m.unit = "records"
		for _, c := range m.cells {
			// SAFETY: the test builds every cell with verdictCell or auditCell, each an obj.
			c.(obj)["unit"] = "records"
		}
		return m
	}
	for _, profile := range []string{inferencehistory.Profile, inferencehistory.Profile1, inferencehistory.Profile2, inferencehistory.Profile3} {
		r := withMembers(t, profile, own(func(m obj) {
			m["signed_by"] = "anything"
			m["host"] = "own"
		}))
		assert.Empty(t, failedProperties(r), profile)
		assert.True(t, r.Accepted, profile)
		// The /4 unit in an earlier definition is not a unit of that revision.
		r = withMembers(t, profile, auditMember(nil))
		assert.Equal(t, []string{"definition_form"}, failedProperties(r), profile)
	}
}

// Each kind's member names exactly its own check and signer, unit, results and
// floor rules: a kind is never read in another's slot, and the checks that
// read the referee member read the audit member the same way.
func TestReceiptAuditCountsFailEachCheck(t *testing.T) {
	// SAFETY: withMembers builds member.periods from objects, each with the test's array of object cells.
	cellOf := func(m obj, i int) obj { return m["periods"].([]any)[0].(obj)["cells"].([]any)[i].(obj) }
	for _, c := range []struct {
		name, property string
		members        func() []countMember
	}{
		{"the audit's content in the referee slot", "artifact_form", func() []countMember {
			m := auditMember(nil)
			m.name, m.unit = "verdict_counts", "referee_verdicts"
			return []countMember{m}
		}},
		{"the referee's content in the audit slot", "artifact_form", func() []countMember {
			m := refereeMember(nil)
			m.name, m.unit = "receipt_audit_counts", "receipt_audits"
			return []countMember{m}
		}},
		{"signed by the node", "artifact_form", func() []countMember {
			return []countMember{auditMember(func(m obj) { m["signed_by"] = "node" })}
		}},
		{"signed by the checker", "artifact_form", func() []countMember {
			return []countMember{auditMember(func(m obj) { m["signed_by"] = "checker" })}
		}},
		{"another check", "artifact_form", func() []countMember {
			return []countMember{auditMember(func(m obj) { m["check"] = "referee_verdict" })}
		}},
		{"a referee result", "artifact_form", func() []countMember {
			// SAFETY: auditCell builds dimension as an obj.
			return []countMember{auditMember(func(m obj) { cellOf(m, 0)["dimension"].(obj)["result"] = "corroborated" })}
		}},
		{"a model dimension", "artifact_form", func() []countMember {
			// SAFETY: auditCell builds dimension as an obj.
			return []countMember{auditMember(func(m obj) { cellOf(m, 0)["dimension"].(obj)["model_hash"] = hashA })}
		}},
		{"results out of order", "artifact_form", func() []countMember {
			return []countMember{auditMember(func(m obj) {
				// SAFETY: withMembers builds member.periods from objects, each with the test's array of object cells.
				cells := m["periods"].([]any)[0].(obj)["cells"].([]any)
				cells[0], cells[1] = cells[1], cells[0]
			})}
		}},
		{"a total across results", "artifact_form", func() []countMember {
			return []countMember{auditMember(func(m obj) {
				// SAFETY: withMembers builds member.periods from objects, each with the test's array of object cells.
				p := m["periods"].([]any)[0].(obj)
				// SAFETY: withMembers builds each period with the test's cells array.
				p["cells"] = append(p["cells"].([]any), auditCell("passed", uint64(9), ""))
			})}
		}},
		{"another unit", "units", func() []countMember {
			return []countMember{auditMember(func(m obj) { cellOf(m, 0)["unit"] = "referee_verdicts" })}
		}},
		{"a stronger label", "labels", func() []countMember {
			return []countMember{auditMember(func(m obj) { cellOf(m, 0)["label"] = "peer_confirmed" })}
		}},
		{"a period left out", "period_alignment", func() []countMember {
			return []countMember{auditMember(func(m obj) { m["periods"] = []any{} })}
		}},
		{"another policy", "period_alignment", func() []countMember {
			return []countMember{auditMember(func(m obj) { m["policy"] = strings.Repeat("0", 64) })}
		}},
		{"a value under the floor", "period_floor", func() []countMember {
			return []countMember{auditMember(func(m obj) { cellOf(m, 0)["value"] = uint64(4) })}
		}},
		{"a withheld cell with a value", "period_floor", func() []countMember {
			return []countMember{auditMember(func(m obj) { cellOf(m, 1)["value"] = uint64(2) })}
		}},
		{"complementary withholding", "period_floor", func() []countMember {
			return []countMember{auditMember(func(m obj) { cellOf(m, 1)["suppressed"] = "complementary" })}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := withMembers(t, inferencehistory.Profile4, c.members()...)
			assert.Equal(t, []string{c.property}, failedProperties(r))
			assert.False(t, r.Accepted)
		})
	}
}
