// SPDX-License-Identifier: Apache-2.0

package inferencehistory

import "github.com/action-state-group/agent-action-capsule/go/evidencerequest"

// The optional verdict counts member (ISH §4.3, §5.3): the referee verdicts a
// node holds about itself, over the same periods as period_counts. Each period
// lists, for each result of verdictResults in order, one cell per model hash in
// hash order and then the result's total; each result is a table of its own
// under the floor. It is read as the Rust inference_history module reads it.
const (
	periodCounts  = "period_counts"
	verdictCounts = "verdict_counts"
	verdictUnit   = "referee_verdicts"
	verdictCheck  = "referee_verdict"
	verdictSigner = "checker"
)

var verdictResults = []string{"corroborated", "contradicted", "inconclusive", "not_comparable"}

// verdictTable is one result's cells in one period.
type verdictTable struct {
	parts []map[string]any // one per model hash
	total map[string]any
}

func (t verdictTable) cells() []map[string]any {
	return append(append([]map[string]any(nil), t.parts...), t.total)
}

// verdictTables reads the artifact's verdict_counts in its one shape, which is
// artifact_form's to check: it returns false for any other, and no table when
// the artifact does not carry the member.
func verdictTables(env map[string]any) ([]verdictTable, bool) {
	raw, present := asMap(env["artifact"])[verdictCounts]
	if !present {
		return nil, true
	}
	member := asMap(raw)
	if !hasKeys(member, []string{"check", "signed_by", "policy", "periods"}) ||
		member["check"] != verdictCheck || member["signed_by"] != verdictSigner {
		return nil, false
	}
	periods, ok := member["periods"].([]any)
	if !ok {
		return nil, false
	}
	var out []verdictTable
	for _, period := range periods {
		listed, ok := get(period, "cells").([]any)
		if !ok {
			return nil, false
		}
		next := 0
		for _, result := range verdictResults {
			var table verdictTable
			last := ""
			// The model hashes in increasing order, then the one total.
			for table.total == nil {
				if next == len(listed) {
					return nil, false
				}
				cell := asMap(listed[next])
				dimension := asMap(cell["dimension"])
				if dimension["result"] != result {
					return nil, false
				}
				next++
				switch len(dimension) {
				case 1:
					table.total = cell
				case 2:
					hash, isText := dimension["model_hash"].(string)
					if !isText || (len(table.parts) > 0 && hash <= last) {
						return nil, false
					}
					last = hash
					table.parts = append(table.parts, cell)
				default:
					return nil, false
				}
			}
			out = append(out, table)
		}
		if next != len(listed) {
			return nil, false
		}
	}
	return out, true
}

// verdictPeriodsOK is period_alignment over verdict_counts: it names the
// definition's policy and lists the periods period_counts does, which
// periodsOK checks.
func verdictPeriodsOK(d any, env map[string]any) bool {
	raw, present := asMap(env["artifact"])[verdictCounts]
	if !present {
		return true
	}
	counted := list(get(get(env["artifact"], "period_counts"), "periods"))
	listed := list(get(raw, "periods"))
	if !digestIs(get(raw, "policy"), get(d, "period_policy")) || len(listed) != len(counted) {
		return false
	}
	for i, period := range listed {
		if len(asMap(period)) != 3 || !equal(get(period, "from"), get(counted[i], "from")) ||
			!equal(get(period, "to"), get(counted[i], "to")) {
			return false
		}
	}
	return true
}

// verdictFloorOK is period_floor over verdict_counts: each result's table
// under the rule of the definition's revision (ISH §6.2).
func verdictFloorOK(d any, env map[string]any) bool {
	floor, ok := evidencerequest.UintValue(get(get(d, "period_policy"), "floor"))
	tables, wellFormed := verdictTables(env)
	if !ok || !wellFormed {
		return false
	}
	rev := revision(d)
	for _, table := range tables {
		for _, cell := range table.cells() {
			if !verdictCellOK(cell, floor) {
				return false
			}
		}
		if rev == 0 {
			if !verdictTable0OK(table, floor) {
				return false
			}
		} else if !tableOK(table.parts, table.total, floor, rev) {
			return false
		}
	}
	return true
}

// verdictCellOK is whether a cell is published, with a value of at least the
// floor, or suppressed, with no value and one of the two reasons, and carries
// no other member.
func verdictCellOK(cell map[string]any, floor uint64) bool {
	value, hasValue := cell["value"]
	if why, suppressed := cell["suppressed"]; suppressed {
		return len(cell) == 5 && hasValue && value == nil && (why == "below_floor" || why == "complementary")
	}
	n, ok := evidencerequest.UintValue(value)
	return len(cell) == 4 && ok && n >= floor
}

// verdictTable0OK is Profile's rule for a verdict table, which asks more than
// its rule for period counts: beside a published total, never exactly one
// withheld cell; the published cells never exceed the total, and equal it when
// none is withheld; and two or more cells withheld below_floor are never fixed
// by the rest of the total, which they are when it is nothing, one each or
// floor-1 each.
func verdictTable0OK(table verdictTable, floor uint64) bool {
	if table.total["value"] == nil {
		return true
	}
	total, _ := evidencerequest.UintValue(table.total["value"])
	published, hidden, allBelow := uint64(0), uint64(0), true
	for _, cell := range table.parts {
		if cell["value"] == nil {
			hidden++
			allBelow = allBelow && cell["suppressed"] == "below_floor"
			continue
		}
		n, _ := evidencerequest.UintValue(cell["value"])
		if n > total-published {
			return false
		}
		published += n
	}
	rest := total - published
	if hidden == 1 || (hidden == 0 && rest != 0) {
		return false
	}
	pinned := hidden >= 2 && (rest == 0 || rest == hidden || (rest%hidden == 0 && rest/hidden == floor-1))
	return !(allBelow && pinned)
}
