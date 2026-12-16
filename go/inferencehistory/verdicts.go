// SPDX-License-Identifier: Apache-2.0

package inferencehistory

import "github.com/action-state-group/agent-action-capsule/go/evidencerequest"

// The optional count members of the closed list of check kinds (ISH §4.3,
// §5.3, §5.4): the referee verdicts a node holds about itself, and, from
// Profile4, its receipt audits, each over the same periods as period_counts.
// Each period of the referee verdicts lists, for each result in order, one
// cell per model hash in hash order and then the result's total, each result a
// table of its own under the floor. Each period of the receipt audits lists
// one cell per result, passed then failed, whose dimension is the result
// alone: no model and no total, and only the floor acts. They are read as the
// Rust inference_history module reads them. A member names exactly its own
// kind's check and signer, so no kind is read in another's slot.
const periodCounts = "period_counts"

// checkKind is one kind of check a count member counts: the member, the check
// and signer it names, its unit and its results in the order cells are listed.
type checkKind struct {
	member, check, signer, unit string
	results                     []string
	// flat is a kind with one cell per result and no model dimension or total
	// (the receipt audits, ISH §5.4); the others list a cell per model hash and
	// the result's total.
	flat bool
	// since is the first profile revision that has the member; an earlier
	// definition's member of that name is the host's own and is left unread.
	since int
}

var (
	refereeVerdict = checkKind{"verdict_counts", "referee_verdict", "checker", "referee_verdicts",
		[]string{"corroborated", "contradicted", "inconclusive", "not_comparable"}, false, 0}
	receiptAudit = checkKind{"receipt_audit_counts", "receipt_audit", "requesting_node", "receipt_audits",
		[]string{"passed", "failed"}, true, 4}
	// checkKinds is the closed list; a member of any other kind is not read.
	checkKinds = []checkKind{refereeVerdict, receiptAudit}
)

// kindsOf is the kinds of the closed list that the definition's revision has.
func kindsOf(d any) []checkKind {
	var out []checkKind
	for _, kind := range checkKinds {
		if revision(d) >= kind.since {
			out = append(out, kind)
		}
	}
	return out
}

// verdictTable is one result's cells in one period.
type verdictTable struct {
	parts []map[string]any // one per model hash
	total map[string]any
}

func (t verdictTable) cells() []map[string]any {
	return append(append([]map[string]any(nil), t.parts...), t.total)
}

// kindTables reads the artifact's member of one kind in its one shape, which
// is artifact_form's to check: it returns false for any other, and no table
// when the artifact does not carry the member.
func kindTables(env map[string]any, kind checkKind) ([]verdictTable, bool) {
	raw, present := asMap(env["artifact"])[kind.member]
	if !present {
		return nil, true
	}
	member := asMap(raw)
	if !hasKeys(member, []string{"check", "signed_by", "policy", "periods"}) ||
		member["check"] != kind.check || member["signed_by"] != kind.signer {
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
		for _, result := range kind.results {
			if kind.flat {
				// One cell, its dimension the result alone.
				if next == len(listed) {
					return nil, false
				}
				cell := asMap(listed[next])
				if dimension := asMap(cell["dimension"]); len(dimension) != 1 || dimension["result"] != result {
					return nil, false
				}
				next++
				out = append(out, verdictTable{total: cell})
				continue
			}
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

// verdictPeriodsOK is period_alignment over each kind's member: it names the
// definition's policy and lists the periods period_counts does, which
// periodsOK checks.
func verdictPeriodsOK(d any, env map[string]any) bool {
	for _, kind := range kindsOf(d) {
		if !kindPeriodsOK(d, env, kind) {
			return false
		}
	}
	return true
}

func kindPeriodsOK(d any, env map[string]any, kind checkKind) bool {
	raw, present := asMap(env["artifact"])[kind.member]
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

// verdictFloorOK is period_floor over each kind's member: each result's table
// under the rule of the definition's revision (ISH §6.2).
func verdictFloorOK(d any, env map[string]any) bool {
	floor, ok := evidencerequest.UintValue(get(get(d, "period_policy"), "floor"))
	if !ok {
		return false
	}
	rev := revision(d)
	for _, kind := range kindsOf(d) {
		tables, wellFormed := kindTables(env, kind)
		if !wellFormed {
			return false
		}
		for _, table := range tables {
			for _, cell := range table.cells() {
				if !verdictCellOK(cell, floor) || (kind.flat && cell["suppressed"] == "complementary") {
					return false
				}
			}
			if kind.flat {
				// One cell and no total across results: only the floor acts
				// (ISH §5.4), so §6.2 items 3, 5 and 6 have nothing to act on.
				continue
			}
			if rev == 0 {
				if !verdictTable0OK(table, floor) {
					return false
				}
			} else if !tableOK(table.parts, table.total, floor, rev) {
				return false
			}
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
