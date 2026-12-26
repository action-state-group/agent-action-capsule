# Changelog

## Unreleased

## evidence-result 0.2.0 — 2026-12-26

- **Breaking.** `validate` and `validate_records` refuse a Result with a reconcile claim whose asserted `sufficiency` is not the one its tallies give: `GAP` when `insufficient` is above 0, else `UNKNOWN` when `unresolved` is, else `SATISFIED` (`spec/evidence-result-v0.md` section 4.1). Before, it was accepted as written ([#1098](https://github.com/action-state-group/agent-action-capsule/issues/1098)).

## evidence-result 0.1.0 — 2026-12-23

- New Rust crate `evidence-result` (`rust/evidence-result`, first release): the Evidence Result v0 gate, ported from `go/evidenceresult`. `validate` and `validate_records` run the companion schema and the cross-element rules, `document::ResultDocument` is a typed form for producers, and the `root` feature finds the Result a verified Evidence Bundle is rooted on. It reads the same vectors as the Go gate. No wire or specification change.
