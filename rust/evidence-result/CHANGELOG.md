# Changelog

## Unreleased

## evidence-result 0.1.0 — 2026-12-23

- New Rust crate `evidence-result` (`rust/evidence-result`, first release): the Evidence Result v0 gate, ported from `go/evidenceresult`. `validate` and `validate_records` run the companion schema and the cross-element rules, `document::ResultDocument` is a typed form for producers, and the `root` feature finds the Result a verified Evidence Bundle is rooted on. It reads the same vectors as the Go gate. No wire or specification change.
