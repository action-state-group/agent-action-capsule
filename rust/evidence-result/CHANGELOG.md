# Changelog

## Unreleased

## evidence-result 0.5.0 — 2027-01-01

- **Breaking.** The `root` feature builds with `agent-action-capsule` 0.28 (0.4.0 used 0.27). `carries_result` and `root_of` take that crate's `bundle::VerificationResult`, so a caller of them moves its own `agent-action-capsule` dependency with this one.
- `agent-action-capsule` 0.28 fails some Capsules that 0.27 passed (its changelog lists them), and `root_of` reads only the Capsules that pass, as before. It returns `RootFailedVerification` when such a Capsule is the root. When it is another record of the Bundle, `root_of` leaves it out, so a second Result in it is no longer reported as `SecondCarrier`. Check the Bundle's own verdict before you use the Result.

## evidence-result 0.4.0 — 2026-12-28

- **Breaking.** Builds with `agent-action-capsule` 0.27 (0.3.0 used 0.26). `carries_result` and `root_of` take that crate's `VerificationResult`, so a caller of them moves its own `agent-action-capsule` dependency with this one.
- A disclosed member under a commitment mark is read as the value inside its `{"salt", "value"}` pair, which the match has checked.

## evidence-result 0.3.0 — 2026-12-28

- **Breaking.** Builds with `agent-action-capsule` 0.26 (0.2.0 used 0.24). `carries_result` and `root_of` take that crate's `VerificationResult`, so a caller of them moves its own `agent-action-capsule` dependency to 0.26. A Capsule in the Bundle that 0.26 fails is failed here too.
- `decode` and `decode_records` read as before: the last of two members with one name is kept.

## evidence-result 0.2.0 — 2026-12-26

- **Breaking.** The `root` feature builds with `agent-action-capsule` 0.24 (0.1.0 used 0.22). `carries_result` and `root_of` take that crate's `VerificationResult`, so a caller of them moves its own `agent-action-capsule` dependency to 0.24.
- **Breaking.** `validate` and `validate_records` refuse a Result with a reconcile claim whose asserted `sufficiency` is not the one its tallies give: `GAP` when `insufficient` is above 0, else `UNKNOWN` when `unresolved` is, else `SATISFIED` (`spec/evidence-result-v0.md` section 4.1). Before, it was accepted as written ([#1098](https://github.com/action-state-group/agent-action-capsule/issues/1098)).

## evidence-result 0.1.0 — 2026-12-23

- New Rust crate `evidence-result` (`rust/evidence-result`, first release): the Evidence Result v0 gate, ported from `go/evidenceresult`. `validate` and `validate_records` run the companion schema and the cross-element rules, `document::ResultDocument` is a typed form for producers, and the `root` feature finds the Result a verified Evidence Bundle is rooted on. It reads the same vectors as the Go gate. No wire or specification change.
