# evidence-result

Evidence Result v0 ([spec](https://github.com/action-state-group/agent-action-capsule/blob/main/spec/evidence-result-v0.md),
[schema](https://github.com/action-state-group/agent-action-capsule/blob/main/schemas/evidence-result-v0.json)) in Rust: the sibling of the Go
gate `go/evidenceresult`, checked against the same vectors
([`vectors/evidence-result/`](https://github.com/action-state-group/agent-action-capsule/tree/main/vectors/evidence-result), [`vectors/result-root/`](https://github.com/action-state-group/agent-action-capsule/tree/main/vectors/result-root)).

- `validate(doc, records)` runs the companion JSON Schema, then the
  cross-element rules it cannot express, and returns the claims as read.
  `validate_records` takes records keyed by the digest the Result cites them by.
- `decode` and `decode_records` read JSON text strictly. Use them rather than
  `serde_json::from_slice`.
- `document::ResultDocument` is the typed form for a producer:

```rust,ignore
let value = document.to_value();
evidence_result::validate(&value, &records)?;
```

- With the `root` feature, `root_of` and `carries_result` find the Result a
  verified Evidence Bundle is rooted on.

Differences from the Go gate, none reached by a vector:

- `decode` refuses JSON nested more than 128 levels deep, as
  `agent-action-capsule` does.
- The wording of schema findings is the Rust validator's.
- A finding that quotes a value can spell it differently: a number written
  `1E2` or `-0` reads `1e+2` or `0`, and a non-printing character in a quoted
  string is escaped `\u{a0}`, not `\u00a0`.
