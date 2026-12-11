### Changed

- Evidence Bundle page gate (TypeScript `bundleVerified` and `bundleDrawable`,
  Go `bundle.Verified` and `bundle.Drawable`): false for every Bundle whose
  strict verdict is `INVALID`, including a failure only the strict checks make
  (a producer signature, the signed checkpoint, a witness receipt, the
  parent-log witness, a category coverage property). Such a page now refuses the
  records instead of drawing them under a failed banner, and says which checks
  failed (`strict.refusals`, Go `StrictFailures`)
  ([#913](https://github.com/action-state-group/agent-action-capsule/issues/913)).
- One exception: when nothing failed but records that claim no log position (not
  yet checkpointed), the Bundle is still accepted and drawn, and its banner now
  reads incomplete instead of failed, with per-record membership listed as not
  checked.
- Evidence Bundle verification (Python, Go, TypeScript, Rust): under a
  checkpoint no key covers, a Bundle with a completeness certificate whose
  `log_id` and `checkpoint.log_id` are not the same string is `INVALID` with
  `checkpoint_field_mismatch:log_id`, not `INCOMPLETE`
  ([#915](https://github.com/action-state-group/agent-action-capsule/issues/915)).
