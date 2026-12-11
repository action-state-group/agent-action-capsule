### Changed

- Evidence Bundle verification (Python, Go, TypeScript, Rust): a checkpoint no
  key covers (an ML-DSA checkpoint with no key list, or any checkpoint under a
  key list with no key for it, an empty list included) was not checked, so it is
  no longer reported as failed. Strict mode gives `INCOMPLETE` with the
  `checkpoint` claim withheld as `checkpoint_unverified`; plain coverage and
  membership are `withheld` with `checkpoint_unverified`, so a caller that reads
  only the status still does not take them as passed; and a
  `parent-log-witness/v1` block with such a checkpoint is withheld
  ([#907](https://github.com/action-state-group/agent-action-capsule/issues/907)).
  An unsigned checkpoint is reported as before.
  A covering key with a bad signature is still `checkpoint_signature_invalid`,
  and a statement that does not decode is `checkpoint_signature_malformed`.
- A checkpoint swapped in under a key the verifier does not know can therefore
  turn `VALID` into `INCOMPLETE` rather than `INVALID`. A viewer or other
  consumer must not treat anything short of `VALID` as checked.
- Pages: `bundleVerified` (TypeScript) and `Verified` (Go) stay false for such a
  checkpoint. The new `bundleDrawable` and `Drawable` say whether a page may show
  the records: also when nothing failed and the only shortfall is a checkpoint
  that was not checked, unsigned or uncovered. The TypeScript banner shows such a
  Bundle as incomplete, including an unsigned producer selection, which it
  refused before, and its record rows have the new status
  `checkpoint_not_checked` instead of `checkpointed`. Decide whether to rely on a
  Bundle with `bundleVerified`, `Verified` or the strict verdict, never with
  these.
- TypeScript: the browser build accepts `checkpointKeys` (Ed25519 keys and the
  empty list) when its `@action-state-group/cll` can say why a checkpoint did not
  verify.
- Release order: these need a checkpointed-local-log change that is not yet
  released. checkpointed-local-log is released first, then the pins here are
  raised to it, then this package; until then the publish workflows fail.
