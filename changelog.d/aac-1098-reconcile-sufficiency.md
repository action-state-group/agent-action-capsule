- **Breaking.** A reconcile claim whose asserted `sufficiency` is not the one its tallies give now
  fails verification: `GAP` when `insufficient` is above 0, else `UNKNOWN` when `unresolved` is, else
  `SATISFIED` (`spec/evidence-result-v0.md` section 4.1). Before, it was accepted as written. A
  producer that derives the value from the tallies needs no change
  ([#1098](https://github.com/action-state-group/agent-action-capsule/issues/1098)).
  - Go: `evidenceresult.Check`, and every function that runs it, refuses the Result and names the claim.
  - TypeScript: `buildResultRoot` marks the claim `failed` and counts it under `failed`, not under its
    stated verdict. `ClaimFailure` has a new member, `"sufficiency"`, which an exhaustive `switch` over
    it must handle.
