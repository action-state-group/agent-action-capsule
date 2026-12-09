<!-- changelog: rust/agent-action-capsule/CHANGELOG.md -->
- An ML-DSA record whose envelope `kid` no candidate COSE_Key matches (`envelope_key_unresolved`) now grades the new `envelope::UNCHECKED` (`"unchecked"`), a check that could not run, instead of `INVALID`, when `key_id` could name that key, as AAC -07 Key discovery requires ([#859](https://github.com/action-state-group/agent-action-capsule/issues/859)).
  - Its message says the key was not resolved, and the "tampered or forged" text is gone for both key codes ([#858](https://github.com/action-state-group/agent-action-capsule/issues/858)).
  - `envelope_key_mismatch` stays `INVALID` and says "key error".
  - Strict Bundle verification reports `producer_signature_unchecked:<capsule_id>`, and the `signatures` claim is withheld (`INCOMPLETE`), or fails with `require_signature`.
  - `build_unproven_bundle` now carries such a record instead of refusing it.
