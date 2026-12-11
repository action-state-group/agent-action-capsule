<!-- changelog: rust/agent-action-capsule/CHANGELOG.md -->
- The settlement check verifies ML-DSA legs ([#911](https://github.com/action-state-group/agent-action-capsule/issues/911)), an extension beyond AAC -06, which has Ed25519 only (the next revision of the AAC draft defines it): the new `settlement::verify_settlements_with_keys` takes candidate keys for ML-DSA-65 and ML-DSA-87 legs; `verify_settlements` and `SettlementOptions` are unchanged.
  - The report's `keys` and the key policy name an ML-DSA key by its SHA-256 COSE Key Thumbprint (for ML-DSA-87 the policy may use the SHA-384 one).
  - An ML-DSA leg no candidate covers is now `envelope_key_unresolved` instead of `envelope_invalid`, and counts toward no payment.
