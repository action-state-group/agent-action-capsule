<!-- changelog: rust/agent-action-capsule/CHANGELOG.md -->
- `bundle`: `verify_bundle_strict_with_keys` takes caller-supplied candidate COSE_Keys, so an ML-DSA-65 (-49) or ML-DSA-87 (-50) record in a strict Evidence Bundle verifies with a key the caller supplied (agent-action-capsule#809). `verify_bundle_strict` is unchanged and, having no keys, still reports such a record's signature invalid.
