<!-- changelog: rust/agent-action-capsule/CHANGELOG.md -->
- The Bundle builders add `record-keys/v1`: each of the caller's ML-DSA keys that a carried record's signature names, once, at most 16; `left_out_record_keys` (a new field of `BuildOptions` and `UnprovenOptions`) reports the rest. This changes the bundle digest of a Bundle built with ML-DSA keys.
