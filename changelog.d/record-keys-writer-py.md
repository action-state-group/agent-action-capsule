<!-- changelog: python/CHANGELOG.md -->
- The Bundle builders add `record-keys/v1`: each of the caller's ML-DSA keys that a carried record's signature names, once, at most 16; `left_out_record_keys` reports the rest. This changes the bundle digest of a Bundle built with ML-DSA `candidate_keys`.
