- **Breaking (verification):** check 1 of the Capsule verifiers (Python, Go, TypeScript, Rust) also fails a record when one of these optional members is present with the wrong JSON type, as the draft's "a member of the wrong JSON type fails this check" asks; such a record verified before:
  - not a string, `field_not_string`: `disposition.reason_digest`, `disposition.expiry_policy.on_expiry`, `effect.request_digest`, `effect.response_digest`, and `id`, `check_type`, `method` and `evidence_digest` of a `constraints` entry;
  - not a boolean, `field_not_bool`: `cross_party.substantive`, and `blocking` of a `constraints` entry;
  - not an object, `field_not_object`: `disposition.expiry_policy` and a `constraints` entry;
  - not an integer: `disposition.expiry_policy.ttl_seconds` (`field_not_integer`, a new code) and `leaf_index` of a reference's `log_coordinates` (`reference_log_coordinates_malformed`);
  - a string that is no RFC 3339 date-time: `retained_until` and `not_retained_after` of a reference's `retention` (`field_not_rfc3339`, a new code).

  An absent member is still not reported, and null counts as the wrong type. A producer that wrote such a value has to write the typed one. `vectors/capsule/` has 20 new cases.
