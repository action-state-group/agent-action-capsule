- **Python, breaking: `verify --transparent` says `anchored` only when every registration check passed**, as the Capsule draft requires (Registration and Receipts). The command and `verify_transparent()` now check that:
  - the receipt proves this statement's own log entry, which is computed from the statement. `--log-key` alone is enough; `--leaf-entry-hex` is optional and must be that entry;
  - the statement carries `iss` and `sub`;
  - its payload is the raw Capsule ID of the Capsule given with the new `--capsule <file>` (`capsule_path`), which must pass Class 1 and recompute to it;
  - the Producer Envelope that file carries (`signature` and `key_id`), if any, verifies. An ML-DSA one needs the producer's public COSE_Key: `--producer-key <file>` (`producer_keys`).

  Who sees a change: without `--capsule`, or for a statement that carries the Capsule as JSON, a verified receipt now gives `self_attested` with a `[NOT ANCHORED]` line that says why (`tier_reasons`). For a statement over a Capsule ID, add `--capsule` to get `anchored`; for one that carries the Capsule, register its Capsule ID (`submit_anchor()` returns the statement and the keys to check it with). A receipt or a `--leaf-entry-hex` for another entry fails; a failed receipt beside one that verifies is a `receipt_findings` line that names it.
