# Evidence Bundle record-keys/v1 vectors

These vectors cover the record-keys/v1 extension kind of
draft-mih-zhang-agent-disclosure-bundle-05, "The record-keys/v1 Extension".

Each case of vectors.json is a Bundle whose record, or records, carry an ML-DSA
Producer Envelope, the caller_keys a verifier is given (hex COSE_Key), and
what it reports in expect:

- producer_signature: "verified", "not checked" or "does not verify";
- key_source, when verified: "caller" or "bundle";
- malformed_block, and the ignored entries of the block by index, with the
  reason ("malformed", "duplicate" or "unnamed");
- stamp, when the Bundle carries a countersignature.

- records, in place of producer_signature and key_source, for a Bundle of
  several records: one entry per record, in order;
- left_out_kids, where records name more than 16 keys: the kid of each key a
  producer of this Bundle leaves out of the block and reports to its caller.

producer_signature_without_kind is what a verifier that does not implement
the kind reports for the same Bundle and caller keys, for each of its records.

Keys are TEST-ONLY: each seed is SHA-256 of "aac-record-keys-vectors/<label>".
ML-DSA signatures use the deterministic variant, so the directory regenerates
byte for byte:

    cd go && GOWORK=off go run ./cmd/record_keys_vectors
