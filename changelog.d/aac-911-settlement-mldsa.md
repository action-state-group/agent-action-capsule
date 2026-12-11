- **The settlement check verifies ML-DSA legs** (#911), an extension beyond
  AAC -06, which has Ed25519 only; the next revision of the AAC draft defines
  it. Go
  `settlement.VerifyWithKeys(in, candidates)`, Python
  `verify_settlements(..., keys=...)`, TypeScript
  `verifySettlements(capsules, { keys })` and Rust
  `verify_settlements_with_keys` take candidate keys for ML-DSA-65 and
  ML-DSA-87 legs; Ed25519 legs need none and read as before. The report's
  `keys` and the key policy name an ML-DSA key by its SHA-256 COSE Key
  Thumbprint (for ML-DSA-87 the policy may use the SHA-384 one). An ML-DSA leg
  no candidate covers is now `envelope_key_unresolved` instead of
  `envelope_invalid`; where Python or TypeScript cannot check ML-DSA at all it
  is `envelope_unchecked`. Neither counts toward a payment.
