### Changed

- UCP evidence_link design note and extension schema description: `config.record_kids` may name
  an ML-DSA key, published in the profile's `keys[]` as an RFC 9964 public JWK (`kty` `AKP`,
  `alg` `ML-DSA-65` or `ML-DSA-87`), as well as an Ed25519 key. This changes the note only: a
  verifier that implements Ed25519 alone, the example checker included, does not attribute an
  ML-DSA record
  ([#922](https://github.com/action-state-group/agent-action-capsule/issues/922)).
