- Python and TypeScript record verification now accept an ML-DSA-87 (-50) `key_id` that is the
  key's thumbprint under the other hash than the envelope `kid` (SHA-256 or SHA-384), as Rust and Go do.
