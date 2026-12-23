- Conformance vectors for an Ed25519 key of small order (#322):
  `vectors/producer-envelope/small-order-key/`, the settlement case
  `neg-envelope-small-order-key` and
  `vectors/evidence-request/refusal-small-order-key.json`, read by the Python,
  Go, Rust and TypeScript tests. The verifiers refuse them since #947, which
  added the small-order checks that were missing. `vectors/evidence-result/` gains
  `neg-as-of-not-a-string.json`, an `applicability_as_of` that is not a string
  (#790). `schemas/generate_result_examples.py` runs again without the
  evidence-dataset generator removed in #861.
  `python/tests/test_result_examples_generator.py` now runs that generator and
  compares its output with the committed fixtures (#1104).
