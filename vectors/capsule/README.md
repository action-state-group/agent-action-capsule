# Capsule conformance vectors

These are frozen Class-1 vectors for the Agent Action Capsule profile in
`../../spec/`. Every case contains an input and its expected structured result.

Format 4 with `canonicalization_id: "jcs"` is the only supported construction.
Capsule ID removes the top-level `capsule_id` and, when present in a local
composite representation, the local-only `signature` and `key_id` envelope
fields (check 2), and applies plain RFC 8785 JCS. Present null, empty-array,
empty-object, `chain`, and `references` members all participate. Deliberate
negative cases prove that format versions 1, 2, and 3 and invalid format-4
canonicalization declarations fail closed.

## Expected-result provenance

Reference-derived cases are frozen outputs from the reference verifier.
Spec-derived cases are hand-derived from the draft and RFC 8785; the
implementation never decides their expected results. The generators reproduce
them byte for byte only to show the reference agrees: if the output differs,
fix the generator or the reference, never the case. Each newly derived
SHA-256 value records the exact canonical string in `canonical_preimages`.

## Expected result

- `ok`: whether Class-1 verification succeeds.
- `findings[].check`: the governing Class-1 check number, with `error`,
  `warning`, or `info` severity.
- `derived`: rederived `effect_mode`, `attestation_mode`, and `ledger_mode`.
- `capsule_id_recomputed`: SHA-256 over the selected canonical preimage, or
  null when format/canonicalization selection fails closed or the input is not
  canonicalizable.
- `declared_retention`, when present: what each `references` entry with a
  well-formed `retention` object declares, as carried. An implementation's
  result must hold the same, and nothing where the member is absent.
- `code` and `detail`: stable diagnostic labels and explanatory text.
- `canonical_preimages.capsule_id`, when present on a single-Capsule case: the
  exact RFC 8785 text of the Capsule without `capsule_id` and the local-only
  fields. An implementation's JCS output must equal it byte for byte.
- `same_capsule_id_as`, when present: the name of another case whose
  `capsule_id_recomputed` this case must equal, such as a value written `-0`
  and the same value written `0`.

Store-level inputs use `{"ledger": [...]}` and expected results use
`{"results": [...]}`. All other cases contain one Capsule.

## Coverage

The corpus covers verdict classes, the effect-attestation matrix, confirmed
effect binding, chain/store semantics, cross-party assurance, references,
registry handling, format-4 RFC 8785 edge cases, identity tampering, and
structural failures. The three `decision-id` cases cover the optional
top-level `decision_id` of draft -07: a no-effect Capsule carrying it, a
tampered copy that fails check 2, and a non-string value that fails check 1. The only Capsules declaring format versions 1, 2, or 3
are the three deliberate fail-closed cases. The format-4 declaration negatives
cover absent, null, non-string, empty-string, and withdrawn `jcs-n` values.

`neg-unsafe-integer-in-digest-field` enforces the requirement that an integer
outside the IEEE-754 safe range be represented as an exact decimal string.

The `neg-field-*` cases each put a value of the wrong JSON type into one typed
member, or a text that is no RFC 3339 date-time into a retention bound, and fail
check 1; `neg-field-types-several` has eight at once and gives the order of the
findings. `pos-typed-members` carries the same members well typed.

## Layout

```text
vectors/capsule/
  README.md
  vectors.json
  SHA256SUMS
  <case>/input.json
  <case>/expected.json
```
