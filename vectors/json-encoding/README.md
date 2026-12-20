# JSON text encoding

A JSON text under the profile is UTF-8 with no byte order mark, and a
verifier refuses anything else as malformed input before any check
(`spec/draft-mih-scitt-agent-action-capsule-08.md`, the paragraph on JSON text
encoding). The readers of a Capsule, a record or a Bundle, and of a Bundle's
base64url fragment (Python `loads_bounded`, TypeScript `decodeCapsuleJson` and
`decodeFragment`, Go `DecodeCapsuleJSON`, Rust `decode_capsule_json`) follow it
([#1043](https://github.com/action-state-group/agent-action-capsule/issues/1043)),
and so do the other JSON readers in this repository: Go settlement and witness,
and the Evidence Request readers (Rust `strict_json`, Go `interop_json`, Python
`parse_json`;
[#1044](https://github.com/action-state-group/agent-action-capsule/issues/1044)).
RFC 8259 section 8.1 requires UTF-8 for text exchanged between systems and only
lets a parser ignore a leading byte order mark; refusing it is this profile's
stated choice. This directory holds the vectors.

- A reader refuses a leading EF BB BF, UTF-16 (with or without a mark),
  UTF-32 (with or without a mark) and invalid UTF-8, including the UTF-8
  form of an unpaired surrogate, as it refuses other malformed input.
- A byte order mark inside a string, as an escape (`\ufeff`) or as a literal
  character, is ordinary text and is accepted.
- A reader refuses these texts while decoding, not at a later check.
  `NaN`, `Infinity`, other floats and escaped unpaired surrogates are outside
  this set: each language's encoding test (Python, TypeScript, Go and Rust)
  runs them and requires the reader to refuse them at decode or `verify` to
  report `float_in_digest_field` or `capsule_id_uncomputable`.
- The WebAuthn client data of a person signature is a separate rule
  (`spec/person-signature-v0.md`, section 6.2, step 5): a verifier removes a
  leading mark there and `valid-client-data-bom` stays accepted.

`cases.json` holds the cases. Each has the exact bytes of its JSON text
(`hex`), the same bytes as an unpadded base64url Bundle fragment
(`fragment`), whether a reader reads it (`accept`) and a `class`. An accepted
case holds the `value` it reads as and `jcs_sha256`, the SHA-256 of that
value's RFC 8785 form. `python/scripts/generate_json_encoding_vectors.py`
regenerates `cases.json`, `manifest.json` and `SHA256SUMS`; this file is
hand-written.

| Case | Class | Read |
|---|---|---|
| `pos-utf8` | utf8 | yes |
| `pos-utf8-non-ascii` | utf8 | yes |
| `pos-bom-escaped-in-string` | utf8 | yes |
| `pos-bom-literal-in-string` | utf8 | yes |
| `neg-utf8-bom` | bom | no |
| `neg-utf16le-bom` | utf16 | no |
| `neg-utf16be-bom` | utf16 | no |
| `neg-utf16le` | utf16 | no |
| `neg-utf16be` | utf16 | no |
| `neg-utf32le-bom` | utf32 | no |
| `neg-utf32be-bom` | utf32 | no |
| `neg-utf32le` | utf32 | no |
| `neg-utf32be` | utf32 | no |
| `neg-invalid-utf8` | invalid_utf8 | no |
| `neg-surrogate-utf8` | invalid_utf8 | no |
