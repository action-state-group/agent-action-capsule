# CNSA 2.0 SHA-384 digest vectors

These vectors exercise the CNSA 2.0 profile of
draft-mih-scitt-agent-action-capsule-08 ("Signature algorithms"): a Capsule
that declares `digest_alg: "SHA-384"` has a 96-hex SHA-384 Capsule ID and
SHA-384 JSON digests; its Producer Envelopes are ML-DSA-87 (-50) with a
48-byte SHA-384 thumbprint `kid` over the 48-byte ID under the media type
`application/agent-action-capsule-id-sha384`; a chain never mixes digest
algorithms; and every typed digest names its artifact under that artifact's
own algorithm, with `agent-action-capsule-reanchor` naming a Re-anchor
Statement. SHA-256 stays the default, and SHA-256 is never declared.

## Derivation

`go/cmd/pq_vectors` writes this directory beside `vectors/pq-mldsa/`,
with the same keys, CBOR, JCS, thumbprints and receipts, from Go's standard
library and `crypto/mldsa`, importing no implementation from this repository:

    cd go && GOWORK=off go run ./cmd/pq_vectors

The Go test `go/cmd/pq_vectors` fails if the committed files differ from a
fresh run; `go/verify`, `go/envelope` and `go/reanchor` verify every case, and
the Python, TypeScript and Rust tests of `vectors/pq-mldsa/record` verify
`record/vectors.json`.

## capsule/vectors.json

Class 1 verification. Each case gives the Capsule (JSON text), the store of
Capsules the chain checks run against (empty: no store), and `expected`:
`ok`, the codes of the error findings in order, and the recomputed
Capsule ID (null where none is computed). The negatives cover a mixed chain in
both directions, a wrong-length ID, an untyped SHA-384 ID, an explicit
`"SHA-256"` declaration, an unsupported `digest_alg` (the error a verifier
without the profile gives), a SHA-256 `response_digest` in a SHA-384 Capsule,
and typed references.

## envelope/vectors.json

As `vectors/pq-mldsa/envelope`, with `digest_alg`: the type of
`capsule_id` the caller passes, from the Capsule's declaration.

## reanchor/vectors.json

As `vectors/pq-mldsa/reanchor`, with each hop's `digest_alg`. The leaf
entry is the raw registered digest, 32 or 48 octets. The receipt tree is
RFC9162_SHA256: the receipt's tree hash is the receipt profile's, which this
document does not define.

## record/vectors.json

As `vectors/pq-mldsa/record`, for records that declare a `digest_alg`. A
record's producer signature is checked over the Capsule ID under the declared
algorithm; the carried `capsule_id` is not read. `expected.verdict` is that of a
verifier with the profile, and `expected.without_profile` that of one without
it, which grades every signed record that declares a `digest_alg` invalid.

## The SHA-256 corpus

Every SHA-256 vector in this repository is unchanged by the profile and keeps
its result; `scripts/check.sh` runs them all.

## Not covered here

Python, TypeScript and Rust do not yet implement the profile. They reject a
SHA-384 Capsule at check 1 as `digest_alg_unsupported`, compute no Capsule
ID for it and grade a signed one invalid.

The Go bundle and settlement verifiers read SHA-256 Capsule IDs only. A bundle
that holds a SHA-384 record fails on that record's identity; strict mode still
reports the record's own signature verdict. A settlement check refuses an
envelope over a SHA-384 Capsule ID.
