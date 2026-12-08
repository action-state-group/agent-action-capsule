# Post-quantum Producer Envelope and re-anchoring vectors

These vectors exercise draft-mih-scitt-agent-action-capsule-07: the Producer
Envelope algorithm set of "Signature algorithms" (EdDSA -8, ML-DSA-65 -49,
ML-DSA-87 -50, RFC 9964), the CNSA 2.0 profile, the AKP thumbprint `kid`
(RFC 9679), and the receipt key identification of "Cross-algorithm
re-anchoring".

## Derivation

`go/cmd/pq_vectors` writes this directory with Go 1.27's `crypto/mldsa`. It imports
no implementation from this repository: CBOR, JCS, thumbprints, RFC 9162 trees and
the COSE structures are written there from their specifications, and every
expected result by hand from the draft. Keys come from public labels
(SHA-256 of `aac-pq-vectors/<label>` as the 32-byte ML-DSA or Ed25519 seed)
and are test material only. ML-DSA signatures use the deterministic variant,
so the directory regenerates byte for byte:

    cd go && GOWORK=off go run ./cmd/pq_vectors

The Go test `go/cmd/pq_vectors` fails if the committed files differ from a
fresh run, and `go/envelope` and `go/reanchor` verify every case.

## envelope/vectors.json

Each case gives `capsule_id`, the `envelope` (hex), `keys` (the candidate
COSE_Key public keys the caller supplies, hex) and `expected`: `ok`,
`finding_codes`, the verified `alg` and the authenticated `public_key_hex`
(the raw Ed25519 key, or the AKP `pub`). Each negative fails at exactly one
stage:

| Case | Stage | Code |
|---|---|---|
| mldsa44-algorithm | alg | envelope_algorithm_mismatch |
| mldsa65-sha384-kid | kid length | envelope_kid_invalid |
| mldsa65-truncated-signature | signature length | envelope_signature_invalid |
| mldsa65-key-unresolved | key selection | envelope_key_unresolved |
| mldsa65-okp-key | key type | envelope_key_mismatch |
| alg-key-mismatch | key alg | envelope_key_mismatch |
| mldsa65-bad-signature | signature | envelope_signature_invalid |

## record/vectors.json

Record-level verdicts: each case gives a `record` (a Capsule carrying the
hex Producer Envelope in `signature` and a hex `key_id`), the candidate
`keys` and `expected.verdict`. For -49 and -50 it holds every `kid` hash
and `key_id` hash (SHA-256, SHA-384), with `key_id` the thumbprint of the
signer or of the other candidate. A record is `authored` only when `key_id`
names the signer and, for -49, both hashes are SHA-256; every other case is
`invalid`. The two hashes of a -50 record need not match. The verdicts are
the values the libraries' record verification returns; only the verdict is
compared, not error messages. `unchecked` is never an expected verdict: the
Python and TypeScript libraries report it in place of `authored` when they can
compute both digests but have no ML-DSA verifier.

## reanchor/vectors.json

`trusted_keys` are the Transparency Service keys the verifier trusts. Each case
gives the Capsule (JSON text), its original receipt, the Re-anchor Statements
newest first (JSON text and receipt) and `expected`: `ok`, the `hops`
verified from the newest backward up to the first break, and the finding that
broke the chain with the hop it broke at (0 is the newest statement, the last
hop is the Capsule).

Receipts are RFC 9942 COSE Receipts with vds RFC9162_SHA256 over a two-leaf
tree. The leaf entry is the 32 octets of the registered digest: the raw
Capsule ID, or the SHA-256 of the statement's JCS bytes. That convention is
these vectors'; how a Transparency Service forms its leaf is the receipt
profile's concern. A Re-anchor Statement's receipt must carry a protected
thumbprint `kid`, 32 bytes (SHA-256), or 48 (SHA-384) with -50 only; the
original receipt may lack one and is then tried under each trusted key of the
type its alg fixes. `receipt_invalid` is the code for any receipt that does not
verify, so the truncated-signature case shows only that such a receipt is
refused. At the Capsule the chain recomputes the Capsule ID and verifies its
receipt; the Class 1 checks of the Capsule itself are not part of these
vectors.

The positive chains have one statement. The draft lets a statement
re-anchor an earlier statement but registers no `type` value naming one, so
no positive two-statement chain is pinned; the one two-statement case is a
negative, a subject that names a statement under the Capsule's type.

## Who reads what

Go, Python, TypeScript and Rust run `envelope/` and `record/`. Only Go runs
`reanchor/`.
