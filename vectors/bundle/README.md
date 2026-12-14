# Evidence Bundle conformance vectors

These vectors cover `draft-mih-zhang-agent-disclosure-bundle-00`.
Each case states the three independent completeness outcomes. `withheld` means
the producer explicitly declared a reachable citation missing; it is not a
successful complete graph and not an unexplained verification failure.

The reference test builds the small, deterministic three-leaf CLL fixture
named by each case. The manifest, rather than its construction code, is the
cross-language expected-result contract. The fixture uses the CLL portable
proof shape in `completeness_certificate`: endpoint `range_proof` plus a
detached `memberships` map. The latter prevents an MMR proof from changing the
Capsule ID that it proves.

## The 14 Bundles (`bundles/`)

`bundles/<case name>.json` is the Bundle that the case of the same name in
`vectors.json` is verified over, one file per case:

- [`pos-valid-bundle`](bundles/pos-valid-bundle.json)
- [`neg-deleted-interior-record`](bundles/neg-deleted-interior-record.json)
- [`neg-replaced-interior-record`](bundles/neg-replaced-interior-record.json)
- [`neg-dangling-citation`](bundles/neg-dangling-citation.json)
- [`pos-declared-missing-citation`](bundles/pos-declared-missing-citation.json)
- [`neg-disclosure-mismatch-nested-match`](bundles/neg-disclosure-mismatch-nested-match.json)
- [`neg-supplied-record-unbound`](bundles/neg-supplied-record-unbound.json)
- [`neg-membership-proof-coordinate-mismatch`](bundles/neg-membership-proof-coordinate-mismatch.json)
- [`neg-producer-asserted-checkpoint`](bundles/neg-producer-asserted-checkpoint.json)
- [`pos-default-completeness-values`](bundles/pos-default-completeness-values.json)
- [`neg-portable-proof-version-kind`](bundles/neg-portable-proof-version-kind.json)
- [`neg-boolean-proof-integer`](bundles/neg-boolean-proof-integer.json)
- [`pos-closure-depth-max-safe`](bundles/pos-closure-depth-max-safe.json)
- [`neg-closure-depth-unsafe`](bundles/neg-closure-depth-unsafe.json)

A file is the Bundle written by Python's
`json.dumps(bundle, sort_keys=True, ensure_ascii=False)` followed by one
newline: UTF-8, keys sorted, `", "` and `": "` as separators, no other
whitespace. Parse the file, run the
verifier on it and compare with the case's `expected`. `neg-closure-depth-unsafe`
carries `closure_depth` 9007199254740992 (2^53). It is valid JSON, but the
Python JCS encoder in this repository refuses that integer, so the file has no
canonical form here; the case pins that a verifier fails graph closure with
`closure_depth_invalid`. `neg-producer-asserted-checkpoint` and `pos-valid-bundle`
are the same Bundle (the unsigned checkpoint is the builder's default); the two
`expected` results agree where both state one, and `neg-producer-asserted-checkpoint`
is kept to pin that an unsigned producer root is reported as `checkpoint_unverified`.

`python/tests/test_bundle_vectors.py` fails when a file differs by one byte
from what the reference builder produces, when the parsed file gives a result
other than `expected`, or when a value quoted below for `pos-valid-bundle` is
not the one its file has. To regenerate, run that test with `AAC_WRITE_VECTORS=1`
(it rewrites `bundles/`), then refresh the digests: `vectors/bundle/SHA256SUMS`
by hand, the top-level `vectors/SHA256SUMS` with `python/scripts/generate_all_vectors.py`.

## Independent derivation

For the valid case, the root Capsule canonical preimage is:

```json
{"action_id":"bundle-3","action_type":"decide","assurance":{"attestation_mode":"self_attested","effect_mode":"not_applicable","ledger_mode":"standalone"},"canonicalization_id":"jcs","developer":"agent@v1","disposition":{"approver":"policy","decision":"reject","human_disposed":false,"verdict_class":"blocked"},"format_version":"4","operator":"ACME-CO","spec_version":"draft-mih-scitt-agent-action-capsule-04","timestamp":"2026-09-14T00:00:03Z"}
```

Applying SHA-256 to those UTF-8 bytes gives
`65fd43081d60ee74dbc702d1f6eb73c45e3509c20557ee9d55cbb09e0722277c`.
The valid bundle's `countersignatures`-omitted JCS form hashes to
`79e607f4512d485039a86ec0ead63c17db764cc3a1a8ec9909a9a8121d679604`.

For its third record, `seq=3`, so `leaf_index=2`. The CLL MMR has size `4`
after three leaves. The proof has an empty witness and one left peak
`a7cd0779a1f2ee8617767c38f9fd32a5858bff0b950c296925fbf7b879d6fa9b`.
Bagging that peak with the leaf hash gives range root
`01ce0ca12b0435132d1a3d73ceb636ac394055be1de51414a68a61e0d859ba2c`.
This is independently derived from the CLL hash rules, not accepted merely
because the reference verifier returns it.

## Single-record report bundle (`report-single-record.json`)

Literal bundles, not rebuilt by the test: the shape of the rendered report
bundles (one root Capsule, `closure_depth` 0, `seq` 1 at `leaf_index` 0 in a
size-1 MMR, a full `body_digests` range proof, an unsigned checkpoint). The
positive has interval coverage and per-record membership `withheld` with
`checkpoint_unverified`: its proofs hold, over a checkpoint nobody signed. The two negatives separate a certificate that is
wrong from one a verifier cannot check: `checkpoint.root` differing from
`range_root` is `completeness_certificate_invalid`, and `leaf_index = seq`
(the zero-based misreading of `seq`) fails per-record membership only.

`expected_without_cll` pins the Python reference installed without the
`bundle` extra. A well-formed certificate it cannot check fails closed as
`completeness_verifier_unavailable`; it is never reported as
`completeness_certificate_invalid`, and it never passes.
