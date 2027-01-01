# Conformance vector index

Informative. This index points at the conformance vector corpora and never
redefines a vector: a corpus is authoritative for the specification it names,
and the specification is the source of truth. Listing a set here makes it
normative for nothing and claims no adoption. What a run must match to claim
conformance to a draft is in [`CONFORMANCE.md`](CONFORMANCE.md).

Each row gives the set's path, its owning specification, the SDK verbs it
exercises, and its case count. The verb column is an informative reading, not a
registered vocabulary: `record` (seal a record or Capsule), `request` /
`respond` (ask for evidence and answer), `verify` (check what was received),
`evaluate` (decide a claim or contract), `pack` (build a bundle), `report`
(render a result or page), `doctor` (self-diagnosis).

Sets in this repository are pinned to the commit that contains this file.
`scripts/check_vector_index.py` recomputes every case count below from the
files and fails when a count differs or when a vector directory has no row; CI
runs it. A case is one entry of the set's own case list, or, where a set has
none, one case file or case directory. [`vectors/README.md`](vectors/README.md)
describes how the sets are generated and checksummed.

## Run the vectors

One command per language runs every set below that the language has tests for,
offline, and prints `PASS`, `FAIL`, `PARTIAL` or `SKIP` per set with the set's
case count (the count in the table below).
`PASS` means every test mapped to the set passed; the count is the set's size in
the files, not the number of cases the tests executed. A set a language has no tests for is
listed as `SKIP`, never left out; `PARTIAL` means some of its tests were skipped
(a missing optional tool), and the reason is printed.

| Language | Command (from the repository root) |
|---|---|
| Python | `python3 scripts/run_vectors.py python` |
| TypeScript | `python3 scripts/run_vectors.py ts` |
| Go | `python3 scripts/run_vectors.py go` |
| Rust | `python3 scripts/run_vectors.py rust` |

The runner is stdlib-only Python 3 that calls each language's own test runner on
the tests mapped to each set in [`scripts/vector_sets.json`](scripts/vector_sets.json).
It exits non-zero when any set fails.

**Setup, once per language (this is the only step that needs a network).**
The runner itself never touches the network.

| Language | Setup |
|---|---|
| Python | `python3 -m venv python/.venv && python/.venv/bin/pip install -e "python[dev,bundle]" jsonschema` |
| TypeScript | `cd ts && npm ci` |
| Go | `cd go && GOWORK=off go mod vendor` (the runner then uses `-mod=vendor` and `GOPROXY=off`) |
| Rust | `cd rust && mkdir -p .cargo && cargo vendor --locked vendor > .cargo/config.toml` (the runner passes `--offline --locked`) |

This installs the released checkpointed-local-log. Between releases `main` may
use one that is not released yet, and the setup or some cases then fail: use a
release tag, or the source snapshot as
[AGENTS.md](AGENTS.md#build-and-test-one-tree) shows.

The vendored trees and `python/.venv` are local build output; do not commit
them. [`scripts/build_offline_bundle.sh`](scripts/build_offline_bundle.sh) packs
all of the above, with a Python wheelhouse and an npm cache, into one tarball
with a `setup-offline.sh` that needs no network;
[`scripts/verify_offline_bundle.sh`](scripts/verify_offline_bundle.sh) unpacks
it and runs everything with the network denied. A bundle is built for one OS,
CPU and Python minor version (its compiled Python wheels are platform-specific),
so build one per target platform; `setup-offline.sh` stops on any other machine.
Each language also needs its toolchain installed.

**Break one byte.** Add `--break-one-byte` to any command above:

```bash
python3 scripts/run_vectors.py go --break-one-byte
```

It changes the last character of `action_id` in
`vectors/capsule/pos-v4-jcs-chain-committed/input.json`, runs the
`vectors/capsule/` set, and the case `pos-v4-jcs-chain-committed` fails with a
`capsule_id_mismatch` (the recomputed `capsule_id` no longer equals the carried
one). The file is restored afterwards and the command exits 0 only when the set
failed and the restore is byte for byte. To do it by hand, edit one character
of any positive vector's `input.json`, run the language's command, then
`git checkout -- vectors`.

## Capsule, envelopes and bundles

| Set | Owning specification | Verbs | Cases |
|---|---|---|---|
| `vectors/capsule/` | `draft-mih-scitt-agent-action-capsule-08` (format 4, Class-1) | record, verify | 199 |
| `provenance-mode-vectors/` | `draft-mih-scitt-agent-action-capsule-05` (provenance mode); -08 check 9 for the forms of its times and digests | record, verify | 54 |
| `vectors/producer-envelope/` | `draft-mih-scitt-agent-action-capsule-04#producer-envelope` | record, verify | 50 |
| `vectors/pq-mldsa/` | `draft-mih-scitt-agent-action-capsule-07` (Signature algorithms; Cross-algorithm re-anchoring); `draft-mih-zhang-agent-disclosure-bundle-04` (`composed/v1` `same_key` over ML-DSA keys) | verify | 57 |
| `vectors/pq-mldsa/envelope/` | `draft-mih-scitt-agent-action-capsule-07` (Signature algorithms; the envelope subset of the set above, run by the implementations that verify Producer Envelopes) | verify | 11 |
| `vectors/pq-mldsa/record/` | `draft-mih-scitt-agent-action-capsule-07` (Signature algorithms; the record-level verdict subset of the set above) | verify | 23 |
| `vectors/pq-mldsa/same-key/` | `draft-mih-zhang-agent-disclosure-bundle-04` (`composed/v1` Joins: `same_key` compares the key that verified, so both thumbprints of one ML-DSA-87 key join; and a `key_id` names the verified key in its own hash; Observers: one verified public key makes an agreement redundant; the subset of the set above run by the composed verifiers that take candidate keys) | verify | 6 |
| `vectors/cnsa-sha384/` | `draft-mih-scitt-agent-action-capsule-08` (Signature algorithms, CNSA 2.0 profile; Cross-algorithm re-anchoring) | verify | 49 |
| `vectors/cnsa-sha384/record/` | `draft-mih-scitt-agent-action-capsule-08` (Signature algorithms, CNSA 2.0 profile; the record-level verdict subset of the set above, with the verdict of a verifier that does not implement the profile) | verify | 18 |
| `vectors/disclosure-envelope/` | `draft-mih-agent-disclosure-envelope-00` | record, verify | 13 |
| `vectors/disclosure-policy/` | none: non-normative tooling (the plain disclosure policy file, `docs/disclosure-policy.md`) | record | 28 |
| `vectors/cross-language/` | Class-1 and Evidence Bundle inputs shared by every implementation | record, pack, verify | 74 |
| `vectors/bundle/vectors.json` | `draft-mih-zhang-agent-disclosure-bundle-00` | pack, verify | 14 |
| `vectors/bundle/composed/` | `draft-mih-zhang-agent-disclosure-bundle-01` (`composed/v1`); -02 for the join order | pack, verify | 9 |
| `vectors/bundle/composed-controller-binding/` | `draft-mih-zhang-agent-disclosure-bundle-02` (`composed/v1` `controller_binding`, empty-history members) | verify | 15 |
| `vectors/bundle/composed-history/` | `draft-mih-zhang-agent-disclosure-bundle-03` (`composed/v1` History members, `same_key`) | verify | 30 |
| `vectors/bundle/composed-key-source/` | `draft-mih-zhang-agent-disclosure-bundle-03` (`composed/v1` member keys, #663); -05 for the certificate's `leaf` | verify | 21 |
| `vectors/bundle/composed-signature-profiles/` | `draft-mih-zhang-agent-disclosure-bundle-03` (`composed/v1` carried signature profiles, #676) | verify | 50 |
| `vectors/bundle/non-record-leaves/` | `draft-mih-zhang-agent-disclosure-bundle-02` (Non-Record Leaves) | verify | 26 |
| `vectors/bundle/certificate-mode/` | `draft-mih-zhang-agent-disclosure-bundle-02` (Certificate Modes); -05 (`leaf`) | verify | 24 |
| `vectors/bundle/category-coverage/` | `draft-mih-zhang-agent-disclosure-bundle-02` (Category Coverage); -04 strict Ed25519 (#680) | verify | 38 |
| `vectors/bundle/parent-log-witness/` | `draft-mih-zhang-agent-disclosure-bundle-03` (`parent-log-witness/v1`); -05 for `parent.leaf` | verify | 46 |
| `vectors/bundle/producer-key/` | `draft-mih-zhang-agent-disclosure-bundle-01` (`producer-key/v1`); -03 strict `countersign/v1` (#677) | pack, verify | 10 |
| `vectors/bundle/record-keys/` | `draft-mih-zhang-agent-disclosure-bundle-05` (`record-keys/v1`) | pack, verify | 35 |
| `vectors/bundle/report-single-record.json` | `draft-mih-zhang-agent-disclosure-bundle-00` (report of one record) | report | 3 |
| `vectors/bundle/strict/` | Evidence Bundle strict verification | verify | 180 |
| `vectors/bundle/verifier-batch/` | Evidence Bundle verification: empty history, repeated `seq`, `chain.parent_capsule_id`, a draft -01 checkpoint | verify | 32 |
| `vectors/bundle/fragment/` | `draft-mih-zhang-agent-disclosure-bundle` (Fragment Codec) | pack, report | 7 |
| `vectors/minimum-necessary/` | `spec/REGISTRY.md` §10, §14, §16 (provisional entries) | pack, verify | 15 |
| `vectors/evidence-layer/padding/` | `draft-mih-agent-evidence-layer-00` (What a Checkpoint Reveals) | record, verify | 17 |
| `vectors/evidence-layer/retention/` | `draft-mih-agent-evidence-layer-01` (UNDISCLOSED and policy_uri) | record, verify | 12 |
| `vectors/registry-conformance/` | `spec/REGISTRY.md` | verify | 26 |
| `vectors/cbor-nesting/` | `spec/interop-profile-v3.md` §5.2 (CBOR nesting limit) | record, verify | 9 |
| `vectors/cbor-request-model/` | `spec/interop-profile-v3.md` §5.2 (CBOR request data model) | record, verify | 18 |
| `vectors/json-encoding/` | RFC 8259 §8.1; `spec/draft-mih-scitt-agent-action-capsule-08.md` (JSON text encoding) (#1043, #1044) | record, verify | 15 |
| `vectors/json-nesting/` | `draft-mih-scitt-agent-action-capsule-06` (Conventions, JSON nesting limit); `spec/interop-profile-v3.md` §5.2 | record, verify | 9 |

Counts that are not a set's own case list: `vectors/cross-language/` is the 54
Ed25519 and 14 COSE cases of `cll-ed25519-vectors.json` plus one case for each
of its six other input files; `vectors/bundle/strict/` is its 107 `cases` plus
its 12 `record_signatures` and its 61 `checkpoint_outcomes` cases;
`vectors/settlement/` is the 33 cases of `cases.json` plus the 18 of
`mldsa-cases.json`; `vectors/bundle/verifier-batch/` is its four case lists
together.

## Request, respond and the interop profile

| Set | Owning specification | Verbs | Cases |
|---|---|---|---|
| `vectors/evidence-request/` | `draft-mih-agent-evidence-request-00` to `-03`; `refusal-small-order-key.json` `-04`; `signature-algorithms.json` and the `history-card-2.json` check 4 cases (in it and `history-card-mldsa.json`) `-05`, not yet posted; `record-payload.json` and `checkpoint-forms.json` `spec/interop-profile-v3.md` §6.2.1 and §6.2.3 with `-05` | request, respond, verify | 450 |
| `vectors/record-push-v0/` | `spec/bindings/record-push-v0.md` §2-§4 (carriage over MCP and A2A) | request, respond | 88 |
| `vectors/mcp-evidence-extension-v0/` | `spec/mcp-evidence-extension-v0.md` §3-§6 (experimental; Evidence Request carriage over an MCP extension) | request, verify | 23 |
| `vectors/settlement/` | `draft-mih-agent-settlement-records-01` | record, verify | 51 |
| `vectors/checkpoint-consistency/` | checkpoint consistency (`verifyRetainedHead`, a head the reader kept) | verify | 39 |
| `vectors/interop/` | composition and run-under suites | verify | 29 |
| `vectors/interop-profile-v3/` | `spec/interop-profile-v3.md` (`evidence-interop/3`) | respond, verify | 86 |
| `vectors/interop-profile-v3-requirement-facts/` | `spec/interop-profile-v3.md` §8.3 | evaluate | 2 |
| `vectors/evidence-contract-obligation/` | `spec/interop-profile-v3.md` §11.3.2 (one obligation shape) | evaluate | 3 |
| `vectors/cll-material/` | `spec/interop-profile-v3.md` §6.2.1 | respond, verify | 184 |
| `vectors/anchor-witness-v1/` | `spec/interop-profile-v3.md` §6.2.2 | verify | 74 |
| `vectors/coverage-declaration-v0/` | `spec/interop-profile-v3.md` §6.7 | evaluate, verify | 13 |
| `vectors/controller-binding-v0/` | `spec/controller-binding-v0.md` | verify | 105 |
| `vectors/person-signature-v0/` | `spec/person-signature-v0.md` | verify | 55 |

## Evaluate, judge and report

| Set | Owning specification | Verbs | Cases |
|---|---|---|---|
| `vectors/evidence-result/` | `spec/evidence-result-v0.md` (including `plan_ref`, `dataset_ref`, `reason`, `subject_bundle` and `applicability_as_of`) | evaluate, report | 119 |
| `vectors/profiles/` | host-principal and Evidence Contract profiles (illustrative) | record, evaluate | 10 |
| `vectors/result-root/` | the Result-root gate for `spec/evidence-result-v0.md` roots, as `ts/docs/result-root.md` states it (two carriers, one headline document) | report | 39 |
| `vectors/adapters/x402/` | `spec/adapters/x402-v0.md` | verify | 2 |
| `vectors/adapters/ucp/` | `spec/adapters/ucp-v0.md` §3 | verify | 2 |
| `vectors/ucp-extension/` | none: non-normative example (the UCP extension design note, `docs/interop/ucp-extension.md` §12, version 2026-12-16: UCP and ACP purchases, proof files, the merchant card, a 2026-12-06 deal) | record, verify | 10 |
| `vectors/acp-extension/` | none: non-normative example (the ACP extension design note, `docs/interop/acp-extension.md` §12, version 2026-12-22: an ACP purchase, the evidence profile before and after a key rotation, proof files, the merchant card) | record, verify | 4 |
| `vectors/adapters/erc-8183/` | `spec/adapters/erc-8183-v0.md` §10 | verify | 25 |
| `vectors/adapters/nostr-mailbox/` | `spec/bindings/nostr-mailbox-v0.md` §9 (experimental) | verify | 15 |
| `vectors/adapters/evidence-commitment-carriers/` | `spec/bindings/evidence-commitment-carriers-v0.md` §10 (experimental) | verify | 37 |

## Verbs with no corpus

| Verb | Vectors |
|---|---|
| `doctor` | none |

Every other verb above has at least one set. `pack` and `report` are covered
only by the bundle sets and the viewer text, not by a corpus of their own.

<!-- sibling-sets -->
## Implementation vector sets (informative)

Sets held in other repositories of the action-state-group organization. Each
is pinned by full commit SHA with its count taken at that commit. A set here
is normative for its own repository's specification, never because this index
lists it, and these rows are not checked by CI.

| Set | Owning specification | Verbs | Pinned commit | Cases |
|---|---|---|---|---|
| capsule-engine (archived) `conformance-vectors/guard/v0/` | guard gates (capsule-engine) | evaluate | `1679214500543b4620ab3cc6b24fa956b6080c1a` | 942 (44 case files; `KNOWN-DIFFERENCES.json` not counted) |
| capsule-viewer (archived) `vectors/presentation-resolution/` `table.json` | capsule-viewer `spec/presentation-contract-v0.md` Appendix A.3 | report | `f6880200f8376306bb30514fe89ff75dab627967` | 3072 |
| capsule-viewer (archived) `vectors/presentation-resolution/` `registration.json` | capsule-viewer `spec/presentation-contract-v0.md` §3.2, §4.3, §4.5 | report | `f6880200f8376306bb30514fe89ff75dab627967` | 63 |
| capsule-viewer (archived) `vectors/presentation-resolution/` `descriptors.json` | capsule-viewer `spec/presentation-contract-v0.md` §4.2 | report | `f6880200f8376306bb30514fe89ff75dab627967` | 565 |
| actionstate `report/viewer/vectors/contract-report-page/` | actionstate `report/viewer/spec/contract-report-module-v1.md` | report | `bb45a547d9703ae43ada514b4e4a3d76768bac20` | 3 |
| actionstate (formerly evidencebook) `testdata/derivation/` | `spec/interop-profile-v0.md` (derivations) | respond | `f509823c7ed34e8dc52dc2dedee7fdae9ec06d74` | 12 |

capsule-engine and capsule-viewer are archived; the capsule-engine and
capsule-viewer pins stay readable there. Their sets continue in
[action-state-group/actionstate](https://github.com/action-state-group/actionstate),
under `vectors/engine/guard/v0/` and `report/viewer/vectors/presentation-resolution/`;
the rows keep the archived pins and counts until they are re-pinned there. The
`contract-report/v1` page vectors of capsule-viewer continue there too, under
`report/viewer/vectors/contract-report-page/`, and their row is pinned there.
