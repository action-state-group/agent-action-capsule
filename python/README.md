# agent-action-capsule (reference library)

The reference implementation of the Agent Action Capsule profile: **parse** and
**seal** a Capsule, and run the **Class 1 verifier** defined in the
Internet-Draft (`../spec/`). Published to PyPI as **`agent-action-capsule`**.
See [RELEASING.md](https://github.com/action-state-group/agent-action-capsule/blob/main/RELEASING.md) for the release workflow and PyPI Trusted
Publisher setup.

The spec (`../spec/`) is the source of truth. Where the draft says MUST / MUST
NOT, the code and tests enforce it, section by section.

## Quickstart (30 seconds)

Install the payload-only core (stdlib only — **zero required dependencies**):

```bash
pip install agent-action-capsule        # from a checkout: cd python && pip install .
```

**Verify a conformant capsule** — fetch a positive vector and point at it:

```bash
$ curl -fsSL -o confirmed.json https://raw.githubusercontent.com/action-state-group/agent-action-capsule/6f59fce003bd1756a6540c142e17c791f89cf0ab/vectors/capsule/pos-executed-confirmed/input.json
$ agent-action-capsule verify confirmed.json
Agent Action Capsule — Class-1 payload verification: confirmed.json
  ok: True
  not checked: any signature
  capsule_id (recomputed): c1dec035b2f9b4b668d71bfb9f15720f73c60dff28a5b5cd49fd3255b3b84020
  derived: effect_mode=confirmed attestation_mode=self_attested ledger_mode=standalone
  findings: none
# exit code 0
```

**Verify a failing capsule** — the finding is self-explaining, with its §6 check number:

```bash
$ curl -fsSL -o no-response.json https://raw.githubusercontent.com/action-state-group/agent-action-capsule/6f59fce003bd1756a6540c142e17c791f89cf0ab/vectors/capsule/neg-confirmed-without-response/input.json
$ agent-action-capsule verify no-response.json
  ...
  ok: False
  not checked: any signature
  ...
  findings:
    - [error] (check 3) confirmed_without_response: effect.status 'confirmed' requires a 64-hex response_digest (§5.2)
# exit code 1  (0 = ok, 1 = not ok, 2 = could not run / malformed input)
```

`ok: True` means the Capsule's contents match its `capsule_id` and pass the Class 1
checks. It does not mean a signature was checked. Without `--transparent`, `verify`
checks no signature, and `--store` does not compare a ledger with its checkpoints.
Each `--json` result says the same in `not_checked`: `signatures`, and for a ledger
`ledger_checkpoints`.

Add `--json` for the raw `VerificationResult`, or `--store <dir-or-ledger-file>`
for store-level chain checks (supersedes / concurrent-supersedes / open-items).

### What `--store` reads

- **A directory holding `ledger.db`**: capsule-evidence's SQL ledger, `seal()`'s
  default (`./capsule-ledger/`), read through the installed capsule-evidence loader
  (entry point group `agent_action_capsule.ledger_loaders`; exactly one must be
  installed). It is never read as segments or as `*.json` files; a `manifest.json`
  beside `ledger.db` makes the capsule-evidence loader refuse it (exit 2).
- **A ledger store directory**, one holding `manifest.json` and no `ledger.db`:
  capsule-evidence's earlier store layout, checkpointed-local-log's managed
  `LedgerStore`. Its segments are read in manifest order; the SQLite indexes are
  not opened. The store's entries are its complete lines, the first per
  `capsule_id`: the active segment's unterminated last line is skipped with a notice,
  as is a later line identical to an earlier one under the same `capsule_id`. Any
  other line that does not parse, a different line under a `capsule_id` already
  seen, or an archived (unmounted) segment makes the run not ok.
- **Any other directory**: its `*.json` files, one capsule each.
- **A file**: one JSON document first (an array, a `{"ledger": [...]}` object or one
  capsule, compact or pretty-printed), otherwise JSONL. A JSONL line that does not
  parse, such as a fragment left by a writer that crashed mid-line, is skipped with
  a notice. An empty file is an empty ledger; a file with no parseable line cannot be
  read (exit 2).

A ledger holds lines that are not capsules. These are recognized and counted, not
verified, and the summary names them, for example "3 bookkeeping entries not
checked (2 checkpoint stamps, 1 disclosure record); only capsules are checked":

| `kind` | What it is |
|---|---|
| `checkpoint_stamp` | a signed checkpoint the ledger's writer recorded over its own entries |
| `disclosure_record` | the writer's record of disclosing entries to an audience |
| `checkpoint_witness_backfill` | a witness receipt that arrived after its checkpoint was recorded |

A line counts as bookkeeping only when its `kind` is one of these three and its
members are exactly that kind's, with `v` equal to 1 and a `capsule_id` of 64
lowercase hex. A witness backfill's `capsule_id` must also equal the SHA-256 of its
`checkpoint_entry_digest` and `witness` members (as JSON with sorted keys and no
spaces). A line with any other `kind`, or with a listed `kind` but other members (a
capsule or a padding record relabelled), makes the run not ok. Bookkeeping lines are
checked for shape only.

A padding record (`record_type: "padding"`) is checked against the Evidence Layer
padding rules ([vectors/evidence-layer/padding](../vectors/evidence-layer/padding/README.md)).
Checkpoints themselves are not verified here; `--store` checks capsules and
their chain rules only. Under `--json`, stdout keeps the result document and the
summary, notices and problems go to stderr; a problem makes the exit code 1 even
when every listed result is ok.

### The two layers

Verification is two layers, and this package is honest about which it does:

| Layer | Who verifies it | This package |
|---|---|---|
| **payload** — the Agent Action Capsule (Class-1, §6): capsule_id, confirmed-effect binding, effect_attestation matrix, disposition, assurance | **this profile** | ✅ implemented |
| **producer authentication** — exact three-header Producer Envelope over the raw Capsule ID | **this profile** | ✅ implemented by `producer_envelope.py` |
| **transparency substrate** — distinct RFC 9943 registration statement plus Receipt / inclusion proof | **SCITT/COSE, by reference** | calls [`scitt-cose`](https://github.com/action-state-group/scitt-cose) — never reimplemented |

The current AAC Producer Envelope is separate from an RFC 9943 Signed Statement:
it signs the raw 32-byte Capsule ID with exactly three protected headers and
does not carry RFC 9943's required CWT claims. Install
`agent-action-capsule[envelope]` and call
`verify_producer_envelope(capsule_id, envelope_bytes)` to verify that profile.
The function returns the authenticated public key; it does not decide whether
the key is authorized for an operator or developer.

```python
from agent_action_capsule.producer_envelope import verify_producer_envelope
```

To verify an Evidence Bundle's interval coverage and per-record membership
(`agent_action_capsule.bundle.verify_bundle`), install the `bundle` extra. It
adds the public CLL reference that checks the MMR proofs:

```bash
pip install 'agent-action-capsule[bundle]'
```

On the 3.9 line the extra needs Python 3.9.2 or later.

Without it those two claims fail closed as `completeness_verifier_unavailable`.
That finding means this installation could not check the proofs. It does not
mean the certificate is invalid.

`verify_bundle(bundle, strict=True)` adds the checks a verifier needs before it
calls a Bundle VALID, and sets `result.verdict` to `VALID`, `INCOMPLETE` or
`INVALID`:

- each record's producer signature (`signatures`); a record with no
  `canonicalization_id`, or the withdrawn `jcs-n`, is `invalid`; an unsigned record is not shown unless you pass
  `require_signature=True`;
- the checkpoint, read only from its signed COSE form (`checkpoint`); without
  one, interval coverage and membership are not shown, so the Bundle is never
  VALID;
- producer-selected Bundles, the `disclosures` overlay as one claim, and
  whether every record names the checkpoint's key;
- witness receipts in `checkpoint.witnesses` (`cll`, `rekor` and `scrapi`
  bindings) under the keys of the `witness_directory` you pass, a parsed
  `witnesses.json`. Without one, no witness is trusted.

A record signed with ML-DSA (-49, -50) names its key only by thumbprint:
`verify_bundle(bundle, strict=True, candidate_keys=keys)` takes the candidate
COSE_Key public keys (`agent_action_capsule.cosekey.parse`) from the caller, as
does `ComposedOptions(candidate_keys=keys)` for `verify_composed`. For such a
record, `authored` means the signature matches a key the caller supplied, or one
the Bundle carries, not that the key belongs to any named signer. A signature
this runtime cannot check is `unchecked`, never a pass. A Bundle may carry the
keys in a `record-keys/v1` extension, which the strict reading uses:
`records[].key_source` says whether a record's key came from the `caller` or the
`bundle`, and `record_keys` reports the entries it did not use. A carried key
takes part in no join and no trust decision.
The builders write the block from `candidate_keys`: each ML-DSA key a carried
record's signature names, at most 16, the rest reported to
`left_out_record_keys` or logged.

The Bundle producers take the same keys.
`build_evidence_bundle(..., candidate_keys=keys)` refuses a stored ML-DSA record
that does not verify under one of them (or that this runtime cannot check), and
sets the record's `key_id` to its envelope's `kid`.
`build_unproven_bundle(..., candidate_keys=keys)` carries records as given, but
refuses one whose ML-DSA signature does not verify under them. One whose `kid`
none of them matches, while its `key_id` could name that key, or one this
runtime cannot check, is carried as `unchecked` and never counted as a pass. Both need only the public
keys, never a signing key.

Strict mode needs `agent-action-capsule[bundle,envelope]`.
[`vectors/bundle/strict/`](../vectors/bundle/strict/) states the rules.

`build_evidence_bundle(source, root=..., interval_from=...)` builds a Bundle
from a `ProofSource`: the log's signed COSE checkpoint, its leaves, records by
Capsule ID, and inclusion and range proofs. It holds no signing
key, and it checks the result with `verify_bundle(strict=True)` and your
`candidate_keys` before returning it, refusing anything that verifier calls
INVALID. A log that signs checkpoints with ML-DSA-65 or ML-DSA-87 needs
`checkpoint_keys=[TrustedKey(log_id, alg, public_key)]`
(`cll.checkpoint.sigprofile`; the `bundle` extra installs
checkpointed-local-log 0.23), here and
in `verify_bundle`; when keys are given, a Bundle checkpoint verifies only under
one of them for its log (a carried History's anchor checkpoint stays Ed25519, checked under
the key its `kid` names). `proof_source_from_cll(backend, records)` makes a
`ProofSource` from a CLL backend (`scan_entries`, `load_cll`) and a record
store whose `get(capsule_id)` returns `capsule` and `producer_envelope` bytes.

- `interval_from=N` carries every record from seq N to the checkpoint tip, and
  none below N, with a range proof: the Bundle can read VALID. `N=1` is the
  whole log.
- `interval_from=None` carries only the chosen records, each with its own
  inclusion proof, and states `completeness.selection: "producer-selected"`:
  nothing is claimed about the records between them, so it reads INCOMPLETE.

`interval_from` has no default, so a caller never hands over the whole log by
omission. A range over a leaf that is not a record, a carried record below N
and a record past the checkpoint are refused by name. A missing citation or
an unsigned record is stated, not refused, and reads INCOMPLETE.
`build_unproven_bundle(records, root=...)` is the form with no log proof, for
Capsules that belong to no log. `build_evidence_bundle` needs the `bundle` and
`envelope` extras; `build_unproven_bundle` needs only `envelope`.

`agent_action_capsule.settlement.verify_settlements(capsules, key_policy=...,
wrapped_objects=..., keys=...)` derives the payment and delivery states of
`draft-mih-agent-settlement-records-01` from both parties' leg records. It
passes every case in [`vectors/settlement/`](../vectors/settlement/). It needs
the `envelope` extra.

It also verifies legs signed with ML-DSA, an extension beyond
`draft-mih-scitt-agent-action-capsule-06`, which has Ed25519 only; the next
revision of the AAC draft defines it. Such a leg names its key only by
thumbprint, so pass the signers' public keys as `keys` (`cosekey.parse`). The
report and `key_policy` name such a key by the hex SHA-256 COSE Key
Thumbprint, `cosekey.thumbprint(key, "sha256").hex()`; for an ML-DSA-87 key
`key_policy` also accepts the SHA-384 one. A leg no key covers is
`envelope_key_unresolved`, and one a runtime without ML-DSA support cannot
check is `envelope_unchecked`. Neither counts toward a payment.

To answer an Evidence Request, call
`agent_action_capsule.evidence_request.answer(request_bytes, store=..., signer=...)`.
It implements `draft-mih-agent-evidence-request-00` and passes every case in
[`vectors/evidence-request/`](../vectors/evidence-request/): it parses the
request (JSON, or deterministic CBOR with `binding="cbor"`), resolves the
subject exactly, and returns an `Artifact` or a signed `Refusal`. Your `store`
(an `EvidenceStore`) answers exact lookups, lists its coverage anchors and
builds the artifact, so the responder works over any log. To send an
`Artifact` in the interop profile's signed envelope, pass it to `sign_envelope`
and encode the result in the request's binding. `check_refusal` and
`verify_refusal_offline` check a signed refusal with no network. A requester
reads a reply with `parse_reply`, authenticates an envelope with
`Envelope.verify_for(request_bytes, responder_key)`, and checks its
Checkpointed Local Log material with `check_cll_material`; a responder encodes
that material with `encode_cll_inclusion_proof` and
`encode_cll_consistency_proof`. The module needs
`cryptography` only to sign refusals and envelopes and to verify signatures,
so install the `envelope` extra for that.

To verify both layers of a SCITT **Signed Statement**, install the optional extra
and pass `--transparent`:

```bash
pip install 'agent-action-capsule[transparent]'     # adds the public scitt-cose verifier

agent-action-capsule verify --transparent statement.cose --issuer-key issuer_pub.pem [--log-key log_pub.pem] [--capsule capsule.json] [--producer-key producer.cosekey]
```

For an RFC 9943 Capsule-ID registration statement, this command authenticates
and prints the raw Capsule ID. With `--log-key` it checks the attached receipt
against this statement's own log entry, which it computes from the statement
(`--leaf-entry-hex`, when given, must be that entry). With `--capsule` it runs
Class-1 verification over that Capsule and requires it to recompute to the
Capsule ID the statement registers. If that file carries a Producer Envelope
(`signature` and `key_id`), it is verified too; an ML-DSA one needs the
producer's public COSE_Key with `--producer-key`. For a JSON-bearing Signed Statement, it runs
Class-1 verification over the authenticated payload.

```
  substrate (SCITT/COSE, via scitt-cose):
    signature_verified : True
    receipt_verified   : True
    attestation_tier   : anchored        # only when the receipt and --capsule both checked out
  payload (Agent Action Capsule, Class-1):
  ok: True
```

The tier is `anchored` only when all of these hold: the receipt verifies, the
statement carries `iss` and `sub`, its payload is a raw Capsule ID, and the
Capsule given with `--capsule` passes, recomputes to that ID and carries no
Producer Envelope that fails or could not be checked. Otherwise it is
`self_attested`, and when the receipt did verify a `[NOT ANCHORED]` line says
what was missing. `producer_signature` says `unclaimed` for a file without an
envelope. A statement that carries the Capsule as JSON is never `anchored`: it
does not register a Capsule ID.

The optional extra is **public** (`scitt-cose`, deps `cbor2` + `cryptography`);
the default install pulls nothing extra.

### Build → verify (producer side)

[`../examples/build_and_verify.py`](../examples/build_and_verify.py) is the
smallest honest round trip: construct a capsule with the typed builders, `seal()`
it (compute `capsule_id`), then `verify()` it — an executed action and a blocked
one, in ~40 lines.

`Capsule.seal()` is this package's sealing boundary. Recording an agent's
actions as they happen (default dispositions, chaining, framework adapters) is
[capsule-evidence](https://github.com/action-state-group/capsule-evidence)'s job: use
its `capsule_evidence.seal` and its LangChain and CrewAI adapters
(`capsule_evidence.adapters.langchain`, `capsule_evidence.adapters.crewai`).
`agent_action_capsule.emit()` and `agent_action_capsule.integrations` (with the
`langchain` and `crewai` extras), deprecated in 0.9.0, are removed in 0.10.0. The
version constants (`DEFAULT_SPEC_VERSION`, `ACCEPTED_SPEC_VERSIONS`, ...) live
in `agent_action_capsule.versions` and stay exported from the package root.

### Conformance vectors

[`../vectors/capsule/`](../vectors/capsule/) is the frozen conformance suite a second
implementer runs against their **own** verifier: each `input.json` plus its
spec-anchored `expected.json` (`ok`, the §6 check numbers + severities, the
derived modes, the recomputed `capsule_id`). See
[`../spec/section-map.md`](../spec/section-map.md) for the spec section map.

## What it implements

| Module | Spec | Implements |
|---|---|---|
| `canonical.py` | §2, §5.1 | Current JSON-DIGEST uses plain RFC 8785 JCS. Format-4 `capsule_id` excludes itself **and** the local-only producer-envelope fields (`signature`, `key_id`) — those are attached to the ledger line after the id is computed, so they can never be part of its preimage — while committing the declaration and chain. This reference is format-4-only: any other `format_version` is rejected with `unsupported_format_version`, and the legacy absent-field construction has been removed. Vintage format-2 records are verified with the frozen `legacy-verify/v0.1.0` release, not this reference. |
| `producer_envelope.py` | §3, §6 | Optional exact-profile COSE_Sign1 verification over the raw 32-byte Capsule ID. Returns the authenticated Ed25519 key; caller authorization remains separate. |
| `registries.py` | §12 + Disclosure Envelope §4 | Loads the seven registries (incl. `citation_purpose`, draft-04) from `../spec/REGISTRY.md` and exports the companion disclosure-eligibility table. |
| `disclosure_envelope.py` | Disclosure Envelope DE-1–DE-3 | Runs Class 1 over the embedded Capsule independently, then validates eligibility, committed-digest presence, and disclosure JSON-DIGEST equality. |
| `contracts.py` | §5.2–§5.4, §5.5.5 | Typed **producer** carriers whose constructors enforce the invariants a producer MUST NOT violate: the disposition honesty invariant and the closed `approver` enum (§5.4), the confirmed-effect binding and the status/digest table (§5.2), and `references[]` entry structure / AAC self-identity digest format (§5.5.5). A non-conforming Capsule cannot be built. Also the `effect_mode` derivation (§5.2) and the never-dispatch set (§5.4.2). |
| `verify.py` | §6, §5.5.5 | The **Class 1 verifier**: the eight checks in fixed order plus `references[]` findings (§5.5.5, spliced into checks 1/6/8), a structured result that never throws, a single `ok` boolean, store-level chain checks (`verify_store`), and the SHOULD-level defensive disposition-honesty assert over arbitrary bytes. Unknown registry values are informational, never a rejection. |
| `parse.py` | §5, §5.5.5 | `Capsule` builder + `seal()` (computes `capsule_id`); strict `parse_capsule` (raises on a non-conforming Capsule). `references[]` is tri-state: absent, present-and-empty, and present-and-populated are three distinct wire forms (and therefore three distinct `capsule_id` digests). |

```python
from agent_action_capsule import verify, Capsule, EffectRecord, Disposition, AssuranceBlock

capsule = Capsule(
    spec_version="draft-mih-scitt-agent-action-capsule-05", format_version="4",
    canonicalization_id="jcs",
    action_id="po-12345", action_type="decide", operator="ACME-CO", developer="agent@v1",
    timestamp="2026-06-13T00:00:00Z",
    effect=EffectRecord(status="confirmed", type="write_order",
                        response_digest="a"*64, effect_attestation="gate_executed"),
    assurance=AssuranceBlock(attestation_mode="self_attested", effect_mode="confirmed",
                             ledger_mode="standalone"),
    disposition=Disposition(decision="accept", approver="human", human_disposed=True,
                            verdict_class="executed"),
).seal()

result = verify(capsule)        # never throws
assert result.ok               # a single `ok` gates trust in every other field
```

### Cross-record references (`references[]`, §5.5.5)

`chain` is exclusively a Capsule's own same-stream parent. `references` cites
everything else — a different producer's Capsule, or any other artifact this
action targeted or responded to. Absent and an explicit empty array are
semantically the same ("no such citation") but are **distinct bytes**, so they
produce different `capsule_id` digests — pass `references=()` only when that
distinction matters to a caller:

```python
from agent_action_capsule import Capsule, ReferenceEntry, LogCoordinates

capsule = Capsule(
    spec_version="draft-mih-scitt-agent-action-capsule-05", format_version="4",
    canonicalization_id="jcs",
    action_id="deny-42", action_type="decide", operator="ACME-CO", developer="agent@v1",
    timestamp="2026-09-08T00:00:00Z",
    references=(
        ReferenceEntry(
            type="agent-action-capsule", digest_alg="SHA-256",
            digest="b" * 64,                    # the cited Capsule's capsule_id
            citation_purpose="responds_to",      # or "acted_on"; §12 citation_purpose registry
        ),
        ReferenceEntry(
            type="foreign-artifact", digest_alg="future-hash", digest="opaque-digest",
            log_coordinates=LogCoordinates(log_id="example-log", leaf_index=3, inclusion_proof={}),
        ),
    ),
).seal()

capsule["references"]  # [{"type": ..., "digest_alg": ..., "digest": ..., "citation_purpose": ...}, {...}]
```

A `references` entry MUST NOT duplicate `chain.parent_capsule_id` — citing the
producer's own same-stream parent is stated once, in `chain`, never
redundantly in `references` (`Capsule(...)` raises `InvariantError` if it
does). Only the `agent-action-capsule`/`SHA-256` self-identity context
constrains `digest` to 64-lowercase-hex; every other `type`/`digest_alg`
combination is CPB's to define and stays open. `log_coordinates`, when
present, is an upgrade (not a second identity) and its `inclusion_proof` is
never independently verified by Class 1.

## Scope boundary (deliberate)

**Does** — the Class 1 agent-profile surface (§6), performable from the Capsule's
own bytes plus the registry contents (and, for chain checks, the producer's
store of Capsules).

**Does NOT** —
- **Substrate verification.** The COSE_Sign1 signature, registration, and the
  Receipt's inclusion proof are the SCITT/COSE substrate's, by reference
  ([`scitt-cose`](https://github.com/action-state-group/scitt-cose)). This
  package never derives `anchored`; a claimed `anchored` mode is reported as an
  unverifiable overclaim (§5.3).
- **Class 2 / manifest-aware verification** (§8.2). Constraint Records are
  *represented* as data (§8.1) but no manifest is fetched and no evidence-schema
  check is performed.

## Develop / test

```bash
cd python
pip install -e ".[dev,bundle]"
python -m pytest -q        # positive + negative (MUST-reject) suite
python -m ruff check .
```

The test suite is the conformance contract: every MUST / MUST NOT in the
implemented sections has a positive and a negative case, and the frozen
byte-level vectors under `../vectors/capsule/` are replayed through `verify()` /
`verify_store()`. The two-layer (`--transparent`) tests run only when the
optional `[transparent]` extra is installed, and skip cleanly otherwise.
