# Agent Action Capsule TypeScript reference

This package is the record-format reference conforming to the Python authority
in this repository. It implements strict JSON/JCS, format-4 Capsule IDs, the
typed record model, Class-1 and `references[]` verification, registries,
Producer Envelopes, and Disclosure Envelopes through DE-3. It intentionally
does not contain Capsule producer verbs, CLL storage, policy, adapters, or
permalink transport.

For record-only consumers, use the supported `@action-state-group/agent-action-capsule/core`
entry. It exports the existing JSON/identity, typed Capsule model, Class-1/store,
registry, Disclosure Envelope and Producer Envelope APIs without loading Bundle,
CLL or presentation modules. Its `browser` condition excludes Node signing/key
creation while retaining WebCrypto envelope verification.

```ts
import {
  decodeCapsuleJson,
  sealCapsule,
  verifyClass1,
} from "@action-state-group/agent-action-capsule/core";

const capsule = await sealCapsule({
  spec_version: "draft-mih-scitt-agent-action-capsule-05",
  format_version: "4",
  canonicalization_id: "jcs",
  action_id: "example-1",
  action_type: "fyi",
  operator: "operator",
  developer: "developer",
  timestamp: "2026-10-05T00:00:00Z",
  references: [],
});
const text = JSON.stringify(capsule); // what is stored or sent
const result = await verifyClass1(decodeCapsuleJson(text));
console.log(result.ok); // true
```

Read a record with `decodeCapsuleJson`, not with `JSON.parse`: `JSON.parse` turns
`1.0` into `1` before any check can see how the number was written.
For `verifySettlements`, use `JSON.parse` for now: it refuses amounts read with
`decodeCapsuleJson`.

CLL is an optional peer, so a clean production installation does not install
CLL or its storage drivers, and the root and `/bundle` entries still load without it.
Without CLL, a Bundle with no checkpoint, certificate or membership to check is verified
as before. A Bundle that carries a checkpoint and a completeness certificate fails closed:
interval coverage and per-record membership are both `completeness_verifier_unavailable`,
in plain and strict mode, and never a pass. A checkpoint with no certificate has its
completeness withheld as `completeness_evidence_absent`, as with CLL. A producer-selected
membership is withheld as `membership_verifier_unavailable`, never a pass. Building a Bundle
(`buildEvidenceBundle`, which throws its usual `BundleBuildError`, and `proofSourceFromCll`),
`verifyRetainedHead` and `verifyParentLogWitness` throw an error that names the peer; the
last three throw `CllUnavailableError`. To check
certificates and checkpoints, explicitly install a compatible CLL (0.18.x):

```bash
npm install @action-state-group/agent-action-capsule @action-state-group/cll@0.18
```

`verifyBundle(bundle, { strict: true })` adds the strict checks of
[`vectors/bundle/strict/README.md`](../vectors/bundle/strict/README.md) and a
verdict (`result.strict.verdict`: `VALID`, `INCOMPLETE` or `INVALID`). Pass
`requireSignature` to fail unsigned records and `witnessDirectory` (a parsed
`witnesses.json`) to check the witness receipts in `checkpoint.witnesses`; none
is trusted without it. CLL's COSE checkpoint verifier verifies the signed
checkpoint in Node and in a browser alike.

A record signed with ML-DSA (-49, -50) names its key only by thumbprint:
`verifyBundle(bundle, { strict: true, candidateKeys })` takes the candidate
COSE_Key public keys (`parseCoseKey`) from the caller, as does the
`candidateKeys` option of `verifyComposed`. For such a record, `authored` means
the signature matches a key the caller supplied, or one the Bundle carries (see
below), not that the key belongs to any named signer. A signature that neither of this
runtime's verifiers can check is `unchecked`, never a pass. A Bundle may also
carry the keys in a `record-keys/v1` extension, which the strict reading uses:
`strict.records[].keySource` says whether a record's key came from the `caller`
or the `bundle`, and `strict.recordKeys` reports the entries it did not use. A
carried key takes part in no join and no trust decision.
The producers write the block from `candidateKeys`: each ML-DSA key a carried
record's signature names, at most 16, the rest reported to `leftOutRecordKeys`.

ML-DSA-65 and ML-DSA-87 signatures are checked with the runtime's own WebCrypto
first (Node from 24.7). Where WebCrypto has no ML-DSA, as in Safari and on iOS,
the library falls back to the pure-JavaScript verifier in
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum),
pinned to an exact version and loaded only then. The fallback only verifies:
no signing or key generation goes through it. `verifyProducerEnvelope` says
which verifier checked: `result.checker` is `webcrypto` or
`noble-post-quantum`, so a page can show it. A fallback that cannot be loaded,
or that throws, leaves the signature not checked (`signatureNotChecked`, the
`unchecked` verdict), never verified and never failed. `@noble/post-quantum`
has not been independently audited; a deployment that does not accept that
runs on a runtime with WebCrypto ML-DSA.

A log that signs checkpoints with ML-DSA-65 or ML-DSA-87 needs its key too:
the `checkpointKeys` option of `verifyBundle`, `buildVerifiedBundleContext`,
`verifyComposed` and `buildEvidenceBundle`, each `{ logId, publicKey }` trusted
for one log (the `TrustedKey` of `@action-state-group/cll`). The list covers the
Bundle's checkpoint, its composed members' and its `parent-log-witness/v1`
block's. With
`checkpointKeys`, `verifyComposed` verifies each member Bundle itself rather
than through the caller's member verifier, which takes no keys. When
it is given, even empty, a checkpoint verifies only under a key trusted for its
log; without it an Ed25519 checkpoint verifies as before, and a carried
History's anchor checkpoint stays Ed25519. A checkpoint that no key covers, like
an unsigned one (no `checkpoint.cose`), was
not checked: plain verification gives interval coverage and per-record
membership `withheld` with `checkpoint_unverified`, and the strict verdict is
`INCOMPLETE`. A browser build verifies under the keys its CLL entry takes
(CLL 0.7.0: Ed25519, ML-DSA-65 and ML-DSA-87) and an empty list. With a CLL
that cannot take keys in a browser, `checkpointKeys` throws instead of being ignored.

The Bundle producers take the same `candidateKeys` option. `buildEvidenceBundle`
refuses a stored ML-DSA record that does not verify under one of them (or that
this runtime cannot check), and sets the record's `key_id` to its envelope's
`kid`. `buildUnprovenBundle` carries records as given, but refuses one whose
ML-DSA signature does not verify under them. One whose `kid` none of them
matches, while its `key_id` could name that key, or one this runtime cannot
check, is carried as `unchecked` and never counted as a pass. Both need only the public keys, never a
signing key.

`verificationBanner(context, stamps)` states that verdict as the banner of a
page, one of the states of
the company copy of `verification-display-v0.md` section
6.2. `bundleVerified` says whether the page's own checks accept the bundle
(section 1). It is false for any bundle whose strict verdict is `INVALID`, on a
context's `verification` and on a strict `verifyBundle` result alike;
`strict.refusals` names the checks that failed, the banner's `detail` states
them, and the page draws a refusal instead of the records. One `INVALID` is
still accepted, with `refusals` empty: nothing failed but records that claim no
log position (not yet checkpointed), under a checkpoint that was authenticated.
Its banner reads `incomplete`. A bundle whose checkpoint is not
signed is never accepted by `bundleVerified`, whatever its records, because
interval coverage and per-record membership are withheld. `bundleDrawable` says whether the page may show its records: it
also allows a bundle whose only shortfall is a checkpoint that was not checked,
which the banner states as `incomplete` and whose rows read
`checkpoint_not_checked`, never `checkpointed`. Decide whether to rely on a
bundle with `bundleVerified` or the strict verdict, never with
`bundleDrawable`. A well-formed empty-history Bundle (`history`, with no
records) is not a failure: its strict verdict is `INCOMPLETE`, `bundleVerified`
is false, `bundleDrawable` is true and the banner's line is `noHistory`, with
the checkpoint's signed time when that checkpoint verifies. One whose
checkpoint fails is refused. Classify countersignatures with the keys
`bundleProducerKeys(bundle)` returns: the declared `producer-key/v1` key and
every Ed25519 key a record's signature verifies under, so none of them reads as
independent. `buildVerificationPageModel`
and `verificationCheckLists` give the rest of the verification page. This package draws no page: the viewer in
[`action-state-group/actionstate`](https://github.com/action-state-group/actionstate)
(`report/viewer/ts/src/evidence-graph-view.ts` there; formerly capsule-viewer) draws it from this model. The banner's
`state` is `verified` only for a `valid` verdict with an outside witness
vouching for the whole log (a verified witness receipt, or a verified parent-log
witness covering every entry); a `valid` verdict with no such witness is
`incomplete` with `verdict` still `valid`, and its fixed line names the missing
witness (`noWitness`, `witnessUnchecked`, `witnessPartial`). Otherwise the state
is `incomplete` or `failed`; a page shows `checking` until the checks finish and `unable` when it
has no SHA-256 at all (`UNABLE_TO_VERIFY_LINES`). Each state has one fixed line
(`VERIFICATION_BANNER_LINES`, pinned for every viewer in
the company copy of the `viewer-core-text` corpus), and no
module, wording pack or bundle supplies it. `verdict` is `valid`, `incomplete`
or `invalid`, and `checkpoint` is `verified`, `unverified`, `invalid` or
`absent`. The `detail` line names what the page did not check or what failed,
with the verifier's finding names, and labels interval coverage and
per-record membership `checkpoint_unverified` when they rest on a checkpoint
the page did not authenticate. A runtime with no Ed25519 reaches no strict
verdict; missing Ed25519 is never itself a failure, so a bundle that passes the
page's own checks reads `incomplete`, as does one whose only shortfall is a
record with no membership entry (not yet checkpointed). The browser build authenticates the checkpoint with CLL's
browser entry, with or without WebCrypto; with Ed25519 its banner is the one
Node gives. Match a page's state on these fields, not on its words.

`buildEvidenceBundle(source, { root, intervalFrom })` builds a Bundle from a
`ProofSource`: the log's signed COSE checkpoint, its leaves, records by Capsule
ID, and inclusion and range proofs in the Bundle's own wire shape. It holds no
signing key, and it checks the result with
`verifyBundle(bundle, { strict: true, candidateKeys })` before returning it,
rejecting with `BundleBuildError` anything that verifier calls INVALID. `proofSourceFromCll(backend, records)` makes a `ProofSource`
from a CLL backend (`scanEntries`, `loadCll`) and a record store whose
`get(capsuleId)` resolves to `capsule` and `producerEnvelope` bytes and rejects
with `code: "not_found"` for a record it does not hold.

- `intervalFrom: N` carries every record from seq N to the checkpoint tip, and
  none below N, with a range proof: the Bundle can read VALID. `N = 1` is the
  whole log.
- `intervalFrom: null` carries only the chosen records, each with its own
  inclusion proof, and states `completeness.selection: "producer-selected"`:
  nothing is claimed about the records between them, so it reads INCOMPLETE.

`intervalFrom` has no default, so a caller never hands over the whole log by
omission. A range over a leaf that is not a record, a carried record below N
and a record past the checkpoint are refused by name. A missing citation or an
unsigned record is stated, not refused, and reads INCOMPLETE.
`buildUnprovenBundle(records, { root })` is the form with no log proof, for
Capsules that belong to no log. `buildEvidenceBundle` needs CLL's checkpoint
verifier and is tested in Node; `buildUnprovenBundle` reads no checkpoint, so
it runs wherever strict `verifyBundle` does, the browser included.

`@action-state-group/agent-action-capsule/settlement` exports
`verifySettlements`, which derives the states of
`draft-mih-agent-settlement-records-01` from both parties' leg records. It
needs no CLL.

`@action-state-group/agent-action-capsule/witness` exports the witness receipt
checks strict mode uses, for callers outside a Bundle: `verifyCoseReceipt`
(a COSE Receipt over leaf bytes under one DER public key), `verifyReceipt`,
`verifyRekorReceipt`, `verifyScrapiReceipt`, and the directory helpers
`witnessRowFor` and `witnessRowKeys`. It needs no CLL.

The existing root exports remain available with CLL installed. The separate
Bundle entry reuses AAC's existing verifier and CLL proof operations; it does
not introduce another implementation. Development installs include CLL so the
full Bundle and browser conformance suites continue to run.

The Node entry requires Node.js 20.19 or newer (`@noble/post-quantum` needs
it). Bundlers using the `browser` condition resolve a verification entry that
uses no Node modules (WebCrypto, plus the pure-JavaScript ML-DSA fallback
above); it excludes the Node-only Producer Envelope signing and key-creation
APIs while retaining `verifyProducerEnvelope`.

`buildOutcomeReportModel(result, { percentages, caseDays })` takes an optional
`caseDays` map from the id of the case record a conversation's claims cite (for
a case-set Result, its `case_bundle` record) to that case's UTC `YYYY-MM-DD`
source day. A conversation whose claims cite exactly one distinct valid day
through it is dated by that day (`dated.basis` `"source"`); `judgedDay` and
`dating.judgedDays` stay what the reports say. A missing, invalid or
disagreeing entry, and a call without the option, change nothing.

Digest-dependent APIs are async: await `sha256Hex`, `jsonDigest`,
`computeCapsuleId`, `verifyClass1`, `verifyStore`,
`verifyDisclosureEnvelope`, `sealCapsule`, and `parseCapsule`.
`verifyProducerEnvelope` is also async on both entry points.

```bash
npm ci
npm run check
```

On `main` the code may use a checkpointed-local-log that is not released yet,
and these commands then fail: install the source snapshot as
[AGENTS.md](../AGENTS.md#build-and-test-one-tree) shows.

The tests consume the same-commit corpora under `../vectors/`.

### A computation that failed

A WebCrypto call can be rejected for reasons that say nothing about the input.
That is not a failed check. `verifyClass1`, `verifyStore`,
`verifyRecordSignature`, `verifyProducerEnvelope`, `verifyBundle`,
`buildVerifiedBundleContext` and `verifyDisclosureEnvelope` then reject with
`ComputationFailedError`, unless the input is already proven wrong without that
call, in which case they return the negative result and report nothing that
could not be computed as a pass or a failure. So a returned pass rests only on
computations that ran, and a returned failure rests on a check that ran. After a
failed computation, no claim in a returned result reads pass. A claim that would
have passed reads `withheld` with the finding
`not checked: <operation> could not be computed`, which here means not checked,
not hidden from the reader. Checks elsewhere in the result are not marked, so a
check with no finding is not a pass.
`checkpointed-local-log` rejects with `HashFailureError` when its own hash
fails; this library turns that into `ComputationFailedError`, with the original
as its `cause`. Catch the error and say that the input could not be checked here;
do not show it as invalid.

## Release

Releases follow the repository's [RELEASING.md](../RELEASING.md): run
**Release · Prepare** for `ts`, and merging its pull request creates the
`ts/v<version>` tag and dispatches
[Release · Publish TypeScript](https://github.com/action-state-group/agent-action-capsule/actions/workflows/publish-ts.yml)
on it. The workflow checks the tag against `ts/package.json`, the lockfile and
that the commit is on `main`, runs `npm ci` and the complete package
check/build, and performs `npm publish --dry-run` before uploading from the
`npm` environment. Reruns skip a version npm already has, and registry errors
other than E404 stop publication. Prerelease versions publish under the `next`
dist-tag, and a stable version older than npm's current `latest` under
`backport`, so `latest` never moves backward.

Before a real release, the npm package owner must configure a
[trusted publisher](https://docs.npmjs.com/trusted-publishers/) for
`@action-state-group/agent-action-capsule`: GitHub owner `action-state-group`,
repository `agent-action-capsule`, workflow filename `publish-ts.yml`, and
permission for direct `npm publish`, with environment name `npm` (the job runs
in that environment). The package/scope
must be provisioned by its owner; this workflow does not bootstrap ownership.
The workflow uses Node 22 (>=22.14) and installs npm 11.19.1; trusted
publishing requires npm >=11.5.1. No long-lived npm token is used, and
trusted publishing supplies provenance automatically. The package is public.

The TS workflow publishes only for a `ts/v*` tag: when Release · Tag dispatches
it on the tag, or when a GitHub Release for a `ts/v*` tag is published, so
publishing such a release by hand uploads to npm. Dispatched on a branch, it
does nothing. `ts/v` tags never start the Python/PyPI publish job, and vector
releases stay separate.

For a local upload-free preview, run from `ts/`:

```bash
npm ci
npm run check
npm publish --dry-run --access public
```

If npm already contains the version but GitHub rejects tag recovery with the
workflow token, a maintainer with the required workflow permission must create
`ts/v<version>` at npm's recorded `gitHead`, then rerun the workflow. Do not
retag another commit or publish a replacement for the same npm version.
