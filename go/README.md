# Agent Action Capsule Go reference

These packages conform to the Python record-format authority in this
repository. They implement format-4 JCS and Capsule IDs, Class-1 and
`references[]` verification, the seven registries and disclosure eligibility
table, Producer Envelopes, and Disclosure Envelopes through DE-3.

The Go code does not own producer verbs, CLL, adapters, policy, or permalink
transport. It consumes the same-commit corpora under `../vectors/`; the
cross-language CI also verifies Python-, Go-, and TypeScript-sealed Capsules in
all three implementations.

`references[]` uses CPB typed digest references. For the registered
`agent-action-capsule`/`SHA-256` context, the digest is a Capsule ID and must
not duplicate `chain.parent_capsule_id`. Missing external targets are
informational and do not become chain failures. `log_coordinates` records a
location claim; Class 1 validates its shape but does not prove inclusion.

Run locally:

```sh
GOWORK=off gofmt -w .
GOWORK=off go mod tidy
GOWORK=off go vet ./...
GOWORK=off go test ./...
GOWORK=off go test -race ./...
GOWORK=off go run ./cmd/vector_runner/
```

## Evidence Bundles

`bundle.VerifyBundle` checks a Bundle's claims and `bundle.VerifyStrict` gives
the strict verdict (`VALID`, `INCOMPLETE` or `INVALID`).
In strict mode a `parent-log-witness/v1` extension (Bundle -03) is checked by
`bundle.VerifyParentLogWitness` and reported as `StrictResult.ParentWitness`
and as that extension's status; a `fail` makes the verdict `INVALID`.
`bundle.VerifyBundleForPage` reads a Bundle as the TypeScript page context
does (`bundle.VerifyBundle`, with a producer selection the strict checks do not
refuse read through `bundle.VerifyStrict`;
`bundle.VerifyBundleForPageWithOptions` does the same under `Options`),
and `bundle.Verified` is the page's
verification gate on that result (the company copy of `verification-display-v0.md` section 1,
TypeScript `bundleVerified`). It is false for any Bundle whose strict verdict is
`INVALID`, and `StrictFailures` on the result (and on `VerifyStrict`'s) names the
checks that failed, so a page can say which. One `INVALID` is still accepted,
with `StrictFailures` empty: nothing failed but records that claim no log
position (not yet checkpointed), under a checkpoint that was authenticated. A
page shows that as incomplete. Under a checkpoint that is not
signed, or that no key here covers, interval coverage and per-record membership
are `withheld` with `checkpoint_unverified`, so `Verified` is false whatever the
records; `bundle.Drawable` says whether a page may still show them. The strict verdict used is the one
computed from the same `Options`: a page entry takes no witness directory, so it
does not check witness signatures. The presentation resolver that was `presentation/`
is now `github.com/action-state-group/capsule-viewer/go/presentation`.

`bundle.BuildEvidenceBundle(ctx, source, opts)` builds a Bundle from a
`ProofSource`: the log's signed COSE checkpoint, its leaves, records by
Capsule ID, and inclusion and range proofs in the Bundle's wire shape. It
holds no key, and it checks the result with `VerifyStrict` before returning
it, refusing anything that verifier calls INVALID.
`bundle.ProofSourceFromCLL(backend, records)` makes a `ProofSource` from a CLL
backend (`ScanEntries`, `LoadCLL`) and a `RecordSource`.

A record signed with ML-DSA (-49, -50) names its key only by thumbprint. The
caller passes the candidate public keys: `Options.CandidateKeys` for
`VerifyStrict` (through `StrictOptions.Options`), `VerifyBundleWithOptions` and
`VerifyComposed` and `VerifyBundleForPageWithOptions`, and `CandidateKeys` in `BuildOptions` and `UnprovenOptions`.
The record's `key_id` is then the hex of the key's RFC 9679 COSE Key
Thumbprint (SHA-256, or SHA-384 for -50). For such a record, `authored` means
verified with a key the caller supplied: the signature matches that key, not that
the key belongs to any named signer. A Bundle does not carry ML-DSA public
keys: the caller supplies them (agent-action-capsule#842).
`VerifyBundleForPage` takes no keys and is Ed25519-only. A page reading carries
no record signature verdicts: the keys decide its composed/v1 joins and whether
a producer selection is refused, and `VerifyStrict` reports each record's verdict.

A log that signs checkpoints with ML-DSA-65 or ML-DSA-87 needs its signer too:
`Options.CheckpointKeys` and `BuildOptions.CheckpointKeys`, each a
`checkpoint.TrustedSigner` (checkpointed-local-log `go/checkpoint`) trusted for
one log. The list covers the Bundle's checkpoint, its composed members' and its
`parent-log-witness/v1` block's; `VerifyCheckpointWithKeys`,
`RecordLoggedUnderCheckpointWithKeys` and `VerifyParentLogWitnessWithKeys` take
it directly. When `CheckpointKeys` is non-nil, an empty slice included, a
checkpoint verifies only under a signer trusted for its log, never under the
key its `kid` names; nil keeps the Ed25519 behaviour. A carried History's anchor
checkpoint stays Ed25519: it is checked under the key its `kid` names.

- `IntervalFrom: N` carries every record from seq N to the checkpoint tip, and
  none below N, with a range proof: the Bundle can read VALID. `N = 1` is the
  whole log.
- `NoRange: true` carries only the chosen records, each with its own
  inclusion proof, and states `completeness.selection: "producer-selected"`:
  nothing is claimed about the records between them, so it reads INCOMPLETE.

One of the two is required, so a caller never hands over the whole log by
omission. `ClosureDepth` is a `*int` whose nil is the draft's 2. A range over
a leaf that is not a record, a carried record below N and a record past the
checkpoint are refused by name. A missing citation or an unsigned record is
stated, not refused, and reads INCOMPLETE. `bundle.BuildUnprovenBundle` is
the form with no log proof, for Capsules that belong to no log.

## Standard history

`standardhistory` derives a company card: this repository's `REGISTRY.md`
registers none of its tokens.

`standardhistory.Check(card, policy, asOf, deals)` reports the six card
properties of the `standard_history/1` derivation (the company copy of
`standard-history-v0.md` section 6) for a card's JSON octets, from whatever
the caller holds beside it: a property that needs a missing input is
`NOT_CHECKED`. `standardhistory.Derive` builds the card from the deal
entries. `CheckAs` and `DeriveAs` do the same for a token they are given,
`standard_history/1`, `standard_history/2`, whose card also counts deals
with no recorded amount (`Deal.Unpriced`) in `unpriced`, in no value band, or
`standard_history/3` (section 11), which counts each deal from its term rows
(`Deal.Rows`, `Outcome`) in the three outcomes, counts the deals that did
not hold that the holder remedied or whose ruling it did not honour, and
carries the shelf log's coverage start
(`AsOf.CoverageStartTime`), `standard_history/4` (section 12), which is
`/3` with no deal left out for want of a witness time (`Derivation4`), or
`standard_history/5` (section 14), which is `/4` counting every deal in the
window, shop purchases paid up front included, in a `shop_preauth` tally
(`Derivation5`), or `standard_history/6` (section 15), which is `/5` with the
counts by kind added in `returns`, `condition_claims`, `deliveries` and
`kind_not_stated` (`Derivation6`; its deal entries carry `returns`, its rows
`kind` and `stated_by`, and its disputes `row_kind`), or `standard_history/7`
(section 16), which is `/6` with each ruled dispute counted once as provisional
or final as of the card's time (`Derivation7`; its disputes carry `finality`,
`by_outcome` splits into `<outcome>_provisional` and `<outcome>_final`, and
`condition_claims.lost` counts final losses only; `Finality` is the section
16.1 rule), or `standard_history/8` (section 17), which is `/7` with two seller
tallies added (`Derivation8`; its disputes carry `answer`, its deal entries
`forums`, and its card adds `unanswered` and `agreed_forums`).
`/1` to `/5` are at parity with the Python reference
`agent_action_capsule.standard_history`, and `/6` to `/8` with the company's
`evidencebook.standard_history`, and all run the company-held
`standard-history-v0` vectors (`/7`: `vectors-7.json` and `finality-7.json`; `/8`: `vectors-8.json`).

## Controller binding v0

`controllerbinding.Verify(record, times, opts)` checks one binding record
(spec `controller-binding-v0.md`, CB) as received, at the times asked about:
its form, both signatures over the one signing input, its window, the
revocation statements in `opts.Revocations`, and a revocation list a using
profile declared complete in `opts.RevocationList` (CB section 5.1). The
declaration goes in as the JSON object received; one that is not in its form
does not count, and the list's entries are still read. Take it only through
the using profile's own channel, never from the party presenting the evidence:
it is unsigned. It reports the CB section 6.1 properties, the claim type, the
two keys, what the binding proves and, with a list, `Report.RevocationList`: the
declaration's profile, asserting party and `as_of` as delivered, the list's
digest, whether the declaration counts and, when it does not, a `reason`.
`Report.AppliesTo(a, b)` says whether it applies to a pair (CB section 6.2),
and `controllerbinding.PairIndependence` gives the pair's
`issuer_independence` (CB section 7 item 4): `FAIL`, redundant, when a
binding applies, never `PASS`. The package ships no credential verifier,
trust anchors or accepted issuers. A `same_organization_credentialed`
credential is `NOT_CHECKED` unless the caller passes a verifier for its
method in `opts.CredentialVerifiers`, which holds the caller's own trust
policy. It runs `../vectors/controller-binding-v0/`.

A binding given as a JWT (CB section 3.4) goes in as `record` too, as the
compact JWS octets. Its P-256 key goes in `opts.JWKs`, each the text of a JSON
Web Key as received: the one whose RFC 7638 thumbprint is the JWT's `kid` is
used, and which key to accept for a past time is the caller's trust policy.
With no such JWK the signatures are `NOT_CHECKED` and `Report.Keys` is empty.

`cross_language binding` is the same check on stdin and stdout. Stdin is one
JSON object: `binding` (the record's text as received, or a JWT binding's
compact JWS), `at` (the times, in the form `YYYY-MM-DDTHH:MM:SSZ`), and
optionally `revocations` (statements' text), `credential` (its text), `jwks`
(an array of strings, the text of each JSON Web Key delivered beside a JWT
binding, CB section 3.4),
`key` (a key identifier the binding must name, such as a node's evidence key)
and `revocation_list`. That is an object with
`declaration` (the CB section 5.1 declaration, a JSON object), `list` (the
list's text as received) and optionally `evaluated_at` (the evaluation time;
the current time when absent). A declaration that is a JSON object but not in
its form is reported with `counts` false and a `reason`; only one that is not a
JSON object, or stdin that is not well formed (such as a duplicate member), is
exit 2. Stdout is the report as JSON with `applies`.

| Exit | Meaning |
|---|---|
| 0 | The binding applies: form, signatures and window `PASS` at every time, revocation not `FAIL`, and it names `key` when one is given |
| 1 | It does not apply: a property is `FAIL`, or it does not name `key` |
| 3 | It does not apply because its signatures are `NOT_CHECKED`: its method is not implemented, or no delivered JWK is a JWT binding's P-256 key. Such a JWT binding names no keys, so with `key` given it exits 1 |
| 2 | Bad input, or a report that could not be written |

Exit 0 is not a trust verdict. It says that whoever held each key signed the
record. It does not say who controls either key. A binding that applies to a
pair makes the pair redundant, not corroborating.
Revocation is `FAIL` when a received statement revokes the binding, `PASS`
when a declared revocation list counts (CB section 5.1), and otherwise
`NOT_CHECKED` (CB-1). A `PASS` is the asserting party's statement that the list
was complete as of `as_of`, not the verifier's finding. Neither `PASS` nor a
declared list changes the exit code, and the credential never decides it.

## Evidence Result v0

`evidenceresult.Check(doc, records)` is the gate for an Evidence Result v0
document (`doc` as `evidenceresult.Decode` reads it), at parity with the
Python reference
`../schemas/check_evidence_result_examples.py`. It validates the document
against the embedded `evidence-result-v0.json`, a byte copy of
`../schemas/evidence-result-v0.json`, then runs the cross-element rules the
schema cannot express (spec `evidence-result-v0.md` sections 3, 4, 4.1 to 4.3
and 7.1). It returns the claims, each marked in force or later. `records` are
the record headers the close claims cite (`DecodeRecords`). A close claim
whose Close is not among them is refused, since its state is recomputed from
the records' links, never trusted. A calibration claim's cited records are read as given: pass the unwrapped judge records (`calibration-summary/v1`, `human-rating/v1`), not records wrapped in `agent_input`. `Check` keys each record by its JSON digest, as the bundle carries it directly.

A Result whose claims cite records by another digest is checked with
`evidenceresult.CheckRecords(doc, records)`, where each `Record` is keyed by the
digest the Result cites it by and carries what it discloses (spec section 4.1):
a Capsule cited by its Capsule ID (`canonical.ComputeCapsuleID`) with its
disclosed `agent_input`, or an evidence-book record of a published Capsule,
cited by the carried Capsule's ID, with the carried Capsule's disclosed
`agent_input`. The caller resolves the identity and verifies the disclosure
against its commitment first, and passes the disclosed value itself, never the
Capsule around it; a disclosed value that is not a JSON object has no kind and
no header. A record whose payload is withheld is passed with `Withheld` set and
no payload, and is checked only for its presence: a withheld rating leaves a
calibration claim valid, the one summary must be disclosed, a withheld Close
cannot have its state recomputed, and a withheld record makes no link, as a
record not supplied makes none (whether it should hold the state back is the
open spec question #749). Two
entries for one digest that disagree are refused. Formats are annotations, as in the Python
reference: `generated_at` is held to RFC 3339 by the applicability rule when a
claim is dated. Schema patterns are read as ECMA-262, JSON Schema's dialect:
`\s` is Unicode whitespace and `$` matches only at the end of the text.

Which Result a bundle is rooted on is `evidenceresult.RootOf(bundle, result)`,
where `result` is the caller's verification of the same decoded bundle
(`bundle.VerifyBundle` or `bundle.VerifyBundleForPage`). It reads a member only
when the record's identity verified and its disclosure matched, and returns the
root's capsule ID, the member and form (`FormPayload`: the member names itself
a Result; `FormBook`: an `agent_input` record header of `record_type`
`evidence_result` whose `statement` is the document) and the document, or a
`*RootError`: the root is absent, fails verification or carries no Result
(`NotResult` says what it carries), carries one in both members, another record
carries one too (`Carriers` names every other carrier), or a book header has no
statement object. A record that carries its own header in the top-level
`evidence_record_header` member (the evidencebook library's member, not an AAC
member) discloses its own `agent_input`, so only the
payload form applies to it. `RootOf` does not validate the document; `Check`
does. `evidenceresult.CarriesResult(bundle, result)` is the dispatch test: true
when the root discloses a Result in either form, whatever its shape. Both run
`../vectors/result-root/`, which the TypeScript gate runs too.

## Dataset plans and datasets

`evidenceplan.Run(plan, records)` runs a dataset plan (spec
`evidence-plan-ir-v0.md` section 5.1) over a book's committed record headers
and returns its rows in log order. `evidenceplan.Build` wraps them in the
dataset document of section 6.2, whose JSON digest is a Result's
`dataset_ref`. `evidenceplan.CheckDataset(plan, dataset, records)` refuses a
dataset that is not what the plan selects, with an `*evidenceplan.Error` whose
`Reason` is the one the Python reference (`../schemas/evidence_dataset.py`)
gives. Both run the company-held `evidence-dataset` vectors. Values come from
`evidenceplan.Decode`; the schema is an embedded byte copy of
`../schemas/evidence-plan-ir-v0.json`.
