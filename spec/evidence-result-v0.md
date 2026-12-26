# Evidence Result — v0

**Status.** Design specification, pre-Internet-Draft, beside the Evidence Plan IR
(`evidence-plan-ir-v0.md`, company copy), which this document does not depend on. This document defines the **Evidence Result**: the artifact that reports, per
requirement, what was judged and with what assurance, over an Evidence Contract. Sections 1–3
(result semantics, disclosure policy, aggregate/coverage) carry **the 2026-09-22 ruling, quoted verbatim
below** — the gate required before this schema could freeze. The gate is
satisfied; the schema, validator, and fixtures below are encoded to the ruled text and are no
longer DRAFT. §4.1's `type: reconcile` and `type: close` claims are normative; §7.1's
`coverage_report` is PROPOSED. §7.3's `plan_ref` and `dataset_ref` are normative.

**Companion schema.** `schemas/evidence-result-v0.json` — a JSON Schema (2020-12) encoding of
every object model defined below. The schema is descriptive of the semantics fixed here; where
they conflict, this document governs and the schema is corrected to match.

## Dependency boundary

**Owns:** the Evidence Result document shape (claims + aggregate + optional view), the claim
object model, the disclosure-policy carrier vocabulary (`disclosure` / `analysis` / `story`), and
the aggregate coverage statement and bucket grouping.

**Depends on, and mirrors by reference rather than redefines** (the two vocabularies below are
stated in this document itself: `tier` and `contract_ref`, both in §1):

- The Evidence Contract's two closed result vocabularies — the four-value Sufficiency
  (`SATISFIED | GAP | INSUFFICIENT | UNKNOWN`) and the four-value Verdict
  (`met | not_met | not_evaluable | out_of_scope`) — and its eight-value per-requirement bundle
  assertion status.
- The Witness/Countersign definitions' three-value assurance `grade` vocabulary, owned
  elsewhere and never redefined here.
- The Evidence Plan IR's dataset plan (§5.1) and dataset document (§6.2), which §7.3 names by
  digest.

A drift between any of the above and this document's mirrored copy is a defect in this document,
never a second legitimate spelling.

**Explicitly out of scope (never defined here):** a planner, a judging engine, or a viewer. This
document names what a conforming Result looks like on the wire — the same "wire shape, not the
decision layer that produces it" boundary the company copy of `evidence-plan-ir-v0.md` (Dependency
boundary) draws for plans. It also never names `score`/`scoring` or `reputation` (§9).

## 1. Result semantics — what a claim is

**Status: RULED (2026-09-22) — gate item (a). Quoted verbatim, normative:**

> A claim is one requirement of one contract version, evaluated once. Every claim carries two
> answers that are never merged: whether enough of the required evidence existed to judge it
> (`SATISFIED / GAP / INSUFFICIENT / UNKNOWN`), and, only when sufficiency is `SATISFIED`, the
> resulting judgment (`met / not met / not evaluable`). `not evaluable` is a judgment outcome
> defined by the contract; it is never used to represent missing or insufficient evidence.
>
> A result never states a number that cannot be traced to claims, and never states a claim that
> cannot be traced to evidence by digest.

The remainder of this section encodes the ruling above into this document's vocabulary and cites
where the companion schema enforces it.

A **claim** is the atomic unit of an Evidence Result: one requirement, of one Evidence Contract
version, judged exactly once, together with the evidence and proofs that judgment rests on. A
claim is not a capsule, not a bundle, and not itself evidence — it is the record of a single
adjudication: "requirement `req-X` of contract `ec:...@N`, evaluated against evidence
`{digest, ...}`, resolved to sufficiency `S` and verdict `V`."

A claim MUST cite exactly one requirement (`requirement_ref`) of exactly one contract version
(`contract_ref`, the compact `<contract_id>@<version>` reference, one string made of the
contract's id, `@` and its version; a claim never carries a bare, unversioned contract id as two
separate fields; the company copy of `evidence-plan-ir-v0.md` §2 uses the same convention for its
own `contract_ref`). Re-judging the same requirement — a re-run, an
appeal, a later evaluation period — produces a **new** claim, never an edited one: a claim is
immutable once emitted, the same non-negotiable this repository applies to a capsule or a
checkpoint.

Two independent, closed vocabularies compose on every claim, and neither may be inferred from the
other:

- **Sufficiency** (`sufficiency` — `SATISFIED | GAP | INSUFFICIENT | UNKNOWN`) — the Evidence
  Contract's contract result: was enough of the right evidence found, committed, and
  disclosed to make a determination on this requirement at all. Owned by the Evidence
  Contract; mirrored here, never redefined.
- **Verdict** (`verdict` — `met | not_met | not_evaluable | out_of_scope`) — the Evidence
  Contract's judged outcome, once sufficiency allows a determination at all. Owned by the Evidence
  Contract. `out_of_scope` exists only where the claim's requirement allows it (§4.2).

**The rule that binds them (the Evidence Contract's own rule, restated normatively here because a Result is exactly the
artifact this rule constrains):** `verdict` MUST be `not_evaluable` whenever `sufficiency` is
anything other than `SATISFIED`; `verdict` MUST be `met`, `not_met` or, where the requirement allows
it, `out_of_scope` only when `sufficiency` is `SATISFIED`. A claim asserting any of those three
against `GAP`, `INSUFFICIENT`, or `UNKNOWN` sufficiency is malformed, and so is a `SATISFIED` claim
asserting `not_evaluable`. The companion schema enforces this structurally (§4, `Claim`'s
`if`/`then`). `out_of_scope` is the 2026-10-21 ruling ("a fourth Result verdict where a pack
switches it on, shown with its own count, never folded into met"); the 2026-09-22 ruling quoted
above lists the three judgments that existed then, and its rule holds for all four.

**How the ruled text and this rule read together (agent-action-capsule#358).** This note is
non-normative. It changes neither the ruled text above nor the rule, and the 2026-09-22 ruling
stays the source of both. The ruling says `not evaluable` "is never used to represent missing or
insufficient evidence". Read with the rule, that means the verdict never stands in for a
sufficiency value. When evidence is missing or insufficient, the claim's `sufficiency` says so
(`GAP`, `INSUFFICIENT` or `UNKNOWN`): `sufficiency` gives the evidence state, and an optional §4.4
`reason` token adds the producer's observed cause. The verdict never carries the reason. The
verdict on that claim is `not_evaluable` because the ruling makes a judgment "only when sufficiency is
`SATISFIED`", so none was made. `not_evaluable` records that no judgment was made. The ruling calls
it "a judgment outcome defined by the contract" because the Evidence Contract's closed verdict
vocabulary defines it, and the contract's own rule (above) fixes when it applies. A reader that
explains a `not_evaluable` claim takes the reason from that claim's `sufficiency`, and from its
`reason` (§4.4) when present, and never from the verdict. No contract in this revision defines a
`not_evaluable` outcome reached with `SATISFIED` sufficiency, so the rule above refuses that pair.
Allowing it would change the ruled reading and the wire, and needs a new ruling.

**Which sufficiency a `not_evaluable` claim carries (2026-12-13 ruling, agent-action-capsule#756).**
The rule above allows any of `GAP`, `INSUFFICIENT` and `UNKNOWN` on a `not_evaluable` claim; the
producer writes the one its evaluation of the requirement reached. A requirement claim whose
evaluation found records the requirement needs, but whose rule or judge could not decide on them,
MUST carry `INSUFFICIENT`. A requirement claim whose evaluation established that no record the
requirement needs was found MUST carry `GAP`, the value `NOT_FOUND` projects to (§7.1's status
mapping; the interop profiles' §8 tables). `UNKNOWN` stays the
value for an evaluation that could not establish whether such records exist, such as a request that
ended in a recorded absence (§11, `pos-example-org-recorded-absence-result.json`). This paragraph
changes no value a mapping already fixes: `WITHHELD` and `NOT_COMMITTED` still project to `GAP`
(§2), a reconcile claim's sufficiency is still derived from its counts (§4.1), and a profile's own
status projection still decides the claims it produces. A verifier cannot tell these cases apart
from the document alone, so it does not check them.

Every claim also carries:

- `tier` (`recomputed | judged`) — how the claim's evidence was resolved and its verdict
  projected, with exactly these two values and this mapping: `recomputed` (mechanically, from the cited
  records) ⇔ *Verifiable*, `judged` ⇔ *Attested* on the assurance ladder (2026-09-22 ruling); the
  company copy of `evidence-plan-ir-v0.md` §4.2 uses the same two values for its plan nodes.
- `grade` (`self-attested | witnessed | countersigned`) — the assurance grade the claim's own
  bundle carries on the Witness/Countersign ladder, owned elsewhere,
  mirrored here, never redefined.
- `evidence[]` — the evidence this claim rests on, by digest only (§5). A claim never inlines
  evidence bytes; a reader who wants the bytes resolves the digest against the evidence's own
  disclosure record.
- `proofs[]` — the inclusion-proof/receipt refs that make the claim's evidence and grade
  checkable, by digest only, never inline bytes (§5).

A claim never re-derives, and never self-declares, its own sufficiency — **"the evidence record
never self-declares that it satisfies a requirement; the Evidence Contract defines sufficiency."**
A claim's `sufficiency`/`verdict` pair is the Evidence Contract's projection
over that claim's cited evidence, never a property the evidence asserts about itself.

**Traceability (the ruling's second paragraph, encoded).** "A claim that cannot be traced to
evidence by digest" is structurally impossible here: `evidence[]` is REQUIRED on every claim
(§4), by digest only, and holds at least one entry. "A number that cannot be traced to claims" is
§3's concern — every count in `aggregate.coverage` and every entry in `aggregate.buckets` resolves
to real claim objects in this same Result, never a number computed and reported without the claims
that back it.

## 2. Disclosure policy — `disclosure` · `analysis` · `story`

**Status: RULED (2026-09-22) — gate item (b). Quoted verbatim, normative:**

> Disclosure: a result carries evidence digests and the disclosure record's own status, never
> evidence payload bytes. Withheld, not committed, unavailable, or otherwise missing evidence
> remains explicit in the result; story and analysis may explain the gap but may not repair it.

The remainder of this section encodes the ruling above into this document's vocabulary and cites
where the companion schema enforces it.

A Result is sponsor-facing: it is read by a party who is not the counterparty holding the
underlying evidence, and it MUST NOT become a side channel for evidence the disclosure layer has
decided not to share. Every claim therefore carries exactly one **presentation carrier** —
`disclosure`, `analysis`, or `story` — naming what the claim shows a reader, and the carrier's own
`status` field (the Evidence Contract's eight-value per-requirement bundle assertion status,
mirrored here by reference) states why that carrier, and not a stronger one, was used.

**The gate (encodes "withheld... evidence remains explicit... story and analysis may explain the
gap but may not repair it").** A claim's presentation carrier is `disclosure` only if its `status`
is anything other than `WITHHELD` or `NOT_COMMITTED`. When `status` IS `WITHHELD` or
`NOT_COMMITTED`, the carrier MUST be `analysis` or `story` — `disclosure` is not a legal choice,
structurally (§6, `DisclosureCarrier`'s restricted `status` enum): the ruling's "may explain the
gap but may not repair it" is exactly the difference between `analysis`/`story` (characterization
or narrative) and `disclosure` (the evidence itself, by digest) — `analysis`/`story` can never
substitute for `disclosure` once the gap is closed. `WITHHELD` and `NOT_COMMITTED` are singled out
(rather than every non-`SATISFIED` status) because both mean the underlying evidence *exists* — a
counterparty holds it, or declined to commit it — as distinct from e.g. `NOT_FOUND`, where there
is nothing to withhold in the first place; the Sufficiency projection collapses both into `GAP`, but the
disclosure policy needs exactly the distinction that projection discards. Every carrier's required
`status` field is what makes "remains explicit in the result" checkable — a claim can never omit
naming why the stronger carrier was not used.

The three carriers, in descending order of what they show:

- **`disclosure`** — the claim's evidence, by digest, plus the status that licensed showing it.
  This is the strongest carrier and it still never inlines payload bytes: `disclosure.evidence[]`
  is a list of `{digest_alg, digest}` refs, identical in shape to the claim's own `evidence[]`
  field. A reader who wants the bytes resolves the digest against the evidence's disclosure
  record directly — the Result is never that record.
- **`analysis`** — a derived characterization of evidence that is withheld or not committed: what
  the adjudicator can say about the evidence without repeating it. `analysis.summary` is free
  text, but it MUST NOT quote or closely paraphrase the underlying payload — it characterizes
  ("the counterparty's response addressed three of the four cited items"), it does not disclose.
- **`story`** — a narrative-only account, the weakest carrier, for claims where not even a
  derived characterization exists to share (e.g. a `recorded_absence` — nothing was ever produced
  to analyze). `story.narrative` describes what happened at the process level (a request was
  made, on this date, and no artifact resulted), never a claim about the withheld content itself.
  A claim about a `recorded_absence` cites the absence record itself (`spec/interop-profile-v3.md`
  §6.4) by digest in its `evidence[]`: the absence is a record, so it is evidence.

**A Result never re-discloses payload bytes.** This holds for all three carriers, not only
`analysis`/`story` — `disclosure` carries digests, never the bytes those digests address. The
distinction between the three carriers is never about how much of the payload is shown (none of
them show payload); it is about how much can be said about evidence a reader cannot see.

## 3. What the sponsor sees first

**Status: RULED (2026-09-22) — gate item (c). Quoted verbatim, normative:**

> What the sponsor sees first is coverage: requirements evaluated, excluded as not applicable, and
> unresolved. Then the claim buckets. Never put a single score, grade, or percentage above the
> fold. Assurance stays attached to each claim: evaluation tier (`recomputed / judged`) and
> evidence grade (`self-attested / witnessed / countersigned`), because the sponsor's question is
> always: who says so, and could I independently check it?

The remainder of this section encodes the ruling above into this document's vocabulary and cites
where the companion schema enforces it.

A Result's top-level `aggregate` is what a sponsor-facing reader sees before any individual claim:
a **coverage statement**, then the **buckets** — never a single number, score, grade, or
percentage above the fold.

**Coverage (mandatory) — "requirements evaluated, excluded as not applicable, and unresolved."**
`aggregate.coverage` states the evaluated population precisely. Its unit is the **evaluation**: one
requirement of one contract version evaluated once, which is exactly a claim (§1). A requirement
evaluated on several subjects, or re-judged, is several evaluations, so the counts below can exceed
the number of distinct requirements. `evaluated_population` counts the evaluations in the population
(the Result's in-force claims, §4.3); `excluded_not_applicable` counts the evaluations excluded as
`NOT_APPLICABLE`, which have no claim (outside the evaluated population by construction, not a gap;
`NOT_APPLICABLE` is an `EvidenceStatus` value, §2, not one of §1's four `Sufficiency` values); and
`unknown_count` counts the in-force evaluations whose `sufficiency` resolved `UNKNOWN`. A claim not
yet in force is in neither; `not_yet_in_force` counts it (§4.3). A reader shows these as
evaluations, beside the number of distinct requirements (`contract_ref`, `requirement_ref`) the
claims cite, for example "24 evaluations of 4 requirements", and names `unknown_count` "evaluations
with an unknown result", never "unresolved requirements": a requirement can have one `UNKNOWN`
evaluation and one resolved one. An aggregate without a coverage statement is not a summary, it is a
claim with the denominator hidden, and the companion schema refuses to validate one (§7).

**Which requirements the run covered — `requirements_covered`.** Added 2026-10-25 under the
2026-10-24 decision recorded on agent-action-capsule#355. `aggregate.coverage.requirements_covered`
is OPTIONAL. When present, it lists every requirement the run evaluated or excluded as
`NOT_APPLICABLE`, each as the (`contract_ref`, `requirement_ref`) pair a claim carries, each pair
once. A requirement of a cited contract that is not in the list was **not run**: it has no claim and
no exclusion, it is in no count and no bucket, and a reader that knows of it (from the contract, for
example) shows it as not run, never as met, passing, not applicable or a gap. When the member is
absent, the Result does not say which requirements the run covered, and a reader takes every
requirement of every contract the claims cite as covered, which is how a Result written before this
member existed reads. A Result that carries the member:

- MUST NOT list a pair twice (schema).
- MUST list every claim's (`contract_ref`, `requirement_ref`), a later claim's included (checker).
- MUST NOT list more requirements that no claim cites than `excluded_not_applicable`: each of them
  was excluded at least once, or it was not covered (checker).

`excluded_not_applicable` is a count, not a list, so the checker cannot tell which requirement an
exclusion belongs to, only that there are enough of them. A requirement with claims can also have
exclusions, for example on other subjects.

**A missing evaluation is not an exclusion.** Inside a covered requirement, a reader may expect an
evaluation the Result has no claim for (a requirement evaluated on some subjects and not on others,
for example). It MUST NOT read such missing evaluations as not applicable unless
`excluded_not_applicable` can account for all of them: they number at most that count less one
exclusion for each listed requirement no claim cites that the reader does not already count among
them. Because the count names no requirement, the reader MUST NOT split them: either every one reads
as not applicable, or every one reads as a gap, which is unjudged, never met, never passing and
never not applicable.

**No count rolls a requirement up to one verdict.** Coverage counts evaluations and the buckets list
claims. Nothing in the aggregate states a verdict per requirement, so a requirement with both a `met`
and a `not_met` claim is never counted as met; a reader shows each verdict's count.

**Buckets, never a single number.** Beneath coverage, `aggregate.buckets` groups every in-force
claim by its `verdict` — `met`, `not_met`, `not_evaluable`, and `out_of_scope` where the contract
switches it on (§4.2) — never rolled up into one pass/fail figure or a percentage. A claim not yet
in force is in no bucket (§4.3). A single number hides which requirements were actually judged
versus which were skipped for lack of evidence; the buckets keep that distinction visible at
the point a sponsor first looks at the Result. `not_evaluable` is not a failure and not a success
— it is its own bucket, exactly as large as `sufficiency != SATISFIED` makes it (§1), and each
entry's reason is that claim's `sufficiency`, with its optional `reason` (§4.4), never the verdict
(§1, the note on #358). A Result that folds it into either of the other two has silently
converted "we could not tell" into an answer. `out_of_scope` is likewise its own bucket: never in
`met`, and never in a pass figure.

**Assurance stays attached to each claim.** The ruling's closing sentence — "who says so, and could
I independently check it?" — is why `tier` and `grade` are per-claim fields (§1, §4), never
aggregate-level. Nothing above the fold summarizes assurance; a sponsor who wants to know how a
particular `met`/`not_met`/`not_evaluable` bucket entry was produced reads that claim's own `tier`
and `grade`, not a rollup.

## 4. Claim

```
claim:
  id: string                          # unique within the Result
  contract_ref: string                # <contract_id>@<version> — §1
  requirement_ref: string             # a requirement id within that contract
  tier: recomputed | judged           # §1, the two values stated there
  grade: self-attested | witnessed | countersigned   # §1, owned elsewhere
  sufficiency: SATISFIED | GAP | INSUFFICIENT | UNKNOWN   # §1, owned by the Evidence Contract
  verdict: met | not_met | not_evaluable | out_of_scope   # §1, owned by the Evidence Contract
  out_of_scope_allowed: true          # OPTIONAL — §4.2, copied from the contract
  applies_from: YYYY-MM-DD            # OPTIONAL — §4.3, copied from the contract
  reason: token                       # OPTIONAL — §4.4, the producer's statement, display-only
  subject_bundle: digest-ref          # OPTIONAL — §4.5, the Bundle that shows the subject, display-only
  evidence: [digest-ref, ...]         # §5 — by digest only; at least one (§1)
  proofs: [proof-ref, ...]            # §5 — by digest only
  presentation: disclosure-carrier | analysis-carrier | story-carrier   # §2, §6
  x-<name>: any                       # OPTIONAL, any number — §8a, ignored by every verifier
```

**Normative, not schema-enforced in v0:** claim `id` uniqueness within a Result, and every
`aggregate.buckets` entry actually naming a claim `id` that exists with the matching `verdict`,
are cross-element constraints over the `claims` array plain JSON Schema cannot express — the same
class of gap the company copy of `evidence-plan-ir-v0.md` §3.1 documents for node `id` uniqueness and DAG order. A
conforming verifier MUST check both in addition to schema validation.

### 4.1 Claim types — `reconcile`, `close` and `calibration`

**Status: normative.** `type: reconcile` was made normative first; `type: close` is normative under
the 2026-10-26 ruling (`type: close` becomes normative in this section, using the `close/v1`
body). Normative for v0: the `type` member and its absent-means-`requirement` default;
the `reconcile` body (`join_key`, `peer`, `period`, the six tallies, `state_of_record`) and its
sufficiency derivation; the `close` body, the Close it cites, `close_state`'s derivation and the
three further bindings; and every rule in the rendering paragraph. `type: calibration` is normative
from 2026-11-01, with the rules under "A calibration claim" below. `reconcile` and `close` were
staged against the 2026-09-25 ruling, quoted verbatim:

> close + reconcile as claim types in result v0, so they feed the same result. the constraint i
> care about more than the vocabulary: A_ONLY / B_ONLY must never render like CONFLICTING, and
> UNILATERAL never like AGREED. one side missing isn't a finding; both sides disagreeing is. …
> i want negative fixtures pinning it rather than leaving it to styling. and anything that meets a
> claim type it doesn't recognize should show 'unrecognized', never drop the row.

Every claim MAY carry `type` (`requirement | reconcile | close | calibration`); **absent means
`requirement`**, the shape above, so a Result that validated before this field existed validates
unchanged. A typed claim keeps every base field with its §1–§3 semantics — sufficiency, verdict,
tier, grade, and its place in coverage and buckets. A `reconcile` or `close` claim adds exactly one
type-specific body bound to `type`; a `calibration` claim adds none:

```
claim (type: reconcile) adds:
  reconcile:
    join_key: string                  # the field both books are joined on (reservation_id, exchange_id)
    peer: string                      # the peer book / book-profile id (side B; side A is this book)
    period: { start, end }            # the concrete half-open window, RFC 3339
    tallies:                          # all six REQUIRED, integers >= 0, counts never ratios;
      matched · a_only · b_only ·     #   keyed as schemas/judge/close-v1.json's ReconcileTallies
      conflicting · insufficient ·    #   keys them, so a close/v1 record maps to a claim
      unresolved                      #   without a table (the state NAMES stay uppercase)
    state_of_record: A | B | none     # declared by the contract, never inferred; never moves a tally

claim (type: close) adds:
  close:
    period: { start, end }
    close_state: UNILATERAL | AGREED | CONTESTED   # DERIVED from close_ref's inbound links; a verifier recomputes it
    close_ref: digest-ref             # REQUIRED: the Close this claim reports on, by digest; MUST be in evidence[]
    peer: string                      # the NAMED peer: the only book whose acknowledges/rebuts link
                                      #   counts (book_id == peer, != the Close's, different key);
                                      #   REQUIRED iff AGREED or CONTESTED; OPTIONAL when UNILATERAL
                                      #   (the peer this Close was reconciled against, unanswered)
    peer_close_ref: digest-ref        # the peer's acknowledging Close (AGREED) or rebutting record
                                      #   (CONTESTED), by digest; OPTIONAL when UNILATERAL (the
                                      #   peer's Close reconciled with, which does not link back)
```

**The Close a close claim cites is a `close/v1` record (normative).** `close_ref` MUST name a record
of `record_type` `close` whose statement is a `close/v1` body (§4.6,
`schemas/judge/close-v1.json`), and the claim's `period` MUST equal that body's `period`. The body's
`head` and `counts_by_kind` describe the range of its store's records the Close covers, not the
period: `head` is the last record of that range and `counts_by_kind` counts the records in it, which
can begin before `period.start` (§4.6). A verifier in this revision reads only the
cited Close's header (`book_id` and the links to it) for the walk below; it neither validates the
Close's body nor compares periods. A relying party that needs either validates the cited record's
statement against `close-v1.json` and compares the claim's `period` with the statement's `period`
itself. Every Close record in the §11 close fixtures carries a `close/v1` body, and the fixture
checker checks both.

**`close_state` is the Evidence Layer's three-state Close status** (`draft-mih-agent-evidence-layer-00`,
"Reconcile and Close"), the same three values `schemas/judge/close-v1.json`'s `reconcile.status` carries:
`AGREED` — this Close is **acknowledged by the named peer's book under a different key**: a record whose
`book_id` is the claim's `peer` (and not the Close's own), signed under a key other than the Close's, carries
an `acknowledges` link to it — not "acknowledged by an independent party", until the contract pins the peer's
key; `CONTESTED` — such a counterparty record carries a `rebuts` link to
this Close; `UNILATERAL` — neither, "no corresponding `acknowledges` link exists yet." That document rules that Close status "is read from the links other records make to it, not
from a field the Close itself sets." A claim's `close_state` is therefore the state the Result builder
*read* from the Close record's inbound links at build time — a reporting convenience, exactly as
`close-v1.json` labels its own `status` — never a state the Close asserts about itself; a verifier
re-reads the links and never trusts the field. `AGREED` and `CONTESTED` both exist only because a peer
record links to the Close, so both MUST cite that record (`peer` + `peer_close_ref`). On `UNILATERAL`
both are OPTIONAL, never forbidden: a party MAY name the peer it closed unilaterally against, and MAY cite
the peer's Close it reconciled with, which does not (yet) link back. This follows `close-v1.json`, whose
reconciling Close carries its link to the peer's Close unconditionally — an Evidence Layer `cites` link in
the `x-evidence-links` extension (§4.6), present under every `status`
including `UNILATERAL` — and the Evidence Layer draft, which defines `UNILATERAL` only as "no
corresponding `acknowledges` link exists yet" — naming the peer is not agreeing with it. So a `close/v1`
`UNILATERAL` record maps to a claim without dropping its link to the peer's Close (that link's target is
what `peer_close_ref` cites on a `UNILATERAL` row). That link is an Evidence Layer link, never a Capsule
`citation_purpose`: `close-v1.json` earlier carried it as `reconcile.peer_close` with the unregistered
purpose `reconciles_with`, moved off the citation axis on 2026-10-04. The earlier staging that forbade
both on `UNILATERAL` was stricter than the draft, not required by it, and pinned an open question with a
MUST-reject — it no longer does: v0 neither requires nor forbids naming the peer on a unilateral
row. What keeps a unilateral row from *reading* as agreement is the rendering rule below, not the
schema.

**`close_state` is derivable, never asserted (normative; otherwise a contested close relabelled
'agreed' would validate).** A close claim MUST cite the Close it reports
on, by digest (`close_ref`). `close_state` MUST equal the state read from that Close's inbound links in the
bundle the Result is verified against, and it is read only from records in the **counterparty's book**
— the book the claim names as `peer` (binding (1) below) — never from any record in the bundle: a
counterparty record carrying a `rebuts` link to the Close ⇒ `CONTESTED`; otherwise a counterparty record
carrying an `acknowledges` link ⇒ `AGREED`; neither ⇒ `UNILATERAL`. A
verifier MUST recompute the state from the bundle's records and MUST fail the claim when the asserted
`close_state` differs — a producer's `AGREED` over a Close a peer has rebutted is a malformed claim, not a
reporting choice. When the state is `AGREED` or `CONTESTED`, `peer_close_ref` MUST be the digest of a
record that carries that link, and the verifier checks that too. The ranking is one-directional in v0: a
standing `rebuts` keeps a Close out of `AGREED` whatever else links to it; whether a later counterparty
record can withdraw an earlier `rebuts` is not defined by this revision, as the Evidence Layer draft
leaves it. The schema alone cannot see across records —
`neg-close-agreed-relabelled-contested.json` (§11) is schema-valid and is rejected by the
checker's link walk over the fixture's `.records.json`; a renderer that cannot see the cited records
MUST mark the state it shows as producer-asserted, never bare.

**Three further bindings (normative).**
*(1) A link counts only from the counterparty — and the counterparty is the named peer's book under a
different key.* Neither a different `book_id` nor a different signer alone is enough: a producer can mint
a second book or a second key equally easily. An `acknowledges` or `rebuts` link makes a state only when
the linking record satisfies **all three** of: **(a)** its `book_id` — the store identity the evidence-book
record header carries, the shape a bundle discloses and every `.records.json` here uses — is present and
differs from the cited Close's `book_id`; **(b)** its `book_id` equals the claim's named `peer`; **(c)** it
is signed under a different key than the Close. (The Evidence Layer draft's own header names no store
field; its `principal_ref` is opaque and host-defined, and the draft states the Close rule at store level —
"a record from the counterparty" — so `book_id` is the field a verifier keys on for (a) and (b).) The
record header carries no signer, so (a) and (b) are enforced by the schema checker's link walk and (c) is
not checked by the schema or its checker. **A Close with no `book_id` accepts no linker**
(`UNILATERAL` at best). A link from a record in the Close's own book, from a record with no `book_id`, or
from a third book that is not the named peer is ignored by the walk: a producer cannot agree with itself,
a third book is not the peer, and `peer_close_ref` MUST cite a counterparty record. Until the contract
pins the peer's key, `AGREED` therefore means "acknowledged by the named peer's book under a different
key", not "acknowledged by an independent party": **until the contract pins the peer's key, a second book
named as the peer and signed under a second key still passes this check.** `neg-close-agreed-self-acknowledged` (§11) asserts
`AGREED` over an acknowledgement from book `example-org`, the Close's own; `neg-close-agreed-third-book` over one
from `example-org-audit`, a third book that is not the named peer `example-org-sor`; `neg-close-agreed-bookless-close` over
the named peer's acknowledgement of a Close that names no book — each is schema-valid and the walk reads
it `UNILATERAL`. *(2) A `CONTESTED` Close never counts as met.* While a counterparty's `rebuts`
link stands, the clause the claim reports on is at best `not_met` (sufficiency `SATISFIED` — the Close and
the rebuttal are both in evidence, nothing is missing) or `not_evaluable` (a sufficiency gap); `verdict:
met` under `close_state: CONTESTED` fails validation (schema-enforced, `Claim`'s third `allOf` rule;
`neg-close-contested-verdict-met`), and a verifier applies the same rule to the *recomputed* state, so
relabelling the state away does not rescue `met`. The `CONTESTED` positive carries `not_met` and sits in
the `not_met` bucket. *(3) `close_ref` and `peer_close_ref` resolve inside `evidence[]`.* Each digest MUST
also appear among the claim's `evidence[]` digests — a claim reports only on a Close, and cites only a
state-making record, that it puts in evidence (documented, checker-enforced: JSON Schema cannot compare
sibling values; `neg-close-ref-not-in-evidence`, `neg-close-peer-ref-not-in-evidence`).

**Sufficiency on a reconcile claim is derived from the two non-finding counts only** (documented,
not schema-enforced in v0): `INSUFFICIENT > 0` ⇒ `GAP`; else `UNRESOLVED > 0` ⇒ `UNKNOWN`; else
`SATISFIED`. `MATCHED / A_ONLY / B_ONLY / CONFLICTING` never move sufficiency; they are what the
contract clause's verdict is judged over, and that verdict is never a ratio of them. A conforming
verifier MUST recompute a reconcile claim's sufficiency from its tallies and MUST fail the claim when
the asserted value differs.

**A calibration claim (normative).** A claim of `type: calibration` reports one judge's calibration
as one `calibration-summary/v1` record states it (§4.6), with the `human-rating/v1` records
(`schemas/judge/human-rating-v1.json`) behind it. It adds no member:

```
claim (type: calibration) adds no body; its evidence[] cites:
  exactly one calibration-summary/v1 record
  zero or more human-rating/v1 records
  nothing else
```

- `contract_ref` and `requirement_ref` name the contract requirement the calibration reports on.
  `tier`, `grade`, `sufficiency` and `verdict` are that requirement's, with their §1 meaning, and
  the claim counts in coverage and buckets like any claim (§3). Whether a stated agreement meets the
  requirement is the Evidence Contract's rule. This document defines no threshold, and a verdict is
  never a ratio of the summary's counts.
- It carries no `period` and no `reconcile` or `close` body; the schema's type-to-body binding
  refuses either body. The time a calibration covers is its summary's: a producer emits one claim
  per summary, and a reader orders the claims by the cited summary's `computed_at`.
- Its `verdict` is never `out_of_scope` (§4.2, schema-enforced).
- **Its evidence (checker-enforced, since JSON Schema cannot see the cited records).** The judge
  record a cited digest names is the record itself when the bundle carries the judge record
  directly, and otherwise the payload the record discloses: a Capsule's disclosed `agent_input`, or,
  for an evidence-book record of a published Capsule, the carried Capsule's disclosed `agent_input`.
  Every cited judge record MUST have `record_version` `calibration-summary/v1` or
  `human-rating/v1`, and exactly one distinct cited digest MUST name a `calibration-summary/v1`. A
  digest cited twice is one citation. A verifier fails the claim when a cited digest names no record
  in the bundle the Result is verified against, when a disclosed judge record is of another kind, or
  when the disclosed judge records include no summary or more than one. A cited record whose
  payload is withheld has no kind a verifier can read and is checked only for its presence: a
  withheld rating leaves the claim valid, and the one summary must be disclosed. In this revision a
  verifier reads only `record_version`. A relying party that needs a judge record's shape validates
  it against `schemas/judge/calibration-summary-v1.json` or `schemas/judge/human-rating-v1.json`
  itself. The reference checkers are given the judge records directly, each keyed by the digest of
  its JCS form (§11).

Which judged claim a cited rating binds to, and whether the cited ratings recompute the summary's
stated agreement, are questions for a reader, not validity rules: a claim whose ratings rate a case
no claim of the Result cites is still valid.

**The rendering constraints the ruling names are a renderer's obligation, pinned by negative
fixtures in `capsule-viewer`, never by styling:** `A_ONLY` / `B_ONLY` are "one side missing" and
MUST NOT render in the class or wording of `CONFLICTING` ("both sides disagree"); a `UNILATERAL`
close MUST NOT render any affordance of `AGREED`, whether or not it names or cites its peer; a
`CONTESTED` close renders as its own state
("contested — peer rebuts"), never with the agreed mark and never in `UNILATERAL`'s wording; a claim
whose `type` a renderer does not
recognize renders as an `unrecognized` row carrying the raw type and `contract_ref`, never
dropped. `ClaimType` is a closed enum here, so an unknown type fails *validation*; the
"unrecognized" behaviour is for a renderer that meets a document produced under a later schema.

Fixtures: §11.

### 4.2 `out_of_scope` — the fourth verdict

**Status: RULED (2026-10-21, 2026-10-22).** `out_of_scope`
is a judged outcome: the requirement was evaluated against sufficient evidence, and the situation it
asks about did not arise in the evaluated subject. It is a claim with evidence, tier and grade like
any other. It is not three nearby things:

| Term | What it is |
|---|---|
| verdict `out_of_scope` | a claim's judged outcome: evaluated, the situation did not arise |
| `coverage.excluded_not_applicable` | an evaluation excluded as `NOT_APPLICABLE`, which has no claim (§3) |
| an `x-` member a producer names `out_of_scope` | the producer's own record, never read by a verifier (§8a) |

A `not_applicable` token is still refused in any verdict field (§9).

**Where a contract switches it on.** The Evidence Contract's native requirements carry an optional
switch, `out_of_scope_allowed: true`; a pack that offers `out_of_scope` compiles to that switch on
each requirement it offers it for, and to no switch on a requirement marked never out of scope. A
claim copies the switch as its own `out_of_scope_allowed: true` (absent means not allowed; there is
no `false`). The same name on a requirement shape other than a native one grants nothing. Any
producer that emits a claim for a requirement, typed or not, copies the switch by this rule. These
hold:

- A claim whose `verdict` is `out_of_scope` MUST carry `out_of_scope_allowed`, MUST be a requirement
  claim (`type` absent or `requirement`; never `reconcile`, `close` or `calibration`), and its carrier `status` MUST
  NOT be `NOT_APPLICABLE` (schema).
- `aggregate.buckets.out_of_scope` is REQUIRED when any claim carries `out_of_scope_allowed`, and
  MUST be absent otherwise (schema). A Result whose contract does not switch it on carries the
  buckets it did before this section existed: `met`, `not_met` and `not_evaluable`.
- Every claim of one requirement (`contract_ref`, `requirement_ref`) carries the same value
  (checker).
- An in-force `out_of_scope` claim counts in `evaluated_population`, sits in `buckets.out_of_scope`
  only, and is never in `met`. A later one follows §4.3.

**What the Result alone cannot check.** The flag is the producer's copy. A producer that sets it on a
requirement whose contract does not grant it passes every rule above. A conforming evaluator copies
the contract's switch (`spec/interop-profile-v3.md` §8.3); checking another party's Result against
its contract is not defined by this revision. A relying party that needs the copy to hold
re-evaluates the contract.

### 4.3 Applicability — `applies_from` and `applicability_as_of`

**Status: RULED (2026-10-22).** A claim MAY carry `applies_from`, the date (`YYYY-MM-DD`) its
requirement applies from, copied from the Evidence Contract requirement's `clause.effective_from`.
Absent means in force. Presence follows the requirement, not its profile: a native outcome with a
dated `clause` is dated too. Any producer that emits a claim for a dated requirement, typed or not,
copies the date.

**The as-of date — `applicability_as_of`.** Added under the 2026-10-25 ruling on
agent-action-capsule#369. The Result document MAY carry `applicability_as_of`, a calendar date
(`YYYY-MM-DD`): the date "in force" is judged against. A producer that evaluates past activity sets
it to the date of that activity, so a requirement that took effect after the activity is not
counted as in force for it. The **as-of date** is `applicability_as_of` when present, and otherwise
the UTC calendar date of the Result's `generated_at`. A Result without the member reads exactly as
it did before the member existed. When present, `applicability_as_of` MUST be a calendar date from
year 0001 on, and MUST NOT be after the UTC calendar date of `generated_at`: a Result cannot judge
applicability as of a date after it was generated (checker).

A claim is **later** when `applies_from` is after the as-of date; on that date or before it, the
claim is in force. The status is derived, never carried. When any claim carries `applies_from`, or
the document carries `applicability_as_of`, `generated_at` MUST be an RFC 3339 `date-time`
(section 5.6) with an offset (`Z` or `+hh:mm`/`-hh:mm`; `T` and `Z` in either case), naming a real
date and time whose UTC date falls in years 0001 to 9999: no leap second, hour at most 23,
offset hours at most 23, ASCII digits only. Every `applies_from` MUST
be a calendar date from year 0001 on. The checker and the TypeScript reader apply this one grammar;
the schema's `pattern` checks only the shape.

- A later claim keeps its own sufficiency and verdict, as readiness. It is in no verdict bucket (so
  never in `met` or `out_of_scope`), and it is in neither `evaluated_population` nor
  `unknown_count`. Applicability decides first: a later `out_of_scope` claim is later.
- Every in-force claim is in exactly one verdict bucket (§4's cross-element rule).
- `coverage.not_yet_in_force` counts the later claims (§3's unit). It is REQUIRED when any claim is
  later and absent otherwise (checker: the schema cannot compare dates).
- Every claim of one requirement carries the same `applies_from` (checker).

A reader that shows the split prints the as-of date whenever any claim carries `applies_from`,
including when every dated requirement is already in force, so a reader of an evaluation of past
activity sees what "in force" is relative to. When the document carries `applicability_as_of`, a
reader shows both dates, each labeled: the as-of date and the UTC date of `generated_at`. It shows
them whether or not any claim is dated, and never shows one in place of the other. The date and the
switch are copied facts (§4.2's last paragraph applies to both): a reader labels them as copied from
the contract, never as verified. `applicability_as_of` is the producer's statement of which date it
judged against. The Result alone cannot check it against the activity evaluated, so a reader labels
it as stated by the producer, never as verified.

### 4.4 Reason — `reason`

**Status: normative.** A requirement claim (`type` absent or `requirement`) MAY carry `reason`: one
token naming why the claim is unavailable or why its grade stopped short of `countersigned`. It is
the producer's statement of a check the producer ran, not something a verifier or renderer
re-checks. A claim carries at most one.

```
claim:
  reason: token                       # OPTIONAL — ^[a-z][a-z0-9_]{0,63}$
```

**Where it may appear (schema).** Only on a requirement claim, and only when either:

- its `sufficiency` is not `SATISFIED` (so its verdict is `not_evaluable`, §1), or
- its `verdict` is `met` or `not_met` and its `grade` is not `countersigned`.

A `reason` on any other claim fails validation: a `met` or `not_met` claim graded `countersigned`, an
`out_of_scope` claim, or a `reconcile`, `close` or `calibration` claim. A `not_met` verdict is
itself the finding, so on a `met` or `not_met` claim `reason` explains only the grade. The two
conditions never overlap: a claim that is not evaluable carries the reason for its sufficiency,
never one for its grade.

**Registered tokens.** The table is the registry. Each token has one meaning for every producer,
stated as what the check observed, never as a judgement of a party. A registered token MUST appear
only on the claims its row names; on any other claim it fails validation (schema). New tokens are
added by revising this table.

| Token | Kind | Only on | Meaning |
|---|---|---|---|
| `capsule_signature_did_not_verify` | finding | `sufficiency` not `SATISFIED` | A record the claim needed has a signature that did not verify, so the record was not used. |
| `capsule_signer_not_trusted` | setting | `sufficiency` not `SATISFIED` | A record the claim needed is signed by a key outside the keys the producer trusted for this evaluation, so the record was not used. |
| `counterparty_leg_signature_did_not_verify` | finding | `verdict` `met` or `not_met`, `grade` not `countersigned` | The counterparty's leg was found, and its signature did not verify, so it does not raise the grade. |
| `counterparty_leg_signer_not_trusted` | setting | `verdict` `met` or `not_met`, `grade` not `countersigned` | The counterparty's leg was found, signed by a key outside the keys the producer trusted for this evaluation, so it does not raise the grade. |

A `finding` names a check that failed; a `setting` names the trust configuration the producer
evaluated with, and is not by itself a sign of tampering. It says nothing about the keys a later
reader of the Result trusts: a reader who trusts that key re-evaluates to learn what it changes.

**Producers.** A producer MUST write only tokens registered in the revision it writes under, and
MUST NOT write `reason` on a `met` or `not_met` claim unless the reason is why the claim's grade is
not higher. A code a producer needs that the table does not list stays in its own `x-` member (§8a)
until a revision registers it.

**Unregistered tokens.** A token that matches the grammar and is not in this table (written under a
later revision) is valid, for forward compatibility only. It has no meaning this document defines.
A verifier MUST NOT reject a document because of it, and MAY report it as not recognised.

**Display-only.** `reason` is outside every rule that decides anything:

- A verifier MUST NOT read `reason` to derive or adjust any claim's `sufficiency`, `verdict`,
  `tier`, `grade` or support, a close claim's state (§4.1), or the aggregate's coverage or buckets
  (§7). With `reason` removed from every claim, a document's validity and every derived result are
  unchanged, provided the document was valid with it.
- `reason` names the outcome of a check on records the claim cites, never their content. It is not
  evidence, not a presentation carrier, and changes neither the carrier nor its `status`: §2 still
  governs what the claim shows.
- A renderer that shows `reason` labels it as the producer's statement, never as something the
  renderer checked. It SHOULD show a `finding` as a warning and a `setting` neutrally, and MUST show an
  unregistered token as its raw value, neutrally, never as a finding, and never hide the claim
  because of it. A later claim's reason (§4.3) shows under the claim's readiness label.

**Relation to `x-` members.** This is the defined equivalent §8a anticipates for reason members a
producer wrote under an `x-` name. Those members stay valid and are still ignored (§8a). Because a
claim is closed (§8a), a validator that predates this section rejects a claim carrying `reason`; a
producer keeps its `x-` member until its readers' validators include this section, and MAY write
both meanwhile.

### 4.5 Subject bundle — `subject_bundle`

**Status: normative.** A claim MAY carry `subject_bundle`: the producer's statement that one exact
Evidence Bundle (`draft-mih-zhang-agent-disclosure-bundle`) shows the claim's subject. It lets a
reader that is handed a Bundle beside the Result confirm that the Bundle is the one the producer
named for this claim. A claim carries at most one.

```
claim:
  subject_bundle: digest-ref          # OPTIONAL — §5 shape; digest is the Bundle's bundle digest
```

**Value.** `subject_bundle.digest` is the Bundle's bundle digest as the Evidence Bundle draft
defines it ("Bundle Digest", the same since -02: SHA-256 of the UTF-8 JCS serialization of the Bundle with `countersignatures`
omitted), as 64 lowercase hexadecimal characters, and `digest_alg` is `SHA-256`. The same digest
names a member Bundle in that draft's `composed/v1`. Whitespace, member order and an added
countersignature do not change it; any other change to the Bundle does.

**One exact Bundle.** The member names a Bundle, not a stable identity of the claim's subject. A
Bundle cut again from the same log (for example after a later settlement, with a newer checkpoint
or another report) is a different Bundle with a different digest.

**Producers.** A producer writes `subject_bundle` only for a Bundle it holds when it signs or seals
the Result, and computes the digest over that Bundle before signing or sealing. It never rewrites a
Result already written because a later Bundle was cut. Claims of one Result that share a subject
carry the same value. Whether a Bundle is carried to a given reader is decided by whoever builds
that reader's view under the holder's disclosure policy, not by this member, so a Result MAY name a
Bundle that some views do not carry. The digest carries none of the Bundle's content, but it does
say that such a Bundle exists, and anyone who holds that Bundle (including as a `composed/v1`
member) can link it to this claim. A holder deciding what to share treats naming a Bundle as
linking it.

**Readers.** A reader that shows Bundles beside a Result's claims computes the bundle digest of a
Bundle carried for a claim and compares it with `subject_bundle.digest`. It distinguishes these
cases, and words none of them as a load error:

| Case | What the reader does |
|---|---|
| Equal | MAY show the Bundle as the one the producer named for this claim, and then MUST show the Bundle's own verification result as the Evidence Bundle draft states it, whether it passed, is incomplete (a producer-selected Bundle that does not show its log whole) or failed. A match is not a pass. |
| Different | MUST NOT show the Bundle as this claim's. Says it is a different Bundle from the one this Result names for this claim, never that the Bundle failed to verify or was altered. |
| Named, and no Bundle is carried with this view | Says the Bundle this Result names is not carried with this view. Not a fault. |
| Named, and the view says the Bundle is held back by the holder's disclosure policy | Says it is held back. Only the view can say this; the Result is sealed once and does not. |
| Absent | The member binds nothing; the reader MUST NOT show any Bundle as matched by it. |

**Display-only.** `subject_bundle` is outside every rule that decides anything:

- A verifier MUST NOT read it to derive or adjust any claim's `sufficiency`, `verdict`, `tier`,
  `grade` or support, a close claim's state (§4.1), or the aggregate's coverage or buckets (§7). With
  `subject_bundle` removed from every claim, a document's validity and every derived result are
  unchanged, provided the document was valid with it. A verifier needs no Bundle to check a
  Result, and MUST NOT reject one because the named Bundle is not supplied.
- It is not evidence and not a proof. It adds nothing to `evidence`, `proofs` or the presentation
  carrier, and the Bundle's records are not the claim's evidence. `proofs[].kind: receipt` (§5)
  names a witness's confirmation over a committed structure and feeds support; a Bundle that shows
  the subject is neither, so it is not carried there.

**Relation to `x-` members.** A generic reader gives no meaning to a producer's `x-` member (§8a),
so a binding a producer wrote under an `x-` name binds nothing; this member is the defined one.
Because a claim is closed (§8a), a validator that predates this section rejects a claim carrying
`subject_bundle`; a producer writes it only once its readers' validators include this section.

Example: an evaluator judges a node's paid exchanges from the node's own records, so each
exchange's claims cite those records, while the exchange's receipt is a separate Bundle carrying
only that exchange's own records. The evaluator fetches each exchange's receipt before it seals the
Result and writes the receipt's bundle digest as `subject_bundle` on that exchange's claims; a
report page that carries the receipt beside the Result compares digests before it shows the receipt
on that exchange's line.

### 4.6 Records a claim cites: `close/v1`, `calibration-summary/v1` and `x-evidence-links`

A claim reads these three record parts. This document defines them; another document that uses them
cites this section.

**`x-evidence-links`.** A link from one evidence record to another, in the sense of the Evidence
Layer's "Typed Links" (`draft-mih-agent-evidence-layer-01`; `REGISTRY.md` §18), is not a Capsule
citation and never takes a `citation_purpose`. Until a published spec registers a carriage, a record
that carries Evidence Layer links outside the draft's record header does so in the extension member
`x-evidence-links`:

```
x-evidence-links:            # OPTIONAL unless a record shape below requires it
  - type: <a link type of REGISTRY.md §18>
    target: <64-hex>         # the target record's digest
```

Each entry has exactly the draft's `{type, target}` shape and its semantics: a link is part of the
committed record and never mutates its target, and an entry with any other `type` is malformed. When a
published spec defines a carriage, this member is renamed to it by a new record version, and the
`x-evidence-links` form stays readable for records already committed.

**`close/v1`** (`schemas/judge/close-v1.json`), `epistemic_type: producer_claim`: a store's own
statement about its own history, and the schema encoding of the Evidence Layer's reconcile model
("Reconcile and Close").

```
close:
  record_version: "close/v1"
  record_id: string
  epistemic_type: "producer_claim"
  closed_at: date-time
  period: { start: date-time, end: date-time }
  counts_by_kind: { <record_type>: integer, ... }   # over the range the Close covers
  head: digest-ref                                  # the last record of that range
  reconcile?:
    tallies: { matched, a_only, b_only, conflicting, insufficient, unresolved: integer }
    status: AGREED | UNILATERAL | CONTESTED
  x-evidence-links?: [ { type, target }, ... ]   # REQUIRED if reconcile present, with
                                                 #   exactly one `cites` link: target = the
                                                 #   peer's Close for the same period
```

`head` and `counts_by_kind` describe the range the Close covers, not the period and not the store. The
range is a contiguous run of its own store's records, in the store's append order, ending at the record
`head` names; `counts_by_kind` counts every record in it by `record_type`, and never the Close itself.
Its `closes` links name the records in that range it binds as reconciled, which can be all of them or
a subset.
The range can begin before `period.start`, and it need not end at the store's last record. When it is
empty, `head` is the digest of the record immediately before it; a store with no such record seals no
such Close. `period` is the period the Close is for, which is how Closes of the same period are matched
across stores. `reconcile.status` is a reporting convenience, never the source: §4.1 reads the state
from the links other records make to the Close. A two-party Close carries one `cites` link whose target
is the other side's Close for the same period.

**`calibration-summary/v1`** (`schemas/judge/calibration-summary-v1.json`), `epistemic_type:
derived_metric`: a value aggregated from other records, never a rate.

```
calibration-summary:
  record_version: "calibration-summary/v1"
  record_id: string
  epistemic_type: "derived_metric"
  computed_at: date-time
  judge_pin: citation                # citation_purpose: calibrates
  clauses:
    - clause_ref: string
      agreement: { k: integer, n: integer }
      drift: { k: integer, n: integer }
```

`agreement.k <= agreement.n` and `drift.k <= drift.n` are cross-field constraints JSON Schema cannot
express; a verifier that validates a `calibration-summary/v1` record MUST check both in addition to
schema validation. (§4.1's Result verifier reads only the record's `record_version`.)

## 5. Evidence and proofs

`evidence[]` and `proofs[]` are both by-digest-only arrays; neither ever inlines bytes.

```
digest-ref:
  digest_alg: "SHA-256"
  digest: <64-hex>

proof-ref:
  kind: inclusion_proof | receipt
  digest_alg: "SHA-256"
  digest: <64-hex>
```

`proof-ref.kind` is closed to the two proof shapes v0 needs: an inclusion proof (the claim's
evidence is a member of some committed structure) and a receipt (a witness's confirmation over
that structure). Both are named, never defined, here — their own shapes are owned by the
checkpoint/witness definitions this document depends on but does not redefine.

## 6. Presentation carriers

The schema encoding of §2's disclosure policy. Every claim's `presentation` is exactly one of:

```
disclosure-carrier:
  kind: "disclosure"
  status: SATISFIED | INSUFFICIENT | NOT_FOUND | CONTRADICTED | NOT_APPLICABLE | UNKNOWN
        # the eight-value EvidenceStatus (Dependency boundary, §2) MINUS WITHHELD and NOT_COMMITTED — §2's gate
  evidence: [digest-ref, ...]

analysis-carrier:
  kind: "analysis"
  status: <any of the eight EvidenceStatus values>
  summary: string                     # a derived characterization — never quotes the payload

story-carrier:
  kind: "story"
  status: <any of the eight EvidenceStatus values>
  narrative: string                   # process-level account — never a claim about withheld content
```

`disclosure-carrier.status` is the ONLY place this document restricts the eight-value
`EvidenceStatus` to a subset — `analysis-carrier` and `story-carrier` accept any status, since a
producer MAY choose either for evidence it is structurally allowed to disclose but chooses to
characterize or narrate instead; §2's gate is one-directional and this is deliberate.

## 7. Aggregate

```
aggregate:
  coverage:
    evaluated_population: integer     # evaluations in the population: the in-force claims (§3, §4.3)
    excluded_not_applicable: integer  # evaluations excluded as NOT_APPLICABLE, which have no claim — an EvidenceStatus value (§2), not §1's Sufficiency
    unknown_count: integer            # in-force evaluations whose sufficiency resolved UNKNOWN (§1, §3)
    not_yet_in_force: integer         # OPTIONAL — the later claims; present exactly when one is later (§4.3)
    requirements_covered:             # OPTIONAL — the requirements the run evaluated or excluded (§3)
      - contract_ref: string          #   <contract_id>@<version>, as on a claim (§1)
        requirement_ref: string       #   each pair at most once
  coverage_declaration:               # OPTIONAL, PROPOSED — §7.2
    kind: holder_selected | stream_interval | source_authoritative
  buckets:
    met: [claim-id, ...]
    not_met: [claim-id, ...]
    not_evaluable: [claim-id, ...]
    out_of_scope: [claim-id, ...]     # present exactly when a claim carries out_of_scope_allowed (§4.2)
```

`buckets` always carries the three keys `met`, `not_met` and `not_evaluable`, each an array
(possibly empty) — never an absent key, and never collapsed into a single figure (§3) — and the
fourth key `out_of_scope` exactly when the contract switches it on (§4.2).

### 7.1 Coverage per requirement — `coverage_report` (PROPOSED)

**Status: PROPOSED.** Not ruled. `aggregate.coverage` (§3) stays mandatory and renders first;
this section adds an OPTIONAL top-level member that breaks coverage down per requirement. A
Result without `coverage_report` is unchanged and still valid.

For each requirement of one contract version, `coverage_report` answers three questions from the
records in the ledger: **what evidence exists**, **what is missing**, and **which source would
close the gap**.

```
coverage_report:
  spec_version: "coverage-report/v0"
  contract_ref: "<contract_id>@<version>"   # the same contract every claim cites
  requirements:
    - requirement_ref: string
      obligation_refs: [string, ...]         # copied from the contract requirement
      status: SATISFIED | INSUFFICIENT | NOT_FOUND | UNKNOWN
      sufficiency: SATISFIED | INSUFFICIENT | GAP | UNKNOWN   # derived from status, fixed mapping
      claim_ids: [claim-id, ...]             # this Result's claims for the requirement
      sources:                               # one per contract `required_sources` entry
        - source: string
          epistemic_type: observed_event | system_of_record_fact | ...   # optional
          status: SATISFIED | INSUFFICIENT | NOT_FOUND
          record_count: integer              # after duplicate collapse
          contemporaneous_count: integer
          backfilled_count: integer
          duplicates_collapsed: integer
          producer_count: integer
          evidence: [DigestRef, ...]         # one per counted record
      independence:
        required_producers: integer          # from the requirement's `independence` field
        independent_producers: integer
        correlated_records: integer          # records beyond the first from each producer
        unattributed_records: integer        # records naming no producer; counted toward none
        producer_basis: key | asserted | none
        met: boolean
      gaps:
        - kind: missing_source | assurance_below_minimum | correlated_only | unattributed_only | no_sources_declared
          source: string                     # required for missing_source and assurance_below_minimum
          detail: string
          remedy: { connector, raises_to } | null
  summary: { requirements, satisfied, with_gaps, gaps, gaps_without_remedy }
```

**Status uses the Evidence Contract's assertion vocabulary.** `status` takes the four
`EvidenceStatus` values a coverage computation over ledger records can produce. `sufficiency` is
derived from it: `SATISFIED`→`SATISFIED`, `NOT_FOUND`→`GAP`, `INSUFFICIENT`→`INSUFFICIENT`,
`UNKNOWN`→`UNKNOWN`. Coverage states whether there is enough evidence to evaluate the requirement.
It is never a verdict, and a renderer MUST NOT show it as one.

**Records from one producer are correlation, not corroboration.** A run of trace spans exported
by one deployment, or an effect record alongside the span that observed it, shows one party
seeing the same thing several times. Such records add to `correlated_records` and never to
`independent_producers`. A requirement whose `independence` field asks for corroboration is met
only when its evidence comes from at least `required_producers` distinct producers. Otherwise the
row is `INSUFFICIENT` and carries a `correlated_only` gap. Producer identities never appear in the
report, only their counts.

**Who the producer is, and how far to trust it.** A record names its producer by a signer key id,
by its self-asserted `operator` and `developer` tokens, or by both.

- **Absent:** an empty or whitespace-only token, or one that is not a string, is absent. A record
  with no token at all is unattributed.
- **Normalized:** names are compared after Unicode NFKC normalization, whitespace strip and
  casefold. Key ids are compared after strip and casefold. Lowercase hex is the canonical key id
  form. A base64url id is compared case-insensitively, which can only merge two ids.
- **Linked one token at a time:** every token that appears together with another on any record in
  the ledger belongs to one producer. A shared key, a shared `operator` or a shared `developer`
  links two records. So one key under two names, two keys under one name, or the partial pairs
  (`a`, –), (`a`, `x`) and (–, `x`) each count once.

Linking only merges, so it never counts more producers than there are groups of unlinked tokens.
It can under-count independence: two parties that share a developer string count as one. It cannot
see through one party writing two unrelated names, including homoglyphs that NFKC does not map, or
minting a second key that it never uses beside its name. Asserted names are not an authenticated
path.

A record signed with a key that never appears beside a name is ambiguous when the requirement's
evidence also holds unsigned records, because the key could belong to any of those named parties.
Such a record counts as unattributed (fail closed). When the evidence holds no unsigned records, the
key stands as its own producer.

`producer_basis` says how far the identification can be trusted:

- `key`: every attributed record of the requirement is signed. A key id binds records to one key.
  It does not show that two keys belong to two parties: a Capsule's `kid` is self-attested, and a
  producer can mint a second key that never appears beside its name.
- `asserted`: at least one producer is identified only by the self-asserted `operator` and
  `developer`. Anyone can write those strings, so an asserted producer is not authenticated, and a
  renderer SHOULD say so.
- `none`: no producer was counted.

**Unattributed records count toward no producer.** A record that names no producer (no key id,
`operator` or `developer`), or the ambiguous signed record above, adds to `unattributed_records` and never to `independent_producers`.
Otherwise a run of records with the attribution stripped would each count as its own producer and
manufacture corroboration. Evidence that is entirely unattributed is `INSUFFICIENT` with an
`unattributed_only` gap, even when no independence is asked for.

**`epistemic_type` is optional and declared, never inferred.** When the producer has a source
catalog that types each source, a source row carries that type. The value comes from the
record header's closed set, in lower case exactly as `schemas/vendor/epistemic-types.json` lists
it (decided 2026-10-01: lower case everywhere). An upper-case token is not a recognized value. A
source with no declared type has no `epistemic_type` key.
A renderer MAY use the type to label the row. It MUST NOT treat the type as evidence that the
source is present.

**Backfilled records keep their cap.** If a requirement's `minimum_assurance` includes
`committed`, a source whose surviving records are all backfilled, with self-attested source time
and no corroborating reference, is `INSUFFICIENT` and carries an `assurance_below_minimum` gap. A
backfilled duplicate of a contemporaneous record counts once, and the contemporaneous record
governs.

**Every gap is reported, with or without a remedy.** A `remedy` names the hook class that would
capture the source and the assurance mode that hook raises it to:

| `connector` | `raises_to` (typical) |
|---|---|
| `otel` | `observed` |
| `mcp_proxy` | `observed`, or `committed` when it emits a capsule per consequential call |
| `gateway` | `observed` |
| `git_ci` | `observed`, or `committed` with a capsule per change |
| `system_of_record` | `retrospectively_evidenced` |
| `native_emission` | `committed` |
| `human_approval` | `observed` |

When no hook is named, `remedy` is `null` and the gap is counted in
`summary.gaps_without_remedy`. It is never dropped.

**Cross-element rules** (normative; the schema cannot express them, and the producer's verifier
checks them): every `claim_ids` entry names a claim with the same `requirement_ref` and
`contract_ref`; for each source, `contemporaneous_count + backfilled_count == record_count ==
len(evidence)`; `independent_producers + correlated_records + unattributed_records` equals the
number of distinct evidence digests across the row's sources; `producer_basis` is `none` exactly
when `independent_producers` is 0; `independence.met == (independent_producers >=
required_producers)`; and `summary` recomputes from the rows. The schema enforces the
status→sufficiency mapping, `NOT_FOUND` exactly when `record_count` is 0, and that a `SATISFIED` row
has no gaps and met independence.

**What a verifier of the document alone cannot catch.** The report carries producer counts, never
producer identities, and it carries `required_producers` as the producer computed it from the
contract. A hand edit that raises `independent_producers` and lowers `correlated_records` by the
same amount, or that lowers `required_producers`, passes every rule above. Detecting it takes a
recompute from the records and the contract version that `contract_ref` names. A relying party that
needs the independence count to hold MUST recompute it, not read it.

### 7.2 Coverage kind — `aggregate.coverage_declaration` (PROPOSED)

**Status: PROPOSED.** Not ruled. `aggregate.coverage_declaration` is OPTIONAL. A Result without it
is unchanged and still valid. It carries one member, `kind`, which names the population the
aggregate's evidence claims to be. The kinds, and what completeness is relative to under each, are
the interop profile's (`spec/interop-profile-v3.md` §6.7.1).

**Never stronger than the evidence (normative).** The kind is the declared kind of every set of
answers the aggregate's claims rest on, when all of them declare one kind and none has a coverage
property that is `FAIL`. Otherwise it is `holder_selected` (interop profile §6.7.5). A producer
MUST NOT write any other kind. Checking this needs the sets themselves, so a verifier of the
document alone cannot catch a stronger kind. A verifier following the interop profile derives the
kind (its §6.7.5) and reports `coverage_declaration_aggregate` `FAIL` when the aggregate carries
another one. An
aggregate whose claims rest on no declared set carries no `coverage_declaration`.

It is not `aggregate.coverage` (§3), which counts evaluations, one per claim. It is not
`coverage_report` (§7.1), which reports evidence per requirement. A valid signature on any of the
evidence never implies completeness (interop profile §6.7). A Result rendering `kind` shows it
beside the coverage statement and never as a grade.

### 7.3 Plan and dataset — `plan_ref` and `dataset_ref`

**Status: normative (ruled 2026-10-27).** A Result MAY name the selection its numbers were counted
over:

```
result:
  plan_ref: { digest_alg: "SHA-256", digest: <64-hex> }      # OPTIONAL: the dataset plan
  dataset_ref: { digest_alg: "SHA-256", digest: <64-hex> }   # OPTIONAL: the dataset it selected
```

`plan_ref` is the digest of a dataset plan (the company copy of `evidence-plan-ir-v0.md` §5.1) and `dataset_ref`
the digest of the dataset document that plan selected (§6.2 there), each over `UTF8(JCS(value))`.
The two appear together or not at all; the schema enforces this (`dependentRequired`). They are
digests only: a Result never carries the plan or the rows, which §2's disclosure ruling keeps out of
it. The plan and the dataset are records of their own, which a bundle discloses or withholds like
any other.

A verifier that holds the plan and the dataset checks that the plan's digest is `plan_ref`, the
dataset's digest is `dataset_ref`, and the dataset's own `plan_ref` is the same digest. Whether the
dataset's rows are the rows the plan selects is the plan's own rule
(§6.2 of the company copy of `evidence-plan-ir-v0.md`, informative here); this document does not
require a verifier to recompute them. A Result without the two members is unchanged and still valid. What a Result counts from the rows, and how a page
draws them, is the producer's and the reader's, never the plan's.

## 8. View

Presentation hints only — **never data**. The `presentation/v1` header fields: producer
name, logo data URL, title. `view` MUST NOT carry any claim, verdict, sufficiency, digest,
or other data field — a renderer that reads
`view` for anything beyond how to label its own header chrome has misused it.

```
view:
  spec_version: "presentation/v1"
  producer_name: string               # optional
  logo_data_url: string               # optional, a data: URL
  title: string                       # optional
```

## 8a. Extension members — `x-`

The document and each claim admit **extension members**: members whose name begins with `x-`
(lowercase, case-sensitive). Any number MAY appear, and each MAY hold any JSON value. These two
objects are the only places an extension member is admitted. Every other object this document defines
(the aggregate, its coverage and buckets, `view`, the presentation carriers, digest and proof refs,
and the `reconcile` and `close` bodies) stays closed. On the document and on a claim, a member that is
neither defined above nor `x-`-prefixed fails validation. The closed world is kept, and the slot is
the one exception to it.

```
result:
  result_version: "evidence-result-v0"
  generated_at: date-time
  applicability_as_of: date           # OPTIONAL — §4.3
  claims: [claim, ...]                # §4
  aggregate: aggregate                # §7
  view: view                          # OPTIONAL — §8
  coverage_report: coverage-report    # PROPOSED — §7.1
  plan_ref: digest-ref                # OPTIONAL, with dataset_ref — §7.3
  dataset_ref: digest-ref             # OPTIONAL, with plan_ref — §7.3
  x-<name>: any                       # OPTIONAL, any number — this section
```

- A verifier MUST ignore every extension member. It MUST NOT read one to derive or adjust any
  claim's `sufficiency`, `verdict`, `tier`, `grade` or support, a close claim's state (§4.1), or the
  aggregate's coverage or buckets (§7). It MUST NOT reject a document because of the presence,
  absence or content of an extension member.
- An extension member MUST NOT change a claim's meaning or verdict. What a claim asserts is fixed
  by its defined members alone, and a reader needs no extension member to know it. A producer that
  needs to change what a claim says changes the claim's defined members.
- An extension member is not a registered field and carries no interoperable semantics. Its name
  and content belong to the producer that writes it. Two producers MAY use the same name for
  different things. If a later version of this document defines an equivalent member, it does so
  under a name without the `x-` prefix, and the `x-` form stays valid for documents already
  written. This is the same convention as `x-evidence-links` (§4.6). `reason` (§4.4) is such a member.
- The slot is additive. A document that was valid before it existed contains no `x-` member, so it
  validates unchanged.

Example: a judging producer records the judged-instrument pin on each claim as `x-judge-pin`, and
the rows it sent to the judge on the document as `x-judged-selection`. A verifier reads neither,
and each claim's verdict stands on its defined members alone. The same producer writing a bare
`rule_id` on a claim, or `judged_selection` on the document, emits an invalid document.

## 9. Field mapping — #102 evidence-graph model → Result v0

PR #102's evidence-graph emitter model (`ts/src/evidence-graph.ts`, `agent-action-capsule`
PR #102) is the closest existing artefact — close in spirit, not field-compatible. This table is
the reconciliation: every #102 field, renamed or explicitly noted as having no counterpart on
either side. A dry-run guard report whose rows inline full capsule objects is not a Result:
§4–§6 above forbid inline evidence outright (evidence and proofs are by digest only), so such a
shape has no counterpart field at all in Result v0 and is not tabulated below.

| #102 `evidence-graph.ts` field | Result v0 field | Note |
|---|---|---|
| `ReportNode.capsuleId` | *(no counterpart)* | Result v0 claims are not keyed to a capsule id; a claim's identity is `id` within the Result, not a capsule reference. |
| `CaseNode.caseId` / `taskId` / `trial` | *(no counterpart)* | Case/trial structure is planner/executor bookkeeping (the company copy of `evidence-plan-ir-v0.md`'s explicit out-of-scope list); a Result reports per-requirement claims, not per-case trials. |
| `AxisJudgment.axisId` / `outcomeId` | `claim.requirement_ref` | Renamed and flattened: #102's per-axis judgment within a case becomes one claim per requirement; there is no case/axis nesting in v0. |
| `AxisJudgment.status` (`pass \| fail \| not_applicable \| unjudgeable`) | `claim.verdict` (`met \| not_met \| not_evaluable`) + `claim.sufficiency` | **Rename pass, not a 1:1 map.** `pass`→`met`, `fail`→`not_met`, `unjudgeable`→`not_evaluable` (mirrors verdict); `not_applicable` has no `verdict` counterpart at all — it is excluded from the evaluated population entirely and only appears as `aggregate.coverage.excluded_not_applicable`, never as a claim. #102's single four-value `status` conflates the sufficiency and verdict axes §1 requires kept separate; a Result claim always carries both. |
| `AxisJudgment.rationale` | `presentation.summary` (`analysis` carrier) or `presentation.narrative` (`story` carrier) | Renamed and gated: #102's rationale is unconditional free text; Result v0 only allows the equivalent carriers when the disclosure policy (§2) permits, and `disclosure`-carried claims have neither field. |
| `AxisJudgment.evidenceIds` | `claim.evidence[]` | Renamed; #102 carries bare ids (implicitly capsule ids), Result v0 carries `{digest_alg, digest}` refs — by digest only, never a bare id resolved against an unspecified namespace. |
| `RatingNode.verdict` (`pass \| fail \| unsure`) | `claim.verdict` | A THIRD independent three-value spelling of the same pass/fail/unclear concept #102 already spells two ways (`AxisJudgment.status` and `RatingNode.verdict` disagree with each other). Result v0 has exactly one verdict vocabulary; both #102 fields rename onto it. |
| `ReportNode.outcomes[].aggregate` (`pass \| fail \| null`) | *(no direct counterpart)* | Closest analogue is a claim's own `verdict`, but #102's `Outcome.aggregate` is a rollup across cases, and §3 forbids rolling verdicts up into anything narrower than the named buckets. `aggregate.buckets` is the v0 replacement shape, not a per-outcome pass/fail/null field. |
| `ReportNode.withheldActs` | `presentation` = `analysis` or `story` carrier, `status` gated by §2 | #102 marks an act "withheld" structurally (missing `agentInput`/`agentOutput`) with no further typed distinction. Result v0 requires naming *why* via the eight-value `EvidenceStatus`, and gates which carrier may be used (§2) — a strictly more specific replacement. |
| `SummaryNode.crossCaseAggregation` / `perAxis` / `counts` / `cohort` | *(no counterpart)* | Free-form cross-case aggregation and cohort fields; out of scope for v0's per-requirement claim model. A future revision MAY add a comparable rollup once a concrete need exists (the same deferral the company copy of `evidence-plan-ir-v0.md` §3.1 uses for typed-ref alignment). |
| `CalibrationNode.*` | a `calibration-summary/v1` record (§4.6), cited by a `calibration` claim (§4.1) | The derived metric stays a record of its own, stated as k-of-n counts, never a rate; a Result carries it only by citation, never as claim fields. A confusion matrix and a corrected rate have no counterpart. |
| *(no #102 counterpart)* | `claim.tier` | New in Result v0 — #102 has no recomputed/judged distinction; every judgment there is implicitly the semantic-adjudication kind. |
| *(no #102 counterpart)* | `claim.grade` | New in Result v0 — #102 has no assurance-ladder concept at all. |
| *(no #102 counterpart)* | `claim.proofs[]` | New in Result v0 — #102 has no inclusion-proof/receipt concept; its evidence is cited by bare id with no checkability claim. |
| *(no #102 counterpart)* | `view` | New in Result v0 — #102 has no presentation-hints concept; `presentation/v1` header fields are defined separately for the viewer, not by the evidence-graph model. |

## 10. Vocabulary discipline

This document and its companion schema/examples MUST NOT use, in any form:
`score`/`scoring` (as a feature or product term), or `reputation`. Every synthetic fixture's
counterparty placeholder is `EXAMPLE-ORG`, never a company name.

## 11. Examples

`vectors/evidence-result/` — one synthetic EXAMPLE-ORG claims Result (`pos-example-org-claims-result.json`, all
three buckets populated, exercising both the sufficiency/verdict rule (§1) and the disclosure gate
(§2) in one fixture) and five negative fixtures, each mutated from the positive by exactly one
field, each failing at exactly one documented rule. See that directory's `README.md` for the exact
cases and `schemas/check_evidence_result_examples.py` for the validation run, including the
mutant/load-bearing proof for each negative.

§4.1's claim types (`reconcile` and `close`, both normative) add five positives
(`pos-example-org-reconcile-result.json`,
`pos-example-org-close-agreed-result.json`, `pos-example-org-close-unilateral-result.json`,
`pos-example-org-close-unilateral-named-peer-result.json`, `pos-example-org-close-contested-result.json` — each the
untouched requirement `claim-1` beside its typed claims: one on each close positive, two on the
reconcile positive, `reconcile-1` SATISFIED and `reconcile-2` GAP) and four negatives
(`neg-close-agreed-without-peer`, `neg-close-contested-without-peer-close-ref`,
`neg-reconcile-tallies-missing-state`, `neg-unrecognized-claim-type`), same one-field discipline,
same mutant proof. Every close fixture ships the record headers its claim cites beside it as
`<name>.records.json`, and a fifth negative, `neg-close-agreed-relabelled-contested`, is the
CONTESTED positive with `close_state` relabelled `AGREED` over the same records: it validates against
the schema and is rejected by the checker's link walk (§4.1's derivation rule), with the walk's own
mutant proof. One further schema negative
(`neg-close-contested-verdict-met`: the CONTESTED positive, whose verdict is now `not_met`, with
`verdict: met`) and three link-walk negatives, schema-valid and walk-rejected, each with its own mutant:
`neg-close-agreed-self-acknowledged` (the acknowledging record from the Close's own `book_id`),
`neg-close-ref-not-in-evidence` and `neg-close-peer-ref-not-in-evidence` (a cited digest missing from
`evidence[]`). Every `record_type: close` record in those `.records.json` files carries a `close/v1`
body, and the checker validates each against `schemas/judge/close-v1.json` and checks that each close
claim's `period` is its cited Close's. The rendering rules of §4.1 are pinned in `capsule-viewer`'s tests against these same
fixtures, not here.

§4.1's `calibration` type adds one positive, `pos-example-org-calibration-result.json`: `claim-1`
and `claim-2` beside `calibration-1`, which cites one `calibration-summary/v1` record and two
`human-rating/v1` records, each rating the case its judged claim cites. Its `.records.json` holds
those three records. Three checker negatives validate against the schema and are rejected by the
evidence rule: `neg-calibration-without-summary` (ratings only), `neg-calibration-two-summaries` and
`neg-calibration-cites-other-record` (a cited record of no judge kind). Two schema negatives:
`neg-calibration-with-close-body` and `neg-out-of-scope-on-calibration-claim`. Each negative has its
own mutant proof, and the checker validates every judge record in those sidecars against its
`schemas/judge/` schema.

§8a's extension slot adds three fixtures derived from `pos-example-org-claims-result.json`, plus a
positive and negative pair taken from a real producer. `pos-example-org-extended-result.json` carries `x-judge-pin` on
`claim-2` (the judged claim) and `x-judged-selection` on the document. With both removed it is byte-identical to the
claims positive. `neg-unprefixed-document-member.json` adds a bare `judged_selection` to the document,
and `neg-unprefixed-claim-member.json` adds a bare `rule_id` to `claim-2`. Each fails because the
member is neither defined nor `x-`-prefixed. (The TypeScript reader's structural mirror,
`ts/src/result-root.ts`, closes only the document's top level, so it rejects the first and accepts
the second; see `ts/docs/result-root.md`.) `pos-judge-producer-x-judge-result.json` is a real
judging producer's output with its judge members renamed into the slot, and it validates.
`neg-judge-producer-unprefixed-result.json` is the same output as the producer wrote it, and it
fails.

§7.1's PROPOSED `coverage_report` adds one positive (`pos-example-org-coverage-result.json`: one `SATISFIED`
row with a correlated record, one `SATISFIED` row over a `not_met` claim, and one `NOT_FOUND` row
whose gap names a remedy), five schema negatives (`neg-coverage-satisfied-with-gap`,
`neg-coverage-not-found-source-with-records`, `neg-coverage-gap-remedy-absent`,
`neg-coverage-unknown-epistemic-type`, `neg-coverage-uppercase-epistemic-type`), and two
negatives that validate against the schema and are rejected by the checker's cross-element
coverage check (`neg-coverage-correlated-counted-as-met`, `neg-coverage-summary-does-not-recompute`).
Each negative has its own mutant proof.

§7.2's PROPOSED `aggregate.coverage_declaration` adds one positive,
`pos-example-org-coverage-declaration-result.json`. It is the claims positive with
`coverage_declaration` `{"kind": "holder_selected"}`, and with the member removed it is
byte-identical to the claims positive. It also adds one schema negative,
`neg-coverage-declaration-unknown-kind.json`, whose kind is outside the three, with its own mutant
proof. The never-stronger rule needs the evidence sets. Its vector is the interop profile's
`aggregate-stronger-than-evidence` (`vectors/coverage-declaration-v0/`).

§1's Traceability rule adds one positive, `pos-example-org-recorded-absence-result.json`: the
claims positive with `claim-3` a `story` claim about a recorded absence, whose `evidence[]` cites
the absence record of `spec/interop-profile-v3.md` §10 by digest (§2). It also adds one schema
negative, `neg-claim-evidence-empty.json`, the same claim with an empty `evidence[]`, with its own
mutant proof.

§3's counting rule adds one positive, `pos-example-org-repeated-requirement-result.json`: the claims
positive with `claim-2` evaluating `claim-1`'s requirement on a second subject, so one requirement
has a `met` and a `not_met` claim. Its population is three evaluations of two requirements, and the
checker requires every positive's `evaluated_population` and `unknown_count` to count claims.

§3's `requirements_covered` adds one positive, `pos-example-org-requirements-covered-result.json`: the
claims positive listing the three requirements its claims cite and `req-claim-4`, which no claim
cites and its one exclusion accounts for. It adds one schema negative,
`neg-requirements-covered-duplicate` (a pair listed twice), and two checker negatives,
`neg-requirements-covered-omits-claimed` (a claimed requirement left out) and
`neg-requirements-covered-unaccounted` (`excluded_not_applicable` 0, so nothing accounts for
`req-claim-4`). Each has its own mutant proof.

§4.1's reconcile sufficiency adds one positive, `pos-example-org-reconcile-unresolved-result.json`
(`unresolved` 1, so `UNKNOWN`), and nine checker negatives,
`neg-reconcile-sufficiency-<derived>-as-<asserted>`: each value the tallies can give, asserted as
each of the other three `sufficiency` values. Each has its own mutant proof.

§7.3's `plan_ref` and `dataset_ref` add one positive, `pos-example-org-dataset-result.json`: the
claims positive naming the plan and dataset of the company-held `evidence-dataset` case `pos-window-and-exclusion`.
With both members removed it is byte-identical to the claims positive. Two schema negatives each
have their own mutant proof: `neg-dataset-ref-without-plan-ref` (one member without the other) and
`neg-plan-ref-inline-plan` (the plan in place of its digest). The dataset's own vectors are
the company-held `evidence-dataset` set.

§4.2's `out_of_scope` adds three positives (`pos-example-org-out-of-scope-result.json`,
`pos-example-org-out-of-scope-empty-result.json`, `pos-example-org-close-switched-on-result.json`),
eight schema negatives and two checker negatives; §4.3's applicability adds four positives
(`pos-example-org-applicability-result.json`, `-boundary-`, `-in-force-` and
`pos-example-org-reconcile-later-result.json`) and eleven checker negatives. Each negative has its own
mutant proof; `vectors/evidence-result/README.md` lists them.

§4.4's `reason` adds two positives, `pos-example-org-reason-result.json` (three registered tokens,
each on a claim its row allows) and `pos-example-org-reason-unregistered-result.json` (the fourth
registered token and one unregistered token), each byte-identical to the claims positive with
`reason` removed, and eight schema negatives, each with its own mutant proof: the grammar
(`neg-reason-uppercase`, `neg-reason-trailing-newline`), one string (`neg-reason-list`), the two
registry rows (`neg-reason-capsule-code-on-satisfied-claim`,
`neg-reason-counterparty-code-on-unavailable-claim`) and the placement rule
(`neg-reason-on-countersigned-claim`, `neg-reason-on-out-of-scope-claim`,
`neg-reason-on-close-claim`). The checker also adds a permitted `reason` to every eligible claim of
every fixture and confirms that no schema error and no cross-element finding changes.

§4.5's `subject_bundle` adds one positive, `pos-example-org-subject-bundle-result.json` (two
claims naming one Bundle, byte-identical to the claims positive with `subject_bundle` removed),
five schema negatives on the digest-ref shape (`neg-subject-bundle-string`, `-uppercase`,
`-other-alg`, `-extra-member`, `-list`), each with its own mutant proof, and
`binding/subject-bundle.json`, the reader's comparison over carried Bundles. The checker also adds
a valid `subject_bundle` to every claim of every fixture and confirms that no schema error and no
cross-element finding changes.
