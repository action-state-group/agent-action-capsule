# Registries of record — Agent Action Capsule vocabularies

**Status.** This document is the **interim registry of record** for the
extensible vocabularies of the Agent Action Capsule profile, until RFC
publication establishes the corresponding IANA registries. The registries and
their normative definitions are in the Internet-Draft
(`draft-mih-scitt-agent-action-capsule`, this repository's `spec/`), §12 (IANA
Considerations). Registration policy: **Specification Required** per
[RFC 8126 §4.6]. Change controller: **Action State Group, Inc.** (interim) →
**IETF** on publication.

**The never-reject invariant.** Verifiers MUST treat unregistered values as
informational and MUST NOT reject a record solely because it carries an
unregistered value. The digest commits whatever bytes are present; an unknown
value breaks only semantic interpretation, never digest verification.

**Descriptive, not generative.** The registry text is DESCRIPTIVE of the
vocabulary defined normatively in the Internet-Draft; it never generates new
semantics. A registration records a value and its specification — it does not
amend the format.

**Except §19.** §19 is a table of predicates, not a registry. Its rows and its rule for an
undeclared predicate are stated there and in no Internet-Draft, and the registration policy and
the designated-expert guidance do not apply to it.

This record applies only to Capsules conforming to the base profile's format-4
requirements. A registry entry cannot make a pre-format-4 Capsule or any other
unsupported canonicalization declaration conforming or verifiable.

[RFC 8126 §4.6]: https://www.rfc-editor.org/rfc/rfc8126#section-4.6

## Designated-expert guidance (all registries)

A designated expert evaluating a registration applies three tests:

1. **Clear semantics** — two independent implementations would apply the value
   identically.
2. **No overlap** with existing values.
3. **Publicly available spec** documenting the value.

The Specification Required policy answers a specific threat: a vocabulary value
whose meaning is defined only inside a closed product would make two verifiers
disagree on what the value means. The publicly-available-spec requirement is the
mitigation — a value enters the shared vocabulary only once its semantics are
pinned in a specification any implementer can read (Internet-Draft §12).

**Worked example — rejected registration.** `ready` (proposed as a disposition
value) — REJECTED: `ready` is a derived state computed from the chain (an open
item whose constraints are all satisfied), not a verdict the gate issued.
Derived states are never registry values; registering one would let a capsule
assert a state that only the store can compute.

---

## 1. `verdict_class`

Defined in §5.5.1 of the Internet-Draft (-05) (the `verdict_class` vocabulary).
Initial contents:

| Value | Semantics |
|---|---|
| `executed` | The action ran (effect_mode confirmed \| dispatched_unconfirmed). |
| `blocked` | A blocking constraint stopped it pre-dispatch. |
| `hitl_dispatched` | Routed to an operator; awaiting resolution. |
| `denied` | Operator/policy refused pre-dispatch. |
| `timeout` | Timed out (pre-dispatch: not_applicable; post: dispatched_unconfirmed). |
| `errored` | Ran and threw; final state unknown (dispatched_unconfirmed). |
| `engine_failure` | The engine could not evaluate (pre-dispatch). |
| `deferred` | A human elected to postpone the decision; open item. |
| `needs_decision` | Evaluation complete, decision required, not yet routed to a decider; open item. |
| `expired` | TTL policy on the deferral elapsed; terminal unless superseded by escalation. |
| `escalated` | Expiry or policy routed the item to a higher authority; open item at the new authority. |
| `resolved` | A terminal decision capsule closed the chain without executing (pairing rule, Internet-Draft -05 §5.5.2). |
| `epoch_boundary` | An administrative capsule (`action_type: "fyi"`) marking a configuration-epoch transition. REQUIRES `effect_mode: "not_applicable"` — no effect is dispatched by an administrative epoch record. Defined in §5.2 (Configuration epochs) of the Internet-Draft (-05). |

**`deferred` token ownership.** The `deferred` token's semantics are OWNED by
the `verdict_class` registry; the `disposition.decision` entry of the same
spelling (§2) is a cross-reference to it.

## 2. `disposition.decision`

Defined in §5.5 of the Internet-Draft (-05) (Disposition).
Initial contents: `accept`, `reject`, `needs_input`, `deferred`.

**`deferred` token ownership.** The `deferred` token's semantics are OWNED by
the `verdict_class` registry (§1); this `disposition.decision` entry is a
cross-reference to it.

## 3. `effect.type`

Defined in §5.3 of the Internet-Draft (-05) (Effect Record and the confirmed-effect
binding). Initial contents:

| Value | Semantics |
|---|---|
| `write_order` | Seeded example value of the profile (Internet-Draft -05 §5.3). |
| `send_payment` | Seeded example value of the profile (Internet-Draft -05 §5.3). |
| `inference_completion` | An inference request to a model-serving runtime whose committed effect is producing a completion. `request_digest` is the JSON digest of the request body as received at the serving boundary; `response_digest` is the JSON digest of the completion body as returned. |

### Provisional: commitment effect types

**Held for ratification; not yet registered.** The values below are proposed
for this registry and are not defined in a posted revision of the
Internet-Draft. Each is registered once its definition is carried in the
Internet-Draft's Effect Record section and IANA Considerations; until then
it is an unregistered value, which a verifier handles under the never-reject
invariant like any other: an informational finding, never a rejection.

Each value names the effect an agent's action commits on behalf of the party
it acts for, toward another party or a system that records the result (the
counterparty below). Common to all four:

- `request_digest` is the JSON digest of the request the agent dispatched to
  the counterparty, as sent. `response_digest` is the JSON digest of the
  counterparty's response as received. The confirmed-effect invariant
  applies unchanged: `status: "confirmed"` requires a `response_digest` over
  the response actually observed, and means the counterparty acknowledged
  the act, nothing more.
- An entry fixes no `irreversibility_class`. The producer declares the class
  for each action from the terms that govern it.
- A later act on the same commitment (a cancellation, say) is a new action
  recorded by a new Capsule. It never changes the earlier Capsule; the two
  join on `external_ref`.
- One action carries one `effect.type`. When a signature is the means by
  which the agent accepts, offers, or cancels, the action's type is
  `accept_agreement`, `make_offer`, or `cancel_commitment`, not
  `sign_document`.

Proposed values:

- `make_offer`: the agent proposes terms to a counterparty that would bind
  the party it acts for if the counterparty accepts them. Its committed
  effect is that the offer was delivered. A `confirmed` effect records the
  counterparty's acknowledgement of receipt, never its acceptance; an
  acceptance is a separate act, recorded by the accepting party.
- `accept_agreement`: the agent accepts terms already proposed, or otherwise
  enters an agreement, binding the party it acts for to the obligations
  those terms state. Its committed effect is that the agreement was entered.
  A `confirmed` effect records the counterparty's or recording system's
  acknowledgement that the acceptance took effect.
- `cancel_commitment`: the agent ends, under the terms that allow it, a
  commitment the party it acts for made by an earlier act: an agreement it
  entered, an order it placed, or a reservation it made. Its committed
  effect is that the commitment no longer binds, or binds only as those
  terms say for a cancellation. A `confirmed` effect records the
  counterparty's acknowledgement of the cancellation. Withdrawing an offer
  that was never accepted is not a cancellation of a commitment and is not
  this value.
- `sign_document`: the agent applies a signature, on behalf of the party it
  acts for, to a specified document or record, producing a signature that
  can be attributed to that party. Its committed effect is the signature
  itself. `request_digest` is the JSON digest of the signing request,
  including the digest of the document signed; `response_digest` is the
  JSON digest of the signing system's response carrying or confirming the
  signature. Used only when the signature is not the means of an act named
  by one of the other three values.

## 4. `irreversibility_class`

Defined in §5.3 of the Internet-Draft (-08) (Effect Record). An **ordered**
vocabulary by ascending consequence; a registration MUST state its position in
the consequence order relative to the existing values. Initial contents, in
order:

1. `two_way`
2. `one_way_recoverable`
3. `one_way_consequential`
4. `one_way_terminal`

## 5. `effect_attestation`

Defined in §5.3 of the Internet-Draft (-08) (Effect Record; the validity matrix).

**Grade-floor rule (registry preamble).** Consumers MUST treat an unregistered
or unrecognized `effect_attestation` value as **no stronger than
`runtime_claimed`**. The never-reject invariant holds — unknown values are
informational, never a verification failure — but unknown NEVER grades up.

**Planned carve (registry preamble).** `effect.status = "planned"` asserts no
execution — `effect_attestation` MUST be absent (nothing to grade; a phantom
grade would poison grade-based queries); it becomes REQUIRED the moment
dispatch occurs (Internet-Draft -08 §5.3).

Initial contents:

| Value | Semantics |
|---|---|
| `gate_executed` | The commit transited the gate; the engine observed the effect boundary directly. |
| `runtime_claimed` | The gate issued a verdict only; the executing runtime reported the outcome, a completion or a failure; the capsule records that report, not an observation. |
| `host_served_observed` | The serving host's runtime reported the completion (its request and response digests) through the host's lifecycle channel; the producer observed that report, not the effect boundary itself. **Grade: equal to `runtime_claimed`** — it records a runtime's report of completion, never a gate observation, so it never grades above `runtime_claimed`. |

**Grade order.** `gate_executed` is the stronger grade; `runtime_claimed` and
`host_served_observed` are equal in grade to each other and below
`gate_executed`. Registering `host_served_observed` changes no grading: the
grade-floor rule above already treated it, while unregistered, as no stronger
than `runtime_claimed`.

**Designated-expert guidance (this registry).** Plausible future registrations
exist and are deliberately NOT seeded here — e.g. independent sensor
confirmation of a claimed effect, or hardware/TEE-anchored execution. A
registration MUST state where its grade sits relative to the seeded values.

## 6. `chain.relation`

Defined in §5.5.4 of the Internet-Draft (Chained Capsules; the chain block).
Initial contents:

| Value | Semantics |
|---|---|
| `follows` | Non-terminal: a bare next-link — this capsule appends to the producer's stream after the parent and asserts no outcome, observation, or transition over it; the parent's open state is unaffected. The default relation for an ordinary sequential record, including a record whose substance lies in its own fields or its `references[]` citations rather than in any claim about the parent (e.g. a counterparty-half custody record citing a foreign half via `citation_purpose: counterparty_half`, §11). **Verifier consequence:** verifiers and downstream evidence evaluators MUST NOT read a `follows` link as confirming, superseding, or otherwise grading the parent — it is ordering only. |
| `confirms` | Non-terminal: this capsule observes or records the outcome of the parent — the parent's open state remains. The most common chain link: *attempted → confirmed*. |
| `supersedes` | Terminal transition over the parent — resolution, expiry, escalation close/replace the parent's open state. |
| `epoch_opens` | Non-terminal: this capsule opens a new operational configuration epoch. The chain parent MUST be the last capsule produced under the prior epoch. The opening capsule carries the new `epoch_id`. Defined in §5.2.2 (Configuration epochs, Epoch-boundary Capsules) of the Internet-Draft (-05). |
| `duplicates` | Non-terminal: this capsule is a backfilled import of the same logical event already recorded by the parent, a contemporaneous capsule in this producer's own stream. Defined in the Internet-Draft's Provenance mode section (`-05` and later revisions). A `duplicates`-linked pair is counted once by verifiers and downstream evidence evaluators; the contemporaneous parent's assurance and disposition govern. |

**Designated-expert guidance (this registry).** Seeded with the bare ordering
link (`follows`), the core non-terminal and terminal relations, plus
`epoch_opens` for configuration-epoch boundaries and `duplicates`
for backfilled-record deduplication. Additional
non-terminal relations — deposit-toward-open and effort-toward-open relations,
or `amends` / `contradicts` — are expected future registrations, each admitted
once its semantics and any verifier consequence are pinned in a publicly
available specification. Such relations are anticipated in a future revision of
the Internet-Draft and are registered into this same registry rather than
establishing a new one.

**Deployed legacy alias — `sequence`.** The reference implementation's adapter
tier (tool-wrapping integrations) has emitted `sequence` as its default
next-link relation with the same bare-ordering intent as `follows`. The
Internet-Draft distinguishes no relation vocabulary by producer tier, so
`sequence` is NOT registered as a separate value: `follows` is the registered
form, and `sequence` is a deployed legacy alias slated for migration to
`follows`. A verifier encountering `sequence` handles it under the never-reject
invariant like any unregistered value — an informational finding, never a
rejection — and producers SHOULD emit the registered `follows`.

**Deployed legacy aliases — `resolves`, `escalates`, `adjudicates`,
`assesses` (noted 2026-10-04).** Earlier releases of a deployed producer
(capsule-emit, before its PRs #276 and #277) wrote these four tokens as
`chain.relation` values before any of them was registered. None is registered
as a separate value, and none is to be emitted: they are read-only legacy
spellings found in records already written, and producers MUST emit the
registered value instead. A verifier encountering one handles it under the
never-reject invariant like any unregistered value — an informational finding,
never a rejection — and MAY report it as the registered value it meant:

- `resolves` → `supersedes`. An approval or denial closing a blocked capsule's
  open state; terminal. That producer now emits `supersedes` (#276). This
  legacy `chain.relation` spelling is unrelated to the `resolves` link type in
  the Evidence Layer link type registry (§18); the §18 registration does not
  make `resolves` a registered `chain.relation` value.
- `escalates` → `supersedes`. An escalation closing or replacing the parent's
  open state; terminal, as listed under `supersedes` above. Now emitted as
  `supersedes` (#277).
- `adjudicates` → `confirms`. A comparison verdict that observes the compared
  record and leaves its open state as it was; non-terminal. Now emitted as
  `confirms` (#277). This legacy `chain.relation` spelling is unrelated to the
  `adjudicates` link type in the Evidence Layer link type registry (§18): the
  two share a token across different axes, and neither defines the other. The
  §18 registration does not make `adjudicates` a registered `chain.relation`
  value.
- `assesses` → `confirms`. A judge's verdict citing its subject; an
  observation of the subject, non-terminal. Now emitted as `confirms` (#277).

## 7. Reserved payload members — selective disclosure

Reserved by the companion Internet-Draft
`draft-mih-scitt-agent-action-capsule-sel-disc` (Selective Disclosure
Profile), §9 (IANA Considerations). These members carry the salted-hash
selective-disclosure structure and MUST NOT be used for any other purpose. They use
the underscore-prefixed naming convention (following SD-JWT (RFC 9901)) to avoid
collision with current or future Capsule payload members.

| Member | Type | Location | Defined in |
|---|---|---|---|
| `_sd_alg` | string | Top-level Capsule object | Selective-Disclosure profile, "Algorithm Identifier" section (`"sha-256"` only) |
| `_sd` | array of string | Any SD-eligible JSON object | Selective-Disclosure profile, "Salted-Hash Commitment Construction" section (commitment digests) |

A plain (non-SD) Capsule carries neither member. The `_sd`/`_sd_alg` structure is
part of the content-addressed form, so it is covered by `capsule_id` and is
tamper-evident; a verifier unaware of the SD profile processes an SD-Capsule as a
plain Capsule and sees the concealed REQUIRED fields as missing. See the companion
draft for producer requirements, the eligible-field set, and the two-phase
verifier checks.

## 8. `domain`

Defined in §5.1 of Internet-Draft `-02` (`domain` / `provenance` addendum). The
capsule's epistemic role — what kind of act this capsule records. **Optional**;
absent implies the receiver SHOULD treat the capsule as `"action"`.

| Value | Semantics |
|---|---|
| `action` | A tool call, side-effecting step, or any act that could in principle be confirmed against an external system. The most common value; applies to all capsules where the agent *did something*. |
| `memory` | A write-to or read-from a persistent memory store (retrieval, consolidation, eviction). |
| `reasoning` | A STANDALONE reasoning / chain-of-thought step that is itself the recorded act — not an action-with-reasoning (those stay `"action"`). A reasoning capsule typically carries no `effect`. |

**Extension convention.** Values with an `x-` prefix are reserved for private
experiments and MUST NOT be submitted for registration. A public extension MUST
have a publicly available specification (Specification Required, §12).

## 9. `provenance`

Defined in §5.1 of Internet-Draft `-02` (`domain` / `provenance` addendum). A
dedup rank signal: when the same logical event produces capsules from multiple
tiers, the higher-ranked provenance is authoritative. **Optional**; absent
implies receivers SHOULD treat the capsule as `"runtime"`. Rank order is
strictly gate > runtime > collector; equal rank resolves by earliest timestamp.

| Value | Rank | Semantics |
|---|---|---|
| `gate` | 3 | Emitted at the gate / policy-enforcement boundary. The most authoritative form: the capsule was produced at the point where the decision was made and committed. |
| `runtime` | 2 | Emitted by the executing runtime (agent framework, tool adapter). Authoritative for the execution record but cannot see the gate's internal decision details. |
| `collector` | 1 | Emitted by a general observability or telemetry system that observed the action passively. Lowest authority; used when neither the gate nor the runtime directly produce capsules. |

**Dedup rule (verifier / ledger-reader, NOT wire).** On dedup, the capsule with
the highest-ranked `provenance` wins; equal rank resolves by earliest timestamp.
The dedup rule is a consumer-side read algorithm, not a wire constraint — a
collector-provenance capsule is still valid; it loses only when a higher-ranked
capsule for the same event is also present.

## 10. Reserved wrapper members and disclosable fields — disclosure envelope

Reserved by the companion Internet-Draft
`draft-mih-agent-disclosure-envelope` (Disclosure
Envelope Profile), §8 (IANA Considerations). `capsule` and `disclosures`
are wrapper-level member names — never Capsule payload members — used only
by a Disclosure Envelope, the out-of-band structure a producer builds
around an unmodified, already-sealed Capsule to reveal the raw content
behind a digest-only field without altering `capsule_id`.

| Member | Type | Location | Defined in |
|---|---|---|---|
| `capsule` | object | Top-level Disclosure Envelope object | Disclosure Envelope profile, "Envelope Object" section (the unmodified Capsule payload) |
| `disclosures` | object | Top-level Disclosure Envelope object | Disclosure Envelope profile, "Envelope Object" section (OPTIONAL; absent members are WITHHELD) |

The disclosure-eligible fields this initial revision defines. This table is a
**Specification Required** registry:

| `disclosures` member | Committed-digest field (in `capsule.model_attestation.compute_attestation`) |
|---|---|
| `agent_input` | `agent_input_digest` |
| `agent_output` | `agent_output_digest` |

A `disclosures` member outside this table is non-conforming; a verifier
treats it as an unrecognized member rather than attempting to verify it.
An extension MUST add a digest-only Capsule field, register the member-to-
committed-digest-field pair, add format-4 vectors and increment their vector
version, and require producers to retain the original value for revelation.
This registry is currently limited to fields directly under
`capsule.model_attestation.compute_attestation`; widening it requires generic
path resolution in every implementation. The disclosure unit is the whole
registered member. CPB's salted-commitment mechanism, not this envelope,
governs selective disclosure of a sub-field. `capsule_id` is computed over
`capsule` alone and is unaffected by the presence or absence of any
`disclosures` member. See the companion draft for the full verifier checks
(digest recomputation and comparison).

### Commitment marks: a salted pair

Under the form `salted-pair/1`, a field that may be withheld is committed in the
record as `<field>_digest`: the JSON-DIGEST of the object `{"salt", "value"}`,
where the salt is at least 16 random bytes in lower-case hex and new for each
field of each record. The pair is kept outside the record. A reader who is given
the pair checks it against the digest; without the pair the field reads as
withheld. If the pair is lost, the value can no longer be shown.

A mark in `capsule.model_attestation.compute_attestation` names that form, one
per field. It is part of the Capsule, so `capsule_id` covers it.

| Member | Value | Field it describes |
|---|---|---|
| `agent_input_commitment` | `"salted-pair/1"` | `agent_input_digest` |
| `agent_output_commitment` | `"salted-pair/1"` | `agent_output_digest` |

A reader follows the mark strictly. With the mark, the disclosed member is a
`{"salt", "value"}` object and nothing else; without it, the disclosed member is
the bare value. A verifier checks the shape before it accepts a match: on a
marked field, a disclosed member that is not an object of exactly `salt` and
`value`, with `salt` as above, is a `disclosure_mismatch`, even when its digest
equals the committed one. A presentation type named below applies to `value`
inside the pair, after the pair has matched. A reader that does not know the
mark's value does not check the field against a disclosed member and reports
`disclosure_unchecked`, which is not a pass; it does not read the field as a bare
value. A withheld digest with no mark is read
as a digest of the value itself: a short value can be guessed from it, and a
reader that shows such a digest says so.

### Provisional: `agent_input` presentation types

**Held for ratification; not yet registered.** The Disclosure Envelope draft
defines no presentation types. A presentation type names a JSON shape for a
value revealed as the `agent_input` member, and adds checks a verifier runs on
that value after DE-3 has matched it against `agent_input_digest`. It never
changes DE-1 through DE-3, the digest, or `capsule_id`. A value of no
registered type is checked by DE-3 alone. Conformance vectors:
`vectors/minimum-necessary/`.

| Discriminator | Value | Checks after a DE-3 match |
|---|---|---|
| `agent_input_version: "1"` | `{"agent_input_version": "1", "presentations": [<SD-JWT presentation>, ...]}`: the SD-JWT presentations (RFC 9901) the agent received, each an issuer-signed JWT followed by the Disclosures transmitted, exactly as transmitted. On an unmarked field `agent_input_digest` is the JSON-DIGEST of this wrapper; on a marked one the wrapper is the pair's `value`. | A checker verifying a revealed `agent_input` of this type MUST verify each SD-JWT inside it: (1) the issuer-signed JWT's signature against the JWK carried for its `iss` (in an Evidence Bundle, the `sd-jwt-issuers/v1` extension); (2) the digest of each Disclosure, under the JWT's `_sd_alg`, against its `_sd` array; and (3) the set of disclosed claim names against the `revealed` list for that presentation's `vct` in the policy decision bound to the Capsule (in an Evidence Bundle, the `disclosure-policy-decisions/v1` extension). Without a policy decision, check (3) is reported as not evaluated, never as passed. A failed check is a finding on that disclosure; a value that failed DE-3 is not checked and is never presented as confirmed. |

## 11. `citation_purpose`

Defined in the Internet-Draft's Cross-record references section (`-04` and
later revisions). Governs the `citation_purpose` field of a `references[]`
entry — a Capsule's citation of a record outside its own `chain` scope (a
different producer or stream). Distinct from, and never a repurposing of,
CPB's own `purpose` field on a typed digest reference
(scitt-payload-binding), which selects among the digest contexts that an
artifact type's declaration defines.

| Value | Semantics |
|---|---|
| `acted_on` | The citing Capsule's action targeted, consumed, or was performed against the cited record's declared content. Not a custody claim. |
| `responds_to` | The citing Capsule addresses or answers the cited record without a same-stream chain relationship to it. |
| `ran_under` | The citing Capsule's action executed under the runtime environment and authority the cited record states — what ran, and under whose attestation. The cited record MAY be a different producer's (e.g. a hardware-attestation record from an attestation service). A grade the cited record carries for what it attests does not propagate to claims stated inside it. |
| `corroborates_source_time` | The citing Capsule's `references[]` entry cites, by digest, a signed or independently witnessed timestamp supporting a `provenance_mode` block's `source_asserted_at` claim. Defined in the Internet-Draft's Provenance mode section (`-05` and later revisions). The only citation this profile permits to raise `provenance_mode.time_rung` from `self_attested` to `witnessed`. |
| `counterparty_half` | The cited record is the counterparty's half of a two-party exchange, received and held by the citing node, which cites the counterparty's already-sealed Capsule by digest. How the citing node obtained and checked the cited half is outside this profile; the citation asserts custody of the cited record, not an observation of it. The citing node does NOT re-assert the cited half as its own observation — it records custody of an external half, never an action or outcome of its own. |
| `counterparty_inclusion` | The citing Capsule cites, by digest, a counterparty's inclusion proof and the checkpoint covering it — and that checkpoint's receipt when it is witnessed — for a counterparty half this node already holds under an earlier `counterparty_half` citation, one `references[]` entry per cited artifact. It exists because `log_coordinates` cannot be added to a Capsule after sealing, so inclusion evidence that arrives later is cited by a later record; the cited artifacts are stored as held artifacts, never entered into this node's chain. The citing Capsule chains to its own head via `follows` and never mutates the earlier `counterparty_half` citation: inclusion evidence is added by a new record, never by amending the custody record. |
| `checkpoint_equivocation` | The citing Capsule cites, by digest, two checkpoints whose signatures verify under one signing key, for one log and one size, with different roots, both held by the citing node, one `references[]` entry per checkpoint. It exists so that a node that relies on the contradiction holds a record it signed of the two checkpoints, instead of an unsigned local note. The citing Capsule's `model_attestation.compute_attestation` carries a `checkpoint_equivocation` object that names the pair, `held_digest` (the checkpoint the node held first) and `claimed_digest` (the contradicting one that arrived later), so the order of `references[]` does not say which is which, with `key_id`, `log_id` and `mmr_size` (the size at which the roots differ, which on a contradiction found through a checkpoint's link to its predecessor is that link's size, not the claimed checkpoint's own). Its `received_from` is the sender of the claimed checkpoint at first detection (later senders of the same pair are not recorded), a transport sender that is not necessarily the log's signer; its `detected_at` is when the pair was first detected, an RFC 3339 UTC time to the minute (seconds zero). This registration also defines the `checkpoint_equivocation` member of `compute_attestation` and its members; like other members it is producer testimony, and a verifier MUST NOT reject a Capsule for omitting it or for carrying it with unrecognized members. One record per unordered pair. The citing Capsule chains to its own head via `follows`. It states what the holder holds and grades no one. |
| `judged_from` | The citing Capsule records a judgment, by a model judge or a human expert, and the cited record is the evidence that judgment was made from, cited by digest: a Capsule's `capsule_id`, an Evidence Bundle digest, or a `composed/v1` composed digest. A judgment Capsule carries exactly one `judged_from` entry. It says what was judged; it does not say the verdict is correct, reproducible or re-derivable, and no grade the cited record carries passes to the verdict. The judged record is cited here and MUST NOT also be the citing Capsule's `chain.parent_capsule_id`. Defined in Judgment extension v1 (`x-judgment-v1`), company copy: https://github.com/action-state-group/actionstate/blob/main/spec/judgment-extension-v1.md |

**Boundary rule.** A citation to the producer's own same-stream `chain`
parent is never expressed via `references`/`citation_purpose`; a
`references` entry MUST NOT duplicate `chain.parent_capsule_id`. A
`counterparty_half` citation is compatible with this rule precisely because
it cites a FOREIGN half while the citing Capsule chains to its own LOCAL
head in `chain`: the two targets are different records, so nothing is
duplicated. The `chain.relation` to that local head remains the ordinary
same-stream link — `follows` when the record asserts nothing over that head
(§6, Internet-Draft `#hitl`); holding a foreign half is
carried entirely by the `references[]` entry and this `citation_purpose`,
never by minting a new `chain.relation` value (see the designated-expert
note below and §6).

**Designated-expert guidance (this registry).** `counterparty_half` is
registered here, on the citation axis, and deliberately NOT as a
`chain.relation` value (§6). The two axes answer different questions:
`chain.relation` describes the link to the citing Capsule's own same-stream
parent (§6), while a `citation_purpose` describes why the Capsule cites a
record outside that chain. Holding a counterparty's foreign half is a
citation, not a parent-link, so registering it as a `chain.relation` value
(for example a proposed `cites`) would conflate the two axes — the very
conflation the Internet-Draft's Cross-record references section forbids when
it states that a cross-stream citation "is a `references` entry with the
appropriate `citation_purpose`, not a new `chain.relation` value." The
record still carries an ordinary same-stream `chain.relation` to its own
head — `follows` when it makes no other claim over that head; the relation
asserts no outcome over the parent (§6), and the
custody-of-a-foreign-half meaning lives solely in this `citation_purpose`.
`counterparty_inclusion` follows the same discipline: later evidence about a
held half (its inclusion in the counterparty's log) is a further citation by
a later record, never an amendment of the record that first took custody.

## 12. `provenance_mode`

Defined in the Internet-Draft's Provenance mode section (`-05` and later
revisions). A MODE on the ordinary Capsule — never a distinct record type —
disambiguating a contemporaneous action record from a backfilled import of a
historical one. Distinct from, and never a repurposing of, the unrelated
top-level `provenance` member (§9 above, the `-02` dedup-rank signal): the
two names are deliberately different so that adding one never collides with
the other. **Optional**; absent implies `mode: "contemporaneous"`.

| `provenance_mode.mode` value | Semantics |
|---|---|
| `contemporaneous` | The default. The Capsule was produced close to when the action occurred; no import metadata is carried. |
| `backfilled` | The Capsule records an action that occurred before this Capsule was produced — a migration, reconciliation, or bulk historical import. REQUIRES `source_ref`, `source_asserted_at`, `import_batch`, and `imported_at` on the same block. |

`provenance_mode.mode` is a closed two-value enum, not itself
Specification-Required-governed (mirroring `assurance.attestation_mode`'s
treatment, Internet-Draft -05 §5.4): an unrecognized `mode` value is a
structural failure, not an informational finding, because downstream
evidence-sufficiency logic depends on being able to tell the two modes
apart.

`provenance_mode.time_rung` (OPTIONAL; MUST be absent unless `mode` is
`"backfilled"`) is `self_attested` or `witnessed`, ordered
`self_attested` < `witnessed` for overclaim detection — the same
never-grades-up discipline as `attestation_mode` / `ledger_mode` /
`cross_party_rung`. Absent implies `self_attested`. A producer MUST NOT
claim `witnessed` without a `references[]` entry carrying
`citation_purpose: "corroborates_source_time"` (§11 above).

## 13. Evidence Bundle kind

Defined in `draft-mih-zhang-agent-disclosure-bundle`,
"Evidence Bundle Object". This is a **Specification Required** registry.
It identifies a neutral presentation and verification container, not a Capsule
payload type.

| Value | Semantics |
|---|---|
| `evidence-bundle/v2` | Version 2 AAC Evidence Bundle, with `bundle_version: "2"`. |

## 14. Evidence Bundle extension kind

Defined in `draft-mih-zhang-agent-disclosure-bundle`,
"Typed Extensions". This is a **Specification Required** registry. The
`extensions` object's member name is the registered kind. Its registered
specification defines that extension's block shape and semantic checks; the
neutral bundle core does not interpret it. A private `x-`-prefixed kind is not
registered.

| Value | Semantics |
|---|---|
| `producer-key/v1` | `{"public_key": "<64 lowercase hex>"}`: the declaring producer's Ed25519 public key, one key per block, defined in the Evidence Bundle draft (`-01` and later), "The producer-key/v1 Extension". Covered by the bundle digest like every extension. A verifier uses it only to classify a countersignature whose `signer.key_id` equals it as not independent (a self-countersignature). It can only downgrade an entry to not independent, never upgrade one, and it is not an identity or authority claim. The key is the Ed25519 key a producer countersigns with. A producer that signs its records with ML-DSA declares no ML-DSA key here; a later countersignature type that admits other algorithms defines its own declaration. A malformed block is ignored and does not fail the Bundle. |
| `record-keys/v1` | `{"cose_keys": ["<lowercase hex COSE_Key>"]}`: the ML-DSA-65 and ML-DSA-87 public keys (at most 16) that record signatures in this Bundle name, defined in the Evidence Bundle draft (`-05` and later), "The record-keys/v1 Extension". Covered by the bundle digest like every extension. A verifier takes a carried key only when its thumbprint equals the envelope's `kid`, says whether a key came from the Bundle or its caller, and never fails a record or the Bundle because of the block. It says nothing about whose a key is and takes no part in independence or trust decisions. |
| `composed/v1` | `{"members", "observers", "joins"?, "not_requested"?, "missing"?, "composed_digest"}`: a composition of several responders' Evidence Request outcomes, defined in the Evidence Bundle draft (`-01` and later), "The composed/v1 Extension". Each member records one responder's outcome (`artifact`, `refusal` or `absence`), the observer that produced it and its digest; each observer has a `role` and an opaque `custody_domain`; each join declares a linkage basis and a state (`agree`, `mismatch`, `unjoined` or `one_sided`) that a verifier re-derives. `composed_digest` is SHA-256 over the JCS form of the member, observer, join and `not_requested` declarations (member bodies and `missing` excluded). A verifier reports composition closure (every member present or declared missing) separately from each member Bundle's own three claims, and reports two agreeing members in one custody domain as redundant, not corroborating. Conformance vectors: `vectors/bundle/composed/`. |
| `parent-log-witness/v1` | `{"log_id", "size", "salt", "index", "path", "earlier"?, "parent"}`: a chain from the Bundle's checkpoint, or an earlier checkpoint of the same log (`earlier`, with a consistency proof), through a salted leaf of a Merkle tree whose root is an entry of a parent log signed by the same key (`parent`: its checkpoint, the entry's index and inclusion proof, and the witness receipts over the parent checkpoint), defined in the Evidence Bundle draft (`-03` and later), "The parent-log-witness/v1 Extension". A verifier checks every link, reports one finding per broken link, and computes the extent (entries witnessed of entries in the log) itself; a receipt over the parent checkpoint is never reported as one over the Bundle's checkpoint. Only a failure gates. Conformance vectors: `vectors/bundle/parent-log-witness/`. |
| `contract-report/v1` | `{}`: a closed empty object, defined in the company copy of `contract-report-v1.md` with the schema `schemas/contract-report-v1.json`. A producer's opt-in to the contract-report view of a verified Evidence Result (`spec/evidence-result-v0.md`): the Result's sealed aggregate first, then one row per (`contract_ref`, `requirement_ref`) with its claims counted by verdict, each claim keeping its tier, grade and carrier status. The block carries no words, data, grouping or flags; the words come from the rendering module's wording pack, never from the bundle. A block that is not an empty object is declined: the kind is not engaged. Earlier unregistered display kinds that it replaces are listed in the deprecation table below. |

A company-specific row model such as `report/v1` is an extension only when
its independently available specification is registered; this registry does
not define that row model.

### Deprecated: earlier display kinds

**Deprecation table.** These kinds are deprecated aliases of `contract-report/v1`. This
repository's TypeScript readers of them and their extension interpreters are removed in ts
0.8.0; it carries no built-in card or manifest for them. A producer SHOULD NOT write them.

| Kind | Deprecated in | Removed in |
|---|---|---|
| `outcome-report/v1` | ts 0.6.0, go v0.12.0 | ts 0.8.0, which removes its TypeScript reader (`outcome-report-presentation.ts`) and its extension interpreter. Its Go reader and built-in manifest left this repository with `go/presentation` and are not removed by a Go release here. |
| `eu-ai-act-compliance/v1` | ts 0.6.0, go v0.12.0 | ts 0.8.0, which removes its TypeScript reader (`compliance-presentation.ts`) and its extension interpreter. The removal waited for a Result revision that carries applicability; Results now do (`spec/evidence-result-v0.md` §4.3). Its Go reader and built-in manifest left this repository with `go/presentation` and are not removed by a Go release here. |

### Provisional: minimum-necessary extension kinds

**Held for ratification; not yet registered.** The Evidence Bundle draft
(`-01`) names these two kinds as provisional and does not define them. They carry what a
checker needs to verify a revealed `agent_input` of presentation type
`agent_input_version: "1"` (§10) and the disclosure-policy constraint record
that binds it. Like every extension they are covered by the bundle digest; a
verifier that does not implement them reports them as uninterpreted.
Conformance vectors: `vectors/minimum-necessary/`.

| Value | Semantics |
|---|---|
| `disclosure-policy-decisions/v1` | `{"<capsule_id>": <policy decision>, ...}`, one entry per Capsule in `records` that recorded a disclosure-policy check. A policy decision names fields, never their values: `{"policy_decision_version": "1", "policy_id", "policy_version", "agent", "role", "subject", "sources": [{"vct", "revealed": [<name>, ...], "withheld": [<name>, ...]}], "decided_at"}`, where `subject` holds correlation handles only. Its JSON-DIGEST MUST equal the `evidence_digest` of a constraint record in that Capsule's `constraints`. A verifier reports, per Capsule, the matching record's `result`, or that no constraint record carries the digest; it locates the record by `evidence_digest`, not by its labels. A key naming no supplied record is a finding. Checking the revealed list against a revealed `agent_input` is the §10 presentation-type check. |
| `sd-jwt-issuers/v1` | `{"<iss>": <JWK>, ...}`: for each SD-JWT issuer whose presentations appear in a revealed `agent_input` of presentation type `agent_input_version: "1"`, the public key (RFC 7517, public members only) under which that issuer's JWTs are verified. Verification is offline; the verifier fetches no issuer metadata. The key states which key signed, not who the issuer is. An entry carrying private key members is malformed and is ignored. |

The constraint record these kinds bind to is not registered; constraint `id`,
`check_type` and `method` are the producer's own names (see "No registry"
below); a prefix is the producer's choice. Example, with a reverse-DNS prefix:

```json
{"id": "org.example.disclosure_policy", "check_type": "org.example.minimum_necessary",
 "method": "org.example.sd_jwt_presentation", "result": "pass", "severity": "high",
 "blocking": true, "evidence_digest": "<JSON-DIGEST of the policy decision>"}
```

`result` is `pass` when the transmitted Disclosure set equals the decision's
`revealed` lists, `fail` when it does not (the action is then `blocked`), and
`n/a` when no decision applied. `blocking: true` records that the action would
not have run had the check failed.

### composed/v1 join basis values

Defined in the Evidence Bundle draft, "Joins": the `composed/v1` join basis is a
closed list. `-01` lists `pre_agreed_identifier` and `shared_artifact_digest`, each
with a derivation, and `issued_receipt` and `same_interval`, reserved for a later
specification. **`-02` registers `controller_binding`** with its derivation, and
defines the controller binding record it rests on ("Controller Binding Records").
A `-01` verifier reads a block that carries it as malformed, so a producer MUST NOT
put it in a `composed/v1` block until `-02` is posted; from then on it MAY. Until
then, the binding is used beside the composition, under issuer independence
(`spec/interop-profile-v3.md` §6.7.4). Conformance vectors:
`vectors/bundle/composed-controller-binding/` (the join) and
`vectors/controller-binding-v0/` (the binding record under issuer independence).
**`-03` registers `same_key`** with its derivation, and defines the History
member ("History Members"), which `controller_binding` and `same_key` also
derive with. A `-02` verifier reads a block that carries `same_key` as
malformed, and a `history` member as one that carries no body (a
composition-closure failure), so a producer MUST NOT put either in a
`composed/v1` block until `-03` is posted; from then on it MAY. Conformance
vectors: `vectors/bundle/composed-history/`.

| Value | Defined by | Semantics |
|---|---|---|
| `pre_agreed_identifier` | `-01` | `pointer` selects a string in each root record; linked when SHA-256 of its UTF-8 octets equals `identifier_digest` on both sides. |
| `shared_artifact_digest` | `-01` | `pointer` selects a digest string in each root record; linked when the two values are identical. |
| `issued_receipt` | `-01`, reserved | No derivation: a verifier reports the join `not_derivable`. |
| `same_interval` | `-01`, reserved | No derivation: a verifier reports the join `not_derivable`. |
| `controller_binding` | `-02` | `identifier_digest` is the binding digest of a controller binding record delivered beside the block (SHA-256 of the UTF-8 JCS of the record without `sigs`). The two members are linked when a delivered record with that digest applies to the two members' keys: it is well formed, both keys signed it under a method the verifier implements, each member's T is in its window, and no received revocation statement applies at or before either. Under `-02`, `pointer` selects a key identifier in each member root record and T is that record's `timestamp`. From `-03` each member's key and T come from its "Member keys" (a History's join view, an empty-history Bundle's checkpoint signer, a root record's verified producer signature, or for an unsigned root record the checkpoint signer when the record's identity and own membership hold, at the checkpoint's time); a key is never read from a value the record states, `pointer` is optional and, when present, must select that key, and every join reports each member's key source. No record with that digest, only well-formed ones under a method the verifier does not implement, a join without `identifier_digest`, or a member with no key is `not_derivable`; any other record with that digest that does not apply (malformed, not signed by both keys, other keys, outside its window, revoked) leaves them `unjoined`. A `controller_binding` join that derives `agree` is redundant, never corroborating. The binding proves control of both keys at its ceremony, never who holds them. |
| `same_key` | `-03` | No `pointer`, `identifier_digest` or `compare`. Each member's key is its "Member keys" key (a History member's envelope `responder` once its envelope and anchor checkpoint verify; a member Bundle's root record's verified producer signature key; for an unsigned root record, the Bundle's checkpoint signer when the record's identity and own membership hold; an empty-history Bundle's checkpoint signer), never a value the record states; the members are linked when the two keys are equal, and every join reports each member's key source. A member without a key is `not_derivable`, except a refusal or absence, which the state rules decide. Against an empty-history Bundle, linked is `one_sided`. A `same_key` join that derives `agree` is redundant, never corroborating. It states that one key signed, logged or answered for both members, never that a History counts the other member's record. |

### composed/v1 carried signature profiles

Defined in the Evidence Bundle draft `-03`, "Carried Signature Profiles". These
are opt-in profiles in which a verifier checks the signature of a refusal or an
artifact response that a `composed/v1` member carries. The carried object does
not name its profile; which members it carries decides. A verifier that reports
which profile it checked a signature under names the profile by its identifier.
A verifier that implements none of these profiles reports every carried
signature as `signature_unverified`. Each identifier is versioned, and a change
to a signing input is a new identifier. Conformance vectors:
`vectors/bundle/composed-signature-profiles/`.

| Identifier | Name | Signature and signing input (UTF-8 of RFC 8785 JCS) |
|---|---|---|
| `three-member-refusal/v1` | three-member refusal signature | A refusal that carries `sig`, no `signature` and no `policy_digest`. `sig` under `key_id` over `{issued_at, reason, request_digest}`, the signing input of an `evidence-interop/3` refusal with no `policy_digest` in the Minimum Evidence Interoperability Profile (`spec/interop-profile-v3.md`), Section 6.3, the document the draft cites as EVIDENCE-INTEROP. A refusal that carries `sig`, no `signature` and `policy_digest` (an `evidence-interop/3` refusal can sign it) is in none of these profiles and is `signature_unverified`. |
| `whole-refusal/v1` | whole-refusal signature | A refusal that carries `signature`, or does not carry `sig`. `signature` under `key_id` over the refusal without `signature`. |
| `digest-bound-artifact-response/v1` | digest-bound artifact response signature | A response that carries no `responder`. `sig` under `key_id` over the five members `request_digest`, `anchor`, `artifact_kind`, `artifact_digest` and `issued_at`, plus `type` `evidence-artifact-response/v1`, which the verifier supplies. |

### Provisional: controller binding key types and signing event kind

**Held for ratification; not yet registered.** `spec/controller-binding-v0.md`
(an informational document, not an Internet-Draft) names the type of each key a
binding record binds (§3.3) and how each type signs (§4.1). A record without
`key_types` binds two `ed25519` keys. A verifier that meets a token it does not
know reports the record's signatures `NOT_CHECKED` and does not use it. The
Nostr event kind is chosen from the kinds no NIP lists and is not registered
with the NIPs (that document's CB-8). Conformance vectors:
`vectors/controller-binding-v0/`.

| Value | Semantics |
|---|---|
| `ed25519` | Key type. The key identifier is a raw Ed25519 public key (RFC 8032); the key signs with Ed25519 over the signed octets. |
| `bip340` | Key type. The key identifier is a BIP-340 x-only secp256k1 public key, as a Nostr identity is; the key signs a Nostr event (NIP-01) of kind 3374, with no tags, whose `content` is the signed object's version and the SHA-256 of its signed octets (`<version>:<digest>`); `sig` carries the event's `created_at` and its BIP-340 signature. |
| `p256` | Key type. The key identifier is a P-256 public key in the SEC 1 compressed form, 66 lowercase hexadecimal characters starting `02` or `03`; the key signs with ECDSA P-256 and SHA-256 over the signed octets, and `sig` is r and s, 32 octets each, as 128 lowercase hexadecimal characters, with s at most n/2 (low-S). |
| `3374` | Nostr event kind of the `bip340` signing event. Its events are signatures over one binding record or revocation statement, and are not published. |

### Provisional: person signature key types

**Held for ratification; not yet registered.** `spec/person-signature-v0.md`
(an informational document, not an Internet-Draft) names the kind of key that
made a person signature in `key_type` (§3.2). A verifier that meets a token it
does not know reports that person signature `NOT_CHECKED`, and it never reads
as signed by the person. A key type is added only by a revision of that
document, and only for a key that the person holds and that the agent's
runtime cannot use without the person present. Conformance vectors:
`vectors/person-signature-v0/`.

| Value | Semantics |
|---|---|
| `webauthn` | Key type. The key is a WebAuthn credential's public key, as `{alg, spki}` with COSE algorithm -7 (ES256) or -8 (EdDSA); it signs by a WebAuthn assertion whose challenge is the UTF-8 octets of `person-signature/0:<record_digest>`. |

## 15. Evidence Bundle countersignature type

Defined in `draft-mih-zhang-agent-disclosure-bundle`,
"Countersignatures". This is a **Specification Required** registry. It names
the encoding and verification rules for a signature by a party other than the
bundle producer over the bundle digest.

| Value | Semantics |
|---|---|
| `cose-sign1` | A tagged COSE_Sign1 whose attached payload is the raw 32-byte bundle digest, as defined by the Evidence Bundle draft. |
| `countersign/v1` | The JSON entry `{type, signer, over, statement, signature, receipt?}` defined in the Evidence Bundle draft, "The countersign/v1 Entry": an Ed25519 signature over the bundle digest, the signer, and the countersigner's statement of the checks it recomputed, each with one of five results. |

### Countersignature verification states (informational)

These are the words capsule-cli prints for a `countersignatures[]` entry, listed
here as the one spelling of each state. No Bundle member carries them and a
producer never writes one, so they are not values of the registry above. The
Evidence Bundle draft (`-01` and later; wording as of `-05`), "Bundle Digest and Countersignatures" and
"Verifying a countersign/v1 Entry", defines each entry state in prose; the
second column gives its term. Other verifiers spell some states differently
today.

| Token | Draft term | Meaning |
|---|---|---|
| `invalid` | `invalid` | A `countersign/v1` entry whose `over` differs from the recomputed bundle digest, or whose `signature` fails under `signer.key_id`. Its checks are not shown as results. |
| `unverified` | `unverified` | An entry of a `type` the verifier does not implement, including the reserved `cose-sign1` slot. It changes no other result. |
| `not_independent` | `not independent` | `over` matches, the signature verifies, and `signer.key_id` is a key of the producer ("Self-Countersignature"). |
| `unresolved_signer` | `unresolved signer` | `over` matches, the signature verifies, `signer.key_id` matches none of the producer's keys (so it is tied to no record key in this Bundle), and the key is in no directory the verifier consulted. |
| `resolved` | `resolved` | `over` matches, the signature verifies, `signer.key_id` matches none of the producer's keys, and the key is found in a directory the verifier consulted. |

Neither `unresolved_signer` nor `resolved` says the signer is independent
of the producer: the draft (`-05`) says a verifier MUST NOT describe either
as independent.

The draft names no state for a Bundle with no `countersignatures` entries;
capsule-cli prints `none` for it.

capsule-cli reports the `receipt` of an entry that is `not_independent`,
`unresolved_signer` or `resolved` separately, as one of the words below. The
draft names only the second.

| Token | Meaning |
|---|---|
| `verified` | The receipt was checked against the entry's `statement` and verified. |
| `unverified` | A receipt is present and was not verified, either because the verifier cannot check it or because the check failed. |
| `absent` | The entry carries no receipt. Its absence does not invalidate the entry. |

## 16. Evidence Request derivation

Defined in `draft-mih-agent-evidence-request`, "Derivation-Scoped
Disclosure" and IANA Considerations ("Evidence Request Derivations"). This is a
**Specification Required** registry. A token is lowercase ASCII,
underscore-separated, with a `/N` version suffix. A derivation's declared field
set bounds what its result reveals; a responder unwilling to disclose that set
refuses rather than truncating the result.

| Token | Description | Declared fields |
|---|---|---|
| `history_card/1` | Checkpoints, receipts, and consistency proofs for a stream. | None (no record content). |
| `history_card/2` | The stream's first checkpoint, checkpoints 1, 2, 4, 8 and so on positions back from the anchor, and the latest window, each with its receipts and the consistency proof from the one listed before it. | None (no record content). |
| `record_payload/1` | The payload a record's header commits, with the record, its header and its inclusion proof. Defined in the Evidence Request draft (`-05` and later), "The Record Payload". | The payload, the record as committed and its header (full tier). |

### Deprecated derivations

**Deprecation table.** Deprecation is a status of a registry entry, recorded here. It
changes no definition: each token below stays registered, its row above stands, its defining
specification still says how a card is built and verified, and a card under it still verifies.
A deprecated derivation is kept for the cards that exist and the readers that check them; a
requester choosing a derivation for a new request uses the one in "Ask instead" once the row
names one, except for a use the row says still asks for the deprecated derivation. A row elsewhere in this registry that cites a deprecated
token in a definition, such as §19's `key-continuous-since`, keeps its meaning.

| Token | Deprecated | Ask instead | What still holds |
|---|---|---|---|
| `history_card/1` | 2026-11, as an asked form | `history_card/2` [ER "The History Card"] | A responder may still answer it. It stays the history card an Inference-Service History answer embeds (the company copy of `inference-service-history-profile-v0.md` §5.2, `embeds` `history_card/1`), byte-identical to the `history_card/1` artifact, and a requester comparing that embedded card with the standalone artifact still asks for `history_card/1` at the same anchor (§5.2). |

### Provisional: minimum-necessary report

**Held for ratification; not yet registered.** Conformance vectors:
`vectors/minimum-necessary/` (`bundle-external-auditor` is the result shape).

| Token | Description | Declared fields |
|---|---|---|
| `minimum_necessary_report/1` | Per Capsule in the subject: which fields the agent was handed, under which policy, and whether the disclosure-policy check passed. | For each Capsule: its `disclosure-policy-decisions/v1` entry (§14: policy id and version, agent, role, subject handles, and per `vct` the `revealed` and `withheld` name lists) and the constraint record whose `evidence_digest` equals that entry's JSON-DIGEST (`id`, `check_type`, `method`, `result`, `blocking`, `evidence_digest`). No field values: no `disclosures` member, SD-JWT, Disclosure, or salt. |

The result is an Evidence Bundle (`evidence-bundle/v2`) over the subject's
Capsules carrying the `disclosure-policy-decisions/v1` extension, with
`completeness.suppressed_fields` naming `agent_input` and `agent_output` and no
`disclosures` member. The Capsules, completeness certificate and checkpoint are
digests-tier material, not part of the declared field set.

## 17. Evidence Layer epistemic type

Defined in `draft-mih-agent-evidence-layer`, "Epistemic Type" and IANA
Considerations ("Evidence Layer Epistemic Types"). This is a
**Specification Required** registry. A token is lowercase ASCII,
underscore-separated. It states how a record's content came to be known, is
assigned once at commit, and is never upgraded. It is a different axis from
`domain` (§8), which states what kind of act a Capsule records.

| Token | Semantics |
|---|---|
| `observed_event` | Directly observed by the recording system or actor. |
| `system_of_record_fact` | Asserted by an external system of record. |
| `producer_claim` | Asserted by the record's own producer, unverified by the store. |
| `human_report` | Asserted by a human, not machine-observed. |
| `semantic_judgment` | A judgment or classification reached by interpretation, not direct observation. |
| `derived_metric` | A value computed or aggregated from other records. |
| `adjudication` | A ruling on a matter that was disputed or required judgment. |
| `obligation_reference` | A reference to an obligation the record does not itself discharge. |

## 18. Evidence Layer link type

Defined in `draft-mih-agent-evidence-layer`, "Typed Links" and IANA
Considerations ("Evidence Layer Link Types"). This is a **Specification
Required** registry. A link is a typed, directed reference from one
evidence-store record to another, identified by the target's digest, and
never mutates its target. This registry is distinct from `chain.relation`
(§6) and `citation_purpose` (§11), which govern fields inside a Capsule; the
token `supersedes` is registered in both this registry and §6, and neither
registration defines the other. `amends` and `resolves` (added by
`draft-mih-agent-evidence-layer-01`) are likewise not `chain.relation` values:
§6 anticipates `amends` as a possible future `chain.relation` registration,
which would be a separate registration, and lists `resolves` only as a legacy
spelling. Contradiction is carried as `rebuts`; there is no `contradicts` link
type.

| Token | Semantics |
|---|---|
| `cites` | The carrying record depends on the target's committed content. |
| `adjudicates` | The carrying record renders a judgment about the target's claim. Its `epistemic_type` is `adjudication`. |
| `supersedes` | The carrying record replaces the target's content for current use, without mutating it. |
| `amends` | The carrying record changes part of the target's content for current use, without mutating it; the rest stands. Added in `-01`. |
| `acknowledges` | The carrying record states its author has seen and holds the target: receipt, not agreement. |
| `rebuts` | The carrying record disputes the target's claim. |
| `disputes` | The carrying record submits the target's claim, for decision, to a resolving process it names. Not `rebuts`; does not change a Close's status. Added in `-01`. |
| `resolves` | The carrying record is a resolving process's decision on one record carrying `disputes`, naming the same process. Added in `-01`. |
| `closes` | The carrying record binds a range or set of records as reconciled. |

## 19. Predicate

A predicate is what a verifier reports across record families: that an action was performed, a
payment settled, a record disputed. A record of one family and a record of another can support
the same predicate, each as its source. This section is a table, not a registry (see the
document header): it has no registration policy, and it becomes a specification when a second
implementation asks for one. It defines no statement schema per `record_type`. Each row names
its sources by the section that defines them, and a verifier reads each source by that section's
own rules.

The columns are:

- **Predicate** and **Version**: a predicate is named by the pair. A change to a row's sources,
  unit or work class, a revision named below included, is a new version of the predicate, and
  the earlier row stays.
- **Allowed sources**: the records the predicate may rest on.
- **Unit**: what one instance of the predicate is about.
- **Work class**: how its result is reached, as one of the two `tier` values of
  `spec/evidence-result-v0.md` §1: `recomputed` (mechanically, from the cited records) or
  `judged` (by a model or human judge applying judgment to them).

Sources are cited at these revisions, each the file of that name in `spec/`: ID,
`draft-mih-scitt-agent-action-capsule-05`; BA, `draft-mih-agent-bilateral-attestation-03`; EL,
`draft-mih-agent-evidence-layer-00`; ER, `draft-mih-agent-evidence-request-02`; SR,
`draft-mih-agent-settlement-records-00`. Other tags: IP, `spec/interop-profile-v3.md`; AD,
`spec/adapters/README.md`. A section number without a tag is a section of this document.

**An undeclared predicate is not checked.** A verifier reports a predicate that this table does
not list at the version asked about as `NOT_CHECKED` (IP §7.1): never `PASS`, and never `FAIL`
for that reason alone.

| Predicate | Version | Allowed sources | Unit | Work class |
|---|---|---|---|---|
| `performed` | `1` | A Capsule whose `verdict_class` is `executed` (ID §5.5.1) and whose derived `effect_mode` is `confirmed`, reported with its `effect_attestation` grade (ID §5.3). `dispatched_unconfirmed`, the mode of a `failed` or `reverted` effect included, does not support it: the effect was dispatched, not confirmed (ID §5.3, §5.5.2). The Capsule may be the counterparty's half, held under `citation_purpose` `counterparty_half` (§11), which records custody of it, not an observation by the holder | one action: one Capsule | `recomputed` |
| `acknowledged` | `1` | A BA acknowledgment (BA "Conventions and Definitions"; "The Bilateral Exchange", move 4). An EL record carrying an `acknowledges` link (EL "Typed Links"; §18). An IP acceptance receipt (IP §11.1.4). Each records receipt only, never agreement or acceptance (IP §11.1.6) | one record, the one acknowledged, named by its digest | `recomputed` |
| `settled` | `1` | A payer-observed and a payee-observed SR leg citing one terms leg, in payment state `agreed` with the agreed `status` `settled` (SR "Payment State", "Status Values and ISO 20022"). A one-sided state (`payer_stated`, `payee_stated`) is a stated claim, never `agreed` (SR "Payment State"). A settlement predicate that an accepted adapter declaration lists (AD §1 item (d), §3) | one payment: one terms leg, or the object the declaration covers. Amounts are SR amount triples (SR "Amounts") | `recomputed` |
| `refunded` | `1` | A payer-observed and a payee-observed SR leg citing one terms leg, joined as for `settled`, whose agreed `status` is `reversed`: a payment that had settled, reported as returned or reversed (SR "Status Values and ISO 20022"). SR does not call this a refund | one payment, as for `settled` | `recomputed` |
| `disputed` | `1` | An IP `disputes` lifecycle statement whose finding is `lifecycle_effective` and whose target is the disputed record (IP §11.2.1, §11.2.2, §11.2.4). It holds whether the dispute is open or resolved, and the verifier shows the dispute's status with it (IP §11.2.6). A `rebuts` statement is not a dispute (IP §11.2.1) | one `disputes` statement, about one target record | `recomputed` |
| `controls-domain` | `1` | A supported predicate of an accepted adapter declaration (AD §1 item (d), §3) that names a key and an origin: the checkout predicate of `spec/adapters/ucp-v0.md` §3 (d), a key in the key set served at the business origin's `/.well-known/ucp`, fetched live or as of when it was retained; or X4 of `spec/adapters/x402-v0.md` §8, a key authorized for the service at `resourceUrl` as of the receipt's `issuedAt`, by the approach the relying party's policy picks (`spec/adapters/x402-v0.md` §5.3), with the checks X4 requires `PASS`. It holds only what that predicate states, never that the origin is the party the relying party means (`spec/adapters/ucp-v0.md` §3 (d)) | one key and one origin, as of the time the predicate states: when the key set was read for the ucp-v0 predicate, `issuedAt` for X4 | `recomputed` |
| `key-continuous-since` | `1` | The checkpoints and consistency proofs of an evidence stream from its first checkpoint (ER "The History Card", `history_card/1`; §16), each checkpoint checked for its log identity (IP §6.2.1). | one evidence stream, named by its log identity (`iss`, `sub`; IP §6.2.1), and the time from which it is continuous | `recomputed` |
| `answered-within-deadline` | `1` | An ER request that carries a `deadline` (ER "Deadline"; IP §6.1), with the envelope (IP §6.2) or signed refusal (IP §6.3) that answers it, compared by `issued_at`. The requester's absence record, whose `window` closes at the deadline, shows only that no answer was received in that window, never that none was sent (IP §6.4; ER "Recorded Absence") | one evidence request, named by its request digest | `recomputed` |

**Open points.** Where no AAC document defines a value, the row states only what it needs:

- **Work class.** No AAC document defines a work class. The column uses the `tier` values above. A
  finer class, such as the native requirement's `backward_verdict` values (IP §11.3.4), is open.
- **Unit.** No AAC document defines one unit across record families, and one deal joins records of
  several rows. How a row's unit maps to a deal is open.
- **A source the row does not list.** Whether a predicate read from such a source is
  `NOT_CHECKED`, as an undeclared predicate is, is open.
- **`performed`.** A BA action attestation is not a source. Its disposition `executed` (BA "The
  Bilateral Exchange", move 3) carries no effect state, so it cannot show a confirmed effect, and
  BA fixes no wire encoding for it, so a verifier has no defined bytes to recompute it from.
  Whether a later BA revision that carries both makes it a source is open.
- **`refunded`.** SR puts refunds and partial payments out of scope (SR "Terms", "Open Issues"),
  and defines no citation from a refund, recorded as a separate settlement with the roles
  reversed, to the payment it returns. How a refund is identified is open. Until then the row
  rests only on `reversed`.
- **`controls-domain`.** No AAC document defines a record that a key holder controls a domain.
  The row rests only on adapter predicates that name a key and an origin. A source format of its
  own, such as a DNS record, is open.
- **`key-continuous-since`.** No AAC document binds a key to a stream. A checkpoint is signed by
  the key its `kid` names, which the relying party's policy accepts for the log identity, and that
  key need not be the responder's (IP §6.2.1). Which key the predicate names, and how that key is
  bound to the stream, are open.
- **`answered-within-deadline`.** `issued_at` is the responder's own signed statement of when it
  issued the answer (IP §6.2, §6.3). AAC defines ordering evidence for an acceptance (IP §11.1.5),
  not for an answer. Whether a signed refusal before the deadline, such as `deadline_unmet` (ER
  "Deadline"), counts as an answer is open.
- **`delivered`.** `delivered` is undeclared until its row is added.

## 20. Evidence Layer retention state

Defined in `draft-mih-agent-evidence-layer-01`, "Retention States" and IANA
Considerations ("Evidence Layer Retention States"). This is a
**Specification Required** registry. A token is uppercase ASCII,
underscore-separated. It states whether, and how, a record's payload can
currently be resolved to bytes. `UNDISCLOSED` requires `policy_uri`, a URI
(not a relative reference) naming the policy under which the state is not
disclosed; an `UNDISCLOSED` state without one is malformed.

| Token | Semantics |
|---|---|
| `AVAILABLE` | The payload can be resolved under current policy. |
| `PARTIAL` | Only some fields or preimages of the payload remain. |
| `WITHHELD` | The payload may exist but the requester is not authorized. A policy refusal, not a claim the payload is gone. |
| `DELETED` | The payload was intentionally destroyed or has expired. |
| `LEGAL_HOLD` | Deletion of the payload is suspended by policy or legal requirement. |
| `UNDISCLOSED` | The store does not state the payload's retention state, under the policy `policy_uri` names. Neither a claim that the payload exists nor that it does not. Requires `policy_uri`. Added in `-01`. |

## No registry

The following vocabularies are deliberately **not** registries of this document:

- **COSE algorithms** — by reference to the IANA
  [COSE Algorithms](https://www.iana.org/assignments/cose/cose.xhtml#algorithms)
  registry (Internet-Draft §12, "No new registry").
- **Constraint `id` / `check_type` / `method`** — the producer's own names
  (Internet-Draft §9.1): none is seeded or reserved, and a bare name may be used.
- **`compliance.framework_tags`, `assurance.sources[].kind`** — governed by the
  namespacing convention (Internet-Draft §9.1): bare names are reserved for the
  seeded values; new values use a URI or reverse-DNS prefix.
