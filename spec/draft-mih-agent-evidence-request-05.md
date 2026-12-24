---
title: "Requesting Verifiable Evidence: Messages and an HTTP API"
abbrev: "Evidence Request"
docname: draft-mih-agent-evidence-request-05
date: 2026-12-23
category: info
submissiontype: IETF
ipr: trust200902
area: Security
keyword:
  - transparency
  - audit
  - evidence
  - HTTP API
stand_alone: yes
pi: [toc, sortrefs, symrefs]

author:
 - ins: S. Mih
   name: Steven Mih
   organization: Action State Group, Inc.
   email: spec@actionstate.ai

normative:
  RFC2119:
  RFC8174:
  RFC3339:
  RFC8032:
  RFC8259:
  RFC8785:
  RFC8949:
  RFC4648:
  RFC8246:
  RFC8615:
  RFC9110:
  RFC9111:
  RFC9290:
  RFC9421:
  RFC9457:
  RFC9530:
  RFC9679:
  RFC9864:
  RFC9964:
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    author:
      - org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      FIPS: "204"
      DOI: 10.6028/NIST.FIPS.204
    target: https://doi.org/10.6028/NIST.FIPS.204
  A2A:
    title: "Agent2Agent (A2A) Protocol Specification"
    target: https://github.com/a2aproject/A2A/blob/v1.0.1/docs/specification.md
    author:
      - org: A2A Project
    date: false
    refcontent: Version 1.0.1
  MCP:
    title: "Model Context Protocol Specification"
    target: https://modelcontextprotocol.io/specification/2026-07-28
    author:
      - org: Model Context Protocol
    date: 2026-07-28
  MCP-EVENTS:
    title: "SEP-3415: Events Extension"
    target: https://modelcontextprotocol.io/seps/3415-events-extension
    author:
      - ins: P. Alexander
        name: Peter Alexander
    date: 2026-10-05
    refcontent: "Status: Final, as of commit d0a2822daf2abd9b22c822a1e28af938b1a93320"

informative:
  RFC7252:
  RFC9205:
  RFC9942:
  RFC9943:
  RFC10103:
    title: "Supply Chain Integrity, Transparency, and Trust (SCITT) Reference APIs"
    author:
      - ins: H. Birkholz
        name: Henk Birkholz
        org: Fraunhofer SIT
      - ins: J. Geater
        name: Jon Geater
        org: Bowball Technologies Ltd
      - ins: A. Delignat-Lavaud
        name: Antoine Delignat-Lavaud
        org: Microsoft Research
    date: 2026-12
    seriesinfo:
      RFC: "10103"
      DOI: 10.17487/RFC10103
    target: https://www.rfc-editor.org/info/rfc10103
  I-D.mih-agent-evidence-layer:
    title: "Evidence Layer"
    seriesinfo:
      Internet-Draft: draft-mih-agent-evidence-layer-01
    author:
      - ins: S. Mih
        name: Steven Mih
    date: 2026-11
    refcontent: Work in Progress
  I-D.mih-scitt-agent-action-capsule:
    title: "An Agent Action Capsule Profile for SCITT"
    seriesinfo:
      Internet-Draft: draft-mih-scitt-agent-action-capsule-07
    author:
      - ins: S. Mih
        name: Steven Mih
    date: 2026-12
    refcontent: Work in Progress
  I-D.mih-scitt-checkpointed-local-log:
    title: "The Checkpointed Local Log (CLL)"
    seriesinfo:
      Internet-Draft: draft-mih-scitt-checkpointed-local-log-04
    author:
      - ins: S. Mih
        name: Steven Mih
    date: 2026-12
    refcontent: Work in Progress
  NOSTR-MAILBOX:
    title: "Nostr Mailbox Carriage, v0"
    target: https://github.com/action-state-group/agent-action-capsule/blob/563dcb8010e5942c07c14453bd22bbc397cca0e3/spec/bindings/nostr-mailbox-v0.md
    author:
      - org: Action State Group
    date: false
    refcontent: Experimental
  EVIDENCE-COMMITMENT:
    title: "Evidence Commitment Carriers, v0"
    target: https://github.com/action-state-group/agent-action-capsule/blob/ef18b6f44eaeabcdc1e538d26ebfb5f3f1cda409/spec/bindings/evidence-commitment-carriers-v0.md
    author:
      - org: Action State Group
    date: false
    refcontent: Experimental
  ARD:
    title: "Agentic Resource Discovery (ARD)"
    target: https://agenticresourcediscovery.org/spec/
    author:
      - org: ARD
    date: false
    refcontent: Version 0.91
  NANDA-INDEX:
    title: "NANDA Index v2"
    target: https://github.com/projnanda/nanda-index-v2/tree/6d08daac6b2642159781435c79bb6f70faa79702
    author:
      - org: Project NANDA
    date: false
  DELEGATED-ROUTING:
    title: "Delegated Routing V1 HTTP API"
    target: https://specs.ipfs.tech/routing/http-routing-v1/
    author:
      - org: IPFS
    date: false
    refcontent: "including IPIP-0476 (closest peers)"
  OpenID4VP:
    title: "OpenID for Verifiable Presentations 1.0"
    target: https://openid.net/specs/openid-4-verifiable-presentations-1_0.html
    author:
      - ins: O. Terbu
      - ins: T. Lodderstedt
      - ins: K. Yasuda
      - ins: D. Fett
      - ins: J. Heenan
    date: 2025-07-09
    refcontent: Final
  I-D.mih-zhang-agent-disclosure-bundle:
    title: "AAC Evidence Bundle"
    seriesinfo:
      Internet-Draft: draft-mih-zhang-agent-disclosure-bundle-04
    author:
      - ins: S. Mih
        name: Steven Mih
      - ins: Y. Zhang
        name: Yiqun Zhang
    date: 2026-12
    refcontent: Work in Progress

--- abstract

This document defines how one party asks another for verifiable evidence,
and what counts as an answer: request and response messages, and an HTTP
API that carries them. It defines no new wire protocol. A
request names a subject and a coverage anchor. The exchange ends in exactly
one of three outcomes: the evidence artifact, a signed refusal with a
machine-readable reason, or an absence the requester records when no
answer arrives by its deadline. HTTP errors are never refusals. The same
question about a subject under the same anchor yields a byte-identical
artifact for every requester, and either party to a recorded exchange may ask the
other. A2A and MCP bindings are also defined. No evidence format or trust
policy is defined.

--- middle

# Introduction {#intro}

A growing class of systems (autonomous agents, multi-party computation
pipelines, registries of signed claims) accumulate evidence about their own
actions: signed statements, receipts, transparency-log inclusion proofs.
Formats for these artifacts exist; the SCITT architecture {{RFC9943}} and
COSE Receipts {{RFC9942}} are examples, and this document depends on
neither. What has no standard shape is the **ask**. Each ecosystem invents
its own "give me your evidence": a bespoke query endpoint, an ad-hoc agent
command, a static file by private agreement. When a relying party asks two
counterparties the same question, one counterparty's silence, another's
transport error, and a third's stale cached answer look alike, and none of
them leaves a record that the question was asked.

This document standardizes the exchange, not the evidence. It defines a
request, a small map naming a **subject** (what evidence is wanted) and a
**coverage anchor** (the commitment the answer must verify against), and
constrains the outcome to exactly one of three: the evidence artifact, a
signed refusal with a machine-readable reason, or a recorded absence. Each
outcome is something the requester can record and later cite. The
artifact stays opaque; it is identified by digest and verified against the
anchor by format-specific means. A deployment that already has a format,
for example an Evidence Bundle ({{I-D.mih-zhang-agent-disclosure-bundle}}),
carries it inside the response envelope of {{artifact}}.

The messages travel over an HTTP API ({{http-api}}): a manifest at a
well-known URI, one POST, and problem details for errors. A2A and MCP,
which run over HTTP, carry the same bytes ({{a2a-binding}},
{{mcp-binding}}). These three bindings are normative. Other carriages,
including a relay mailbox and a peer-to-peer stream, are described in an
informative appendix ({{other-carriages}}). "Protocol" in this document
means the application exchange, in the sense of {{RFC9205}}; no new wire
protocol is defined.

Three further properties are defined. The exchange is symmetric: the
party that served a request may later ask the party that made it, and each
side's strongest anchor is its own sealed record of the exchange
({{symmetric}}). The default answer to "show me your history" is a bounded
summary of commitments, from which any record can later be verified
({{history-card}}). And a responder may sign a commitment that a subject
will stay answerable until a stated time ({{retention}}), so that a later
absence is attributable rather than merely recorded.

## Two Failure Modes {#failures}

**The flattering version.** A responder behind an unconstrained query
interface can serve *different* evidence to different requesters: a fuller
history to an auditor, a curated one to a counterparty in a dispute.
Nothing in the transport reveals the divergence. Caller invariance
({{invariance}}) addresses this: the artifact is a function of the subject
and the coverage anchor, never of who is asking.

**The unaccountable refusal.** A responder that declines by silence, by a
generic error, or by an unsigned message leaves the requester with nothing
citable. The signed refusal ({{refusal}}) is a first-class answer the
requester can record, and the three-state discipline ({{discipline}}) keeps
genuine non-response distinguishable from refusal, so neither can be
laundered into the other.

## Non-Goals {#nongoals}

This document does not define:

- **Any evidence format.** The artifact is an opaque byte string
  identified by digest.
- **Any identity or principal scheme.** Where a deployment binds a request
  or response to a principal, the scheme (a key, a DID, an account
  identifier) is the deployment's ({{principal}}). Requester identity,
  purpose, authorization and disclosure policy belong to the relationship
  layer and are never embedded in the evidence artifact.
- **Any trust decision.** Receiving an artifact, a refusal, or nothing
  implies no judgment about the responder.
- **Authorization or standing.** Who may ask, and what any requester is
  entitled to receive, is the responder's policy. This document constrains
  only the *form* of the answer. An optional way to authenticate a
  requester is given in {{requester-auth}}; it decides whether a responder
  answers, never what.
- **Any availability guarantee.** The exchange makes loss detectable and,
  under a retention commitment ({{retention}}), attributable. It never
  makes evidence available.
- **A key directory.** How a requester comes to accept a responder's key
  is described in {{responder-keys}} by reference to what logs and
  witnesses already publish; this document adds no key list.

## Related Work {#related}

The SCITT Reference APIs {{RFC10103}} define an HTTP API for
registering signed statements with a Transparency Service. This document
follows the same style for a different question, asking a counterparty for
evidence it holds, and is untouched by registration: a responder's
checkpoints still register over that API. One choice differs on purpose.
A Transparency Service reports a registration it declines as an unsigned
error, while a responder here answers a request it declines with a signed
refusal in a successful response, because the requester must be able to
record and show it later ({{http-request}}). OpenID for Verifiable
Presentations 1.0 {{OpenID4VP}} defines a protocol "for requesting and
delivering Presentations of Credentials"; this document instead lets a
requester ask a counterparty for signed records of what the counterparty
did.

# Conventions and Definitions {#terms}

{::boilerplate bcp14-tagged}

**Requester:** the party asking for evidence. **Responder:** the party
holding evidence and answering.

**Evidence artifact:** the byte string a responder serves in the granting
case. Opaque to this specification; identified by its digest.

**Evidence stream:** the append-only body of evidence a responder answers
from, the ordered records over which its coverage anchors commit. A
responder MAY hold several streams; a request is answered against exactly
one.

**Coverage anchor:** a commitment, for example a signed checkpoint over an
append-only log or a receipt from a transparency service {{RFC9943}}, that
the artifact must verify against. An artifact that verifies against an
anchor the requester obtained or constrained independently is
tamper-evident with respect to that anchor. **Anchored:** verified against
a coverage anchor by the means of the deployment's evidence format.

**Checkpoint / commitment:** any signed, compact representation of a body
of evidence at a point in its history, such that inclusion and consistency
are checkable. {{I-D.mih-scitt-checkpointed-local-log}} describes one; this
document depends on none. **Freshness:** how recent an anchor is, in a
mechanism-specific unit (a log size, a time). **Checkpoint position:** the
zero-based index of a checkpoint in the sequence a responder has issued
over a stream.

**Exchange half:** a party's own sealed record of one interaction with a
counterparty (its request, or its response), citing the counterparty's
record by digest.

**History card:** a derivation answered with commitments only
({{history-card}}).

**Retention commitment:** a responder's signed statement that a named
subject stays answerable until a stated time ({{retention}}).

**Route:** a locator (a URL, a resolver name, a peer identifier) for
reaching a responder. A hint; never a subject and never identity.
**Principal reference:** an opaque value identifying a party in a scheme
this document does not define ({{principal}}).

**Reply:** the bytes of an artifact response or a signed refusal.
**Pending:** the state of a request that has had no reply and whose waiting
window has not closed ({{pending}}). Not an outcome.

**Unavailable-window statement:** a responder's signed and registered
statement that it was unavailable for a stated period
({{unavailable-window}}). Not an outcome and not an answer to any request.
**Reader:** any party that shows a recorded outcome to a person or to a
relying party's policy.

**Refusal and rejected.** "Refusal" names only the signed answer of
{{refusal}}. When a Transparency Service declines to register a statement,
this document says the statement was **rejected**; a rejection is not a
refusal and is never recorded as one.

# The Request {#request}

A request is a map, CBOR {{RFC8949}} or JSON with the same field names
({{carriage}}), with these fields:

| Field | Presence | Description |
|---|---|---|
| `subject` | REQUIRED | what evidence is asked for ({{subject}}) |
| `coverage` | REQUIRED | the anchoring constraint the response must satisfy ({{coverage}}) |
| `derivation` | OPTIONAL | identifier of a named computation over the subject ({{derivation-field}}) |
| `deadline` | OPTIONAL | latest useful response time ({{deadline}}) |
| `nonce` | RECOMMENDED; REQUIRED when authenticated | requester-supplied nonce or timestamp ({{nonce}}) |
| `route` | OPTIONAL | where the requester believes the responder can be reached ({{route-field}}) |
| `categories` | OPTIONAL | the evidence categories the requester asks the responder to declare ({{categories}}) |

A responder MUST ignore request fields it does not understand, and a
requester MUST NOT rely on any field not defined here being understood. A
request that is malformed (not a well-formed map, missing a REQUIRED field,
or carrying a defined field whose value does not conform) is refused with
reason `request_malformed`, except where this document assigns a more
specific reason (as for `coverage`).

[[EDITOR: whether the request map is expressed in CDDL is open. The field
names above are fixed; the semantics are as specified here.]]

## Subject {#subject}

The `subject` names what is asked for, in one of seven forms:

| Form | Content | Meaning |
|---|---|---|
| `full_history` | (none) | the responder's entire evidence body for this evidence stream |
| `checkpoints` | (none) | the responder's checkpoints and their receipts for this stream; no records |
| `checkpoint_range` | (a, b) | the checkpoints and their receipts at checkpoint positions a through b inclusive; no records |
| `record` | digest | the single record identified by this digest |
| `range` | (a, b) | the records at positions a through b inclusive, under the coverage anchor's ordering |
| `correlation` | identifier | all records the responder holds that carry this correlation identifier ({{carries}}) |
| `exchange` | digest of the requester's own half | every record the responder holds that cites this exchange half ({{carries}}, {{symmetric}}) |

Subjects are digests, positions and opaque identifiers, never display
names. A responder MUST NOT attempt fuzzy or best-effort matching: a
subject that does not resolve exactly is refused with `no_such_subject`.
The `range` form presupposes a mechanism that defines record positions;
under one that defines none it is refused `coverage_unsatisfiable`.

The `checkpoints` form asks for commitments only; it is the cheapest
question a stranger can ask, and the history cards are its proof-carrying
forms. It carries no content; a `checkpoints` subject that carries any is
malformed. Its answer grows with the number of checkpoints, and a responder
refuses it with `capacity_exceeded` once a stream outgrows what it serves
in one answer. The `checkpoint_range` form names the checkpoints at
positions a through b inclusive, so a requester holding a history card can
fetch the checkpoints between two listed entries ({{history-card-range}}).
Its bounds are two unsigned integers, a no greater than b; any other
content is malformed.

**Listing the forms answered.** Wherever a responder lists the forms it
answers, as in the manifest ({{manifest}}), it names each form by its own
token, so a list can name `checkpoint_range` without `checkpoints`. A
responder that refuses `checkpoints` with `capacity_exceeded` to every
requester for every stream a list covers SHOULD NOT list `checkpoints`
there. A checkpoint list only grows, so once a stream is past that size it
stays past it unless the responder raises its limit. A requester reads a
list as what it can ask, not as a promise: a listed form can still be
refused for any reason of {{refusal}}.

The `exchange` form names the requester's own sealed half of a prior
interaction. The subject resolves to the responder's records citing that
half. A responder holding none answers `no_such_subject`, which, when the
requester holds a signed reply from that responder citing the same half,
is itself a contradiction the requester can cite ({{symmetric}}).

### What a Record Carries {#carries}

Which members of a record count for the `correlation` and `exchange` forms
is fixed by the record's evidence format; neither the requester nor the
responder chooses it per request.

- A record **carries a correlation identifier** when the identifier is,
  octet for octet, the whole value of one of the members its format
  designates as holding a correlation identifier. The identifier anywhere
  else (in other content, in free text, inside a longer value, or under an
  undesignated member of the same name) does not count.

- A record **cites an exchange half** when it holds a typed reference,
  with the relation its format designates for citing a counterparty's
  half, whose digest is the half's digest. The same digest in any other
  member or relation does not count.

For two record formats, the designations are:

- Evidence Layer records ({{I-D.mih-agent-evidence-layer}}): correlation
  members are the header's `subject_ref` ({{Section 4 of
  I-D.mih-agent-evidence-layer}}) and any header field a profile adds and
  designates as an equivalent correlation field ({{Section 9 of
  I-D.mih-agent-evidence-layer}}), for example each text-valued member of
  a profile-added `correlation` map. A half is cited by an entry of the
  header's `links` whose `type` is `cites` and whose `target` is the
  half's digest ({{Section 5 of I-D.mih-agent-evidence-layer}}).

- Capsules ({{I-D.mih-scitt-agent-action-capsule}}): correlation members
  are the fields that document names ({{Section 3.4 of
  I-D.mih-scitt-agent-action-capsule}}: currently `action_id`,
  `decision_id`, `external_ref` and `chain`), cited and not redefined. A
  half is cited by an entry of `references` whose `citation_purpose` is
  `counterparty_half` and whose `digest` is the half's digest
  ({{Section 5.5.6 of I-D.mih-scitt-agent-action-capsule}}); any other
  `citation_purpose`, `responds_to` included, does not cite a half.

A responder MUST NOT serve a record for a `correlation` or `exchange`
subject unless, under its format's designation, the record carries the
identifier or cites the half; an artifact that includes such a record does
not answer the subject. A requester checks a served record under that
record's format, not under the layout of its own records. A requester that
cannot identify or does not implement the format, or whose format
designates no such members, MUST treat the record's carriage as unchecked:
it MUST NOT treat the record as not carrying the identifier or not citing
the half, and MUST NOT reject the artifact on that ground. An unchecked
record is still checked against the anchor.

## Coverage {#coverage}

The `coverage` field carries **exactly one** of two members. A responder
first checks that each member present has a conforming value, refusing a
non-conforming one with `request_malformed`; a request carrying both
members, or neither, is then malformed, and the responder MUST refuse it
with `coverage_unsatisfiable`.

**`expected_pin` (digest):** the requester already holds, obtained out of
band, a specific anchor (for example a published checkpoint) and requires
the response to verify against exactly that anchor. This is the strongest
form: the responder never chose the anchor. A requester's own exchange
half is a valid pin for an `exchange` subject, since the requester sealed
it before the responder's answer existed.

**`min_freshness` (size or time):** the requester holds no anchor and
requires a commitment at least this fresh: at least this log size, or
issued no earlier than this time. The responder selects a qualifying
anchor and identifies it in the response. The anchor's independence then
rests on whatever witnessing or publication it has ({{security}}).

The two forms are exclusive so that a responder cannot substitute
"fresher" coverage for the coverage the requester demanded. A responder
MAY do work to satisfy `min_freshness`, such as issuing a new commitment,
and SHOULD do so when a `deadline` permits. A responder that cannot
satisfy the constraint MUST refuse with `coverage_unsatisfiable` rather
than serve under weaker coverage; that would be a different answer to a
different question.

## Derivation {#derivation-field}

The `derivation` field names a computation over the subject, by a
registered token ({{iana}}) or by the digest of a definition, and asks for
its re-derivable *result* instead of the raw evidence: a count of records
matching a predicate, a sum over a declared field, a projection. Each
definition declares exactly which fields of the evidence it reads, and
that declared set bounds what the responder reveals
({{derivation}}). A responder MUST evaluate a derivation over exactly the
subject as anchored by `coverage`, and MUST accompany the result with what
the requester needs to check that binding (format-specific). A responder
that does not support the derivation refuses `derivation_unsupported`; one
that supports it but not for this subject refuses `no_such_subject`.

## Deadline {#deadline}

The `deadline` field states the latest time a response is useful. No
transport can enforce it. A responder that determines it cannot answer by
the deadline SHOULD send a refusal with `deadline_unmet` before the
deadline rather than let the exchange lapse into absence. A responder that
cannot answer in time only because of its own load or limits refuses
`capacity_exceeded` ({{security}}).

## Nonce {#nonce}

The `nonce` field carries a requester-chosen nonce or timestamp. It makes
each request instance distinct, so a reply, which names the request by
digest and carries a signed issuance time, binds to *this* instance of
asking. Its use is RECOMMENDED. A request that is authenticated
({{requester-auth}}) MUST carry a `nonce`, so that a responder can tell a
retry from a replay ({{http-retries}}). It MUST NOT influence the artifact
({{invariance}}).

## Route {#route-field}

The `route` field carries the requester's belief about where the responder
can be reached: a URL, a resolver name, a peer identifier
({{route-example}}). It is a hint for the binding: it MUST NOT influence
the artifact, it is not a subject, and it is not identity. A responder is
authenticated by its signature on the reply, never by the route: a
requester MUST NOT treat a route as the responder's identity, and MUST
authenticate every reply under a responder key ({{responder-keys}}). The field exists so that the route attempted is part
of the requester's record of asking, and of any absence it records.

## Principal Reference {#principal}

This document defines routes (where a party can be reached) and not
principal references (who a party is). A deployment that needs to say
"this request came from, or this response is addressed to, this party"
binds a principal reference by a mechanism it already has, and this
document takes no position on that scheme, its resolution, or its trust.
Authentication and `subject` resolution are independent: a responder MUST
NOT let knowledge of the requester's principal change the artifact for a
given (subject, coverage) pair ({{invariance}}). A deployment profile MAY
add a principal field, for purpose or authorization context, to the
request or response; such a field MUST NOT appear inside the evidence
artifact.

## Recording the Request {#request-recording}

The request is the requester's proof of *having asked*. Requesters SHOULD
record each request they send, signed, in their own evidence stream, in
the encoding actually transmitted, before or at transmission. Where
requests are recorded or their digests exchanged, deterministic encoding
SHOULD be used: CBOR Core Deterministic Encoding ({{Section 4.2 of
RFC8949}}) or JCS {{RFC8785}}, so that the recorded and transmitted bytes
are the same bytes. A requester that keeps neither the transmitted bytes
nor their digest cannot match a reply to its own record of asking.
Recording is a SHOULD: the "I asked; they refused" property of
{{symmetric}} is empty without it, but a requester need not keep records
it has no use for.

## Categories {#categories}

The `categories` field asks the responder to declare, for each named
evidence category, what it offers. Some evidence formats define such a
declaration inside the artifact, giving each category of a named set one
status (for example available, withheld, absent). The declaration and the
meaning of each status belong to the evidence format. The value is a map:

| Member | Presence | Value |
|---|---|---|
| `set` | REQUIRED | identifier of a category set, a text string |
| `names` | REQUIRED | a non-empty array of distinct category names from that set, text strings |

The value space of `set`, and of `names` within a set, is that of a
category-set registry to be defined in a companion document; this
document registers none.

[[EDITOR: open for a later revision: the registry of category sets; what a
responder declares for a set or name it does not recognize; and whether
the order of `names` carries meaning.]]

Implementing `categories` is OPTIONAL for a responder. One that implements
it refuses, with `request_malformed`, a value that is not such a map or has
an empty or duplicated `names`; names compare as exact strings. The field
asks for a declaration only: it changes neither `subject`, `coverage`, nor
the records served. A declaration is what the responder says it offers,
not proof ({{security}}). A responder that does not implement the field
ignores it, malformed or not, and its artifact carries no declaration. A
requester MUST NOT rely on `categories` being understood, and MUST NOT
read a missing declaration as a statement about any
category.

# Interaction Outcomes {#response}

An exchange produces exactly one of three outcomes: the artifact response,
a signed refusal, or a recorded absence. Only the first two are messages a
responder sends. Absence is the requester's own record that no reply
arrived in its waiting window; a responder cannot "respond with absence".
There is no fourth outcome, and no outcome is ever converted into another
({{discipline}}).

## The Artifact Response {#artifact}

The artifact response is the signed envelope for the granting outcome. The
object it carries is opaque and MAY be an Evidence Bundle
({{I-D.mih-zhang-agent-disclosure-bundle}}) or any other artifact. The
envelope carries:

1. **The artifact:** the evidence bytes, or a derivation result
   ({{derivation-field}}), identified by digest.
2. **The coverage anchor resolved:** under `expected_pin`, confirmation of
   the pinned anchor; under `min_freshness`, the anchor selected, which
   MUST satisfy the requested freshness.
3. **Verification material:** whatever proofs (inclusion, consistency,
   countersignatures, receipts {{RFC9942}}) let the requester verify the
   artifact against the anchor **offline**, with no further round trip and
   no appeal to the responder's honesty. An anchor MAY carry receipts from
   several transparency services; how many a requester requires is its
   policy.
4. **The request identified:** the digest of the request bytes as
   received ({{carriage}}).
5. **An issuance time.**
6. **A signature:** by the responder, covering at least items 4 and 5, the
   artifact's digest, and the identification of the resolved anchor.

Items 4 to 6 MUST be present; they bind one answer to one instance of
asking. Two envelopes for the same question (subject, derivation and
honored categories) under the same anchor name the same artifact digest; envelopes answering different request bytes differ
in the request digest. The artifact is caller-invariant ({{invariance}});
the envelope is not. An envelope whose request digest is not the digest of
the requester's own request bytes does not answer that request, however
well it verifies otherwise. {{envelope-members}} fixes the members and the
signing input, and {{sig-algs}} the signature algorithms.

For the `checkpoints` and `checkpoint_range` subjects and the history
cards, the artifact *is* the verification material: implementations MUST
NOT serve an empty artifact alongside proofs, and caller invariance binds
the proofs. An artifact response MAY be accompanied by a retention
commitment ({{retention}}) for the subject served. An artifact that does
not verify against the anchor is, to the requester, an unverifiable story,
and requesters SHOULD treat the failure as adverse, not as a retryable
transport fault.

## The Signed Refusal {#refusal}

A refusal is an answer, not an error. It carries:

1. **The request identified:** the digest of the request bytes as
   received.
2. **A reason:** exactly one token from the registry of {{iana}}:
   `not_authorized`, `no_such_subject`, `coverage_unsatisfiable`,
   `derivation_unsupported`, `policy_declined`, `deadline_unmet`,
   `request_malformed`, `retention_expired`, `capacity_exceeded`, or
   `request_unauthenticated`. `retention_expired` is distinct from
   `no_such_subject` so that a lapsed promise ({{retention}}) cannot pass
   as never having held the evidence. `capacity_exceeded` states a limit of
   the responder's own (load, a size limit on the request or answer, a
   full replay cache, a transient fault), whoever asked, so that
   `policy_declined` and `not_authorized` remain statements about policy.
   `request_unauthenticated` states that the request's requester
   authentication ({{requester-auth}}) fails: its signature, the binding
   of its key, its time window, or its replay check.
3. **An issuance time,** which MUST be present and covered by the
   signature, so a recorded refusal cannot be presented as current policy
   nor replayed against a fresh request.
4. **A signature** by the responder ({{refusal-members}}), so that the
   requester can later show a third party that this responder refused this
   request for this reason.

Human-readable detail MAY accompany the token; the token is the answer.
The refusal says why, never what to bring next: what a requester needs in
order to be answered belongs in the manifest ({{manifest}}) or nowhere. A
responder MUST select the most specific applicable token, with one
exception: it MAY uniformly answer `policy_declined` wherever a more
specific token would disclose what its policy protects ({{privacy}}). That
choice is policy, applied alike to every requester; it never covers load
shedding, which is always `capacity_exceeded`.

A refusal refuses one request, once. The same request MAY be made again
and MAY be answered differently as policy or evidence changes.

## Pending {#pending}

Before the requester's waiting window closes, a request that has had no
reply is **pending**: outstanding, and evidence of nothing yet. Pending is
not an outcome and MUST NOT be recorded or cited as an absence. Until the
window closes, delay, a slow transport and a responder about to answer are
indistinguishable. A requester MAY track pending requests for its own
bookkeeping.

## Recorded Absence {#absence}

Absence is the outcome in which no reply arrives within the requester's
waiting window (its `deadline`, or its local timeout), nor, for a request
answered with 202, by the read of the `Location` after the window closes
({{http-pending}}). Nobody sends it; the
requester records it: the request digest, the route and binding attempted,
and the window in which no answer came. A network partition, a crashed
responder, an intermediary that dropped the reply, and a responder
ignoring the request produce identical absences, and the requester MUST
NOT infer intent from an absence or embellish its record with one.

An absence record SHOULD cite the `route` attempted and any retention
commitment the requester holds for the subject. Absence inside an
outstanding commitment is chargeable to the responder that signed it when
the waiting window was at least the answer time the commitment states
({{retention}}); absence on a shorter window, or without a commitment, is
evidence only of the attempt. A commitment changes whom the absence is evidence *against*, not
what it is. A later unavailable-window statement ({{unavailable-window}})
does not alter, retract, or annotate the absence record; it changes only
how a reader that holds both shows it.

## The Three-State Discipline {#discipline}

The three outcomes are mutually exclusive and never synthesized into one
another, because they carry different weight: a refusal is the
responder's signed act, an absence is only the requester's attempt, and
any synthesis forges the stronger from the weaker.

- **No error is a refusal.** A transport error, an HTTP status other than
  a reply ({{http-request}}), a problem details object, an intermediary's
  page, a task failure or an error flag is never a refusal, and no party
  (requester, intermediary, gateway or recording system) may manufacture a
  refusal from one or from a timeout. A refusal exists only if the
  responder signed one, and a requester's records MUST keep "they
  refused" (their signature, their reason) and "they did not answer" (my
  attempt, my window) as distinct facts.
- **Refusal is never degraded into absence.** A requester that receives a
  valid refusal SHOULD record it as such.
- **An unverifiable artifact is not a fourth outcome.** It is recorded as
  a reply received that failed verification, and requesters SHOULD NOT
  record it as a grant.
- **Pending is never recorded as absence** until the window closes.
- **Neither a retention commitment nor an unavailable-window statement
  converts an absence into a refusal.** Both are signed, but neither
  answers a request. A reader that holds a covering statement MUST NOT show
  the absence as if no statement existed.

## Mapping to a Requirement-Satisfaction Status {#status-mapping}

This document defines no requirement-satisfaction vocabulary. A deployment
composing it with an evidence-contract layer typically derives one; the
mapping shape is informative:

| Outcome | Typically maps to (illustrative) |
|---|---|
| Artifact response, verified | requirement satisfied |
| Artifact response, verification fails | indeterminate; never treated as satisfied |
| Refusal: `no_such_subject`, `coverage_unsatisfiable` | evidence not found, or not yet committed |
| Refusal: `not_authorized`, `policy_declined`, `derivation_unsupported` | evidence withheld by policy, not absent |
| Refusal: `retention_expired` | a prior commitment lapsed; distinct from never having held the evidence |
| Refusal: `capacity_exceeded` | status unknown; a limit of the responder's own, not withholding by policy |
| Refusal: `request_unauthenticated` | the request's authentication did not verify; nothing about the evidence |
| Pending | nothing yet to map |
| Recorded absence | status unknown; not evidence of non-satisfaction |
| Recorded absence covered by an unavailable-window statement | status unknown; the responder states it was unavailable; not evidence of refusal or of an attack |

## Unavailable-Window Statements {#unavailable-window}

A responder that cannot answer for a period, for example because it is
flooded, would otherwise leave every requester in that period with an
absence it can show only as silence. A responder MAY instead seal an
**unavailable-window statement** into one of its own evidence streams,
carrying:

1. `start` and `end`: the period the responder states it was unavailable,
   as times in the representation used for `deadline`. `end` MUST NOT be
   earlier than `start`.
2. `reason_class`: exactly one token from the closed list below.
3. The responder's signature over items 1 and 2: members `key_id` and
   `sig` as a refusal's, and `alg` as {{sig-algs}} gives it, over the
   signing input of {{signing-input}} made of `alg` when present, `end`,
   `reason_class` and `start`.

The statement is an object of {{encoding}} with exactly the members
`start`, `end`, `reason_class`, `key_id` and `sig`, and `alg` when
present, and the values of {{values}}.

The statement is **registered**, for a given reader, when a checkpoint
whose coverage includes it carries at least one receipt {{RFC9942}} that
attests a time and comes from a transparency service the reader accepts as
independent of the responder; a service the responder operates or controls
is never one. Its **registration time** is the earliest time such a
receipt attests. A reader MUST NOT apply this section to a statement that
is not registered.

| Token | Meaning |
|---|---|
| `flood` | the responder states that request volume exceeded what it could serve |
| `maintenance` | the responder states that the period was planned unavailability |
| `outage` | the responder states an unplanned failure other than request volume |
| `other_declared` | the responder states it was unavailable and gives no class |

The reason is the token alone, never free text. A statement whose
`reason_class` is missing or not one of these four, whose `start` or `end`
is missing or not a time, or whose `end` is earlier than its `start` is
malformed, and a reader treats it as if it did not exist. A reader MUST
NOT show any other member as the reason. The list changes only with a
revision of this document; it is not a registry.

A statement **covers** an absence when it is signed by the key a reply to
the absent request would have been authenticated by ({{responder-keys}}),
is registered and well formed, and its period from `start` to `end`, both
included, shares at least one instant with the absence's waiting window.
A reader that holds an absence and a statement covering it:

1. MUST show the absence as "no answer; holder states unavailability",
   with the `reason_class` and the stated period, and MUST NOT show it as
   a refusal or as an absence with no statement;
2. MUST show the statement as the responder's own, never as proof that the
   responder was attacked, flooded or otherwise unable to answer;
3. MUST show the registration time relative to the close of the waiting
   window, and MUST label the statement "stated afterwards" when it was
   registered after that close;
4. MUST apply items 1 to 3 to each covering statement.

The absence record is unchanged, and so is any retention commitment it
cites: a statement does not lapse, suspend or discharge a commitment. How a
relying party weighs a statement is its policy. A request that received a
reply has no absence for a statement to cover. {{unavailable-example}}
works an example.

# Reply Encoding {#encoding}

This section fixes the bytes of the two replies, of a retention
commitment, and of the request digest, so that a requester can build and
check each one from this document alone. There is one signing input, and
three signature algorithms ({{sig-algs}}).

Each object is a JSON object ({{RFC8259}}) with the members listed for
it. Where the request was CBOR ({{carriage}} rule 3), the reply is the same
members as a CBOR map in deterministic encoding ({{Section 4.2 of
RFC8949}}), with the same text keys and the same values; only opaque bytes
differ in form ({{values}}). In both encodings the signature is over the
same octets ({{signing-input}}), so one signature verifies in either.

## Values {#values}

| Value | Form |
|---|---|
| digest | SHA-256 output as 64 lowercase hexadecimal characters, a text string |
| time | {{RFC3339}} in UTC with `Z`, seconds precision and no fraction: `YYYY-MM-DDTHH:MM:SSZ` |
| duration | a text string matching `"P" [n "D"] ["T" [n "H"] [n "M"] [n "S"]]`, where n is one or more decimal digits, with at least one n present and no `T` without a part after it; for example `PT1H`. Its length in seconds is 86400 D + 3600 H + 60 M + S, an absent part counting 0 |
| key identifier | 32 bytes as 64 lowercase hexadecimal characters: for Ed25519 the raw public key, for ML-DSA the thumbprint of the public key ({{sig-algs}}) |
| signature | a signature of the algorithm `alg` names ({{sig-algs}}), as lowercase hexadecimal characters: 64 bytes (128 characters) for Ed25519 {{RFC8032}}, 3309 bytes (6618 characters) for ML-DSA-65 and 4627 bytes (9254 characters) for ML-DSA-87 {{FIPS204}} |
| subject | a map with exactly one member, named by the form token ({{subject}}): `null` for `full_history` and `checkpoints`; a digest for `record` and `exchange`; `[a, b]`, two unsigned integers with a no greater than b, for `range` and `checkpoint_range`; a text string for `correlation` |
| coverage | `{"expected_pin": <digest>}` or `{"min_freshness": <unsigned integer log size, or time>}` |
| derivation | a token from the registry of {{iana}}, or the digest of a definition |
| integer | an unsigned integer from 0 to 2^53 - 1; no object of this document carries a floating-point value |
| bytes | in JSON, base64url without padding ({{Section 5 of RFC4648}}); in CBOR, a byte string |

`deadline` is a time; `nonce` and `route` are text strings. An object with
a duplicate member name is not well formed: a request is refused
`request_malformed`, and a reply is a reply that failed verification
({{discipline}}).

An Ed25519 signature is verified as {{Section 5.1.7 of RFC8032}} specifies, with
the cofactorless equation that section permits, and is rejected when the public key or R is not
a canonical encoding or is of small order, or when S is not less than the
group order.

## Signature Algorithms {#sig-algs}

A signed object names its signature algorithm in the OPTIONAL member
`alg`, a text string:

| `alg` | Algorithm | Key identifier | Signature |
|---|---|---|---|
| absent, or `Ed25519` | Ed25519 {{RFC8032}} | the raw 32-byte public key | 64 bytes |
| `ML-DSA-65` | ML-DSA-65 {{FIPS204}} | the SHA-256 thumbprint of the public key | 3309 bytes |
| `ML-DSA-87` | ML-DSA-87 {{FIPS204}} | the SHA-256 thumbprint of the public key | 4627 bytes |
{: title="Signature algorithms"}

The three values are the names these algorithms have in the IANA "JSON Web
Signature and Encryption Algorithms" registry ({{RFC9864}}, {{RFC9964}}):
the objects of this document are JSON, and its integer values have no
negative numbers in which to write a COSE algorithm identifier. A value is
compared as an exact string.

An object without `alg` is signed with Ed25519, so every object of an
earlier revision of this document is an object of this one, byte for byte.
A signer that signs with Ed25519 SHOULD omit `alg`: a verifier of an
earlier revision reads it as a member outside the signature
({{signing-input}}), and so fails to verify an object that carries it. A
signer SHOULD sign with ML-DSA-65 under a new key, and MAY sign with
Ed25519 or ML-DSA-87. ML-DSA-65 is this document's choice of default, a
balance of signature size against security category; this document does
not claim that any other body recommends it.

A verifier MUST implement all three algorithms. A reply whose `alg` is
present and is not one of the three values is a reply that failed
verification ({{discipline}}), and a retention commitment or an
unavailable-window statement that carries one is malformed, whatever its
signature.

`alg`, when present, is a signed member of the object that carries it
({{signing-input}}), so it cannot be changed without failing the
signature. When it is absent the signing input is the one an earlier
revision computed.

An ML-DSA public key (1952 bytes for ML-DSA-65, 2592 bytes for ML-DSA-87
{{FIPS204}}) is not carried in an object. Its key identifier is the COSE
Key Thumbprint {{RFC9679}} of the key as an AKP COSE_Key, computed over its
`kty` (7), `alg` (-49 for ML-DSA-65, -50 for ML-DSA-87) and `pub`
parameters as {{Section 6 of RFC9964}} specifies, with SHA-256. This is
the rule of {{Section 3.1.1 of I-D.mih-scitt-agent-action-capsule}} for
an ML-DSA Producer Envelope `kid`, without that document's SHA-384 form,
so one ML-DSA key has one identifier in both. The Ed25519 key identifier
is unchanged. A verifier verifies an ML-DSA
signature under a public key it accepts for the signer
({{responder-keys}}): it computes the thumbprint of each such key and uses
the one whose thumbprint is the object's key identifier. When none
matches, the object is unverified, as a reply is when the requester holds
no accepted key ({{responder-keys}}). The verifier MUST NOT verify a
signature under a matching key whose `kty` is not AKP or whose `alg` is
not the one the object's `alg` names ({{Section 7.4 of RFC9964}}); an
object signed under such a key failed verification.

An ML-DSA signature is the pure form of ML-DSA ({{FIPS204}}) over the
signing input octets, with the empty context string; HashML-DSA is not
used. A signature whose length is not the one its `alg` gives failed
verification.

## Request Digest {#request-digest}

The request digest is a digest (SHA-256) of the request octets as the
responder received them. It is never computed over text, a
re-serialization or a re-canonicalized form: where a carriage writes the
bytes as text, the octets are those obtained by decoding that text
({{carriage}} rule 1). The requester computes it over the octets it
transmitted. So the JCS and the CBOR encoding of one request map are two
requests with two digests, and a request received with another member
order or white space has the digest of the bytes received. Deterministic
encoding is RECOMMENDED ({{request-recording}}); a profile MAY require it,
and MAY restrict the values a CBOR request carries or bound its nesting,
so that one request map has one digest whoever encodes it.

## Signing Input {#signing-input}

The signing input of a signed object is the UTF-8 octets of the JCS
{{RFC8785}} serialization of a JSON object made of that object's signed
members that are present, with the values received. The signature is
by the algorithm the object's `alg` names ({{sig-algs}}), over those
octets, by the key the object names. Every signed value
is `null`, a text string, an integer, an array or a map, so its JSON and
CBOR forms have one JCS serialization; opaque bytes are never signed
directly, only through their digest.

A member this document does not define is outside the signature of an
envelope or a refusal, unless a profile that the request names, in a
request member that profile defines (this document defines none), defines
it as signed. A verifier that does not implement the profile the request
names accepts the signature when it verifies over the members defined
here, or over the signing input of a profile the verifier implements.

## Telling the Replies Apart {#reply-type}

A reply carrying `artifact_digest` is an artifact response, and one
carrying `reason` is a signed refusal. One carrying both is a reply that
failed verification. Bytes carrying neither are not a reply ({{carriage}}
rule 6).

## Artifact Envelope Members {#envelope-members}

| Member | Presence | Signed | Value |
|---|---|---|---|
| `profile` | OPTIONAL | yes | the identifier of a profile the request named ({{signing-input}}), when the responder answers under it |
| `alg` | OPTIONAL | yes | the signature algorithm ({{sig-algs}}); absent means Ed25519 |
| `request_digest` | REQUIRED | yes | the request digest ({{request-digest}}) |
| `subject` | REQUIRED | yes | the request's `subject`, by value |
| `derivation` | when the request has one | yes | the request's `derivation` |
| `anchor` | REQUIRED | yes | a map: `digest`, the digest of the resolved anchor's octets; under `min_freshness` also `freshness`, the log size or time the anchor attains, in the type the request used |
| `artifact_digest` | REQUIRED | yes | the digest of the artifact octets |
| `verification` | when material is sent | yes | an array of maps, one per item of verification material: `kind`, a text string naming its proof format, and `digest`, the digest of its octets |
| `responder` | REQUIRED | yes | the key identifier of the signing key |
| `issued_at` | REQUIRED | yes | the time the envelope was issued |
| `sig` | REQUIRED | no | the signature by `responder` over the signing input |
| `artifact` | REQUIRED | no | the artifact octets, as bytes |
| `verification_content` | when `verification` is present | no | an array of bytes: the octets of each item, in the order of `verification` |
| `retention` | OPTIONAL | no | a retention commitment ({{commitment-members}}), signed by its own issuer |

The signing input is that of {{signing-input}} over the members marked
signed. Kinds belong to the evidence mechanism or to a profile; this
document defines no `kind` value and no registry of them. For the
subjects whose artifact is the verification material ({{artifact}}),
`verification` and `verification_content` are absent.

A requester checks an envelope, in order:

1. Every REQUIRED member is present and of its form, and no member name
   is duplicated. `anchor.freshness` is absent under `expected_pin`,
   `verification_content` is present exactly when `verification` is, and
   `alg`, when present, is a value of {{sig-algs}}.
2. `request_digest` is the digest of the octets it transmitted.
3. `sig` verifies under `responder` by the algorithm of `alg`, and
   `responder` names a key it accepts for the responder
   ({{responder-keys}}).
4. `artifact_digest` is the digest of `artifact`; `verification` and
   `verification_content` have the same length, and each `digest` is the
   digest of the item at the same index.
5. `subject` and `derivation` are those it sent. Under `expected_pin`,
   `anchor.digest` is the pin; under `min_freshness`, `anchor.freshness`
   meets the requested freshness.
6. The material verifies the artifact against the anchor under the
   evidence mechanism.

An envelope that fails any check is a reply that failed verification
({{discipline}}). One whose material is of a kind the requester does not
implement is not verified against the anchor, and is recorded as such.

## Signed Refusal Members {#refusal-members}

| Member | Presence | Signed | Value |
|---|---|---|---|
| `request_digest` | REQUIRED | yes | the request digest ({{request-digest}}) |
| `reason` | REQUIRED | yes | exactly one token from the registry of {{iana}}, compared as an exact string |
| `issued_at` | REQUIRED | yes | the time the refusal was issued |
| `alg` | OPTIONAL | yes | the signature algorithm ({{sig-algs}}); absent means Ed25519 |
| `key_id` | REQUIRED | no | the key identifier of the signing key |
| `sig` | REQUIRED | no | the signature by `key_id` over the signing input |
| `detail` | OPTIONAL | no | human-readable text; the token, not the text, is the answer |

The signing input is that of {{signing-input}} over `alg` when present,
`issued_at`, `reason` and `request_digest`. `key_id` is outside it, and the signature verifies
under no other key. For example, a refusal with `issued_at`
`2026-09-26T12:00:00Z`, `reason` `no_such_subject` and a `request_digest`
of `ab` repeated 32 times (64 characters) is signed over these octets,
shown here on three lines; the octets contain no line break:

~~~
{"issued_at":"2026-09-26T12:00:00Z","reason":"no_such_subject",
"request_digest":"abababababababababababababababab
abababababababababababababababab"}
~~~

A requester checks a refusal, in order:

1. Every REQUIRED member is present and of its form, no member name
   is duplicated, and `alg`, when present, is a value of {{sig-algs}}.
2. `request_digest` is the digest of the octets it transmitted.
3. `sig` verifies under `key_id` by the algorithm of `alg`, and `key_id`
   names a key it accepts for the responder ({{responder-keys}}).
4. `reason` is exactly one registered token.

A refusal that passes all four is conforming. A signature
over an unregistered, miscased or doubled reason is still the responder's
signed act, but the refusal is not conforming: the requester records a
reply that failed verification, never an absence ({{discipline}}).

## Retention Commitment Members {#commitment-members}

| Member | Presence | Value |
|---|---|---|
| `evidence_stream` | REQUIRED | a non-empty text string naming the evidence stream the subject belongs to |
| `subject` | REQUIRED | a subject of the form `record`, `exchange` or `range` ({{retention}}) |
| `until` | REQUIRED | the time after which the commitment lapses |
| `answers_within` | OPTIONAL | a duration: the answer time ({{retention}}) |
| `route` | OPTIONAL | a text string: where the responder expects to be reachable |
| `principal` | OPTIONAL | a text string: a principal reference ({{principal}}) naming who is answerable, when that differs from the signer |
| `alg` | OPTIONAL | the signature algorithm ({{sig-algs}}); absent means Ed25519 |
| `responder` | REQUIRED | the key identifier of the signing key |
| `sig` | REQUIRED | the signature by `responder` |

Every member but `sig` is signed: the signing input is that of
{{signing-input}} over every member present except `sig`. A commitment
whose `evidence_stream`, `subject` or `until` is missing or not of its form
is malformed, whatever its signature. A well-formed commitment binds its
signer only when `sig` verifies under `responder` by the algorithm of
`alg` and the requester accepts that key for the responder
({{responder-keys}}).

# Caller Invariance {#invariance}

This is the normative core of the document.

For a given responder, the same `subject`, asked with the same
`derivation` and honored `categories`, under the same coverage anchor
MUST yield a byte-identical evidence artifact whenever the responder
grants one, regardless of the requester, the binding used, or any other
property of the request. The artifact MUST be a deterministic function of
(subject, resolved coverage anchor, derivation if present, categories if
present and honored) and MUST NOT be a function of the requester, its
principal reference, its authentication, or the channel. Requests that
differ in `derivation`, or in an honored `categories` value, ask different
questions. A responder that honors `categories` MUST honor it alike for
every requester that sends the same value.

Under `expected_pin` the anchor is fixed by the requester, so two
requesters pinning the same anchor and asking the same question MUST
receive identical bytes. Under `min_freshness` two requests asking the
same question and resolved against the *same* selected anchor MUST
receive identical bytes, and the
anchor identification in the envelope lets requesters compare notes.

Any two requesters, or one requester over two bindings, can therefore
detect a responder serving divergent versions by comparing artifact
digests for the same question (subject, derivation and honored
categories) under the same anchor, without trusting each other
and without an adjudicating authority. A responder MAY refuse a requester
outright; it MUST NOT grant different requesters different bytes for the
same question under the same anchor. Access control is policy; per-audience evidence is
a forgery of the exchange.

**Invariance is not retention.** Invariance constrains the bytes a
responder serves, not how long it serves them. Apart from deferring an
answer ({{pending}}) or giving none, the only alternative to the same
bytes is a signed refusal. A responder that no longer holds or serves a
subject refuses it: with `retention_expired` where a commitment covered it
and has lapsed, otherwise with the reason that applies, typically
`no_such_subject` or `policy_declined`. Within an unexpired commitment
such a refusal is a broken commitment ({{retention}}). It never serves
different bytes in their place, and nothing here obliges a responder to
keep answering a subject indefinitely.

**Anchor consistency.** All coverage anchors a responder serves for a
given evidence stream MUST lie on one mutually consistent append-only
history, and the responder MUST be able to produce, on request, a
consistency proof between any two anchors it has served for that stream.
The limits of this are discussed in {{security}}.

Two consequences for implementers. The artifact serialization MUST be
deterministic: nondeterministic map ordering, assembly timestamps or
per-request nonces inside the artifact violate invariance even with honest
intent. Verification material ({{artifact}} item 3) is NOT required to be
identical across requesters: a consistency proof may depend on which
earlier anchor a requester holds.

An `exchange` subject is invariant per (half digest, anchor) like any
other, but no two requesters hold the same half, so invariance there is
checked against the responder's own recorded ask: both parties' records
must name the same artifact digest.

# The Symmetric Ask {#symmetric}

Nothing here distinguishes the party that requested an action from the
party that performed it. Once both have sealed their halves of an
exchange, each citing the other's record by digest, either MAY ask the
other for evidence about it, using the `exchange` subject anchored on its
own half. No new message and no new state.

This gives the one property no single-responder exchange can provide. A
responder's log, however well witnessed, proves only the integrity of what
the responder chose to write. A counterparty that sealed its own half can
prove an *omission*: it holds a signed reply citing ({{carries}}) a half
the responder now claims not to have. Deployments MAY condition
interaction on evidence, for example serving only peers whose history card
verifies against an independently obtained checkpoint; such policy is
outside this document.

## Recording the Exchange {#recording}

Each side SHOULD seal its half of the exchange into its own records: the
requester its request and whichever outcome followed, the responder the
requests it received and the replies it sent. Requester-side recording is
what gives absence any meaning; responder-side recording is the
responder's counter-record when a reply it sent never arrived. Once both
are recordable, "I asked; they refused" becomes citable material, and each
party can grade the other's conduct from its own records, with no
authority in the loop. This document enables such policies and defines
none.

# Derivation-Scoped Disclosure {#derivation}

When `derivation` names a computation, its declared field set is the
**minimal disclosure**: the responder reveals exactly the fields the
computation reads. The responder MUST NOT disclose fields outside the
declared set in a derivation response, and MUST NOT evaluate a computation
whose declared set it is unwilling to disclose; the answer then is a
refusal, never a silently truncated evaluation. Three tiers follow:
**digests-only** (no derivation; nothing but digests disclosed, subject to
{{privacy}} on low-entropy content), **derivation-scoped** (a named
computation's declared fields, recorded in the request), and **full** (the
raw evidence, where the requester's role requires the whole record).

## The History Card {#history-card}

This document registers two history card derivations, `history_card/1`
and `history_card/2`. Their declared field sets contain no record content:
a card discloses commitments, external receipts over them, and the proofs
that each commitment extends an earlier one. Either card answers the
`checkpoints` or the `full_history` subject, both of which name the stream
the card is for. A request naming either over any other subject,
`checkpoint_range` included, is refused `no_such_subject`.

`history_card/2` is the default first question, the thing a stranger
checks before deciding whether to ask for anything else. Either card is
safe to serve under the digests-only tier, and a responder SHOULD answer
`history_card/2` to any requester unless it declines it for every
requester alike ({{privacy}}). Every card lists the checkpoint resolved by
`coverage`, so either is sufficient to verify any record the responder
later serves, by inclusion proof against a checkpoint the requester
already holds. A card that fails to verify is an unverifiable artifact
({{discipline}}).

[[EDITOR: open: whether to register a derivation for the result of a
sampled recomputation of a subject by a third party.]]

### history_card/1 {#history-card-1}

For the named stream, the result is the ordered list of tuples
(checkpoint, receipts for that checkpoint, consistency proof from the
previous checkpoint), from the stream's first checkpoint to the one
resolved by `coverage`. Its size is linear in the number of checkpoints
and independent of the number of records.

### history_card/2 {#history-card-2}

A `history_card/2` lists the stream's first checkpoint, then checkpoints
1, 2, 4, 8 and so on positions back from the anchor, then the latest ones
in full. Its size grows with the logarithm of the number of checkpoints.

**Positions.** Let n be the checkpoint position of the checkpoint resolved
by `coverage`, and W the window: an integer the responder chooses, from 1
to 64. W is not an input of the request, so under caller invariance a
responder lists the same W in every card it serves at the same anchor. The
card lists the checkpoints at the positions

~~~
P(n, W) = {0}
          union { n - 2^k : k = 0, 1, 2, ... and 2^k <= n }
          union { p : max(0, n - W + 1) <= p <= n }
~~~

in ascending order, each once. P depends only on n and W. For n of 1 or
more it holds at most W + floor(log2(n)) + 2 positions; a stream of a
million checkpoints gives at most W + 21.

**Entries.** Each listed position is one entry, the tuple (position,
checkpoint, receipts, consistency proof from the checkpoint of the entry
listed before it). The entry at position 0 carries no proof. A proof
between two listed entries spans every checkpoint between them, so the
card shows that each listed checkpoint extends the previous one without
listing those between. It does not show that a checkpoint not listed, or
one served to another requester, lies on the same history; receipts from
witnesses the requester accepts bring that into reach ({{security}}).

The result is a map with members `window` (W, an unsigned integer) and
`history` (the entries, in ascending order of position). Each entry is a
map:

| Member | Content |
|---|---|
| `position` | the entry's checkpoint position, an unsigned integer |
| `checkpoint` | the checkpoint |
| `receipts` | a list of the external receipts for that checkpoint, possibly empty |
| `consistency_from_previous` | the consistency proof from the previous entry's checkpoint; null in the first entry |

The encodings of a checkpoint, a receipt and a proof are the deployment's
evidence mechanism's. A deployment profile MAY add members to the result,
such as the anchor's digest or the stream's identifier.

**Verifying.** A requester checks a `history_card/2`, in order:

1. `window` is an integer from 1 to 64.
2. `history` is not empty, its positions strictly increase, and the first
   is 0.
3. With n the position of the last entry, the positions are exactly
   P(n, `window`).
4. Every checkpoint verifies under the deployment's evidence mechanism,
   under a key the requester accepts for the stream. The checkpoint at
   position 0 commits to no earlier checkpoint (for a Checkpointed Local
   Log, a `prev_size` of 0), and no checkpoint commits to a smaller body
   of evidence than the checkpoint of the entry before it. For a
   Checkpointed Local Log, an entry whose `log_size` equals the previous
   entry's has that `log_size` as its `prev_size` and the previous entry's
   commitment as its `prev_commitment`, and no two entries carry the same
   signed checkpoint (the same protected header and payload octets),
   whatever their unsigned headers or signature octets.
5. The first entry carries no proof, and every later entry's proof
   verifies that its checkpoint extends the previous entry's.
6. Every receipt covers its own entry's checkpoint. Which receipts count
   is requester policy.
7. The last entry's checkpoint is the anchor the response resolved.

A card that fails any check is an unverifiable artifact.

**What positions show.** A position is the responder's statement: a
checkpoint need not commit to its own position. Misnumbering cannot make
checkpoints that do not extend one another verify; it can only misstate
how many checkpoints lie between two entries. A requester that needs to
know fetches them ({{history-card-range}}). A deployment profile whose
checkpoints commit to their own position SHOULD require a verifier to
check each `position` against it.

### Checkpoints Between Listed Entries {#history-card-range}

A `checkpoint_range` subject (a, b) with no derivation asks for the
checkpoints at positions a through b inclusive. The artifact is a map:

| Member | Content |
|---|---|
| `history` | one entry per position from a to b, ascending, in the entry form of {{history-card-2}}; each entry's proof is from the checkpoint at the position before it, and the entry at a carries none |
| `consistency_to_anchor` | the consistency proof from the checkpoint at b to the checkpoint resolved by `coverage`; null when b is that position |

A requester holding a card asks for a gap under `expected_pin` set to the
card's anchor. It checks that the first entry carries the checkpoint its
card lists at a, that the last carries the one listed at b where the card
lists b, that every proof verifies, `consistency_to_anchor` included, and
that every receipt covers its own checkpoint. The receipts then date each
checkpoint in the gap, for example to show when a disputed record was
first covered. A requester that cannot fetch a gap in one answer fetches
it in parts, each starting at the last position of the part before.

A `checkpoint_range` request is refused `request_malformed` when the
bounds are not two unsigned integers or a exceeds b;
`coverage_unsatisfiable` when b exceeds the anchor's position;
`capacity_exceeded` when the range holds more checkpoints than the
responder serves in one answer, whoever asks; and `no_such_subject` when
it names a history card. The other reasons apply as to any request.

## The Record Payload {#record-payload}

A plain `record` answer carries the record as committed and the proof that
it is included under the anchor; its artifact digest is the subject
({{artifact}}). Where a record's header commits a payload by digest and
holds it apart from the record ({{Section 6 of
I-D.mih-agent-evidence-layer}}), that answer does not carry the payload.
This document registers `record_payload/1` to ask for it. It is a
different question over the same subject, so it does not change what a
plain `record` answer carries for anyone ({{invariance}}).

### record_payload/1 {#record-payload-1}

`record_payload/1` answers only a `record` subject. A request naming it
over any other subject is refused `no_such_subject`.

**The record's header.** The derivation reads the record's Evidence Layer
header ({{Section 4 of I-D.mih-agent-evidence-layer}}). A record binds its
header in exactly one of two ways, and its format says which members do
so: by commitment, the digest of the header's canonical form being a
member of the record (for a Capsule {{I-D.mih-scitt-agent-action-capsule}},
its `agent_input_digest` over the JCS form of the header), or by carrying
the header itself in a member its format or a profile designates. A record
that binds a header both ways, whether the same header or two different
ones, or binds none, does not answer `record_payload/1`. The header MUST
name exactly one payload commitment in `payload_commitments`; a record
whose header names none or several does not answer it either. A responder
refuses such a record `no_such_subject`: the derivation is supported, but
not for this subject ({{derivation-field}}).

**The answer.**

- **Artifact:** the payload bytes whose digest is the header's one payload
  commitment, exactly as held. The artifact digest is therefore that
  commitment; a payload of zero octets is answered like any other when its
  digest is the commitment. The artifact is a function of the record
  alone: every requester granted it, at any anchor under which the record
  is included, receives the same bytes.
- **Verification material:** the record as committed (for a Capsule, its
  preimage); the record's header, when the record binds it only by
  commitment; the anchor checkpoint; and the proof that the record is
  included under it, each in the deployment's evidence mechanism. With
  these, a requester that holds nothing but the anchor verifies the
  payload offline ({{artifact}}).
- **Declared fields:** the payload, the record as committed and its
  header. This is the full tier ({{derivation}}): a responder unwilling to
  disclose any of the three to a requester refuses, never sending one
  without the others.

**When the payload is not served.** The responder grants only when it
holds the bytes whose digest is the commitment, under the record's
current retention state, including any later record that changed it
({{Section 6 of I-D.mih-agent-evidence-layer}}). It never answers with
missing, partial or substituted bytes. Otherwise it refuses, taking the
first of these that applies:

1. The responder is unwilling to disclose the payload, the record or its
   header to this requester, the payload's state is `WITHHELD`, or the
   store states nothing about whether the payload exists:
   `not_authorized` or `policy_declined`, never `no_such_subject` or
   `retention_expired`, whatever the responder holds and whether or not a
   retention commitment has lapsed. This case is decided first, before the
   others and before the refusal of a record that does not answer
   `record_payload/1` (above), so no other refusal shows a requester
   anything about a payload it may not have.
2. The responder does not hold those bytes (`DELETED`, `PARTIAL`, bytes
   that do not hash to the commitment, or none): `retention_expired` where
   a retention commitment ({{retention}}) covered the record and has
   lapsed, otherwise `no_such_subject`.
3. The answer, which the responder would otherwise grant, is larger than
   it serves in one reply: `capacity_exceeded`, whoever asks. Permission
   is decided before size, so this refusal never shows that a payload the
   requester may not have exists.

Under `LEGAL_HOLD` the payload's actual state decides. A responder that
answers `policy_declined` uniformly ({{privacy}}) does so in the first two
cases and for a record that does not answer `record_payload/1` alike, and still refuses its own limits with `capacity_exceeded`
({{security}}). A retention commitment names a subject, not a derivation,
so one naming the record covers this answer too: a responder that no
longer holds the payload before the commitment's `until` breaks the
commitment, even while it still serves the plain record. A
`no_such_subject` refusal because the record does not bind exactly one
header, or its header does not name exactly one payload commitment, is
not a breach: the record never had an answer to this question. After `until`,
a payload withheld under the first case is still refused under it, not
with `retention_expired` as {{retention}} otherwise directs: the bytes
are not shown to be gone.

**Verifying.** A requester checks the envelope as {{envelope-members}}
says, steps 1 to 5, and then, in place of its step 6, in order:

1. The checkpoint carried in the material is the anchor: its digest is
   `anchor.digest`, and under `min_freshness` it attains the freshness
   that `anchor.freshness` states.
2. The digest of the record carried in the material is the subject.
3. The material proves that digest included under that checkpoint.
4. The record binds exactly one header, in exactly one way: under
   commitment, the material carries the header and the digest of its
   canonical form equals the record's commitment member; when the record
   carries its header, it commits no other. A record that binds a header
   both ways, or none, fails this step. A requester that also holds the
   record's header, obtained independently of the response (for example
   from a page listing the record that it has already verified), checks
   that it is the header bound here.
5. That header names exactly one payload commitment.
6. The artifact's digest is that commitment.

A response that fails any step is an unverifiable artifact
({{discipline}}), not a refusal. Passing them shows that the bytes are the
payload the record committed, under the anchor; it says nothing about
what the payload states.

# Retention Commitments {#retention}

A responder MAY issue a **retention commitment**: a signed statement that
a named subject stays answerable under this exchange until a stated time.
It carries:

1. the subject, in the form `record`, `exchange` or `range`
   ({{subject}}), and the evidence stream it belongs to;
2. `until`: the time after which the commitment lapses, covered by the
   signature;
3. optionally, `answers_within`: the **answer time**, the shortest waiting
   window under which the responder accepts that an absence counts against
   it;
4. optionally, a `route` at which the responder expects to be reachable,
   and a principal reference naming who is answerable, when that differs
   from the signer;
5. the responder's signature.

{{commitment-members}} gives its members and signing input.

A commitment promises *answerability*. It says nothing about whether the
bytes exist elsewhere and does not make the subject available; it makes a
later failure to answer attributable to the party that promised. It MAY be
carried alongside an artifact response, published with the responder's
checkpoints, or placed beside a digest in a citing record's reference
block. It MUST NOT appear in a request. A commitment that names a subject
by anything other than a digest or a position under a checkpoint is
malformed: the digest stays the identity.

Within `until`, an absence for the subject is recorded citing the
commitment ({{absence}}). It is chargeable to the signer only when the
requester's waiting window, from transmitting the request to the close of
the window, was at least the commitment's `answers_within`; an absence on a
shorter window is evidence only of the attempt, so a requester cannot
manufacture a chargeable absence with a short `deadline`. A commitment
that states no answer time makes every absence within `until` chargeable.
Likewise, a `deadline_unmet` refusal of a request whose `deadline` fell
less than `answers_within` after the responder received it is not a breach.
A responder MAY state the same value in its manifest ({{manifest}}). A
refusal carrying `not_authorized`,
`coverage_unsatisfiable`, `request_malformed`, `request_unauthenticated`
or `derivation_unsupported` reflects the request or the responder's
capabilities and is not a breach. `capacity_exceeded` is never a breach,
within `until` or after: anyone can load a responder, so counting it would
let any requester manufacture broken commitments. Any other reason
(`no_such_subject`, `policy_declined`, `deadline_unmet`) within `until`
is a broken commitment, except a `deadline_unmet` refusal exempted above
and a `record_payload/1` refusal of a record that never had a payload
answer ({{record-payload-1}}), and because the refusal is signed, the breach
documents itself. After `until`, the correct refusal is
`retention_expired`.

Retention is declared up front, subject by subject. A responder that has
issued no commitment for a subject has promised nothing about how long it
stays answerable. A responder that shortens its retention changes only
what it commits to from then on; a subject under an unexpired commitment
stays promised until that commitment's `until`, and this document defines
no way to withdraw it. A name staying resolvable and the bytes staying
unchanged are two different promises: the digest keeps the second, and the
commitment names who is answerable for the first, and until when.

# Responder Keys {#responder-keys}

Every reply is authenticated by the responder's signature, and verifying
it needs a key for the responder that the requester obtained independently
of that reply. This document defines no key list and no key-discovery
protocol. A requester accepts a key from one of these sources. Sources 1
and 2 can give a responder key or a checkpoint key; source 3 gives only a
checkpoint key:

1. **Its own record of a prior exchange:** a key under which it already
   verified and recorded a reply (a responder key), or the responder's
   checkpoints (a checkpoint key), from the party it means to ask. This
   source cannot serve a first exchange.
2. **An enrolment:** a key the parties exchanged out of band under an
   agreement or by configuration, as a log verifier obtains a log's key
   "by a means outside" the log's specification
   ({{Section 4.1 of I-D.mih-scitt-checkpointed-local-log}}).
3. **A witness or log publication:** a checkpoint key published for a log
   identity by a party the requester accepts as independent of the
   responder, such as a witness that countersigns the log's checkpoints or
   a Transparency Service that registered them under that key. This
   document cites such publications and adds nothing to them.

Two keys are in play, and they need not be the same. A reply (an envelope
or a refusal) verifies under the **responder key**, the key it names in
`responder` or `key_id` ({{envelope-members}}, {{refusal-members}}). An
Ed25519 key identifier is the key itself; an ML-DSA key identifier is a
thumbprint, so the requester obtains the public key from one of these
sources and selects it by that thumbprint ({{sig-algs}}). A history card and the
checkpoints in an answer verify under the **checkpoint key** of the log
they come from. Source 3 gives a checkpoint key: a card that verifies
under it shows a log's history, not whose log it is. A requester MUST NOT
treat a checkpoint key as the responder's, or a responder key as the log's,
unless the two are the same key, a record signed under both keys binds
them, or the requester pinned the pair itself (source 1 or 2).

A key read from the manifest, an Agent Card, a tool listing, a directory
entry, or any reply is **self-asserted**: it lets the requester check that
later replies come from the holder of that key, not that the key is the
responder's. A requester that verifies a reply only under a self-asserted
key records it as such. A requester that holds no accepted key still
records the reply bytes as received; it can verify them once it obtains a
key.

A stranger therefore climbs a short ladder without any negotiation
protocol. First, what any requester may have: the unsigned manifest says
how to ask, and checkpoints and a history card verify under a checkpoint
key from source 3, which shows the history of some log, not yet the
responder's. Then a first exchange: its reply's key is self-asserted, and
becomes source 1 for later exchanges only once the requester has checked
it otherwise or accepts it on first use, which is its policy. Then
enrolment (source 2).

# Bindings {#transports}

A binding moves the request bytes and the reply bytes; it adds no message,
no outcome, and no member of any signed object. Three bindings are
normative: the HTTP API ({{http-api}}), A2A ({{a2a-binding}}) and MCP
({{mcp-binding}}). The wake of {{wake}} tells a party when to look.
Further carriages are informative ({{other-carriages}}).

## Carriage Rules {#carriage}

These rules apply to every binding, normative or not.

1. **Octets, not values.** A carriage moves the request and reply bytes as
   opaque octets and never parses and re-serializes them. Where a JSON
   carriage writes bytes as text, the octets are those obtained by
   decoding that text. The request digest ({{artifact}} item 4,
   {{refusal}} item 1) is computed over those octets as received, never
   over text or a re-serialization.
2. **One request, one digest.** The same request bytes have the same
   digest over every binding. A requester that may send one request over
   several bindings SHOULD send the same octets over each.
3. **Two media types, same encoding back.** A request is labeled
   `application/json` for JCS {{RFC8785}} or `application/cbor` for
   deterministic CBOR ({{Section 4.2 of RFC8949}}), compared as exact
   strings with no parameters. Over the three normative bindings a
   responder MUST accept `application/json` and MAY accept
   `application/cbor`. Bytes under any other label are not a request. A
   responder writes the reply in the request's encoding, labeled with the
   request's media type.
4. **Carriage is not request.** Nothing a carriage adds is part of the
   request: HTTP header fields and signatures, message and task
   identifiers, context identifiers, metadata, protocol-version and
   extension headers, follow-up messages, and any client identification.
   None of it is covered by a signature this document defines, and none of
   it may influence the artifact ({{invariance}}).
5. **Errors are not refusals.** Authentication or authorization in the
   carriage decides whether a responder answers, never what a given
   subject under a given anchor yields. A responder that declines puts a
   signed refusal in the reply position, or sends no reply. A carriage
   error, task failure or error flag is never a refusal, and a responder
   MUST NOT present one as its refusal ({{discipline}}).
6. **Classified by the reply bytes.** A requester classifies what it
   receives by the reply bytes alone. Status codes, task states, error
   flags and human-readable text never make a reply an artifact response
   or a refusal, and never make a reply absent. Anything that is not a
   reply in the binding's reply position leaves the request pending and,
   once the window closes, is recorded as absence.
7. **Each reply on its own.** Each distinct reply is classified and
   verified on its own; a reply delivered more than once under the same
   carriage identifier is one reply. Two replies to one request digest are
   compared as any two artifacts are ({{invariance}}).

## HTTP API {#http-api}

The HTTP API follows the conventions of {{RFC9205}} and the style of
{{RFC10103}}: a discovery document at a well-known URI, one
POST, and problem details for errors. Its URLs are the responder's to
choose; the only fixed path is the registered well-known URI.

### Discovery: the Manifest {#manifest}

A responder that offers the HTTP API MUST serve a **manifest** at
`/.well-known/evidence-manifest` ({{RFC8615}}) on the origin of the API,
unless it shares that origin with another responder. A requester that
knows only the origin fetches it with GET. The manifest is a JSON object:

| Member | Presence | Value |
|---|---|---|
| `request_url` | REQUIRED when `bindings` lists `http` | the URL the requester POSTs requests to ({{http-request}}) |
| `drafts` | REQUIRED | the Internet-Draft names, with revision, whose request map the responder accepts, for example `draft-mih-agent-evidence-request-05` |
| `subject_forms` | REQUIRED | the subject form tokens the responder answers ({{subject}}) |
| `bindings` | REQUIRED | binding tokens: `http`, `a2a`, `mcp`, and any token a listed profile defines for another carriage |
| `profiles` | OPTIONAL | identifiers of deployment profiles the responder implements |
| `derivations` | OPTIONAL | derivation identifiers any requester may name |
| `refusal_policy` | OPTIONAL | `uniform` or `specific` ({{refusal}}) |
| `answers_within` | OPTIONAL | a duration ({{values}}): the answer time the responder states in its retention commitments ({{retention}}) |
| `requester_auth` | OPTIONAL | `accepted` or `required` ({{requester-auth}}); absent means the responder authenticates no requester |

`drafts` and `profiles` are the version signal of the API: a requester
forms its request under a listed revision or profile. Every value is a
text string or a non-empty array of text strings sorted by code point with
no duplicates. The manifest has no number, boolean or nested map, so a
count or a structure has no place to go, and two honest copies of one
responder's manifest are byte-equal under JCS. No stream identifier is
listed, since no request member names a stream. A responder MUST NOT include members or tokens
beyond those defined by this document and by the profiles it lists; a
requester ignores a member or token it does not know. `answers_within` in
a manifest binds nothing: the value in a commitment governs
({{retention}}). The manifest does not point at commitments, which travel
with an artifact response ({{envelope-members}}) or wherever the responder
publishes them.

The response body is the JCS serialization of the manifest, with media
type `application/json`. The manifest carries no envelope.
A responder MUST serve the same manifest to every requester, authenticated
or not, and the same value over every binding that carries one (the A2A
extension `params`, the MCP `evidence_manifest` tool): a manifest
tailored to its caller is a per-audience statement. The manifest is
unsigned; nothing in it, including any key it mentions, is evidence of the
responder's identity ({{responder-keys}}).

How a requester learns the origin is outside this document, and nothing
here depends on any directory. Directories are one way: an entry in a
per-domain discovery file such as an ARD file at `/.well-known/ard.json`
{{ARD}}, in the AI Catalog, or in the NANDA Index {{NANDA-INDEX}} can point
at a responder's signed evidence commitment through an entry in its
`trustManifest.attestations`, and the commitment says how to ask
({{EVIDENCE-COMMITMENT}}). Finding a responder through a directory
confers no trust.

### Asking {#http-request}

The requester sends POST to `request_url` with the request bytes as the
content and `Content-Type` set to the request's media type
({{carriage}} rule 3). The request URL SHOULD be an `https` URL.

- **A reply.** A 200 (OK) response ({{Section 15.3.1 of RFC9110}}) whose
  `Content-Type` is the request's media type carries the reply bytes: an
  artifact response or a signed refusal, told apart by the bytes
  ({{carriage}} rule 6). A refusal is a successful exchange carrying a
  refusal answer, so it is a 200.
- **Not a reply.** Every other response, whether generated by the
  responder or by an intermediary, is not a reply and leaves the request
  pending ({{pending}}): any other status code, a 200 with another
  content type, a redirect the client did not follow, a proxy's
  authentication challenge, a connection that closed. None of these is a
  refusal, and a requester MUST NOT record one as a refusal.
- **Errors.** A responder that does not answer reports why, if at all, as
  problem details: {{RFC9457}} (`application/problem+json`) for a JSON
  request, {{RFC9290}} for a CBOR request. A request under an unsupported
  media type gets 415 (Unsupported Media Type). Problem details are
  transport errors: a requester MUST NOT depend on their content and MUST
  NOT treat one as a refusal. A responder that refuses MUST send a signed
  refusal, never a problem details object.

**Large answers.** A responder that will not serve an answer of the size
asked refuses `capacity_exceeded`, and the requester asks for a narrower
range. The API never paginates an answer at the HTTP layer: range requests
and paged responses would change the bytes the artifact digest covers.

**Static resources.** A responder MAY also serve pinned static resources
by GET, such as its checkpoints, at URLs it makes known by other means. A
GET response is not an artifact response and carries no envelope; a
requester that needs the binding of {{artifact}} items 4 to 6 POSTs the
request, pinned or not.

The same API can be mapped onto CoAP {{RFC7252}}; this document does not
specify that mapping.

### Retries and Replay {#http-retries}

HTTP clients and intermediaries retry POSTs. A request whose bytes are
identical to one the responder has already answered is a retry, never a
replay. A responder that checks replays MUST keep, for its replay window,
the reply it returned for each request digest, and MUST answer identical
bytes within that window with the stored reply, byte for byte, without
checking the retry's authentication time window again. Only different
request bytes that reuse a `nonce` the responder has seen from the same
authenticated requester within the window are a replay, refused with
`request_unauthenticated` (or uniformly `policy_declined`). A responder
that checks no replays answers a retry afresh. Every authenticated request
carries a `nonce` ({{nonce}}).

### Pending and Polling (Optional) {#http-pending}

A responder MAY defer an answer. It then answers the POST with 202
(Accepted) ({{Section 15.3.3 of RFC9110}}) and a `Location` header field
naming a status resource. The `Location` URL is opaque and chosen by the
server: it MUST NOT be derivable from the request bytes or their digest
alone, since a digest of a low-entropy request can be guessed. A retry of
the same request bytes MUST receive the same `Location`. When the POST
was authenticated, a GET of the status resource MUST carry an HTTP Message
Signature under the same key, covering `@method` and `@target-uri`
({{requester-auth}}), and the server answers no other GET of it;
otherwise the unguessable `Location` is the only control. While the request is pending the GET answers 204 (No
Content), and once answered it returns the reply as a 200 response would
to the POST. A 202 is not a reply and records nothing; any other response
to the GET is not a reply.

A 202 and a 204 SHOULD carry a `Retry-After` field ({{Section 10.2.3 of
RFC9110}}). While its window is open, a requester MUST NOT GET the
`Location` again before the time it states, and without one MUST apply
exponential backoff with jitter, the retry rule of {{Section 5.1 of
RFC10103}}, and cap its number of retries. A requester that
reaches its cap while the window is open stops polling; the request is
still pending ({{pending}}), and the requester MUST NOT record an absence
until it has made the read described below. Once the reply is
stored, the server MUST return it at the `Location`, byte for byte, until
at least 24 hours after the later of the time it was stored and the
request's `deadline`; afterwards a GET MAY be answered 404 (Not Found),
which is not a reply. Before it records an absence for a request answered
with 202, a requester MUST GET the `Location` once after its window
closes. This read is made even when `Retry-After` states a later time:
the rule above against an earlier GET does not apply to it, and
`Retry-After` never extends the window. A reply it receives then is the
outcome of the exchange, classified as any reply, and no absence is
recorded; its `issued_at` shows when it was issued.

A responder without inbound reachability MAY be served by a gateway that
answers the POST with 202 and an opaque `Location`, relays the request to
the responder (for example over a mailbox carriage, {{mailbox}}), and
serves the reply at the `Location` once it arrives. The gateway is a
carriage. It signs nothing, and it cannot alter the reply undetected,
because the requester verifies the reply under the responder's key
({{responder-keys}}), not the gateway's. A gateway that cannot reach the
responder sends no reply; it never sends a refusal. A gateway relays only
the request bytes, so a requester signature ({{requester-auth}}) reaches
the responder only if the two agree on how the gateway checks it; this
document does not define that.

### Caching {#http-caching}

A response to the POST, and every response to a status resource, MUST
carry `Cache-Control: no-store` ({{Section 5.2.2.5 of RFC9111}}): a cached
reply served for another request would carry the wrong request digest, and
a cached "pending" would hide an answer. A pinned static resource is the
same bytes for every client by construction and MAY be served with a
freshness lifetime and `Cache-Control: immutable` ({{RFC8246}}). Nothing else this API serves is
cacheable: the manifest, problem details and every other response carry
`Cache-Control: no-store`. A requester may keep a manifest it fetched for
its own use.

## A2A Binding {#a2a-binding}

This binding uses A2A version 1.0.1 ({{A2A}}). Field names are A2A's.
A2A's JSON bindings write the bytes of a `raw` part as base64 with padding
({{Section 4 of RFC4648}}).

**Declaration.** A responder that carries this exchange over A2A lists one
extension in its Agent Card's `capabilities.extensions`, with `uri`
exactly `https://datatracker.ietf.org/doc/draft-mih-agent-evidence-request/`,
`required` set to `false`, and the manifest ({{manifest}}) as `params`. A
responder MUST NOT advertise this binding under any other URI. The Agent
Card SHOULD list `application/json`, and `application/cbor` when the
responder accepts it, among its default input and output modes.

**Request.** The request is one `Message` with role user, whose `parts`
hold exactly one `Part` whose `raw` is the request bytes and whose
`mediaType` is one of the two media types of {{carriage}}, and whose
`extensions` contain the extension URI. The requester MUST send A2A
version `1.0` and list the extension URI in A2A's extensions service
parameter; without a version, A2A reads the request as an earlier version.
The `Message` MUST NOT carry a `taskId`, so that each request starts its
own task. If the requester sets accepted output modes, they MUST include
the request's media type. A `Message` that holds the request in any other
form (a `data` or `text` part, metadata, or a `raw` part of another media
type) carries no request bytes to digest; it is not a request, and the
responder MUST NOT answer it with an artifact response or a refusal.

**Reply.** The responder MUST return a `Task`, not a direct `Message`. Its
reply is one A2A `Artifact` whose `extensions` contain the extension URI,
with exactly one `Part` whose `raw` is the reply bytes and whose
`mediaType` is that of the request. When streaming, the responder MUST send
that `Artifact` whole, in one update that neither appends to an earlier one
nor is followed by another chunk. Artifacts with the same `artifactId` are
one reply. An A2A `Artifact` is a container in A2A's task model, not the
evidence artifact, and none of its own fields is signed or verified. Both
an artifact response and a refusal leave the task completed. A follow-up
`Message` that continues an interrupted task carries no request bytes and
is carriage.

The requester classifies a task by its reply `Artifact`, whatever the task
state: a reply `Artifact` of the form above is a reply; one of any other
form is not; with no reply `Artifact`, a task that is submitted, working,
waiting for input or authorization, or in an unspecified state is pending;
with no reply `Artifact`, a task that is completed, rejected, failed or
canceled, an A2A error, and a direct `Message` are no reply. None of them
is a refusal.

## MCP Binding {#mcp-binding}

This binding uses MCP revision 2026-07-28 ({{MCP}}). Field names are
MCP's.

**Listing.** A responder that carries this exchange over MCP lists two
tools under exactly these names: `evidence_manifest`, which takes no
arguments and whose `structuredContent` is the manifest ({{manifest}}),
and `evidence_request`.

**Request.** The arguments of `evidence_request` are exactly two members:
`request`, the request bytes in base64url without padding ({{Section 5 of
RFC4648}}), and `media_type`, one of the two media types of {{carriage}}.
The input schema admits no other member. The `request` member MUST NOT be
annotated to be copied into an HTTP header, which would expose it to
intermediaries ({{privacy}}). Arguments without this form (a member
missing or extra, `request` not base64url, another `media_type`) carry no
request bytes, and the responder MUST NOT answer them with an artifact
response or a refusal. Arguments with this form that decode to bytes that
are not a well-formed request are a request, refused `request_malformed`.

**Reply.** Both an artifact response and a refusal are returned as a
complete tool result, with the error flag false, whose
`structuredContent` is a map with `reply`, the reply bytes in base64url
without padding, and `media_type`, that of the request. A requester reads
only `structuredContent`: a `reply` in base64url with the request's
`media_type` is the reply, whatever the error flag says. A result asking
for further input, with no reply yet, leaves the request pending, and a
retry MUST carry the same `request` and `media_type`. Anything else (a
result without such a `reply`, a protocol error, an unknown tool) is not a
reply and never a refusal, whatever its text says.

## Wake {#wake}

A party whose request or reply bytes wait somewhere it does not itself
listen would otherwise have to poll. Two parties hold such bytes for
another: a gateway ({{http-pending}}) holding a request for a responder
without inbound reachability, and an always-on responder holding a reply
for a requester that is not listening. Either MAY send the waiting party a
**wake**: a pointer that says where to look and nothing more. Its members
are:

- `kind`: `"request"` when a request has arrived for the party as
  responder, or `"reply"` when a reply has arrived for it as requester;
- `request_digest`: the request digest, written as the reply identifies
  the request ({{artifact}} item 4, {{refusal}} item 1);
- `carriage_id` (optional): the identifier the carriage gives the bytes,
  under which they can be fetched, such as a status resource or a relay
  event identifier.

A wake MUST NOT carry the request or reply bytes, the subject, or any other
content of either: the infrastructure that delivers it is an intermediary,
and a request digest can confirm a guessed low-entropy request unless the
request carries a nonce. A wake is not a message of this exchange: it is
not a request, a reply, a refusal or an absence, it is covered by no
signature this document defines, and the carriage rules are unchanged.
The party fetches the bytes over the carriage and handles them as if no
wake had been sent. A forged or replayed wake costs a needless fetch, and a
suppressed one can delay a party past a `deadline`, so a requester checks
the carriage itself before it records an absence.

**Binding to MCP Events.** A party that sends a wake to an MCP client
MUST deliver it under the MCP Events
extension (`io.modelcontextprotocol/events`, {{MCP-EVENTS}}) as an event
type named `evidence_request.arrived`, listed for poll or push delivery,
or both. Its `inputSchema` admits no arguments, its `payloadSchema` admits
exactly the members above, and the event's `data` is the wake. Where a
`carriage_id` exists, the server also uses it as the event's `eventId`, so
that a repeated event is recognized. An example occurrence in a poll
result, with illustrative values:

~~~ json
{
  "eventId": "c-0001",
  "name": "evidence_request.arrived",
  "timestamp": "2026-12-12T12:00:00Z",
  "data": {
    "kind": "request",
    "request_digest": "example-request-digest",
    "carriage_id": "c-0001"
  }
}
~~~

Other push paths (for example, webhooks) may deliver the same pointer;
this document does not specify them. A webhook needs a callback the party
can be reached at, which a party without inbound reachability lacks.

# Requester Authentication (Optional) {#requester-auth}

Nothing in the core of this document authenticates a requester. A
responder MAY require it, and this section defines the one mechanism for
the HTTP API. Over A2A and MCP, the carriage's own authentication serves,
and this document adds none. A request is **authenticated** when the
responder checks a requester authentication bound to it: over HTTP, the
signature below; over A2A or MCP, the carriage's. An authenticated request
without a `nonce` is refused `request_malformed`. Whatever the binding, authentication decides
**whether** a responder answers, never **what** a given subject under a
given anchor yields ({{invariance}}).

A requester authenticates a POST with an HTTP Message Signature
{{RFC9421}}. The signature MUST cover the `@method` and `@target-uri`
derived components and the `Content-Digest` field {{RFC9530}} computed
over the request bytes, and its parameters MUST include `created` and
`keyid`. The signature and the `Content-Digest` field are carriage
({{carriage}} rule 4): they are not part of the request, not covered by
the request digest, and never recorded in the artifact. An authenticated
request MUST carry a `nonce` ({{nonce}}).

Which requester keys a responder accepts is responder-local configuration,
not anything this document or the manifest defines. The manifest MAY state
through `requester_auth` that the responder accepts or requires
authentication, so a stranger knows what it needs before it asks; it never
lists accepted keys. A responder that does not accept a request's
authentication (a signature that does not verify, a key it does not know,
a `created` outside its window, a replayed nonce) refuses with
`request_unauthenticated`, or uniformly with
`policy_declined` ({{refusal}}). A known requester its policy does not
serve is refused `not_authorized`. An authentication challenge from an
intermediary is not a reply ({{http-request}}).

# Security Considerations {#security}

**The coverage anchor is the whole game.** A response that is not
verifiable against an anchor the requester obtained or constrained
independently is a story with a signature on it. Requesters SHOULD prefer
`expected_pin` with independently obtained anchors: published checkpoints,
transparency-service receipts {{RFC9943}}, mutually recorded prior
exchanges. `min_freshness` responses inherit only whatever independence
the responder-selected anchor has.

**Split views.** Caller invariance binds the artifact to (subject,
anchor), not the anchor to a single history. A responder that keeps
divergent histories and steers each requester to an anchor on "its" fork
serves individually verifiable answers while defeating invariance in
substance. Anchor consistency ({{invariance}}) makes a fork provable once
two served anchors are compared, but detection needs that comparison
(anchor gossip, or external witnessing), which is outside this document.

**Freshness is not recency, and staleness is the requester's to manage.**
A just-issued anchor can commit to a history omitting everything the
responder chose never to record, and a time-based `min_freshness` met by a
responder-issued anchor is self-attestation absent external witnessing. A
requester pinning a cached anchor gets exactly what that anchor covers;
the exchange makes staleness visible (the anchor is identified in every
response) but cannot make a stale pin fresh.

**Integrity is not coverage.** The exchange establishes that an artifact
verifies against an anchor and is the same for every asker. It never
proves that the responder's evidence is complete: a responder that never
recorded an event, or keeps a second stream it is never asked about,
produces verifiable, invariant answers with the event absent.
Counterparty-held records are the complement ({{symmetric}}). Deployments
SHOULD NOT present a verified artifact as proof that nothing else
happened, and a requester SHOULD NOT treat a declared "absent" category
({{categories}}) as proof that nothing of that category exists.

**Responder keys.** Every property above assumes the requester verifies
replies under a key it accepted from a source of {{responder-keys}}. A
self-asserted key, from the manifest or from a reply, proves only
continuity with itself. A `route` is chosen by the requester and may be
wrong, stale or adversarial; a reply signed by a key other than the
responder's is not a reply from the responder, whatever route or gateway
it arrived by.

**Signature algorithms.** A reply is as strong as the algorithm that
signed it. Ed25519 stays for the replies of earlier revisions; a signer
moving to ML-DSA ({{sig-algs}}) issues new replies under a new key and
cannot re-sign what it issued before. `alg` is signed, and an ML-DSA
thumbprint covers the key's own `alg`, so an object cannot be read under
another algorithm than the one it was signed with. A requester that
accepts an Ed25519 key for a responder still accepts what that key signs:
moving a responder to ML-DSA is the requester's decision to stop accepting
the Ed25519 key, which this document does not make for it. An ML-DSA-65
or ML-DSA-87 signature is about 52 or 72 times the size of an Ed25519 one,
which a responder that signs refusals for strangers weighs in its limits.

**Intermediaries and gateways.** Proxies, gateways and event
infrastructure can drop, delay or replay bytes, and can answer with their
own status codes. They cannot make a reply that verifies, and the
classification rules ({{carriage}}, {{http-request}}) keep their own
responses from being recorded as refusals. An on-path party that
suppresses a reply produces exactly the absence a silent responder would;
absence is therefore unauthenticated and weighs little against the
responder. Responder-side recording ({{recording}}) is the counter-record,
and deployments SHOULD use integrity-protected transports.

**Refusals carry weight only when recorded, and partitioning is visible
only in records.** A responder can serve a friendly requester and refuse
everyone else, each refusal well-formed and permitted, recreating a
per-audience view through the pattern of refusals. Authorization stays
responder policy; signed refusals make the pattern demonstrable from the
accumulated records of the refused. A signed refusal is a statement the
responder may later be confronted with, including a `no_such_subject`
for a subject it later serves, and responders SHOULD choose reason tokens
with the care they give any signed statement.

**A retention commitment is a promise, not availability:** deployments
SHOULD NOT present one as a guarantee that the evidence will be there. The
symmetric ask closes omission, not fabrication: a counterparty's half
proves that an exchange existed and what each side committed to, not that
the content either recorded is true.

**An unavailable-window statement is the responder's word.** A responder
can state a window it was never in, or a flattering class; the statement
is attributable because it is signed and registered, and a counterparty's
records can contradict it. A statement registered after an absence may
have been written to explain it away, which the "stated afterwards" label
shows; the label holds only because the registration time comes from a
receipt by a service the reader accepts as independent of the responder.
A party flooding a responder cannot forge a statement or make an absence
read as a refusal, and a statement read as proof of attack would let any
responder excuse any absence.

**Denial of service and signing oracles.** Requests are cheap; artifact
assembly, fresh commitments under `min_freshness`, derivations and
signatures are not. A responder that signs refusals for unauthenticated
strangers is a signing service anyone can drive, and SHOULD rate-limit
them. A responder MAY apply rate and cost limits freely, and one that
declines for its own load or limits MUST refuse `capacity_exceeded`, never
`policy_declined` or `not_authorized`, so that those two remain statements
about policy; the uniform-`policy_declined` posture does not extend to
load shedding. Load shedding MUST NOT take the form of caller-variant
artifacts. Because `capacity_exceeded` never breaches a retention
commitment, flooding cannot manufacture broken commitments; the converse
is that a responder can withhold a committed subject indefinitely by
answering `capacity_exceeded`, and a requester can only retry and treat
the status as unknown ({{status-mapping}}).

**Retries.** Treating an identical retry as a replay would turn every
network-level retry into a refusal; {{http-retries}} answers it with the
stored reply instead. The `Location` of a deferred answer is opaque and
needs the POST's authentication, so that a guessed digest does not reveal
whether, or how, a request was answered ({{http-pending}}).

# Privacy Considerations {#privacy}

**Digests-only is the default posture.** The base exchange discloses
digests, positions and anchors, not content. Content is disclosed only
through a derivation ({{derivation}}) or a full-tier artifact,
deliberately, and where recorded, with a record of what was disclosed, to
whom, under which request.

**Low-entropy content defeats digest opacity.** A digest of an enumerable
value can be reversed by dictionary. Subjects, correlation identifiers and
digests-only responses over low-entropy content SHOULD be salted or
otherwise hardened per the deployment's evidence format; this document
defines no salt discipline but requires deployments to have one wherever
digests are relied on to conceal enumerable content.

**Reason tokens, coverage probes and history cards leak.** The difference
between `no_such_subject` and `not_authorized` reveals whether the subject
exists. A size-based `min_freshness` is a threshold query: a requester can
binary-search it to learn the log's size and growth. A history card
discloses the number and spacing of checkpoints, and a list of answered
forms that stops naming `checkpoints` tells readers a stream has passed a
size. A responder MAY answer `policy_declined` uniformly wherever a more
specific token would disclose what its policy protects, coverage refusals
and the history cards included; the uniformity is the point, since a
per-requester choice leaks by differentiation. A `capacity_exceeded`
refusal discloses that the responder was at a limit.

**Exchange subjects reveal a relationship,** and correlation identifiers
SHOULD be non-identifying: an intermediary that sees an `exchange` request
learns that the two parties interacted, and an identifier naming a person
leaks that name to every party that sees the request.

**The ask itself leaks interest.** Asking about a subject reveals that the
requester cares about it, to the responder and to intermediaries. Over
every binding the carriage reveals that an evidence request was made, even
when the request bytes are protected: a POST to a URL listed in a
manifest, an A2A extension header, an MCP tool name, a wake. Transport
confidentiality protects against intermediaries, never against the
responder.

**Authentication and principals are disclosure.** A requester signature
({{requester-auth}}) or a bound principal reference discloses its key or
identifier to whoever observes the exchange; whether that is sensitive (a
persistent key versus a one-time key) is the deployment's choice.

**Discovery and statements disclose operational state.** A manifest says
what can be asked, never what exists, and a responder SHOULD keep counts,
times and digests of its evidence out of it. An unavailable-window
statement tells every reader that the responder was unavailable, when, and
in which coarse class; any other member a responder adds to one is not
limited by this document and is disclosed to every reader of its stream.

# IANA Considerations {#iana}

## Evidence Request Refusal Reasons

This document requests that IANA establish a registry titled "Evidence
Request Refusal Reasons", with registration policy Specification Required.
Each entry consists of a reason token (lowercase ASCII,
underscore-separated), a one-line description, and a reference. The
initial contents are:

| Token | Description | Reference |
|---|---|---|
| `not_authorized` | the responder's policy does not authorize this requester for this subject | This document |
| `no_such_subject` | the subject does not resolve to evidence the responder holds | This document |
| `coverage_unsatisfiable` | the responder cannot satisfy the coverage constraint as stated | This document |
| `derivation_unsupported` | the responder does not support the named derivation | This document |
| `policy_declined` | the responder declines without further characterization | This document |
| `deadline_unmet` | the responder cannot answer within the stated deadline | This document |
| `request_malformed` | the request is not well-formed as specified by the defining document | This document |
| `retention_expired` | the responder's retention commitment for this subject has lapsed | This document |
| `capacity_exceeded` | the responder declines for a limit of its own (load, size, a transient fault), whoever asks | This document |
| `request_unauthenticated` | the request's requester authentication does not verify | This document |

## Evidence Request Derivations

This document requests a registry titled "Evidence Request Derivations",
registration policy Specification Required. Each entry consists of a
derivation token (lowercase ASCII, underscore-separated, with a `/N`
version suffix), a one-line description, the declared field set or a
reference to it, and a reference. The initial contents are:

| Token | Description | Declared fields | Reference |
|---|---|---|---|
| `history_card/1` | checkpoints, receipts, and consistency proofs for a stream | none (no record content) | {{history-card-1}} |
| `history_card/2` | the first checkpoint, samples back from the anchor and the latest window, with receipts and consistency proofs between them | none (no record content) | {{history-card-2}} |
| `record_payload/1` | the payload a record's header commits, with the record, its header and its inclusion proof | the payload, the record as committed and its header (full tier) | {{record-payload-1}} |

## Well-Known URI

This document requests that IANA register the following in the
"Well-Known URIs" registry ({{RFC8615}}):

URI suffix:
: evidence-manifest

Change controller:
: IETF

Specification document(s):
: This document, {{http-api}}

Status:
: provisional

Related information:
: None

The unavailable-window reason classes ({{unavailable-window}}) are a
closed list fixed by this document, not a registry, and need no IANA
action. This document makes no other requests of IANA.

--- back

# Other Carriages (Informative) {#other-carriages}

This appendix is informative. The carriages below move the same request
and reply bytes under the carriage rules of {{carriage}}. None of them is
required for conformance, and none adds a message, an outcome, or a member
of any signed object.

## Relay Mailbox {#mailbox}

A responder with no inbound reachability has no endpoint for the
normative bindings. Over a relay mailbox, both parties connect outward to
a relay: the requester publishes the request bytes addressed to the
responder's mailbox key, and the responder publishes a reply naming the
request. The relay can drop, delay, replay or read what it carries; it
cannot make a reply that verifies. {{NOSTR-MAILBOX}} specifies one such
carriage, experimentally and outside any Internet-Draft. A gateway
({{http-pending}}) can put such a mailbox behind the HTTP API, and a wake
({{wake}}) tells either party when bytes have arrived.

## Peer-to-Peer Stream {#p2p-stream}

On a multiplexed peer transport that negotiates named subprotocols at
connection time, the exchange can run as the subprotocol
`evidence-request/1`: one request frame and one response frame, each the
deterministic CBOR encoding ({{Section 4.2 of RFC8949}}) of a request or a
reply. Absence is the stream closed or timed out without a response frame.
A peer that does not offer the subprotocol has not refused; it has not
answered, and the requester records an absence. The identifier is a
constant of this document; it is not registered in any subprotocol
registry.

## A Route Resolved Through Delegated Routing {#route-example}

A `route` may be a libp2p peer ID. A requester holding only the peer ID
can resolve it to addresses over the Delegated Routing V1 HTTP API
({{DELEGATED-ROUTING}}), whose closest-peers lookup (IPIP-0476) finds the
peers nearest that ID. A peer ID is derived from a key, so it is a
self-certifying name: a peer that answers under it holds that key. That
is not trust. Whether the key is the responder's is the question of
{{responder-keys}}, and the reply is verified under an accepted key like
any other.

# Worked Example: An Unavailable Window {#unavailable-example}

A responder holds a retention commitment for an exchange that two
requesters, A and B, ask about while a dispute is open. From 10:00 to
10:40 it is flooded and answers nothing.

- At 10:05 it seals a statement with `start` 10:00, `end` 10:40 and
  `reason_class` `flood`; its checkpoint receives a receipt at 10:06, the
  registration time.
- A asks at 10:10 with a `deadline` of 10:20, gets no answer, and at 10:20
  records an absence citing the commitment. A reader holding both shows
  "no answer; holder states unavailability", class `flood`, period 10:00
  to 10:40, stated at 10:06, before A's window closed.
- B asked at 09:40 with a `deadline` of 09:55 and recorded an absence at
  09:55, which the first statement does not cover. At 11:30 the responder
  seals a second statement, `start` 09:30, `end` 09:58, class `outage`,
  with a receipt at 11:31. It covers B's absence, and a reader shows it
  with class `outage` and the period 09:30 to 09:58, labelled "stated
  afterwards".

Neither reader shows a refusal or an attack. Both absences remain A's and
B's own records, still citing the commitment; how a relying party weighs
them is its policy. The commitment states no answer time, so both are
chargeable to the responder; had it stated an `answers_within` of `PT30M`,
neither window (ten and fifteen minutes) would be ({{retention}}).

# Changes from -04 {#changes-04}
{:numbered="false"}

[[RFC Editor: please remove this section before publication.]]

- New {{record-payload}}: the derivation `record_payload/1` over a `record`
  subject returns the payload the record's header commits, with the
  record, its header and its inclusion proof as material, a requester
  procedure, and the refusals for a payload not held, permission decided
  first; registered in {{iana}}.
- {{invariance}} and {{artifact}}, and the abstract, state the invariant
  question as the subject, derivation and honored categories under one
  anchor, so a plain `record` answer and a `record_payload/1` answer
  differ by design.
- {{retention}}: a `record_payload/1` refusal of a record that never had a
  payload answer is not a broken commitment.
- {{sig-algs}}: replies, refusals, retention commitments and
  unavailable-window statements MAY be signed with ML-DSA-65 or ML-DSA-87
  {{FIPS204}} as well as Ed25519. A new OPTIONAL signed member `alg` names
  the algorithm, and an object without it is Ed25519, so every -04 object
  is unchanged. An ML-DSA key identifier is the SHA-256 COSE Key
  Thumbprint {{RFC9679}} of the AKP key, as the capsule profile computes
  a Producer Envelope `kid`; that reference moves to its -07, whose
  sections this document cites are numbered as in -05. Signers SHOULD use ML-DSA-65;
  verifiers implement all three. {{values}}, {{signing-input}}, the member
  tables and checks, {{responder-keys}} and {{security}} follow.
- {{http-pending}}: while its window is open a requester polls as
  `Retry-After` states and stops at its retry cap with the request still
  pending; the one read after the window closes is made whatever
  `Retry-After` states, and `Retry-After` never extends the window.
- {{history-card-2}}: for a Checkpointed Local Log, check 4 also refuses
  a signed checkpoint listed twice, and an equal-size entry that does not
  name the entry before it as its predecessor.
- References: the SCITT Reference APIs are cited as {{RFC10103}}, in
  place of draft-ietf-scitt-scrapi-11; the Evidence Layer moves from -00
  to -01, the Checkpointed Local Log from -02 to -04, and the Evidence
  Bundle from -01 to -04, their latest posted revisions. Every section
  this document cites in them keeps its number and title. The phrase
  quoted from the Checkpointed Local Log now cites its Section 4.1.
- {{manifest}}: the `drafts` example names this revision.
- {{acknowledgments}}: the credit for the HTTP API design names -04, the
  revision it shaped.
- No other change from -04 as posted.

# Acknowledgments {#acknowledgments}
{:numbered="false"}

The author thanks the participants in early discussions that helped shape
this model.

The author thanks Henk Birkholz and Manu Sheel Gupta, whose advice to
build the ask as an HTTP API over existing carriage rather than a new wire
protocol shaped revision -04.

The evidence formats this exchange carries, and the transparency
mechanisms its anchors lean on, are the work of the SCITT and COSE
communities ({{RFC9943}}, {{RFC9942}}); this document exists because those
answers made the shape of the ask the remaining gap.
