# Minimum Evidence Interoperability Profile — v3

**Status.** Informational profile, pre-Internet-Draft, kept in this repository. It is not part of
any Internet-Draft revision and changes no posted draft. It **pins** existing documents: it picks
one reading wherever they leave a choice open, and fixes the concrete bytes a requester and a
verifier need. It does not redefine anything those documents define. Where this profile needs
something no pinned document says, it states the requirement as its own and lists it under
[Open points](#13-open-points) (P-1, P-2, …), so a later draft revision can adopt it, change it, or
drop it.

This is revision v3, identified as `evidence-interop/3` (§3.1). It replaces `evidence-interop/0`,
`evidence-interop/1` and `evidence-interop/2`, which are superseded: no implementation in this
repository reads them any longer. It is `evidence-interop/2` with these changes [P-74]:

- CLL is pinned at -04 and MMR at the revision CLL -04 cites. A checkpoint's commitment is the peaks
  concatenated, tallest first, and the check of a checkpoint is that of [CLL §4.4] (§6.2.1).
- The consistency proof is read from the checkpoint itself, where CLL -04 puts it, so the material
  kind `cll-consistency-proof` is gone.
- A checkpoint signed with Ed25519 (-19 or -8), ML-DSA-65 or ML-DSA-87 is checked.
- `record_payload/1` has a check procedure and two material kinds, `record-preimage` and
  `record-header` (§6.2.3).
- A request that names no profile is refused (§3.3).
- An Evidence Contract's obligation requirement has one shape, the native one (§11.3.2) [P-76].
- The manifest has `request_url`, required when it lists `http`, and `requester_auth` (§11.4.2) [P-71].

This document states `evidence-interop/3` in full.

This revision covers versions (§3), naming (§4), canonical bytes (§5), the digest and signature
binding of every message (§6), coverage declarations (§6.7), per-property verification statuses
(§7), the mapping from outcomes to an Evidence Result (§8), error codes (§9), the acceptance
record (§11.1), lifecycle
links (§11.2), the Evidence Contract prose (§11.3), carriage over A2A and MCP with discovery
(§11.4), and the conformance vectors (§11.5).

The documents this profile pins are Internet-Drafts, work in progress, or specifications kept in
this repository. Open-source repositories, this one included, are implementations of them.

For IPR disclosures against the Internet-Drafts this profile pins, see each draft's Datatracker
IPR page:

- `draft-mih-agent-evidence-request`:
  <https://datatracker.ietf.org/ipr/search/?submit=draft&id=draft-mih-agent-evidence-request>
- `draft-mih-agent-disclosure-envelope`:
  <https://datatracker.ietf.org/ipr/search/?submit=draft&id=draft-mih-agent-disclosure-envelope>
- `draft-mih-agent-settlement-records`:
  <https://datatracker.ietf.org/ipr/search/?submit=draft&id=draft-mih-agent-settlement-records>
- `draft-mih-agent-bilateral-attestation`:
  <https://datatracker.ietf.org/ipr/search/?submit=draft&id=draft-mih-agent-bilateral-attestation>
- `draft-mih-agent-evidence-layer`:
  <https://datatracker.ietf.org/ipr/search/?submit=draft&id=draft-mih-agent-evidence-layer>
- `draft-mih-scitt-checkpointed-local-log`:
  <https://datatracker.ietf.org/ipr/search/?submit=draft&id=draft-mih-scitt-checkpointed-local-log>
- `draft-ietf-scitt-receipts-mmr-profile`:
  <https://datatracker.ietf.org/ipr/search/?submit=draft&id=draft-ietf-scitt-receipts-mmr-profile>
- `draft-mih-sokolov-scitt-payload-binding`:
  <https://datatracker.ietf.org/ipr/search/?submit=draft&id=draft-mih-sokolov-scitt-payload-binding>
- `draft-mih-sato-agent-accountability-composition`:
  <https://datatracker.ietf.org/ipr/search/?submit=draft&id=draft-mih-sato-agent-accountability-composition>

## Dependency boundary

**Owns:** the profile version identifier and its negotiation (§3), the name table (§4), the
member names and signing input of the artifact response envelope (§6.2), the verification-material
kind identifiers this profile adds and their check procedure (§6.2.1), the absence record
shape (§6.4), the identity of recipient-specific disclosures and their salted-digest commitments
(§6.5), the coverage declaration, its kinds, its properties and issuer independence (§6.7), the
per-property verification status vocabulary and property catalogue (§7),
the outcome-to-status mapping (§8), the acceptance record, acceptance receipt, ordering
evidence rules and acceptance findings (§11.1), the lifecycle statement, its issuer rules,
lifecycle findings and what a verifier shows (§11.2), the rules for using an Evidence Contract
under this profile (§11.3.7), and its additions to ER's A2A and MCP bindings, the manifest, the
discovery rules and the discovery properties (§11.4).

**Pins, never redefines:**

| Tag | Document | Revision pinned | What this profile takes from it |
|---|---|---|---|
| ER | `draft-mih-agent-evidence-request` | -02 as posted: <https://www.ietf.org/archive/id/draft-mih-agent-evidence-request-02.txt>, SHA-256 of that file `ee5e2b90bda08fd956c271f512b52f4a834bcff3a1cae0144f644f5955bef948` | the request, the six subject forms, coverage, the three outcomes, the artifact response's required contents, caller invariance, the refusal registry, the transport bindings, including the A2A and MCP bindings (§11.4) |
| ERP | `draft-mih-agent-evidence-request`, "The Record Payload" only | -05, not posted: `spec/draft-mih-agent-evidence-request-05.md`, SHA-256 of that file `af7d505334dfca7bb322d15160884aafd3f9c2262a876ae77601538fa6fbb957` | the derivation `record_payload/1`: its artifact, declared fields, refusals and verification steps (§6.2.3). Everything else of ER is taken from the ER row |
| ERV | Evidence Request conformance vectors | `vectors/evidence-request/`, README readings A1–A14 | the wire readings of ER that -00 leaves open. ERV is written against -00. -01 and -02 change none of the request, coverage or refusal members those readings fix, and -01 states A4's ordering in its own text [ER §3.2]. ERV's `refusal-02.json` holds the -02 registry |
| DE | `draft-mih-agent-disclosure-envelope` | -00 (`spec/draft-mih-agent-disclosure-envelope-00.md`) | the JSON value digest rule |
| SR | `draft-mih-agent-settlement-records` | -00 (`spec/draft-mih-agent-settlement-records-00.md`) | the as-transmitted rule for wrapped foreign objects |
| RES | Evidence Result v0 | `spec/evidence-result-v0.md` | the claim, sufficiency, verdict and presentation carrier rules |
| CB | Controller Binding v0 | `spec/controller-binding-v0.md` | the binding record, its properties, and when a binding applies to a pair (§6.7.4) |
| BA | `draft-mih-agent-bilateral-attestation` | -02 (`spec/draft-mih-agent-bilateral-attestation-02.md`) | the requesting and performing parties, and acknowledgment as receipt without agreement |
| EL | `draft-mih-agent-evidence-layer` | -00 (`spec/draft-mih-agent-evidence-layer-00.md`) | what a Receipt proves, witnesses, the link shape and its closed vocabulary, and the `cites`, `acknowledges`, `supersedes` and `rebuts` links |
| EC | Evidence Contract v0 schema | `schemas/evidence-contract-v0.json` in this repository, SHA-256 of the file `bf9a1cdee27c8cf6d35b2371fe3b778cf5e1db671dd9c4bce9f503e8842cb78b`: the capsule-engine copy (`capsule_engine/schemas/evidence-contract-v0.json` at commit `773ae9e96285e4442cab8139923b1479b103e14c`, SHA-256 `6b969610e6f120a9f5b98555aa5045644c62665f14075bb83fb9e78bab21b770`) with its `$id` changed and the abstract obligation shape dropped [P-76]. The digest fixes the bytes, whatever commit carries them | the contract and every member and value of it (§11.3); the eight-value status, its four-value projection, and per-requirement handling of missing and conflicting evidence |
| CLL | `draft-mih-scitt-checkpointed-local-log` | -04 as posted: <https://www.ietf.org/archive/id/draft-mih-scitt-checkpointed-local-log-04.txt>, SHA-256 of that file `ccde1cfe401aaef1f51e6e231346c66fab345f33ed6c347f4bab32f3f9974ff5` | the checkpoint, its claims and their checks, the commitment encoding, the checkpoint signature algorithms and key identifiers, and the log identity, behind the `cll-*` material kinds (§6.2.1) |
| A2A | Agent2Agent (A2A) Protocol Specification | v1.0.1, tag commit `3303592588e388e62e0f69f701af531d2f4e3991`: <https://github.com/a2aproject/A2A/blob/v1.0.1/docs/specification.md>, SHA-256 of that file `627ccfe6ffb1be2c56811c3dcc18780deb419f41cdc98248095c939b2d9dc9cb`, with `specification/a2a.proto` at the same tag, SHA-256 `e195bf96ab630c69797851970203e1b2b6b19528f2e9803b7d904b91a5104016` | the Agent Card extension declaration and default modes, the `Message`, `Part`, `Task`, `Artifact` and `TaskArtifactUpdateEvent` objects, task states and multi-turn continuation, `ListTasks` scoping, ProtoJSON bytes, Agent Card signing, and the `A2A-Version` and `A2A-Extensions` service parameters, behind the A2A binding (§11.4.4) |
| MCP | Model Context Protocol specification | 2026-07-28, as published at <https://modelcontextprotocol.io/specification/2026-07-28>; source `docs/specification/2026-07-28/server/tools.mdx` (SHA-256 `ed550806a58eb7744b858fb9f26001aa5e55dac9e2babe88317cc81d9d4c490d`), `docs/specification/2026-07-28/basic/index.mdx` (SHA-256 `03586b10e3214c55478293f1199fffb0bbf95bbef5df3d6a8378e860697bd63f`), `docs/specification/2026-07-28/changelog.mdx` (SHA-256 `b327e576f4c96b34e92f338f8ffefc35e13d0e953ab76bdb3aab342d104c8e53`) and `schema/2026-07-28/schema.ts` (SHA-256 `742750af0bb8c716e7030c4977c992b55d1adc4407e9e66997db5846baedc2cd`) at commit `3778656b2e0ba6725035e816fe3085374cbaa736` of `github.com/modelcontextprotocol/modelcontextprotocol` | `tools/list`, `tools/call`, tool definitions, `structuredContent`, `content`, `isError`, `_meta`, `input_required` results and their retries, the error classes, `x-mcp-header` and the Streamable HTTP request headers, behind the MCP binding (§11.4.5); not the tasks extension |
| MMR | `draft-ietf-scitt-receipts-mmr-profile` | -01 as posted: <https://www.ietf.org/archive/id/draft-ietf-scitt-receipts-mmr-profile-01.txt>, SHA-256 of that file `5d8e56915bc1598adae6104cda7346871afe1a0eea352e56275a37c3638f0116` | the inclusion and consistency proof encodings and the algorithms that check them; CLL -04 cites this revision normatively |
| CPB | `draft-mih-sokolov-scitt-payload-binding` | -05 as posted: <https://www.ietf.org/archive/id/draft-mih-sokolov-scitt-payload-binding-05.txt>, SHA-256 of that file `938073e7ce4f4289ca6d45bebac0b319f2a701804eac5c32203124e65f2fb4fa` | the `as-transmitted` rule (§4.4) that SR §8 rule 1 names for foreign signed objects (§5) |
| COMP | `draft-mih-sato-agent-accountability-composition` | -01 as posted: <https://www.ietf.org/archive/id/draft-mih-sato-agent-accountability-composition-01.txt>, SHA-256 of that file `05f8a9b3d9281bb3c6d9022d0798b5f7496b533503a76bf1a057d2cb63f8bf00` | nothing normative; pinned so the composition revision AAC -05 cites is fixed bytes |

**Why these ER, CLL, MMR, CPB and COMP bytes.** ER, CLL, MMR, CPB and COMP are pinned to the text
posted in the IETF Internet-Draft archive and identified by the SHA-256 of that `.txt` file. ER -02
has a source in `spec/` (`spec/draft-mih-agent-evidence-request-02.md`), but as for every
Internet-Draft here the pin is the posted text, not the source. The posted `.txt` is
byte-identical to the tracked `spec/draft-mih-agent-evidence-request-02.txt`. CLL's
canonical source repository is not settled, and copies kept beside implementations can differ from
what was posted. No unposted CLL revision is pinned: CLL -05, with its MMR_SHA384 logs, waits for a later revision of
this profile. MMR -01 is pinned because it is the revision CLL -04 cites. CPB -05 is pinned because it is the revision SR -00 cites. COMP -01 is pinned
because it is the revision `draft-mih-scitt-agent-action-capsule-05` cites.

Section numbers for ER, DE, SR, BA, EL, CLL, MMR and CPB are those of the rendered `.txt` of the pinned revision. Section numbers for A2A are those of the pinned `specification.md`. MCP pages have no
section numbers, so MCP is cited by page and heading, for example `[MCP Tools §Structured Content]`. In
this document a requirement written as `[ER §4.2]` pins that section, and `[P-n]` marks a
requirement this profile adds (§13).

**Does not define:** any evidence format, any identity or trust scheme, any commitment or log
mechanism, who may ask, or any requirement-satisfaction rule beyond the mapping in §8. ER's
non-goals [ER §1.2] apply unchanged.

**Three things kept distinct.** This profile never treats any one of them as another:

1. the **canonical Evidence Artifact** and the **signed response envelope** that binds it to one
   request (§6.2);
2. an **Evidence Bundle** (`draft-mih-zhang-agent-disclosure-bundle`), which MAY be what an
   Artifact's bytes are but is not itself the envelope and is not a recipient-specific
   disclosure (§6.6);
3. any **HTML or other presentation** of evidence, which is never an Artifact, is never covered
   by the envelope signature, and is never what a verifier checks (§6.6).

## 1. Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

Terms from ER §2 are used unchanged: requester, responder, evidence artifact, evidence stream,
coverage anchor, pending, route, principal reference, and the three interaction outcomes.

This profile adds:

- **Envelope:** the signed response envelope of §6.2.
- **Verifier:** the code, run by or for the requester, that checks a response against this
  profile and reports per-property statuses (§7).
- **Property:** one named check a verifier runs, reported with exactly one status (§7.1).
- **Response received and failed:** ER uses this for an artifact response that fails verification
  [ER §4.5]. This profile uses the same term for an envelope or refusal that is **authenticated**
  for the request, carrying its `request_digest` under a signature that verifies with the key
  the requester trusts for that responder (`responder_trust`, §7.2), and that fails a check or a limit on what was signed [P-21]. It is not a
  fourth outcome.
- **Unverified reply:** a reply that decodes cleanly to an object carrying `artifact_digest` or
  `reason` and is not so authenticated, or a reply the requester refuses unread because it exceeds
  the requester's size limits. It is not an outcome, it never counts as the responder having answered, and it leaves
  the request pending (§6.4) [P-21]. A reply the requester could not check for a reason of its own,
  such as a missing key or a failed read or write, is not thereby unverified.
- **Message type:** a reply object carrying `artifact_digest` is an envelope (§6.2), and one
  carrying `reason` is a refusal (§6.3). One carrying both is an unverified reply. A
  reply that does not decode cleanly, or that carries neither, is not a response under this profile. It is a transport condition
  (§9.2): the request stays pending, then becomes an absence [P-21].
- **Decodes cleanly:** the whole reply is one value of its media type, with no duplicate member
  name at any depth and nothing after it, nested within the bound of §5.2 [P-12]. A JSON reply is
  JSON text in UTF-8 with no unpaired surrogate. A CBOR reply is in core deterministic encoding
  (RFC 8949 §4.2.1) and every item in it is `null`, `false`, `true`, a text or byte string, an
  unsigned integer from 0 to 2^53 − 1, an array, or a map whose keys are text strings. An HTML
  error page, a cut-off envelope, a repeated member and bytes after the object do not decode
  cleanly.

## 2. Roles and the exchange, in one paragraph

A requester sends a request (§6.1) naming a subject and a coverage anchor, and records its
digest. The responder answers with exactly one of two messages: an envelope (§6.2) that carries
the canonical Artifact and binds it to the request, or a signed refusal (§6.3). If neither arrives
before the requester's waiting window closes, the requester writes an absence record (§6.4). Until
the window closes the request is pending, which is not an outcome [ER §4.3]. The verifier checks
whichever message arrived, property by property (§7), and maps the result to an Evidence Result
claim (§8).

## 3. Versions

### 3.1 Profile identifier

This revision is identified by the text string `evidence-interop/3`. The identifier names this
exact document revision. Any change to a signing input, a canonical byte rule, a member name, the
status vocabulary or the mapping in §8 requires a new identifier [P-1]. v3 has no minor
versions. The earlier identifiers stay defined by their documents, which are superseded:
`evidence-interop/2` by `spec/interop-profile-v2.md`, `evidence-interop/1` by
`spec/interop-profile-v1.md` and `evidence-interop/0` by `spec/interop-profile-v0.md` [P-74].

### 3.2 Pinned revisions

`evidence-interop/3` pins the revisions in the Dependency boundary table. A new revision of
any of those documents does not change what `evidence-interop/3` means. Adopting a new revision
requires a new profile identifier, except before the profile is first published [P-1].

### 3.3 Negotiation

1. A responder that advertises this profile MUST list every profile identifier it supports in the
   manifest that ER §10 says a responder SHOULD publish in the HTTP binding, as a `profiles` member:
   an array of text strings [ER §10; P-2]. §11.4.2 gives the whole manifest.
2. A requester following this profile MUST put the identifier it wants in the request's `profile`
   member (§6.1) [P-2]. ER requires a responder to ignore request fields it does not understand, and
   forbids a requester to rely on an undefined field being understood [ER §3]. So a responder that
   does not implement this profile ignores `profile`, and the requester detects that from the
   response (step 5). `profile` is REQUIRED of a requester following this profile [P-2]. A responder
   implementing this profile still has to handle requests from requesters that do not follow it.
   A request that carries no `profile` names no version, and this profile assigns it none. The
   responder MUST refuse it with reason `request_malformed`. Such a request is valid under ER alone,
   so the refusal's `detail` MUST say that the request names no profile and MUST list the identifiers
   the responder supports. The refusal is signed over the ER members only, `issued_at`, `reason` and
   `request_digest`, and carries no `policy_digest`, because ER lets a profile add a signed member
   only when the request names that profile [P-74].
3. `profile` MUST NOT influence the artifact [ER §5]. A responder under this profile ignores
   `categories` (§6.1), so the artifact is a function of (subject, resolved anchor, derivation)
   only [ER §5; P-64]. `profile` governs the envelope, not the artifact.
4. A responder that implements this profile but not the requested identifier MUST refuse with reason
   `request_malformed` [P-3]. ER assigns that token to a request carrying a non-conforming value
   [ER §3]. `profile` is a field this profile defines, not ER, so this is the profile's reading.
   ER allows human-readable detail beside the token [ER §4.2]. The responder SHOULD use it to list
   its supported identifiers [P-3]. ER registers no more specific token for this case (§9.1).
   A `profile` present with the empty string is a requested identifier that no responder implements,
   not an absent `profile`, so this step applies to it and step 2 does not.
5. A verifier that receives an envelope whose `profile` is not the identifier the requester sent
   MUST report `profile_version` as `FAIL` [P-4], whether or not it implements the identifier the
   envelope names [P-56]. One that receives an envelope naming the identifier sent, when it does not
   implement that identifier, MUST report `profile_version` as `NOT_CHECKED` and MUST NOT check the
   envelope under any other version's rules [P-4]. In the second case every other envelope property
   is also `NOT_CHECKED` (§7.2). An artifact response that lacks this profile's `profile` member,
   as from a responder implementing ER alone, is reported `profile_version` `NOT_PRESENT`, and
   every other envelope property is then `NOT_CHECKED` [P-4].

Each case maps to an Evidence Result through §8. None of them is ever read as a refusal or as an
absence [ER §4.5].

## 4. Naming

Every member name and every enumerated value in this profile is a text string. It is used
verbatim as a CBOR map key (major type 3) in the stream binding [ER §10] and as a JSON member name
in JSON bindings: JSON bindings reuse the CBOR stream binding's string identifiers verbatim.
There is one name table, below, with no integer map keys, no aliases, and no case variants [P-5]. ER
already gives the request one set of field names for both encodings [ER §3]. This profile extends
that to every object it defines.

| Object | Names (exact strings) | Pinned by |
|---|---|---|
| Request fields | `subject`, `coverage`, `derivation`, `deadline`, `nonce`, `route`; profile extension `profile`; ER's `categories` is ignored (§6.1) | ER §3; P-2; P-64 |
| Subject forms | `full_history`, `checkpoints`, `record`, `range`, `correlation`, `exchange` | ER §3.1 |
| Coverage members | `expected_pin`, `min_freshness` | ER §3.2 |
| Refusal members | `request_digest`, `reason`, `issued_at`, `key_id`, `sig`; optional `detail`, and `policy_digest` (§6.3) | ER §4.2; ERV A7; P-6; P-69 |
| Refusal reasons | the ten tokens of §9.1 | ER §13 |
| Envelope members | `profile`, `request_digest`, `subject`, `derivation`, `anchor`, `artifact_digest`, `verification`, `responder`, `issued_at`, `sig`, `artifact`, `verification_content`, `retention` | P-7 |
| Anchor members | `digest`, `freshness` | P-7 |
| Verification entry members | `kind`, `digest` | P-7 |
| Verification material kinds | `cll-checkpoint`, `cll-inclusion-proof`; `record-preimage`, `record-header` (§6.2.3); `cll-witness-receipt`, beside an answer (§6.2.2) | CLL §4; P-31; P-67; P-74 |
| Absence record members | `outcome`, `request_digest`, `route`, `window`, `opened`, `closed`, `recorded_at`, `retention`, `key_id`, `sig` | ER §4.4; P-8 |
| Property report members | `property`, `status`, `method`, `detail` | P-16 |
| Outcome names | `artifact`, `refusal`, `recorded_absence`; the state `pending`; `reply_failed_verification`, this profile's close of a noted request (§6.4) | ER §4; ERV `registry.json`; P-21 |
| Property statuses | `PASS`, `FAIL`, `NOT_PRESENT`, `NOT_CHECKED`, `INCONCLUSIVE` | §7.1 |
| Property names | the names in §7.2; `anchor_witnessed`, outside §7.2 (§6.2.2) | §7.2; P-67 |
| Subprotocol | `evidence-request/1` | ER §10 |
| Manifest members (JSON only) | `profiles`, `drafts`, `subject_forms`, `derivations`, `bindings`, `refusal_policy`, `retention` | P-2; P-41 |
| Binding tokens | `evidence-request/1`, `http`, `a2a`, `mcp` | ER §10; P-41 |
| Refusal policy values | `uniform`, `specific` | P-41 |
| A2A extension URI | `https://datatracker.ietf.org/doc/draft-mih-agent-evidence-request/` | ER §10.2; P-37 |
| Carried media types | `application/cbor`, `application/json` | ER §10.1; P-38; P-40 |
| MCP tool names | `evidence_manifest`, `evidence_request` | ER §10.3; P-40 |
| MCP argument and result members (JSON only) | `request`, `reply`, `media_type` | P-40 |
| Discovery property names | `manifest_form`, `manifest_consistency` | P-45 |
| Acceptance record members | `profile`, `state`, `contract_ref`, `contract_digest`, `transaction`, `proposer`, `acceptor`, `proposal_digest`, `counter_contract_digest`, `session`, `authority`, `issued_at`, `sig` | P-25 |
| Acceptance states | `proposed`, `accepted`, `declined`, `countered` | P-24 |
| Transaction reference members | `scheme`, `id` | P-25 |
| Session members | `not_before`, `not_after`, `policy`, `terms` | P-26 |
| Acceptance receipt members | `profile`, `acceptance_digest`, `received_at`, `receiver`, `sig` | P-27 |
| Authority label | `agent_origin_assertion` | P-29 |
| Acceptance findings | `not_accepted`, `accepted_after_action`, `accepted_not_cited`, `accepted_before_action`, `accepted_execution_cites` | P-30 |
| Lifecycle statement members | `profile`, `issuer`, `link`, `basis`, `scope`, `content`, `process`, `outcome`, `issued_at`, `sig` | P-32 |
| Link members | `type`, `target` | EL §5 |
| Lifecycle link tokens | `supersedes`, `rebuts` (EL's registered tokens); `amends`, `disputes`, `resolves` (this profile's, proposed for EL -01) | EL §5; P-32 |
| Process reference members | `scheme`, `id` | P-32 |
| Resolution outcomes | `upheld`, `dismissed` | P-34 |
| Dispute statuses | `open`, `upheld`, `dismissed`, `conflicting` | P-36 |
| Lifecycle findings | `lifecycle_not_effective`, `lifecycle_not_issuer`, `lifecycle_forked`, `lifecycle_effective` | P-35 |
| Evidence Contract members | `id`, `version`, `requirements`, `subject`, `principal`, `temporal`, `disclosure`, `consequence` | EC; §11.3.1 |
| Requirement profiles | `outcome`, `obligation`, `process`, `quality`, `human_role`, `attribution`, `settlement` | EC; §11.3.2 |
| Evidence requirements members | `accepted_epistemic_types`, `required_sources`, `independence`, `minimum_assurance`, `freshness`, `coverage` | EC; §11.3.3 |
| Epistemic types | `observed_event`, `system_of_record_fact`, `producer_claim`, `human_report`, `semantic_judgment`, `derived_metric`, `adjudication`, `obligation_reference` | EL §4.1; EC |
| Other requirement members and values | as §11.3.2 to §11.3.6 list them, verbatim from the schema | EC |

The one value type that differs between encodings is opaque bytes (`artifact`, and each entry
of `verification_content`). CBOR carries them as a byte string (major type 2). JSON carries them
as base64url without padding (RFC 4648 §5). Digests, times and every other value have the same
type in both encodings (§5.2).

## 5. Canonical bytes

### 5.1 Encoding per object

| Object | Bytes that are hashed or signed | Rule |
|---|---|---|
| Request | the octets as transmitted | deterministic CBOR in the stream binding [ER §10]; elsewhere ER says SHOULD [ER §3.8], and a requester following this profile MUST encode deterministically: RFC 8949 §4.2.1 for CBOR, RFC 8785 (JCS) for JSON [P-9] |
| Request digest | SHA-256 over the request octets **as received** | [ER §4.2]; never over a re-canonicalized form [ERV `digest.json`] |
| Stream binding frame | the whole response or request map | deterministic CBOR, RFC 8949 §4.2 [ER §10] |
| Canonical Artifact | the artifact octets exactly as carried | MUST be deterministic [ER §5]; its encoding is fixed by its own format; its digest is SHA-256 over those octets [P-10] |
| Envelope signing input | UTF-8 of JCS (RFC 8785) of the signed-members object (§6.2) | [P-7]; same rule as the refusal |
| Refusal signing input | UTF-8 of JCS of `{issued_at, reason, request_digest}` | ER leaves the format to the deployment [ER §4.2 item 4]; the vectors fix this one [ERV A7] |
| Absence record signing input | UTF-8 of JCS of every member of the record except `sig`, `key_id` included | [P-8] (§6.4) |
| Absence record digest | SHA-256 over UTF-8 of JCS of the record, `sig` included when present; the same for a noted request's close (§6.4) | [P-8; P-21] |
| A JSON value whose digest a Disclosure Envelope commits to | SHA-256 over UTF-8 of JCS of the value | [DE §2, §5.1.3] |
| A foreign signed object | the octets as the originating protocol delivered them | as-transmitted, below |

**The as-transmitted rule for foreign objects.** A signed object produced by another protocol,
carried inside an Artifact or cited by one, is digested over the exact octets that protocol
delivered. It is never parsed and re-serialized, never re-signed, and never canonicalized with
RFC 8785 unless its own type definition says so [SR §8, rule 1 and the section's opening
paragraph]. SR §8 rule 1 identifies this as the `as-transmitted` rule of the Canonicalization
Declaration [CPB §4.4]. Carrying a foreign object by digest proves possession of those octets and
nothing more. SR §8 lets a verifier check a wrapped object under its own protocol. This profile
makes that a MUST: a verifier MUST run the object's native check before it reports any property of the object's signature or meaning (§7.2,
`native_check`) [P-11].

**The signature is always over JCS, whatever the frame.** A refusal or envelope carried in a
deterministic CBOR frame is signed over the same JCS body as its JSON form [ERV A7; P-7]. Every
signed member is `null`, a text string, an integer in the range 0 to 2^53 − 1, an array or a map
(§5.2). So the CBOR value and the JSON value have one meaning and one JCS serialization, and one
signature verifies in both bindings.

### 5.2 Value conventions

| Value | Form | Pinned by |
|---|---|---|
| Digest | SHA-256, 64 lowercase hexadecimal characters, a text string in both encodings | ERV A2 |
| Time | RFC 3339 UTC with `Z`, seconds precision, no fractional part: `YYYY-MM-DDTHH:MM:SSZ`, naming a real instant in years 0001 to 9999, with seconds 00 to 59: a leap second has no form | ERV A5; P-12 |
| Key identifier | the raw 32-byte Ed25519 public key, 64 lowercase hexadecimal characters | ERV A7 |
| Signature | Ed25519 (RFC 8032), 64 bytes, 128 lowercase hexadecimal characters, verified strictly (below) | ERV A7; P-68 |
| Subject | a map with exactly one member, named by the form token: `null` for `full_history` and `checkpoints`, a digest for `record` and `exchange`, `[a, b]` (two unsigned integers, `a` ≤ `b`) for `range`, a text string for `correlation` | ERV A1, A6 |
| Coverage | `{"expected_pin": <digest>}` or `{"min_freshness": <unsigned integer log size, or time>}` | ER §3.2; ERV A3 |
| Derivation | a registered token with a `/N` suffix, or a 64-hex definition digest | ER §3.3; ERV A14 |
| `deadline` | a time | ERV A5 |
| `nonce`, `route` | text strings | ERV A5 |
| Numbers | unsigned integers from 0 to 2^53 − 1 only, so that JCS represents them exactly; no floating-point value appears in any object this profile defines | P-12 |

A JSON object or CBOR map received under this profile with a duplicate member name MUST be rejected
as not well-formed [P-12]. For a request, that is a refusal with `request_malformed` [ER §3]. For a
response, the verifier reports the signature property for that object as `FAIL`.

A JSON text nested more than 128 levels deep MUST be rejected as not well-formed in the same way
[P-12]; 128 levels are read. Each object or array inside another is one more level, so `[]` is one
level and `[[]]` two. The bound is the same in every implementation of this profile:
`vectors/json-nesting/` is its conformance set. The capsule draft states the same bound in the
Conventions section of its unposted working revision
(`spec/draft-mih-scitt-agent-action-capsule-06.md`); that revision is not pinned here, and the
requirement above is this profile's own [P-12].

A CBOR item received under this profile, other than a COSE Receipt (§6.2.2 bounds those at 16 levels),
MUST likewise be rejected as not well-formed [P-12] when it is nested more than 128 levels deep; 128
levels are read. Each array, map or tag around an item is one more level, so `[]` is one level and
`[[]]` two. This is the JSON bound, so one request reads the same in its JSON and CBOR bindings.
`vectors/cbor-nesting/` is its conformance set.

A request received in the CBOR binding MUST likewise be rejected as not well-formed [P-12] unless
it is in core deterministic encoding (RFC 8949 §4.2.1) and every item in it is `null`, `false`,
`true`, a text string, an unsigned integer from 0 to 2^53 − 1, an array, or a map whose keys are
text strings. This holds at every depth, inside members the responder ignores [ER §3] too: a tag,
a float, a byte string, a negative integer, another simple value or an indefinite length anywhere
in the request makes it `request_malformed`. So every responder reads one request alike, and the
request has one encoding and one digest whoever encoded it. `vectors/cbor-request-model/` is its
conformance set.

A signature under this profile is verified with strict Ed25519 [P-68]: the public key and the
signature's R must each be a canonical encoding and not of small order, S must be below the group
order, and the cofactorless equation must hold, as the capsule draft defines in the Conventions
section of its unposted working revision (`spec/draft-mih-scitt-agent-action-capsule-06.md`).
That revision is not pinned here either; the rule is this profile's own. A signature that fails
it is a failed signature: for a response, the verifier reports the signature property for that
object (for example `envelope_signature` or `refusal_signature`) as `FAIL`, and a signature by a key
of small order under a trust policy that accepts the key is still `FAIL`. `vectors/interop-profile-v3/` holds four
cases of it: `envelope-small-order-key`, `envelope-identity-r`, `forged-refusal-small-order-key`
and `forged-refusal-identity-r`. The rule applies to every Ed25519 signature that a check of §6,
§7.2 or §11 verifies and whose signing input this profile defines, the Checkpointed Local Log
checkpoint signature included; a signature inside a foreign object, which the profile only carries,
is checked by that object's own check (§5.1), and so is the Producer Envelope of a Capsule, which
the capsule draft does not yet make strict (#322).

## 6. Messages, and what binds them

### 6.1 Request

The request is the ER request map [ER §3], with one added member:

| Field | Presence | Value |
|---|---|---|
| `subject` | REQUIRED | §5.2 [ER §3.1] |
| `coverage` | REQUIRED | exactly one of the two members [ER §3.2] |
| `derivation` | OPTIONAL | §5.2 [ER §3.3] |
| `deadline` | OPTIONAL | a time [ER §3.4] |
| `nonce` | RECOMMENDED | a text string [ER §3.5] |
| `route` | OPTIONAL | a text string [ER §3.6] |
| `profile` | REQUIRED of a requester following this profile; a responder handles its absence (§3.3) | a profile identifier [P-2] |

A responder implementing this profile MUST ignore the request member `categories` [ER §3.9] in
every request, malformed or not, as ER directs a responder that does not implement it [ER §3.9;
P-64]. Its artifact carries no category declaration. So the artifact stays a function of
(subject, resolved anchor, derivation) [ER §5], and two requests that differ only in `categories`
ask the same question: `caller_invariance` compares their envelopes (§7.2).

Responder validation order (the first failing rule decides the refusal):

1. Not a well-formed map: `request_malformed` [ER §3].
2. `subject` missing, an unknown form, more than one form, or non-conforming content:
   `request_malformed` [ER §3, §3.1; ERV A1, A2, A6].
3. A member of `coverage` present with a non-conforming value, or `coverage` not a map:
   `request_malformed`. This check runs before the both-or-neither check [ER §3.2; ERV A4].
4. `coverage` absent, or carrying both members, or neither: `coverage_unsatisfiable`
   [ER §3.2; ERV A4].
5. `profile` naming an identifier the responder does not implement: `request_malformed` (§3.3)
   [P-3].
6. Resolution: a subject that does not resolve exactly is `no_such_subject`, with no fuzzy or
   prefix matching [ER §3.1]. A `range` under a mechanism with no positional order is
   `coverage_unsatisfiable` [ER §3.1]. A derivation the responder does not support is
   `derivation_unsupported`, and one it supports but not for this subject is `no_such_subject`
   [ER §3.3]. A pin naming an anchor the responder never issued, or a freshness floor it cannot
   meet, is `coverage_unsatisfiable` [ER §3.2].

A requester following this profile MUST retain the octets it transmitted, or their digest,
until the request resolves [P-9]. ER makes recording a SHOULD [ER §3.8]. Without those octets the
requester cannot check `request_binding` on any answer.

In the HTTP binding, a requester following this profile sends every request as a POST whose body is
the request map [P-22]. That includes the pinned, parameterless requests ER also maps onto GET
[ER §10]. ER says a GET returns the static resource, which is not an artifact response and carries
no envelope, and that a requester that needs the request binding sends a POST [ER §10]. This
profile makes that POST a requirement, because only a body gives the request octets that
`request_binding` needs. ER defines no request field naming the evidence stream [ER §2]. In v3 a
responder holding several streams says how each is addressed outside this profile (P-23).

### 6.2 Artifact response: canonical Artifact and signed envelope

ER requires the artifact response to carry the artifact identified by digest, the resolved
anchor, and verification material [ER §4.1 items 1–3]. It also requires the digest of the request
as received, an issuance time, and the responder's signature over at least those two, the artifact
digest and the resolved anchor [ER §4.1 items 4–6]. It requires the artifact to be byte-identical
for every requester for the same (subject, resolved anchor, derivation) [ER §5]. It names no
members and no signature format for the envelope, and lets a deployment profile fix them [ER §4.1;
ERV A12]. This profile pins them [P-7]. ER -04 defines the same members
and signing input itself; this table stays this profile's own until a revision re-pins ER (P-72).

**The response object.**

| Member | Signed | Value |
|---|---|---|
| `profile` | yes | the profile identifier, `evidence-interop/3` |
| `request_digest` | yes | SHA-256 over the request octets as received [ER §4.1 item 4, §4.2 item 1] |
| `subject` | yes | the request's `subject`, by value |
| `derivation` | yes, when present | the request's `derivation`; absent when the request had none |
| `anchor` | yes | `{"digest": <digest of the resolved coverage anchor>}`; under `min_freshness` also `"freshness"`: the size or time the anchor attains, in the type the request used [ER §4.1 item 2] |
| `artifact_digest` | yes | SHA-256 over the artifact octets [ER §4.1 item 1] |
| `verification` | yes, when present | an array of `{"kind": <text>, "digest": <SHA-256 of the entry's octets>}`, one entry per item of verification material [ER §4.1 item 3]; absent when there is none |
| `responder` | yes | the responder's key identifier (§5.2) |
| `issued_at` | yes | the time the envelope was issued [ER §4.1 item 5] |
| `sig` | — | Ed25519 by `responder` over the signing input [ER §4.1 item 6] |
| `artifact` | no | the artifact octets (§4 for the per-encoding form); its digest is signed. Zero octets are allowed only under `record_payload/1`, for a record whose payload is empty [P-74] |
| `verification_content` | no | the octets of each verification item, in the order of `verification`; their digests are signed |
| `retention` | no | OPTIONAL; a retention commitment [ER §9], itself signed by its issuer (shape: §11.4) |

The **signing input** is UTF-8 of JCS over the object made of the signed members that are present
(§5.1). `sig` is not part of it.

**Why each member is signed.**

- `request_digest` and `issued_at` bind this answer to one instance of asking, at one time
  [ER §4.1]. Two
  envelopes for the same subject and anchor always differ in these two members. They can also
  differ in `verification` (point 3 below) and, under `min_freshness`, in how `anchor.freshness`
  is expressed. They never differ in `artifact_digest`.
- `subject`, `derivation` and `anchor` let any two holders of envelopes see that they asked the
  same question, without exchanging their requests.
- `artifact_digest` names the canonical Artifact.
- `verification` binds the material that is sent to this one envelope. ER describes the artifact
  response as a signed envelope that carries the verification material [ER §4.1].
- `responder` binds the key. The signature verifies only under that key.

**What is invariant and what is not.**

1. The artifact octets, and therefore `artifact_digest`, MUST be identical for every requester
   and every binding, for the same responder, subject, resolved anchor and derivation [ER §5].
   `nonce`, `route`, `profile`, `categories` (§6.1), the requester's principal and the transport
   MUST NOT influence them [ER §3.5, §3.6, §3.7, §5; P-64].
2. `request_digest` and `issued_at` differ per request. That difference is what an envelope is
   for.
3. Verification material is not required to be byte-identical across requesters. For example, a
   consistency proof may depend on that requester's earlier anchor [ER §5]. The material binds the
   artifact to the anchor. The envelope binds the anchor, the material's digests and the artifact
   digest to the responder.
4. For the `checkpoints` subject, and for the derivation ER registers in §8.1, the artifact *is*
   the verification material. A responder MUST NOT send an empty `artifact` with the proofs in
   `verification_content` [ER §4.1]. For these, `verification` is absent and the verifier checks
   `anchor_inclusion` over the `artifact` itself (§7.2). The absence of `verification` is then
   not `NOT_PRESENT`. No kind in this revision applies to these subjects (§6.2.1), so in v3 the
   check is `NOT_CHECKED` unless the verifier implements a mechanism from elsewhere (P-13).

**Verification material kinds.** `kind` names an evidence-mechanism-specific proof format
[ER §4.1 item 3]. This revision registers five kinds, all for one mechanism, the Checkpointed
Local Log: two that prove an entry against an anchor (§6.2.1), two that lead from that entry to a
record's payload (§6.2.3), and a witness Receipt over the anchor itself, which travels beside an
answer (§6.2.2). A verifier that does not implement a `kind` it receives reports
`anchor_inclusion` as `NOT_CHECKED` (§7.2). A verifier MAY implement a mechanism defined
elsewhere and name it in `method` [P-13].

**Consequence for v3.** `anchor_inclusion` is required (§7.2). With the kinds of §6.2.1 and §6.2.3, a
verifier built from this document alone can check every required envelope property of a `record`
subject served from a Checkpointed Local Log, with no derivation or under `record_payload/1`, and can
reach `PASS` on all of them. §10.1 shows the first path with real bytes. For every other subject
form, for any other derivation, and for the `checkpoints` subject, no kind in this revision applies.
There the verifier reports `anchor_inclusion` as `NOT_CHECKED` (§8: `UNKNOWN`) unless it implements a
mechanism from elsewhere, and so it cannot produce `met` or `not_met` (P-13). An envelope sent
with no material reports `NOT_PRESENT` (§8: `INSUFFICIENT`).

#### 6.2.1 Checkpointed Local Log material

A responder whose evidence stream is a Checkpointed Local Log [CLL §2, §3] proves an artifact
against an anchor with the two kinds below. CLL defines the checkpoint and its commitment, and
takes its proof formats from MMR [CLL §4.3, §6]. The anchor is a checkpoint, and `anchor_inclusion`
checks that the artifact's digest is a committed entry under it.

**Identifiers.** `cll-checkpoint` is CLL's own string, the value of the checkpoint's `kind` claim
[CLL §4], reused verbatim (§4). Neither CLL nor MMR gives the inclusion proof a text identifier: MMR
labels it only with an integer inside a COSE Receipt's `vdp` header [MMR §6]. So
`cll-inclusion-proof` is this profile's own identifier (P-31). A checkpoint carries its own
consistency proof [CLL §4.3], so that proof is not a kind [P-74].

**The bytes.**

| `kind` | Octets of the `verification_content` item | Presence |
|---|---|---|
| `cll-checkpoint` | the checkpoint as a COSE_Sign1 (RFC 9052) in one fixed form: CBOR tag 18, an empty unprotected header, and an attached payload. The payload is the CBOR claims map of [CLL §4], keyed by the text claim names of CLL's Table 1. `commitment` and `prev_commitment` are byte strings: the 32-octet node values of the peaks, concatenated tallest first [CLL §4.2]. The protected header carries the RFC 9052 parameters `alg` (label 1) and `kid` (label 4), and CWT_Claims (label 15, RFC 9597) with `iss` (1) and `sub` (2), as CLL requires [CLL §4, §4.6] | REQUIRED, exactly one |
| `cll-inclusion-proof` | the MMR `inclusion-proof` array `[index, inclusion-path]` in deterministic CBOR (RFC 8949 §4.2.1): the octets that MMR's `bstr .cbor` wraps, not that byte string [MMR §5]. `index` is the zero-based MMR node index of the leaf. Each path element is a 32-octet byte string | REQUIRED, exactly one |

**One form per checkpoint.** The unprotected header is not signed, a Receipt can travel in it
[CLL §4.7], and COSE allows a tagged and an untagged form. Any of these would give one signed
checkpoint several digests. So the `cll-checkpoint` item MUST be the tagged form with an empty
unprotected header [P-31]. A responder holding a copy with Receipts in that header removes them
before sending it. A witness's Receipt is the kind of §6.2.2.

**What the envelope's `verification` covers.** Each entry's `digest` is SHA-256 over that item's
octets as carried, as for every kind (§6.2). Through the `cll-checkpoint` entry, the envelope
signature covers the exact checkpoint, including its own signature. Under this mechanism
`anchor.digest` MUST equal the `digest` of the `cll-checkpoint` entry [P-31]. The coverage anchor
is that checkpoint, identified by SHA-256 over its octets in the form above. A requester pins a
CLL checkpoint in `expected_pin` by that same digest [ER §3.2; P-31]. The inclusion
proof is bound only as octets. It carries no signature of its own, and it counts only once the
procedure below recomputes a node of the signed commitment from it [MMR §6.1].

**The logged entry.** A CLL entry is a 32-octet digest [CLL §3]. This profile fixes what it is for an
artifact, and the leaf [P-31; P-75]:

- the entry E for an artifact is the 32 raw octets of `artifact_digest`;
- the leaf value is `leaf_value(index, "", E)` [MMR §4.3], as [CLL §3] fixes it: SHA-256(0x00 || pos
  || SHA-256("") || E), where pos is the leaf's MMR node index plus one, as 8 big-endian octets. A
  log built with the leaf SHA-256(0x00 || E), which CLL -02 fixes and the superseded
  revisions of this profile read, fails step 13 below.

**Scope.** These kinds prove one artifact that is one log entry: the `record` subject, with no
`derivation`, whose record digest is the artifact's own digest (`subject.record` equal to
`artifact_digest`). ER lets a record be named by a digest that is not the SHA-256 of the octets
served [ER §3.1]. These kinds cannot tie such a name to the artifact, so they do not apply to it.
`record_payload/1` uses them with the kinds of §6.2.3. They define no method for the other five
subject forms, for any other derivation (including a recipient-specific projection, §6.5), or for the `checkpoints` subject and the derivation of
ER §8.1, whose artifact is itself the material (point 4 above) (P-13).

**What the relying party must trust.** The checkpoint is signed by the key its `kid` names, for the
log identity (`iss`, `sub`) in its CWT_Claims [CLL §4.6]. Whether that key is the right one
for that log identity is the relying party's policy, as `responder_trust` is for the responder's
key. This profile does not decide it, and the log key need not be the responder's key.

- A `PASS` shows that the artifact's digest is committed under a checkpoint signed by a key the
  policy accepts for that log identity.
- It does not show which of the responder's streams was asked about, because the request names
  none (P-23). Under `expected_pin` the requester chose the checkpoint itself. Under
  `min_freshness` the responder chose it, so a relying party SHOULD accept a log key only for
  the log identities it expects that responder to answer from [P-31].
- It does not show that the checkpoint was witnessed. `anchor_witnessed` checks a witness
  Receipt separately (§6.2.2). An unwitnessed checkpoint is only as strong as its producer
  [CLL §6].
- It never shows that the entry's content is true.

**Check procedure for `anchor_inclusion`.** Steps run in order, and the first that yields a status
decides. Each status means what §7.1 says. MMR's functions are used as MMR defines them [MMR §6.2,
§8.1, §8.1.1, §10]:

1. If `subject` is not the `record` form, or `derivation` is present and is not
   `record_payload/1`: `NOT_CHECKED`. No kind in this revision defines that method (P-13). For the
   `checkpoints` subject, point 4 above applies. Under `record_payload/1`, §6.2.3 says how steps 3,
   5 and 13 read.
2. If `verification` is absent or empty: `NOT_PRESENT`.
3. If any entry's `kind` is not one of the two above: `NOT_CHECKED`, by the rule for
   unimplemented kinds (§6.2). If one kind appears more than once: `FAIL`. If there is no
   `cll-checkpoint` entry, or no `cll-inclusion-proof` entry: `NOT_PRESENT`.
4. If `envelope_signature`, `artifact_digest` or `verification_binding` is not `PASS`:
   `NOT_CHECKED`. Material that is not bound to a verified envelope is never checked.
5. If `subject.record` differs from `artifact_digest`: `NOT_CHECKED`. This is outside the scope
   above, not a failure of the artifact [P-31].
6. If the `cll-checkpoint` entry's `digest` differs from `anchor.digest`: `FAIL`.
7. Decode the checkpoint. Any of the following is `FAIL` [CLL §4, §4.2, §4.4, §4.6; P-12; P-31]:
   - it is not well formed: not tag 18 over a four-element array, a non-empty unprotected header,
     a detached (`nil`) payload, or a map with a duplicate key;
   - the protected header lacks `alg`, lacks `kid`, or lacks CWT_Claims with text-string `iss` and
     `sub`;
   - the `kind` claim is not `cll-checkpoint`;
   - `log_size` or `prev_size` is not an unsigned integer that is a complete MMR size, `prev_size`
     exceeds `log_size`;
   - `issued_at` is not a text string holding an RFC 3339 date-time, whose offset has hours up to 23
     and minutes up to 59, or its instant in UTC is not in years 0001 to 9999;
   - `commitment` is not a byte string of 32 octets for each peak of `log_size`, or
     `prev_commitment` is not one of 32 octets for each peak of `prev_size`. At size 0 there are no
     peaks, so the value is zero-length;
   - `leaf_count` is present and is not the number of entries at `log_size`.

   The CBOR array of peaks that CLL -01 defined, which `evidence-interop/0` to
   `evidence-interop/2` read, is a `FAIL` here, never a second accepted form.
8. If the protected header carries `crit`, or `alg` is not one of the four of [CLL §4.1, Table 2]
   (Ed25519 as -19 or -8, ML-DSA-65 as -49, ML-DSA-87 as -50): `NOT_CHECKED`.
9. The relying party's policy resolves (`iss`, `sub`, `kid`) to a public key it accepts for that
   log identity as of the checkpoint's `issued_at`. If the policy rejects the key: `FAIL`. If it
   cannot resolve the key or its status: `INCONCLUSIVE`. If it excludes the check: `NOT_CHECKED`.
   A checkpoint carries no ML-DSA public key, so the policy supplies it.
10. Verify the signature as [CLL §4.1] says. A key that does not fit `alg`, a `kid` that is not that
    key's identifier (the raw key for Ed25519, the SHA-256 COSE Key Thumbprint for ML-DSA), a
    signature of another length, or one that does not verify is `FAIL`. The input is the
    `Signature1` Sig_structure with an empty external AAD (RFC 9052 §4.4). The CNSA 2.0 profile of
    [CLL §4.1] is not used.
11. If `anchor.freshness` is present, it must name what the checkpoint commits. A size must equal
    the checkpoint's `log_size`. A time must equal the checkpoint's `issued_at` converted to UTC
    with any fractional seconds dropped (§5.2). Otherwise: `FAIL` [ER §4.1 item 2; P-31].
12. Consistency [CLL §4.4 steps 6 to 8]. Any of the following is `FAIL`:
    - `prev_size` is 0, or equals `log_size`, and `consistency_proof` is present;
    - `prev_size` equals `log_size`, and `commitment` differs from `prev_commitment`;
    - `prev_size` is above 0 and below `log_size`, and `consistency_proof` is absent, is malformed,
      names a `tree-size-1` other than `prev_size` or a `tree-size-2` other than `log_size`, or
      does not lead from `prev_commitment` to `commitment` under `consistent_roots` followed by
      `right-peaks`. `consistent_roots` includes the checks of [MMR §8.1.1] on the proof's shape:
      each consistency path has exactly the length the two sizes imply, zero for a peak of both
      sizes, and all paths that lead to one peak produce the same value.
13. Inclusion. Decode the inclusion proof; if it is malformed, `FAIL`. If `index` is not a leaf, or
    is not below `log_size`: `FAIL`. Compute
    `r = included_root(index, leaf_value(index, "", E), inclusion-path)`. If `r` is not one of the peaks
    in `commitment`: `FAIL` [MMR; P-31].
14. Otherwise: `PASS`. `method` names the pinned drafts and the checks run, for example
    `CLL-04 checkpoint (Ed25519) + MMR-01 inclusion`.

**Notes on the procedure.**

- A consistency proof that verifies shows only the producer's internal relation: the checkpoint's
  history extends the history its own `prev_commitment` commits to. It does not show that anyone
  else has seen that earlier commitment, or that no divergent history exists [CLL §4.4]. A requester
  holding the predecessor checkpoint can compare that checkpoint's `commitment` with
  `prev_commitment`. A failed proof is a `FAIL`, because the producer has signed a relation its own
  log contradicts. A proof from some other earlier anchor the requester holds (ER §5) is not
  expressible in v3, because the request has no member naming that anchor (P-13).
- `log_size` and `prev_size` count MMR nodes, not entries [CLL §4], so step 7 fixes the number of
  peaks from the size.
- A recomputed root equal to a committed peak shows that the entry is in the log at the node index
  the proof states, because the leaf value covers that index and every interior node's hash covers
  its position [MMR §9.2]. This holds for an empty inclusion path too, where the leaf is itself a
  peak. It does not show that the producer built the rest of the log correctly.

#### 6.2.2 A witness Receipt over a Checkpointed Local Log anchor

A witness that registers a CLL checkpoint as a Signed Statement returns a Receipt
[CLL §4.6; RFC 9942]. This revision registers one kind for that Receipt, and one check,
`anchor_witnessed`, that a relying party runs over an anchor [P-67]. The check answers one
question: did a witness the relying party accepts register this anchor, and when? It says nothing
about any artifact under the anchor, so it is not `anchor_inclusion` and not an envelope property
(§7.2), and it never enters the §8 mapping.

**The kind.** `cll-witness-receipt` is this profile's own identifier [P-67]. Its octets are one
COSE Receipt [RFC 9942] for an RFC 9162 transparency log, of at most 10,485,760 octets, in this one
form:

- a CBOR tag-18 COSE_Sign1 (RFC 9052) `[protected, unprotected, payload, signature]` whose
  payload is `nil` (detached), so that the signature covers the root the inclusion proof
  rebuilds, and whose signature is a byte string of 64 octets;
- `protected`, a non-empty byte string holding a map with `alg` (1) EdDSA (-8), Ed25519 (-19, RFC 9864) or ES256 (-7) and
  `vds` (395) the integer 1, RFC9162_SHA256, and optionally `kid` (4) as a byte string,
  CWT_Claims (15, RFC 9597) as a map, and labels below -65536 (private use) with any value. It
  carries no other label, so no `crit` (2);
- `unprotected`, a map with exactly one label, `vdp` (396), whose value is a map with exactly one
  key, -1, holding an array of one to 16 inclusion proofs. Each is a byte string holding the CBOR
  array `[tree_size, leaf_index, inclusion_path]`: `tree_size` an unsigned integer from 1 to
  2^62, `leaf_index` an unsigned integer below `tree_size`, and `inclusion_path` an array of byte
  strings of 32 octets, as many as RFC 9162 §2.1.3.1 gives for that index and size, and so at
  most 62 [RFC 9942; RFC 9162 §2.1.3].

The COSE_Sign1, its protected header and each inclusion proof are each one CBOR item with no
trailing octet, definite lengths, every argument in its shortest form (RFC 8949 §4.2.1), no
repeated map key, every integer from -2^63 to 2^64 - 1, every map key an integer or a text
string, every text string valid UTF-8, no float, no simple value but
`false`, `true` and `null`, no tag but the outer
tag 18, and no item nested more than 16 levels deep (an item inside an array, a map or a tag is one
level deeper than it); map order is not checked, and no array or map is limited in length other
than by the octet limit. This is the receipt encoding rule, so that every verifier decides the form
the same way. The Receipt check of `vectors/bundle/strict/README.md` "COSE Receipts", for a witness
over a Bundle checkpoint, decodes under the same rule, with another leaf and its own header rules:
it reads fewer labels and ignores the rest.

**The entry.** The Receipt's leaf entry E is the 32 raw octets of the anchor's digest: SHA-256
over the `cll-checkpoint` octets in the one form of §6.2.1, which is `anchor.digest` [P-31]. The
leaf hash is SHA-256(0x00 || E), and the root is rebuilt from it as RFC 9162 §2.1.3.2 says. A
witness that registered the checkpoint in any other form registered other octets, and its Receipt
does not cover this anchor.

**Carriage.** In this revision the kind travels beside an answer, as material for the answer's
anchor, and is never an entry of an envelope's `verification`: §6.2.1 step 3 is unchanged, and an
envelope that lists it there reports `anchor_inclusion` `NOT_CHECKED`. How it travels beside an
answer is the carrying profile's (P-13). Nothing in the answer signs it. A Receipt authenticates
itself, so a Receipt can add a witness but never take away one that another Receipt shows.

**What the relying party must trust.** Its witness policy lists the witnesses it accepts, each with
a name and the public keys the witness signs Receipts under: Ed25519 keys for EdDSA (-8) and Ed25519 (-19) and
ECDSA P-256 keys for ES256. A relying party SHOULD list only witnesses it holds independent of the responder:
a witness the producer operates is a replica and confers no witnessed status [CLL §4.8;
ER §4.7]. This profile does not decide which witnesses those are.

**Check procedure for one Receipt.** Steps run in order, and the first that yields a status
decides:

1. If the octets are not of the form above: `FAIL`.
2. If the policy lists no key of the type `alg` needs: `NOT_CHECKED`. A policy key is lowercase
   hex of a DER SubjectPublicKeyInfo of exactly one of two shapes: the 12 octets
   `302a300506032b6570032100` followed by a 32-octet Ed25519 key, or the 27 octets
   `3059301306072a8648ce3d020106082a8648ce3d03010703420004` followed by the 64-octet
   uncompressed P-256 point. Any other entry lists no key. A listed key whose octets are not a
   valid public key is still listed, and nothing verifies under it.
3. For each listed key of that type, in policy order, and each inclusion proof, in order: rebuild
   the root from E and verify the signature under that key over the `Signature1` Sig_structure
   with the protected header, an empty external AAD and the root as payload (RFC 9052 §4.4). An
   ES256 signature is the 64 octets `r || s`. EdDSA (-8) and Ed25519 (-19) are verified strictly: the key and the
   signature's R are canonical encodings of points not of small order, S is below the group
   order, and the cofactorless equation holds (RFC 8032 §5.1.7). The first key under which some
   proof verifies is the Receipt's witness. A verifier that cannot run the signature algorithm
   at all reports `NOT_CHECKED` (§7.1).
4. If no listed key and proof verify: `FAIL`. The Receipt is not by an accepted witness, or not
   over this anchor.
5. Otherwise: `PASS`. The **registration time** is the CWT_Claims `iat` (6) when it is an
   unsigned integer no larger than 2^53 - 1: a NumericDate, seconds since 1970-01-01T00:00:00Z
   (RFC 8392 §2). A Receipt whose CWT_Claims has no such `iat`, or that has no CWT_Claims,
   passes with no registration time.

**`anchor_witnessed`.** Over every Receipt received for one anchor:

- `NOT_PRESENT` when there is none;
- otherwise `PASS` when one or more Receipts pass, `FAIL` when none passes and one or more fail,
  and `NOT_CHECKED` otherwise.

A Receipt that fails takes nothing from one that passes: anyone can place octets beside an answer.
For the same reason a `FAIL` is no finding against the anchor or the responder; it says only that
nothing beside the answer shows a witness.
The report names, for each Receipt, its status, its witness's name when it passed, and its
registration time. The **witnessed time** of the anchor is the earliest registration time of a
passing Receipt, and the **witness** it names is that Receipt's witness; of two Receipts with that
time, the first received. When no passing Receipt has a registration time, the anchor has no
witnessed time, and its witness is that of the first passing Receipt received. A verifier never
pairs one Receipt's time with another Receipt's witness.

**What a `PASS` shows.** A witness the policy accepts entered this anchor's digest in its log,
under its key, at the witnessed time when there is one [CLL §4.7]. It does not show:

- that the checkpoint is well formed, or signed by any log key: §6.2.1 steps 7 to 10 check that,
  and this check does not run them;
- that the witness checked continuity. CLL -04 defines an assertion a Receipt can carry for that
  [CLL §4.7]; the form above has no label for it, so this check does not read it;
- that no divergent history exists, beyond what the witness itself would have refused;
- anything about an artifact under the anchor, its content or its inclusion. A derivation's
  artifact, such as a count, is still the responder's statement.

The report is `{property, status, receipts, witness, witnessed_time}`, with each Receipt's
`{status, witness, registration_time}`, and MAY add `method` and `detail` as §7.1 does, for example
`RFC 9942 Receipt (RFC9162_SHA256, EdDSA) over the CLL-04 anchor digest`.

#### 6.2.3 The payload of a record: `record_payload/1`

ER -05 registers the derivation `record_payload/1` over a `record` subject [ERP]. The record's
Evidence Layer header commits one payload by digest, and the artifact is that payload, so
`artifact_digest` is the payload commitment and not the record digest. This section gives
`anchor_inclusion` its method for that answer [P-74]. The steps are ERP's; this profile adds the two
kind identifiers and their octets.

| `kind` | Octets of the `verification_content` item | Presence |
|---|---|---|
| `cll-checkpoint`, `cll-inclusion-proof` | as in §6.2.1 | REQUIRED, exactly one of each |
| `record-preimage` | the record as committed: the octets whose SHA-256 is `subject.record`. For a Capsule, its preimage | REQUIRED, exactly one |
| `record-header` | the record's Evidence Layer header, as a JSON object | REQUIRED, exactly one, when the record binds its header only by commitment; otherwise absent |

**Check procedure.** The steps of §6.2.1 apply with these readings:

- **Step 3.** The four kinds of the table are allowed. A `record-preimage` that is missing is
  `NOT_PRESENT`, as a missing checkpoint or inclusion proof is.
- **Step 5** is replaced: if SHA-256 of the `record-preimage` octets differs from
  `subject.record`: `FAIL`.
- **Step 13.** E is the 32 raw octets of `subject.record`.

After step 13, and before step 14, any of the following is `FAIL` [ERP]:

- the `record-preimage` or `record-header` octets are not one JSON object in UTF-8, with no
  duplicate member and at most 128 levels (§5.2), no unpaired surrogate in a string, and no token
  JSON lacks, such as `NaN`. A record can hold any JSON number, and one outside the header is not
  read;
- a number in the header is not one §5.2 allows. `-0` is not one;
- the record binds no header, or binds one in both ways. A Capsule binds a header by commitment when
  its `agent_input_digest` is the SHA-256 of the JCS form of the header, and by carrying it when it
  has a member `evidence_record_header`, the one carrying member this profile designates, whose value
  is the header itself;
- the record binds its header by commitment, and `record-header` is absent, or its JCS form does
  not have the committed digest;
- the record carries its header, and `record-header` is present;
- the header does not name exactly one payload commitment in `payload_commitments`;
- that commitment differs from `artifact_digest`;
- the requester holds the record's header, obtained independently of the response, and its JCS form
  differs from that of the header bound here.

`method` adds `record_payload/1`, for example
`CLL-04 checkpoint (Ed25519) + MMR-01 inclusion + record_payload/1`. A `PASS` shows that the artifact
is the payload the record committed, under the anchor. It says nothing about what the payload
states.

The check cannot see every record that binds two headers. When a record carries its header and its
`agent_input_digest` commits a different one, that digest looks like the digest of any other input,
and only the responder knows that it commits a header. The responder MUST refuse the question for
such a record [ERP]. If it answers instead and leaves the second header out, the answer passes, and
shows the payload the carried header commits.

### 6.3 Signed refusal

The refusal object is pinned exactly as the existing conformance vectors fix it, so that the
existing cross-implementation refusal vector (`vectors/evidence-request/refusal-imported.json`)
verifies unchanged [ER §4.2; ERV A7], with one optional member added [P-69]. ER -04 defines the
same members and signing input without `policy_digest` (P-72):

| Member | Signed | Value |
|---|---|---|
| `request_digest` | yes | SHA-256 over the request octets **as received** [ER §4.2 item 1] |
| `reason` | yes | exactly one token from the registry (§9.1) [ER §4.2 item 2] |
| `issued_at` | yes | REQUIRED and covered by the signature [ER §4.2 item 3] |
| `policy_digest` | yes, when present | OPTIONAL. A digest (§5.2): the SHA-256 of the policy document the responder declares, as the responder publishes it [P-69] |
| `key_id` | — | the responder's key identifier |
| `sig` | — | Ed25519 over UTF-8 of JCS of the signed members present; ER leaves the format to the deployment [ER §4.2 item 4] |
| `detail` | no | OPTIONAL human-readable text. The token, not the prose, is the answer [ER §4.2; P-6] |

The **signing input** is UTF-8 of JCS of the object made of `issued_at`, `reason` and
`request_digest`, and of `policy_digest` when the refusal carries it [P-69]. Without
`policy_digest` it is the ERV A7 signing input, byte for byte, so a refusal without one is the
same object as one made under ER alone.

A refusal carries no `profile` member, so the signing input that applies follows from its request
(§3.3 step 2), as its `reason` does [P-65; P-69; P-74]:

- When the request asks for `evidence-interop/3`, a `policy_digest` the refusal carries is signed. A
  verifier rebuilds the signing input with it, so a `policy_digest` replaced, removed or added after
  signing makes `refusal_signature` `FAIL`. A `policy_digest` that is not of the §5.2 digest form
  also makes `refusal_signature` `FAIL`: the signed member is malformed.
- When the request names no profile, the signing input is the three ERV A7 members, whatever else
  the refusal carries.
- When the request asks for an identifier the verifier does not implement, `refusal_signature` is
  `PASS` when `sig` verifies over the three ERV A7 members, or over the `evidence-interop/3` input
  with a `policy_digest` that is a digest.

Whatever the identifier, a `policy_digest` binds the responder only when the signing input that
`sig` verified over includes it. When `sig` verified over an input that excludes it, as the three
ERV A7 members do, the member binds nothing, and a verifier MUST NOT report it as the
responder's statement [P-69].

`policy_digest` names a policy; it does not carry or check one. This profile fixes no policy
format, defines no property that compares `policy_digest` with a policy or with a commitment the
responder publishes, and changes no row of §8.1: a relying party that holds the policy compares
the digest itself. A refusal signed over an unregistered or mis-cased reason, or over two reasons,
has a valid signature and is still not a conforming refusal [ERV A13]. It is recorded as a
response received and failed [P-21], never as an absence [ER §4.5].

A refusal without `policy_digest`, made under ER alone or under this profile, is the same object.
Its binding to a request is the request digest alone [P-6].

A responder MUST select the most specific applicable reason, except that it MAY answer
`policy_declined` uniformly wherever a more specific token would disclose what its policy
protects [ER §4.2, §12]. That exception does not cover load shedding: a responder that declines
for its own load or limits refuses `capacity_exceeded` [ER §4.2, §11]. So `policy_declined` and
`not_authorized` are statements about policy, and a requester or verifier MAY hold either against
the policy the responder declared [ER §11; P-65]. This revision defines no property for that
check.

The `reason` is checked against the ten tokens of §9.1, whatever the request asks for [P-65].

### 6.4 Absence record

Absence is not a message. It is the requester's own record that neither an envelope nor a
refusal arrived in its waiting window [ER §4.4]. This profile fixes its shape so a verifier
can consume it [P-8]:

| Member | Presence | Value |
|---|---|---|
| `outcome` | REQUIRED | the text `recorded_absence` |
| `request_digest` | REQUIRED | SHA-256 over the transmitted request octets |
| `route` | OPTIONAL | the route attempted, when the request named one or the binding used one |
| `window` | REQUIRED | `{"opened": <time the request was transmitted>, "closed": <the request's deadline, or the requester's local timeout>}` |
| `recorded_at` | REQUIRED | the time the record was written |
| `retention` | OPTIONAL | the digest of a retention commitment the requester holds for the subject |
| `key_id`, `sig` | OPTIONAL | the requester's own key identifier (§5.2) and Ed25519 signature by that key over the signing input below. Both present or both absent |

The record is a JSON object (or the same map in CBOR). The **signing input** is UTF-8 of JCS over
the object made of every member present except `sig`, so `key_id` is signed [P-8]. This is the
rule of the profile's own signed records (§11.1.2), not the refusal's: the refusal leaves `key_id`
unsigned only because the existing refusal vectors fix that object [ERV A7], and no existing
vector fixes the absence record. The record digest (§5.1) is over the whole record, `sig`
included.

**Noted requests.** A requester that records the outcomes of its requests and receives an
unverified reply to a pending one MUST note that it arrived [P-21]. The note is the requester's
own record, at most one per request (the first stays as written, and later unverified replies
add nothing to it): the request digest, the sender as unknown, and, when the
reply was read, the SHA-256 of its octets. Its form is otherwise the requester's. The request
stays pending, so a verified answer can still be recorded, and yields no claim of the
requester's while it is pending (§8.2). When the window of a noted request closes while it is
still pending (no authenticated envelope or refusal recorded, conforming or not), the requester
MUST NOT write `recorded_absence`: it records
`reply_failed_verification`, with the members of the table above, `outcome` being that text.
It closes the request, and it is neither an answer nor no reply. Wherever this document says
that a pending request becomes an absence, a noted one closes this way instead. It is not an
absence record, and a verifier of absence records does not accept it as one. Its record digest
is taken as any object's (§5.1). This is about the requester's record of the request's outcome:
a verifier that is handed an unverified reply still reports its properties and maps it by §8.1.

§8 has no row for `reply_failed_verification`, so no claim is emitted from it. When it is the only
evidence an evaluation has for a requirement, the Result MUST carry `requirements_covered` and
leave that requirement out of it, so that a reader shows the requirement as not run [RES §3]. The
first two rules below apply to this record as they do to an absence record. Whether it counts
against a retention commitment is not defined in this revision.

Rules:

- An absence record MUST NOT be written before `window.closed`, so `recorded_at` is never earlier
  than `window.closed` [ER §4.3, §4.5]. Before then the request is pending, and a transport
  failure inside the window leaves it pending [ERV A8].
- It MUST NOT carry a `reason`, a signature by the responder, or anything that reads as the
  responder's act [ER §4.5]. `key_id` and `sig`, when present, are the requester's. They
  attribute the record to the requester only.
- It SHOULD cite a retention commitment the requester holds, and the route attempted [ER §4.4].
  The commitment changes whom the absence counts against. It never turns the absence into a
  refusal [ER §4.5, §9].
- No inferred intent: a partition, a crash and a deliberate non-answer produce the same record
  [ER §4.4].

### 6.5 Recipient-specific disclosures

A projection made for one recipient is a **new derivation, identified by the digest of its
definition**. It is not a new subject form.

ER already lets a request name a derivation "by the digest of a definition" [ER §3.3]. A
derivation's declared field set bounds what is revealed [ER §8]. This profile uses that
mechanism, and keeps ER's six subject forms closed [P-14]:

1. A recipient-specific projection is defined by a JSON definition document. The document declares
   the computation, its declared field set, and the principal reference of the recipient it is
   prepared for [ER §3.7]. Its derivation identifier is the SHA-256 of UTF-8 of JCS of that document
   [ER §3.3; DE §2; P-14]. Because the recipient is in the definition, projections for two
   recipients have two identifiers, even when their computations are the same.
2. The artifact for (subject, anchor, that derivation) is itself caller-invariant [ER §5]. Anyone
   who may ask for that derivation gets the same bytes.
3. Because `derivation` is a signed envelope member (§6.2), two projections with different
   definitions never carry the same signed identity. A projection's artifact MUST NOT be presented
   as the canonical Artifact of the underived subject, or of any other derivation [ER §5; P-14].
4. Authorization decides **whether** to answer and **which** derivations a requester may name. It
   never changes **what** a given (subject, anchor, derivation) yields [ER §3.7, §5].
5. Text that a projection withholds but must still be able to reveal later, to a party the holder
   chooses, is carried as a salted-digest commitment and never as a bare digest of the text [ER §12;
   P-20]. ER §12 requires deployments to salt digests that conceal enumerable content, and leaves
   the salt discipline to them. The commitment is `JSON-DIGEST({"nonce": N, "text": T})`, where `N`
   is a 256-bit nonce written as 64 lowercase hexadecimal characters, `T` is the text as a JSON
   string, and JSON-DIGEST is the lowercase-hex SHA-256 of `UTF8(JCS(value))` [DE §2]. It is opened
   by disclosing `{"nonce": N, "text": T}`, and checked with the Disclosure Envelope's DE-3
   computation: recompute JSON-DIGEST of the disclosed object and compare it with the commitment. A
   different value means the text is not confirmed [DE §5.1.3]. DE-3 compares the exact strings, so
   a checker MUST NOT case-fold, trim or Unicode-normalize either side [P-20]. The nonce is chosen
   once, when the commitment is made and sealed into the projected content. It MUST NOT be drawn per
   request, because the artifact would then vary per request [ER §5; P-20]. Only DE-3's computation
   is reused. DE-1 and DE-2 look up Capsule fields, and this commitment is a member of the
   projection's own content.

The definition document's member names and its declared-field-set syntax are not fixed in this
revision (P-14), except `coverage_declaration` (§6.7).

### 6.6 Artifact, Evidence Bundle, presentation

- An Artifact MAY be the octets of an Evidence Bundle or of any other evidence format [ER §4.1].
  Then `artifact_digest` is SHA-256 over the bundle octets as carried. The digests inside the
  bundle are the bundle's own, and are checked by the bundle's own rules. Checking a bundle's
  internal digests does not check the envelope, and checking the envelope does not check the
  bundle's contents.
- A presentation (an HTML page or any rendering) built from an Artifact is a separate object. The
  envelope signature does not cover it. A verifier MUST check the artifact octets and the
  envelope, never a rendering of them [P-15].
- A recipient-specific disclosure is a derivation (§6.5). It is not a rendering of the canonical
  Artifact and not a variant of it.

### 6.7 Coverage declaration

A set of answers given under one derivation, such as a History, carries exactly one **coverage
declaration**. It says which population the answers claim to be, and what any completeness is
relative to. It is the member `coverage_declaration` of the derivation's definition document
(§6.5), so every envelope answering under that derivation signs it through `derivation` (§6.2)
[P-58]. A host profile MAY instead fix that a definition of its own declares one kind through
another member of that definition, and then that member is the declaration. The personal-agent
History profile does this: the Basic level's `completeness` `"not_asserted"` declares
`holder_selected` (its §4.1, PA-15).

**A valid signature never implies completeness.** Every envelope property passing shows who
answered, what was answered and at which anchor. It never shows that the answers are all there
are. A verifier MUST NOT report a set of answers as complete, or as of any kind other than the one
its signed declaration names, because their signatures verify [P-58].

Other members named `coverage` mean other things, and none of them is a coverage declaration:

| Member | Where | What it says |
|---|---|---|
| `coverage` | a request (§6.1) [ER §3.2] | the anchor an answer is asked at (`expected_pin`), or the freshness it must meet (`min_freshness`) |
| `coverage` | an Evidence Contract requirement (§11.3.3) | how much of the subject the evidence is required to cover |
| `aggregate.coverage` | an Evidence Result [RES §3] | evaluations (claims), evaluations excluded as not applicable, and evaluations with an unknown result |
| `coverage_report` | an Evidence Result [RES §7.1] | per requirement, what evidence exists and what is missing |
| `coverage_declaration` | a definition document (this section); an Evidence Result aggregate (§6.7.5) | which population of units a set of answers claims to be |

#### 6.7.1 The three kinds

`coverage_declaration` is a JSON object whose `kind` is one of three values [P-58]:

| `kind` | Other members | The population | Completeness |
|---|---|---|---|
| `holder_selected` | none | the units the holder chose to show | not asserted |
| `stream_interval` | `rule`, `interval`, `live_set` | every record the rule selects, in the streams of the live set, in the interval | relative to those streams, that rule and that interval only, never to anything the holder did outside them |
| `source_authoritative` | `source`, `method`, `population` | the units listed by a named external source, in an object that source issued, checked by its own method | relative to that source's list only |

`stream_interval` members:

- `rule`: a rule token. This revision defines one, `all_records`: every record the stream holds in
  the interval [P-59].
- `interval`: `{"from": <anchor digest> or null, "to": <anchor digest>}`. `to` is the anchor every
  answer is given at (§6.2 `anchor.digest`). `from` is an earlier anchor, and the interval holds
  the records committed after it. Null means from the start of each stream.
- `live_set`: the holder's opening of the anchor. It is a non-empty array with one entry per
  stream that `to` commits to, sorted by `stream`, without duplicates. Each entry is:
  - `stream`: the stream's name, as an artifact names it;
  - `checkpoint`: the digest of the stream's checkpoint that `to` commits to. Where `to` is itself
    that stream's checkpoint, the two are equal;
  - `start`: the lowest leaf index in the interval, 0 when `from` is null;
  - `count`: the number of records the rule selects in that stream in the interval.

  Over two or more streams, `to` is a checkpoint that commits to each stream's checkpoint, for
  example a witnessed checkpoint tick.

`source_authoritative` members:

- `source`: the key identifier (§5.2) of the external source;
- `method`: the native verification method of the source's object, named as a `native_check`
  report names it (§7.2);
- `population`: the SHA-256 of the octets of the source's object, as transmitted (§5.1).

The source's object lists the units, in the source's own format. An adapter declaration (for
example `spec/adapters/`) says how its units are read. The object is delivered beside the
answers, and how is the host profile's choice. This revision registers no format for it [P-59].

#### 6.7.2 Coverage properties

Each is reported in the §7.1 vocabulary, with its method. They are properties of the set, not
envelope properties (§7.2), and they enter §8 only through §6.7.3 [P-58].

| Property | Kinds | Check |
|---|---|---|
| `coverage_declaration_form` | all | the definition carries exactly one declaration (a `coverage_declaration` member, or the member its host profile fixes), of one kind of §6.7.1, with exactly that kind's members in their forms; `start` is 0 when `interval.from` is null |
| `coverage_declaration_anchor` | `stream_interval` | `interval.to` equals every answer's `anchor.digest`, and `interval.from` differs from it |
| `coverage_declaration_population` | `stream_interval`, `source_authoritative` | `stream_interval`: every artifact names a stream of the live set, and for each entry, the records carried for that stream with a leaf index of at least `start` are exactly `count` distinct records. `source_authoritative`: the source's object names as its subject the key every answer is given under, and the units it lists are exactly the subjects answered |
| `coverage_declaration_commitment` | `stream_interval` | the live set holds every stream `to` commits to, and each entry's `checkpoint`, `start` and `count` are what `to` and `from` fix. `NOT_CHECKED` in this revision: no registered material kind shows what an anchor commits to (§6.2.1, P-13) |
| `coverage_declaration_source` | `source_authoritative` | the source's object hashes to `population`, verifies by `method` under `source`, and `source` is accepted by the relying party's trust policy as of the object's issue time. A verifier that does not implement `method` reports `NOT_CHECKED` (§7.1) |
| `coverage_declaration_aggregate` | an aggregate (§6.7.5) | the aggregate's kind is the one §6.7.5 derives |

A property that does not apply to a kind is not reported. When `coverage_declaration_form` is
`FAIL`, no other coverage property is reported, because the declaration has no members to check
the set against.

#### 6.7.3 What a verifier reports

1. The declared kind, every property of §6.7.2 that applies to it, and what completeness is
   relative to (§6.7.1, last column).
2. A coverage property that is `FAIL` is a conformance failure. The set is not accepted as being
   of its declared kind, whatever its envelopes' statuses are. In particular, holder-selected
   answers declared `stream_interval` over a live set that names records they leave out fail
   `coverage_declaration_population`.
3. A `stream_interval` set whose properties are `PASS` except `coverage_declaration_commitment` is
   reported as complete relative to the live set the holder opened. The verifier states that it
   did not check the live set against the anchor. In this revision, a holder that opens a live set
   leaving out a stream, or under-counting one, passes every property that is checked. Only
   `coverage_declaration_commitment` would catch it, and that is `NOT_CHECKED` (P-59).
4. A requirement whose condition needs the set to be complete is never `SATISFIED` from it unless
   the kind is `stream_interval` or `source_authoritative` and every coverage property that applies
   to the set is `PASS` [P-58]. Where the evaluation would otherwise give it `SATISFIED`, its status
   is `INSUFFICIENT` for `holder_selected` or when a property is `FAIL` or `NOT_PRESENT`, and
   otherwise `UNKNOWN` when one is `NOT_CHECKED` or `INCONCLUSIVE`. Either way the verdict is
   `not_evaluable` [RES §1]. This rule only ever lowers a `SATISFIED`. It never raises a status.

In this revision a contract's `coverage` and `independence` are opaque text (§11.3.3). Under P-48 a
requirement whose condition a verifier cannot apply is `UNKNOWN` already, so item 4 and §6.7.4
change no status a verifier built from this document alone gives. They fix the result for a
verifier that can apply such a condition, and for later revisions that give the members a
vocabulary. They are the reason a declaration, or a pair of signatures, never by itself makes a
completeness or corroboration requirement `SATISFIED`.

So no completeness-dependent requirement reaches `SATISFIED` from a `stream_interval` set while
`coverage_declaration_commitment` is `NOT_CHECKED`. A later revision that registers the material
turns it into `PASS` without changing this section.

#### 6.7.4 Issuer independence

When a verifier compares two members of a set that are presented as corroborating each other, for
example two agreeing halves of one exchange, it reports `issuer_independence` for the pair in the
§7.1 vocabulary [P-60]:

| Status | When | The pair is shown as |
|---|---|---|
| `FAIL` | both members are signed by the same key, or the keys differ and a controller binding applies to the pair [CB §6.2] | "redundant, not corroborating", with the reason: same key, or the binding's claim type and digest |
| `NOT_CHECKED` | the keys differ, and no controller binding applies to the pair | "not corroborating" |
| `PASS` | only with evidence that the issuers are distinct controllers, in a form this revision does not register | corroborating, with the evidence named |

Two signatures never show two parties. Distinct keys alone never give `PASS`, and a verifier built
from this revision alone never reports `PASS`. A `NOT_CHECKED` pair is not shown as redundant,
because that would assert one controller, which nothing examined showed.

A controller binding [CB] is a record that both keys sign, stating that one controller holds them,
that one delegated to the other, or that both sit in one organization. Each of these says the two
issuers are not independent. A binding that applies therefore turns `NOT_CHECKED` into `FAIL`,
never into `PASS` [CB §7]. A binding that does not apply (expired, revoked, signed by one key,
under a method the verifier does not implement, malformed, or naming other keys) leaves the pair
`NOT_CHECKED`, as with no binding. No path through a binding gives a pair more than it has without
one [CB §6.2]. The verifier reports the binding's
properties beside the pair [CB §6.1].

A requirement whose condition needs corroboration is never `SATISFIED` from a pair whose
`issuer_independence` is not `PASS`. Where the evaluation would otherwise give it `SATISFIED`, its
status is `INSUFFICIENT` on `FAIL` and `UNKNOWN` on `NOT_CHECKED`, with verdict `not_evaluable`. As
with §6.7.3 item 4, this only ever lowers a `SATISFIED`, and P-48 already gives `UNKNOWN` where the
condition is opaque text.

This is the same rule as the Evidence Bundle's for composed members in one custody domain
("redundant, not corroborating"), applied to keys. It differs from `coverage_report.independence`
[RES §7.1], which counts producers per requirement.

#### 6.7.5 Evidence Result aggregates

An Evidence Result aggregate MAY carry `aggregate.coverage_declaration`: `{"kind": <one kind of
§6.7.1>}` [RES §7.2]. When it does, the kind MUST NOT be stronger than the evidence [P-58]. It is
the declared kind of every set the aggregate's claims rest on, when all of those sets declare one
kind and none has a coverage property that is `FAIL`. Otherwise it is `holder_selected`. A verifier
derives the kind by this rule and reports `coverage_declaration_aggregate`: `FAIL` when the
aggregate carries another kind. An aggregate whose claims rest on no declared set carries no
declaration. The aggregate's kind is a declaration, not a finding. A verifier shows it beside the
sets' coverage properties, including any that are `NOT_CHECKED`, and never as completeness
established.

#### 6.7.6 Vectors

The vectors are in `vectors/coverage-declaration-v0/`. The exchanges in them name
`evidence-interop/3`.
`python/scripts/generate_coverage_declaration_v0_vectors.py` generates them from the frozen
`vectors/coverage-declaration-v0/responder-run.json`, which it reads and never writes, and `python/tests/test_coverage_declaration_v0_vectors.py`
checks them. They pin trust, verification policy, contract and evaluation time as §11.5 does.

As in §11.5, some formats are fixed for the vectors only and are not registered:

- the definition `coverage_declaration_example/0`, which is the personal-agent History Basic
  level's definition with `coverage_declaration` in place of `completeness`;
- a source's population object: `issued_at`, `issuer`, `items` (the deal references, sorted),
  `subject` (the holder key) and `sig`, where `sig` is Ed25519 over UTF-8 of JCS of the other
  members;
- a half: the producer record of §11.5.

| Cases | What they show |
|---|---|
| `holder-selected` | the Basic level History, read as `holder_selected` (its `completeness` `not_asserted`); an aggregate declaring `holder_selected` |
| `stream-interval` | four deals in four streams at one anchor, with every record of the live set answered; commitment `NOT_CHECKED` |
| `source-authoritative` | three deals listed by a source's population object, all answered; `-deal-unlisted`, `-other-subject` and `-forged-population` fail population, population and source |
| `cherry-picked` | `stream_interval` declared over three holder-chosen deals of the live set's four: population `FAIL`; its aggregate may only declare `holder_selected` |
| `stream-interval-record-missing` | one record of an answered stream left out of its artifact, re-signed: population `FAIL`; `-anchor-mismatch` and `-unknown-rule` fail anchor and form |
| `aggregate-stronger-than-evidence` | the Basic level History under an aggregate declaring `stream_interval`: aggregate `FAIL` |
| `same-controller-halves-same-key` | two agreeing halves under one key: `issuer_independence` `FAIL`, redundant |
| `same-controller-halves-unbound-keys` | two agreeing halves under two keys and no evidence about their controllers: `NOT_CHECKED`, not corroborating |

## 7. Per-property verification statuses

### 7.1 Vocabulary

A verifier reports each property it was asked to check as exactly one of five values, with the
method that produced it [P-16]:

| Status | Meaning |
|---|---|
| `PASS` | the check ran and succeeded |
| `FAIL` | the check ran and definitively failed |
| `NOT_PRESENT` | the input the check needs is absent from what was received |
| `NOT_CHECKED` | the input is present, and the verifier did not run the check: unsupported version, unsupported method, an online check made offline, or excluded by the relying party's policy |
| `INCONCLUSIVE` | the check ran and could not decide, for example the trust policy could not resolve the key's status at `issued_at` |

A property report is `{property, status, method}`. `method` is a text string naming the
algorithm or procedure, for example `Ed25519 over JCS signing input`. A report MAY add `detail`.

This vocabulary is distinct from the Evidence Contract's eight-value per-requirement status
[EC `bundleAssertionStatus`] and from sufficiency [RES §1]. A property status describes one
check. It never states whether a requirement is satisfied. §8 is the only bridge between the two
that can give a status; §6.7.3 item 4 and §6.7.4 can only turn a `SATISFIED` into another status.

### 7.2 Property catalogue

| Property | Applies to | Check | Required for the message to count |
|---|---|---|---|
| `profile_version` | envelope | §3.3 step 5 | yes |
| `envelope_signature` | envelope | `sig` verifies under `responder` over the §6.2 signing input | yes |
| `refusal_signature` | refusal | `sig` verifies under `key_id` over the §6.3 signing input its request calls for [ERV A7] | yes |
| `responder_trust` | envelope, refusal | the key is accepted by the relying party's trust policy as of `issued_at` | yes |
| `responder_key_current` | envelope, refusal | the key's status now; online. `NOT_CHECKED` when offline | no; reported separately |
| `request_binding` | envelope, refusal | `request_digest` equals SHA-256 of the requester's own transmitted request octets | yes |
| `subject_binding` | envelope | `subject` and `derivation` equal the request's, by value | yes |
| `artifact_digest` | envelope | SHA-256 of the received `artifact` octets equals `artifact_digest` | yes |
| `verification_binding` | envelope | each `verification_content` item hashes to the `digest` at the same position in `verification`, and the counts match | yes, when `verification` is present |
| `anchor_match` | envelope | under `expected_pin`: `anchor.digest` equals the pin; under `min_freshness`: `anchor.freshness` is present and meets the floor [ER §3.2, §4.1 item 2] | yes |
| `anchor_inclusion` | envelope | the artifact verifies against `anchor.digest` using `verification_content`, by the method each `kind` names [ER §4.1 item 3]; for the `cll-*` kinds, the procedure of §6.2.1 [P-31]; for `record_payload/1`, that of §6.2.3 [P-74]; for the `checkpoints` subject and the derivation of ER §8.1, the `artifact` is itself the material [ER §4.1] | yes |
| `caller_invariance` | two or more envelopes | for envelopes with the same `responder`, `subject`, `derivation` and `anchor.digest`, each of which has passed `envelope_signature`, `responder_trust` and `artifact_digest`: identical `artifact_digest` [ER §5]. `NOT_CHECKED` with fewer than two such envelopes [P-17] | a `FAIL` is adverse (§8) |
| `reason_registered` | refusal | `reason` is exactly one token of §9.1, exact case [ERV A13] | yes |
| `issued_at_form` | envelope, refusal | present and of the §5.2 time form. ER requires it on an envelope and on a refusal [ER §4.1 item 5, §4.2 item 3]; for the form, see [ERV A5; P-12] | yes |
| `native_check` | each foreign object in a verified Artifact | the object's own verification method over its as-transmitted octets (§5.1); `method` names that method | per requirement (§8) |
| acceptance properties | acceptance records and receipts | §11.1.7 | decide the acceptance finding (§11.1.8), never a status of §8 |
| lifecycle properties | lifecycle statements | §11.2.5 | decide the lifecycle finding (§11.2.5), never a status of §8 |
| `manifest_form` | a manifest | §11.4.7 [P-45] | no; reported separately, never a status of §8 |
| `manifest_consistency` | two or more manifests from one responder | §11.4.7 [P-45] | no; reported separately, never a status of §8 |
| coverage properties | a set of answers under one derivation; an Evidence Result aggregate | §6.7.2 [P-58] | decide whether the set is accepted as its declared kind (§6.7.3); enter §8 only through §6.7.3 |
| `issuer_independence` | each pair of members presented as corroborating | §6.7.4 [P-60] | enters §8 only through §6.7.4 |
| controller binding properties | a controller binding delivered with a pair | [CB §6.1] | decide whether the binding applies to the pair (§6.7.4), never a status of §8 |

When `profile_version` is not `PASS`, every other envelope property is `NOT_CHECKED` [P-4].
`native_check` is not an envelope property: it applies to foreign objects inside an Artifact
whose envelope properties all passed.

An absence record has no responder properties. A verifier checks only its form (§6.4) and maps it
by §8.

### 7.3 Verification, step by step

**Envelope.** Parse the object and reject duplicate members (§5.2). Check `profile_version`.
Rebuild the signing input from the signed members present and check `envelope_signature`, then
`responder_trust` and `issued_at_form`. Recompute SHA-256 over the retained request octets and
check `request_binding`. Compare `subject` and `derivation` for `subject_binding`. Hash the
`artifact` octets for `artifact_digest`. Hash each `verification_content` item for
`verification_binding`. Check `anchor_match`, then `anchor_inclusion`. If other envelopes for the
same (responder, subject, derivation, anchor) are held, check `caller_invariance`. Report
`responder_key_current` if online. Then, for each foreign object the Artifact carries that a
requirement depends on, run `native_check` over its as-transmitted octets (§5.1).

**Refusal.** Parse the object and reject duplicate members (§5.2). Recompute SHA-256 over the
retained request octets and check `request_binding`. Rebuild the §6.3 signing input
the request calls for and check `refusal_signature`, then `responder_trust`, `reason_registered` and
`issued_at_form`. Report `responder_key_current` if online. Keep the signature check and the
registry check apart: a valid signature over an unregistered token is still the responder's signed
act [ERV A13].

**Absence.** Confirm that `recorded_at` is not earlier than `window.closed`, and that the record
carries no responder act (§6.4). Verify the requester's `sig` if present.

## 8. Result mappings

Request outcome → per-property statuses (§7) → Evidence Result claim [RES §1]. This section
gives the eight-value status [EC `bundleAssertionStatus`] that one outcome contributes when that
request is the only evidence source for the requirement. Sufficiency then follows mechanically
from the Evidence Contract's projection [EC `contractResult`]: `SATISFIED`→`SATISFIED`;
`NOT_FOUND`, `NOT_COMMITTED`, `WITHHELD` and `CONTRADICTED`→`GAP`; `INSUFFICIENT`→`INSUFFICIENT`;
`UNKNOWN`→`UNKNOWN`; `NOT_APPLICABLE` is excluded from the evaluated population. When other
evidence exists, the contract evaluates all of it together.

The statuses below are this profile's defaults [P-17]. A requirement's own contract can declare
how to treat missing or conflicting evidence, through `uncertainty.on_missing` and
`uncertainty.on_conflict` [EC requirement `uncertainty`]. Where it does:

- **Missing rows.** These are envelope rows 3 and 4, and the `no_such_subject`, `UNKNOWN`-mapped
  refusal and recorded-absence rows. `on_missing: insufficient` gives `INSUFFICIENT`, and
  `on_missing: unknown` gives `UNKNOWN`.
- **Conflict row.** This is envelope row 1. `on_conflict: contradicted` gives `CONTRADICTED`.
- **`escalate`.** This value leaves the default status in place. What escalation does is outside
  this profile [P-17]. ER §4.6 is informative [ER §4.6]. This profile adopts
its distinctions as its own normative mapping [P-17].

### 8.1 The mapping

| Outcome and properties | Status | Sufficiency | Verdict |
|---|---|---|---|
| 1. Envelope, `caller_invariance` `FAIL` | `CONTRADICTED` | `GAP` | `not_evaluable` |
| 2. Envelope, any other required envelope property `FAIL` | `INSUFFICIENT` | `INSUFFICIENT` | `not_evaluable` |
| 3. Envelope, any required envelope property `NOT_PRESENT` (including `profile_version`) | `INSUFFICIENT` | `INSUFFICIENT` | `not_evaluable` |
| 4. Envelope, any required envelope property `NOT_CHECKED` or `INCONCLUSIVE` | `UNKNOWN` | `UNKNOWN` | `not_evaluable` |
| 5. Envelope, every required envelope property `PASS`; a `native_check` `FAIL`; the requirement **is** that check | `SATISFIED`: the evidence needed to judge it is present and verified, and it shows the check failed | `SATISFIED` | `not_met` |
| 6. Envelope, every required envelope property `PASS`; a `native_check` `FAIL`; the requirement is one the check only **supports** | `INSUFFICIENT`, unless other evidence settles it | `INSUFFICIENT` | `not_evaluable` |
| 7. Envelope, every required envelope property `PASS`, and no row 5 or 6 applies | as the contract evaluates the Artifact's content | by projection | `met` / `not_met` only if `SATISFIED`, else `not_evaluable` [RES §1] |
| Conforming refusal, `no_such_subject` | `NOT_FOUND` | `GAP` | `not_evaluable` |
| Conforming refusal, `retention_expired` | `UNKNOWN`, with the reason kept in the claim's carrier | `UNKNOWN` | `not_evaluable` |
| Conforming refusal, `coverage_unsatisfiable` | `UNKNOWN`, with the reason kept in the claim's carrier | `UNKNOWN` | `not_evaluable` |
| Conforming refusal, `capacity_exceeded` | `UNKNOWN`, with the reason kept in the claim's carrier | `UNKNOWN` | `not_evaluable` |
| Conforming refusal, `not_authorized`, `policy_declined` or `derivation_unsupported` | `WITHHELD` | `GAP` | `not_evaluable` |
| Conforming refusal, `deadline_unmet`, `request_malformed` or `request_unauthenticated` | `UNKNOWN` | `UNKNOWN` | `not_evaluable` |
| Refusal with any required property not `PASS` (P-21) | `UNKNOWN` | `UNKNOWN` | `not_evaluable` |
| Recorded absence, whether or not an unavailable-window statement covers it (P-66) | `UNKNOWN` | `UNKNOWN` | `not_evaluable` |
| Pending | no claim is emitted | — | — |

Envelope rows are tried in order 1 to 7, and the first that matches decides.

Where each row comes from:

- The refusal rows follow ER's informative mapping [ER §4.6]. `no_such_subject` means evidence not
  found. `not_authorized`, `policy_declined` and `derivation_unsupported` mean withheld by policy,
  not absent.
- `retention_expired` is a lapsed commitment, which ER keeps distinct from never having held the
  evidence [ER §4.2 item 2]. So this profile maps it to `UNKNOWN`, not to `NOT_FOUND` [P-17].
- `coverage_unsatisfiable` covers several cases [ER §3.1, §3.2]:
  - evidence not yet committed under the coverage asked for;
  - coverage carrying both members or neither;
  - a `range` under a mechanism with no positional order;
  - a pin naming an anchor the responder never issued.

  Most of these say nothing about whether the evidence exists. `NOT_COMMITTED` would assert that
  it does [RES §2], so this profile maps the token to `UNKNOWN` [P-17].
- `caller_invariance` `FAIL` means the responder, under a trusted key, signed two different
  artifacts for one question. Only verified envelopes are compared (§7.2), so an unverified copy
  can never charge a conflict. This profile assigns `CONTRADICTED`, which the contract's
  projection takes to `GAP` [EC `contractResult`; P-17]. The conflict flag that projection
  mentions is outside this revision.
- Row 5 differs from ER §4.6's "verification fails" row. That row is about the artifact response
  failing verification. In row 5 the envelope and artifact verified, and a foreign object inside
  the Artifact failed its native check. That failure is what a requirement which *is* the check
  is judged on [P-17].
- ER §4.6 does not map `deadline_unmet` or `request_malformed`. This profile maps both to
  `UNKNOWN` [P-17].
- `capacity_exceeded` is "status unknown" in ER's mapping: the responder states a limit of its
  own, which is evidence neither of non-satisfaction nor of withholding by policy [ER §4.2, §4.6].
  So it maps to `UNKNOWN`, never `WITHHELD` [P-65]. It is never a breach of a retention
  commitment, within `until` or after it [ER §9], so a responder can withhold a committed subject
  with it indefinitely [ER §11]; `UNKNOWN` lets a later request settle it.
- `request_unauthenticated` says the request's authentication did not verify, nothing about the
  evidence [ER §4.6], and is a property of the request [ER §9]. It maps to `UNKNOWN`, as
  `request_malformed` does [P-65].
- An absence maps to `UNKNOWN` because ER says absence is "status unknown to the requester; not
  evidence of non-satisfaction" [ER §4.6]. ER gives an absence covered by an unavailable-window
  statement the same "status unknown" [ER §4.6, §4.7]. This revision does not read those
  statements, and its absence row is already no harsher than that (P-66).
- Rows 5 and 6 apply only when every envelope property passed. A failure of the envelope itself
  means the Artifact is not usable evidence for any requirement, including one that is the check
  [P-17].

### 8.2 Invariants of the mapping

1. A verdict pairs with its sufficiency as RES §1 states: `SATISFIED` with `met`, `not_met`, or
   `out_of_scope` where the requirement allows it (§8.3); every other projection with
   `not_evaluable` only. A verifier MUST NOT emit any other pair, or a verdict outside those four
   [RES §1, §4.2].
2. A verification failure never yields `SATISFIED` with `met` for a requirement that depends on
   the failed property [ER §4.6; RES §1].
3. A refusal is never mapped as an absence, and an absence is never mapped as a refusal
   [ER §4.5]. A pending request yields no claim [ER §4.3].
4. When the status is `WITHHELD` or `NOT_COMMITTED`, the claim's presentation carrier MUST be
   `analysis` or `story`, never `disclosure` [RES §2]. A recorded absence SHOULD use `story`,
   which is RES §2's own example [P-17].
5. After the row that decides, §6.7.3 item 4 and §6.7.4 may turn a `SATISFIED` into `INSUFFICIENT`
   or `UNKNOWN`. Nothing outside this section produces `SATISFIED` [P-58].

### 8.3 Filling the claim

The claim's fields [RES §4, §5] are filled as follows:

- `evidence[]` [RES §5] names the outcome's object:
  - for an envelope, `artifact_digest`;
  - for a refusal, SHA-256 over the refusal octets as received [P-18];
  - for an absence, the absence record digest (§5.1).
- `proofs[]` [RES §5] lists those `verification` entries actually used whose shape RES can name,
  each by its `digest` with `digest_alg` `SHA-256`. RES §5 closes `proof-ref.kind` to
  `inclusion_proof` and `receipt`. A `cll-inclusion-proof` entry is listed with `kind`
  `inclusion_proof` [RES §5; P-31]. A `cll-checkpoint`, `record-preimage` or
  `record-header` entry is neither shape, so it is not listed. So in v3 the claim does not name the checkpoint, or the
  envelope, that the inclusion proof resolves against: `evidence[]` names only the artifact
  digest, which can appear under many anchors. The listed inclusion proof is checkable only by a
  party that also holds the envelope (P-13).
- `contract_ref` is the `<contract_id>@<version>` of the contract evaluated [RES §1]. The
  contract-digest binding of an accepted contract is §11.1.
- `tier` and `grade` are set by the evaluator as RES §1 defines. This profile does not set them.
- The claim copies two facts from the requirement it evaluates [RES §4.2, §4.3; P-61]:
  `out_of_scope_allowed: true` when the requirement is a native outcome or native obligation
  (§11.3.2) carrying `out_of_scope_allowed: true`, and `applies_from` equal to the requirement's
  `clause.effective_from` when it carries one, whatever its shape. The same switch name on any
  other shape grants nothing. A verdict `out_of_scope` on a requirement without the switch breaks
  invariant 1 (§8.2).

The status in a `not_evaluable` claim's carrier tells the requester what kind of follow-up could
change the result: a corrected request, a different subject, or a later one. The claim itself
names no missing evidence [RES §1].

## 9. Error codes

### 9.1 Refusal reasons are the draft's registry

The only refusal reasons are the ten tokens of the "Evidence Request Refusal Reasons" registry
[ER §13], used verbatim:

`not_authorized` · `no_such_subject` · `coverage_unsatisfiable` · `derivation_unsupported` ·
`policy_declined` · `deadline_unmet` · `request_malformed` · `retention_expired` ·
`capacity_exceeded` · `request_unauthenticated`

This profile defines no additional refusal reason in v3 [P-3]. A new
token requires registration under ER's Specification Required policy [ER §13]. A responder MUST
NOT emit an unregistered token [ER §4.2 item 2].

### 9.2 Transport errors are not refusals

A transport condition is never a refusal, and no party manufactures a refusal from one
[ER §4.5, §10]:

| Transport condition | What the requester records |
|---|---|
| connection failure, reset, or timeout inside the waiting window | pending [ER §4.3; ERV A8] |
| the same, with the window closed and no answer received | recorded absence [ER §4.4] |
| peer does not offer the `evidence-request/1` subprotocol | absence once the window closes, never `policy_declined` [ER §10] |
| HTTP error status with no signed refusal body | pending, then absence; never a refusal [ER §10]. A body that decodes cleanly and carries `artifact_digest` or `reason` but is not authenticated is an unverified reply (§1, §6.4) |
| HTTP response carrying a signed refusal | a refusal: a successful transport exchange carrying a refusal answer [ER §10] |

In the HTTP binding a responder SHOULD send a refusal with a success status (`200`) and a JSON
body [P-19]. ER describes this as a successful transport exchange carrying a refusal answer, and
forbids bindings to conflate transport errors with refusals [ER §10]. So a verifier MUST classify
by the body, never by the status code [P-19].

### 9.3 Verifier findings are not error codes

A property report (§7) is a verifier's finding. It is not sent on the wire, it is never a refusal
reason, and it never appears in a responder's message.

## 10. Worked example (informative)

All values below are reproducible. The key is the fixed primary responder key of
`vectors/evidence-request/refusal.json`, derived from the seed
`SHA-256("draft-mih-agent-evidence-request-00 conformance vectors: primary responder key")`. The
record and anchor digests are that generator's `label_digest("record 1")` and
`label_digest("checkpoint at size 42")`.

```
key_id / responder   e84fed8190a6116016bf68ef2fc1780a919e9ed2d9f88efb895a954ffd7f0117
record digest R1     2ab350895f867d54a5cfdc1dd1aa214cbc723c659663460e7511dff16a5ccc85
anchor digest A      6441370955d2b408884793962a664daec6bb25e06d76a2f53d8a80f66a675202
```

**Request A, JSON binding** (JCS text, the transmitted octets):

```
{"coverage":{"expected_pin":"6441370955d2b408884793962a664daec6bb25e06d76a2f53d8a80f66a675202"},"nonce":"2026-10-12T00:00:00Z/a","profile":"evidence-interop/3","subject":{"record":"2ab350895f867d54a5cfdc1dd1aa214cbc723c659663460e7511dff16a5ccc85"}}
```

request digest `dbc0fa0327c4eece831bfb697dc2237d2f1d7ad320422002c7232fdd025b198c`

**Request B, CBOR stream binding.** The same subject and anchor, nonce `2026-10-12T00:00:05Z/b`,
encoded as deterministic CBOR (hex):

```
a4656e6f6e636576323032362d31302d31325430303a30303a30355a2f626770726f66696c657265766964656e63652d696e7465726f702f33677375626a656374a1667265636f726478403261623335303839356638363764353461356366646331646431616132313463626337323363363539363633343630653735313164666631366135636363383568636f766572616765a16c65787065637465645f70696e784036343431333730393535643262343038383834373933393632613636346461656336626232356530366437366132663533643861383066363661363735323032
```

request digest `6e8c4a52f1d147dbd65b20d611f054c54c240c246f4037645ef1fcc849eb8faa`

**The canonical Artifact.** It is the same octets for both requests. The text is
`{"example":"evidence record","seq":1}`, base64url
`eyJleGFtcGxlIjoiZXZpZGVuY2UgcmVjb3JkIiwic2VxIjoxfQ`, and the artifact digest is
`2fbdb95bdeba62f949bcb6026061fcd66c021523a39e58fc2de1cd44ff631244`.

**Envelope for request A.** Signing input:

```
{"anchor":{"digest":"6441370955d2b408884793962a664daec6bb25e06d76a2f53d8a80f66a675202"},"artifact_digest":"2fbdb95bdeba62f949bcb6026061fcd66c021523a39e58fc2de1cd44ff631244","issued_at":"2026-10-12T00:00:01Z","profile":"evidence-interop/3","request_digest":"dbc0fa0327c4eece831bfb697dc2237d2f1d7ad320422002c7232fdd025b198c","responder":"e84fed8190a6116016bf68ef2fc1780a919e9ed2d9f88efb895a954ffd7f0117","subject":{"record":"2ab350895f867d54a5cfdc1dd1aa214cbc723c659663460e7511dff16a5ccc85"}}
```

`sig` = `81ff7b3c0fe5d0df516247027b4b8e030ab6bbf86b39ed4f71155eb4da8f03d8377eaa453a7dd541340058f06cb0529edfdb6eca28b1fc5512a9bb766eff8c0f`

The complete response object for request A, in the JSON binding, is below. Member order and
whitespace are not significant, because the signature is over the JCS signing input above.

```json
{
 "anchor": {"digest": "6441370955d2b408884793962a664daec6bb25e06d76a2f53d8a80f66a675202"},
 "artifact": "eyJleGFtcGxlIjoiZXZpZGVuY2UgcmVjb3JkIiwic2VxIjoxfQ",
 "artifact_digest": "2fbdb95bdeba62f949bcb6026061fcd66c021523a39e58fc2de1cd44ff631244",
 "issued_at": "2026-10-12T00:00:01Z",
 "profile": "evidence-interop/3",
 "request_digest": "dbc0fa0327c4eece831bfb697dc2237d2f1d7ad320422002c7232fdd025b198c",
 "responder": "e84fed8190a6116016bf68ef2fc1780a919e9ed2d9f88efb895a954ffd7f0117",
 "sig": "81ff7b3c0fe5d0df516247027b4b8e030ab6bbf86b39ed4f71155eb4da8f03d8377eaa453a7dd541340058f06cb0529edfdb6eca28b1fc5512a9bb766eff8c0f",
 "subject": {"record": "2ab350895f867d54a5cfdc1dd1aa214cbc723c659663460e7511dff16a5ccc85"}
}
```

**Envelope for request B.** It is the same, except `issued_at` is `2026-10-12T00:00:06Z` and
`request_digest` is `6e8c4a52f1d147dbd65b20d611f054c54c240c246f4037645ef1fcc849eb8faa`.

`sig` = `0b1f057b19658dbcb40639856617f0650fb274b49c3180d5a01bc5edf97be42891d2a9c5f0bebbbb53aad40fcd5ed996335004762ded19d1b029f33bb1318c03`

The two envelopes differ in request digest and issuance and name one artifact digest. That pair
is the invariance property of §6.2. `verification` and `verification_content` are omitted here,
and anchor A is a label digest, not a real checkpoint. So for envelopes A and B
`anchor_inclusion` is `NOT_PRESENT`, which maps to `INSUFFICIENT` (§8.1 row 3). Their record digest
R1 is not the artifact's digest, so even with material the kinds of §6.2.1 would report
`NOT_CHECKED` for them (§6.2.1, scope). §10.1 asks for the same artifact by its own digest and
reaches `PASS` with real verification material.

**Refusal.** Had the responder held no record R1, it would have answered request A with this
refusal. Signing input:

```
{"issued_at":"2026-10-12T00:00:01Z","reason":"no_such_subject","request_digest":"dbc0fa0327c4eece831bfb697dc2237d2f1d7ad320422002c7232fdd025b198c"}
```

`sig` = `12f409ee9727a4e239562692268703b19911dae98fa6793141f253b7a9f8d82774ff0dce9de278bedb017e03e4a43492cdc5dbd5b028081555272d7dc407c704`

**Absence record.** Had nothing arrived for request B within a one-minute window, the requester
would record this (unsigned; JCS text):

```
{"outcome":"recorded_absence","recorded_at":"2026-10-12T00:01:05Z","request_digest":"6e8c4a52f1d147dbd65b20d611f054c54c240c246f4037645ef1fcc849eb8faa","route":"peer:example-responder","window":{"closed":"2026-10-12T00:01:05Z","opened":"2026-10-12T00:00:05Z"}}
```

absence record digest `3f5e0d17b52c7c7e9da4e5db0772177d335fea4b13b1b5c2b2bd6fb5aefd3206`

### 10.1 PASS path with Checkpointed Local Log material

This example serves the artifact above from a real seven-entry log, with the material of §6.2.1.
Every value is reproducible. The log key is derived from the seed
`SHA-256("evidence-interop/0 worked example: CLL log key")`. Entry E<sub>k</sub>, for k from 0 to 6,
is `SHA-256("evidence-interop/0 worked example: log entry k")`, except that E<sub>2</sub> is the
artifact digest. The labels keep their `evidence-interop/0` text in this revision, so every
revision shares the key and the entries below. Each leaf value is
`leaf_value(i, "", E`<sub>k</sub>`)` at its node index i (§6.2.1), and interior nodes follow [MMR §9.2].

```
log key seed     996d8b3da69fec3bb7d43956f2ea30228ce427628e17f90f75b8c31dc2670f6f
log key (kid)    c82acf66ef2bdc106017544b91873dfbdc92f0963b099d49b0f621bedf76e2af
entry E2         2fbdb95bdeba62f949bcb6026061fcd66c021523a39e58fc2de1cd44ff631244
node 0   52885e6b1c24fa9539b9087fd53605273ca18a7d381ca4d69f275c14c93f3234
node 1   55fd3164b984932ba0a930e41278fe596adfbf7fbf148b7f45f30c31fdbf27b0
node 2   1cb5dd8605504187e9934e441ec3ea660f91e1133cd4f2244be8f68dc4ec1b8c
node 3   09876001e8ca79d6c28a08a586767ed2ad62dc64d43423aa76d5f85c5e2c1d26
node 4   09e9a3ac232793687b9a3a981a79dc8b281a512831f3005957a407a987dfc7e9
node 5   7dcf4dc738f5fa68a50c27da0eee4fa4b2a8487fc9c7a1727acdcbd68d12826c
node 6   96b13ee66485468f1492d74237b521735739e63c90ea3c21c236b21ea84eddd5
node 7   857839b723bd1724732d339b3db10bd1ec78885520fd7e61007bfc9b02d76bd1
node 8   8d6b90d2ccb6c46554e54b2dfcff610a8ce4165c89db8fe4b0aafd560e7af33f
node 9   6bdcf8f9e35de3fd5a01b884ef516363c5b76d4348dd0020805962b001fcb789
node 10  7bd18ec09d667bf9c15d53debe3fad1d3a1f1d8c3cbecf41861e2bc896b0bfad
```

The leaves are nodes 0, 1, 3, 4, 7, 8 and 10, and E<sub>2</sub>'s leaf is node 3. After three entries
the MMR has 4 nodes and peaks at nodes 2 and 3. After seven it has 11 nodes and peaks at nodes 6, 9
and 10.

**The consistency proof** the checkpoint carries is `[4, 11, [[node 5], [node 4, node 2]], [node 9,
node 10]]`, in hex:

```
84040b828158207dcf4dc738f5fa68a50c27da0eee4fa4b2a8487fc9c7a1727acdcbd68d12826c82582009e9a3ac232793687b9a3a981a79dc8b281a512831f3005957a407a987dfc7e958201cb5dd8605504187e9934e441ec3ea660f91e1133cd4f2244be8f68dc4ec1b8c8258206bdcf8f9e35de3fd5a01b884ef516363c5b76d4348dd0020805962b001fcb78958207bd18ec09d667bf9c15d53debe3fad1d3a1f1d8c3cbecf41861e2bc896b0bfad
```

Both old peaks, nodes 2 and 3, lead to node 6. Node 6 followed by the right-peaks, nodes 9 and 10,
is exactly the peak list of `commitment`.

**The checkpoint.** It is a COSE_Sign1 with CBOR tag 18 and an EdDSA signature (-8) under the log
key. The protected header is `{1: -8, 4: <log key>, 15: {1: "https://producer.example", 2:
"evidence-stream-1"}}`, and the unprotected header is empty. The payload claims are `kind`
`"cll-checkpoint"`, `log_size` 11, `prev_size` 4, `leaf_count` 7, `issued_at`
`"2026-10-12T00:00:00Z"`, `cadence` 3600, `commitment` = the 96 octets node 6, node 9, node 10,
`prev_commitment` = the 64 octets node 2, node 3, and `consistency_proof` = the octets above. The
checkpoint octets, in hex:

```
d2845856a30127045820c82acf66ef2bdc106017544b91873dfbdc92f0963b099d49b0f621bedf76e2af0fa201781868747470733a2f2f70726f64756365722e6578616d706c65027165766964656e63652d73747265616d2d31a05901e4a9646b696e646e636c6c2d636865636b706f696e7467636164656e6365190e10686c6f675f73697a650b696973737565645f617474323032362d31302d31325430303a30303a30305a69707265765f73697a65046a636f6d6d69746d656e74586096b13ee66485468f1492d74237b521735739e63c90ea3c21c236b21ea84eddd56bdcf8f9e35de3fd5a01b884ef516363c5b76d4348dd0020805962b001fcb7897bd18ec09d667bf9c15d53debe3fad1d3a1f1d8c3cbecf41861e2bc896b0bfad6a6c6561665f636f756e74076f707265765f636f6d6d69746d656e7458401cb5dd8605504187e9934e441ec3ea660f91e1133cd4f2244be8f68dc4ec1b8c09876001e8ca79d6c28a08a586767ed2ad62dc64d43423aa76d5f85c5e2c1d2671636f6e73697374656e63795f70726f6f6658b184040b828158207dcf4dc738f5fa68a50c27da0eee4fa4b2a8487fc9c7a1727acdcbd68d12826c82582009e9a3ac232793687b9a3a981a79dc8b281a512831f3005957a407a987dfc7e958201cb5dd8605504187e9934e441ec3ea660f91e1133cd4f2244be8f68dc4ec1b8c8258206bdcf8f9e35de3fd5a01b884ef516363c5b76d4348dd0020805962b001fcb78958207bd18ec09d667bf9c15d53debe3fad1d3a1f1d8c3cbecf41861e2bc896b0bfad58402345a83698ba3b8d66e2c8427c53187e251382374251fd2d2c1c14b78baf16b344f1408fb0a5897d62c1ff00f55c42319d8c4c759315d503e85ac3380df39f00
```

Their SHA-256, the anchor digest A<sub>C</sub>, is `da7f35d32e7da4966bbad6f841134c153c38811d7da656a5374159a29c7cd8f7`.

**The inclusion proof** is `[3, [node 4, node 2]]`, in hex:

```
820382582009e9a3ac232793687b9a3a981a79dc8b281a512831f3005957a407a987dfc7e958201cb5dd8605504187e9934e441ec3ea660f91e1133cd4f2244be8f68dc4ec1b8c
```

`included_root(3, leaf of E2, [node 4, node 2])` gives node 6, the first peak in `commitment`.

**Request C, JSON binding.** It pins the checkpoint and names the artifact's record digest:

```
{"coverage":{"expected_pin":"da7f35d32e7da4966bbad6f841134c153c38811d7da656a5374159a29c7cd8f7"},"nonce":"2026-10-12T00:00:10Z/c","profile":"evidence-interop/3","subject":{"record":"2fbdb95bdeba62f949bcb6026061fcd66c021523a39e58fc2de1cd44ff631244"}}
```

request digest `9510b0a5de26149059346f22c5994cc7df71ed57784f4c8e27456679975588d0`

**Envelope for request C.** Signing input:

```
{"anchor":{"digest":"da7f35d32e7da4966bbad6f841134c153c38811d7da656a5374159a29c7cd8f7"},"artifact_digest":"2fbdb95bdeba62f949bcb6026061fcd66c021523a39e58fc2de1cd44ff631244","issued_at":"2026-10-12T00:00:11Z","profile":"evidence-interop/3","request_digest":"9510b0a5de26149059346f22c5994cc7df71ed57784f4c8e27456679975588d0","responder":"e84fed8190a6116016bf68ef2fc1780a919e9ed2d9f88efb895a954ffd7f0117","subject":{"record":"2fbdb95bdeba62f949bcb6026061fcd66c021523a39e58fc2de1cd44ff631244"},"verification":[{"digest":"da7f35d32e7da4966bbad6f841134c153c38811d7da656a5374159a29c7cd8f7","kind":"cll-checkpoint"},{"digest":"c4a8de4a9df4d6e38f7f3edbbfa1e9e3ee556882f8d9ed58add048fa9338ecb4","kind":"cll-inclusion-proof"}]}
```

`sig` = `123a22297a41556f81426d7d89dde38432dc870fa2bcdd39b1780bd4cd5a7bffa134ffdbfdee2d884747aae46bebe5817e07115c748fa556331c0ae0916ec70e`

The complete response object for request C, in the JSON binding:

```json
{
 "anchor": {
  "digest": "da7f35d32e7da4966bbad6f841134c153c38811d7da656a5374159a29c7cd8f7"
 },
 "artifact": "eyJleGFtcGxlIjoiZXZpZGVuY2UgcmVjb3JkIiwic2VxIjoxfQ",
 "artifact_digest": "2fbdb95bdeba62f949bcb6026061fcd66c021523a39e58fc2de1cd44ff631244",
 "issued_at": "2026-10-12T00:00:11Z",
 "profile": "evidence-interop/3",
 "request_digest": "9510b0a5de26149059346f22c5994cc7df71ed57784f4c8e27456679975588d0",
 "responder": "e84fed8190a6116016bf68ef2fc1780a919e9ed2d9f88efb895a954ffd7f0117",
 "sig": "123a22297a41556f81426d7d89dde38432dc870fa2bcdd39b1780bd4cd5a7bffa134ffdbfdee2d884747aae46bebe5817e07115c748fa556331c0ae0916ec70e",
 "subject": {
  "record": "2fbdb95bdeba62f949bcb6026061fcd66c021523a39e58fc2de1cd44ff631244"
 },
 "verification": [
  {
   "digest": "da7f35d32e7da4966bbad6f841134c153c38811d7da656a5374159a29c7cd8f7",
   "kind": "cll-checkpoint"
  },
  {
   "digest": "c4a8de4a9df4d6e38f7f3edbbfa1e9e3ee556882f8d9ed58add048fa9338ecb4",
   "kind": "cll-inclusion-proof"
  }
 ],
 "verification_content": [
  "0oRYVqMBJwRYIMgqz2bvK9wQYBdUS5GHPfvckvCWOwmdSbD2Ib7fduKvD6IBeBhodHRwczovL3Byb2R1Y2VyLmV4YW1wbGUCcWV2aWRlbmNlLXN0cmVhbS0xoFkB5Klka2luZG5jbGwtY2hlY2twb2ludGdjYWRlbmNlGQ4QaGxvZ19zaXplC2lpc3N1ZWRfYXR0MjAyNi0xMC0xMlQwMDowMDowMFppcHJldl9zaXplBGpjb21taXRtZW50WGCWsT7mZIVGjxSS10I3tSFzVznmPJDqPCHCNrIeqE7d1Wvc-PnjXeP9WgG4hO9RY2PFt21DSN0AIIBZYrAB_LeJe9GOwJ1me_nBXVPevj-tHTofHYw8vs9Bhh4ryJawv61qbGVhZl9jb3VudAdvcHJldl9jb21taXRtZW50WEActd2GBVBBh-mTTkQew-pmD5HhEzzU8iRL6PaNxOwbjAmHYAHoynnWwooIpYZ2ftKtYtxk1DQjqnbV-FxeLB0mcWNvbnNpc3RlbmN5X3Byb29mWLGEBAuCgVggfc9Nxzj1-milDCfaDu5PpLKoSH_Jx6Fyes3L1o0SgmyCWCAJ6aOsIyeTaHuaOpgaedyLKBpRKDHzAFlXpAeph9_H6VggHLXdhgVQQYfpk05EHsPqZg-R4RM81PIkS-j2jcTsG4yCWCBr3Pj5413j_VoBuITvUWNjxbdtQ0jdACCAWWKwAfy3iVgge9GOwJ1me_nBXVPevj-tHTofHYw8vs9Bhh4ryJawv61YQCNFqDaYujuNZuLIQnxTGH4lE4I3QlH9LSwcFLeLrxazRPFAj7CliX1iwf8A9VxCMZ2MTHWTFdUD6FrDOA3znwA",
  "ggOCWCAJ6aOsIyeTaHuaOpgaedyLKBpRKDHzAFlXpAeph9_H6VggHLXdhgVQQYfpk05EHsPqZg-R4RM81PIkS-j2jcTsG4w"
 ]
}
```

**Verification.** The verifier holds request C's octets. Its policy accepts the responder key, and
accepts the log key for (`https://producer.example`, `evidence-stream-1`). It runs offline.

| Property | Status | How |
|---|---|---|
| `profile_version` | `PASS` | `evidence-interop/3`, as sent |
| `envelope_signature` | `PASS` | Ed25519 over the signing input above |
| `responder_trust` | `PASS` | the policy accepts the responder key |
| `issued_at_form` | `PASS` | `2026-10-12T00:00:11Z` |
| `request_binding` | `PASS` | SHA-256 of request C's octets |
| `subject_binding` | `PASS` | the same `record` digest, and no derivation |
| `artifact_digest` | `PASS` | SHA-256 of the decoded `artifact` |
| `verification_binding` | `PASS` | two items, two matching digests, in order |
| `anchor_match` | `PASS` | `anchor.digest` equals the pin A<sub>C</sub> |
| `anchor_inclusion` | `PASS` | §6.2.1 steps 1 to 14: the checkpoint digest is A<sub>C</sub>, the signature verifies under the log key, E<sub>2</sub> is the artifact digest and the record digest, the checkpoint's consistency proof reproduces the commitment, and inclusion reaches node 6 |
| `caller_invariance` | `NOT_CHECKED` | only one envelope for anchor A<sub>C</sub> is held; not required (§7.2) |
| `responder_key_current` | `NOT_CHECKED` | offline; not required (§7.2) |

Every required envelope property is `PASS`, so §8.1 row 7 applies, and the contract evaluates the
Artifact's content. The claim's `evidence[]` cites the artifact digest. Its `proofs[]` is
`[{"kind": "inclusion_proof", "digest_alg": "SHA-256", "digest": "c4a8de4a9df4d6e38f7f3edbbfa1e9e3ee556882f8d9ed58add048fa9338ecb4"}]`
(§8.3).

Changing any octet of the inclusion proof makes `verification_binding` `FAIL`. Re-signing the
envelope over the changed digest instead makes `anchor_inclusion` `FAIL` at step 13.

**Refusal with a policy digest.** Had the responder held no record by that digest, it would have
answered request C with this refusal. Its policy digest is
`SHA-256("evidence-interop/3 vectors: responder policy file")`. Signing input:

```
{"issued_at":"2026-10-12T00:00:11Z","policy_digest":"c47befcb94c243564b662056ce8e743384afb6080d5b4fc82f3f6d3cb520b7f9","reason":"no_such_subject","request_digest":"9510b0a5de26149059346f22c5994cc7df71ed57784f4c8e27456679975588d0"}
```

`sig` = `eb37136edc41afc7e0f9b1426f61bce25e6f3068221db99a01fd0c5f4c16a953c542d7bc6256a3fd5e31284b6f9a1d2c361683ec59505b967c12a198b7d80c08`

`key_id` is the responder key of §10. Without `policy_digest` the signing input would be the
three ERV A7 members, as in §10.

## 11. Parts filled by later revisions

§11.1 to §11.4 are specified, and §11.5 points to the conformance vectors. §11.1 to §11.4 were
filled before `evidence-interop/0` was published. They add objects and properties, and add rows to
the tables of §4 and §7.2. They change no existing signing input or byte rule, so they keep the
identifier (§3.1).

### 11.1 Acceptance record

An acceptance record is the signed answer of one party to an Evidence Contract version that the
other party proposed. Without an accepted record, a contract's requirements are only what the
requester expects. With one, they are also what the other party agreed to. This section defines
one record type with four states and an optional session scope, the receipt the proposer signs
for an answer, the evidence that can establish that an acceptance came before the action, and
what a verifier reports.

**Three things kept distinct.** This profile never treats any one of them as another:

1. an **acceptance**: the performing party's signed agreement to one contract version, for one
   transaction or one session (§11.1.1 to §11.1.3);
2. an **acknowledgment**: a signed record that a party received something. It records receipt
   and asserts no agreement with what was received [BA §3]. The acceptance receipt of §11.1.4 is
   one (§11.1.6);
3. **authority**: whether the party that accepted may spend for, bind or act for a principal.
   Acceptance never shows it (§11.1.6).

#### 11.1.1 Roles and states

The **proposer** is the requesting party, and is the requester whose expectations a contract's
requirements are until they are accepted. The **acceptor** is the performing party. Both roles
are those BA defines [BA §3]. BA identifies a party by an organizational identity. This profile
identifies each by a key identifier (§5.2), and the relying party's trust policy decides which
party a key belongs to [P-24].

| `state` | Signed by | Meaning |
|---|---|---|
| `proposed` | the proposer | offers contract version `contract_digest` for transaction `transaction` |
| `accepted` | the acceptor | agrees to that contract version for that transaction, answering one `proposed` record |
| `declined` | the acceptor | refuses it, answering one `proposed` record |
| `countered` | the acceptor | refuses it and names a different contract version it would accept, answering one `proposed` record |

Rules:

- The signer of a record is fixed by its `state`: the proposer for `proposed`, and the acceptor
  for the other three [P-24]. So an `accepted` record is always the acceptor's act.
- A counteroffer is a new contract version with its own digest, never an edit of the proposed
  one [P-24]. A `countered` record accepts nothing. For the counter version to be accepted, the
  proposer issues a new `proposed` record naming it, and the acceptor answers that record [P-24].
- An acceptor MUST NOT sign more than one answer to the same `proposed` record [P-24]. A verifier
  that holds two verified answers to one proposal, with different record digests, reports
  `acceptance_unique` as `FAIL` (§11.1.7).
- An acceptor MUST sign an `accepted` record before it takes the action the transaction names
  [P-24]. The record's own `issued_at` does not show that it did (§11.1.5).

#### 11.1.2 The record

| Member | Signed | Presence | Value |
|---|---|---|---|
| `profile` | yes | REQUIRED | the profile identifier, `evidence-interop/3` |
| `state` | yes | REQUIRED | exactly one of `proposed`, `accepted`, `declined`, `countered`, exact case |
| `contract_ref` | yes | REQUIRED | the contract version as `<contract_id>@<version>` [RES §1] |
| `contract_digest` | yes | REQUIRED | SHA-256 over UTF-8 of JCS of the contract version document, as for any JSON value (§5.1) [DE §2] |
| `transaction` | yes | REQUIRED | `{"scheme": <text>, "id": <text>}`: the exchange, or under `session` the session, this record is about |
| `proposer` | yes | REQUIRED | the proposer's key identifier |
| `acceptor` | yes | REQUIRED | the acceptor's key identifier |
| `proposal_digest` | yes, when present | REQUIRED in `accepted`, `declined` and `countered`; absent in `proposed` | the record digest of the `proposed` record answered |
| `counter_contract_digest` | yes, when present | REQUIRED in `countered`; absent otherwise | the digest, computed as for `contract_digest`, of the counter version |
| `session` | yes, when present | OPTIONAL | the session scope (§11.1.3) |
| `authority` | yes, when present | OPTIONAL | an array of digests, each over the as-transmitted octets (§5.1) of one principal authorization the signer cites (§11.1.6) |
| `issued_at` | yes | REQUIRED | the time the signer claims it signed the record |
| `sig` | — | REQUIRED | Ed25519 by the key the `state` names (§11.1.1) over the signing input |

Rules [P-25]:

- The **signing input** is UTF-8 of JCS over the object made of every member present except
  `sig` (§5.1).
- The **record digest** is SHA-256 over UTF-8 of JCS of the whole record, `sig` included, as for
  the absence record (§5.1). Every other object cites a record by this digest.
- `transaction.scheme` is a text string naming the kind of reference, for example a task
  identifier of an agent-to-agent protocol, a checkout or payment-authorization identifier, a
  payment resource, or a native exchange identifier. This revision registers no schemes. Two
  transaction references are equal only when both members are equal as exact strings.
- An answer MUST carry the same `contract_ref`, `contract_digest`, `transaction`, `proposer`,
  `acceptor` and `session` values as the `proposed` record its `proposal_digest` names [P-25].
- `contract_ref` is readable, and `contract_digest` is what binds. A verifier MUST check
  `contract_digest` against the contract version it evaluates, and MUST also check that
  `contract_ref` names that same version [P-25].
- The record is a JSON object, or the same map in CBOR (§4). It is not a reply to an evidence
  request, and the message types of §1 do not apply to it.

#### 11.1.3 Session scope

One accepted record MAY cover a bounded session of exchanges, so that each exchange cites the
agreement instead of negotiating again [P-26]. `transaction` then names the session, and
`session` is:

| Member | Presence | Value |
|---|---|---|
| `not_before` | REQUIRED | a time |
| `not_after` | REQUIRED | a time, not earlier than `not_before` |
| `policy` | OPTIONAL | the digest of a policy document the parties agree for the session |
| `terms` | OPTIONAL | the digest of further terms, for example a permitted spend |

The digest of `policy` or `terms` is computed by §5.1: over UTF-8 of JCS for a JSON document,
and over the octets as transmitted for any other document.

Rules [P-26]:

- The requirements of the session are the contract version's requirements. The session adds a
  time window, not requirements.
- Each exchange in a session is evaluated on its own, and gets its own finding (§11.1.8).
- An exchange is covered by a session acceptance only when its execution records cite the
  acceptance's record digest, and every time the verifier holds for the exchange lies within
  `not_before` and `not_after`, both inclusive [P-26].
- This profile does not interpret `policy` or `terms`. Neither is authority (§11.1.6).

#### 11.1.4 Acceptance receipt

The proposer MAY sign a receipt for an answer it received [P-27]. Every member is REQUIRED [P-27]:

| Member | Signed | Value |
|---|---|---|
| `profile` | yes | the profile identifier |
| `acceptance_digest` | yes | the record digest of the answer received |
| `received_at` | yes | the time the proposer received it |
| `receiver` | yes | the proposer's key identifier |
| `sig` | — | Ed25519 by `receiver` over UTF-8 of JCS of the other four members |

Its digest is SHA-256 over UTF-8 of JCS of the whole receipt, `sig` included. The receipt is an
acknowledgment: it records receipt only, and asserts no agreement with what was received
[BA §3; P-27]. Its only use under this profile is as ordering evidence (§11.1.5).

#### 11.1.5 Ordering evidence

A signature over a claimed time proves only that the signer asserted that time. An acceptance
written after the action can carry any earlier `issued_at`. So a verifier grants that an
acceptance came before the action only from evidence produced by a party other than the
acceptor [P-28].

Two points are compared:

- The **action reference point** is the earliest time the verifier holds for the action. That
  is the time the acceptor's own records claim for it, and every time at which a party other
  than the acceptor attests that the action or its record existed. An example of the second is a
  log checkpoint that covers the action's record, signed by an operator or witness other than
  the acceptor. Each of these shows only that the action had happened by then, so the earliest
  is used [P-28]. A relying party's trust policy MAY require that the action reference point
  include a time attested by a party other than the acceptor [P-28].
- The **ordering point** of one piece of ordering evidence is a time by which the accepted record
  existed. A party other than the acceptor asserts that time and signs it [P-28].

So "accepted before action" means that the acceptance existed before the earliest time the held
evidence gives for the action. §11.1.10 states what that leaves open.

| Form | Status | Ordering point |
|---|---|---|
| (i) Counterparty-signed acceptance receipt (§11.1.4) | **normative** | `received_at` |
| (ii) Transparency-service or witness receipt: a proof that the accepted record's digest is included in a log. It comes with a time that the transparency service, or a witness [EL §3], itself asserts and signs as the time it registered or observed that inclusion | **normative** | that signed time |
| Causal binding: execution records that commit to the acceptance's record digest and sit at a later position of an append-only log | **informative** | none |

Rules [P-28]:

- A form (i) receipt counts only when all of the following hold [P-28]:
  - `receipt_signature` and `receipt_signer` pass;
  - `acceptance_digest` equals the record digest of the accepted record being evaluated.
- A form (ii) object counts only when its inclusion proof verifies and the time's signer is
  neither the acceptor nor a key the acceptor controls, as the relying party's trust policy
  decides [P-28].
  - A receipt proves inclusion and nothing else [EL §3], so a receipt alone gives no ordering
    point.
  - A witness's countersignature over a checkpoint does not adopt any time the checkpoint's
    operator wrote. Only a time the witness itself signs is an ordering point [P-28].
  - This revision names no receipt mechanism for such an object, and the log material of §6.2.1 carries no time signed by a party other than the acceptor (P-13). The Receipt of §6.2.2 is over an anchor, not over an object. A verifier that does not implement
    the mechanism of a form (ii) object reports it as `NOT_CHECKED`.
- Before comparison, a time given at finer than seconds precision is reduced to the §5.2 form.
  An ordering point is rounded up and an action time is rounded down [P-28].
- An ordering point establishes the order only when it is strictly earlier than the action
  reference point, with no clock-skew allowance [P-28].
- Causal binding shows that the execution records were written after the acceptance existed. It
  does not show that the action was taken after, and the acceptor can write both the acceptance
  and those records. A verifier MAY report it in `detail`, and MUST NOT report
  `acceptance_ordering` as `PASS` on the strength of it [P-28].
- No other object is ordering evidence in this revision. A counterparty-signed object that cites
  the acceptance's digest for another purpose, such as a request for the action, never counts.
  Only the §11.1.4 receipt does [P-28].

**`acceptance_ordering` status.** The first rule that applies decides [P-28]:

1. `NOT_PRESENT`: the verifier holds no time for the action.
2. `FAIL`: the record's own `issued_at` is later than some time the verifier holds for the
   action, including the acceptor's own claim. The acceptor's own record then states that it
   accepted after the action. An `issued_at` equal to that time, after the reduction to the §5.2
   form above, does not order the two, and the rules below decide. Times are compared as written:
   a producer that coarsens the times it commits (for example to the minute) coarsens `issued_at`
   and `received_at` the same way, so that its own records compare as it holds them. This test is
   applied even when the trust policy requires a time from another party.
3. `NOT_PRESENT`: the trust policy requires a time for the action from a party other than the
   acceptor, and none is held.
4. `PASS`: at least one form (i) or form (ii) object counts, and its ordering point is earlier
   than the action reference point.
5. `INCONCLUSIVE`: at least one form (i) or form (ii) object counts, and none of their ordering
   points is earlier than the action reference point; or the trust policy could not resolve a
   form (i) or form (ii) signer. A receipt received after the action does not show that the
   acceptance was made after it.
6. `NOT_CHECKED`: the only ordering evidence held is form (ii) objects whose mechanism the
   verifier does not implement.
7. `NOT_PRESENT`: no form (i) or form (ii) object counts. Objects that fail the conditions above
   count as not held.

#### 11.1.6 An acknowledgment is a receipt; acceptance is not authority

- An acknowledgment records receipt only [BA §3]. So does an `acknowledges` link [EL §5] and an
  acceptance receipt (§11.1.4). A verifier MUST NOT treat any of them as an acceptance, and MUST
  NOT reach any finding other than `not_accepted` (§11.1.8) from them alone [P-29]. A BA action
  attestation records how a request was handled [BA §3]. It is not an acceptance either.
- An accepted record shows that the acceptor agreed to produce the evidence the contract version
  names. It does not show that the acceptor may spend for, bind, or act for any principal [P-29].
- A record **asserts authority** when it carries `authority`. A presentation asserts authority
  when it states that the acceptor may spend for, bind or act for a principal [P-29].
- A cited authorization supports the assertion only when two things hold [P-29]:
  - it passes `native_check` (§7.2) over its as-transmitted octets [P-11];
  - read by its own format, it names the acceptor's key, or a party the trust policy maps that
    key to, and covers the transaction.

  This profile does not define how a foreign format names a party or a scope. `method` names the
  reading used.
- Where no cited authorization supports it, the verifier MUST label the authority asserted, by
  the record or by a presentation of it, with the token `agent_origin_assertion` [P-29]. The
  verifier puts the token in the `detail` of the record's `acceptance_binding` report, and a
  presentation shows it next to the assertion.
- `policy`, `terms` and every other member of a record are agreement, never authority [P-29].

#### 11.1.7 Verification properties

These properties join the catalogue of §7.2 and use the vocabulary of §7.1 [P-30]. "Trust as of
evaluation" means the relying party's trust policy at the evaluation time. A policy MAY still
accept a key retired since, for a record whose `acceptance_ordering` passed with an ordering point
before the retirement [P-30]. "Accepts a key as the proposer" means three things. The policy
trusts the key, maps it to a party, and that party is not the one it maps the `acceptor` key to
[P-30]. "As the acceptor" is the same with the roles exchanged.

| Property | Applies to | Check | Decides the finding (§11.1.8) |
|---|---|---|---|
| `acceptance_form` | acceptance record | `profile` is `evidence-interop/3`; `state` is one of the four tokens in exact case; members are present or absent as §11.1.2 requires for that state; every time has the §5.2 form; under `session`, `not_after` is not earlier than `not_before` | yes |
| `acceptance_signature` | acceptance record | `sig` verifies over the §11.1.2 signing input under the key the `state` names | yes |
| `acceptance_signer_trust` | acceptance record | trust as of evaluation accepts the signing key as the proposer (for `proposed`) or as the acceptor (otherwise) | yes |
| `acceptance_binding` | acceptance record | `contract_digest` equals the digest of the contract version evaluated, and `contract_ref` names that version | yes |
| `proposal_binding` | answer and its `proposed` record | `proposal_digest` names a held `proposed` record; that record's `acceptance_signature` passes and trust as of evaluation accepts its signer as the proposer; the §11.1.2 equality rule holds. `NOT_PRESENT` when that record is not held | yes |
| `acceptance_unique` | two or more answers | among answers with the same `proposal_digest` and `acceptor`, each with `acceptance_signature` and `acceptance_signer_trust` passed: one record digest. `NOT_CHECKED` with fewer than two | a `FAIL` is adverse |
| `execution_cites_acceptance` | the execution records a requirement depends on | each is attributed to the `acceptor` key by its own signature, or by the trust policy; each commits to the accepted record's digest, by the citation its own format provides, for example a `cites` link [EL §5]; without `session` it names the record's `transaction`, and under `session` it lies within the window (§11.1.3). `method` names the citation. `NOT_PRESENT` when no execution record is held | yes |
| `acceptance_ordering` | accepted record | §11.1.5 | yes |
| `receipt_signature` | acceptance receipt | `sig` verifies under `receiver` over the §11.1.4 signing input | for form (i) |
| `receipt_signer` | acceptance receipt | `receiver` equals the record's `proposer` and differs from its `acceptor`, and trust as of evaluation accepts it as the proposer | for form (i) |

When a record or receipt names a `profile` the verifier does not implement, every property of that
object is `NOT_CHECKED`. This applies the envelope rule of §3.3 step 5 to these objects [P-30].

#### 11.1.8 Acceptance findings

A verifier reports one acceptance finding per contract version and transaction. Under `session`,
it reports one per exchange (§11.1.3). The candidates are the held `accepted` records whose
`contract_digest` is that version's digest, and whose `proposer` and `acceptor` are the
requester's and the performing party's keys for the transaction or exchange evaluated [P-30]:

- A transaction's candidates carry no `session`, and their `transaction` equals it.
- An exchange's candidates carry `session`, their `transaction` equals the session the exchange
  belongs to, and their window covers the exchange.

The verifier evaluates each candidate by the table below, where the first row that applies
decides [P-30]:

- If any candidate is `not_accepted` because `acceptance_unique` is `FAIL`, the finding is
  `not_accepted`. An acceptor that equivocates on one proposal is not credited with another.
- Otherwise, if any candidate is `accepted_after_action`, the finding is `accepted_after_action`.
- Otherwise the verifier reports the strongest result, in the order `accepted_before_action`,
  `accepted_execution_cites`, `accepted_not_cited`, `not_accepted`.

The property reports of every candidate are reported with the finding. A `declined` or
`countered` answer to a different proposal does not change the result for a candidate.

| Finding | When |
|---|---|
| `not_accepted` | there is no candidate; or `acceptance_form`, `acceptance_signature`, `acceptance_signer_trust`, `acceptance_binding` or `proposal_binding` is not `PASS`; or `acceptance_unique` is `FAIL` |
| `accepted_after_action` | `acceptance_ordering` is `FAIL` |
| `accepted_not_cited` | `execution_cites_acceptance` is not `PASS` |
| `accepted_before_action` | `acceptance_ordering` is `PASS` |
| `accepted_execution_cites` | otherwise: the acceptance exists and execution cites it, and the order is not established |

How a finding is used [P-30]:

- With `not_accepted`, the contract's requirements are the requester's own expectations. A
  verifier, and any presentation of its result, MUST present them as such, and MUST NOT present
  any of them as a commitment of the other party [P-30].
- With any other finding, the requirements MAY be presented as a commitment of the party the
  `acceptor` key belongs to, with the finding stated. A verifier or presentation MUST NOT state or
  imply that the acceptance came before the action unless the finding is `accepted_before_action`
  [P-30]. Even then, a presentation MUST say that the acceptance came before the earliest
  evidenced time of the action (§11.1.5), not before the action without qualification [P-30].
- A finding changes no requirement's status, sufficiency or verdict (§8). It says whom a
  requirement binds, not whether evidence meets it.
- Where the finding is not `not_accepted`, each claim's `contract_ref` MUST equal the accepted
  record's `contract_ref` [RES §1; P-30]. `acceptance_binding` makes this the same version §8.3
  names. The claim's `evidence[]` MUST list the accepted record's digest and the digest of each
  form (i) receipt relied on [RES §5; P-30]. A form (ii) receipt relied on is listed in
  `proofs[]` as kind `receipt` [RES §5; P-30]. Like every other mechanism, that receipt is outside
  v3 (P-13).

#### 11.1.9 The backdated acceptance, as a vector

§11.5 holds the vectors (`acceptance-*`), with their key seeds, contract bytes and execution-record format
fixed there. The case is fully expressible with the objects above. Its pinned inputs:

- trust roots: proposer key `P` and acceptor key `Q`, both trusted and mapped to two different
  parties, except in variant F; the trust policy does not require a time for the action from a
  party other than the acceptor;
- the contract version document and its digest `c`, under `contract_ref` `C@1`;
- one transaction reference `T`, and evaluation time `2026-10-12T01:00:00Z`;
- a `proposed` record by `P`, `issued_at` `2026-10-12T00:00:00Z`;
- one execution record signed by `Q`, naming `T`, claiming the action at `2026-10-12T00:10:00Z`,
  and citing the accepted record's digest, with no party other than `Q` attesting the action. The
  action reference point is therefore `2026-10-12T00:10:00Z`;
- an `accepted` record by `Q`, answering the proposal, written after the action but carrying
  `issued_at` `2026-10-12T00:05:00Z`. Variants A to C and E to G use these exact record bytes.
  Variant D replaces it: the 00:05 record is not held, and the execution record cites D's record.

| Variant | Ordering evidence held | `acceptance_ordering` | Finding |
|---|---|---|---|
| A. Backdated, no ordering evidence | none | `NOT_PRESENT` | `accepted_execution_cites` |
| B. Backdated, receipt signed by the acceptor | a receipt with `receiver` `Q` and `received_at` `2026-10-12T00:06:00Z` (`receipt_signature` `PASS`, `receipt_signer` `FAIL`) | `NOT_PRESENT` | `accepted_execution_cites` |
| C. Backdated, honest late receipt | a receipt by `P` with `received_at` `2026-10-12T00:20:00Z` (both receipt properties `PASS`) | `INCONCLUSIVE` | `accepted_execution_cites` |
| D. Self-admitted late acceptance | none; a different accepted record, whose `issued_at` is `2026-10-12T00:20:00Z` | `FAIL` | `accepted_after_action` |
| E. Control: the same record bytes, with the order shown | a receipt by `P` with `received_at` `2026-10-12T00:06:00Z` (both receipt properties `PASS`) | `PASS` | `accepted_before_action` |
| F. Backdated, receipt by a second key of the acceptor | a receipt with `receiver` `P` and `received_at` `2026-10-12T00:06:00Z`, where the trust policy maps `P` to the same party as `Q` (`receipt_signature` `PASS`, `receipt_signer` `FAIL`) | `NOT_PRESENT` | `not_accepted` |
| G. Limit: the action's time misstated late | as E, but the action truly took place at `2026-10-12T00:01:00Z` while the execution record claims `00:10:00Z` and no other party attests it | `PASS` | `accepted_before_action` |

In variant F the trust policy maps `P` to the same party as `Q`. Neither key is then accepted in
its role (§11.1.7), so `acceptance_signer_trust`, `proposal_binding` and `receipt_signer` are
`FAIL`, and the finding is `not_accepted`. In every other variant, `acceptance_form`,
`acceptance_signature`, `acceptance_signer_trust`, `acceptance_binding`, `proposal_binding` and
`execution_cites_acceptance` are `PASS`, and `acceptance_unique` is `NOT_CHECKED`.

Variant E differs from A only in the receipt. It shows what the ordering evidence adds: the bytes
of the accepted record cannot tell a backdated acceptance from an honest one. Variant G has the
same inputs as E, so it gets the same result. It records the limit of §11.1.10: the true action
time is not among the inputs. A policy requiring a time for the action from a party other than
the acceptor turns G into `NOT_PRESENT`. No variant except E and G may yield
`accepted_before_action`.

#### 11.1.10 Limits

- The order is shown only against the times the held evidence gives for the action. Each of those
  times is one by which the action had happened. None of them shows that it had not happened
  earlier. An action that took place before every time the evidence gives for it defeats the
  comparison. That happens when the acceptor's own record of the action carries a false later time,
  or when a third party logs or sees the action only late, and no party saw it earlier
  (variant G). No form of ordering evidence rules this out. A relying
  party that needs more requires evidence of the action from a party that observed it (§11.1.5).
- A trust policy that does not know a second key of the acceptor cannot tell it from the
  counterparty's. Form (i) is only as strong as the policy's mapping of keys to parties.
- A form (i) receipt is the counterparty's word. When proposer and acceptor act together, it
  shows a third party nothing. Form (ii) is then the only form independent of both, and the
  relying party's trust policy decides which signers count.
- A party able to sign freely can sign several answers in advance and show only the convenient
  one. Every answer must name a proposal signed by the proposer (`proposal_binding`), and the
  one-answer rule (§11.1.1) applies. Together they make two shown answers to one proposal
  detectable through `acceptance_unique`. A form (i) receipt also fixes which answer the proposer
  received.

### 11.2 Lifecycle links

A signed record is never edited. A correction or a challenge is a new signed statement that names
the earlier record by digest. This section defines that statement, says who may issue each kind,
and says what a verifier shows: the claim as it was first made and the latest state the held
statements support, side by side.

**Not EL's lifecycle record.** EL uses "lifecycle record" for a record that changes a payload's
`retention_state` [EL §6]. The statement here is a different object. It never changes retention.

#### 11.2.1 The five links and Evidence Layer -00

EL's link types are a closed vocabulary. A deployment that needs a relationship EL does not name
registers a new token, and never overloads an existing one [EL §5, §13.2]. EL -00 registers
`cites`, `adjudicates`, `supersedes`, `acknowledges`, `rebuts` and `closes`. This profile uses five
lifecycle tokens [P-32]:

| Token | In EL -00 | Meaning under this profile |
|---|---|---|
| `supersedes` | registered [EL §5] | as EL defines it: the statement replaces the target's content for current use, without mutating the target [EL §5, §6] |
| `amends` | not registered | the statement changes part of the target's content for current use. The rest of the target's content stands |
| `rebuts` | registered [EL §5] | as EL defines it: the statement disputes the target's claim [EL §5]. Contradiction is carried as `rebuts` |
| `disputes` | not registered | the statement submits the target's claim, for decision, to the resolving process that its `process` names. A `resolves` statement closes it |
| `resolves` | not registered | the statement is that resolving process's decision on one `disputes` statement |

- **Contradiction is `rebuts`.** This profile has no `contradicts` token. A statement that
  contradicts its target carries `rebuts`, with EL's meaning unchanged [P-32].
- **`disputes` is not `rebuts`.** `rebuts` contests a claim and asks nothing of anyone. Nothing
  resolves it in this revision, and EL -00 does not define its withdrawal [EL §10]. `disputes`
  names a resolving process and is closed only by that process's `resolves` statement. That
  submission is the relationship `rebuts` does not name, so the profile carries it as a new token
  rather than overloading `rebuts` [EL §5]. A statement that both contests and submits is two
  statements.
- **Three tokens wait for EL -01.** `amends`, `disputes` and `resolves` are this profile's own
  tokens. Registration is proposed for `draft-mih-agent-evidence-layer` -01, under EL's
  Specification Required policy [EL §13]. Until they are registered, they are not EL link types
  [EL §5]. An EL store therefore MUST NOT put them in a record's `links` header, and carries the
  lifecycle statement as a record payload instead [P-32].
- **A Close.** EL reads a Close's status from `rebuts` and `acknowledges` links only [EL §10]. A
  `disputes` statement therefore never makes a Close CONTESTED. A counterparty that contests a
  Close issues `rebuts`. This section does not change EL §10.
- `cites`, `adjudicates`, `acknowledges` and `closes` are not lifecycle links. A lifecycle
  statement uses `cites` only through `basis` (§11.2.2). An EL adjudication record is one kind of
  evidence a resolving process can cite there.

#### 11.2.2 The lifecycle statement

| Member | Signed | Presence | Value |
|---|---|---|---|
| `profile` | yes | REQUIRED | the profile identifier, `evidence-interop/3` |
| `issuer` | yes | REQUIRED | the key identifier (§5.2) of the key that signs the statement |
| `link` | yes | REQUIRED | `{"type": <token>, "target": <digest>}`, the shape of an EL link [EL §5]: `type` is exactly one token of §11.2.1, in exact case; `target` is the digest of the target record (§11.2.3) |
| `basis` | yes, when present | OPTIONAL | an array of digests, each of a record the statement depends on, in the sense of EL `cites` [EL §5] |
| `scope` | yes, when present | OPTIONAL; absent in `supersedes` | an array of text strings, each naming a part of the target in the target format's own addressing. Absent means the whole target |
| `content` | yes, when present | REQUIRED in `amends` and `supersedes`; OPTIONAL otherwise | the digest (§5.1) of the content the statement asserts: the replacement for `supersedes`, the changed parts for `amends`, the counter-claim, grounds or decision for the others |
| `process` | yes, when present | REQUIRED in `disputes` and `resolves`; absent otherwise | `{"scheme": <text>, "id": <text>}`, naming a resolving process and the case in it, for example a merchant's refund case, a payment network's dispute case or an adjudicator's docket entry. Compared as exact strings, as for `transaction` (§11.1.2) |
| `outcome` | yes, when present | REQUIRED in `resolves`; absent otherwise | `upheld`: the challenge succeeds, and the target's claim is not supported in the disputed scope; `dismissed`: the target's claim stands |
| `issued_at` | yes | REQUIRED | the time the issuer claims it signed the statement |
| `sig` | — | REQUIRED | Ed25519 by `issuer` over the signing input |

Rules [P-32]:

- The **signing input** is UTF-8 of JCS over the object made of every member present except
  `sig` (§5.1). The **statement digest** is SHA-256 over UTF-8 of JCS of the whole statement,
  `sig` included, as for the acceptance record (§11.1.2).
- A statement carries exactly one lifecycle link, and no member other than those above. Another
  relationship is another statement.
- `issued_at` is the issuer's claim. It never orders statements. The order of corrections is
  given by which record each one targets (§11.2.6) [P-32].
- This profile does not interpret `scope`, `content` or `basis`. A verifier shows them. How an
  amendment applies to the target's content is the target format's matter.
- The statement is a JSON object, or the same map in CBOR (§4). It is not a reply to an evidence
  request, and the message types of §1 do not apply to it.

**Links in an EL record header.** A `supersedes` or `rebuts` link in the `links` header of an EL
record [EL §4] is evaluated under this profile as a lifecycle statement with that `link`, issued
by the record's issuer (§11.2.3) [P-32]. Its `lifecycle_signature` is the check of the record's
own producer signature, and `method` names that method. Its `lifecycle_form` checks only the
link. Its statement digest is the digest of the EL record. Each header link of a record is
evaluated on its own. A record whose header link and payload statement carry the same `link`
counts once [P-32]. So a header `supersedes` from a non-issuer gets `lifecycle_not_issuer`, exactly as a
statement does [P-32]. EL -00 itself states no issuer rule for `supersedes`, so a reader of EL
alone can show a different current state. P-32 proposes the rule for EL -01.

#### 11.2.3 The issuer of a record

The **issuer** of a record is the key whose signature makes the record that party's own statement.
It is fixed by the record's kind [P-33]:

| Record | Issuer |
|---|---|
| lifecycle statement | `issuer` |
| acceptance record | `proposer` for `state` `proposed`; `acceptor` otherwise (§11.1.1) |
| acceptance receipt | `receiver` (§11.1.4) |
| envelope | `responder` (§6.2) |
| refusal | `key_id` (§6.3) |
| absence record | `key_id`, when signed (§6.4) |
| any other record, including an EL record | the key its own format names as the producer's signature, verified by that format's method, which `method` names (§7.1). EL leaves this to the profile [EL §10], and this is the profile's reading |

- The issuer is established only when that signature verifies. An `issuer` or `key_id` member
  whose signature does not verify establishes nothing [P-33].
- A countersignature, a witness's signature and a Receipt never make a key the issuer of a
  record [EL §3; P-33]. They attest to a record. They do not make it the signer's statement.
- A record with no producer signature that verifies has no issuer. Under this profile no
  statement can amend or supersede it. It can still be disputed or rebutted [P-33]. An EL record,
  a Close included, therefore needs a producer signature before this profile counts a correction
  of it.

**Key rotation.** A statement is the issuer's own when it is signed by the same key as the
target. It is also the issuer's own when the relying party's trust policy, as of evaluation (the
evaluation time of §11.1.7), states that the signing key succeeds the target's key. That means the
target's key was replaced by it for the same party, directly or through a sequence of such
replacements [P-33]. Succession runs one way. A key never succeeds a key that replaced it, so a
retired key cannot correct its successor's statements. This revision defines no format for a
succession statement. A trust policy that knows of none has no successor keys.

A key that the trust policy merely maps to the same party is not a successor [P-33]. A party
can hold several keys for different agents or roles. Treating every key of a party as the issuer
would let one of them correct what another signed. Whether the party may do that is a question
of authority, and this profile never infers authority from a key (§11.1.6).

#### 11.2.4 Issuer rules

| Token | Who may issue it | What it must carry | Effect on the displayed state (§11.2.6) | When violated: property and finding (§11.2.5) |
|---|---|---|---|---|
| `supersedes` | only the issuer of the target, or its successor key (§11.2.3) | `link`, `content`; no `scope` | the target's content is replaced for current use; the target stays in the history | `lifecycle_issuer` `FAIL`; `lifecycle_not_issuer`; no effect. An excluded target kind: `lifecycle_target` `FAIL`; `lifecycle_not_effective` |
| `amends` | only the issuer of the target, or its successor key (§11.2.3) | `link`, `content`; `scope` RECOMMENDED | the changed parts apply on top of the target for current use; the target stays in the history | as for `supersedes` |
| `rebuts` | anyone | `link` | none on the content; shown as a rebuttal of the target | there is no issuer rule to violate. A statement failing form, signature or target gets `lifecycle_not_effective` and is not shown as a rebuttal |
| `disputes` | anyone | `link`, `process` | none on the content; shown as a dispute of the target, `open` until resolved | as for `rebuts` |
| `resolves` | the resolving process: a key the trust policy, as of evaluation, accepts as the resolver for the case `process` names | `link` naming one `disputes` statement, the same `process` as that statement, `outcome` | sets the status of that dispute (§11.2.6); none on the content | `lifecycle_target` `FAIL` (not an effective `disputes` statement, or a different `process`) or `lifecycle_signer_trust` not `PASS` (not the resolver); `lifecycle_not_effective`; the dispute stays `open` |

Rules [P-33, P-34]:

- Only the issuer of a record, or its successor key, may amend or supersede it [P-33]. A
  `supersedes` or `amends` statement issued by any other key is invalid. A verifier MUST report it
  with `lifecycle_issuer` `FAIL` and the finding `lifecycle_not_issuer`, and MUST NOT let it change
  the displayed content [P-33].
- An invalid statement keeps its token, because EL forbids overloading one [EL §5]. A verifier
  MUST NOT read a non-issuer `supersedes` as a `disputes` or a `rebuts`, or read any statement as a
  token other than its own [P-33]. A party that wants to challenge another's record issues
  `disputes` or `rebuts`.
- `amends` and `supersedes` MUST NOT target an acceptance record, an acceptance receipt, an
  envelope, a refusal or an absence record [P-33]. Those are evaluated as held, by §6 to §8 and
  §11.1, and an agreement changes only through §11.1 (a new proposal). Such a statement gets
  `lifecycle_target` `FAIL`. Those records can still be disputed or rebutted.
- Anyone may dispute or rebut any record. Neither ever changes the target's content [P-34].
- **Resolving process.** A `resolves` statement is that process's own statement, signed by the key
  the trust policy accepts for it [P-34].
  - Its `process` is the citation of the resolving process that this profile requires. It names
    the process and the case. It MUST equal the `process` of the `disputes` statement it targets,
    so that only the forum the disputant named can close the dispute [P-34].
  - It MUST target exactly one `disputes` statement whose finding is `lifecycle_effective`, and
    MUST state the `outcome` [P-34].
  - Its `basis` SHOULD cite the record of the decision [P-34], for example an EL adjudication
    record [EL §4.1, §5].
- The trust policy decides which keys may resolve which processes. It MAY accept a party to the
  dispute, for example a merchant resolving a dispute through its own refund process [P-34].
  - A presentation MUST name the resolver [P-34].
  - When the trust policy maps the resolver's key to the same party as the target's issuer, or as
    the disputant, the verifier MUST say so in the `detail` of `lifecycle_signer_trust`, and a
    presentation MUST show it [P-34].
- A resolution never changes the target's content. An `upheld` outcome is shown beside the
  claim. Only the target's issuer can replace the content, by `amends` or `supersedes` [P-34].
- A statement that amends or supersedes a `disputes`, `rebuts` or `resolves` statement does not
  change a dispute's status, or whether a rebuttal is shown [P-34].

#### 11.2.5 Verification properties and findings

These properties join the catalogue of §7.2 and use the vocabulary of §7.1 [P-35]. "Trust as of
evaluation" is as in §11.1.7. A trust policy MAY still accept a key it has since retired for
statements it holds evidence were signed before the retirement [P-35]. `issued_at` is not such
evidence (§11.2.2). This revision defines none for lifecycle statements.

| Property | Applies to | Check | Decides the finding |
|---|---|---|---|
| `lifecycle_form` | lifecycle statement | `profile` is `evidence-interop/3`; `issuer` has the key-identifier form; `link.type` is one token of §11.2.1 in exact case; `link.target`, each `basis` entry and `content` are digests (§5.2); `scope` is an array of text strings; `process` has exactly `scheme` and `id`, both text strings; `outcome` is `upheld` or `dismissed`; members are present or absent as §11.2.2 requires for the token, and no other member is present; `issued_at` has the §5.2 form | yes |
| `lifecycle_signature` | lifecycle statement | `sig` verifies under `issuer` over the §11.2.2 signing input | yes |
| `lifecycle_target` | lifecycle statement | a record whose digest is `link.target` is held. For `amends` and `supersedes`, it is none of the kinds §11.2.4 excludes. For `resolves`, it is a `disputes` statement whose finding is `lifecycle_effective` and whose `process` equals this statement's. `NOT_PRESENT` when no record with that digest is held; `FAIL` when the record held does not meet these conditions | yes |
| `lifecycle_issuer` | `amends` and `supersedes` statements | the target's issuer is established (§11.2.3), and `issuer` is that key or its successor. `FAIL` when the target has no issuer, or when `issuer` is not that key and the trust policy does not state that it succeeds that key, including when the policy does not know `issuer`. `INCONCLUSIVE` only when the policy records a succession that it cannot evaluate | yes |
| `lifecycle_signer_trust` | lifecycle statement | trust as of evaluation accepts `issuer`; for `resolves`, as the resolver for `process` | for `amends`, `supersedes` and `resolves`; reported, not deciding, for `disputes` and `rebuts` |
| `lifecycle_unique` | `amends` and `supersedes` statements | computed per statement. A statement **qualifies** when its `lifecycle_form`, `lifecycle_signature`, `lifecycle_target`, `lifecycle_issuer` and `lifecycle_signer_trust` all pass. `FAIL` when it qualifies and another qualifying statement with a different statement digest has the same `link.target`; `PASS` when it qualifies and at least one other held `amends` or `supersedes` statement has the same `link.target` but none of them qualifies; `NOT_CHECKED` when it does not qualify, or when no other `amends` or `supersedes` statement with that `link.target` is held | a `FAIL` gives `lifecycle_forked` |

Properties that do not apply to a statement's token are not reported for it, as for the
envelope and refusal properties of §7.2. When `lifecycle_signature` is not `PASS`, the
statement's issuer is not established. `lifecycle_issuer`, `lifecycle_signer_trust` and
`lifecycle_unique` are then `NOT_CHECKED` for it. A verifier MUST NOT report `lifecycle_issuer` as
`PASS` from the `issuer` member alone [P-35]. When a statement names a `profile` the verifier does
not implement, every property of it is `NOT_CHECKED`, as for the acceptance record (§11.1.7)
[P-35].

A verifier reports one **lifecycle finding** per statement. The first row that applies decides
[P-35]:

| Finding | When |
|---|---|
| `lifecycle_not_effective` | `lifecycle_form`, `lifecycle_signature` or `lifecycle_target` is not `PASS` |
| `lifecycle_not_issuer` | the token is `amends` or `supersedes`, and `lifecycle_issuer` is `FAIL` |
| `lifecycle_not_effective` | the token is `amends` or `supersedes`, and `lifecycle_issuer` is not `PASS`; or the token is `amends`, `supersedes` or `resolves`, and `lifecycle_signer_trust` is not `PASS` |
| `lifecycle_forked` | `lifecycle_unique` is `FAIL` |
| `lifecycle_effective` | otherwise: the statement has the effect §11.2.4 gives its token |

`lifecycle_not_issuer` is decided before signer trust, so a non-issuer's statement gets it whether
or not the trust policy knows the non-issuer's key [P-35].

#### 11.2.6 What a verifier shows

For a record `R0` that is not itself an `amends` or `supersedes` statement, the verifier builds
its **chain** [P-36]:

- `R0` is the first element.
- The next element is the `amends` or `supersedes` statement targeting the current last element
  whose finding is `lifecycle_effective`. Each element of the chain therefore has the issuer of
  `R0`, or a successor of it.
- The chain ends when no such statement is held.
- When the statements targeting the last element include `lifecycle_forked` ones, the chain is
  **forked** there. Each `lifecycle_forked` statement starts a **branch**. The branch is that
  statement, followed by the elements built from it by the same rule.

An issuer that wants to correct a correction targets the latest element. Two corrections of the
same element are a fork, never a sequence.

The **latest supported state** of an unforked chain is its last element, with the `content`
digests of the chain's `amends` and `supersedes` statements in chain order. It is supported by the
issuer's own statements, and by nothing else. A forked chain has no latest supported state [P-36]. How those contents apply to the target is the target
format's matter (§11.2.2).

A verifier, and any presentation of its result, MUST show all of the following [P-36]:

1. **The historical claim:** `R0` as committed, with its digest. It is shown even when later
   statements replace its content.
2. **The latest supported state**, with the digest of the chain's last element. When the chain is
   forked, there is none. The verifier MUST then report the chain as forked at the digest of its
   last element, MUST show each branch labelled as forked, and MUST NOT choose a branch or show
   any element as current [P-36]. When the chain is only `R0` and is not forked, the latest
   supported state is the historical claim, and the presentation says that nothing corrects it.
3. **Challenges:** every `disputes` and `rebuts` statement whose finding is `lifecycle_effective`
   and whose target is an element of the chain or of a branch. Each is shown on the element it
   names, with its issuer, `lifecycle_signer_trust` status, `scope` and `content` digest. Wherever
   the latest supported state is shown, the presentation MUST also say which earlier elements
   carry a challenge [P-36]. A dispute is also shown with its status:
   - `open`: no `resolves` statement targeting it has the finding `lifecycle_effective`;
   - `upheld` or `dismissed`: every effective `resolves` statement targeting it gives that
     outcome;
   - `conflicting`: two effective `resolves` statements targeting it give different outcomes.
     The verifier shows both.

Rules [P-36]:

- A verifier MUST NOT show the latest supported state in place of the historical claim without
  saying so [P-36]. It MUST NOT show the historical claim as current once the chain has a second
  element or is forked [P-36].
- A statement whose finding is `lifecycle_not_effective` or `lifecycle_not_issuer` MUST NOT
  change anything above [P-36]. A verifier reports it with its finding. A presentation that shows
  it MUST show the finding with it, and MUST NOT show it as a correction or a challenge [P-36].
  A `lifecycle_forked` statement is shown only as a branch, as item 2 says.
- The chain is built from links alone. Neither `issued_at` nor the order in which statements were
  received changes it [P-36].
- Lifecycle statements change no status, sufficiency or verdict of §8, and no acceptance finding
  of §11.1.8 [P-36]. Whether a contract evaluates the historical claim or the latest supported
  state, and what an open or upheld dispute does to a requirement's status, is left to the
  Evidence Contract prose (§11.3) [P-36].

#### 11.2.7 The non-issuer supersession, as a vector

§11.5 holds the vectors (`lifecycle-*`), with their key seeds, record bytes and content documents fixed
there. The case can be fully expressed with the objects above. Its pinned inputs are:

- trust roots: keys `I`, `N` and `I2`, each trusted. `I` and `N` are mapped to two different
  parties. `I2` is mapped to the same party as `I`. The trust policy states no key succession,
  except in variant G;
- evaluation time `2026-10-12T02:00:00Z`;
- a target record `R0`, a JSON record signed by `I` with the producer signature of the format
  §11.5 fixes, issued `2026-10-12T00:00:00Z`. Its issuer is `I` (§11.2.3), and it is none of the
  kinds §11.2.4 excludes;
- two content documents, with digests `x` and `y`, and a process reference `p`.

Variants A to I each hold `R0` and the statements listed. Every statement listed targets `R0`,
and each is issued `2026-10-12T00:30:00Z` unless the row says otherwise.

| Variant | Statements held | Properties of the statement under test | Finding | Latest supported state |
|---|---|---|---|---|
| A. Non-issuer supersedes | `S_N`: `supersedes` by `N`, `content` `x` | `lifecycle_form`, `lifecycle_signature`, `lifecycle_target`, `lifecycle_signer_trust` `PASS`; `lifecycle_issuer` `FAIL`; `lifecycle_unique` `NOT_CHECKED` | `lifecycle_not_issuer` | `R0`, nothing corrects it |
| B. Control: issuer supersedes | `S_I`: as `S_N`, but by `I` | all `PASS` except `lifecycle_unique` `NOT_CHECKED` | `lifecycle_effective` | `S_I`, content `x` |
| C. Non-issuer writes the issuer's key | as `S_N`, with `issuer` `I`, but signed by `N` | `lifecycle_form`, `lifecycle_target` `PASS`; `lifecycle_signature` `FAIL`; `lifecycle_issuer`, `lifecycle_signer_trust`, `lifecycle_unique` `NOT_CHECKED` | `lifecycle_not_effective` | `R0`, nothing corrects it |
| D. Both | `S_N` and `S_I` | `S_N` as A; `S_I` all `PASS`, including `lifecycle_unique`, since `S_N` does not qualify | `S_N` `lifecycle_not_issuer`; `S_I` `lifecycle_effective` | `S_I`, content `x`, in either order of receipt |
| E. Non-issuer amends | as `S_N`, with `link.type` `amends` | as A | `lifecycle_not_issuer` | `R0`, nothing corrects it |
| F. Second key of the issuer's party | as `S_N`, but by `I2` | as A | `lifecycle_not_issuer` | `R0`, nothing corrects it |
| G. Rotated key | as F, and the trust policy states that `I2` succeeds `I` | as B | `lifecycle_effective` | the statement by `I2`, content `x` |
| H. Non-issuer disputes | a `disputes` statement by `N`, `process` `p`, no `content` | `lifecycle_form`, `lifecycle_signature`, `lifecycle_target`, `lifecycle_signer_trust` `PASS`; `lifecycle_issuer` and `lifecycle_unique` do not apply | `lifecycle_effective` | `R0`, nothing corrects it; one `open` dispute by `N` |
| I. Fork | `S_I`, and `S_I'`: `supersedes` by `I`, `content` `y`, issued `2026-10-12T00:40:00Z` | each: all `PASS` except `lifecycle_unique` `FAIL` | each `lifecycle_forked` | none: forked at `R0`, both branches shown, neither chosen |

In every variant the historical claim shown is `R0`. Variant A differs from B only in the signing
key. It shows that the bytes of a superseding statement cannot make it a correction: the issuer
of the target decides. Variant C shows that writing the issuer's key into `issuer` does not help
either. Variant F records that a second key of the same party is not the issuer, and G records
the one way such a key becomes it. No variant in which `N` signs a `supersedes` or `amends`
statement may change the latest supported state.

#### 11.2.8 Limits

- Succession is only as good as the trust policy. A policy that wrongly records a key as a
  successor lets that key correct the issuer's records. This revision defines no succession
  format.
- A compromised issuer key can supersede the issuer's records. Trust as of evaluation (§11.1.7)
  stops that only after the policy stops trusting the key. The historical claim is always shown,
  so the replaced content is not lost.
- Trust as of evaluation also cuts the other way. Once a policy stops trusting a retired key, the
  corrections that key signed stop counting, and the chain falls back to an earlier element,
  unless the policy keeps accepting the key for statements made before its retirement (§11.2.5).
- An issuer can equivocate by showing different relying parties different single corrections of
  one record. Each relying party then sees an unforked chain. A fork is detected only by a
  verifier that holds both statements, as for `acceptance_unique` (§11.1.10). This revision
  defines no way out of a fork. A further correction targets one branch, and the fork stays.
- A resolving process is only as independent as the trust policy requires. Resolution by a party
  to the dispute is allowed, and is visible because the resolver is named and the same-party case
  is flagged.
- This revision does not define withdrawing a dispute or rebuttal, appealing a resolution, or
  correcting a resolution.

### 11.3 Evidence Contract prose

An Evidence Contract states what must be established, what evidence is acceptable, and how missing
or conflicting evidence is handled. It never states what is true, and it never says that a
requirement is satisfied [EC `$comment`]. This section describes the Evidence Contract v0 schema
pinned in the Dependency boundary (EC) member by member, and says how a contract feeds this profile.
It describes the schema as it is: it adds no member or value to the contract. Where this profile
needs something the schema does not say, the requirement is this profile's own, tagged P-46 and on,
and listed in §13.

A contract is a JSON value. Validity is validity against the pinned schema, which uses JSON Schema
draft 2020-12 [EC]. In the tables below, "text" means a JSON string, "non-empty" means a `minLength`
of 1, and "closed" means the object's `additionalProperties` is `false`. An optional member may be
absent, and the schema states no default for an absent member [EC]. A present member is never
`null`, except `window.cure` and `window.grace`, the quality dimensions (§11.3.5), and members an
open stub accepts without listing [EC].

#### 11.3.1 The contract

The root object (`$defs/evidenceContract`) is closed [EC].

| Member | Presence | Type and allowed values | Meaning |
|---|---|---|---|
| `id` | REQUIRED | non-empty text | the contract's identifier, the same across its versions |
| `version` | REQUIRED | non-empty text | the version of this contract; no ordering of versions is defined |
| `requirements` | REQUIRED | array of at least one requirement (§11.3.2) | what must be established, one entry per requirement |
| `subject` | OPTIONAL | object (§11.3.6) | what kind of work the contract is about |
| `principal` | OPTIONAL | object (§11.3.6) | the principal the contract cites |
| `temporal` | OPTIONAL | object (§11.3.6) | the periods the contract names |
| `disclosure` | OPTIONAL | object (§11.3.6) | a reference to the disclosure policy that applies |
| `consequence` | OPTIONAL | object (§11.3.6) | what kind of consequence follows from the evaluation |

The schema puts no requirement on the characters of `id` or `version`. It does not require the `id`
of each requirement to be unique within a contract [EC]; this profile does (§11.3.7).

#### 11.3.2 Requirements and their profiles

Each entry of `requirements` MUST match exactly one of eight shapes [EC `$defs/requirement`,
`oneOf`]. The requirement's `profile` member names which. `profile` takes one of seven values, and a
contract MAY mix profiles across its requirements [EC].

The obligation profile has one shape, the native, pack-declared one [EC; P-76]. The reason is what
the native shape carries. It requires a structured `clause` (§11.3.4), which gives a claim its
`applies_from` (§8.3) and is checked for a calendar date before a contract is evaluated (§11.3.7,
P-62), and it can carry `out_of_scope_allowed`, which only the native shapes carry (§8.3, P-61). The
abstract obligation shape of the capsule-engine copy carried a free-form `clause_ref` and none of
these, so an obligation written in it could be evaluated with neither rule applied.

The outcome profile keeps two shapes, a native and an abstract one. The schema states that those two
spellings have not been reconciled [EC], and this revision does not choose between them [P-52].

| Shape (`$defs`) | `profile` | Required members | Closed |
|---|---|---|---|
| native outcome (`requirementOutcomeNative`) | `outcome`, or absent | `id`, `statement`, `evidence_rule`, `forward_verdict`, `backward_verdict` | yes |
| native obligation (`requirementObligationNative`) | `obligation` | those five, `profile` and `clause` | yes |
| abstract outcome (`requirementOutcomeGeneric`) | `outcome` | `id`, `profile`, `statement` | yes |
| process (`requirementProcess`) | `process` | `id`, `profile`, `statement` | no: a typed stub |
| quality (`requirementQuality`) | `quality` | `id`, `profile`, `statement` | no: a typed stub |
| human role (`requirementHumanRole`) | `human_role` | `id`, `profile`, `statement` | no: a typed stub |
| attribution (`requirementAttribution`) | `attribution` | `id`, `profile`, `ref` | yes: a typed stub |
| settlement (`requirementSettlement`) | `settlement` | `id`, `profile`, `ref` | yes: a typed stub |

How a requirement selects its shape follows from the table. A requirement with no `profile` member
can only be a native outcome. For `outcome`, a requirement carrying `evidence_rule` can only be
native, because the abstract shape is closed and does not list it, and one without it can only be
abstract, because the native shape requires it. Every other value has one shape. So an obligation
requirement without `evidence_rule` or without `clause`, such as one that cites its clause only by
`clause_ref`, matches no shape. A contract carrying one is not valid against the pinned schema, so it
is not a contract version document under this profile (§11.3.7) [P-46; P-76]. A typed stub is a
profile whose fields are sketched but not yet normative [EC]. The open stubs (process, quality, human
role) accept members the schema does not list.

Members that appear in several shapes:

- `id`: non-empty text. The requirement's identifier within the contract. An Evidence Result claim
  names it as `requirement_ref` [RES §4].
- `profile`: text, one of `outcome`, `obligation`, `process`, `quality`, `human_role`,
  `attribution`, `settlement`, used as the table above shows [EC].
- `statement`: non-empty text. The claim the requirement asks to have established, in words. Every
  shape but attribution and settlement requires it [EC].
- `status`, `result`: forbidden in every shape, the open stubs included. The schema gives each the
  subschema `false`, so a requirement carrying either is invalid. A contract never declares its own
  outcome [EC `$comment`].
- `evidence_requirements`: the object of §11.3.3. Allowed in abstract outcome, process and human
  role.
- `obligation_refs`: array of non-empty text. References to obligations the requirement relates to.
  Allowed in abstract outcome, process, quality and human role.

#### 11.3.3 Evidence requirements

`evidence_requirements` (`$defs/evidenceRequirements`) is closed. Every member is OPTIONAL [EC].

| Member | Type and allowed values | Meaning |
|---|---|---|
| `accepted_epistemic_types` | array of at least one epistemic type | the kinds of evidence the requirement accepts |
| `required_sources` | array of non-empty text | the sources the evidence is required to come from |
| `independence` | text | how independent of each other, or of the party evaluated, the evidence is required to be |
| `minimum_assurance` | array of non-empty text | the assurance properties the evidence is required to have at least |
| `freshness` | text | how recent the evidence is required to be |
| `coverage` | text | how much of the subject the evidence is required to cover |

An **epistemic type** (`$defs/epistemicType`) is one of eight text values: `observed_event`,
`system_of_record_fact`, `producer_claim`, `human_report`, `semantic_judgment`, `derived_metric`,
`adjudication`, `obligation_reference`. EC mirrors the set from EL §4.1, which owns it [EC; EL
§4.1].

The schema fixes no vocabulary, syntax or unit for `independence`, `freshness`, `coverage`,
`required_sources` or `minimum_assurance` [EC]. This profile reads each as opaque text (§11.3.7).
The contract's `coverage` and `freshness` are not a request's `coverage` member or that member's
`min_freshness` (§4) [ER §3.2]. This revision defines no mapping between them [P-50].

The schema has no member that says whether evidence is needed before the action or may follow it
[P-49]. `forward_verdict` (§11.3.4) is not that member: it says whether the claim can be checked
before the action, not when its evidence must exist. Whether a contract was accepted before the
action is §11.1, and is about the agreement, not the evidence.

#### 11.3.4 Native outcome and obligation members

The two native shapes share one set of members (`$defs/requirementNativeBase`) [EC]. Besides `id`,
`profile`, `statement`, `status` and `result` (§11.3.2):

| Member | Presence | Type and allowed values | Meaning |
|---|---|---|---|
| `evidence_rule` | REQUIRED | non-empty text | a reference or expression naming what counts as confirming evidence for the statement; the schema fixes no syntax for it |
| `forward_verdict` | REQUIRED | `DETERMINISTIC`, `UNAVAILABLE-MODEL-REQUIRED`, `UNAVAILABLE-STATE-REQUIRED`, `REFUSED` | whether the statement can be checked before the action runs: automatically; not without a model's judgment; not because the record it needs does not exist yet; or not at all |
| `backward_verdict` | REQUIRED | `DETERMINISTIC`, `MODEL-ASSISTED`, `MANUAL`, `WITH-INSTRUMENTATION`, `REFUSED` | how the statement can be shown afterwards: from the record alone; with a judgment over the record; only by a person attesting directly; only once a record not captured today is captured; or not at all |
| `window` | OPTIONAL | object, below | the bounded period within which the statement is to hold |
| `effect_claim` | OPTIONAL | `recommendation.acted_on`, `resolution.followed_action`, `agent.caused_resolution` | the effect the statement claims: a recommendation was acted on; a resolution followed the action; the agent caused the resolution |
| `refusal_reason_code` | OPTIONAL | `agent_caused_resolution_undecomposable`, `unbounded_goal_unmonitorable`, `subjective_state_unattestable` | why a verdict is `REFUSED`: a causal claim that the evidence can only show as correlation; a goal with no window; a person's own felt state, which no record can show. The schema neither requires it when a verdict is `REFUSED` nor forbids it otherwise |
| `re_derivability_grade` | OPTIONAL | `pure_replay`, `ledger_state_dependent` | whether a third party can recompute the result from the declared inputs alone, or needs the producer's log state too |
| `declared_by` | OPTIONAL | text | who declared the requirement; reserved, with no meaning assigned |
| `evidence_mapping_by` | OPTIONAL | text | who mapped evidence to the requirement; reserved, with no meaning assigned |
| `required_assurance_grade` | OPTIONAL | text | the assurance grade the evidence is required to reach |
| `exposure_denominator_ref` | OPTIONAL | text | a reference to the population the result is counted over |
| `retention_check` | OPTIONAL | text | a reference to the check that the evidence is retained long enough |
| `measurability` | OPTIONAL | `measured`, `declared_not_measured` | whether the statement is measured from evidence, or declared and not measured |
| `evidence_instrument` | OPTIONAL | object, below | where the input the statement is measured from is found |
| `tier` | OPTIONAL | `must_have`, `informational` | whether the requirement gates an overall judgment of the work, or is reported without gating |
| `mode` | OPTIONAL | `structural`, `value`, `judged`, `fold_rollup`, `fold_counterparty`, `fold_agent`, `fold_cohort` | how the requirement is judged: presence or absence of fields; arithmetic over values; a judgment; or an aggregation over results, counterparties, agents or a cohort |
| `clause_ref` | OPTIONAL | text | a free-form citation of the clause or section the requirement derives from |
| `clause` | OPTIONAL; REQUIRED in native obligation | object, below | the structured, versioned citation of that clause |
| `epistemic_type` | OPTIONAL | one epistemic type (§11.3.3) | the kind of claim the requirement's evidence is |
| `out_of_scope_allowed` | OPTIONAL | `true` only (`const`) | the requirement allows the verdict `out_of_scope`; absent means it does not. Only the two native shapes carry it; an open stub that carries the name gains nothing (§8.3) |

`window` (`$defs/window`) is closed [EC]. `duration` is REQUIRED: non-empty text, an ISO 8601
duration such as `P7D` [EC]. `cure` and `grace` are OPTIONAL, each text or `null`: the cure and
grace periods. The schema checks only that `duration` is non-empty, not its syntax [EC].

`evidence_instrument` (`$defs/evidenceInstrument`) is closed [EC]. `kind` is REQUIRED, either
`structured_field` or `tool_call_name`: the input is a named field of a record, or the name of a
tool call [EC]. `field` and `name` are OPTIONAL non-empty text, the field name and the tool-call
name. The schema does not tie either to `kind` [EC].

`clause` (`$defs/clauseSpec`) is closed [EC]. `instrument` and `article` are REQUIRED non-empty
text: the cited instrument and the article within it [EC]. The rest are OPTIONAL:

- `as_amended_by`: array of non-empty text, the amending instruments in force when the citation was
  confirmed;
- `paragraph` and `jurisdiction`: text;
- `text_snapshot_digest`: 64 lowercase hexadecimal characters, the SHA-256 of the clause text as
  read when the citation was confirmed, so that a later change to the text is a visible change of
  digest; the schema does not fix the form or encoding of the text that is hashed;
- `effective_from`: the date from which the clause applies, matching the pattern
  `^\d{4}-\d{2}-\d{2}$` (ASCII digits, as JSON Schema's ECMA-262 patterns read `\d`); the schema
  does not check that it is a calendar date;
- `source_url`: text, where the clause text was read;
- `contested`: boolean, `true` when the clause's effective date is itself disputed.

The native `tier` is not the claim's `tier` (`recomputed` or `judged`) [RES §4], and
`required_assurance_grade` is not tied by the schema to the claim's `grade` vocabulary [EC; RES §4].

#### 11.3.5 Abstract outcome and stub profile members

**Abstract outcome** (closed). Besides `id`, `profile`, `statement`, `status`, `result`,
`evidence_requirements` and `obligation_refs` (§11.3.2), all OPTIONAL [EC]:

- `authority` (`$defs/authorityBlock`, closed): `required_role`, text, the role whose determination
  the requirement needs; `escalation_path`, text, where the requirement is escalated. Both OPTIONAL.
- `adjudication` (`$defs/adjudication`, closed): `mode`, REQUIRED, one of `deterministic`,
  `semantic`, `human`, `hybrid`, saying who or what decides the requirement; `policy_ref`, OPTIONAL
  text, the policy the decision follows [EC].
- `uncertainty` (`$defs/uncertainty`, closed): `on_missing`, OPTIONAL, one of `insufficient`,
  `unknown`, `escalate`, the handling of missing evidence; `on_conflict`, OPTIONAL, one of
  `contradicted`, `escalate`, the handling of conflicting evidence. §8 gives their effect.

**Process** (open). Besides the common members, all OPTIONAL [EC]: `required_sequence`, array of
non-empty text, the steps in the order required; `tools_used`, array of non-empty text, the tools
the process uses; `escalation_path`, text; `approvals`, array of non-empty text, the approvals
required; `efficiency`, an object with no members specified; `safety_exceptions`, array of non-empty
text, the safety exceptions that apply.

**Quality** (open). Besides the common members and `uncertainty` as above, all OPTIONAL [EC]:
`correctness`, `completeness`, `business_specificity`, `unsupported_claims` and `robustness`, the
named quality dimensions. The schema allows any JSON value for each.

**Human role** (open). Besides the common members, all OPTIONAL objects with no members specified
[EC]: `review`, `override`, `escalation`, `human_report` and `workload_or_learning`, the human
activities the requirement concerns. The schema's description says that a measure of human
experience is to stay typed as `human_report` evidence, or a metric derived from it, and that the
schema does not enforce this [EC `requirementHumanRole`]. This revision adds no check for it.

**Attribution** and **settlement** (closed). Besides `id`, `profile`, `status` and `result`, one
REQUIRED member, `ref`: non-empty text, a reference to the attribution or settlement terms [EC]. The
schema states that the rest of each profile is not yet normative [EC].

#### 11.3.6 Root object members

All four objects are closed [EC].

- `subject` (`$defs/subject`): `job_type`, REQUIRED non-empty text, the kind of work the contract
  applies to; `population_selector`, OPTIONAL text, which instances of that work it applies to [EC].
- `principal` (`$defs/principal`): `principal_ref`, REQUIRED text matching `^[a-z0-9_-]+:.+$`, a
  `scheme:value` reference whose scheme a profile defines (this profile defines none);
  `authority_context`, OPTIONAL array of text [EC]. The reference cites a principal. It does not
  grant, verify or interpret authority, and control of a key is never taken as authority [EC]. That
  is the same separation as §11.1.6.
- `temporal` (`$defs/temporal`): `evaluation_period`, OPTIONAL text, the period the contract is
  evaluated over; `reversal_window`, OPTIONAL text, the period during which a result can still be
  reversed.
- `disclosure` (`$defs/disclosure`): `policy_ref`, OPTIONAL text, the disclosure policy that
  applies.
- `consequence` (`$defs/consequence`): `class`, REQUIRED, one of `none`, `report`, `escalation`,
  `settlement`, `other`; `rule_ref`, OPTIONAL text, the rule that sets the consequence [EC].

**Result vocabularies, which are not contract members.** The schema also defines three value sets
that a contract never carries. They are the outputs of evaluating a contract against evidence [EC
`$comment`]:

- `bundleAssertionStatus`: the eight-value per-requirement status, `SATISFIED`, `INSUFFICIENT`,
  `NOT_FOUND`, `NOT_COMMITTED`, `WITHHELD`, `CONTRADICTED`, `NOT_APPLICABLE`, `UNKNOWN`;
- `contractResult`: its four-value projection, `SATISFIED`, `GAP`, `INSUFFICIENT`, `UNKNOWN`, as §8
  states it;
- `verdict`: `met`, `not_met`, `not_evaluable`, `out_of_scope`; anything but `not_evaluable` only
  when the projection is `SATISFIED`, and `out_of_scope` only where the requirement allows it
  [RES §1, §4.2].

#### 11.3.7 How a contract feeds this profile

**The contract version document.** The document §11.1.2 calls the contract version document is one
complete `evidenceContract` object, valid against the pinned schema [P-46]. Its `contract_digest`
is SHA-256 over UTF-8 of JCS of that whole object (§5.1) [DE §2; P-25]. Every member present is
covered: the root members, every requirement and every member of each, including members an open
stub accepts without listing them. No member is left out of the digest, and none is added to it
[P-46]. A change to any byte of the canonical form is a new contract version digest, even where
`version` is unchanged. An absent optional member and the same member present with any value are
different documents with different digests [P-46].

Two documents can therefore share one `contract_ref` and differ in digest. A claim names only
`contract_ref` [RES §4], so a claim alone cannot tell them apart. Where an acceptance record exists,
its `contract_digest` names the one evaluated (§11.1.2). Where none exists, this revision does not
decide [P-46].

A contract version document used under this profile MUST NOT carry a number that is not an integer
from 0 to 2^53 − 1, as for every object of §5.2, and a verifier MUST NOT compute `contract_digest`
over one that does [P-46]. Only the open stubs and the quality dimensions can carry numbers at all
[EC]. A duplicate member name makes the document not well-formed (§5.2), and a verifier MUST NOT
compute `contract_digest` over it [P-12].

**The contract reference.** `contract_ref` is `id`, then `@`, then `version` [RES §1]. A verifier
MUST build the string from the document it holds and compare it with the record's or claim's
`contract_ref` as exact strings, and MUST NOT split a `contract_ref` to find an `id` [P-46]. The
schema allows `@` in `id` and in `version`, so splitting is ambiguous. `contract_digest` is what
binds (§11.1.2).

**Requirements become claims.** In this section the verifier is also what evaluates the contract
(§1). One evaluation of one contract version gives one claim for each requirement it evaluates, and
a re-evaluation gives new claims [RES §1; P-47]:

- Within one contract version, the `id` of each requirement MUST be unique, so that a claim's
  `requirement_ref` names one requirement [P-47]. A verifier that finds two requirements with one
  `id` MUST NOT evaluate that contract version, and emits no claim under it [P-47].
- A `clause.effective_from` MUST name a calendar date. The schema checks only its pattern [EC], so
  `2027-02-30` is valid against it. A verifier that finds one that does not name a calendar date
  MUST NOT evaluate that contract version, and emits no claim under it [P-62].
- The facts a claim copies from a requirement (§8.3) are checked against the contract only by the
  party that evaluates it. This revision defines no operation that checks another party's Result
  against a contract document; a relying party that needs the copies to hold re-evaluates the
  contract [P-63].
- The claim's `contract_ref` is the contract's (above), its `requirement_ref` is the requirement's
  `id`, and its sufficiency and verdict, and the status kept in its carrier (§8.3), come from §8
  [RES §4; P-17].
- Where a requirement carries `uncertainty`, §8 applies its `on_missing` and `on_conflict`. The
  schema types that member only in the abstract outcome and quality shapes [EC]. On a process or
  human role requirement, an `uncertainty` member is one the open stub accepts without listing, and
  it does not change §8's defaults [P-48]. Every other requirement takes §8's defaults [P-17].
- `NOT_APPLICABLE` removes a requirement from the evaluated population, and no claim states it as a
  result [EC `contractResult`]. No contract member says when a requirement does not apply. This
  revision defines none [P-51].
- The rows of §8.1 are tried first. Only where row 7 applies does the contract's content decide, and
  there the following hold.
- A verifier MUST NOT report a requirement `SATISFIED` unless it applied every condition the
  requirement states [P-48]. Where it cannot apply one, it MUST report the requirement `UNKNOWN`,
  whatever `uncertainty` says, because nothing is missing [P-48]. This covers `evidence_rule` and
  the opaque-text members of §11.3.3 and §11.3.4, a reference it cannot resolve, an open-stub member
  it does not implement, and an attribution or settlement `ref` it cannot follow. This revision
  fixes no reading of those members, so two verifiers that read one differently can report different
  statuses for the same contract and evidence [P-48].
- Where a requirement names `accepted_epistemic_types`, evidence counts toward it only when the
  evidence's own epistemic type is one of them. A native `epistemic_type` is read the same way, as a
  list of one [P-48]. For an EL record the evidence's type is the record header's `epistemic_type`
  [EL §4.1]. For other evidence, an Artifact that is not an EL record included, this revision does
  not say how the type is known, so such evidence never counts toward a requirement that names a
  type [P-48].

**Which shape.** A claim does not record whether an outcome requirement used the native or the
abstract shape, and this profile reads both as EC accepts them [P-52]. An obligation requirement has
only the native shape (§11.3.2) [P-76].

**Corrected and disputed evidence.** No contract member says whether a requirement is evaluated
against the historical claim of a record or its latest supported state (§11.2.6), or what an open or
upheld dispute does to a requirement's status. This revision does not define either. Until a later
revision does, lifecycle statements change no status, sufficiency or verdict (§11.2.6), so in effect
a requirement is evaluated against each record as issued [P-36; P-53].

### 11.4 Carriage and discovery

This section carries the exchange of §2 over A2A and over MCP. ER binds a message-oriented agent
protocol by mapping the request to a named message type and the outcomes to reply types
[ER §10]. ER defines the A2A and MCP bindings itself, under common carriage rules
[ER §10.1–§10.3]. Here the name is the A2A extension URI or the MCP tool name. Two outcomes have a
reply, and absence has none [ER §4]. A2A and MCP are two more adapters of that one exchange. They
add no message, no member of any signed object, no outcome and no status [ER §10.1]. The
revisions used are pinned in the Dependency boundary table: A2A at v1.0.1 and MCP at 2026-07-28,
the revisions ER uses [ER §10.2, §10.3]. Field names below are theirs, in the JSON form each
specification uses.

Every rule of ER §10.1–§10.3 holds here unchanged: the same extension URI, tool names, argument
and reply members, media types, task states and classification. §11.4.1–§11.4.5 restate those
rules with this profile's names and add only what ER leaves to a deployment profile: the manifest's
members (§11.4.2), what discovery may reveal (§11.4.3), the exact A2A and MCP field values and
schemas, the error a responder sends for a message or call that is not a request, and the
discovery properties (§11.4.7).

**Three things kept distinct.** This profile never treats any one of them as another:

1. the **canonical Artifact** and the reply that carries it (§6.2);
2. an **A2A `Artifact`**, a container of `Part`s inside an A2A `Task` [A2A §4.1.7]. Here one
   carries the reply octets. It is not the canonical Artifact, and its own fields are never
   signed or verified;
3. an **MCP tool result** [MCP Tools §Tool Result]. Here one carries the reply octets. It is
   not the canonical Artifact either.

#### 11.4.1 One exchange, three carriages

| | Native stream [ER §10] | A2A (§11.4.4) | MCP (§11.4.5) |
|---|---|---|---|
| Advertised by | the subprotocol `evidence-request/1`, offered at connection time | an Agent Card extension entry | the tools `evidence_manifest` and `evidence_request` in `tools/list` |
| Manifest (§11.4.2) | not carried; the HTTP binding serves it at `/.well-known/evidence-manifest` | the extension entry's `params` | the `evidence_manifest` tool result |
| Request | one request frame: the request octets | one `Message` with one `Part` whose `raw` is the request octets: base64 in A2A's JSON bindings, bytes in its gRPC binding | the `evidence_request` argument `request`: the request octets in base64url without padding |
| Reply | one response frame: the reply octets | one A2A `Artifact` with one `Part` whose `raw` is the reply octets | the result's `structuredContent.reply`: the reply octets in base64url without padding |
| Pending [ER §4.3] | stream open, no response frame yet | no reply Artifact, and the task not in a terminal state (§11.4.4) | no result yet, or an interim `input_required` result |
| Transport condition (§9.2) | stream closed or timed out with no response frame; subprotocol not offered | anything else (§11.4.4) | anything else (§11.4.5) |

Rules for every carriage. Rules 1, 2 and 4 to 6 are ER §10.1's rules of the same number, rules 3
and 7 together are its rule 3, and rule 8 is its rule 7 [ER §10.1]:

1. A carriage moves the request octets and the reply octets as opaque bytes. It never parses
   and re-serializes them [ER §4.2; P-43]. Where the carriage is JSON and has to write bytes as
   text, the octets are those obtained by decoding that text. The request digest is SHA-256 over
   those decoded octets as received, never over the text and never over a re-serialization
   [ER §4.2; ERV `digest.json`; P-43]. The text forms differ: A2A's JSON bindings write bytes as
   ProtoJSON base64 [A2A §5.5], while MCP here and §4 use base64url without padding. The decoded
   octets are what must be equal.
2. The same request octets therefore give the same request digest over every carriage
   [ER §4.2; P-43]. The native stream frame is deterministic CBOR [ER §10]. So a requester
   following this profile that may send one request over more than one carriage SHOULD encode it
   as deterministic CBOR everywhere [P-43].
3. A responder MUST write the reply in the encoding of the request, and label it with the
   request's media type [P-43]. Over the native stream both are deterministic CBOR [ER §10].
4. Nothing a carriage adds is part of the request [ER §3, §5; P-43]. Carriage-added fields
   MUST NOT influence the artifact [ER §3.7, §5]. They include the A2A `messageId`, `contextId`,
   `taskId`, `referenceTaskIds`, `tenant`, `configuration` and `metadata`, any follow-up
   `Message` in an interrupted task, the `A2A-Extensions` and `A2A-Version` service parameters,
   the MCP `_meta` members, `inputResponses` and `requestState`, the JSON-RPC `id`, and any
   client identification either protocol carries. None of them is signed.
5. Authentication through an A2A security scheme or MCP authorization decides **whether** to
   answer, never **what** a given (subject, anchor, derivation) yields [ER §3.7, §5]. A
   responder that declines MUST either put a signed refusal in the reply position or send no
   reply at all [ER §4.2, §4.5, §10.1; P-39; P-40]. Sending no reply is permitted, and is a transport
   condition to the requester [ER §4.4]. An A2A or MCP error is never a refusal, and a responder
   MUST NOT present one as its refusal [ER §10.1; P-39; P-40].
6. A requester classifies by the reply octets alone. A2A task states, the MCP `isError` flag and
   any human-readable text are never what makes a reply an envelope or a refusal, and never what
   makes a reply absent [ER §10.1; P-19; P-39; P-40]. Anything that is not a reply in the
   carriage's reply position is a transport condition: the request stays pending, then becomes an
   absence (§9.2) [ER §4.5; P-21].
7. Media types are compared as exact strings, with no parameters [P-43]. The two values are
   `application/cbor` for deterministic CBOR (RFC 8949) and `application/json` for JCS
   (RFC 8785).
8. Each distinct reply is classified and verified on its own (§7). Two replies to one request
   digest, whether over one carriage or several, are compared through `caller_invariance` like
   any two envelopes [ER §5; P-43]. The requester keeps every reply it receives, except one it
   refuses unread for exceeding its size limits and the octets of an unverified reply, of which the
   note's digest is enough (§6.4).

#### 11.4.2 The manifest

ER says a responder SHOULD publish a manifest of its evidence stream identifiers, the subject
forms and derivations it supports, and where retention commitments can be fetched [ER §10]. This
profile fixes one manifest object and serves it unchanged over every carriage [P-41]:

| Member | Presence | Value |
|---|---|---|
| `profiles` | REQUIRED | array of profile identifiers the responder implements (§3.3) [P-2] |
| `drafts` | REQUIRED | array of Internet-Draft names with revision whose request map the responder accepts, for example `draft-mih-agent-evidence-request-02` [P-41] |
| `subject_forms` | REQUIRED | array of the subject form tokens (§4) the responder answers [ER §10] |
| `derivations` | OPTIONAL | array of derivation identifiers (§5.2) that any requester may name [ER §10] |
| `bindings` | REQUIRED | array of binding tokens: `evidence-request/1` (the native stream), `http`, `a2a`, `mcp` [P-41] |
| `refusal_policy` | OPTIONAL | `uniform` or `specific` [P-41] |
| `request_url` | REQUIRED when `bindings` lists `http` | the URL a requester POSTs its requests to: an absolute `https` or `http` URI, as a text string [P-71] |
| `requester_auth` | OPTIONAL | `accepted` or `required`; absent means the responder authenticates no requester [P-71] |
| `retention` | OPTIONAL | a URI, as a text string, where the responder's retention commitments can be fetched [ER §9, §10] |

Rules:

- The manifest is a JSON object, never CBOR. Every value is a text string or a non-empty array of
  text strings, sorted by code point with no duplicates [P-41]. It has no number, no boolean and
  no nested map, so a count or a structure has no place to go. The sort order makes two honest
  manifests byte-equal under JCS.
- A responder MUST serve one manifest, the same JSON value, wherever it serves one: the HTTP
  binding (next rule), the A2A extension `params` and the `evidence_manifest` result [P-41]. It MUST serve
  the same manifest to every requester, authenticated or not, including in an A2A extended Agent
  Card [P-41]. A manifest tailored to its caller is a per-audience statement, which is what caller
  invariance forbids for artifacts [ER §5]. Two manifests are the same when their JCS
  serializations are equal.
- Over the HTTP binding the manifest is served at one fixed path, `/.well-known/evidence-manifest`,
  relative to the origin of the responder's HTTP binding [ER §10; P-70; P-71]. A requester that knows only
  that origin fetches it with `GET`. The response body is the JCS serialization of the manifest and
  its media type is `application/json` (parameters such as `charset` do not change the media type
  [RFC 9110 §8.3.1]), so its octets equal the JCS serialization of the A2A `params` value and of the
  `evidence_manifest` result. The resource is static and carries no envelope [ER §10]. A responder
  that serves the HTTP binding and publishes a manifest MUST serve it at this path, unless it shares
  its origin with another responder. Authentication, caller and request headers do not change the
  body (previous rule). The path adds no member, token or outcome word to the manifest. The path
  belongs to an origin [RFC 8615], so responders that share an origin do not use it.
- A responder MUST NOT include members or tokens beyond those defined by the profile identifiers
  it lists in `profiles` [P-41]. A requester forming a request ignores a member or token it does
  not know [P-41]. A verifier reports one through `manifest_form` (§11.4.7), because an unexpected
  member may be a disclosure.
- `refusal_policy` `uniform` declares that the responder answers `policy_declined` wherever a more
  specific token would disclose what its policy protects [ER §4.2, §12]. `specific` declares
  that it does not. Under either value, load shedding is `capacity_exceeded` (§6.3). The
  declaration is informative to the requester. A verifier still maps the token it receives
  (§8.1), never the declaration [P-41].
- `derivations` MUST NOT list a recipient-specific derivation (§6.5) [P-42]. Its identifier is
  the digest of a definition that names the recipient, so listing it would publish a counterparty.
- No stream identifier is listed. ER defines no request member naming a stream, so a listed
  identifier could not be used in a request (P-23).

#### 11.4.3 What discovery may and may not reveal

Discovery says what can be asked, never what exists. The **discovery objects** are:

- the manifest;
- the A2A extension entry, and any A2A `AgentSkill` declared for this exchange;
- the MCP definitions of `evidence_manifest` and `evidence_request`: `name`, `title`,
  `description`, `icons`, `inputSchema`, `outputSchema`, `annotations` and `_meta`;
- the resource at the manifest's `retention` URI, to the extent it answers callers who are not
  authenticated.

A discovery object MAY contain the manifest members of §11.4.2 and fixed descriptive text about
the exchange [P-42]. It MUST NOT contain any of the following [ER §12; P-42]:

- a count or size of any kind: records, checkpoints, exchanges, requesters, counterparties,
  refusals, or a log size;
- an anchor, a checkpoint, a record digest or any other digest of the responder's evidence;
- a time of activity: first, last, or a cadence;
- a principal reference, a counterparty's name, key or identifier, a route, a correlation
  identifier, an exchange-half digest or a transaction reference;
- a recipient-specific derivation identifier (§11.4.2);
- history card content, a score, a rating or any summary of conduct.

So the `retention` resource MUST NOT be an enumerable index of commitments open to unauthenticated
callers [ER §9; P-42]. Retention commitments name subjects, routes and principals, and a list of
them is a history.

A discovery object MUST be the same for every caller [P-42]. MCP 2026-07-28 forbids a tool list
that varies per connection, but lets it vary by the authorization presented on the request
[MCP Tools §Capabilities; MCP Key Changes, major change 1]. This profile narrows that for the two
tools of §11.4.5: a responder MUST list both, with the same definitions, to every caller of
`tools/list`, authenticated or not [P-42]. A list that showed them to some callers only would
tell each caller whether the responder counts it among its counterparties. Whether a caller is
answered is decided per request (rule 5 of §11.4.1), never by hiding the tools. Other tools on the
same server may vary as MCP allows.

A responder MUST NOT make an A2A task that carries this exchange visible to any client other than
the one that sent its request [P-42]. A2A already scopes `ListTasks` to tasks visible to the
authenticated client [A2A §3.1.4]. A task list shared more widely would publish history and
counterparties.

Identifiers a responder mints for the carriage, such as an A2A task `id`, `contextId` or
`artifactId`, MUST be unpredictable and MUST NOT encode a count or a time [P-42]. A sequential
identifier tells each requester how many requests came before it.

These rules do not stop a requester learning things by asking. ER describes coverage probing and
reason-token leakage [ER §12]. `refusal_policy` `uniform` is how a responder declares the
mitigation ER allows.

#### 11.4.4 A2A binding

**Declaration.** A responder that carries this exchange over A2A MUST list one `AgentExtension`
in its Agent Card's `capabilities.extensions` [ER §10.2; P-37; A2A §4.4.3, §4.6.1]:

| Field | Value |
|---|---|
| `uri` | exactly `https://datatracker.ietf.org/doc/draft-mih-agent-evidence-request/` [P-37] |
| `description` | fixed text describing the exchange, within §11.4.3 |
| `required` | `false` [P-37] |
| `params` | the manifest (§11.4.2) [P-41] |

The URI is the draft's canonical Datatracker URL. A responder MUST NOT advertise this binding
under any other URI [P-37]. The entry MUST set `required` to `false` [P-37]. A2A marks an
extension `required` when a client must understand and comply with it [A2A §4.4.4], and this
exchange is opted into per request. No `AgentSkill` is needed: the extension entry is what
advertises the exchange. The Agent Card SHOULD list `application/cbor` and `application/json` in
`defaultInputModes` and `defaultOutputModes`, so that a client does not withhold the request as an
unsupported mode [P-37].

**Request.** The requester sends one `SendMessage` or `SendStreamingMessage` whose `Message`
MUST have [P-38]:

- `role` `ROLE_USER`;
- `parts` holding exactly one `Part`, whose `raw` is the request octets and whose `mediaType` is
  one of the two media types of §11.4.1;
- `extensions` containing the extension URI.

The requester MUST send `A2A-Version` `1.0` and list the extension URI in the `A2A-Extensions`
service parameter [P-38; A2A §3.2.6, §3.6.1]. Without a version, A2A reads the request as
protocol 0.3 [A2A §3.6.2]. The request `Message` MUST NOT carry `taskId`, so that each request
starts its own task [P-38]. If the requester sets `acceptedOutputModes`, it MUST include the
request's media type [P-38].

A `Message` that holds the request anywhere other than one `raw` part, or holds it in a `raw`
part with any other media type, is not a request under this profile [P-38]. A `data` or `text`
part, or `metadata`, carries no request octets, so no request digest exists to bind a reply to.
An unknown media type leaves the encoding unknown, and two responders guessing would read one
octet string two ways. The responder MUST NOT answer such a `Message` with an envelope or a
refusal [P-38]. It answers with an A2A error, such as `ContentTypeNotSupportedError` [A2A §3.1.1],
which is a transport condition to the requester (§9.2).

**Reply.** The responder MUST return a `Task`, not a direct `Message` [P-39]. A2A says task
results should be returned in Artifacts rather than in Messages [A2A §3.7]. In that task the reply
MUST be one A2A `Artifact` whose `extensions` contain the extension URI, with exactly one `Part`,
whose `raw` is the reply octets and whose `mediaType` is that of the request [P-39]. When the
responder streams, it MUST send that Artifact whole, in one `TaskArtifactUpdateEvent` with
`append` false and `lastChunk` true [P-39; A2A §4.2.2].

Both an envelope and a refusal leave the task in `TASK_STATE_COMPLETED` [P-39]. A refusal is a
successful exchange carrying a refusal answer [ER §10]. A task that ends `TASK_STATE_REJECTED`,
`TASK_STATE_FAILED` or `TASK_STATE_CANCELED` without a reply Artifact is the responder sending no
reply, which rule 5 of §11.4.1 permits. A responder MUST NOT present such a task as its refusal
[ER §4.5; P-39].

A task may stop in `TASK_STATE_INPUT_REQUIRED` or `TASK_STATE_AUTH_REQUIRED` [A2A §3.4.3, §7.6].
The follow-up `Message` that continues it carries `taskId`, as A2A requires, and carries no
request octets [P-39]. It is carriage (rule 4 of §11.4.1), and the request stays the one sent
first.

The requester looks for reply Artifacts by the extension URI, whatever the task state. Artifacts
with the same `artifactId` are one Artifact, however many times they are delivered.

- **A reply Artifact with exactly one `Part`, carrying `raw` with the request's media type:** a
  reply. It is classified by §1 and verified by §7. Each distinct reply Artifact is a reply on
  its own (rule 8 of §11.4.1).
- **A reply Artifact of any other shape:** a transport condition [P-39].
- **No reply Artifact, task in `TASK_STATE_SUBMITTED`, `TASK_STATE_WORKING`,
  `TASK_STATE_INPUT_REQUIRED`, `TASK_STATE_AUTH_REQUIRED` or `TASK_STATE_UNSPECIFIED`:** pending
  [ER §4.3; P-39].
- **No reply Artifact, and the task completed, failed, was canceled or was rejected; or an A2A
  error; or a direct `Message`:** a transport condition [ER §4.5, §10; P-39]. The request stays
  pending until the window closes, then becomes an absence. `TASK_STATE_REJECTED` in particular
  is never a refusal. It is unsigned and names no registered reason [ER §4.2].

The task's `status.message`, the Artifact's `name`, `description` and `metadata`, and the task's
`history` are never part of the reply and are never verified [P-39].

**Example (informative).** Request B of §10, in a JSON-RPC `SendMessage`. The request octets are
228 bytes, a multiple of three, so their base64 has no padding. These octets also happen to
encode with no `+` or `/`, so the string is the same in base64 and base64url:

```
POST /rpc HTTP/1.1
Content-Type: application/json
A2A-Version: 1.0
A2A-Extensions: https://datatracker.ietf.org/doc/draft-mih-agent-evidence-request/

{"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {"message": {
  "messageId": "m-1", "role": "ROLE_USER",
  "extensions": ["https://datatracker.ietf.org/doc/draft-mih-agent-evidence-request/"],
  "parts": [{"mediaType": "application/cbor",
    "raw": "pGVub25jZXYyMDI2LTEwLTEyVDAwOjAwOjA1Wi9iZ3Byb2ZpbGVyZXZpZGVuY2UtaW50ZXJvcC8zZ3N1YmplY3ShZnJlY29yZHhAMmFiMzUwODk1Zjg2N2Q1NGE1Y2ZkYzFkZDFhYTIxNGNiYzcyM2M2NTk2NjM0NjBlNzUxMWRmZjE2YTVjY2M4NWhjb3ZlcmFnZaFsZXhwZWN0ZWRfcGlueEA2NDQxMzcwOTU1ZDJiNDA4ODg0NzkzOTYyYTY2NGRhZWM2YmIyNWUwNmQ3NmEyZjUzZDhhODBmNjZhNjc1MjAy"}]}}}
```

The responder hashes the 228 decoded octets and gets request B's digest,
`6e8c4a52f1d147dbd65b20d611f054c54c240c246f4037645ef1fcc849eb8faa`, the same as over the native
stream. The completed task carries one Artifact
`{"artifactId": "…", "extensions": ["https://datatracker.ietf.org/doc/draft-mih-agent-evidence-request/"], "parts": [{"mediaType": "application/cbor", "raw": "<the reply octets>"}]}`.

#### 11.4.5 MCP binding

**Listing.** A responder that carries this exchange over MCP MUST list two tools, under exactly
these names [ER §10.3; P-40]:

| Tool | `inputSchema` | Result |
|---|---|---|
| `evidence_manifest` | `{"type": "object", "additionalProperties": false}` | `structuredContent` is the manifest (§11.4.2) |
| `evidence_request` | below | `structuredContent` is `{"reply": <base64url>, "media_type": <media type>}` |

The `evidence_request` input schema is:

```json
{
 "type": "object",
 "properties": {
  "request": {"type": "string", "pattern": "^[A-Za-z0-9_-]*$"},
  "media_type": {"enum": ["application/cbor", "application/json"]}
 },
 "required": ["request", "media_type"],
 "additionalProperties": false
}
```

Its `outputSchema` is the same shape, with `reply` in place of `request`. These argument and
result members are JSON only, and never appear as CBOR map keys. MCP lets a client that aggregates
several servers prefix tool names [MCP Tools §Tool Names]. That is the client's affair: the server
lists the names above.

**Request.** `request` is the request octets in base64url without padding (RFC 4648 §5), as §4
writes opaque bytes [P-40]. `media_type` is one of the two media types of §11.4.1. The responder
decodes `request` and computes the request digest over the decoded octets (§11.4.1) [ER §4.2].
The `request` property MUST NOT carry an `x-mcp-header` annotation [P-40]. That would copy the
request into an HTTP header that intermediaries see, and the request itself leaks interest
[ER §12]. Over Streamable HTTP, MCP already puts the tool name in a request header [MCP Key
Changes, minor change 4], so intermediaries can see that an `evidence_request` call was made.
Only transport confidentiality hides that [ER §12].

**Arguments that fail the input schema.** A `tools/call` of `evidence_request` whose `arguments`
do not satisfy the input schema above (a member missing or extra, `request` not base64url,
`media_type` outside the enum) carries no request octets the responder can digest. The responder
MUST NOT answer it with an envelope or a refusal [P-40]. It SHOULD answer with a JSON-RPC error
with code -32602 (invalid params). MCP gives both answers: its schema's example answers invalid
tool arguments with -32602 [MCP schema `InvalidParamsError`], while its tool page lists input
validation errors as tool execution errors, returned as a result with `isError` true [MCP Tools
§Error Handling]. This profile picks the first. The requester treats either as a transport
condition (below), so the choice changes nothing it records. This is the MCP form of the A2A
rule for a `Message` with no `raw` request part (§11.4.4). Arguments that satisfy the schema but
decode to octets that are not a well-formed request are a request: the responder digests them and
refuses `request_malformed` (§6.1).

**Reply.** Both an envelope and a refusal are returned as a result with `resultType` `complete`,
`isError` false and `structuredContent`
`{"reply": <the reply octets in base64url>, "media_type": <that of the request>}` [P-40].
MCP 2026-07-28 requires `resultType` on every result [MCP schema `Result`], so the
`evidence_manifest` result carries `resultType` `complete` too. A refusal is a successful
exchange carrying a refusal answer [ER §10]. MCP requires a `content` array in every tool result
[MCP schema `CallToolResult`]. It may be empty. MCP says a
tool returning structured content should also return it as serialized JSON in a text block [MCP
Tools §Structured Content], and a responder MAY do so. A requester reads only `structuredContent`,
and never verifies `content` [P-40].

The requester classifies what comes back:

- **A result whose `structuredContent.reply` is base64url and whose `media_type` is that of the
  request:** the reply, whatever `isError` says. It is classified by §1 and verified by §7
  [P-40].
- **An `input_required` result with no reply yet:** pending [ER §4.3; P-40]. The retry MUST carry
  the same `request` and `media_type` [P-40]. Its `inputResponses` and `requestState` are
  carriage (rule 4 of §11.4.1). Different octets are a different request with a different digest.
- **Anything else:** a transport condition [ER §4.5, §10; P-40]. This includes a result without
  a well-formed `structuredContent.reply`, a JSON-RPC error, an unknown tool, and a task handle
  from MCP's tasks extension, which this revision does not pin. It is never a refusal, even when
  its text says the caller is not authorized.

**Example (informative).** The same request B, as a `tools/call`. MCP 2026-07-28 requires
`_meta` with the protocol version and client capabilities on every request [MCP schema
`RequestMetaObject`]. It is carriage (rule 4 of §11.4.1):

```
{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
 "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
  "io.modelcontextprotocol/clientCapabilities": {}},
 "name": "evidence_request",
 "arguments": {"media_type": "application/cbor",
  "request": "pGVub25jZXYyMDI2LTEwLTEyVDAwOjAwOjA1Wi9iZ3Byb2ZpbGVyZXZpZGVuY2UtaW50ZXJvcC8zZ3N1YmplY3ShZnJlY29yZHhAMmFiMzUwODk1Zjg2N2Q1NGE1Y2ZkYzFkZDFhYTIxNGNiYzcyM2M2NTk2NjM0NjBlNzUxMWRmZjE2YTVjY2M4NWhjb3ZlcmFnZaFsZXhwZWN0ZWRfcGlueEA2NDQxMzcwOTU1ZDJiNDA4ODg0NzkzOTYyYTY2NGRhZWM2YmIyNWUwNmQ3NmEyZjUzZDhhODBmNjZhNjc1MjAy"}}}
```

The decoded octets are the same 228 bytes, and the request digest is again
`6e8c4a52f1d147dbd65b20d611f054c54c240c246f4037645ef1fcc849eb8faa`.

#### 11.4.6 Exchange inquiry

An **exchange inquiry** is a request whose subject is the `exchange` form, sent by one party of
an exchange to the other about that exchange. ER calls this the symmetric ask [ER §6]. It is an
ordinary request over any of the three carriages. It has no message, tool, task type or
extension of its own [ER §6; P-44].

Its subject is the requester's own half digest [ER §3.1]. An A2A task identifier or other
transaction reference of the original exchange is never the subject [P-44]. A requester SHOULD
NOT point at the original A2A task through `referenceTaskIds`, and SHOULD NOT reuse its
`contextId` [P-44]. A2A invites an agent to use referenced tasks as context [A2A §3.4.3], and
that context MUST NOT influence the artifact [ER §5]. The reference would also tie the inquiry to
the transaction in the responder's A2A state. `exchange` in a manifest's `subject_forms` says
only that exchange inquiries are answered, never about which exchanges (§11.4.3). Invariance for
this subject is checked against the responder's own recorded ask, not across requesters [ER §5].

#### 11.4.7 Discovery properties

Carriage adds no property for messages. `request_binding`, `artifact_digest` and
`caller_invariance` apply unchanged whatever carriage delivered a reply. `caller_invariance`
compares envelopes from the native stream, A2A and MCP alike, because the artifact MUST NOT
depend on the transport [ER §5].

Two properties apply to manifests (§7.2). Neither enters the mapping of §8 [P-45]:

- `manifest_form`: the manifest has every member §11.4.2 marks as required, every value of the form
  given there, every array sorted with no duplicates, and `derivations` lists no identifier the
  verifier knows is recipient-specific. A number, boolean or map anywhere in it is `FAIL`. For
  the copy fetched over HTTP it is also `FAIL` when the media type is not `application/json`, when
  the body does not parse as JSON without duplicate member names, or when the body octets are not
  exactly the JCS serialization of the value they parse to [P-45; P-70]. `manifest_consistency`
  compares the HTTP copy with the others as it compares any two copies. A copy whose body does not
  parse counts as a manifest unequal to every other copy, so `manifest_consistency` is `FAIL`. A
  member or token outside §11.4.2 is `FAIL` when the verifier implements every identifier in
  `profiles`, and `NOT_CHECKED` otherwise, since a later profile may define it [P-45].
- `manifest_consistency`: two or more manifests from one responder, obtained over different
  carriages or as different callers, have equal JCS serializations. With fewer than two it is
  `NOT_CHECKED`, as `caller_invariance` is (§7.2) [P-45]. Manifests are unsigned, so a `FAIL`
  is attributable to the responder only when each copy was authenticated as the responder's, for
  example through a signed Agent Card [A2A §8.4]. Otherwise a proxy or aggregator may be the
  cause.

A verifier can check the form of a discovery object, but not that it leaks nothing. A count
written as a text string inside `description` passes `manifest_form`. §11.4.3 binds the
responder, not the verifier.

#### 11.4.8 Carriage invariance (informative; vectors in §11.5)

The conformance vectors (§11.5) carry this case and its negative halves as `carriage-*`, generated from
the following:

- **Inputs.** The responder key and log material of §10.1. Request C of §10.1, encoded as
  deterministic CBOR instead of JCS: one octet string R, retained by the requester. A trust policy
  that accepts the responder key and the log key. An evaluation time after every `issued_at`. R
  sent three times: as a native stream frame, as the `raw` part of an A2A `Message` (§11.4.4),
  and as the `request` argument of `evidence_request` (§11.4.5). The responder answers each
  with an envelope, with three distinct `issued_at` values. One manifest, served as A2A `params`
  and as the `evidence_manifest` result. It is also fetched over HTTP, as the body of a `GET` at
  `/.well-known/evidence-manifest`.
- **Expected.** The three `request_digest` values are equal to SHA-256(R) and to each other. The
  three `artifact` octet strings are identical, and so are the three `artifact_digest` values.
  For each envelope every required property of §7.2 is `PASS`, and §8.1 row 7 applies.
  `caller_invariance` is `PASS` over the three. The three manifests give `manifest_form` `PASS` and
  `manifest_consistency` `PASS`.

Each negative half changes one thing:

| Change | Expected |
|---|---|
| the MCP adapter hashes a JSON re-encoding of R instead of the received octets | that envelope's `request_binding` `FAIL`; §8.1 row 2, `INSUFFICIENT` |
| the A2A adapter re-serializes the canonical Artifact and the responder signs a valid envelope over it | `caller_invariance` `FAIL` against the other two; §8.1 row 1, `CONTRADICTED` |
| the A2A task ends `TASK_STATE_REJECTED` with no reply Artifact | pending, then a recorded absence once the window closes; never a refusal; `UNKNOWN` |
| the MCP result has `isError` true, no `structuredContent.reply`, and text saying the caller is not authorized | as the row above |
| the MCP result has `isError` true and a valid `structuredContent.reply` | the reply, verified as in the positive case |
| one A2A task carries two reply Artifacts, with distinct `artifactId`s, whose envelopes sign different artifact octets | each verified on its own; `caller_invariance` `FAIL`; §8.1 row 1 |
| the A2A extension `params` adds a count member | `manifest_form` `FAIL`; `manifest_consistency` `FAIL` against the `evidence_manifest` result |
| the body at `/.well-known/evidence-manifest` is the same manifest, pretty-printed instead of in JCS | `manifest_form` `FAIL` for that copy and `PASS` for the others; `manifest_consistency` `PASS`, since the values are equal |
| the body at `/.well-known/evidence-manifest` is the same manifest in JCS, served as `text/plain` | `manifest_form` `FAIL` for that copy and `PASS` for the others; `manifest_consistency` `PASS` |
| the body at `/.well-known/evidence-manifest` repeats a member name | the body does not parse, so `manifest_form` `FAIL` for that copy and `manifest_consistency` `FAIL` |
| the body at `/.well-known/evidence-manifest` is a different manifest (here another `subject_forms`) from the A2A `params` and the `evidence_manifest` result | `manifest_form` `PASS` for each copy; `manifest_consistency` `FAIL` |

#### 11.4.9 Not filled in this revision

Still unspecified here: the shape of a carried retention commitment (the envelope's `retention`,
§6.2), which ER -04 defines (P-72); verification-material kinds beyond §6.2.1 to §6.2.3 (P-13); stream addressing (P-23);
and MCP's tasks extension. Filling any of them only adds objects, rows and properties, so it keeps the identifier (§3.1) [P-1].

### 11.5 Conformance vectors

The vectors are in `vectors/interop-profile-v3/`. `python/scripts/generate_interop_profile_vectors.py`
generates them deterministically, and `python/tests/test_interop_profile_v3_vectors.py` checks them.
Every request, envelope, acceptance record, lifecycle statement and manifest in them names
`evidence-interop/3` unless a case is about another identifier; the version cases use
`evidence-interop/2` as the other identifier. The sets of the superseded revisions are removed; the
set's README maps the v2 cases to these.
Each case pins:

- its trust policy, which holds test keys only, each derived from a public seed;
- its verification policy;
- the contract version, by `contract_ref` and `contract_digest`;
- its evaluation time;
- its inputs. Every request, reply and signed record is given as the octets carried; carriage
  wrappers and plain references are given as JSON values.

Each case also cites the sections its expected values come from. The contract document
validates against the Evidence Contract v0 schema pinned as EC (§11.3), and the corpus records
that pin's SHA-256.
The requester's check of a `record_payload/1` answer (§6.2.3) and the checkpoint forms of §6.2.1 have
two files in `vectors/evidence-request/`, `record-payload.json` and `checkpoint-forms.json`, which
`python/scripts/generate_evidence_request_vectors.py` generates. Each case gives whole octets, so an
implementation in any language runs them.
A second set, `vectors/interop-profile-v3-requirement-facts/`, has its own contract, pins and
cases, from the same generator with `--set requirement-facts`; it shows the requirement facts that
§8.3 copies into each requirement block. A third set, `vectors/evidence-contract-obligation/`, checks
the one obligation shape against the pinned schema: a native obligation requirement that is valid
(`pos-obligation-native`), the same obligation in the abstract shape that is refused
(`neg-obligation-abstract`), and an abstract outcome requirement that is valid
(`pos-outcome-abstract`) (§11.3.2, P-76). `schemas/check_evidence_contract_examples.py` runs it.

| Cases | What they show | Sections |
|---|---|---|
| `valid-exchange` | the bytes of §10.1, every required envelope property `PASS`, row 7 | §6.2.1, §8.1, §10.1 |
| `invariance-two-nonces-two-transports` | two nonces, JSON and CBOR: two envelopes, one Artifact digest, `caller_invariance` `PASS` | §6.2, §7.2 |
| `tampered-artifact`, `wrong-request-digest`, `envelope-*`, `verification-material-tampered`, `inclusion-proof-forged-and-signed` | one required envelope property `FAIL`, row 2 | §6.2.1, §7.2, §8.1 |
| `forged-refusal-*`, `declined`, `missing-evidence-*` | a refusal under an untrusted key or with a bad signature; `policy_declined` (`WITHHELD`); `no_such_subject` (`GAP`); a recorded absence (`UNKNOWN`), unsigned and signed by the requester, one signed over the refusal's signing input, and one each with `key_id` or `sig` alone (none of the three an absence) | §6.3, §6.4, §8.1 |
| `capacity-exceeded`, `request-unauthenticated` | the two -02 reasons, each `UNKNOWN` | §6.3, §8.1, §9.1 |
| `unsupported-version-*` | `profile_version` `FAIL`, `NOT_PRESENT` and `NOT_CHECKED`; a `request_malformed` refusal | §3.3, §8.1 |
| `request-without-profile-refused` | a request that names no profile and its `request_malformed` refusal, whose `detail` says why and lists the supported identifiers | §3.3, §6.3, P-74 |
| `request-empty-profile-refused` | a request whose `profile` is the empty string, refused `request_malformed` as an identifier the responder does not implement | §3.3 step 4, §8.1 |
| `foreign-native-check-*` | a carried object failing its native check: row 5 for the requirement that is the check, row 6 for one it supports, row 2 when the envelope fails | §5.1, §8.1 |
| `acceptance-*` | no acceptance; §11.1.9 variants A to G | §11.1 |
| `lifecycle-*` | §11.2.7 variants A to I, and D in the other order of receipt | §11.2 |
| `carriage-*` | §11.4.8 and each of its negative halves | §11.4 |
| `refusal-policy-digest-signed`, `refusal-policy-digest-absent` | a conforming refusal with a signed `policy_digest`, and one with none; every property `PASS` | §6.3, P-69 |
| `refusal-policy-digest-tampered`, `refusal-policy-digest-stripped`, `refusal-policy-digest-unsigned`, `refusal-policy-digest-not-a-digest` | a `policy_digest` replaced or removed after signing, one added outside the signature, and one signed but not a digest; `refusal_signature` `FAIL` | §5.2, §6.3, §8.1, P-69 |
| `refusal-no-profile-verifies`, `refusal-no-profile-policy-digest-unbound`, `refusal-no-profile-policy-digest-signed` | a request that names no profile and its ERV A7 refusal: with no `policy_digest`, with one outside the signature (every property `PASS`, and the member binds nothing), and with one inside it (`refusal_signature` `FAIL`) | §3.3, §6.3, P-69, P-74 |
| `refusal-unimplemented-identifier-policy-digest-unbound`, `-signed`, `-not-a-digest` | a request for an identifier the verifier does not implement, answered by an ERV A7 refusal with a `policy_digest` outside the signature (every property `PASS`, and the member binds nothing), by the signing input of §6.3 with `policy_digest` (`PASS`), and by that input over a `policy_digest` that is not a digest (`refusal_signature` `FAIL`) | §5.2, §6.3, P-69 |
| `carriage-manifest-http-not-jcs`, `carriage-manifest-http-wrong-media-type`, `carriage-manifest-http-duplicate-member`, `carriage-manifest-http-differs` | the manifest fetched over HTTP, pretty-printed instead of in JCS or served as `text/plain` (that copy's `manifest_form` `FAIL`, `manifest_consistency` `PASS`), with a repeated member name (both `FAIL`), and another manifest (`manifest_consistency` `FAIL`); `carriage-invariance` gains the HTTP copy | §11.4.2, §11.4.7, §11.4.8, P-70 |
| `carriage-manifest-http-request-url`, `-requester-auth-required`, `-no-request-url`, `-requester-auth-unknown`, `-requester-auth-unknown-profile`, `-request-url-older-profile`, `-request-url-not-a-url` | a manifest that lists `http`: with `request_url` and either `requester_auth` token (`manifest_form` `PASS`), with no `request_url`, one that is no absolute URI or an unknown token (`FAIL`), and with an unimplemented identifier listed (`NOT_CHECKED`) | §11.4.2, §11.4.7, P-71 |

Two record formats that §11.1.9 and §11.2.7 leave to this section are fixed for the vectors
only, and are not registered:

- an **execution record**: `action_at`, `issuer`, `links` (EL link shape, type `cites`),
  `transaction` and `sig`;
- a **producer record**: `claim`, `issued_at`, `producer` and `sig`, whose issuer is
  `producer` (§11.2.3).

For both, `sig` is Ed25519 over UTF-8 of JCS of the other members, and the digest is
SHA-256 over UTF-8 of JCS of the whole record.

The witness Receipt check of §6.2.2 has its own set, `vectors/anchor-witness-v1/`, generated by
`python/scripts/generate_anchor_witness_v1_vectors.py`. Each case gives an anchor digest, the
Receipts beside it, a witness policy and the expected `anchor_witnessed` report.

The vectors fix four readings, each an open point:

- `responder_trust` is reported for a message whose signature fails (P-54);
- every envelope of a set whose `caller_invariance` fails takes row 1 (P-55);
- an envelope naming an identifier other than the one sent is `profile_version` `FAIL`, although the
  verifier implements no such identifier (P-56);
- rows 5 and 6 read "every envelope property" as every required one (P-57).

## 12. Security considerations

ER's security and privacy considerations [ER §11, §12] apply unchanged. Four points are specific
to this profile:

- **The envelope does not make an anchor independent.** The envelope binds the anchor to the
  responder's key. An `expected_pin` the requester obtained independently is still the only
  strong form [ER §11].
- **`caller_invariance` needs a second copy.** A single requester holding one envelope cannot
  detect divergence. The property is `NOT_CHECKED` there, and that status is reported, not
  hidden.
- **Verification material is bound, not trusted.** The envelope signs the digest of each item
  of verification material (§6.2). The material can still make `anchor_inclusion` pass only if it
  actually proves the artifact against the signed anchor. A forged proof fails that check:
  a changed inclusion proof at step 13, and a changed consistency proof at step 10, because the
  checkpoint signature covers it (§6.2.1).
- **Trust is the relying party's.** `responder_trust` is decided by the relying party's own
  policy, and verifier code comes from a source the relying party trusts, never from the object
  under verification.

## 13. Open points

Each is a requirement this profile adds that no pinned document states. Each is a candidate for
a later draft revision.

P-1 to P-73 are carried over from the superseded revisions: P-1 to P-64 from `evidence-interop/0`,
P-65 to P-68 from `evidence-interop/1`, and P-69 to P-73 from `evidence-interop/2`, P-71 rewritten here. Where one records
how a revision came to be, as P-8, P-31, P-64 to P-66, P-69, P-70, P-72 and P-73 do, it is kept as written, and
"this revision" there is the revision it came from. P-74 lists what `evidence-interop/3` changes, and
where an earlier entry says otherwise, P-74 decides. P-75 is the leaf, and P-76 the obligation shape.

- **P-1** The profile identifier names one exact revision. Before first publication, filling a §11
  placeholder that only adds objects, rows and properties keeps it. Any byte-level change requires a new
  identifier (§3.1, §3.2). Before first publication, a change has also kept the identifier when it is
  recorded as its own entry here that says so: P-8, P-31 and P-64. `evidence-interop/1` is the
  first change to take a new identifier (P-65), and `evidence-interop/2` the second (P-69).
  After first publication, a change that §3.1 does not list, and that re-pins nothing (§3.2), keeps
  the identifier only when it is recorded as its own entry here that says so: P-73.
- **P-2** The `profile` request member and the `profiles` manifest member (§3.3, §6.1).
- **P-3** An unsupported profile version is refused `request_malformed`. ER has no dedicated token.
  Candidate for ER -01: register a token such as `version_unsupported` (§3.3, §9.1).
- **P-4** A verifier checks an envelope only under the version it names. Unknown version means every
  envelope property is `NOT_CHECKED` (§3.3, §7.2).
- **P-5** One name table across encodings: text keys only, verbatim (§4).
- **P-6** The refusal's optional `detail` member. The refusal is otherwise exactly the ERV A7
  object, with no profile member (§6.3).
- **P-7** The envelope's member names, signed members (including the digests of the verification
  material), signing input and signature profile (§6.2). ER §4.1 names the contents, including
  the request digest, issuance time and signature (items 4–6), and what the signature covers, but
  no members and no signature format; it leaves those to a deployment profile (ERV A12).
- **P-8** The absence record shape, `recorded_at`, the optional requester signature over every
  member except `sig`, and its digest (§6.4). An earlier text of this revision described the
  signing input both as every other member and as in §6.3, which leaves `key_id` out. This revision
  fixes it as every member except `sig`, without changing the identifier `evidence-interop/0`
  (P-1), because no revision of this profile has been published yet.
- **P-9** Deterministic request encoding, and retention of the transmitted octets, both as MUSTs for
  a requester following this profile (§5.1, §6.1). ER has both as SHOULD.
- **P-10** The artifact digest is SHA-256 over the octets as carried (§5.1).
- **P-11** The verifier MUST run a foreign object's native check before reporting on it (§5.1).
- **P-12** Time form with seconds precision; unsigned integers no larger than 2^53 − 1 and no
  floats; duplicate members rejected in JSON and CBOR; a CBOR request read only in deterministic
  encoding and only when every item, ignored members included, is in the data model (§5.2).
- **P-13** Verification-material kinds cover only the Checkpointed Local Log: an artifact of a
  `record` subject with no derivation (§6.2.1), and a witness Receipt over the anchor itself,
  beside an answer (§6.2.2). Still without a kind:
  - the other subject forms and every derivation;
  - the `checkpoints` subject and history_card/1, whose artifact is the material;
  - a witness countersignature over a checkpoint, and a witness Receipt (§6.2.2) carried in an
    envelope's `verification` rather than beside the answer;
  - a consistency proof from an earlier anchor the requester holds, which ER §5 allows but the
    request has no member to name.

  For these, a verifier built from this document alone reports `anchor_inclusion` as
  `NOT_CHECKED`. RES v0's closed `proof-ref.kind` has no value for a checkpoint or a consistency
  proof, so those entries are not listed in `proofs[]`, and a claim does not name the checkpoint
  or envelope its inclusion proof resolves against. Candidate for a later RES revision: a proof
  kind for a checkpoint, or an envelope-digest reference in `evidence[]` (§6.2, §8.3, §11.4).
- **P-14** Recipient-specific disclosure as a definition-digest derivation whose definition names
  the recipient's principal reference. The definition document's member names are not fixed (§6.5).
- **P-15** A verifier checks octets and envelope, never a rendering (§6.6).
- **P-16** The five-value property status vocabulary and the property report shape (§7.1).
- **P-17** The §8.1 mapping as a whole, which adopts ER §4.6's informative distinctions as normative
  defaults. It includes the statuses for `coverage_unsatisfiable`, `deadline_unmet`,
  `request_malformed` and `retention_expired`, failed envelope properties, caller-invariance
  conflicts (computed over verified envelopes only) and failed foreign checks, and the use of
  `story` for absence. A contract's `uncertainty` declarations override it, and `escalate` keeps the
  default status (§8).
- **P-18** A refusal is cited by SHA-256 over its octets as received (§8.3).
- **P-19** HTTP refusals use a success status, and verifiers classify by body (§9.2).
- **P-20** Withheld text in a recipient-specific projection is a salted-digest commitment with a
  256-bit nonce, chosen once per commitment and never per request, checked by the DE-3 computation
  (§6.5).
- **P-21** "Response received and failed" covers an envelope or refusal that is authenticated for
  the request and fails a check or a limit on what was signed. One that is not authenticated is an
  unverified reply: it is noted, leaves the request pending, and a noted request whose window
  closes is `reply_failed_verification`, never an absence (§1, §6.4). So an unauthenticated
  message can neither become an outcome nor shut out the real answer, and a later record cannot
  say that nothing came back. The message type is decided by `artifact_digest` or `reason`. A reply
  that does not decode cleanly, or that carries neither, is a transport condition (§1).
- **P-22** HTTP requests under this profile are always POST with a body (§6.1). ER -01 already says
  that a GET is not an artifact response and that a requester needing the request binding sends
  a POST (ER §10); this profile makes it the only form.
- **P-23** ER has no request field naming the evidence stream. This profile leaves stream addressing to the
  responder (§6.1).
- **P-24** One acceptance record type with four states, its signer fixed by the state; parties
  identified by key, mapped to parties by the trust policy; a counter is a new contract version
  answered through a new proposal; at most one answer per proposal; an acceptance is signed
  before the action (§11.1.1).
- **P-25** The acceptance record's members, signing input and record digest; transaction references
  compared as exact strings with no registered schemes; an answer repeats its proposal's terms;
  `contract_digest` binds, and `contract_ref` must name the same version (§11.1.2).
- **P-26** The session scope: a time window over one contract version, with each exchange citing
  the acceptance and evaluated on its own (§11.1.3).
- **P-27** The acceptance receipt the proposer signs, as an acknowledgment in BA's sense (§11.1.4).
- **P-28** Ordering evidence: the action reference point (optionally required by policy to include
  a time from a party other than the acceptor), the ordering point as a time a party other than the
  acceptor signs, the two normative forms, rounding and strict comparison with no skew allowance,
  causal binding as informative only, and the `acceptance_ordering` status rules (§11.1.5).
- **P-29** An acknowledgment is never an acceptance; acceptance is never authority; authority is
  supported only by a cited authorization that passes its native check and names the acceptor and
  the transaction, else it is labelled `agent_origin_assertion` (§11.1.6).
- **P-30** The acceptance properties, trust as of evaluation and the meaning of accepting a key in a
  role, the unknown-`profile` rule for records and receipts, the five acceptance findings and
  how candidates are chosen and ranked (equivocation and self-admitted late acceptance first), how a
  finding may be presented, and how it is bound into
  an Evidence Result claim (§11.1.7, §11.1.8).
- **P-31** The Checkpointed Local Log material kinds (§6.2.1). This profile adds:
  - the identifiers `cll-inclusion-proof` and `cll-consistency-proof`, since CLL -01 and MMR -02
    define none (`cll-checkpoint` is CLL's own);
  - `anchor.digest` as SHA-256 over the checkpoint's COSE_Sign1 octets as emitted;
  - the entry as the artifact digest and the leaf value SHA-256(0x00 || E), with the kinds
    applying only where `subject.record` equals `artifact_digest`;
  - one checkpoint form (tag 18, empty unprotected header), so one checkpoint has one digest;
  - a relying party's log-key acceptance scoped to the log identities it expects from a
    responder;
  - the proofs carried as the arrays inside MMR's `bstr .cbor`, and an empty inclusion path
    accepted where the leaf is itself a peak (MMR's CDDL writes `[ + bstr ]` and its prose
    allows an empty path);
  - Ed25519 (EdDSA, -8) checkpoints with no `crit` only, and `anchor.freshness` checked against
    the checkpoint's `log_size` or `issued_at`;
  - MMR's `all_ones` read as `pos & (pos + 1) == 0`.

  Left unchecked in this profile: the proofs' tree sizes against `log_size` and `prev_size`. MMR counts
  nodes, while CLL -01 describes `log_size` as entries, and known implementations write the node
  count there. Candidates for CLL -02: register the two identifiers, fix the leaf construction,
  and settle the unit of `log_size`.

  This revision adds these kinds and two pins without changing the identifier
  `evidence-interop/0` (P-1), because no revision of this profile has been published yet.
- **P-32** The lifecycle statement: its members, signing input and statement digest, one lifecycle
  link per statement in the shape of an EL link, and the five tokens. Contradiction is EL's
  `rebuts`, and there is no `contradicts` token. `disputes` is kept apart from `rebuts` by naming
  a resolving process. An EL header `supersedes` or `rebuts` link is evaluated as a statement
  issued by the record's issuer. Candidate for `draft-mih-agent-evidence-layer` -01:
  - register `amends`, `disputes` and `resolves` as new link types;
  - add the issuer rule of P-33 to `supersedes`;
  - word `disputes` and `rebuts` so that they cannot be read as one relationship. `rebuts`'s
    -00 description uses the verb "disputes".

  Until then an EL store carries the three only in a statement payload, never in a `links`
  header (§11.2.1, §11.2.2).
- **P-33** The issuer of a record, by kind, with EL records signed by their own format's producer
  signature. Countersignatures, witnesses and Receipts never make a key the issuer. Only the
  issuer, or a successor key that the trust policy names, may amend or supersede. Succession is
  transitive and one-way, and a key mapped only to the same party is not a successor. An invalid
  statement is never read as another token. Acceptance records and receipts, envelopes, refusals
  and absence records are never amended or superseded. Open: a format for succession statements,
  and whether a later revision lets a party correct records any of its keys signed (§11.2.3,
  §11.2.4).
- **P-34** Anyone may dispute or rebut, and neither changes content. A `disputes` statement names
  a resolving process. A `resolves` statement is that process's own statement, carrying the same
  `process` and an `outcome`, and it targets one `disputes` statement. The trust policy decides
  who resolves what, and same-party resolution is flagged. Open: withdrawing a dispute or
  rebuttal, appeals, and correcting a resolution (§11.2.4, §11.2.8).
- **P-35** The lifecycle properties, the rule that `issuer` counts only once the signature
  verifies, the optional acceptance of a retired key for earlier statements, and the four
  lifecycle findings, with the non-issuer finding decided before signer trust. Open: the evidence
  that a statement was signed before its key's retirement (§11.2.5).
- **P-36** The chain built from links alone; forks shown as branches and never resolved by the
  verifier; the historical claim and the latest supported state always shown together; challenges
  and dispute statuses shown, including those on earlier elements; and ineffective statements
  never shown as a correction or challenge. Lifecycle statements change no §8 status and no
  acceptance finding. Open: how a contract evaluates a corrected or disputed record, left to §11.3
  (§11.2.6). Open: a way out of a fork, and detecting equivocation without holding both
  statements (§11.2.8).
- **P-37** The A2A Agent Card extension entry: the URI is exactly the draft's Datatracker URL,
  `required` is `false`, and `params` is the manifest (§11.4.4). The URI carries no version. A2A
  says an extension URI should carry version information and that a breaking change to an
  extension needs a new URI [A2A §4.6.3]. Here versions are negotiated inside the exchange, through
  `profiles`, `drafts` and the request's `profile`. A breaking change to the carriage itself, as
  opposed to the profile or the draft, has no URI to move to. ER -01 now fixes the URI and
  `required` `false` itself and forbids any other URI (ER §10.2), so a profile revision cannot
  version it. Candidate for ER: a versioned URI under the draft's Datatracker URL, or a statement
  that the carriage never changes incompatibly.
- **P-38** The A2A request: one `Message` with exactly one `raw` `Part` holding the request octets,
  `application/cbor` or `application/json`, the extension URI in `extensions` and in
  `A2A-Extensions`, `A2A-Version` `1.0`, no `taskId`, and the request's media type in any
  `acceptedOutputModes`. A request anywhere else, or under another media type, is answered with an
  A2A error and never with an envelope or refusal (§11.4.4).
- **P-39** The A2A reply: a `Task`, never a direct `Message`; a reply Artifact with exactly one
  `raw` `Part`, sent whole when streamed; `TASK_STATE_COMPLETED` for both envelope and refusal;
  reply Artifacts found by the extension URI whatever the task state and counted by `artifactId`;
  follow-up messages in an interrupted task treated as carriage; every other ending a transport
  condition; and `TASK_STATE_REJECTED` never a refusal (§11.4.4).
- **P-40** The MCP tools `evidence_manifest` and `evidence_request`, their schemas, base64url
  carriage of the request and reply octets, `isError` false for both envelope and refusal and
  ignored when a reply is present, `structuredContent` as the only carrier read, retries with the
  same arguments, no `x-mcp-header` on `request`, the tasks extension left unpinned, arguments that
  fail the input schema never answered with a reply (a JSON-RPC error -32602 recommended), and
  every other result a transport condition (§11.4.5).
- **P-41** The manifest: its members; text-only values in sorted, duplicate-free arrays; one
  manifest served unchanged on every carriage and to every caller; no members or tokens beyond the
  listed profiles define; and the `refusal_policy` declaration as informative only (§11.4.2). ER's
  manifest also lists evidence stream identifiers. This profile leaves them out until a request
  can name a stream (P-23).
- **P-42** What discovery may and may not reveal: no counts, sizes, evidence digests, activity
  times, parties, routes, transaction references, recipient-specific derivations or conduct
  summaries; no unauthenticated enumerable index at the `retention` URI; the same discovery
  objects for every caller, with the two MCP tools listed to every caller although MCP lets a
  tool list vary by authorization; A2A tasks of this exchange visible only to their requester; and
  carriage identifiers that are unpredictable and encode no count or time (§11.4.2, §11.4.3).
- **P-43** Carriage moves the request and reply octets unchanged. The request digest is over the
  decoded octets on every carriage. Deterministic CBOR SHOULD be used across carriages. The reply
  MUST take the request's encoding and media type, media types are compared exactly, each reply
  is verified on its own, and carriage-added fields never influence the artifact (§11.4.1).
  P-37 to P-40 and P-43 were written before ER defined these bindings. ER -01 §10.1–§10.3 now
  states the same rules, and ER governs them. What each entry adds beyond ER is listed in §11.4.
- **P-44** "Exchange inquiry" names a request on the `exchange` subject, sent by one party of an
  exchange to the other. It has no message, tool, task type or extension of its own. Its subject
  is the half digest, never a transaction reference, and it does not reference the original A2A
  task or context (§11.4.6).
- **P-45** The discovery properties `manifest_form` and `manifest_consistency`. They never enter
  the mapping of §8, unknown members are `NOT_CHECKED` under a profile the verifier does not
  implement, and a consistency `FAIL` is attributable only between authenticated copies
  (§11.4.7).
- **P-46** The contract version document is one whole `evidenceContract` object valid against the
  pinned schema, and `contract_digest` covers every member present, with none added or left out.
  Numbers outside 0 to 2^53 − 1 are not allowed. `contract_ref` is built from `id` and `version` and
  compared as an exact string, never split. Open: which of two documents with one `contract_ref` and
  different digests a claim is about when no acceptance record exists. Candidate for the schema's
  next revision: forbid `@` in `id` (§11.3.7).
- **P-47** Requirement `id` values are unique within a contract version, and a contract version
  with a repeated `id` is not evaluated and gives no claims. One evaluation gives one claim per
  requirement evaluated. The schema does not enforce uniqueness (§11.3.7).
- **P-48** Under §8.1 row 7, a requirement with a condition the verifier cannot apply is `UNKNOWN`,
  never `SATISFIED`, whatever `uncertainty` says. An `uncertainty` member on an open stub does not
  change §8's defaults. Evidence counts toward a requirement that names accepted epistemic types, or
  a native `epistemic_type`, only when its own type is known and is one of them. Open: a vocabulary
  or syntax for `evidence_rule`, `independence`, `freshness`, `coverage`, `required_sources`,
  `minimum_assurance` and `required_assurance_grade`, which the schema leaves as opaque text, so
  that two verifiers reach one status (§11.3.3, §11.3.7).
- **P-49** Open: the schema has no member saying whether a requirement's evidence must exist before
  the action or may follow it. `forward_verdict` says only whether the statement can be checked
  before the action. Candidate for the schema's next revision (§11.3.3).
- **P-50** Open: a contract's `coverage` and `freshness` are not a request's coverage members, and
  no mapping between them is defined (§11.3.3).
- **P-51** Open: no contract member says when a requirement does not apply, so this revision gives
  no way to reach `NOT_APPLICABLE` (§11.3.7).
- **P-52** Open: the outcome profile has a native and an abstract shape, both
  accepted, and a claim does not record which was used. The schema states the two are not yet
  reconciled. Nor does it state what an absent `tier`, `mode` or `measurability` means (§11.3.1,
  §11.3.2, §11.3.7).
- **P-53** Until a later revision decides whether a requirement is evaluated against a record's
  historical claim or its latest supported state, lifecycle statements change no evaluation, so each
  record is evaluated as issued. Open: that choice, and what an open or upheld dispute does to a
  requirement's status (§11.3.7, P-36).
- **P-54** A refusal or envelope whose signature fails still has `responder_trust` reported on the
  key it names. The vectors read §7.2 literally, so the check runs and passes for a trusted key. No
  section states whether that report is made, or is `NOT_CHECKED` as for lifecycle statements
  (§11.2.5). The mapping is the same either way (§11.5).
- **P-55** §8.1 row 1 applies to "an envelope" with `caller_invariance` `FAIL`, but the property
  belongs to a set of envelopes. The vectors apply row 1 to every envelope in the compared set,
  including the ones whose artifact matches the others (§11.4.8, §11.5).
- **P-56** An envelope can name an identifier that differs from the one sent and that the verifier
  does not implement. Earlier revisions gave two rules for it, `FAIL` for the mismatch and
  `NOT_CHECKED` for the unknown version, which map to different rows of §8.1 (2 and 4), and left the
  order open. In v3 the mismatch decides (§3.3 step 5).
- **P-57** §7.2 and §8.1 say that `native_check`, and rows 5 and 6, apply only when "every envelope
  property" passed, while rows 5 and 6 themselves say every *required* envelope property.
  `responder_key_current` is not required, and it is `NOT_CHECKED` whenever the verifier is offline.
  The vectors read "every required envelope property" (§11.5).
- **P-58** The coverage declaration (§6.7):
  - one `coverage_declaration` per set of answers, as a member of the derivation's definition, with
    one of three kinds;
  - the rule that a valid signature never implies completeness;
  - the coverage properties, and the rule that a completeness-dependent requirement is never
    `SATISFIED` unless every applicable property is `PASS`;
  - the aggregate rule, under which an aggregate's kind is never stronger than its evidence.

  No pinned document states any of these. ER's `coverage` names an anchor, not a population
  [ER §3.2]. Candidate for ER -01 or the Evidence Bundle.
- **P-59** Open:
  - rules for `stream_interval` beyond `all_records`, for example by record type or by deal;
  - whether a profile may define kinds beyond the three, or may only refine the rule inside
    `stream_interval`;
  - a registered format for a source's population object.

  `coverage_declaration_commitment` stays `NOT_CHECKED` until a material kind shows what an anchor
  commits to (P-13). Until then, a live set that leaves out a stream passes every property that is
  checked (§6.7.3 item 3).
- **P-60** `issuer_independence` (§6.7.4). Open: the evidence that gives `PASS`, which has to show
  that two keys have distinct controllers. A controller binding [CB] cannot give it, because it
  shows the opposite: a binding that applies gives `FAIL`. Until a revision registers evidence of
  distinct controllers, a verifier reports `FAIL` or `NOT_CHECKED` only.
- **P-61** A claim copies the requirement's `out_of_scope` switch (native shapes only) and its
  `clause.effective_from` as `out_of_scope_allowed` and `applies_from` (§8.3; RES §4.2, §4.3).
- **P-62** A contract version with a `clause.effective_from` that names no calendar date is not
  evaluated and gives no claims, as for a repeated `id` (P-47; §11.3.7).
- **P-63** Open: no operation checks another party's Result against its contract document, so a
  producer's copied facts (P-61) are checkable only by re-evaluation (§11.3.7).
- **P-64** ER is pinned at -01 (posted 2026-10-29) instead of -00. A responder under this profile
  ignores ER -01's `categories` (ER §3.9) in every request, so the artifact stays a function of
  (subject, resolved anchor, derivation) and carries no category declaration (§3.3, §6.1, §6.2).
  ER makes implementing `categories` OPTIONAL and defines no category set. Candidate for a later
  revision: honor `categories` once a category-set registry exists. The re-pin keeps the
  identifier `evidence-interop/0` (P-1), because the text of this profile has not been published
  yet and the re-pin changes no signing input, byte rule, member name, status vocabulary or
  mapping. Implementations already serve `evidence-interop/0` with a manifest whose `drafts`
  lists `draft-mih-agent-evidence-request-00`. Such a responder stays conformant: a -00 request map
  is accepted unchanged under -01, which adds only `categories`, and `drafts` names the drafts
  whose request map the responder accepts (§11.4.2). The manifest `drafts` value in the vectors
  changes to `draft-mih-agent-evidence-request-01` (§11.4.2, §11.5). The `evidence_request` input
  schema's `request` pattern changes from `^[A-Za-z0-9_-]+$` to `^[A-Za-z0-9_-]*$` (§11.4.5): an
  empty string is the base64url of zero octets, which ER refuses `request_malformed` (ER §10.3).
  A responder that lists the earlier `+` pattern follows the older text of `evidence-interop/0`
  and should move to `*`. The next change of this kind takes a new identifier.
- **P-65** `evidence-interop/1` re-pins ER from -01 to -02 (posted 2026-10-31) and takes a new identifier, because -02
  adds to the refusal vocabulary and the mapping (§3.1, P-1, P-64). It changes, against
  `evidence-interop/0`:
  - §9.1 lists ten tokens: -02 adds `capacity_exceeded` and `request_unauthenticated`. §8.1 maps
    both to `UNKNOWN`, never to `WITHHELD`.
  - Load shedding is `capacity_exceeded`, outside the uniform-`policy_declined` exception, so
    `policy_declined` and `not_authorized` are statements about policy only. A requester or
    verifier may hold either against the policy the responder declared; no property does so yet
    (§6.3, §11.4.2).
  - A refusal's `reason` is checked against the tokens of the identifier its request asks for, or,
    for an identifier the verifier does not implement, against every token of those it does (§6.3).
    So `capacity_exceeded` answering a request for `evidence-interop/0` is unregistered.
  - A request with no `profile` still asks for `evidence-interop/0`. A responder that implements
    only `evidence-interop/1` refuses it `request_malformed` (§3.3 steps 2 and 4).
  - Every signed object that names the identifier (the request, the envelope, the acceptance record
    and the lifecycle statement) names `evidence-interop/1`. No other signing input, byte rule or
    member name changes.
  - The manifest's `drafts` value in the vectors is `draft-mih-agent-evidence-request-02`
    (§11.4.2, §11.5). -02 adds no request member, so a responder that accepts -01's request map
    accepts -02's, and may list both.

  `evidence-interop/0` keeps its meaning. Its text is `spec/interop-profile-v0.md` as of commit
  `1456285979bd759b7828fd3ccc4a24296074e552`, and its vectors stay where they are; the coverage
  declaration vectors (§6.7.6) are its own, since §6.7 does not change. The host profiles that
  cite `evidence-interop/0` each state whether they stay on it or re-pin.
- **P-66** ER -02's unavailable-window statements (ER §4.7) are deferred, as P-64 deferred
  `categories`. ER makes sealing one optional, so a responder under this profile that never seals
  one is conformant, and one that does is not checked on it. This revision defines no statement
  shape, signing input, registration check, property or mapping row. Its verifier takes no
  statement as input, so it holds none and maps a covered absence as any other absence: `UNKNOWN`
  (§8.1), which is no harsher than ER's "status unknown" for a covered absence [ER §4.6]. A party
  that holds a statement beside an absence is a reader under ER §4.7 and follows it directly;
  nothing here changes that. The cost: adopting §4.7 means at least a statement object, a
  registration property and a way to carry the statement into the claim, which changes §7 or §8,
  so it takes another identifier (§3.1).
- **P-67** The witness Receipt over an anchor (§6.2.2). This profile adds:
  - the identifier `cll-witness-receipt`, since CLL -01 and RFC 9942 define none for a Receipt
    over a checkpoint;
  - the leaf entry as the 32 octets of `anchor.digest`, the SHA-256 of the checkpoint in the one
    form of §6.2.1, so a Receipt covers an anchor only when the witness registered that form;
  - the Receipt form: detached payload, RFC9162_SHA256, EdDSA (-8) or Ed25519 (-19), both verified strictly, or ES256, at
    most 16 proofs, a closed set of protected labels and only `vdp` unprotected, no `crit`, and
    strict CBOR throughout, so that every verifier decides the form the same way;
  - a policy key as one of two exact SubjectPublicKeyInfo shapes;
  - the check `anchor_witnessed`, outside §7.2 and §8: any passing Receipt gives `PASS`, and a
    failing one takes nothing from it;
  - the registration time as the protected `iat` only, and the witnessed time as the earliest
    registration time of a passing Receipt, always paired with that Receipt's witness.

  Left open: carrying the kind in an envelope's `verification`, which would change §6.2.1 step 3
  and the envelope it signs; a witness countersignature; a way for a Receipt to
  say that its witness checked continuity, which CLL -04 now has [CLL §4.7] and this check does not
  read (§6.2.2); and any other Receipt profile than
  RFC9162_SHA256.
- **P-68** Strict Ed25519 verification (§5.2). RFC 8032 leaves open which verification equation a verifier uses, and so how it treats a public key
  or an R of small order. With a key of small order that a trust policy accepts, a signature exists that a lenient verifier accepts and a
  strict one rejects, so two conforming verifiers could report the same exchange differently. The
  profile therefore fixes one condition for every verifier. The rule is the capsule draft -06
  Conventions rule, cited and not pinned, as for the nesting limit (P-12). It applies to every
  signature that a check of §6, §7.2 or §11 verifies: the envelope and the refusal, the optional
  requester signature of an absence record, the checkpoint signature behind `anchor_inclusion`, the
  acceptance record and its receipt, and the lifecycle statement; the witness Receipt already says it
  (P-67). `evidence-interop/0` is frozen and states no rule. Left open: a signature inside a
  foreign object, which that object's own check decides, including the execution and producer records
  of §11.1 and §11.2, checked by their own format's method, and so the Producer Envelope of a Capsule,
  which the capsule draft does not yet make strict (#322).

- **P-69** The refusal's `policy_digest` (§6.3). ER leaves the refusal's signature format to the
  deployment [ER §4.2 item 4], and ERV A7 fixes three signed members, so a responder that wants
  to say which of its declared policies a refusal applies has nowhere signed to say it: a
  `policy_digest` beside the A7 members binds nothing once the refusal is passed on. This profile
  adds:
  - `policy_digest`, OPTIONAL, a digest (§5.2): the SHA-256 of the policy document the responder
    declares, as it publishes it;
  - the signing input of `evidence-interop/2`: the three ERV A7 members and `policy_digest` when
    present, so a refusal without one keeps the A7 bytes;
  - the signing input chosen by the identifier the request asks for, as the reasons are (P-65):
    under `evidence-interop/0` and `evidence-interop/1` a `policy_digest` stays outside the
    signature and binds nothing, and under an identifier the verifier does not implement the
    signature passes over the signing input of any identifier it implements whose rules the
    refusal meets;
  - a `policy_digest` binds the responder only when the signing input that verified includes it,
    under every identifier, so one beside a signature over the A7 members is never reported as
    the responder's;
  - a `policy_digest` not of the digest form makes `refusal_signature` `FAIL`.

  It takes a new identifier because it changes a signing input (P-1). A new identifier, not a
  rule that signs `policy_digest` whenever present, keeps every deployed `evidence-interop/1`
  verifier working: it asks for `evidence-interop/1`, so it is never sent a refusal signed over
  four members, and a refusal it already holds that carries an unsigned `policy_digest` still
  verifies. Left open: a policy format, where a relying party obtains the policy, and a property
  that compares the digest with the policy or with a commitment that names it; candidates for a
  later revision, or for the deployment that publishes the policy.
- **P-70** The HTTP location of the manifest (§11.4.2). ER's HTTP binding says a responder SHOULD
  publish a manifest and names no location, so a requester knowing only an origin had nothing to
  fetch. This profile fixes `/.well-known/evidence-manifest`, with a JCS body served as
  `application/json`, and makes the form of that response part of `manifest_form` (§11.4.7), with a
  path that belongs to an origin, not to a responder. It adds no manifest member and no outcome word
  and changes no signing input, so it fills a placeholder of §11.4.9 as `evidence-interop/1` stated it (P-1). The new MUST and
  the stricter `manifest_form` apply only to the HTTP copy of the manifest, so `evidence-interop/1`
  and `evidence-interop/0` responders and verifiers are unaffected until they re-pin to
  `evidence-interop/2` (§3.1). Left open: registering `evidence-manifest` in the IANA "Well-Known
  URIs" registry [RFC 8615]. It is not registered; until it is the name is this profile's own, and
  a later draft revision that adopts the path would carry the registration request. Also left
  open: a requester has no fixed path for a responder that shares its origin with another
  responder, since the path belongs to the origin. ER -04, unposted at this writing, adopts the path
  and carries that registration request (P-71).
- **P-71** The two members of §11.4.2 for the HTTP binding, `request_url` and `requester_auth`. A
  manifest of a responder that serves HTTP has to say where a requester POSTs and whether it
  authenticates one. ER -04 (`spec/draft-mih-agent-evidence-request-04.md`) defines both members, and
  a responder built to it lists `request_url`, which this profile's table did not have, so its
  manifest failed `manifest_form`. This profile still pins ER -02 (§3.2), which has neither, so it
  states both as its own, with -04's presence rules, as it does the manifest path (P-70). The
  presence rule and the two members belong to a manifest whose `profiles` lists
  `evidence-interop/3`; under an earlier identifier alone they are not defined. -04 also moves the
  manifest and its well-known path into the draft, requests the `evidence-manifest` registration and
  makes `profiles` OPTIONAL in ER, where this profile keeps it REQUIRED. Left open: re-pinning ER to
  a posted revision that carries the manifest, which changes more members than these two.
- **P-72** ER -04 (`spec/draft-mih-agent-evidence-request-04.md`, unposted at this writing) defines
  in the draft what this profile pins as its own: the value conventions of §5.2, the request digest
  rule of §5.1, the envelope's members and signing input (§6.2, P-7), the refusal's members and
  signing input without `policy_digest` (§6.3, P-6), and a retention commitment's members and
  signing input, which §11.4.9 leaves unfilled: `evidence_stream`, `subject` (`record`, `exchange`
  or `range`), `until`, optional `answers_within`, `route` and `principal`, and `responder` and `sig`,
  signed over every member but `sig`. Its signing inputs are those of §5.1, so every envelope in
  `vectors/evidence-request/` and `vectors/interop-profile-v3/`, and every refusal there that does
  not sign `policy_digest`, verifies under either text unchanged. A refusal that signs
  `policy_digest` (`refusal-policy-digest-signed`,
  `refusal-unimplemented-identifier-policy-digest-signed`) verifies under ER -04 only for a
  verifier that implements `evidence-interop/2`: ER -04 accepts a signature over the input of a
  profile the verifier implements, as §6.3 does, and a verifier implementing ER alone checks the
  three ERV A7 members. It also drops the manifest's `retention` member and adds `answers_within`, and
  ties a chargeable absence to the commitment's answer time.

  Nothing changes in `evidence-interop/2`: it still pins ER -02 (§3.2), §5.2, §6.2 and §6.3 stay as
  written, and the vectors are unchanged. When a profile revision re-pins ER to a posted revision
  that carries these sections, it replaces the §5.2 rows, the §6.2 and §6.3 member tables and the
  request digest row of §5.1 with citations of that revision, keeping `policy_digest` (P-69) and
  `profile` as its own additions, and adopts the commitment shape and the manifest changes. Under
  §3.1 and §3.2 that re-pin takes a new identifier: `evidence-interop/2` is published (release notes
  in `CHANGELOG.md`), adopting a new ER revision is a new identifier after first publication
  (§3.2), and dropping the manifest's `retention` member changes a member name (§3.1). Replacing a
  restated table with a citation of the same bytes would not on its own.

- **P-73** The Receipt `alg` -19 (§6.2.2). RFC 9864 registers -19 as the fully specified Ed25519
  algorithm beside the polymorphic EdDSA (-8). A Receipt MAY carry `alg` -19 beside -8 and -7: a
  witness policy key for either is the same Ed25519 key, and -19 is held to the same strict
  verification as -8. The signing-input construction (RFC 9052 §4.4) is unchanged, and the
  protected header, whichever `alg` it holds, is what is signed. No canonical byte rule, member
  name, status or §8 mapping changes, so this keeps `evidence-interop/2` (§3.1). The checkpoint
  statement's `alg` rule (§6.2.1 step 8, `NOT_CHECKED` for any `alg` but -8) and the Producer
  Envelope's algorithm set are unchanged, and neither admits -19.
  `evidence-interop/2` was already published when this entry was added. A verifier implementing the
  previous Receipt form reports `FAIL` for a Receipt with `alg` -19; one implementing this revision
  applies §6.2.2 to it.
  `anchor_witnessed` is outside the §8 mapping, so the mapped result is the same under either. A
  witness SHOULD NOT issue -19 until the verifiers its relying parties use accept it.
- **P-74** `evidence-interop/3` re-pins CLL from -01 to -04 and MMR to the revision CLL -04 cites. A
  checkpoint of one revision does not verify under the other, so it takes a new identifier (P-1). It
  changes, against `evidence-interop/2`:
  - A commitment is the peaks concatenated, not a CBOR array of them, `log_size` and `prev_size` are
    MMR node counts, `leaf_count` is checked when present, and the consistency proof is a claim of the
    checkpoint, checked against both sizes (§6.2.1 steps 7 and 12). This settles what P-31 left
    unchecked. The kind `cll-consistency-proof` is gone.
  - The four algorithms of [CLL §4.1] are checked. A policy gives an ML-DSA key's public key, because
    a checkpoint carries only its identifier; a key the policy cannot resolve is `INCONCLUSIVE`
    (§6.2.1 steps 8 to 10). The envelope and the refusal stay Ed25519.
  - `record_payload/1` has a method for `anchor_inclusion` and the kinds `record-preimage` and
    `record-header`, which this profile names because ER -05 names none (§6.2.3). An empty payload is
    an artifact of zero octets.
  - A request with no `profile` asks for no revision and is refused `request_malformed`, with a
    `detail` that says why and lists the supported identifiers (§3.3 step 2). Before, it asked for
    `evidence-interop/0`.
  - An envelope naming another identifier than the one sent is a mismatch before it is an unknown
    version (P-56).
  - The manifest gains `request_url`, required when it lists `http`, and `requester_auth`, so
    `manifest_form` can differ for the same manifest (§11.4.2, P-71).
  - Every signed object that names the identifier names `evidence-interop/3`. The signing inputs, the
    refusal's included, are those of `evidence-interop/2`.

  The superseded revisions keep their text. A verifier built from this one reports `profile_version`
  as `NOT_CHECKED` for an envelope of theirs that answers a request for it, and never reads the older
  checkpoint form.
- **P-75** The leaf value is that of [CLL §3], which also commits the entry's position and an
  empty-metadata digest (§6.2.1). The superseded revisions read the leaf SHA-256(0x00 || E), and an
  inclusion proof under one leaf does not verify under the other, so an answer from a log written
  with the older leaf fails `anchor_inclusion` under this revision. One log has one leaf, so such a
  log is continued with the older leaf, and only a log started with this one answers under
  `evidence-interop/3`.
- **P-76** One obligation shape (§11.3.2). The schema the superseded revisions pin accepts an
  obligation requirement in two shapes, the native, pack-declared one and an abstract one, and states
  that the two have not been reconciled; P-52 left that open. The native shape was ruled the one
  obligation shape on 2026-10-05. This revision:
  - pins EC to `schemas/evidence-contract-v0.json` in this repository, the capsule-engine copy with
    its `$id` changed and `requirementObligationGeneric` dropped from the schema's `$defs` and from
    `$defs/requirement`, so an entry of `requirements` matches one of eight shapes;
  - so refuses an obligation requirement that carries `clause_ref` without `evidence_rule` and
    `clause`, which the superseded revisions accept;
  - leaves the outcome profile's two shapes as they are. P-52 stays open for them, and for what an
    absent `tier`, `mode` or `measurability` means.

  The change narrows what a valid contract is, so it is part of a new identifier (§3.2). It changes no
  signing input, canonical byte rule, member name, status word or §8 mapping. The text, the schema
  change and the vectors are those Steven Mih proposed for `evidence-interop/2` in pull request 649.

## References

- `draft-mih-agent-evidence-request-02`,
  <https://www.ietf.org/archive/id/draft-mih-agent-evidence-request-02.txt>, SHA-256
  `ee5e2b90bda08fd956c271f512b52f4a834bcff3a1cae0144f644f5955bef948` (Internet-Draft, work in progress); source
  `spec/draft-mih-agent-evidence-request-02.md`.
- `draft-mih-agent-evidence-request-05`, not posted, `spec/draft-mih-agent-evidence-request-05.md`,
  SHA-256 `af7d505334dfca7bb322d15160884aafd3f9c2262a876ae77601538fa6fbb957`, "The Record Payload" only.
- Superseded by this profile: Minimum Evidence Interoperability Profile v0 (`evidence-interop/0`,
  `spec/interop-profile-v0.md`), v1 (`evidence-interop/1`, `spec/interop-profile-v1.md`) and v2
  (`evidence-interop/2`, `spec/interop-profile-v2.md`).
- `draft-mih-agent-evidence-request-00`, `spec/draft-mih-agent-evidence-request-00.md`, the
  revision ERV is written against (Internet-Draft, work in progress).
- `vectors/evidence-request/` and its `README.md` readings A1–A14.
- `draft-mih-agent-disclosure-envelope-00`, `spec/draft-mih-agent-disclosure-envelope-00.md`
  (Internet-Draft, work in progress).
- `draft-mih-agent-settlement-records-00`, `spec/draft-mih-agent-settlement-records-00.md`
  (Internet-Draft, work in progress).
- `draft-mih-agent-bilateral-attestation-02`, `spec/draft-mih-agent-bilateral-attestation-02.md`
  (Internet-Draft, work in progress).
- `draft-mih-agent-evidence-layer-00`, `spec/draft-mih-agent-evidence-layer-00.md`
  (Internet-Draft, work in progress).
- `draft-mih-sokolov-scitt-payload-binding-05`,
  <https://www.ietf.org/archive/id/draft-mih-sokolov-scitt-payload-binding-05.txt>, SHA-256
  `938073e7ce4f4289ca6d45bebac0b319f2a701804eac5c32203124e65f2fb4fa`, Section 4.4, as cited by SR
  §8 (Internet-Draft, work in progress).
- `draft-mih-sato-agent-accountability-composition-01`,
  <https://www.ietf.org/archive/id/draft-mih-sato-agent-accountability-composition-01.txt>, SHA-256
  `05f8a9b3d9281bb3c6d9022d0798b5f7496b533503a76bf1a057d2cb63f8bf00` (Internet-Draft, work in
  progress).
- `draft-mih-zhang-agent-disclosure-bundle` (Internet-Draft, work in progress).
- `draft-mih-scitt-checkpointed-local-log-04`,
  <https://www.ietf.org/archive/id/draft-mih-scitt-checkpointed-local-log-04.txt>, SHA-256
  `ccde1cfe401aaef1f51e6e231346c66fab345f33ed6c347f4bab32f3f9974ff5` (Internet-Draft, work in
  progress).
- `draft-ietf-scitt-receipts-mmr-profile-01`,
  <https://www.ietf.org/archive/id/draft-ietf-scitt-receipts-mmr-profile-01.txt>, SHA-256
  `5d8e56915bc1598adae6104cda7346871afe1a0eea352e56275a37c3638f0116` (Internet-Draft, work in
  progress).
- Agent2Agent (A2A) Protocol Specification v1.0.1,
  <https://github.com/a2aproject/A2A/blob/v1.0.1/docs/specification.md>, and
  `specification/a2a.proto` at the same tag.
- Model Context Protocol specification, revision 2026-07-28,
  <https://modelcontextprotocol.io/specification/2026-07-28>.
- Evidence Result v0, `spec/evidence-result-v0.md`.
- Controller Binding v0, `spec/controller-binding-v0.md`.
- Evidence Contract v0 schema, `evidence-contract-v0.json`.
- RFC 2119, RFC 8174 (BCP 14); RFC 3339; RFC 4648; RFC 8032; RFC 8259; RFC 8615; RFC 8785; RFC 8949; RFC 8392; RFC 9052; RFC 9110; RFC 9162; RFC 9597; RFC 9864; RFC 9942.
