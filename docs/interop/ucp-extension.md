# A UCP extension that links a purchase to its evidence records

**Status:** Non-normative design note. It changes no AAC specification, no Internet-Draft and
no UCP text, and it registers nothing. It proposes one UCP extension under the
`org.agentactioncapsule.*` namespace and the rules a party follows to use it. Publishing the
extension's schema at its authority host, or proposing it to UCP, is outside this note.
**Issues:** agent-action-capsule#801 (the extension), agent-action-capsule#1000 (version
`2026-12-16`: protocol-neutral records, the proof link and the seller's History card link).
**UCP read:** `Universal-Commerce-Protocol/ucp`, release `v2026-08-25`, commit
`87dd4b1fcff9105d68173120897237fa784c74ef` (see [section 1](#1-what-was-read)).
**ACP read:** `agentic-commerce-protocol/agentic-commerce-protocol`, API version `2026-04-17`, at
the commit `spec/adapters/acp-v0.md` §1 pins (see [section 15](#15-the-same-records-under-acp)).
**Version:** `2026-12-16`. It replaces `2026-12-06`; [section 16](#16-versions) says what
changed and how a reader treats records linked under the earlier version.

## Summary

Any merchant and any buyer agent that speak UCP can use this extension to tie a purchase to
the evidence records each side keeps about it. It links four things: the approval proof for the
order when there is one (an AP2 mandate under UCP), the merchant's sealed terms, the deal, and
the post-purchase events (shipped, delivered, returned, refunded). A return then reaches the
buyer's records with the same deal id as the checkout.

The records it links name no commerce protocol. The same terms, deal and order entry records
serve a purchase carried by UCP and one carried by ACP, and one set of record rules checks both
([section 15](#15-the-same-records-under-acp)). Only the deal record says which protocol carried
the purchase. Each deal, delivery and return record can also link to a proof file that holds
witness stamps and countersignatures added later ([section 13](#13-proof-files)), and the
merchant's profile can link to its own History card ([section 14](#14-the-merchants-history-card)).

The extension adds as little as possible to UCP:

- The buyer's consent proof is UCP's own AP2 Mandates Extension, unchanged.
- The merchant's signature over its terms is AP2's `merchant_authorization`, unchanged. It
  already covers every checkout member except `ap2`, including this extension's member.
- Records are AAC capsules referenced by digest, in the typed digest shape AAC capsules already
  use. Their signing key is published in the merchant's UCP profile `keys[]`. The extension adds
  no cryptography.
- Discovery is an ARD entry that carries the AAC evidence commitment as its attestation,
  unchanged.

What the extension does add: a deal id, references to the terms and deal capsules, one record
reference per order event, an optional proof file link on the deal and on each order event
record, an optional pointer to the buyer's history card, and a business profile entry that says
which card form the merchant's terms read and, optionally, where the merchant's own History card
and Evidence Request endpoint are. It carries no scores, ratings, limits or verdicts.

## 1. What was read

| Item | Value |
|---|---|
| Specification | Universal Commerce Protocol, <https://github.com/Universal-Commerce-Protocol/ucp> |
| Release | `v2026-08-25` |
| Commit | `87dd4b1fcff9105d68173120897237fa784c74ef` |
| Validator | `ucp-schema` 1.4.1, <https://github.com/Universal-Commerce-Protocol/ucp-schema>, `6dd2a613d38828c97dca723bdb9ccfc79b2a7e80` |
| ARD | v0.91, <https://agenticresourcediscovery.org/spec/>, dated 2026-08-26, read 2026-12-06 (UTC) |
| Read on | 2026-12-06 (UTC) |

**The tag moved.** Release `v2026-08-25`, tag since re-pointed upstream to `87dd4b1f`, to include backports
(annotated tag `1c225995`: "update release tag to include rich media variants and backported
fixes (#838, #871, #878, #886, #941)"). The tag first named `cd78fb38`, the commit that
`spec/adapters/ucp-v0.md` and `vectors/adapters/ucp/` cite. UCP allows this: a dated release
"works like a long-term-support channel" whose backports "amend the published `D` snapshot in
place" (overview §Component Versioning and Release Snapshots, lines 3696-3706). This note
therefore pins the commit, not the tag. Every schema it composes with is byte-identical at the
two commits: `shopping/checkout.json`, `shopping/order.json`, `common/payment_ap2_mandate.json`,
`profile.json`, `capability.json`, `service.json`, `ucp.json` and the types they reference, none
of which is a media type or `cart.json`. The diff touches only the media type schemas,
`cart.json`, documentation pages (overview, catalog, getting started, schema authoring) and build
files (`mkdocs.yml`, `main.py`, `package.json`, `package-lock.json`, the spelling list). The
adapter's citation of the old commit is tracked in agent-action-capsule#802.

Citations give the file, relative to the UCP repository, the section heading and the lines at
the pinned commit:

- overview: `docs/specification/overview/index.md`
- AP2: `docs/specification/payment/extensions/ap2-mandates.md`
- order: `docs/specification/shopping/order/index.md`
- signatures: `docs/specification/signatures.md`
- schemas: `source/schemas/...`

## 2. The UCP rules that fix the shape

Each row is one of the six proposed items of #801, the UCP rule that bears on it, and what
follows. The State column says which part UCP's text confirms and which part is this
extension's own rule. UCP is silent on the extension's own rules, so they are proposals.

| # | Proposed item | UCP rule (file, section, lines) | What follows | State |
|---|---|---|---|---|
| 1 | Reuse AP2 for consent, add only what UCP lacks | AP2 §Business Profile Advertisement, lines 61-99: the extension is `dev.ucp.common.payment.ap2_mandate`, extending `dev.ucp.shopping.checkout`. §Activation and Session Locking, lines 107-117: once negotiated, every checkout response carries `ap2.merchant_authorization`, and `complete_checkout` needs `ap2.checkout_mandate`. §Business Authorization, lines 158-219: the signature is a detached JWS over the checkout "minus ap2". §Mandate Structure, lines 230-232: the checkout mandate contains the full checkout response, `merchant_authorization` included. §Business Verification, lines 411-445: the merchant checks that the embedded checkout matches the session "(id, totals, line items)". | The mandate link needs no new field. The merchant's signature already covers this extension's member in a checkout response. The extension adds its own member to the terms-match check (section 4). | Confirmed. The name is `dev.ucp.common.payment.ap2_mandate`, not `dev.ucp.shopping.ap2_mandate`. The added check is proposed. |
| 2 | Business profile at `/.well-known/ucp` declares the extension, the card form and the sealed terms digest | overview §Profile Structure, lines 472-506, and §Business Profile, lines 508-676: profiles carry `ucp.capabilities` and `keys[]`. §Extensions, lines 276-293: an extension declares `extends`. `source/schemas/ucp.json` `$defs/entity` (`config`, lines 97-101): "Entity-specific configuration. Structure defined by each entity's schema." `source/schemas/capability.json` `$defs/business_schema`, line 36. | The card forms, the sealed terms reference and the record key go in the capability entry's `config`. This extension's schema defines its shape (section 3). | Placement confirmed. The `config` members are proposed. |
| 2a | Naming | overview §Naming Convention, lines 50-71: every capability name "**MUST** use the format `{reverse-domain}.{service}.{capability}`". §Governance Model, lines 197-207: `org.{org}.*` belongs to `{org}.org`, and vendors "**MUST** use their own reverse-domain namespace". | The name is `org.agentactioncapsule.shopping.evidence_link`. | Confirmed. |
| 2b | Schema URL authority | overview §Authority Binding, lines 73-97, §Derivation algorithm, lines 99-173, §Enforcement, lines 175-195: the `schema` URL's host, labels reversed, must equal the name or be a label-aligned prefix of it. A platform "**MUST NOT** fetch" a schema that fails and "**MUST** reject the entity". No redirects. | The schema is served from `https://agentactioncapsule.org/...` (reversed `org.agentactioncapsule`, a prefix of the name). Until it is published there, a UCP platform cannot fetch it and will not activate the extension. | Confirmed. Publishing is outside this note. |
| 3 | Checkout: an optional buyer card pointer; the response carries the merchant's signed terms and a deal id | overview §Schema Composition, lines 324-379: an extension's schema has one `$defs` entry per parent in `extends`, keyed by the parent's full name, composed with `allOf`. `source/schemas/shopping/checkout.json` line 17: `additionalProperties: true`. AP2, as in row 1. | The checkout gains one member. Its request half holds the optional card pointer. Its response half holds the deal id and the terms reference, inside the content `merchant_authorization` signs. | Composition confirmed. The member's name and contents are proposed (section 4). |
| 4 | Order events each carry the deal id and their record digest | order §Key Concepts, lines 27-50, and §Adjustments, lines 115-128: a return or refund is an `adjustments[]` entry (open `type`, for example `return`, `refund`), and an adjustment may be updated in place. §Fulfillment Events, lines 93-101: shipments are `fulfillment.events[]` (open `type`, for example `shipped`, `delivered`). §Events, lines 673-699: the webhook payload is "the full order entity", not one event. §Guidelines, lines 797-812. `source/schemas/shopping/types/adjustment.json` and `fulfillment_event.json`, lines 7-12: each requires an `id`. | UCP has no separate return schema and no per-event message. The order gains one member: the deal id once, and one record reference per fulfillment event id or adjustment id (section 5). | The UCP facts are confirmed. The issue's "returns schema" does not exist in UCP. The member is proposed. |
| 5 | Records are AAC capsules referenced by digest, no new cryptography | (AAC) `draft-mih-scitt-agent-action-capsule-06` §Cross-record references: a reference is `{type, digest_alg, digest}`, and for a capsule `type` is `agent-action-capsule`, `digest_alg` is `SHA-256` and `digest` is the `capsule_id`. overview §Profile Structure, lines 487-499: profile `keys[]` is a JWK Set and admits Ed25519 (`OKP`). `source/schemas/profile.json` `$defs/jwk_public_key`, line 11: the `kty`, `crv` and `alg` vocabularies are "OPEN", and an unsupported key "**MUST NOT** cause whole-profile rejection". | References reuse that shape unchanged. The capsules' signing key, Ed25519 or ML-DSA, is a `keys[]` entry (section 6). What each capsule commits to is this extension's rule (section 6). | The reference shape is confirmed (AAC text), and so is that `keys[]` admits other key types (UCP text). Publishing an ML-DSA key there as a record key, and the record contents, are proposed. |
| 5a | Webhook signing | order §Webhook Signature Verification, lines 727-791: RFC 9421 signature with `Content-Digest` (RFC 9530) over the raw body, key from the business profile's `keys[]`. signatures §REST Binding, lines 393-422: "`Content-Digest` is computed over raw bytes". | The order member travels inside the signed webhook body, so the webhook signature covers it. The extension adds nothing to webhook signing. | Confirmed. |
| 6 | Discovery: an ARD entry points to the UCP endpoint and to the seller's commitment | ARD v0.91 §4.2: an entry carries `identifier`, `displayName`, `type` ("Artifact type as an IANA Media Type") and exactly one of `url` or `data`. §4.3: `url` references the artifact document. (AAC) `spec/bindings/evidence-commitment-carriers-v0.md` §5.1: the commitment goes in `trustManifest.attestations[]`. overview §Profile Structure, line 475: "Businesses publish their profile at `/.well-known/ucp`". | The ARD entry's artifact is the business profile: `url` is the business's `/.well-known/ucp`, `type` is `application/json` (UCP registers no media type for a profile). The attestation is the carrier entry of §5.1, unchanged and opt-in as that document's §1 says, verified by its §6. | ARD and carrier rules confirmed. Using the UCP profile as the entry's artifact, and `application/json` as its type, is proposed. |

## 3. The extension and its profile entry

**Name and parents.** `org.agentactioncapsule.shopping.evidence_link`, with
`extends: ["dev.ucp.shopping.checkout", "dev.ucp.shopping.order"]` in both profiles. UCP allows
more than one parent (overview §Multi-Parent Extensions, lines 295-322), and lets the extension
"define different fields for each capability it extends". In negotiation the extension stays
active if at least one parent is in the intersection (§Intersection Algorithm, step 3, lines
1049-1053).

**In a response** the extension's capability entry names only the parent that response belongs
to: `dev.ucp.shopping.checkout` in a checkout response, `dev.ucp.shopping.order` in an order
webhook or `get_order` response. UCP selects for each response only the capabilities relevant
to its operation (§Response Capability Selection, lines 1346-1373). It does not say whether a
response repeats a multi-parent extension's full `extends`. UCP's validator rejects a response
whose entry names a parent the response does not carry (`ucp-schema` 1.4.1, `src/compose.rs`,
lines 448-460, "references unknown parent"). Naming one parent per response is this
extension's rule.

**Version and dependencies.** A third-party extension carries its own date version and never
ties it to `ucp.version` (overview §Third-party extensions, lines 3725-3743). This one is
`2026-12-16`. Its schema declares only `requires.protocol.min` `2026-08-25` (§Version
Requirements, lines 381-440). It declares no `requires.capabilities`. UCP checks those
constraints after negotiation, against the selected capability versions (lines 427-438). A
constraint on a parent that was not selected would exclude the extension, which would undo the
multi-parent rule for a platform that negotiates only checkout or only order. The keys of
`requires.capabilities` "**MUST** be a subset of the extension's `$defs` keys", so the extension
could not require AP2 in any case. It works without AP2, but then nothing signs its checkout
member ([section 8](#8-what-each-party-can-check)).

**Schema URL.** `https://agentactioncapsule.org/ucp/2026-12-16/schemas/evidence_link.json`.
The repository copy is `schemas/ucp-extension-v1.json`. The `2026-12-06` schema stays published
at its own URL and in `schemas/ucp-extension-v0.json`, unchanged ([section 16](#16-versions)).

**Profile entry** (business profile, under `ucp.capabilities`):

```json
"org.agentactioncapsule.shopping.evidence_link": [
  {
    "version": "2026-12-16",
    "spec": "https://github.com/action-state-group/agent-action-capsule/blob/main/docs/interop/ucp-extension.md",
    "schema": "https://agentactioncapsule.org/ucp/2026-12-16/schemas/evidence_link.json",
    "extends": ["dev.ucp.shopping.checkout", "dev.ucp.shopping.order"],
    "config": {
      "record_kids": ["records-2026"],
      "card_forms": ["standard_history/5"],
      "sealed_terms": {
        "type": "agent-action-capsule",
        "digest_alg": "SHA-256",
        "digest": "<capsule_id of the standing terms capsule>",
        "uri": "https://shop.example/records/terms-standing.json",
        "document_uri": "https://shop.example/terms/standing.json"
      },
      "history_card": {
        "form": "standard_history/5",
        "uri": "https://shop.example/history/card.json"
      },
      "evidence_requests": { "uri": "https://shop.example/evidence" }
    }
  }
]
```

- `record_kids` (required): the `kid`s of the entries in the profile's `keys[]` whose keys sign
  the merchant's capsules. Each must name an `OKP` / `Ed25519` key or an ML-DSA key
  ([below](#ml-dsa-record-keys)). On a routine rotation, including a move from Ed25519 to
  ML-DSA, the merchant adds the new key and keeps the old one listed for as long as records it
  signed are relied on. Removing a key from `keys[]` revokes it (section 6).
- `card_forms` (optional): the answer forms that the merchant's terms read, as registered in the
  AAC registry (`spec/REGISTRY.md`, answer forms) or defined by their own specification
  (`standard_history/5` is defined in the company copy of `standard-history-v0.md`). A merchant that reads no card leaves it out.
- `sealed_terms` (required): the capsule that seals the merchant's standing terms file, with
  `document_uri`, where the file itself is served. A platform can fetch and check both before it
  creates a checkout (section 6).
- `history_card` (optional): the merchant's own History card. `form` is the card's answer form
  and `uri` serves the card's signed answer ([section 14](#14-the-merchants-history-card)).
- `evidence_requests` (optional): `uri` is the merchant's Evidence Request endpoint
  (`draft-mih-agent-evidence-request`), where a buyer asks for more than the card. Either of
  `history_card` and `evidence_requests` may be present without the other.

UCP's `config` accepts any object (`ucp.json`, lines 97-101). The extension's schema gives this
one its shape (`$defs/business_config`), and a reader checks it against that schema. A platform
profile lists the extension with `version`, `spec`, `schema` and `extends`, and no `config`.

### ML-DSA record keys

An ML-DSA record key is a `keys[]` entry in the public JWK form of RFC 9964:

```json
{ "kid": "records-2027", "kty": "AKP", "alg": "ML-DSA-65", "use": "sig",
  "pub": "<base64url of the 1952-byte public key>" }
```

- `kty` is `AKP` and `alg` is `ML-DSA-65` or `ML-DSA-87`.
- `pub` is the public key in base64url: 1952 bytes for `ML-DSA-65`, 2592 for `ML-DSA-87`.
- The entry never carries `priv`, the private key member of RFC 9964. UCP's profile schema does
  not list it among the members it forbids.
- `kid` is only the name `record_kids` uses. It is not the record's `key_id`
  ([section 6](#6-what-the-records-commit-to)).

An earlier text of this note allowed only Ed25519 record keys, and a reader built to it does not
attribute an ML-DSA record. It may also reject the whole `config` of a profile whose
`record_kids` names an ML-DSA key, which affects the merchant's Ed25519 records too. A merchant
lists an ML-DSA key only once the readers it relies on implement this form.

## 4. The checkout member

The extension adds one top-level member to the checkout, named with the extension's full name:
`org.agentactioncapsule.shopping.evidence_link`. UCP's own extensions use short member names
(`ap2`, `discounts`), and UCP states no rule for a vendor extension's member name. A short name
such as `evidence` could collide with another vendor's. The full name cannot, because the
namespace is ours (overview §Authority Binding, line 75: reverse-domain names are
"collision-safe identifiers"). This choice is a proposal.

**Request half** (`create_checkout`, `update_checkout`; omitted on `complete_checkout`),
optional:

```json
"org.agentactioncapsule.shopping.evidence_link": {
  "buyer_card": {
    "form": "standard_history/5",
    "digest_alg": "SHA-256",
    "digest": "<SHA-256 of the RFC 8785 form of the card>",
    "expected_pin": "<the anchor the card covers>",
    "uri": "https://buyer.example/evidence"
  }
}
```

`uri` is the buyer's Evidence Request endpoint (`draft-mih-agent-evidence-request`), the one
place the merchant asks for the card. `expected_pin` is the anchor the merchant puts in that
request's `coverage` (the company copy of `standard-history-v0.md` §3). It cannot be derived from the card's
digest. The buyer agent decides whether to send a card. The member is never required, and a merchant
that requires it to complete a checkout is outside this extension. `form` must be one of the
merchant's `card_forms`. UCP's `signals` cannot carry it, because "signal values **MUST NOT**
be buyer-asserted claims" (overview §Signals, line 3315).

**Response half** (every checkout response once the merchant has assigned a deal id):

```json
"org.agentactioncapsule.shopping.evidence_link": {
  "deal_id": "deal-7f3a1c",
  "terms": {
    "type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": "<capsule_id>",
    "uri": "https://shop.example/records/terms-standing.json",
    "document_uri": "https://shop.example/terms/standing.json"
  },
  "buyer_card": { "...": "echoed from the request, when the merchant read it" }
}
```

- `deal_id`: an identifier the merchant assigns to this deal, unique within its business
  profile. The pair (business profile URL, `deal_id`) is the join key between the merchant's
  UCP messages and both sides' records. It is opaque: a reader compares it and never parses
  it.
- `terms`: the capsule of the terms this deal is made on. It is the profile's `sealed_terms`,
  or a per-buyer terms capsule that cites it.
- `buyer_card`: the card pointer as the buyer sent it, echoed when the merchant read the card.

**The buyer authorizes these values.** With AP2 negotiated, the checkout mandate embeds the
checkout response the platform presented for consent (AP2 lines 230-232), and the merchant
compares it with the session (AP2 lines 411-445). An extension rule extends that comparison:

1. The merchant assigns `deal_id` and `terms` no later than the response it marks ready for
   completion, and never changes either afterwards in that session.
2. At `complete_checkout` the merchant rejects the request unless the extension's member in the
   mandate's embedded checkout equals the session's (UCP's own error, `mandate_scope_mismatch`,
   in `payment_ap2_mandate.json` `$defs/error_code`).
3. The completed checkout response carries the same member.
4. The platform checks the same before presenting the checkout for consent.

The buyer's mandate therefore covers the deal id, the terms reference and the echoed card
pointer, and the merchant's `merchant_authorization` covers them on every response. No new
signature is added.

**The history card is the buyer's claim, not yet the buyer's record.** A card is
recipient-free and anyone can copy one, even with its responder's valid signature. A matching
digest and a valid form show only that the pointer names that card. The echo under the mandate
shows that this buyer offered it. The merchant asks `uri` for the card by an Evidence Request
and verifies the answer as that draft and the card's form require (the company copy of `standard-history-v0.md`
§3 separates the card from its signed answer). Before it relies on the card as this buyer's
history, the merchant must establish that the answering responder is the buyer or acts for the
buyer. How it establishes that is outside this extension. Until it has, and for a card it cannot
fetch or verify, the merchant treats the buyer as having sent no card, and the checkout proceeds
without it.

**Why the checkout carries a deal id, not the deal capsule.** The deal capsule commits to the
completed checkout ([section 6](#6-what-the-records-commit-to)), so its digest cannot sit inside
that checkout. The checkout carries the deal id. The deal capsule, made after the checkout
completes, carries the same deal id, and the order references it.

**Why not UCP's own ids.** `checkout.id` and `order.id` are the business's handles, and
`order.checkout_id` links an order to its checkout "for reconciliation"
(`source/schemas/shopping/order.json`, line 47). They are kept and used unchanged: the example
checks that `order.checkout_id` equals the checkout's `id` and that the order's `id` is the one
the completed checkout named. But the deal records live outside UCP, and UCP says nothing about
how long its ids stay unique. A deal id the merchant assigns for the records, carried by both
UCP and the capsules, lets either side find the records without holding the checkout. The gap
is that UCP has no identifier for the agreement the records are about.

**Terms and UCP policies.** UCP's `policies[]` can carry custom types with type-specific fields
and a `url` (overview §Policies, lines 3078-3093), so a policy could hold a terms locator and
digest. The extension still uses its own `terms` member, for two reasons. The member exists only
when the extension was negotiated, and it has one meaning: the capsule the deal is made on. A
policy instead applies per response node by longest-prefix match, and a platform that does not
know its type presents it from its description (lines 3119-3187). The merchant keeps presenting
its buyer-facing terms through `policies[]` and `links[]` as UCP describes. Presenting a policy
is optional for a platform. When a term must be shown to the buyer, the merchant emits the
`messages[]` warning with `presentation: "disclosure"` that UCP requires for it (overview
§Presenting policies, lines 3171-3187). Neither a policy entry nor the `terms` reference
replaces that warning.

## 5. The order member

Every order webhook body, and every `get_order` response, carries the full order. The member
appears on an order created by a checkout that carried the extension's member, with the same
deal id, and only in a message to a recipient that negotiated the extension:

```json
"org.agentactioncapsule.shopping.evidence_link": {
  "deal_id": "deal-7f3a1c",
  "deal": { "type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": "<capsule_id>",
            "uri": "https://shop.example/records/deal-7f3a1c.json",
            "proofs": "https://shop.example/records/deal-7f3a1c.proofs.json" },
  "records": [
    { "target": { "kind": "fulfillment_event", "id": "evt_2" },
      "record": { "type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": "<capsule_id>",
                  "uri": "https://shop.example/records/deal-7f3a1c-evt_2.json",
                  "proofs": "https://shop.example/records/deal-7f3a1c-evt_2.proofs.json" } },
    { "target": { "kind": "adjustment", "id": "adj_1" },
      "record": { "type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": "<capsule_id>",
                  "uri": "https://shop.example/records/deal-7f3a1c-adj_1.json" } }
  ]
}
```

- `deal_id`: equal to the checkout's. This is what takes a return to the buyer's records under
  the same deal id.
- `deal`: the deal capsule, once it exists.
- `proofs` (optional, on `deal` and on each entry's `record`): an HTTPS URL that serves the
  record's proof file ([section 13](#13-proof-files)). Like `uri`, it is a locator and not part
  of the reference's identity. It carries no digest, so a stamp or countersignature added to the
  file later changes neither this order member nor the record. A merchant that keeps no proof
  file for a record leaves it out.
- `records`: one entry per fulfillment event or adjustment that the merchant sealed a record
  for. `target.kind` is `fulfillment_event` (an entry of `fulfillment.events[]`) or
  `adjustment` (an entry of `adjustments[]`). `target.id` is that entry's `id`. At most one
  entry names a given `(kind, id)`. `record` is the record for the entry's state in this snapshot. Each snapshot repeats the earlier entries: UCP sends full
  snapshots, and its event and adjustment logs are append-only by preference (order lines
  27-50).

**The return.** A return is an adjustment with `type` `return` (order §Adjustments). Its
record entry points to the merchant's capsule for the return, which carries the same deal id
and commits to the adjustment exactly as the snapshot shows it, status included. A buyer agent
that keeps records files the return under the deal id it already holds from the checkout.

**Updated entries.** UCP lets a business update an adjustment in place, for example a `return`
moving from `pending` to `completed` (order lines 47-50). The merchant then seals a new record
for the new state, and the snapshot's entry points to it. The extension states only the latest
revision per entry: a reader checks each record against the entry exactly as the same snapshot
shows it (section 6), so a record for the pending return never matches the completed return.
Ordering records across snapshots is not part of this extension. A reader that receives an older
snapshot after a newer one sees an older, self-consistent state, and orders snapshots by its own
means. UCP's `Webhook-Timestamp` is not used to order records.

**Which order.** UCP's own checks apply first. The webhook's signer must be the business the
order was placed with, and its order id must be that business's order (order §Verification
(Platform), Authorization, lines 780-790). The order's `id` is the one the completed checkout's
`order` member named. The request goes to the `webhook_url` from the platform's order capability
`config` (order §Webhook URL Configuration, lines 701-725). The extension adds no check in their
place.

**Without the checkout.** UCP keeps the extension active when only the order parent is
negotiated, and a buyer can read an order another platform originated (order §Get Order,
Authorization, lines 576-606). A reader that does not hold the originating checkout can still
check the webhook or response signature, each record capsule, and the links among them. It
cannot show that the buyer authorized the deal id or the terms.

**Joining an order to a held checkout.** A reader that holds the completed checkout joins an
order to it only when all of these hold: the order's `id` is the one the checkout's `order`
member named, its `checkout_id` is the checkout's `id`, its member's `deal_id` is the
checkout's, its `deal` capsule commits to that completed checkout (section 6), and every entry
record cites that same deal capsule.

## 6. What the records commit to

Every capsule reference reuses the AAC typed digest reference unchanged: `{type, digest_alg,
digest}` with `type` `agent-action-capsule`, `digest_alg` `SHA-256` and `digest` the 64
lowercase hexadecimal `capsule_id` (draft-06 §Cross-record references). The `capsule_id` is the
SHA-256 over the plain JCS form of the capsule after removing `capsule_id` and the local-only
producer envelope fields `signature` and `key_id` (draft-06 §Identity and parties, the
`capsule_id` row; `compute_capsule_id` in `python/agent_action_capsule/canonical.py`).

**Fetching.** Every reference the extension carries has a `uri`, an HTTPS URL that returns the
capsule as JSON. The `uri` is a locator, never part of the reference's identity: a reader
recomputes `capsule_id` from what it fetched and compares. A reader that cannot fetch a capsule,
or fetches one that does not recompute to the digest, reports that link as unresolved. It does
not report the purchase as failed. Fetches follow UCP's fetch rules for discovery URLs: HTTPS
only, no redirects, timeouts, no special-use addresses with the resolved address checked, and a
bounded body (overview §Fetching, lines 1509-1536).

**The terms file.** A terms reference carries `document_uri`, where the sealed terms file is
served as JSON. The reader fetches the file under the same rules, recomputes its JSON digest and
compares it with the terms capsule's `response_digest`. The standing file is public. A per-buyer
file and its capsule are served only from the origin of the merchant's checkout endpoint, to the
platform of the checkout that names them, under that checkout's authentication. A platform never
sends checkout credentials to any other origin: a per-buyer `uri` or `document_uri` on another
origin is unresolved. Before an order exists this checkout authorization is the only access
rule. After it, the order rule below applies as well. A per-buyer terms capsule cites the standing
one, and the reader checks that the cited capsule is the profile's `sealed_terms`, in the profile as
the reader retained it when the checkout was made ([section 16](#16-versions)).

**Attribution.** A capsule that recomputes correctly and whose producer signature verifies is
intact and authored by some key. It is the merchant's record only when its `key_id` names a key
that `config.record_kids` names in the merchant's `keys[]`. Those keys are published the way
UCP publishes the merchant's other keys, under the same TLS trust (overview §Key Discovery,
lines 1429-1455). A verifier uses the profile as it retained it when it received the record, as
the adapter profile does for AP2 keys (`spec/adapters/ucp-v0.md` §3(b)). A live fetch shows only
whether the key is listed now. After a routine rotation the old key stays listed, so older
records still attribute. A key removed from `keys[]` is revoked: a verifier with a copy retained
before the removal may still attribute the records it held then, and reports the removal beside
them. A verifier that can establish no binding for a record's key reports the record as
unattributed, not as failed.

**Matching a record to a key.** The extension adds no matching rule of its own. A reader checks
the producer signature and `key_id` as AAC does (§Signature algorithms of
`draft-mih-scitt-agent-action-capsule-07`, which is in this repository as
`spec/draft-mih-scitt-agent-action-capsule-07.md` and not yet posted; record verdicts in
`vectors/pq-mldsa/record/`). In AAC, `key_id` is the hex of:

| Signing key | `key_id` |
|---|---|
| Ed25519 | the raw 32-byte public key |
| ML-DSA-65 | the SHA-256 COSE Key Thumbprint (RFC 9679) of the key |
| ML-DSA-87 | the SHA-256 or the SHA-384 COSE Key Thumbprint of the key, whether or not the signature's own `kid` uses the same hash |

The thumbprint is over the COSE Key (`kty`, `alg`, `pub`; RFC 9964 §6). It is not the JWK
Thumbprint that UCP's Web Bot Auth keys use as their `kid`.

An ML-DSA signature does not carry its public key. A reader first validates the profile as UCP
requires. From a valid profile it takes the candidate keys: the `keys[]` entries that
`record_kids` names, that have the form [section 3](#ml-dsa-record-keys) gives, and whose `use`
and `key_ops`, when present, allow verifying signatures. It gives the AAC check each one as a
COSE Key (`kty` 7, `alg` -49 for `ML-DSA-65` or -50 for `ML-DSA-87`, `pub` the decoded bytes),
and no other keys. An entry that is not a candidate is passed over, and does not by itself make
the profile invalid.

The verdict is AAC's. A signature is **unchecked** only when everything that can be checked
passes and the signature itself cannot be: no candidate matches it, or the reader cannot verify
ML-DSA. The record is then unattributed, not failed. A signature that does not verify under its
matching key is **invalid**. So is a `key_id` that could not name the signing key, even when no
candidate matches.

**What each capsule commits to.** These are this extension's rules, written in fields the
capsule already has (draft-06 §Effect Record). The `effect.type` values are proposals and are
not registered. AAC verifiers treat an unregistered value as informational and never reject a
capsule for it (draft-06, registry binding invariant):

| Record | `effect.type` | `effect.external_ref` | `effect.request_digest` | `effect.response_digest` | `references` |
|---|---|---|---|---|---|
| Standing terms | `commerce.terms` | absent | absent | JSON digest of the terms file | none |
| Per-buyer terms | `commerce.terms` | the deal id | absent | JSON digest of the terms file | the standing terms capsule |
| Deal | `commerce.deal` | the deal id | absent | JSON digest of the completed checkout, so the deal id and terms it carried | the terms capsule; the completed checkout, typed by its protocol; the approval proof, when there is one |
| Order entry | `commerce.order_entry` | the deal id | absent | JSON digest of the fulfillment event or adjustment object exactly as the snapshot shows it | the deal capsule |

The names name no commerce protocol, and nothing in a terms or order entry record depends on
which protocol carried the purchase. The JSON digest is AAC's: lowercase hex SHA-256 of the
RFC 8785 form (draft-06 §Conventions and Definitions). Each `effect.status` is `confirmed`, so
each `response_digest` is the observed object, as draft-06 requires. Every entry in
`references` cites with `citation_purpose` `acted_on` (`spec/REGISTRY.md` §11).

**The protocol, stated once.** The deal capsule carries exactly one `references` entry whose
`type` names the protocol object its `response_digest` is over, and that entry's `digest` equals
`response_digest`. AAC makes the type part of a reference's identity because it fixes what the
digest was computed over (draft-06 §Cross-record references, "Digest as identity"). This note
names two such artifact types. They are this extension's own: a reader that implements the
extension compares them as this section says. They are not a stable normative declaration in
draft-06's sense, so a generic AAC verifier that has none reports these references Unresolved
(informational), and that never makes the capsule invalid:

| `type` | `digest_alg` | `digest` is |
|---|---|---|
| `ucp.checkout` | `SHA-256` | the JSON digest of the completed checkout response (`complete_checkout`), equal to the digest of the octets `spec/adapters/ucp-v0.md` §6 defines for the wrapped object `ucp.checkout` |
| `acp.checkout_session` | `SHA-256` | the JSON digest of the `CheckoutSessionWithOrder` body that ACP's `completeCheckoutSession` returns ([section 15](#15-the-same-records-under-acp)) |

A deal capsule with no such entry, with two, or with one whose `digest` differs from its
`response_digest`, does not match any purchase. A reader that holds the carrying messages also
checks that the type is the one of the protocol that carried them. An order entry record states
no protocol: it inherits the deal's through its reference to the deal capsule.

**The approval proof, optional and typed.** When the buyer's approval of the checkout is proved
by an object outside the records, the deal capsule cites it as one more `references` entry,
typed by what the proof is. This note declares one type:

| `type` | `digest_alg` | `digest` is |
|---|---|---|
| `ap2.checkout_mandate` | `SHA-256` | the JSON digest of the `ap2.checkout_mandate` string exactly as submitted, so the mandate accepted |

For the mandate, the value digested is the JSON string, so a verifier that holds only the mandate
reproduces it, and nobody needs the complete request, which carries payment credentials. A deal
capsule cites at most one approval proof. Without one the deal is still valid. A reader then
reports "no approval proof", never "approved". Without AP2 there is no mandate, as in the ACP
purchase of [section 15](#15-the-same-records-under-acp). A type the reader does not accept is
reported as AAC says for any unaccepted reference type (Unresolved, informational; draft-06
§Cross-record references), not as an approval. A reader checks an order entry record against the
snapshot by recomputing the JSON digest of the entry that `(kind, id)` names, and its deal id
against the order's. A record for a pending return does not match the completed return. A
capsule never contains the message that carries its own reference. The deal capsule commits to
the completed checkout, which carries no deal reference. An entry record commits to the entry,
never to the webhook body that lists it.

**Disclosure.** Records hold digests of UCP bodies, never the bodies, so the terms, deal and
entry capsules carry no buyer data or payment material. The bodies stay with the parties UCP
already gives them to, for as long as each keeps them (order §Guidelines, line 665: platforms
"**SHOULD** treat order data as ephemeral"). A merchant serves the capsules an order names only
to a caller that may read that order (order §Get Order, Authorization, lines 576-606). The
standing terms capsule is public.

**Two kinds of digest.** AAC digests and UCP digests are kept apart:

| Digest | Over | Form | Where |
|---|---|---|---|
| `capsule_id` (AAC) | JCS of the capsule without `capsule_id`, `signature`, `key_id` | 64 lowercase hex | the extension's references |
| JSON digest (AAC) | JCS of a JSON value | 64 lowercase hex | inside capsules |
| `Content-Digest` (UCP, RFC 9530) | the raw webhook or response body bytes | `sha-256=:<base64>:` | HTTP header (signatures lines 413-422) |
| `merchant_authorization` (UCP AP2) | JCS of the checkout without `ap2` | detached JWS | `ap2` member |

None is converted into another, and none stands in for another. A `Content-Digest` proves that
the body bytes match one HTTP message. A `capsule_id` identifies a record. The adapter profile
makes the same separation for the webhook (`spec/adapters/ucp-v0.md` §4).

## 7. Discovery

A merchant that publishes an ARD entry (`/.well-known/ard.json`, ARD §5.1) describes its UCP
profile as the entry's artifact and carries its evidence commitment as an attestation:

```json
{
  "identifier": "urn:air:shop.example:shopping:shop",
  "displayName": "Example Shop",
  "type": "application/json",
  "url": "https://shop.example/.well-known/ucp",
  "trustManifest": {
    "identity": "shop.example",
    "attestations": [
      { "type": "evidence-commitment/1", "uri": "https://shop.example/evidence/commitment.json",
        "mediaType": "application/json", "digest": "sha256:<hex of the commitment octets>",
        "description": "Answers evidence requests about its own records; verify the commitment, not this entry" }
    ]
  }
}
```

The attestation is the carrier entry of `evidence-commitment-carriers-v0.md` §5.1, unchanged,
and a reader verifies the commitment by that document's §6. A verified commitment does not yet
bind the responder's identity. Under carriers §6 that needs a verified evidence answer, which an
ARD entry alone does not carry. The ARD `digest` (`sha256:` plus hex, over the commitment's
octets) is ARD's form. It is neither a `capsule_id` nor a UCP digest.

## 8. What each party can check

- **A platform (buyer agent)** checks the authority binding of the extension's schema URL
  before fetching it (UCP's own rule) and the profile `config` against the extension's schema.
  It checks the AP2 signature over each checkout response, which covers the extension's member,
  and compares the member at consent and completion (section 4). Before it presents the checkout for
  consent, it fetches the terms capsule, recomputes its `capsule_id`, checks that the merchant's
  record key signed it, fetches the terms file and checks it against the capsule's
  `response_digest` (section 6). The platform presents to the buyer the terms file it checked. It checks
  each order webhook's signature, covered components and `Content-Digest`, which cover the order
  member, and then each record as section 6 says. Before it buys, it may check the merchant's
  History card as section 14 says. It checks each proof file the order links as section 13
  says, and keeps copies of the records and proof files it checked.
- **A merchant** checks the buyer card as section 4 says, if it reads cards.
- **A third party** that holds the signed checkouts, the mandate, the webhook requests, the
  capsules and the retained terms files can repeat these checks offline with retained keys. When
  a terms file is not available, it reports the terms check as unresolved. The adapter profile says what
  each UCP object proves on its own (`spec/adapters/ucp-v0.md` §3(d), §4(d)).

The AP2 signature is an object signature. It travels with the checkout and can be checked later.
An RFC 9421 response signature, when a merchant sends one, binds one HTTP response's bytes to the
merchant's HTTP key for that message only (adapter §5). Without AP2 the checkout member has only
that, or only TLS. The capsules still verify on their own (an ML-DSA one needs the merchant's
retained key), but nothing binds the deal id in the checkout to the merchant beyond that
message.

## 9. Reused unchanged and new

**Reused unchanged:**

| UCP or AAC element | Used for |
|---|---|
| `dev.ucp.common.payment.ap2_mandate` (`ap2.checkout_mandate`, `ap2.merchant_authorization`, `mandate_scope_mismatch`) | the mandate, the merchant's signature over the checkout member, and the error when the member does not match |
| `ucp.capabilities`, `extends`, `config`, `requires`, `$defs` composition, negotiation | declaring and composing the extension |
| business profile `keys[]` | AP2 and webhook signatures, and the record key |
| `checkout.id`, `checkout.order.id`, `order.id`, `order.checkout_id` | the business's own handles, checked for consistency |
| `fulfillment.events[].id`, `adjustments[].id`, adjustment `type` `return` | the targets of record references |
| order webhook RFC 9421 signature, `Content-Digest`, `webhook_url` | integrity and destination of the order member |
| UCP discovery fetch rules | fetching capsules and cards |
| AAC typed digest reference, `capsule_id`, JSON digest, Effect Record | every record |
| Answer-form names (`standard_history/5`) | the card forms |
| AAC ARD carrier (`evidence-commitment-carriers-v0.md` §5.1) | discovery |
| AAC wrapped type octets `ucp.checkout` (adapter §6) | what the deal capsule's digest is over |
| `cll-checkpoint`, `cll-inclusion-proof` (interop-profile-v3 §6.2.1) and `cll-witness-receipt` with its check (§6.2.2) | a witness stamp (section 13.2), with this note's own rule for the logged entry |
| the acceptance receipt (interop-profile-v3 §11.1.4) and the meaning of `acknowledges` (`spec/REGISTRY.md` §18, §19) | a countersignature (section 13.3) |
| the Evidence Request answer (interop-profile-v3 §6.2) | the merchant's signed History card (section 14) |

**New**, each with the gap in UCP it fills:

| New member | Gap in UCP |
|---|---|
| `config.record_kids` | UCP has keys for HTTP and AP2 signatures, but none named for records a merchant keeps outside UCP. |
| `document_uri` on a terms reference | a capsule holds only the terms file's digest. UCP has no locator for a sealed terms file. |
| `config.card_forms` | UCP has no way for a merchant to say which buyer history form its terms read. |
| `config.sealed_terms` | Nothing in UCP commits a merchant to a fixed terms file before the first checkout. `policies[]` are per-response presentation (section 4). |
| checkout `buyer_card` (request, echoed in the response) | UCP has no member for a buyer to offer its own history record, and `signals` must not carry buyer claims. |
| checkout `deal_id`, order `deal_id` | UCP has no identifier for the agreement that records outside UCP are about (section 4). |
| checkout `terms` | UCP has no negotiated reference to the terms a deal is made on. |
| order `deal` | UCP has no link from an order to a record of the deal. |
| order `records[]` | UCP's events and adjustments carry no reference to a sealed record of themselves. |
| `effect.type` values `commerce.terms`, `commerce.deal`, `commerce.order_entry` | AAC's Effect Record type registry has no value for these records (unregistered, informational). |
| artifact types `ucp.checkout`, `acp.checkout_session`, `ap2.checkout_mandate` (section 6) | AAC declares only `agent-action-capsule` as a reference type; these name the protocol object and the approval proof a deal cites. |
| `proofs` on a record reference; the proof file `record-proofs/1` (section 13) | UCP has no place for stamps or countersignatures added after an order. |
| `config.history_card`, `config.evidence_requests` (section 14) | UCP has no way for a merchant to point to its own track record. |

## 10. Relation to the UCP adapter profile and its vectors

`spec/adapters/ucp-v0.md` and `vectors/adapters/ucp/` are **reused, not extended or changed**.

The adapter profile answers what a held UCP object proves: the checkout's AP2 native check, and
the webhook's RFC 9421 check or possession only. Its wrapped types `ucp.checkout` and
`ucp.order` say which octets a capsule digests. This extension answers a different question:
which members a merchant and a platform exchange so that records outside UCP can be joined to
the purchase. The two meet in one place. The deal capsule's `response_digest` is over the octets
of the wrapped object `ucp.checkout`, and a holder may wrap a webhook body as `ucp.order`, both
as the adapter defines them. The extension's member is then inside the wrapped octets, and the
adapter's checks run unchanged.

The extension needs no adapter change: the adapter checks the whole checkout and the whole
webhook, whatever members they carry. The adapter's vectors do not carry the extension, and they
stay as they are. This note's example is a separate set (`vectors/ucp-extension/`).

## 11. Reference implementation

evidencebook's UCP adapter (`adapter/ucp/` in action-state-group/evidencebook) is one
reference implementation. It already runs the AP2 and webhook checks this extension relies on.
Reading the extension's member and checking the records it names, as sections 4 to 6 describe,
is a new feature there. It is filed as a follow-up issue in evidencebook and is not part of this
change. capsule-evidence's reader (`go/store/adapter/ucp/evidence_link.go`) reads `2026-12-06`;
reading `2026-12-16` is action-state-group/capsule-evidence#940. Any implementation that does
the same implements the extension.

## 12. The example and its check

`schemas/examples/ucp-extension/` holds one end-to-end example: an ARD entry, the business and
platform profiles, a checkout from `create_checkout` through `complete_checkout` with the AP2
mandate extension and this extension, and two selected order webhooks, delivered and then
returned. The order-created webhook that UCP requires (order line 810) is not shown. The
capsules it references are in `vectors/ucp-extension/`. The example's checkout mandate is
synthetic: a compact JWS signed with the platform profile's key whose payload embeds the
checkout presented for consent. A real mandate is an SD-JWT whose claims the AP2 specification
defines, and this note did not read that specification (AP2 lines 234-237).
`schemas/check_ucp_extension_examples.py`, run by the Schemas workflow, checks:

1. the extension's schema follows UCP's extension schema pattern (a `$defs` entry per parent);
2. both profiles validate as UCP business and platform profiles, and the business `config`
   validates against the extension's schema; every `schema` URL the profiles advertise passes
   UCP's authority derivation (overview lines 99-173), run by the checker on the advertised URL
   before any local mapping, with UCP's own accept and reject table as its test cases (a profile
   naming another host fails);
3. UCP's intersection algorithm, run on the two profiles, yields checkout, AP2, order and this
   extension; with only one parent shared the extension stays active; with neither it is
   pruned; and each message declares exactly the capabilities UCP's response selection allows
   (checkout: checkout, AP2, this extension; webhooks: order, this extension);
4. each checkout request and response and each order body validates, for its direction and
   operation, against the schema composed for that operation from the negotiated set (one root
   per message, as section 3 says), with `ucp-schema` 1.4.1, UCP's own validator and the
   one `vectors/adapters/ucp/README.md` uses, offline against a vendored copy of the UCP schemas
   at the pinned commit (`schemas/vendor/ucp/`);
5. the AP2 `merchant_authorization` verifies on every checkout response with the business key;
   the synthetic mandate verifies with the platform key, embeds the response presented for
   consent, and matches the session's id, totals, line items and extension member; the extension
   member is the same in the response presented for consent and in the completed response; and
   the deal capsule's `ap2.checkout_mandate` reference is the JSON digest of that mandate string;
6. each webhook carries `Webhook-Id` and a numeric `Webhook-Timestamp`; its `Content-Digest`
   equals the SHA-256 of its body bytes; its RFC 9421 signature
   covers UCP's required components, `ucp-agent` included, and verifies under the key its
   `UCP-Agent` profile lists; that profile is the business the checkout was made with; the order
   id is the one the completed checkout named; and the target is the platform's `webhook_url`;
7. the delivered and returned bodies carry the checkout's deal id and the same deal capsule;
   each record target names exactly one entry in its snapshot; the delivery is still listed in
   the returned snapshot; and each record commits to its entry as section 6 says, so the pending return's record fails
   against the completed return;
8. every capsule reference resolves to a capsule in `vectors/ucp-extension/` whose `capsule_id`,
   recomputed by the Python reference, equals both the carried id and the reference, whose
   producer signature verifies, and whose key is the profile's record key; the terms, deal and
   order entry records pass one record check that has no protocol branch (section 6), the deal's
   protocol reference equals its `response_digest` and names the carrying protocol, and it cites
   the mandate string; the ARD entry's `url` is the
   business profile, and its commitment verifies by the carriers document's rules; the buyer
   card is the committed `standard_history/5` card it names, and its digest matches; the terms
   file recomputes to the terms capsule's `response_digest`; the ARD attestation carries every
   member carriers §5.1 lists;
9. each check fails on a mutation made for it, with every other input left valid;
10. each proof file the order links is of the form of section 13.1 and holds nothing else, and
    its stamps and countersignatures give the results section 13 defines: two witnesses, one of
    them untimed, a damaged Receipt beside a passing one, a changed stamp, a stamp of another
    record, a Receipt with a forbidden protected-header label beside a passing one, a
    countersignature, one copied from another record, the merchant's own, no proof file, an
    unfetchable one, and a proof file not usable (malformed, and about another record); adding a stamp leaves the order and the record byte for byte the
    same;
11. the merchant's History card is tied to the merchant as section 14 says, and is not when the
    responder key is another merchant's or its signature fails; a validly signed live answer to
    another request fails;
12. the ACP messages under `schemas/examples/ucp-extension/acp/` carry the same purchase (deal id,
    terms capsule, item and total) and pass the same record check; they fail ACP's published
    JSON Schema (`schemas/vendor/acp/`) at the extension's member and nowhere else, and pass with
    its location admitted (section 15); the order inside the completed session carries no deal
    reference; an order event whose `checkout_session_id` or order `id` differs is not joined; the
    records are attributed with the merchant's retained profile and unattributed without it; a
    `2026-12-06` deal with an order entry record made after the upgrade, read under a `2026-12-16`
    profile, passes; and a deal whose records mix the two sets of names matches neither version.

The example signs its capsules with Ed25519 only. The checker accepts a `record_kids` entry that
is an Ed25519 key or an ML-DSA record key of the form of [section 3](#ml-dsa-record-keys), and
attributes a record as [section 6](#6-what-the-records-commit-to) says. Check 8b runs that
attribution for ML-DSA-65 and ML-DSA-87 on the records of `vectors/pq-mldsa/record/`: a right key
attributes the record, a wrong key or no key leaves the signature unchecked, and an entry that is
not of the form of section 3 is not a record key.

## 13. Proof files

A proof file holds what other parties say about one record after it was made: witness stamps and
countersignatures. It is linked from the record's reference by `proofs` (section 5) and is
outside both the order and the record, so adding to it changes neither. Its format names no
commerce protocol. A purchase carried by ACP uses the same file (section 15).

**Two different things.** A **witness stamp** says that the record existed by a time. The
witness sees only hashes: the merchant sends it the 32-octet digest of a log checkpoint, never a
record. A **countersignature** is another party's signature saying that it saw the record and
holds it. It records receipt, never agreement, and never that the party checked anything. The
countersigner sees the record, so the merchant opts in by sending it the record. Neither is
called independent from its keys alone: a key the merchant holds is not independent, and any
other key shows only "independence not shown", because one operator can hold several keys. Only
the relying party's own knowledge of who runs a witness or countersigner can say more.

### 13.1 The file

```json
{
  "type": "record-proofs/1",
  "record": { "type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": "<capsule_id>" },
  "stamps": [
    { "checkpoint": "<base64url>", "inclusion_proof": "<base64url>",
      "receipts": ["<base64url>", "<base64url>"] }
  ],
  "countersignatures": [
    { "profile": "record-proofs/1", "acceptance_digest": "<capsule_id>",
      "received_at": "2026-12-03T15:05:00Z", "receiver": "<64 hex>", "sig": "<128 hex>" }
  ]
}
```

- `type` (required): `record-proofs/1`.
- `record` (required): the AAC typed digest reference of the record the file is about, with no
  locator. A file whose `record` is not the reference that links to it is about another record.
- `stamps` and `countersignatures` (each optional, possibly empty): the entries below. Base64url
  is RFC 4648 §5 without padding.
- No other member, at any level, and no member name twice in one object. The file holds only
  digests, signatures, the merchant's log identity and the times the signers state. It holds no deal contents, amounts, items, names or
  addresses.

### 13.2 A witness stamp

A stamp reuses the Checkpointed Local Log material of `spec/interop-profile-v3.md` unchanged in
form, with this note's own rule for the logged entry:

- `checkpoint`: a `cll-checkpoint` in the one form of interop-profile-v3 §6.2.1, signed by the
  merchant's log key. For a public file its protected header carries `alg` EdDSA (-8), `kid` (the
  32 octets of the log's Ed25519 public key) and CWT_Claims with only `iss` and `sub`, the
  merchant's log identity, and its payload only the claims of CLL's Table 1. `iss` is the
  merchant's HTTPS origin (`https://` and a host, with no path, query or fragment) and `sub` a log
  name of 1 to 64 lowercase letters, digits, `.`, `_` or `-`. `issued_at` is the profile's time
  form (interop-profile-v3 §5.2), and `cadence`, when present, a positive integer.
- `inclusion_proof`: a `cll-inclusion-proof` (§6.2.1) for the entry E, the 32 raw octets of the
  record's `capsule_id`. This is this note's rule, not §6.2.1's: there the entry is an
  artifact's digest. The leaf value is computed from E as there.
- `receipts`: one or more `cll-witness-receipt` (§6.2.2), each a Receipt over the anchor digest
  of `checkpoint`, SHA-256 over its octets. For a public file each carries in its protected header
  only `alg`, `vds`, optionally `kid` (32 octets) and optionally CWT_Claims holding only `iat`, a
  non-negative integer, and no private-use label.

The checkpoint shows the merchant's log size, so a reader can roughly tell how busy the
merchant is. That is the cost of a public stamp, and a merchant that minds it publishes stamps
of checkpoints taken on a fixed schedule rather than at each record.

A reader checks a stamp as follows, against its own witness policy (the form of §6.2.2):

1. Decode the checkpoint by §6.2.1 step 7, and the inclusion proof. If either fails, or the
   checkpoint's public-file restrictions above do not hold, the stamp does not verify.
2. Compute the root from E as §6.2.1 step 13 says. If it is not a peak of the checkpoint's
   `commitment`, the stamp does not verify: it is a stamp of another record.
3. Check each Receipt by §6.2.2's procedure over the checkpoint's anchor digest, and against the
   Receipt restrictions above. A Receipt that breaks them fails on its own. The stamp is
   **verified** when one or more Receipts pass, **does not verify** when none passes and one or
   more fail, and **not checked** otherwise (the policy lists no key for them). A Receipt that
   fails, including one that is not base64url, takes nothing from one that passes. A stamp with
   no Receipt does not verify.
4. A verified stamp names each passing Receipt's witness and its registration time, the CWT
   `iat`. A passing Receipt with no `iat` is "witnessed, no time", and cannot meet a rule that
   needs a time. The checkpoint's own `issued_at` is the merchant's claim and is never reported
   as a witnessed time.
5. The checkpoint's log signature is checked under the merchant's record keys (section 6,
   Attribution) and reported beside the stamp. What a stamp shows does not depend on it: a
   witness registered a checkpoint whose commitment includes this `capsule_id`, so the record
   existed by the registration time.

### 13.3 A countersignature

A countersignature reuses the form and the signing of the acceptance receipt of
interop-profile-v3 §11.1.4, with this note's own rule for what it names, as section 13.2 does
for the logged entry. There the receipt is a proposer's, for an answer it received, used only as
ordering evidence. Here `profile` is `record-proofs/1` and `acceptance_digest` is the record's
`capsule_id`. The member's name comes from the reused form: here it holds the record's
`capsule_id` and never means acceptance of the deal or agreement with the record. `receiver` is
the countersigner's key identifier (§5.2: the raw 32-byte Ed25519 key, 64 lowercase hex),
`received_at` the time it states it saw the record, in the profile's time form (interop-profile-v3
§5.2), and `sig` its Ed25519 signature, verified
strictly, over UTF-8 of JCS of the other four members. It carries the meaning of the Evidence
Layer `acknowledges` link and the `acknowledged` predicate (`spec/REGISTRY.md` §18, §19): its
author has seen and holds the target, receipt only. The disclosure bundle's `countersign/v1` is
not used. It signs a statement of checks a countersigner recomputed over a whole Bundle, which
saying "saw this record" does not establish.

A reader checks that `profile` is `record-proofs/1`, that `acceptance_digest` is this record's
`capsule_id`, that `received_at` is of the time form and that `sig` verifies under `receiver`. If any fails, the countersignature
**does not verify**, for example one copied from another record's file. If all hold, it is
**verified**, and the reader names the signer from its own directory of keys, or reports the key
as unknown. A `receiver` that is one of the merchant's record keys is reported as the merchant's
own, not independent. A reader shows a verified countersignature as "saw this record", never as
"checked".

### 13.4 Results, hosting and copies

For each record the order links, a reader reports one of:

- **no proof file**: the reference carries no `proofs`;
- **could not fetch it**: the fetch fails;
- **proof file not usable**, with the reason: what was fetched is not JSON, repeats a member
  name, is not of the form of section 13.1, or is about another record; or
- the file's stamps and countersignatures, each **verified**, **does not verify** or **not
  checked** as above.

None of these blocks, delays or fails the purchase. The merchant hosts the file, beside its
records, and adds each stamp or countersignature as it arrives. The host need not be trusted: a
changed stamp or signature fails its check against the witness's or countersigner's own key.
The host can still drop an entry or take the file down. A buyer therefore saves a copy of the
merchant's records and proof files when it checks them, and needs to host nothing itself.
Fetches follow section 6's rules.

**Ed25519 only, in this version.** The checkpoint's log key (13.2), a countersignature's
`receiver` (13.3) and the History card's `responder` (section 14) are Ed25519 keys. A merchant
whose `record_kids` name only ML-DSA keys can have no card tied to it, and its stamps cannot show
its own log signature as attributed. Such a merchant also lists an Ed25519 key in `record_kids`.

## 14. The merchant's History card

A buyer checks the merchant before it buys. The business profile's `history_card` (section 3)
points to the merchant's own History card, and `evidence_requests` to the endpoint where the
merchant answers Evidence Requests for more than the card. Either can be present without the
other.

`history_card.uri` serves the card's signed answer as an Evidence Request answer carries it: the
response object of interop-profile-v3 §6.2, with the card as its `artifact`. A response that is
not JSON, repeats a member name, or lacks the §6.2 members or `profile` `evidence-interop/3` is
no card; the same holds for a live answer. A buyer takes the
card as this merchant's only when all of these hold:

1. the response's `sig` verifies under its `responder` key;
2. `responder` is the raw Ed25519 key of a `keys[]` entry that `record_kids` names in the same
   profile the buyer read the link from;
3. `artifact_digest` is the SHA-256 of the `artifact` octets, and the card is of
   `history_card.form`.

The published card is not an answer to the reader's own request: its `request_digest`, subject
and anchor attest nothing to the reader, and these three checks tie the card to the merchant and
nothing more. An answer from `evidence_requests` is a live answer to the reader's request. The
reader checks it by interop-profile-v3 §6.2 (its request, subject, verification and anchor
bindings among them), and ties its `responder` to the merchant by checks 1 and 2. A card that cannot be
fetched, does not verify or is not tied to that merchant counts as no card. A card statement
(the company copy of `standard-history-v0.md` §13) is an optional registration. A buyer that
receives none says nothing about one. A statement that does not pass is reported as such, or not
at all, and is never a defect of the card. A card is the merchant's own record of its history:
what it shows is what the card's form defines, and a new or thin card shows little.

## 15. The same records under ACP

ACP 2026-04-17 runs the same purchase with a checkout session and an order (`spec/adapters/acp-v0.md`
§2.1, §2.2). The records are the same records. Only the place that carries their links
differs, and one record check serves both protocols: the terms capsule is identical, and the
deal and entry records follow section 6 with no rule of their own. The deal's protocol reference
is typed `acp.checkout_session`, and it cites no approval proof: ACP 2026-04-17 has no AP2
mandate.

An ACP-only merchant that needs a place to publish its record keys and its History card, and
the ACP-specific carriers for the buyer's card pointer, are in the companion note
[`acp-extension.md`](acp-extension.md).

**The carrier.** The member is the same object as under UCP. ACP's extensions framework names an
extension and the fields it adds as `$.<SchemaName>.<field>` paths (`rfcs/rfc.extensions.md`
§3.4), so the example declares the extension `org.agentactioncapsule.evidence_link` with
`extends` `$.CheckoutSession.evidence_link` and `$.Order.evidence_link`:

- **Checkout session:** `evidence_link` carries `deal_id` and `terms` as section 4 says.
- **The order inside the completed session:** `completeCheckoutSession` returns a
  `CheckoutSessionWithOrder` that embeds the order. The deal capsule commits to that body, so its
  order member carries `deal_id` only and no `deal`, as UCP's completed checkout carries no deal
  reference (section 4).
- **Order events:** each order the merchant POSTs (`postOrderEvents`) carries `deal_id`, `deal`
  and `records` as section 5 says. A `fulfillment_event` target names an entry of an order's
  `fulfillments[].events[]` by its `id`, which names exactly one entry in the order; an
  `adjustment` target names an entry of `adjustments[]`.

**What ACP does not allow yet.** ACP's published JSON Schema rejects unknown members on the
checkout session (`CheckoutSessionBase`) and on the order (`Order`): both are
`additionalProperties: false`. ACP's extensions framework lets an extension add a field to a
schema it names by path, and lists checkout targets only (`rfcs/rfc.extensions.md` §3.4.2,
"Common Schema Targets": the create, update and complete requests, the session and the response
envelope). It names no order target, so an order field needs ACP's agreement, proposed in
agentic-commerce-protocol#340. The example therefore shows both: the ACP
messages fail ACP's published schema at the extension's member and nowhere else, and pass once
the member's location is admitted. Nothing in this section is ACP text.

**Joining under ACP.** Section 5's join reads ACP's names: the order's `checkout_session_id` is
the session's `id`, and an order event's order is its `data` member (`spec/adapters/acp-v0.md`
§2.2), so the member is at `data.evidence_link`. An order whose `checkout_session_id` or `id`
does not match is not joined.

**Whose records they are.** ACP carries no business profile and no record key. A reader
attributes the records by section 6's rule from the merchant's business profile, with this
extension's `config.record_kids`, retained from the merchant's own origin (for example its UCP
profile, or the profile its ARD entry names, section 7). A reader that holds no such profile
reports the records as unattributed, never as the merchant's.

**What ACP's objects prove.** ACP 2026-04-17 defines no signature by the merchant over the
session or the order (`spec/adapters/acp-v0.md` §2, §3). The merchant's signed records are then
the only signed account of the deal, and a third party checks them as section 6 says.

## 16. Versions

`2026-12-16` changes these things from `2026-12-06`:

| What | `2026-12-06` | `2026-12-16` |
|---|---|---|
| Record types | `ucp.terms`, `ucp.deal`, `ucp.order_entry` | `commerce.terms`, `commerce.deal`, `commerce.order_entry` |
| The protocol | implied by the names | one typed reference on the deal (section 6) |
| The AP2 mandate | the deal's `effect.request_digest`, always present with AP2 | an optional typed reference; `request_digest` absent |
| Proof files | none | `proofs` on the deal and on each order entry record (section 13) |
| The merchant's card | none | `history_card` and `evidence_requests` in the profile `config` (section 14) |

The `2026-12-06` schema is unchanged and stays published, and so do its rules: the note as it
stood at that version is
[`docs/interop/ucp-extension.md` at `d1bbc847`](https://github.com/action-state-group/agent-action-capsule/blob/d1bbc847d38936ea3a82a45603b08fc084aa4897/docs/interop/ucp-extension.md). A record keeps the names it was made
with: a capsule's `effect.type` is part of its `capsule_id`, so renaming would make it another
record. The record's own signed names and shape say which rules apply: a `ucp.*` record is read
by the `2026-12-06` rules and a `commerce.*` record by the `2026-12-16` rules, whatever version
the merchant's profile entry now names. A different version in that entry is not a failure: an
order open when the merchant upgraded still links its earlier records. A deal finishes under the
version it started with, and it starts with its terms capsule, so the terms record is one of the
deal's records. A checkout opened on `ucp.terms` that completes after the upgrade makes a
`ucp.deal`, its order entry records stay `ucp.order_entry`, and a new checkout under
`2026-12-16` needs the merchant to issue `commerce.terms` first. A record whose names and shape do not match each other, such as
`commerce.deal` with the mandate in `request_digest`, matches neither version, and so does a
deal whose records mix the two sets of names.

A deal's terms are checked against the `sealed_terms` of the profile the reader retained when
the checkout was made, as its keys are (section 6). A merchant that changes its terms, or moves
to `2026-12-16` with new terms, names a new standing terms capsule, and an older deal still
checks against the one its checkout's profile named. A reader that holds no profile from that
time reports "sealed terms not checked", never a failure.

## 17. Boundary and open points

The extension carries records and the means to check them. It carries no scores, ratings,
limits or verdicts, no pricing beyond UCP's own payment fields, and nothing about any registry.
Whatever a merchant does with a buyer's card is its own terms, stated in its sealed terms file.

Open points:

- **Member name and response `extends`** (sections 3, 4): UCP states no rule for either. If UCP
  adopts one, the extension follows it in a new version.
- **Revision order** (section 5): ordering an entry's records across snapshots, so a reader can
  prove one record replaced another, needs an unambiguous entry identity in the capsule. It is
  left to a later version.
- **Card holder binding** (section 4): tying a card's responder to the buyer is outside this
  extension.
- **Effect types and artifact types** (section 6): registering `commerce.terms`,
  `commerce.deal` and `commerce.order_entry` would be an AAC registry request. AAC has no
  artifact-type registry, so `ucp.checkout`, `acp.checkout_session` and `ap2.checkout_mandate`
  would need a stable, versioned normative declaration for generic AAC verifiers to accept them.
  Both are separate steps.
- **ACP order field** (section 15): ACP names no extension target on the order, so the order
  member needs ACP's agreement (agentic-commerce-protocol#340).
- **Who runs the witnesses** (section 13): a stamp is worth what the reader's trust in its
  witness is worth. This note does not decide who runs them; the example's witnesses are test
  keys.
- **Publication**: the schema URL resolves only once the schema is served at
  `agentactioncapsule.org`. Until then the extension can be exercised only with a local copy, as
  the example does.
- **Proposing it into `dev.ucp.*`** would change the name and the authority host. That is a
  later decision.
