# A UCP extension that links a purchase to its evidence records

**Status:** Non-normative design note. It changes no AAC specification, no Internet-Draft and
no UCP text, and it registers nothing. It proposes one UCP extension under the
`org.agentactioncapsule.*` namespace. Publishing the extension's schema at its authority host,
or proposing it to UCP, is outside this note.
**Issue:** agent-action-capsule#801.
**UCP read:** `Universal-Commerce-Protocol/ucp`, release `v2026-08-25`, commit
`87dd4b1fcff9105d68173120897237fa784c74ef` (see [section 1](#1-what-was-read)).

## Summary

Any merchant and any buyer agent that speak UCP can use this extension to tie a purchase to
the evidence records each side keeps about it. It links four things: the mandate that
authorized the order, the merchant's sealed terms, the deal, and the post-purchase events
(shipped, delivered, returned, refunded). A return then reaches the buyer's records with the
same deal id as the checkout.

The extension adds as little as possible to UCP:

- The buyer's consent proof is UCP's own AP2 Mandates Extension, unchanged.
- The merchant's signature over its terms is AP2's `merchant_authorization`, unchanged. It
  already covers every checkout member except `ap2`, the extension's member included.
- Records are AAC capsules referenced by digest, in the typed digest shape AAC capsules already
  use. The extension adds no cryptography.
- Discovery is an ARD entry that carries the AAC evidence commitment as its attestation,
  unchanged.

What the extension does add: a deal id, references to the terms and deal capsules, one record
reference per order event, an optional pointer to the buyer's history card, and a business
profile entry that says which card form the merchant's terms read. It carries no scores,
ratings, limits or verdicts.

## 1. What was read

| Item | Value |
|---|---|
| Specification | Universal Commerce Protocol, <https://github.com/Universal-Commerce-Protocol/ucp> |
| Release | `v2026-08-25` |
| Commit | `87dd4b1fcff9105d68173120897237fa784c74ef` |
| Read on | 2026-12-07 |

**The tag moved.** On 2026-08-25 upstream re-pointed the tag `v2026-08-25` to include backports
(annotated tag `1c225995`: "update release tag to include rich media variants and backported
fixes (#838, #871, #878, #886, #941)"). The tag first named `cd78fb38`, the commit that
`spec/adapters/ucp-v0.md` and `vectors/adapters/ucp/` cite. UCP allows this: a dated release
"works like a long-term-support channel" whose backports "amend the published `D` snapshot in
place" (overview §Component Versioning and Release Snapshots, lines 3694-3706). This note
therefore pins the commit, not the tag. Every schema it composes with is byte-identical at the
two commits: `shopping/checkout.json`, `shopping/order.json`, `common/payment_ap2_mandate.json`,
`profile.json`, `capability.json`, `service.json`, `ucp.json` and the types they reference. The
diff touches only media types, `cart.json`, the catalog pages and the overview text. The
adapter's citation of the old commit is tracked in agent-action-capsule#802.

Citations below give the file, relative to that repository, the section heading and the lines at
the pinned commit:

- overview: `docs/specification/overview/index.md`
- AP2: `docs/specification/payment/extensions/ap2-mandates.md`
- order: `docs/specification/shopping/order/index.md`
- signatures: `docs/specification/signatures.md`
- schemas: `source/schemas/...`

ARD is not part of UCP. Its text is the version that
`spec/bindings/evidence-commitment-carriers-v0.md` §2 records (ARD v0.91, with page digest).

## 2. The UCP rules that fix the shape

Each row is one of the six proposed items of #801, the UCP rule that bears on it, and what
follows. "Confirmed" means the cited text says it. "Unconfirmed" means UCP is silent and this
note makes a choice.

| # | Proposed item | UCP rule (file, section, lines) | What follows | State |
|---|---|---|---|---|
| 1 | Reuse AP2 for consent, add only what UCP lacks | AP2 §Business Profile Advertisement, lines 61-99: the extension is `dev.ucp.common.payment.ap2_mandate`, extending `dev.ucp.shopping.checkout`. §Activation and Session Locking, lines 107-117: once negotiated, every checkout response carries `ap2.merchant_authorization` and `complete_checkout` needs `ap2.checkout_mandate`. §Business Authorization, lines 158-219: the signature is a detached JWS over the checkout "minus ap2". §Mandate Structure, lines 230-232: the checkout mandate contains the full checkout response, `merchant_authorization` included. | The mandate link needs no new field. The merchant's signature already covers this extension's member in a checkout response. | Confirmed. The name is `dev.ucp.common.payment.ap2_mandate`, not `dev.ucp.shopping.ap2_mandate`. |
| 2 | Business profile at `/.well-known/ucp` declares the extension, the card form and the sealed terms digest | overview §Profile Structure, lines 472-506, and §Business Profile, lines 508-676: profiles carry `ucp.capabilities`. §Extensions, lines 276-293: an extension declares `extends`. `source/schemas/ucp.json` `$defs/entity` (`config`, line 97): "Entity-specific configuration. Structure defined by each entity's schema." `source/schemas/capability.json` `$defs/business_schema`, line 36: a business capability requires `schema` and "may also include business-specific config". | The card forms and the sealed terms reference go in the capability entry's `config`, whose shape this extension's schema defines. | Confirmed. |
| 2a | Naming | overview §Naming Convention, lines 50-71: every capability name "**MUST** use the format `{reverse-domain}.{service}.{capability}`". §Governance Model, lines 197-207: `org.{org}.*` belongs to `{org}.org`, and vendors "**MUST** use their own reverse-domain namespace". | The name is `org.agentactioncapsule.shopping.evidence_link`. | Confirmed. |
| 2b | Schema URL authority | overview §Authority Binding, lines 73-97, §Derivation algorithm, lines 99-173, §Enforcement, lines 175-195: the `schema` URL's host, labels reversed, must equal the name or be a label-aligned prefix of it. A platform "**MUST NOT** fetch" a schema that fails and "**MUST** reject the entity". No redirects. | The schema is served from `https://agentactioncapsule.org/...` (reversed `org.agentactioncapsule`, a prefix of the name). Until it is published there, a UCP platform cannot fetch it and will not activate the extension. | Confirmed. Publishing is outside this note. |
| 3 | Checkout: an optional buyer card pointer; the response carries the merchant's signed terms and a deal id | overview §Schema Composition, lines 324-379: an extension's schema has one `$defs` entry per parent in `extends`, keyed by the parent's full name, composed with `allOf`. `source/schemas/shopping/checkout.json` line 17: `additionalProperties: true`. AP2, as in row 1. | The checkout gains one member. Its request half holds the optional card pointer. Its response half holds the deal id and the terms reference, inside the content `merchant_authorization` signs. | The composition rules are confirmed. UCP states no rule for what a vendor extension calls its payload member (see [section 4](#4-the-checkout-member)). Unconfirmed. |
| 4 | Order events each carry the deal id and their record digest | order §Key Concepts, lines 27-50, and §Adjustments, lines 115-128: a return or refund is an `adjustments[]` entry (open `type`, for example `return`, `refund`). §Fulfillment Events, lines 93-101: shipments are `fulfillment.events[]` (open `type`, for example `shipped`, `delivered`). §Events, lines 673-699: the webhook payload is "the full order entity", not one event. §Guidelines, lines 797-812: "full order entity on updates (not incremental deltas)". `source/schemas/shopping/types/adjustment.json` and `fulfillment_event.json` lines 7-12: each requires an `id`. | UCP has no separate return schema and no per-event message. The order gains one member: the deal id once, and one record reference per fulfillment event id or adjustment id. | Confirmed. The issue's "returns schema" does not exist in UCP. |
| 5 | Records are AAC capsules referenced by digest, no new cryptography | (AAC) `draft-mih-scitt-agent-action-capsule-06` §Cross-record references: a reference is `{type, digest_alg, digest}`, and for a capsule `type` is `agent-action-capsule`, `digest_alg` is `SHA-256` and `digest` is the `capsule_id`. | References reuse that shape unchanged. | Confirmed (AAC text). |
| 5a | Webhook signing | order §Webhook Signature Verification, lines 727-791: RFC 9421 signature with `Content-Digest` (RFC 9530) over the raw body, key from the business profile's `keys[]`. signatures §REST Binding, lines 393-422: "`Content-Digest` is computed over raw bytes". | The extension's order member travels inside the signed webhook body, so the webhook signature covers it. The extension adds nothing to webhook signing. | Confirmed. |
| 6 | Discovery: an ARD entry points to the UCP endpoint and to the seller's commitment | (AAC) `spec/bindings/evidence-commitment-carriers-v0.md` §5.1: an ARD entry in `/.well-known/ard.json` carries the commitment in `trustManifest.attestations[]`, citing ARD v0.91 §4.5, §5.1. overview §Profile Structure, line 475: "Businesses publish their profile at `/.well-known/ucp`". | The ARD entry's `url` is the business's `/.well-known/ucp`. Its attestation is the carrier entry of §5.1, unchanged, and is verified by that document's §6. A verified commitment does not yet bind the responder's identity: under carriers §6 that needs a verified evidence answer, which an ARD entry alone does not carry. | Confirmed for both halves. UCP itself names no directory. |

## 3. The extension and its profile entry

**Name and parents.** `org.agentactioncapsule.shopping.evidence_link`, with
`extends: ["dev.ucp.shopping.checkout", "dev.ucp.shopping.order"]`. UCP allows more than one
parent (overview §Multi-Parent Extensions, lines 295-322), and lets the extension "define
different fields for each capability it extends". In negotiation the extension stays active if
at least one parent is in the intersection (§Intersection Algorithm, step 3, lines 1049-1053). A
platform that negotiates checkout but not order therefore still gets the checkout half.

**Version and dependencies.** A third-party extension carries its own date version and never
ties it to `ucp.version` (overview §Third-party extensions, lines 3725-3743). This one is
`2026-12-07`. Its schema declares only `requires.protocol.min` `2026-08-25` (§Version
Requirements, lines 381-440). It declares no `requires.capabilities`. Those constraints are
checked after negotiation against the selected capability versions (lines 427-438), and a
constraint on a parent that was not selected would exclude the extension. That would undo the
multi-parent rule above for a platform that negotiates only checkout or only order. The keys of
`requires.capabilities` "**MUST** be a subset of the extension's `$defs` keys", so the extension
could not require AP2 in any case. It works without AP2, but then nothing signs its checkout
member ([section 7](#7-what-each-party-can-check)).

**Schema URL.** `https://agentactioncapsule.org/ucp/2026-12-07/schemas/evidence_link.json`.
The repository copy is `schemas/ucp-extension-v0.json`.

**Profile entry** (business profile, under `ucp.capabilities`):

```json
"org.agentactioncapsule.shopping.evidence_link": [
  {
    "version": "2026-12-07",
    "spec": "https://github.com/action-state-group/agent-action-capsule/blob/main/docs/interop/ucp-extension.md",
    "schema": "https://agentactioncapsule.org/ucp/2026-12-07/schemas/evidence_link.json",
    "extends": ["dev.ucp.shopping.checkout", "dev.ucp.shopping.order"],
    "config": {
      "card_forms": ["standard_history/5"],
      "sealed_terms": {
        "type": "agent-action-capsule",
        "digest_alg": "SHA-256",
        "digest": "<capsule_id of the terms capsule>",
        "uri": "https://shop.example/terms/standing.capsule.json"
      }
    }
  }
]
```

- `card_forms`: the answer forms of the AAC registry (`spec/REGISTRY.md`, answer forms) that
  the merchant's terms read. A merchant that reads no card leaves it out.
- `sealed_terms`: a reference to the capsule that seals the merchant's standing terms file. A
  platform can fetch and check it before it creates a checkout.

A platform profile lists the extension with `version`, `spec` and `schema` and no `config`.

## 4. The checkout member

The extension adds one top-level member to the checkout, named with the extension's full name:
`org.agentactioncapsule.shopping.evidence_link`. UCP's own extensions use short member names
(`ap2`, `discounts`), and UCP states no rule for a vendor extension's member name. A short name
such as `evidence` could collide with another vendor's. The full name cannot, because the
namespace is ours (overview §Authority Binding, line 75: reverse-domain names are
"collision-safe identifiers"). This choice is unconfirmed.

**Request half** (`create_checkout`, `update_checkout`), optional:

```json
"org.agentactioncapsule.shopping.evidence_link": {
  "buyer_card": {
    "form": "standard_history/5",
    "digest_alg": "SHA-256",
    "digest": "<SHA-256 of the RFC 8785 form of the card>",
    "uri": "https://buyer.example/cards/latest"
  }
}
```

The buyer agent decides whether to send a card. The member is never required, and a merchant
that requires it to complete a checkout is outside this extension. `form` must be one of the
merchant's `card_forms`. The card is the buyer's own record, so a merchant learns from it only
what its form discloses.

**Response half** (every checkout response once the merchant has assigned a deal id):

```json
"org.agentactioncapsule.shopping.evidence_link": {
  "deal_id": "deal-7f3a1c",
  "terms": { "type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": "<capsule_id>" }
}
```

- `deal_id`: an identifier the merchant assigns to this deal, unique within its business
  profile. The pair (business profile URL, `deal_id`) is the join key between the merchant's
  UCP messages and both sides' records. It is opaque: a reader compares it and never parses
  it.
- `terms`: the capsule of the terms this deal is made on. It may be the profile's
  `sealed_terms` or per-buyer terms that cite it.

The member sits in the checkout body, so AP2's `merchant_authorization` covers it, and so
does the buyer's `checkout_mandate`, which contains the full response (AP2 lines 230-232).
That signature is how the response "carries the merchant's signed terms". No new signature is
added.

**The mandate and the deal record.** The checkout mandate the platform submits with
`complete_checkout` embeds a checkout response the merchant signed before completion, and the
merchant checks that its terms match the session (AP2 §Business Verification, lines 411-445).
That embedded response carries the deal id and the terms reference, so the buyer's
authorization covers them. The deal capsule cites the mandate by the digest of its octets (the
wrapped object `ap2.checkout-mandate` of `draft-mih-agent-settlement-records`), together with
the completed checkout. Its record of the deal thus includes what the buyer authorized. The
mandate's own claim structure (SD-JWT, key binding) is the AP2 specification's, which this note
did not read; UCP defines only where the mandate travels (AP2 lines 234-237).

**Why the checkout carries a deal id, not the deal capsule.** The deal capsule records the
deal, and it can include the completed checkout itself (as the wrapped object `ucp.checkout` of
`spec/adapters/ucp-v0.md` §6). Its digest therefore cannot sit inside that checkout. The
checkout carries the deal id. The deal capsule, made after the checkout completes, carries the
same deal id, and the order references it ([section 5](#5-the-order-member)).

**Why not UCP's own ids.** `checkout.id` and `order.id` are the business's handles, and
`order.checkout_id` links an order to its checkout "for reconciliation"
(`source/schemas/shopping/order.json`, line 47). They are kept and used unchanged: the example
checks that `order.checkout_id` equals the checkout's `id`. But the deal records live outside
UCP, a deal may span more than one checkout session (a cancelled checkout and a new one for
the same agreed terms), and UCP says nothing about how long its ids stay unique. A deal id the
merchant assigns for the records, and that both UCP and the capsules carry, removes the need to
hold the checkout to find the records. The gap is that UCP has no identifier for the agreement
the records are about.

## 5. The order member

Every order webhook body, and every `get_order` response, carries the full order. The same
member appears on it:

```json
"org.agentactioncapsule.shopping.evidence_link": {
  "deal_id": "deal-7f3a1c",
  "deal": { "type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": "<capsule_id>" },
  "records": [
    { "target": { "kind": "fulfillment_event", "id": "evt_2" },
      "record": { "type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": "<capsule_id>" } },
    { "target": { "kind": "adjustment", "id": "adj_1" },
      "record": { "type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": "<capsule_id>" } }
  ]
}
```

- `deal_id`: equal to the checkout's. This is what takes a return to the buyer's records under
  the same deal id.
- `deal`: the deal capsule, once it exists.
- `records`: one entry per fulfillment event or adjustment that the merchant sealed a record
  for. `target.kind` is `fulfillment_event` (an entry of `fulfillment.events[]`) or
  `adjustment` (an entry of `adjustments[]`). `target.id` is that entry's `id`. At most one
  entry names a given `(kind, id)`. Each snapshot repeats the earlier entries: UCP sends full
  snapshots, and its event and adjustment logs are append-only by preference (order lines
  27-50).

The record a target points to names the same target. Its capsule carries the order id, the
`(kind, id)` pair, the entry's `type` (for example `delivered`, `return`) and the deal id, and
a reader checks them against the snapshot. This keeps a reader from accepting a valid capsule
for another event. UCP lets a business without adjustment history update an adjustment in
place (a `return` moving from `pending` to `completed`, order lines 47-50). The merchant then
seals a new record, and the entry for that adjustment points to the newest one. Each record
cites the one it replaces, so a reader can walk back.

**Which order.** UCP's own checks still apply before any of this. The webhook's signer must be
the business the order was placed with, and its order id must be that business's order (order
§Verification (Platform), Authorization, lines 780-790). The order's `id` is the one the
completed checkout's `order` member named. The request goes to the `webhook_url` from the
platform's order capability `config` (order §Webhook URL Configuration, lines 701-725). The
extension adds no check in their place.

**The return.** A return is an adjustment with `type` `return` (order §Adjustments). Its
record entry points at the merchant's capsule for the return, and that capsule carries the
same deal id. A buyer agent that keeps records files the return under the deal id it already
holds from the checkout.

**No cycles.** A capsule never contains the message that carries its own reference. An event
capsule records the event (its kind, id, time and deal id) and cites the deal capsule. It
never includes the webhook body that lists it. A holder that later wraps that body (the
wrapped object `ucp.order`, `spec/adapters/ucp-v0.md` §6) makes a new capsule of its own.

## 6. Capsule references and the two kinds of digest

Every capsule reference reuses the AAC typed digest reference unchanged: `{type, digest_alg,
digest}` with `type` `agent-action-capsule`, `digest_alg` `SHA-256` and `digest` the 64
lowercase hexadecimal `capsule_id` (draft-06 §Cross-record references). The `capsule_id` is the
SHA-256 over the plain JCS form of the capsule after removing `capsule_id` and the local-only
producer envelope fields `signature` and `key_id` (draft-06 §Identity and parties, the
`capsule_id` row; `compute_capsule_id` in `python/agent_action_capsule/canonical.py`). An optional `uri`
says where the capsule can be fetched. It is a locator, never part of the reference's
identity: a reader recomputes `capsule_id` from the fetched capsule and compares.

AAC digests and UCP digests are kept apart:

| Digest | Over | Form | Where |
|---|---|---|---|
| `capsule_id` (AAC) | JCS of the capsule without `capsule_id`, `signature`, `key_id` | 64 lowercase hex | the extension's references |
| `Content-Digest` (UCP, RFC 9530) | the raw webhook or response body bytes | `sha-256=:<base64>:` | the HTTP header (signatures lines 413-422) |
| `merchant_authorization` (UCP AP2) | JCS of the checkout without `ap2` | detached JWS | `ap2` member |

None is converted into another, and none stands in for another. A `Content-Digest` proves the
body bytes match one HTTP message. A `capsule_id` identifies a record. The adapter profile makes
the same separation for the webhook (`spec/adapters/ucp-v0.md` §4(a)-(c), lines 56-60 and
§4).

## 7. What each party can check

- **A platform (buyer agent)** checks the authority binding of the extension's schema URL
  before fetching it (UCP's own rule). It checks the AP2 signature over the checkout, which
  covers the deal id and the terms reference. It fetches the terms capsule and recomputes its
  `capsule_id`. It checks each order webhook's signature and `Content-Digest`, which cover the
  order member. For each record reference it fetches and recomputes the capsule.
- **A merchant** checks a buyer card's digest against the card it fetches, and the card itself
  under its own form's rules.
- **A third party** that holds the signed checkout, the webhook requests and the capsules can
  repeat all of these checks offline with retained keys. The adapter profile says what each
  UCP object proves on its own (`spec/adapters/ucp-v0.md` §3(d), §4(d)).

Without AP2 the checkout member is unsigned. A platform then has only TLS to the merchant
origin, plus an RFC 9421 response signature if the merchant sends one (adapter §5). The
capsules still verify on their own, but nothing binds the deal id in the checkout to the
merchant.

## 8. Reused unchanged and new

**Reused unchanged:**

| UCP or AAC element | Used for |
|---|---|
| `dev.ucp.common.payment.ap2_mandate` (`ap2.checkout_mandate`, `ap2.merchant_authorization`) | the mandate, and the merchant's signature over the checkout member |
| `ucp.capabilities`, `extends`, `config`, `requires`, `$defs` composition, negotiation | declaring and composing the extension |
| business profile `keys[]` | verifying AP2 and webhook signatures |
| `checkout.id`, `order.id`, `order.checkout_id` | the business's own handles, checked for consistency |
| `fulfillment.events[].id`, `adjustments[].id`, adjustment `type` `return` | the targets of record references |
| order webhook RFC 9421 signature and `Content-Digest` | integrity of the order member |
| AAC typed digest reference, `capsule_id` | every record reference |
| AAC answer-form names (`standard_history/5`) | the card forms |
| AAC ARD carrier (`evidence-commitment-carriers-v0.md` §5.1) | discovery |
| AAC wrapped types `ucp.checkout`, `ucp.order` (adapter §6) | what a deal capsule or a holder's capsule may wrap |

**New**, each with the gap in UCP it fills:

| New member | Gap in UCP |
|---|---|
| `config.card_forms` | UCP has no way for a merchant to say which buyer history form its terms read. |
| `config.sealed_terms` | UCP `policies[]` describe terms in text per response. Nothing in UCP commits a merchant to a fixed terms file before the first checkout. |
| checkout `buyer_card` (request) | UCP has no member for a buyer to offer its own history record. |
| checkout `deal_id`, order `deal_id` | UCP has no identifier for the agreement that records outside UCP are about ([section 4](#4-the-checkout-member)). |
| checkout `terms` | UCP has no reference to the terms a deal is made on, other than per-response policy text. |
| order `deal` | UCP has no link from an order to a record of the deal. |
| order `records[]` | UCP's events and adjustments carry no reference to a sealed record of themselves. |
| capsule reference `uri` | a locator only. UCP has no capsules. |

**Considered and not used:** a custom policy type in `policies[]` for the terms (overview
§Policies, lines 3078-3093, allows `org.agentactioncapsule.policy.*`). Policies are per-response
presentation text targeted by JSONPath, and a platform "**MUST** tolerate unknown `type`
values, presenting the policy from its `description`". So a platform that does not know the type
shows only the text. A capsule reference in the extension's member is negotiated: a platform
that has not negotiated the extension never sees it.

## 9. Relation to the UCP adapter profile and its vectors

`spec/adapters/ucp-v0.md` and `vectors/adapters/ucp/` are **reused, not extended or changed**.

The adapter profile answers what a held UCP object proves: the checkout's AP2 native check, and
the webhook's RFC 9421 check or possession only. Its wrapped types `ucp.checkout` and
`ucp.order` say which octets a capsule digests. This extension answers a different question:
which members a merchant and a platform exchange so that records outside UCP can be joined to
the purchase. The two meet in one place. A deal capsule may wrap the completed checkout as
`ucp.checkout`, and a holder may wrap a webhook body as `ucp.order`, both as the adapter
defines them. The extension's member is then inside the wrapped octets, and the adapter's checks
run unchanged.

The extension needs no adapter change: the adapter checks the whole checkout and the whole
webhook, whatever members they carry. Its vectors do not carry the extension, and they stay as
they are. The example of this note is a separate set (`vectors/ucp-extension/`).

## 10. Reference implementation

evidencebook's UCP adapter (`adapter/ucp/` in action-state-group/evidencebook) is one
reference implementation. It already runs the AP2 and webhook checks this extension relies on.
Reading the extension's member (the deal id, the record references) and resolving the capsules
it names is a new feature there. It is filed as a follow-up issue in evidencebook and is not
part of this change. Any implementation that reads the member and checks the capsules
implements the extension.

## 11. The example and its check

`schemas/examples/ucp-extension/` holds one end-to-end example: an ARD entry, the business and
platform profiles, a checkout through `complete_checkout` with the AP2 mandate extension and
this extension, and two order webhooks (delivered, then returned). The capsules it references
are in `vectors/ucp-extension/`. `schemas/check_ucp_extension_examples.py`, run by the Schemas
workflow, checks:

1. the extension's schema follows UCP's extension schema pattern (a `$defs` entry per parent);
2. both profiles validate as UCP business and platform profiles, the extension's name has
   UCP's three-part form, and its schema URL is the one served from `agentactioncapsule.org`
   (`ucp-schema` enforces UCP's authority binding itself; a profile naming another host fails);
3. UCP's intersection algorithm, run on the two profiles, yields checkout, AP2, order and this
   extension; with only one parent shared the extension stays active; with neither it is
   pruned; and each response declares exactly the capabilities UCP's response selection allows
   (checkout responses: checkout, AP2, this extension; webhooks: order, this extension);
4. each checkout request and response and each order body validates, for its direction and
   operation, against the composed schema (UCP checkout or order, plus AP2 for the checkout,
   plus this extension), with `ucp-schema` 1.4.1, UCP's own validator and the one
   `vectors/adapters/ucp/README.md` uses, against a vendored copy of the UCP schemas at the
   pinned commit (`schemas/vendor/ucp/`), offline;
5. the AP2 `merchant_authorization` verifies on the pre-completion and completed checkout
   responses with the business profile's key, the example's synthetic checkout mandate verifies
   with the platform profile's key, embeds the pre-completion response and matches the session's
   id, totals and line items;
6. each webhook's `Content-Digest` equals the SHA-256 of its body bytes, its RFC 9421 signature
   verifies under the key its `UCP-Agent` profile lists, that profile is the business the
   checkout was made with, the order id is the one the completed checkout named, and the target
   is the platform's `webhook_url`;
7. the delivered and returned bodies carry the checkout's deal id and the same deal capsule;
   each record target names exactly one event or adjustment present in its snapshot, the
   delivery is still listed in the returned snapshot, and each record capsule names the same
   target, type and deal id;
8. every capsule reference resolves to a capsule in `vectors/ucp-extension/` whose `capsule_id`,
   recomputed by the Python reference, equals both the carried id and the reference, and whose
   producer signature is `authored`; the ARD entry's `url` is the business profile and its
   attestation is a carrier entry whose commitment verifies under the carriers document's
   rules; the buyer card is the committed `standard_history/5` card it names, and its digest
   matches;
9. each check fails on a mutation made for it, with every other input left valid.

## 12. Boundary and open points

The extension carries records and the means to check them. It carries no scores, ratings,
limits or verdicts, no pricing beyond UCP's own payment fields, and nothing about any registry.
Whatever a merchant does with a buyer's card is its own terms, stated in its sealed terms file.

Open points:

- **Member name** (section 4): UCP states no rule. If UCP later adopts one, the member follows
  it in a new extension version.
- **Card digest** (section 4): the digest is taken over the card's RFC 8785 form. How a card is
  requested and delivered stays with the Evidence Request draft.
- **Publication**: the schema URL resolves only once the schema is served at
  `agentactioncapsule.org`. Until then the extension can be exercised only with a local copy, as
  the example does.
- **Proposing it into `dev.ucp.*`** would change the name and the authority host. That is a
  later decision.
