# An ACP extension that links a purchase to its evidence records

**Status:** Non-normative design note. It changes no AAC specification, no Internet-Draft and
no ACP text, and it registers nothing. It proposes one ACP extension under the
`org.agentactioncapsule.*` namespace, one document of this extension's own (the evidence
profile, [section 4](#4-the-evidence-profile)), and the rules a party follows to use them.
Publishing the extension's schema at its authority host, or proposing anything to ACP, is
outside this note.
**Issue:** agent-action-capsule#1015.
**ACP read:** `agentic-commerce-protocol/agentic-commerce-protocol`, API version `2026-04-17`, at
commit `7fdd78df677a94dce04c770644b0fbbb1401272b`, the commit `spec/adapters/acp-v0.md` §1 pins
(see [section 1](#1-what-was-read)).
**Records:** the `2026-12-16` record set of the UCP extension note,
[`docs/interop/ucp-extension.md`](ucp-extension.md) (cited here as UCP-EXT).
**Version:** `2026-12-22`.

## Summary

Any merchant and any buyer agent that speak ACP can use this extension to tie a purchase to the
evidence records each side keeps about it, with the same records, proof files and History card a
UCP purchase uses. It links the merchant's sealed terms, the deal and the post-purchase events
(shipped, delivered, returned, refunded), and it lets the buyer agent offer its own history card.
A return then reaches the buyer's records with the same deal id as the checkout.

This note adds to UCP-EXT section 15, which shows one ACP purchase carrying these records but
leaves an ACP-only merchant with no way to publish its record keys or its History card. Here the
merchant publishes them in an evidence profile that the checkout session links
([section 4](#4-the-evidence-profile)). The records themselves are UCP-EXT's: their content,
their checks, the proof files and the History card are cited, not restated, and the example is
checked by the same code.

The extension adds as little as possible to ACP:

- It uses ACP's extensions framework unchanged: a declaration in `capabilities.extensions`, and
  fields named by `$.<SchemaName>.<field>` paths.
- Records are AAC capsules referenced by digest, in the typed digest shape AAC capsules already
  use. The extension adds no cryptography.
- Discovery is ACP's own discovery document, listing the extension by name only, and an ARD
  entry that carries the AAC evidence commitment unchanged.

What it adds: a deal id, references to the terms and deal capsules, one record reference per
order event, an optional proof file link on each record, an optional pointer to the buyer's
history card, and a link from the session to the merchant's evidence profile. It carries no
scores, ratings, limits or verdicts.

ACP signs none of its own objects for a third party ([section 10](#10-where-acp-differs-from-ucp)).
The merchant's signed records are then the only signed account of the deal, and who can tie them
to the merchant is narrower than under UCP ([section 4](#4-the-evidence-profile)).

## 1. What was read

The adapter declaration `spec/adapters/acp-v0.md` §1 lists the ACP files it read, with their
SHA-256 digests, at the commit above; this note cites those by the adapter's names (OAS-CHK,
OAS-WH, JS-CHK, RFC-CHK, RFC-DISC). It also read these files at the same commit:

| Cited as | File | SHA-256 |
|---|---|---|
| RFC-EXT | `rfcs/rfc.extensions.md` | `de37d625d6300b80535fecdc168ac0a046af5440a7b17f32b3427a2063b79b89` |
| RFC-ORD | `rfcs/rfc.orders.md` | `507ec20e5c10409a0ee4c5cf6cd1325c65f119e961fca98a1014ee3671321385` |
| JS-EXT | `spec/2026-04-17/json-schema/schema.extension.json` | `08a4415d66413e712f5a9ceb9fbe651f9a8e4c5c795ce1f7019ffda7d238cfd4` |

JS-CHK is vendored unmodified under `schemas/vendor/acp/` and pinned by its `SHA256SUMS`. Its
`$defs/ExtensionDeclaration` and `$defs/DiscoveryExtension` are the shapes JS-EXT also gives.
Citations name the section heading; RFC-DISC is a proposal at this commit, unreleased.

## 2. The ACP rules that fix the shape

| # | Item | ACP rule | What follows |
|---|---|---|---|
| 1 | Name | RFC-EXT §3.6: third-party extensions "**SHOULD** use reverse-domain naming". JS-EXT `extension_identifier`: lowercase, dot-separated, an optional `@YYYY-MM-DD`. | `org.agentactioncapsule.evidence_link`, the name UCP-EXT section 15 already uses. |
| 2 | Version | RFC-EXT §6.2: extensions "version independently from the core protocol"; with no version "the latest stable version is assumed". | The extension's own date version, always named: `org.agentactioncapsule.evidence_link@2026-12-22` ([section 3](#3-the-extension-and-its-declaration)). |
| 3 | Declaration | RFC-EXT §3.1-3.3: the response's `capabilities.extensions` lists active extensions as objects with `name`, `extends`, `schema`, `spec`; the request lists the names the agent understands. §4: the merchant activates what the agent listed. | A request lists the versioned name. The session declares it with its `extends`. |
| 4 | Fields | RFC-EXT §3.4: `extends` entries are `$.<SchemaName>.<fieldName>`. §3.4.2 names the create, update and complete requests, the session and the response envelope as targets, and no order target. | Fields on `CheckoutSessionCreateRequest`, `CheckoutSessionUpdateRequest`, `CheckoutSession` and `Order`; the order target needs ACP's agreement (agentic-commerce-protocol#340). |
| 5 | Closed objects | JS-CHK sets `additionalProperties: false` on `CheckoutSessionCreateRequest`, `CheckoutSessionUpdateRequest`, `CheckoutSessionBase`, `Order`, `Capabilities` and `ExtensionDeclaration`. | A message that carries the member fails ACP's published schema at the member, and only there ([section 12](#12-the-example-and-its-check)). |
| 6 | Discovery | RFC-DISC §4.1-4.2: `/.well-known/acp.json`, a `DiscoveryResponse` whose `capabilities.extensions` entries hold `name`, `spec` and `schema` only. §7.1: it "**MUST NOT** include" merchant identifiers or configuration, or keys. §7.4: a seller platform's document "**MUST NOT** accept or return merchant identifiers". §11 defers key advertisement. | Discovery names the extension and nothing about the merchant. The merchant's keys and configuration go in the evidence profile ([section 4](#4-the-evidence-profile)). |
| 7 | Seller platforms | RFC-DISC §3.1: on a seller platform "one base URL serves many sellers" and "seller identity is established through authentication". | The origin does not identify a seller. The evidence profile is bound to the seller by the session that names it. |
| 8 | Orders | RFC-ORD §6: order webhooks carry "the full order object (not incremental deltas)". §4.4: fulfillment events, with `id`, are an append-only log. §4.5: adjustments, with `id`, `type` (`return`, `refund`, ...) and `status` (`pending`, `completed`, `failed`). OAS-WH: `WebhookEvent` `{type, data}`, `data` an `EventDataOrder`. RFC-ORD §1: order management APIs are out of scope. | One record reference per fulfillment event or adjustment, in the full order. There is no Get Order API, so access rides the session ([section 7](#7-the-records)). |
| 9 | No issuer signature | `spec/adapters/acp-v0.md` §2-3: no merchant signature over the session or the order; order events carry an HMAC under a shared secret. | Nothing signs the extension's member for a third party. The records are signed by the merchant's record key. |

## 3. The extension and its declaration

**Name and version.** `org.agentactioncapsule.evidence_link@2026-12-22`. Every request and
declaration names the version. A merchant that supports another version of this extension
activates only a version the agent listed. An unversioned name in a request is not this
extension's: the merchant does not activate it, because "latest stable" (RFC-EXT §6.2) would let
the two sides read different versions. The version names this note's rules. It is not the ACP API
version, and it is not the record set's version, which the records' own names carry (UCP-EXT
section 16).

**Request.** The agent lists the name in `capabilities.extensions` of
`CheckoutSessionCreateRequest`:

```json
"capabilities": { "extensions": ["org.agentactioncapsule.evidence_link@2026-12-22"] }
```

**Declaration.** Each session response that carries the member declares the extension:

```json
"capabilities": { "extensions": [ {
  "name": "org.agentactioncapsule.evidence_link@2026-12-22",
  "extends": ["$.CheckoutSessionCreateRequest.evidence_link",
              "$.CheckoutSessionUpdateRequest.evidence_link",
              "$.CheckoutSession.evidence_link",
              "$.Order.evidence_link"],
  "schema": "https://agentactioncapsule.org/acp/2026-12-22/schemas/evidence_link.json",
  "spec": "https://github.com/action-state-group/agent-action-capsule/blob/main/docs/interop/acp-extension.md"
} ] }
```

A merchant that did not activate the extension sends no member. RFC-EXT §4.1 lets an agent that
does not support it ignore the member.

**Schema.** `https://agentactioncapsule.org/acp/2026-12-22/schemas/evidence_link.json`; the
repository copy is `schemas/acp-extension-v1.json`. It defines the four members and the evidence
profile, and takes the shapes it shares with UCP-EXT (the capsule and terms references, the
buyer card pointer, the record entry and the configuration) from UCP-EXT's schema by `$ref`, so
there is one definition of each. ACP asks only for an HTTPS schema URL (RFC-EXT §3.5.2); it has
no authority rule like UCP's, so the host proves nothing about who defined the schema.

**Discovery document.** A merchant that publishes `/.well-known/acp.json` lists the extension
there by name and links only, as RFC-DISC §4.2 allows:

```json
"extensions": [ { "name": "org.agentactioncapsule.evidence_link@2026-12-22",
  "spec": "https://github.com/action-state-group/agent-action-capsule/blob/main/docs/interop/acp-extension.md",
  "schema": "https://agentactioncapsule.org/acp/2026-12-22/schemas/evidence_link.json" } ]
```

It holds nothing about the merchant: no profile link, key, terms or card (RFC-DISC §7.1, §7.4).
Listing the extension there says that sessions may activate it, nothing more.

## 4. The evidence profile

This document is this extension's own. ACP does not define it, and nothing in this section is
ACP text.

Under UCP the merchant's record keys and its configuration sit in its business profile at
`/.well-known/ucp`, public on its own domain (UCP-EXT section 3). ACP has no business profile,
publishes no keys, and forbids merchant configuration in its discovery document (section 2,
row 6). The evidence profile carries the same content, and the session links it:

```json
{
  "type": "evidence-profile/1",
  "keys": [
    { "kid": "records-2026", "kty": "OKP", "crv": "Ed25519", "x": "<base64url>",
      "use": "sig", "alg": "EdDSA" }
  ],
  "config": {
    "record_kids": ["records-2026"],
    "card_forms": ["standard_history/5"],
    "sealed_terms": {
      "type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": "<capsule_id>",
      "uri": "https://shop.example/records/terms-standing.json",
      "document_uri": "https://shop.example/terms/standing.json"
    },
    "history_card": { "form": "standard_history/5", "uri": "https://shop.example/history/card.json" },
    "evidence_requests": { "uri": "https://shop.example/evidence" }
  }
}
```

- `type` (required): `evidence-profile/1`.
- `keys` (required): a JWK set of public keys, each an Ed25519 `OKP` key or an ML-DSA key in the
  form UCP-EXT section 3 gives (RFC 9964, `kty` `AKP`, no `priv`). It holds only record keys: the
  profile signs nothing else.
- `config` (required): exactly UCP-EXT's business configuration (UCP-EXT section 3,
  `$defs/business_config` of its schema). `record_kids` names entries of this document's `keys`.
  Rotation and revocation are UCP-EXT section 6's: an old key stays listed after a routine
  rotation, and removing a key revokes it.
- No other member.

**Where it is served.** On the origin of the merchant's ACP API (`api_base_url`), at an HTTPS
URL the session names ([section 5](#5-the-checkout-member)). It is public: it holds only public
keys, the standing terms reference and the card's address. On a seller platform the URL is not
derived from anything that identifies the seller (no seller id, name or sequence number in it),
no list of profiles is published anywhere, and the platform serves a profile only at its exact
URL. A seller's profile can then be found only through a session with that seller, so the
profiles do not let anyone enumerate the platform's sellers (the reason behind RFC-DISC §7.4).
A seller hosting itself may use any URL on its origin.

**Whose profile it is.** The profile is this seller's only as named by a session with this
seller:

1. The agent creates the session under its own authentication of the seller (RFC-DISC §3.1), so
   the session response comes from the seller it authenticated.
2. The response's member names the profile ([section 5](#5-the-checkout-member)). The agent
   fetches it, checks it against the extension's schema, and keeps it with the session.
3. For this deal, the agent uses only that profile. A profile named by another session, or
   offered later by anyone, is not this seller's for this deal, even when it and the records
   it attributes are internally consistent.

**Who can check that.** A UCP profile is public at the merchant's own domain, so anyone can fetch
it and tie a key to the merchant. Here only a party to the session saw the merchant name the
profile, because the session is unsigned (section 2, row 9). For anyone else, which merchant a
profile belongs to is the word of whoever hands them the file. A third party checks a record's
signature against the profile's key as UCP-EXT section 6 says, and reports the result as signed
by a key in that profile, attributed to the merchant only on the presenter's word. It never
reports such a record as the merchant's on its own check. A merchant that also publishes a UCP
profile, or a profile its ARD entry names ([section 8](#8-discovery)), with the same record key
lets a third party tie the key to the merchant's domain as under UCP.

**Without a profile.** A session that names none, or a profile that cannot be fetched or does
not validate, leaves the records unattributed, never the merchant's and never failed (UCP-EXT
section 6). The standing terms are then not checked against `sealed_terms` (UCP-EXT section 16:
"sealed terms not checked").

## 5. The checkout member

The member is `evidence_link`, the field name of the `extends` paths. ACP's own extensions use
short field names (`discounts`), and the path itself names the field.

**Request half** (`CheckoutSessionCreateRequest`, `CheckoutSessionUpdateRequest`; never on
`CheckoutSessionCompleteRequest`), optional:

```json
"evidence_link": { "buyer_card": { "form": "standard_history/5", "digest_alg": "SHA-256",
  "digest": "<SHA-256 of the RFC 8785 form of the card>", "expected_pin": "<anchor>",
  "uri": "https://buyer.example/evidence" } }
```

The pointer is UCP-EXT section 4's, with its rules: `uri` is the buyer's Evidence Request
endpoint, `form` must be one of the merchant's `card_forms`, the buyer agent decides whether to
send it, and a merchant that requires it is outside this extension.

An agent that holds no evidence profile for this seller cannot know its `card_forms`. It creates
the session without a pointer, reads `card_forms` from the profile the response names, and offers
a supported card on update. A pointer whose form the merchant does not read is ignored, as a card
it cannot fetch is.

**Response half** (`CheckoutSession`, every response once the merchant has assigned a deal id):

```json
"evidence_link": {
  "profile": "https://shop.example/acp/evidence-profiles/ep_9c2e5b1d.json",
  "deal_id": "deal-7f3a1c",
  "terms": { "type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": "<capsule_id>",
             "uri": "https://shop.example/records/terms-standing.json",
             "document_uri": "https://shop.example/terms/standing.json" },
  "buyer_card": { "...": "echoed from the request, when the merchant read it" }
}
```

- `profile`: the evidence profile's URL ([section 4](#4-the-evidence-profile)), on the origin of
  the ACP API. It may appear before `deal_id`, so the agent can read `card_forms` first.
- `deal_id`, `terms`, `buyer_card`: as UCP-EXT section 4 says. The join key is (the evidence
  profile URL, `deal_id`).

**Fixed values.** The merchant:

1. assigns `profile`, `deal_id` and `terms` no later than the response whose `status` is
   `ready_for_payment`, and never changes them afterwards in that session;
2. returns the same member in the completed session.

The agent checks both: before it completes the session, that the member is the one it presented
to the buyer, and at completion, that the completed session carries it unchanged. A session whose
member changed after `ready_for_payment` is not joined to any record.

**The buyer authorizes nothing here.** Under UCP the AP2 checkout mandate embeds the member, so
the buyer's mandate covers the deal id and the terms (UCP-EXT section 4). ACP 2026-04-17 has no
such object: its delegated payment `Allowance` names the session, an amount and a merchant but
not the session's contents, and it is unsigned (`spec/adapters/acp-v0.md` §2.3). The agent's
checks above show that the values stayed the same, as the agent observed them. They do not show
that the buyer approved them, and a reader reports "no approval proof" (UCP-EXT section 6).

**The history card is the buyer's claim.** UCP-EXT section 4's rule applies unchanged: a card is
recipient-free and anyone can copy one, so before the merchant relies on it as this buyer's
history it must establish that the answering responder is the buyer or acts for the buyer. Until
then the merchant treats the buyer as having sent no card, and the checkout proceeds.

## 6. The order member

**The completed session.** `completeCheckoutSession` returns a `CheckoutSessionWithOrder` whose
`order` embeds the order (RFC-CHK §4.4). The deal capsule commits to that body
([section 7](#7-the-records)), so the embedded order's member carries `deal_id` only, as UCP's
completed checkout carries no deal reference:

```json
"order": { "id": "ord_acp_7f3a1c", "checkout_session_id": "cs_7f3a1c", "...": "...",
           "evidence_link": { "deal_id": "deal-7f3a1c" } }
```

**Order events.** Each order the merchant POSTs (`postOrderEvents`, OAS-WH) is a `WebhookEvent`
whose `data` is the full order (RFC-ORD §6), and the member is at `data.evidence_link`, with
UCP-EXT section 5's members: `deal_id`, `deal` and `records`. A `fulfillment_event` target names
an entry of the order's `fulfillments[].events[]` by its `id`, which names exactly one entry in
the order; an `adjustment` target names an entry of `adjustments[]`. At most one record names a
given `(kind, id)`. Each event repeats the earlier entries, since each carries the full order.

**The return.** A return is an `adjustments[]` entry with `type` `return` (RFC-ORD §4.5). A
fulfillment event `returned_to_sender` (RFC-ORD §4.4) is a failed delivery, not a return. As
under UCP, a return moving from `pending` to `completed` gets a new record for the new state, and
a record for the pending return never matches the completed one (UCP-EXT section 5).

**Joining an order to a held session.** A reader that holds the completed session joins an order
event to it only when all of these hold: `data.id` is the order `id` the completed session
named, `data.checkout_session_id` is the session's `id`, the member's `deal_id` is the session's,
its `deal` capsule commits to that completed session, and every entry record cites that same
deal capsule and commits to its entry as the event shows it. Every event joined to the deal names
the same deal capsule. `data.type` is `order`, and the event's `type` is read as ACP says:
`order_create`, `order_update`, or an unrecognized value accepted gracefully (OAS-WH).

**The HMAC.** An order event's `Merchant-Signature` is an HMAC under a secret the merchant and
the receiving platform share (`spec/adapters/acp-v0.md` §3.3). The receiver checks it as ACP
says, to accept the event. It is not attribution: it cannot tie the order to the merchant for
anyone else, and a missing or wrong HMAC is the receiver's matter. The extension's checks of the
records do not depend on it.

## 7. The records

The records are UCP-EXT section 6's, with no rule of their own here: the standing and per-buyer
terms (`commerce.terms`), the deal (`commerce.deal`) and the order entries
(`commerce.order_entry`), each referenced by the AAC typed digest reference and checked as
UCP-EXT section 6 says, with the merchant's record keys from the evidence profile in place of the
UCP profile's `keys[]`. Fetching, the terms file, attribution, matching a record to an Ed25519 or
ML-DSA key, and the two kinds of digest are UCP-EXT section 6's.

**The deal under ACP.** The deal capsule's `response_digest` is the JSON digest of the completed
`CheckoutSessionWithOrder` body, and it carries exactly one protocol reference, typed
`acp.checkout_session`, whose `digest` equals that `response_digest` (UCP-EXT section 6, the
protocol stated once). It cites no approval proof, since ACP has none (section 5).

**Only the `2026-12-16` names.** An ACP deal's records use the `commerce.*` names throughout. The
`2026-12-06` names (`ucp.terms`, `ucp.deal`, `ucp.order_entry`) imply UCP, and a deal under them
carries no protocol reference (UCP-EXT section 16), so an ACP deal with any `ucp.*` record matches
no purchase, even when every signature verifies.

**Access.** The standing terms capsule and file are public. A per-buyer terms capsule and file,
the deal and order entry records, and their proof files are served only from the origin of the
merchant's ACP API, to the agent of the session that names them, under that session's
authentication. ACP has no API for reading an order (RFC-ORD §1), so the session is the only
access rule. An agent never sends its ACP credentials to another origin: a per-buyer or order
record `uri`, `document_uri` or `proofs` on another origin is unresolved.

**Disclosure.** As UCP-EXT section 6 says: records hold digests of ACP bodies, never the bodies.

## 8. Discovery

A merchant that publishes an ARD entry describes its ACP discovery document as the entry's
artifact and carries its evidence commitment as an attestation:

```json
{
  "identifier": "urn:air:shop.example:shopping:shop-acp",
  "displayName": "Example Shop",
  "type": "application/json",
  "url": "https://shop.example/.well-known/acp.json",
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

The attestation is UCP-EXT section 7's, unchanged, verified by
`spec/bindings/evidence-commitment-carriers-v0.md` §6. A seller hosting itself may also list its
evidence profile's URL in its ARD entry; on a seller platform it never does, since the entry
would name the seller.

## 9. What each party can check

- **The agent (buyer agent)**, a party to the session: it checks the declaration and the
  member's fixed values (section 5); it fetches the evidence profile the session names, checks it
  against the schema and keeps it with the session; before it completes, it fetches the terms
  capsule and file and checks them as UCP-EXT section 8 says; it checks each order event's HMAC as
  ACP says and then the join and each record (sections 6, 7). It may check the merchant's History
  card (section 11) and each proof file (section 11), and it keeps copies of the records, the
  profile and the proof files it checked.
- **The merchant** checks the buyer card as section 5 says, if it reads cards.
- **A third party** that holds the session, the order events, the evidence profile and the
  records can check every record's integrity and signature against the profile's keys, the join,
  and what each record commits to, offline. It cannot check that the merchant named that profile
  or produced the ACP bodies: both rest on the presenter's word (section 4,
  `spec/adapters/acp-v0.md` §2.1 (d)). With a profile tied to the merchant's domain (a UCP profile
  or one its ARD entry names), the attribution is as strong as under UCP.

## 10. Where ACP differs from UCP

Each row is a place this note departs from UCP-EXT, and the ACP text that forces it.

| What | Under UCP (UCP-EXT) | Under ACP (this note) | Why |
|---|---|---|---|
| Buyer's approval | The AP2 checkout mandate; the deal cites `ap2.checkout_mandate` | None; the deal cites no approval proof; the records show observed consistency, not approval | ACP 2026-04-17 has no mandate; the delegated payment `Allowance` is unsigned and does not name the session's contents (`spec/adapters/acp-v0.md` §2.3) |
| Merchant's signature over the member | AP2 `merchant_authorization` on every checkout response | None | ACP defines no issuer signature over the session (`spec/adapters/acp-v0.md` §2.1, §3) |
| Record keys, terms, card link | Business profile `keys[]` and the extension entry's `config`, public at `/.well-known/ucp` | The evidence profile, linked by the session (section 4) | ACP has no business profile and no key publication (RFC-DISC §11); discovery must not carry configuration or keys (RFC-DISC §7.1, §7.4) |
| Who can tie a key to the merchant | Anyone, from the merchant's domain | A party to the session; others on the presenter's word, unless the key is also in a domain-bound profile | The session is unsigned, and on a seller platform the origin is not the seller (RFC-DISC §3.1) |
| Order event signature | RFC 9421 with the business key, attributable | HMAC under a shared secret, checked by the receiver only | OAS-WH `Merchant-Signature`; `spec/adapters/acp-v0.md` §3.3 |
| Member name | `org.agentactioncapsule.shopping.evidence_link` | `evidence_link`, named by `extends` paths | RFC-EXT §3.4 names the field by path |
| Version | `version` member of the profile entry | `@2026-12-22` in the name | RFC-EXT §6.2 |
| Negotiation | UCP's intersection of business and platform profiles | The agent's request lists the name; the session declares it | RFC-EXT §3.1-3.2, §4; ACP has no platform profile |
| Schema URL | Authority-bound to the extension's name | HTTPS only; the host proves nothing | RFC-EXT §3.5.2 |
| Order member's location | An extension target UCP allows | `$.Order.evidence_link`, which ACP does not list | RFC-EXT §3.4.2 lists checkout targets only; agentic-commerce-protocol#340 |
| Published schema | UCP's open checkout and order | Every message carrying the member fails ACP's published schema at the member | JS-CHK `additionalProperties: false` (section 2, row 5) |
| Completed checkout | The order is a separate object | The completed session embeds the order; its member carries `deal_id` only | RFC-CHK §4.4, JS-CHK `CheckoutSessionWithOrder` |
| Order events | The webhook body is the order | The order is `data` of a `WebhookEvent`; events are `fulfillments[].events[]` | OAS-WH; RFC-ORD §4.3-4.4 |
| Access after the order | UCP Get Order authorization | The session's authentication only | RFC-ORD §1: no order management API |
| `2026-12-06` records | Read by their own rules | Never an ACP deal | Those names imply UCP (UCP-EXT section 16) |

Everything else is the same: the record types and what each commits to, the protocol reference,
proof files, witness stamps and countersignatures, the History card and its checks, the buyer
card pointer and its rules, fetching, and the ARD carrier.

## 11. Proof files and the merchant's History card

Proof files are UCP-EXT section 13's, unchanged: each deal and order entry record reference may
carry `proofs`, the file is `record-proofs/1`, and its stamps and countersignatures are checked
and reported as that section says. The merchant's record keys are the evidence profile's. A proof
file is served under the access rule of section 7.

The merchant's History card is UCP-EXT section 14's, with the evidence profile in place of the
business profile: `config.history_card.uri` serves the card's signed answer, and a buyer takes it
as this merchant's only when its signature verifies under `responder`, `responder` is the raw
Ed25519 key of a `keys` entry that `record_kids` names in the profile the session named, and
the card matches `artifact_digest` and `history_card.form`. The Ed25519-only limit of UCP-EXT
section 13.4 applies. A card checked against a profile only a session party saw carries that
profile's attribution (section 4).

## 12. The example and its check

`schemas/examples/acp-extension/` holds one end-to-end example under ACP 2026-04-17: the
discovery document, an ARD entry, the evidence profile, a create request with no card pointer and
its response, an update request offering the card and its response (`ready_for_payment`), the
complete request and the completed session with its order, and two order events, delivered and
then returned. The capsules, proof files, terms file, buyer card, commitment, History card and
Evidence Request answer it references are in `vectors/acp-extension/`.
`schemas/generate_acp_extension_examples.py` builds them, using UCP-EXT's generator for the keys,
records, proof files and card answer; `schemas/check_acp_extension_examples.py`, run by the
Schemas workflow, checks:

1. the extension's schema: its own definitions, and that every shape it shares with UCP-EXT is a
   `$ref` to UCP-EXT's schema;
2. the evidence profile validates against the schema, its `record_kids` name entries of its
   `keys`, and it holds no other member; the discovery document is a `DiscoveryResponse` whose
   extension entry holds only `name`, `spec` and `schema`, and holds nothing that names the
   merchant;
3. negotiation: the create request lists the versioned name, every session response declares
   the same versioned name with the four `extends` paths, and an unversioned name is not this
   extension's;
4. each message against JS-CHK as published and with the member's location admitted: a message
   that carries the member fails the published schema at the member and nowhere else, and passes
   once admitted; a message without it (the create request and the complete request) passes as
   published; an order event's `data` validates as `Order` with OAS-WH's `EventDataOrder`
   members, and its envelope holds `type` and `data` only;
5. the checkout: the card pointer is first offered on update, names the committed card and a form
   the profile lists, and is echoed; `profile`, `deal_id` and `terms` are the same in the
   `ready_for_payment` response and the completed session; the deal reads "no approval proof";
   a valid but copied card is not relied on, and the checkout still completes;
6. the orders: both events join the completed session as section 6 says, carry the same deal
   capsule, have one record per entry, each committing to its entry as that event shows it; the
   delivery is still listed in the returned event; the return is an adjustment of type `return`;
7. the records, by UCP-EXT's own record check (the same function, with no protocol branch): each
   reference resolves, recomputes, verifies and is signed by a key the evidence profile names;
   the deal's one protocol reference is `acp.checkout_session` and equals its
   `response_digest`; the terms file matches its capsule; and the standing terms are the
   profile's `sealed_terms`;
8. attribution: without the profile, every record is unattributed and nothing else fails; with a
   profile named by another session, the records are not this seller's; the ML-DSA key forms of
   UCP-EXT check 8b attribute through an evidence profile; a removed key no longer attributes;
9. access: every per-buyer and order record locator is on the ACP API's origin;
10. proof files and the History card, by UCP-EXT's checks 10 and 11, against the evidence
    profile's keys; the ARD entry's commitment verifies;
11. each check fails on a mutation made for it, with every other input left valid: among them a
    changed terms reference or deal id after `ready_for_payment`, a swapped order id, another
    deal's capsule in the returned event, two events with one id, a missing delivery record, a
    pending return's record reused for the completed return, a fully re-signed ACP deal under the
    `2026-12-06` names, a per-buyer locator on another origin, the merchant's configuration in the
    discovery document, and another seller's profile;
12. the committed files are exactly the generator's output: the checker regenerates them into a
    temporary directory and compares the full list of files and their bytes.

## 13. Versions

`2026-12-22` is this extension's first version. It uses the `2026-12-16` record set of UCP-EXT,
and a record's own names decide its rules (UCP-EXT section 16). UCP-EXT section 15, which shows an
ACP purchase attributed through the merchant's UCP profile, stays valid: a reader may still tie
the records to a merchant's domain that way, and this note adds the evidence profile for a
merchant that has none.

## 14. Relation to the ACP adapter declaration

`spec/adapters/acp-v0.md` says what a held ACP object proves on its own: possession of exact
octets, and no native check (`NOT_PRESENT`, or `NOT_CHECKED` for the webhook HMAC). This note
changes none of that. The deal capsule's `response_digest` is over the JSON value of the
completed session; the adapter's digest is over the octets as delivered, so the two are different
digests of the same body and neither stands in for the other. The adapter's §4 lists what ACP
would need for a native check; if ACP adds an issuer signature or key publication, a later
version of this note can use it in place of the evidence profile's session binding.

## 15. Boundary and open points

The extension carries records and the means to check them. It carries no scores, ratings,
limits or verdicts, and nothing about any registry.

Open points:

- **ACP order field** (sections 2, 10): the order member needs ACP's agreement
  (agentic-commerce-protocol#340), and so does each closed object the member sits in.
- **Key publication in ACP** (section 4): if ACP adopts signing-key advertisement (RFC-DISC §11),
  the evidence profile's keys could move there, with a new version of this note.
- **Buyer approval** (section 5): ACP has no signed buyer approval of the session. If it adds
  one, the deal can cite it as an approval proof, as UCP-EXT section 6 allows.
- **Registration**: the effect types, the artifact type `acp.checkout_session` and
  `evidence-profile/1` are this extension's own, as UCP-EXT section 17 says of its types.
- **Publication**: the schema URL resolves only once the schema is served at
  `agentactioncapsule.org`.
