# Evidence Commitment Carriers — v0 (EXPERIMENTAL)

**Status.** EXPERIMENTAL. Informational carrier binding, kept in this repository. It is not an
Internet-Draft, it is not part of any Internet-Draft revision, and it changes no posted draft. It
is not part of the Minimum Evidence Interoperability Profile `evidence-interop/3`
([`interop-profile-v3.md`](../interop-profile-v3.md), cited here as IP) and defines no binding
token. It builds on the experimental Nostr mailbox carriage
([`nostr-mailbox-v0.md`](nostr-mailbox-v0.md), cited here as NMB). Its vectors are in
`vectors/adapters/evidence-commitment-carriers/` (§10).

**Answer in one paragraph.** A responder that answers evidence requests can say so to strangers
by publishing one signed **evidence commitment**: how to ask it, what it answers, its signed
disclosure-policy digest, how long an asker should wait, one stapled history card per evidence
stream, and the checkpoint one of those cards is anchored at. It carries no counts of its own:
the only numbers in it are the `log_size` of a log inside the checkpoint and cards it staples,
signed artifacts carried whole. This document puts the same commitment
octets on four carriers: an attestation entry in a directory record (an ARD file or a NANDA Index
record), an extension entry in an A2A Agent Card, an addressable Nostr event, and a service entry
in an ERC-8004 agent registration file.
The carriers differ only in how a stranger finds them. A verifier ignores everything a carrier
says except where the octets are. It verifies the commitment's own signature, its staples and its
`issued_at`, relies on it for a responder only when that responder's signed answers are under the
commitment's key, and hands the stapled history cards to the asker's admission pack, which judges
them as it judges any history. Finding a commitment confers no trust.

ER is `draft-mih-agent-evidence-request-05` (`spec/draft-mih-agent-evidence-request-05.md`), which defines `history_card/2` beside `history_card/1`.
Section numbers are those of its rendered `.txt`.

## 1. What this is, and what it is not

The commitment is a separate, opt-in disclosure. It carries a checkpoint, history cards and an
`issued_at`, each of which IP forbids in a discovery object [IP §11.4.3]. So:

- A commitment MUST NOT be placed inside a discovery object: the manifest, the evidence-request
  A2A extension entry [IP §11.4.4] or the MCP tool definitions [IP §11.4.5]. Each carrier below
  gives it a place of its own.
- A responder publishes a commitment only when its operator turns publishing on. The default is
  off: with publishing off, a responder publishes no commitment and no carrier entry.
- Advertising changes neither who may ask nor what is answered. A responder that publishes no
  commitment still answers under IP.

This document names no registry, no relay, no directory operator and no NIP. It defines no new
cryptography: the commitment is signed with Ed25519 [IP §6.2], and the Nostr event as NIP-01 fixes.
From ERC-8004 it reads only an agent's registration file. It uses neither the Reputation Registry
nor the Validation Registry, and nothing a carrier says becomes a score or feedback.

## 2. What was read

| Source | Version | Sections used |
|---|---|---|
| Agentic Resource Discovery (ARD) | v0.91, <https://agenticresourcediscovery.org/spec/>, read 2026-11-01, page SHA-256 `aae28848be8a33ccefc208a4356aed4cf5c487e94b5f2772f8ece0ac73259fcb` | §4.5 (the `trustManifest` term, open schema; "ARD reads only identity"), §4.5.2 (the attestation `digest` "covers the referenced attestation document itself"), §5.3 (filter on `trustManifest.attestations.type`), §5.1 (`/.well-known/ard.json`) |
| NANDA Index v2 record types | `projnanda/nanda-index-v2` commit `6d08daac6b2642159781435c79bb6f70faa79702`, `server/src/types/api/index-record.ts`, SHA-256 `338756790ef3a9dafcc51a0abaee90bcc36239481c429a53433857eb245a5460` | `Attestation` (`type`, `uri`, `mediaType`, `digest?`, `size?`, `description?`), `TrustManifest.attestations`, `IndexRecord.tags`, `trust_manifest_verified` (always `false`) |
| A2A Protocol | v1.0.1, as pinned by IP §2 (`docs/specification.md` SHA-256 `627ccfe6ffb1be2c56811c3dcc18780deb419f41cdc98248095c939b2d9dc9cb`, `specification/a2a.proto` SHA-256 `e195bf96ab630c69797851970203e1b2b6b19528f2e9803b7d904b91a5104016`) | §4.4.3 `AgentCapabilities`, §4.4.4 `AgentExtension` (`uri`, `description`, `required`, `params`), §4.6.1 extension declaration |
| NIP-01 | `nostr-protocol/nips` commit `0b54c4d1c70b046fbb2e3c599c09b641e00f5dcd`, as NMB §2 pins it | events and signatures; Kinds (the addressable range `30000 <= n < 40000`, "addressable by their `kind`, `pubkey` and `d` tag value"); single-letter tags indexed by relays |
| NIP-19, NIP-21 | same commit, as NMB §2 pins them | `naddr` (TLV `0` the `d` value, `1` relay, `2` author, `3` kind, 32-bit big-endian); the `nostr:` URI |
| NIP-24 | same commit, `24.md`, SHA-256 `1caddcaf0b6c5a626b41054910ab77e9a9ac7267e566b6ba92f9dedb599d3026` | the `t` tag ("a hashtag. The value MUST be a lowercase string") and the `r` tag ("a web URL the event is referring to") |
| NIP-65 | same commit, as NMB §2 pins it | read relays |
| NIP-94 | same commit, as NMB §2 pins it | the `x` tag ("the SHA-256 hexencoded string of the file") |
| NIPs README | same commit, `README.md`, SHA-256 `4f79971a6dbdb5be713ea523fd94d2fabe7a94c0c31230410938e247003b7269` | the kind list (only to avoid a listed kind, §5.3) |
| BIP-340 | as NMB §2 pins it | Verify |
| ERC-8004 Trustless Agents | Draft, `ethereum/ERCs` commit `503591a6e80e6e1affdd6403341e25269141f046`, `ERCS/erc-8004.md`, SHA-256 `249dc3d96ad7bbe4afd25cacd14be942eb87751abcf1608bab19a610f3c3f8a9` | Identity Registry (*agentRegistry* `{namespace}:{chainId}:{identityRegistry}`, *agentId*, *agentURI*); Agent URI and Agent Registration File (`services[]` entries `name`, `endpoint`, `version` "a SHOULD, not a MUST", custom fields as the OASF entry's `skills`; `registrations[]` of `agentId` and `agentRegistry`; `supportedTrust`, "If absent or empty, this ERC is used only for discovery, not for trust"); Endpoint Domain Verification (`/.well-known/agent-registration.json`) |
| EIP-55 | <https://eips.ethereum.org/EIPS/eip-55> | mixed-case checksum addresses: the case carries a checksum, not the address |

All are informative references. The sources were read only. Nothing was posted to them.

## 3. The commitment

The commitment's profiles are `evidence-commitment/0` and `evidence-commitment/1`. The profile
fixes the full member list and refuses any member beyond it; it is specified outside this
document. This document reads only the members below, and a verifier of this document applies no
other member rule.

| Member | Read for |
|---|---|
| `profile` | the profile; also the type of the directory entry (§5.1) |
| `node_id` | 64 lowercase hex: the responder's node identifier; the Nostr event's `d` (§5.3) |
| `key_id` | 64 lowercase hex: the responder's Ed25519 public key, raw. The commitment's key (§6, V2 and V5) |
| `spki` | base64: the same key as DER SubjectPublicKeyInfo |
| `issued_at` | `YYYY-MM-DDTHH:MM:SSZ`: when the responder signed it (§6, V4) |
| `checkpoint.bytes`, `checkpoint.sha256` | the checkpoint one stapled card is anchored at (below), base64, and its SHA-256 in 64 lowercase hex (V3) |
| `history_cards[]` (`/1`) | one stapled card per stream: `stream`, `checkpoint_key` (base64url DER SPKI, optional), `bytes` (base64), `sha256` (V3, V6) |
| `history_card` (`/0`) | one stapled card; read as a list of one |
| `ask.nostr` (`/1`, optional) | the Nostr route (below) |
| `sig` | `{"alg": "Ed25519", "canon": "jcs", "value": <base64url>}` |

**Which checkpoint.** `checkpoint` is the checkpoint at which one of the commitment's stapled
cards is anchored: the checkpoint that the `coverage` of the request the card answers resolved
[ER], which is the last checkpoint the card lists (in a `history_card/2`, that of the last entry
of its `history`). It is a checkpoint of that card's own stream. A commitment that staples one
card carries that card's anchor. One that staples cards of several streams carries the anchor of
one of them, chosen by the responder; the other cards are anchored on their own logs, and their
anchors need not equal it. A responder MUST carry such a checkpoint, and MUST NOT carry a
checkpoint of a log that no stapled card covers. The profile fixes how `bytes` encodes
the checkpoint, for example by wrapping the signed statement in an attestation; this paragraph
names which checkpoint is carried, not its octets. A verifier of this document checks only that
`checkpoint.bytes` is not empty and that `checkpoint.sha256` is its digest (V3), and compares it
with no card; V6 hands the cards to the admission pack, which judges them by its own terms (§7).

**Relative addresses.** A commitment profile may name a file beside the commitment by a relative
address, for example `lcap.policy_uri` for the responder's disclosure policy. A reader resolves it
against the address the commitment file was fetched from (RFC 3986 §5), not against the root of
that site. Octets taken from a Nostr event's `content`
(§5.3) were not fetched from any address, so the address cannot be resolved from them; a reader that
fetches the same octets from the event's `r` URI resolves against that URI. The `r` tag alone is not
a base: whoever republishes the event chooses it. The same holds for any reader that has the octets
and no address they were served at. A file read from a relative address counts only as far as the
signed commitment commits to it, for example by a digest of the file's bytes (`lcap.policy_digest`
beside `lcap.policy_uri`): an address alone shows nothing about what is served there.

**Signing.** The signed octets are the commitment without `sig`, in JCS (RFC 8785). The signature
is Ed25519 (RFC 8032) over them, verified under the key in `spki` with strict Ed25519 as the
capsule draft's Conventions section defines it (`spec/draft-mih-scitt-agent-action-capsule-08.md`,
the rule `spec/interop-profile-v3.md` §5.2 also names): the key and R canonical and not of small
order, S below the group order, and the cofactorless equation. A signature that fails it is a failed
signature, whatever trust a reader places in the key.

**The Nostr route, `ask.nostr`.** A responder that is asked through the Nostr mailbox (NMB) or
announces on Nostr (§5.3) carries `ask.nostr`, an object with exactly two members, both required
when it is present:

| Member | Value |
|---|---|
| `ask.nostr.mailbox_key` | the mailbox key [NMB §3]: secp256k1, BIP-340 x-only, 64 lowercase hex |
| `ask.nostr.relays` | a non-empty list of distinct `wss://` URLs: the relays the responder reads (NIP-65 read relays) [NMB §4.3], and the relays it announces to (§5.3) |

The two members travel together: a mailbox key without relays cannot be reached, and relays
without a key address nobody. A commitment profile that carries this route uses these names and
this shape. They settle NMB's open points N-4 and N-5. `ask.nostr` is not a binding token, since
NMB defines none (its Status and N-6), so it is not listed in `ask.bindings`.

**Which route to use.** A requester takes `ask.nostr` only from a commitment that passes V0 to V4
(§6) and whose `key_id` is a responder key its trust policy accepts for the responder it means to
ask [IP §7.2, `responder_trust`]. That commitment is the trusted source NMB §3 requires. V5 cannot
come first, because no answer exists before the first ask. A commitment whose `key_id` the policy
does not accept for that responder is a route to whoever holds that `key_id`: answers through it
are bound to that key alone (V5), and a failure among them is never adverse to another
responder [NMB §3].

## 4. Digests

A **commitment digest** is SHA-256 over the commitment octets exactly as served, never over a
re-serialization. A directory entry, an A2A entry and an ERC-8004 entry write it `sha256:`
followed by 64 lowercase hex. The Nostr `x` tag writes the 64 lowercase hex alone, as NIP-94 does.

The commitment's octets change each time the responder re-issues it, with a new `issued_at`, and
possibly a new card or checkpoint (§3). A digest in a carrier names one version and goes stale. A
digest that does not match the octets is a carrier fact, never a reason to reject octets that
verify (V1).

## 5. Carriers

### 5.1 Directory record: the attestation entry

An ARD entry (in `/.well-known/ard.json`) or or a NANDA Index record carries one entry
in `trustManifest.attestations[]` (`trust_manifest.attestations[]` in an index record):

| Member | Value |
|---|---|
| `type` | the commitment's `profile`, `evidence-commitment/1` or `evidence-commitment/0` |
| `uri` | where the commitment octets are served: an `https:` URI, or the `nostr:` `naddr` of the responder's announce event (§5.3) |
| `mediaType` | `application/json` |
| `digest` | the commitment digest, `sha256:<hex>` (§4) |
| `description` | fixed text, for example "Answers evidence requests about its own records; verify the commitment, not this entry" |

The entry carries no `size`: a size in a carrier is a count. A record that carries the entry
SHOULD also list `evidence-request` in its `tags`, so that a directory search can filter on it.
ARD leaves the trust manifest's schema open and reads only `identity` [ARD §4.5], and the index
stores manifests unverified (`trust_manifest_verified` `false`). Both match V1: the entry is a
pointer, and the commitment is what is verified.

### 5.2 A2A Agent Card: the commitment extension entry

An Agent Card carries the commitment pointer in its own `AgentExtension` in
`capabilities.extensions` [A2A §4.4.3, §4.4.4, §4.6.1]:

| Field | Value |
|---|---|
| `uri` | exactly `https://github.com/action-state-group/agent-action-capsule/blob/main/spec/bindings/evidence-commitment-carriers-v0.md` |
| `description` | fixed text, for example "Points to this agent's signed evidence commitment; verify the commitment, not this entry" |
| `required` | `false` |
| `params` | exactly `{"commitment_uri": <https: URI>, "commitment_digest": "sha256:<hex>"}` |

The URI is compared as a string and is not dereferenced. `required` is `false` because a client
that ignores the entry still works [A2A §4.4.4]. The entry is kept apart from the evidence-request
entry of IP §11.4.4: that entry's `params` is the manifest and nothing else, and a card whose
evidence-request entry carries a commitment member breaks IP §11.4.3 (V0, `discovery_object`). A
card's JWS, when present, authenticates the card. Its signer is not compared with `key_id` (V5).

A2A has no directory. A stranger reaches the card through a known domain or through a directory
record that lists the card.

### 5.3 Nostr: the announce event

The responder publishes one NIP-01 event, signed by its mailbox key (`ask.nostr.mailbox_key`),
to every relay in `ask.nostr.relays`:

| Field | Value |
|---|---|
| `kind` | `34700` |
| tag `d` | exactly one: `["d", <node_id>]` |
| tag `t` | exactly one: `["t", "evidence-commitment"]` (NIP-24) |
| tag `x` | exactly one: `["x", <commitment digest, 64 lowercase hex>]` (NIP-94) |
| tag `r` | optional, at most one: `["r", <https: URI where the commitment octets are served>]` (NIP-24) |
| `content` | the commitment octets in base64url without padding, as the mailbox kinds carry octets [NMB §4]; or the empty string (Size, below) |

`34700` is in NIP-01's addressable range, so a relay keeps the latest event per mailbox key and
`d`, and a republished commitment replaces the last. It is absent from the kind list at the pinned
commit, and it is a placeholder, not registered anywhere (C-1). It is separate from the mailbox
kinds `4700` and `4701` [NMB §4].

**Find.** A stranger subscribes with `{"kinds": [34700], "#t": ["evidence-commitment"]}` on relays
it knows of; with `{"kinds": [34700], "#d": [<node_id>]}` for a node it already knows of.

**Address.** The event's address, for a directory entry's `uri` (§5.1), is the NIP-21 `nostr:` URI
of a NIP-19 `naddr` whose `d` value is `node_id`, whose author is the mailbox key, whose kind is
`34700` and which carries at least one relay from `ask.nostr.relays`. Without a relay hint a reader
does not know where to ask.

**Size.** Relays cap event size, and the checkpoint and cards count toward it. A commitment is
signed over every member, so an event never carries an edited commitment: one with its card
octets removed fails its signature (V2). A responder whose commitment does not fit puts the empty
string in `content`, keeps the `x` tag, and adds an `r` tag when it can serve the octets
elsewhere. A reader then fetches the octets from `r`. Without `r` the responder is not findable on
this carrier (C-2).

**Attribution.** After the commitment verifies (§6), an event whose `pubkey` is the commitment's
`ask.nostr.mailbox_key` and whose `d` is the commitment's `node_id` is **announced** by the
responder. Any other event carrying the same octets is **relayed**. Either way the octets are the
same, and they are what is verified. The author is never compared with `key_id` (V5).

### 5.4 ERC-8004: the registration file's service entry

An agent registered in an ERC-8004 Identity Registry carries the commitment pointer in one entry
of its registration file's `services[]`, the file its *agentURI* resolves to [ERC-8004, Agent URI
and Agent Registration File]:

| Member | Value |
|---|---|
| `name` | exactly `evidence-commitment` |
| `endpoint` | where the commitment octets are served: an `https:` URI, or the `nostr:` `naddr` of the responder's announce event (§5.3) |
| `version` | the commitment's `profile`, `evidence-commitment/1` or `evidence-commitment/0` |
| `digest` | the commitment digest, `sha256:<hex>` (§4) |

The entry has exactly these four members, so it carries no size and no count (§5.1). A
registration file carries at most one entry named `evidence-commitment`. A file with none, such as
a `/.well-known/agent-registration.json` that holds only `registrations`, carries no commitment on
this carrier: it is not a carrier entry, and it has no result. ERC-8004 makes `version`
optional and allows other members in an entry; this entry requires the first and allows none of
the second. `digest` is a member of this entry only, so a stale pointer shows on this carrier as on
the others (V1).

**Registrations.** A verifier that reached the file from an agent, an *agentRegistry* and an
*agentId* on that registry, reads the entry only when the file's `registrations[]` has an element
whose `agentId` is that *agentId* and whose `agentRegistry` names the same registry. Any element
may match, since an agent can be registered on several registries. `agentId` is a JSON integer
compared by value. It is a uint256, so it is compared exactly, without loss of precision, never as a
floating-point number past 2^53. An `agentId` of any other type, a string of digits included, does
not match.
The registries are the same when the namespace and chain id are the same and the address is the
same with letter case ignored (EIP-55 case is a checksum). Without one, the file is not that agent's file, and the entry is not read for that
agent. The same rule applies to a file read at `/.well-known/agent-registration.json`. A verifier
that reached the file with no agent in hand, by a link, has no *agentId* to compare and skips this
check. A match proves what ERC-8004's own domain check proves and nothing more: it binds no key
(V5).

**What is not read.** This document defines no `supportedTrust` value, and a verifier does not
read the list. Absent or empty, ERC-8004 calls itself discovery only, which is V7. A file may
still list values for other purposes. A verifier also reads nothing else in the file or the
registry: the token's owner, `agentWallet`, on-chain metadata, `active`, the other `services[]`
entries and the registry's events. The commitment digest is not put in on-chain metadata: it names
one version and goes stale each time the commitment is re-issued (§4).

The registration file is found as ERC-8004 says: *agentURI* resolves it whatever its scheme
(`https:`, `ipfs:` or a `data:` URI), and an agent's domain may also serve it at
`/.well-known/agent-registration.json`. The same domain can serve that file beside
`/.well-known/ard.json` (§5.1) and an A2A card (§5.2), each pointing to the same commitment.

## 6. Verify (every carrier)

A verifier applies these steps to every commitment it obtains, from any carrier. The first step
that fails names the result.

- **V0, carrier form.** The entry has the form its carrier section gives (§5.1, §5.2, §5.3 or
  §5.4), and for A2A the evidence-request entry carries no commitment member. A failure names the
  carrier check (`directory_entry`, `a2a_entry`, `discovery_object`, `nostr_event`,
  `erc8004_entry`). For a Nostr event the form includes its NIP-01 `id` and BIP-340 signature. For
  an ERC-8004 file reached from an agent, the registrations check of §5.4 comes first, and its
  failure is `erc8004_registration`; the entry's form is checked after it. The entry is then not
  read.
- **V1, octets.** Take the octets: from `content` when it is not empty, otherwise from the `uri`,
  `commitment_uri`, `endpoint` or `r` tag. A `nostr:` `naddr` there resolves to its announce event
  first (§5.3), and the octets are that event's. A carrier digest that does not match the octets is reported as
  `digest_mismatch` and changes nothing else: for a URI it means the pointer is stale. The octets
  are verified on their own, below.
- **V2, signature.** The octets parse as a JSON object with a `profile` of §3; `key_id` is the raw
  key of `spki`; and `sig` verifies with strict Ed25519 (§3, "Signing") over the JCS of the rest
  under `spki`. Failures:
  `commitment_form`, `key_id_spki`, `commitment_signature`. A commitment that fails here is
  refused, whichever carrier brought it.
- **V3, staples.** `checkpoint.bytes` decodes to at least one octet, and `checkpoint.sha256` and
  every card's `sha256` are the SHA-256 of their decoded `bytes`. Failure: `staple_digest`. This
  document reads the top-level `checkpoint` for nothing else.
- **V4, newest wins.** A commitment whose `issued_at` is later than the time at which the verifier
  read the carriers plus the clock skew it configures is **future_dated** (one dated exactly at that
  time plus skew is not) and takes no part in this step, so a commitment
  signed with a wrong clock cannot supersede every later one. Among the other commitments that
  pass V2 and V3 with the same `key_id` and `node_id`, the one with the latest `issued_at` is
  **current**; the others are **superseded**. Two with the same `issued_at` and different octets
  are **conflicting**: the responder's key signed both, and neither is current until the verifier
  reads, from any carrier, one with a later `issued_at`. Arrival order and carrier never decide.
- **V5, key binding.** `key_id` is proven only by the Ed25519 signature on the responder's
  evidence answers, an envelope [IP §6.2] or a refusal [IP §6.3], on whatever channel they arrive.
  A verifier relies on a commitment for a responder only when that responder's answers verify under
  `key_id`. A commitment under another key does not describe that responder (`key_mismatch`). The
  mailbox key, the Nostr event author and an A2A card's JWS signer are never compared with
  `key_id`: they are routes or carriage, not the responder's identity [NMB §3; ER §3.6].
- **V6, hand-off.** Once V5 has bound the current commitment to the responder, each of its stapled
  cards goes to the asker's admission pack as history: its `bytes`, `stream` and `checkpoint_key`,
  with the commitment's `key_id`. A commitment not bound hands on nothing. Whatever a card is judged by (its witness receipts and the keys the asker accepts for
  them, its age, the asker's first-use pins, dropped or new streams, and consistency to a
  checkpoint the asker holds) is that pack's terms, not this document's (§7).
- **V7, no trust from discovery.** Passing V0 to V5 means the commitment is the responder's own
  signed statement, and nothing more.

To learn a newer commitment, the verifier reads the carriers again. This revision defines no
request for the commitment itself (C-3).

## 7. History cards go to the admission pack

This document does not judge a history card. It delivers each card of a verified commitment (V6)
to the asker's admission pack, which reads it as any other history, with the same terms and no
mechanism of its own here. Witness labels, log age, first-use pins and their consistency checks
are left to that pack and to the history-card and admission design that defines them (C-6). Two
facts constrain any such term: the card's checkpoints are signed by `checkpoint_key`, which need
not be the responder's key [IP §6.2.1; P-31], and another commitment can staple the same public
card, so nothing in a card alone binds its log to `key_id`.

The vectors fix a card format for testing only, the one of
the company copy of `inference-service-history-profile-v0.md` §9: a card
`{anchor, derivation, evidence_stream, history, subject}` whose `history` entries are
`{checkpoint, receipts}`. This document does not register a card format.

## 8. What a carrier can and cannot do

| A carrier, or whoever controls it, can | What the verifier sees | Result |
|---|---|---|
| serve stale octets | an older `issued_at` | superseded by a newer commitment from any carrier (V4) |
| staple another responder's public cards | cards whose `checkpoint_key` is that responder's log key | handed to the admission pack with that key (V6, §7) |
| point at another responder's commitment | a commitment under that responder's key | `key_mismatch` for the responder it is asked about (V5) |
| alter the octets | a signature that fails | refused, `commitment_signature` (V2) |
| keep a digest that does not match | `digest_mismatch` | the octets are verified on their own (V1) |
| re-post a commitment under another Nostr key | an author that is not the mailbox key | relayed, the same verified octets (§5.3) |
| serve another agent's registration file for an *agentId* | `registrations[]` naming another agent | `erc8004_registration`, not read (§5.4) |
| take over a domain and replace card and commitment | a commitment under a new `key_id` | a different responder (V5) |
| hide or drop the entry | nothing | other carriers still work |

| A carrier cannot | Why |
|---|---|
| make a commitment that verifies | it does not hold the responder key |
| make a newer commitment lose to an older one | V4 compares signed `issued_at`, not carrier or arrival; a future-dated one takes no part |

## 9. Privacy considerations

Publishing a commitment discloses, to everyone, what IP keeps out of discovery: that the
responder keeps evidence streams, their history cards with their witnesses and timing, the
checkpoint one card is anchored at, and its routes. That is why publishing is opt-in and off by default (§1). The card is
safe to serve under the digests-only tier [ER §8.1], but it is history, and a responder that would
not publish its history MUST NOT publish a commitment. Over Nostr the announce event, its relays
and the mailbox key are public [NMB §8].

## 10. Vectors

The vectors are in `vectors/adapters/evidence-commitment-carriers/`.
`python/scripts/generate_evidence_commitment_carriers_vectors.py` generates them
deterministically, and `python/tests/test_evidence_commitment_carriers_vectors.py` checks them
offline with its own code: strict Ed25519 for commitments, NIP-01 `id` and
BIP-340 for events (NMB's checks), and bech32 for `naddr`. Answers for V5 are envelopes of the IP
corpus, verified by IP's reference verifier. Each case carries the carrier entries, the octets each
URI serves, for an ERC-8004 entry the agent the verifier resolved the file from (no chain is read), the verifier's time and, where it applies, the answer, with the expected result of
every step and, once V5 binds the commitment, the cards V6 hands on.

| Case | What it shows | Sections |
|---|---|---|
| `three-carriers-one-commitment` | the same commitment through a directory entry, an A2A entry and a Nostr event: one digest, verified once, current, key bound, its card handed on, the event announced | §5, §6 |
| `directory-entry-naddr` | a directory entry whose `uri` is the announce event's `naddr`: resolved to the event, same octets | §5.1, §5.3 |
| `nostr-over-size-r-tag` | an event with empty `content`, its `x` digest and an `r` URI: octets fetched from `r` | §5.3 |
| `nostr-relayed-by-other-key` | the genuine commitment in an event by another key: verified, relayed | §5.3 |
| `forged-carrier-entry` | a Nostr event whose content is the commitment with a member changed: refused, `commitment_signature` | §6 V2, §8 |
| `forged-key-id` | a commitment signed under one key whose `key_id` names the responder: refused, `key_id_spki` | §6 V2 |
| `stale-digest` | a directory entry whose digest names an older version: `digest_mismatch`, the octets verify | §4, §6 V1 |
| `staple-digest-mismatch` | a commitment, signed as it is, whose card digest is not its card bytes' SHA-256: refused, `staple_digest` | §6 V3 |
| `empty-checkpoint` | a commitment, signed as it is, whose checkpoint bytes are empty and carry their SHA-256: refused, `staple_digest` | §6 V3 |
| `answer-key-mismatch` | a valid commitment under another key, and an answer signed by the responder: `key_mismatch` | §6 V5 |
| `older-beside-newer` | two valid commitments under one key from two carriers: the later `issued_at` is current, the other superseded | §6 V4 |
| `same-issued-at-conflict` | two valid commitments with one `issued_at` and different octets: conflicting, none current | §6 V4 |
| `later-commitment-resolves-conflict` | two conflicting commitments and a third with a later `issued_at`: the third is current, both others superseded | §6 V4 |
| `future-dated-issued-at` | a valid commitment dated past the verifier's time and clock skew, beside the current one: `future_dated` | §6 V4 |
| `directory-entry-with-size` | a directory entry with a `size` member: `directory_entry`, not read | §5.1, §6 V0 |
| `a2a-entry-required` | a commitment extension entry with `required` set: `a2a_entry`, not read | §5.2, §6 V0 |
| `unknown-commitment-profile` | octets whose `profile` is not one of §3's: `commitment_form`, refused | §3, §6 V2 |
| `issued-at-at-skew-limit` | a valid commitment dated exactly at the read time plus skew: not `future_dated`, current | §6 V4 |
| `issued-at-past-skew-limit` | a valid commitment dated one second past the read time plus skew: `future_dated` | §6 V4 |
| `a2a-commitment-in-discovery-object` | the commitment pointer in the evidence-request entry's `params`: `discovery_object`, not read | §5.2, §6 V0 |
| `nostr-event-bad-signature` | an announce event whose signature does not verify: `nostr_event`, not read | §6 V0 |
| `four-carriers-one-commitment` | the same commitment through a directory entry, an A2A entry, a Nostr event and an ERC-8004 entry on one domain: one digest, verified once, current, key bound, its card handed on | §5, §5.4, §6 |
| `erc8004-data-uri-naddr` | an *agentURI* that is a `data:` URI, an entry whose `endpoint` is the announce event's `naddr`, a `registrations[]` whose second element matches the agent, and a `supportedTrust` that is not read: resolved to the event, same octets | §5.4, §5.3 |
| `erc8004-stale-digest` | an ERC-8004 entry whose `digest` names an older version: `digest_mismatch`, the octets verify | §4, §5.4, §6 V1 |
| `erc8004-entry-with-size` | an ERC-8004 entry with a `size` member: `erc8004_entry`, not read | §5.4, §6 V0 |
| `erc8004-entry-bad-version` | an ERC-8004 entry whose `version` is not a profile of §3: `erc8004_entry`, not read | §5.4, §6 V0 |
| `erc8004-entry-bad-scheme` | an ERC-8004 entry whose `endpoint` is neither `https:` nor `nostr:`: `erc8004_entry`, not read | §5.4, §6 V0 |
| `erc8004-two-entries` | a registration file with two `evidence-commitment` entries: `erc8004_entry`, neither read | §5.4, §6 V0 |
| `erc8004-registration-mismatch` | a file reached from an agent whose `registrations[]` names another `agentId`: `erc8004_registration`, not read | §5.4, §6 V0, §8 |
| `erc8004-registry-mismatch` | a file whose `registrations[]` names the `agentId` on another chain: `erc8004_registration`, not read | §5.4, §6 V0, §8 |
| `erc8004-agent-id-string` | a file whose `registrations[]` gives the `agentId` as a string of digits: `erc8004_registration`, not read | §5.4, §6 V0 |
| `erc8004-registration-before-entry` | another agent's file that also has two entries: the registrations check comes first, `erc8004_registration` | §5.4, §6 V0 |
| `erc8004-registrations-only` | a well-known file holding only `registrations`, beside a directory entry: no carrier entry, no result | §5.4 |
| `erc8004-reached-by-link` | a file reached by a link, with no agent in hand: the registrations check is skipped, the entry is read | §5.4 |
| `erc8004-forged-octets` | an ERC-8004 entry pointing to the commitment with a member changed: refused, `commitment_signature` | §5.4, §6 V2, §8 |
| `strict-small-order-key` | a commitment under a small-order key (the identity point) with a signature a lenient verifier accepts over any message: refused, `commitment_signature` | §3, §6 V2 |
| `strict-identity-r` | a commitment signed by the responder's key with R the identity point, which a lenient verifier accepts: refused, `commitment_signature` | §3, §6 V2 |

The workflow `.github/workflows/vectors.yml` regenerates the vectors, fails
when the committed files differ, and runs the test. No relay, directory, chain or host is contacted. V6
only hands the cards on, so it has no result of its own to test.

## 11. Open points

- **C-1. Event kind.** `34700` is a placeholder in the addressable range, unregistered, as NMB
  N-1 treats the mailbox kinds. A NIP or a registered kind is proposed only once a second,
  independent implementation exists.
- **C-2. Over the size cap with nowhere to host.** Such a responder is not findable on Nostr. Its
  commitment can still reach a stranger through a directory record with an `https:` URI.
- **C-3. Asking for the commitment.** The verifier rereads carriers for a newer commitment. A
  request for the responder's current commitment over the mailbox or A2A is not defined:
  re-reading the carriers serves the size fallback except for C-2.
- **C-4. The extension URI.** The A2A entry's URI names this document. If the text moves into an
  Internet-Draft, the URI moves with it, as IP's extension URI names its draft [IP §11.4.4]. An
  Agent Card that still lists the old URI is not read as a commitment entry, so a responder
  re-publishes its card with the new URI when the URI moves. No stable identifier is proposed:
  this URI names the text, and a name that outlived the text would be a registry (C-5).
- **C-5. A directory type URI.** The directory entry's `type` is the profile string. A URL type is
  not proposed; no registry is.

- **C-6. Judging the cards.** Witness labels, log age, first-use pins and consistency to a held
  checkpoint are terms of the admission pack, under the history-card and admission design now in
  progress. This document adds none, so a card is judged the same whether it arrived by a carrier
  here or another route.
- **C-7. The ERC-8004 service name.** ERC-8004 keeps no list of service names. `evidence-commitment`
  is this document's name, as the `t` value of §5.3 is, and is registered nowhere (C-5).

## References

- ER: `draft-mih-agent-evidence-request-05`, `spec/draft-mih-agent-evidence-request-05.md`.
- IP: Minimum Evidence Interoperability Profile v3, `evidence-interop/3`, `spec/interop-profile-v3.md`.
- NMB: Nostr Mailbox Carriage v0, `spec/bindings/nostr-mailbox-v0.md`.
- ARD v0.91, NANDA Index v2, A2A v1.0.1, NIP-01, NIP-19, NIP-21, NIP-24, NIP-65, NIP-94, BIP-340,
  ERC-8004, EIP-55 (informative): §2.
- RFC 8032 (Ed25519), RFC 8785 (JCS), RFC 4648 §5 (base64url).
