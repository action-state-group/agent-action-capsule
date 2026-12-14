# Controller Binding — v0

**Status.** Informational, pre-Internet-Draft, kept in this repository. It changes no
Internet-Draft. It defines one signed object, the **binding record**, by which the holders of two
signing keys jointly state how the two keys are related, and the properties a verifier reports for
it. The Minimum Evidence Interoperability Profile (`spec/interop-profile-v0.md`, cited here as IP)
uses it in issuer independence (IP §6.7.4). Evidence Bundle `-02` restates the binding record and
defines the `controller_binding` `composed/v1` join basis from it (§8). Where this document needs a rule that no other
document states, it lists it under [Open points](#11-open-points) (CB-1, CB-2, …).

A binding record shows that whoever held each of the two private keys signed it. That is all its
signatures show. It does not show who controls either key, and it never establishes an identity.

## Dependency boundary

**Owns:** the binding record, its member names and signing input (§3, §4), the claim types and
their verification methods (§3.2), the key types and how each signs (§3.3, §4.1), the JWT encoding of a binding (§3.4), the revocation
statement (§5), the declaration of a complete revocation list (§5.1), the binding properties (§6),
what a verifier reports (§7), and the `controller_binding` join basis derivation that EB `-02`
adopts (§8).

**Uses unchanged:**

| Tag | Document | What this document takes from it |
|---|---|---|
| IP | `spec/interop-profile-v0.md` (`evidence-interop/0`) | the value conventions (§5.2), the as-transmitted rule for foreign objects (§5.1), the per-property status vocabulary (§7.1), issuer independence (§6.7.4) |
| EB | `draft-mih-zhang-agent-disclosure-bundle` -02 (`spec/draft-mih-zhang-agent-disclosure-bundle-02.md`; -01 posted 2026-10-20) | the `composed/v1` block, its joins and its redundancy rule ("The composed/v1 Extension") |
| BIP-340 | Bitcoin Improvement Proposal 340, "Schnorr Signatures for secp256k1" | x-only public keys and signature verification, for the `bip340` key type (§3.3, §4.1) |
| NIP-01 | Nostr Implementation Possibilities 01, "Basic protocol flow description" | the event, its serialization and its id, for the `bip340` key type (§4.1) |
| SEC 1 | SEC 1 v2, "Elliptic Curve Cryptography" | the compressed encoding of an elliptic curve point (§2.3.3) and its decoding (§2.3.4), for the `p256` key type (§3.3) |
| FIPS 186-5 | NIST FIPS 186-5, "Digital Signature Standard" | the P-256 curve and ECDSA signature verification, for the `p256` key type (§4.1) |
| JOSE | RFC 7515 (JWS), RFC 7517 (JWK), RFC 7518 (JWA), RFC 7519 (JWT), RFC 7638 (JWK Thumbprint), RFC 7800 (`cnf`) | the compact serialization, ES256, NumericDate, the JWK of a P-256 key and its thumbprint, and the `cnf` member, for the JWT encoding (§3.4) |

**Interop profile revision.** This profile stays on `evidence-interop/0`: IP is
`spec/interop-profile-v0.md` as of commit `1456285979bd759b7828fd3ccc4a24296074e552`, which is
frozen, not `spec/interop-profile-v1.md` (`evidence-interop/1`). The IP sections it cites (§5.1,
§5.2, §6.7.4, §7.1) are the same in `evidence-interop/1`, which changes only the ER pin, the refusal
reasons and their mapping (IP v1 P-65). Re-pinning to `evidence-interop/1` is a revision of this
profile.

**Does not define:** any identity, account or naming scheme; any identity provider; any registry of
keys, controllers or organizations; any trust policy; how two key holders meet to sign; or what a
relying party should conclude from a binding.

## 1. Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

Terms from IP §1 are used unchanged. This document adds:

- **Bound keys:** the two keys a binding record names in `keys`.
- **Key holder:** whoever can sign with a bound key. This document says nothing about who that is.
- **Ceremony:** the signing of one binding record by both key holders. The two signatures need not
  be made at one moment, and nothing in the record shows when either was made. `issued_at` is the
  time the signers state (CB-2).
- **In effect at T:** a binding is in effect at time T when `not_before` ≤ T < `not_after` and no
  revocation statement that applies (§5) has `revoked_at` ≤ T.

All values follow IP §5.2: digests and key identifiers are 64 lowercase hexadecimal characters, a
key identifier is a raw Ed25519 public key, signatures are Ed25519, and times are RFC 3339 UTC with
`Z` and seconds precision. The one exception is a bound key whose key type (§3.3) is not
`ed25519`: its key identifier and its signatures follow that key type (§4.1).

## 2. What a binding is for

Two keys can sign records that agree with each other: for example a node key that runs a service
and a holder key that a personal agent signs with. A relying party that sees the two signatures
cannot tell whether two parties stated the same thing, or one party stated it twice (IP §6.7.4).
A binding record is how the key holders themselves say which it is. It is used in two ways:

1. **Issuer independence** (IP §6.7.4). A binding that applies to two members presented as
   corroborating makes the pair *redundant, not corroborating*. It never makes them corroborating,
   and a binding that does not apply leaves the pair where it would be without one.
2. **Joining two families of records** (§8). Records signed under the two bound keys can be joined
   as records about the activity of keys whose holders bound them, for example a service History and a personal
   History, without either key holder revealing who they are.

## 3. The binding record

### 3.1 Members

A binding record is a JSON object with exactly these members, plus the ones its claim type adds
(§3.2):

| Member | Value |
|---|---|
| `binding_version` | the text string `controller-binding/0` |
| `claim` | one claim type of §3.2 |
| `method` | a verification method token: one of §3.2 for that claim type, or one this revision does not define for a binding record. `jwt_es256_pop/0` is defined only for the JWT form (§3.4), so a binding record that names it is well formed and its signatures are `NOT_CHECKED`, as under any method a verifier does not implement |
| `keys` | an array of exactly two distinct key identifiers, in ascending order, each in the form its key type gives (§3.3) |
| `key_types` | OPTIONAL: an array of exactly two key type tokens (§3.3), one per entry of `keys` and in its order. When it is absent, both keys are `ed25519` |
| `issued_at` | a time: the ceremony, as the signers state it |
| `not_before` | a time, not later than `issued_at`. An earlier `not_before` is the signers' statement about records signed before the ceremony, and nothing checks it |
| `not_after` | a time, later than `issued_at` |
| `revocation` | the revocation method; this revision defines one, `revocation_statement/0` (§5) |
| `nonce` | a text string chosen for this ceremony, so that two ceremonies over the same keys and times give two records. When `key_types` names a `bip340` or a `p256` key, at least 32 lowercase hexadecimal characters (§9.3, §9.5) |
| `sigs` | an array of exactly two objects `{key_id, sig}`, one per bound key, in the order of `keys` (§4) |

A binding record with a duplicate member name, a missing member other than `key_types`, a member
this section or §3.2 does not list for its claim type, or a value outside its form is malformed. So is a record whose
`method` is defined in §3.2 for another claim type, and a record whose two `keys` are the same key:
a key bound to itself is redundant, and binding it states nothing.

Ascending order is the order of the two key identifiers as text: compared character by character
as lowercase hexadecimal, a shorter one that is a prefix of the longer coming first. It is not
numeric order: a 66-character `p256` key identifier starting `03` comes before a 64-character
one starting `89` (the vector `valid-p256-key`).

A verifier reads `key_types` first, and then each entry of `keys` in the form of the key type at
its position. A key identifier is 64 lowercase hexadecimal characters for an `ed25519` or a
`bip340` key and for a key type §3.3 does not list, and 66 for a `p256` key (§3.3). Whether a key
identifier in its form is a valid key is not a question of form: a key that is not one verifies no
signature (§4.1).

### 3.2 Claim types and their verification methods

| `claim` | Added members | `method` | The two key holders state |
|---|---|---|---|
| `same_controller_asserted` | none | `dual_signature/0` | that one controller holds both keys |
| `delegated_by` | `delegator`: one of `keys` | `dual_signature/0` | that the holder of `delegator` delegated to the holder of the other key, who accepted |
| `same_organization_credentialed` | `credential`: `{issuer, method, digest}` | `dual_signature_credential/0` | that both keys are held within one organization, as the credential states |

- **`dual_signature/0`:** both bound keys sign the signing input of §4. Both signatures verifying
  is the whole method.
- **`dual_signature_credential/0`:** `dual_signature/0`, plus a credential: a signed object from a
  third key, `credential.issuer`, stating that both bound keys belong to one organization.
  `credential.digest` is the SHA-256 of the credential's octets as transmitted (IP §5.1), and
  `credential.method` names the credential's native verification method. The credential is
  delivered beside the binding record, and how is the using profile's choice. This revision
  registers no credential format (CB-3). The organization is whatever the credential names. A
  verifier compares it with nothing and never presents it as an identity.

A verifier that does not implement a record's `method`, including a method this revision does not
define, reports `controller_binding_signatures` as `NOT_CHECKED` (IP §7.1). The record is then not
used (§6.2), because its signatures were not verified.

`delegated_by` states a relation, not a scope. It does not say what was delegated, and a verifier
reads no authority from it (CB-4).

### 3.3 Key types

A key type says what a key identifier is and how that key signs (§4.1). An Ed25519 public key and a
BIP-340 public key are both 32 octets, so a verifier cannot tell them apart from the key
identifier. The record states the type of each key in `key_types`, and both keys sign it, so
neither key holder can change the other key's type without that key's signature.

| Token | Key identifier | Signs by |
|---|---|---|
| `ed25519` | a raw Ed25519 public key (RFC 8032) | Ed25519 over the signed octets |
| `bip340` | a BIP-340 x-only secp256k1 public key, the key a Nostr identity (NIP-01) is | a Nostr event over the signed octets' digest (§4.1) |
| `p256` | a P-256 (FIPS 186-5) public key in the SEC 1 compressed form: 33 octets, the first `02` or `03`, written as 66 lowercase hexadecimal characters | ECDSA with SHA-256 over the signed octets (§4.1) |

A record whose `key_types` holds a token this table does not list is well formed. A verifier
reports its `controller_binding_signatures` as `NOT_CHECKED`, as for a method it does not
implement (§3.2), and the record is then not used (§6.2). A verifier that implements this revision
implements every token in this table.

A key type is a statement about the key, not about who holds it. A `bip340` key is often a Nostr
identity, and binding it links that identity to the other key wherever the record is shown (§9.3).
A `p256` key is often published too, for example in DNS or in a key registry, and the same holds
for it (§9.5).

A `p256` key identifier has one spelling. The uncompressed SEC 1 form, a JSON Web Key and any
other encoding of the same key are not key identifiers of this type: a record that uses one is
malformed (§3.1). A record whose `keys` holds a 66-character key identifier is malformed to a
verifier of a revision without the `p256` type, whatever its `key_types` says.

### 3.4 The JWT encoding

A binding between a `p256` key and an `ed25519` key MAY instead be written as a JSON Web Token: a
**JWT binding**. Each key signs its own octets in its own way: the P-256 key signs the JWT as a JWS
with ES256, and the Ed25519 key signs a proof of possession, `pop`, that the JWT carries. The two
signatures are over different octets, so a JWT binding is not a binding record and the signing
input of §4 does not apply to it. This section gives what a verifier reads from it in place of
each member of §3.1, so that the properties of §6 and the report of §7 are the same for both
encodings.

**Telling the two apart.** Received octets that are a JSON object are a binding record (§3.1).
Octets that are three base64url segments joined by `.`, and nothing else, are a JWT binding. Any
other octets are malformed.

**Form.** A JWT binding is well formed when all of these hold, and otherwise
`controller_binding_form` is `FAIL`:

- It is a JWS in the compact serialization (RFC 7515 §7.1): `<header>.<payload>.<signature>`, each
  segment unpadded base64url (RFC 7515 §2) that decoding and encoding again give back unchanged.
- The header is a JSON object with exactly the members `alg`, the text string `ES256`; `typ`, the text
  string `capsule-key-binding+jwt` or `arbiter-key-binding+jwt`; and `kid`, the RFC 7638 SHA-256 thumbprint of the P-256 key,
  43 base64url characters.
- The payload is a JSON object with exactly the members `iss`, `sub`, `kid`, `iat`, `exp` and
  `pop`, and OPTIONALLY `cnf`:

  | Member | Value |
  |---|---|
  | `iss` | a non-empty text string: the issuer as the signers state it. A verifier compares it with nothing: a JWT binding says nothing about who its issuer is, only that the holders of both keys signed |
  | `sub` | the Ed25519 key, as an `ed25519` key identifier (§3.3) |
  | `kid` | the header's `kid`, the same text |
  | `iat` | a NumericDate (RFC 7519 §2) written as an integer (no fraction or exponent; `-0` is 0), from 0 to 253402300799: seconds since 1970-01-01T00:00:00Z, leap seconds ignored. The bound is 9999-12-31T23:59:59Z, so each is a time of IP §5.2 |
  | `exp` | a NumericDate in the same form, greater than `iat` |
  | `pop` | 128 lowercase hexadecimal characters: the Ed25519 key's signature (below) |
  | `cnf` | OPTIONAL: exactly `{"jwk": {"kty": "OKP", "crv": "Ed25519", "x": <x>}}` (RFC 7800 §3.2), where `<x>` is the unpadded base64url of the 32 octets of `sub` |

- The decoded header and payload are each UTF-8 JSON (RFC 8259) with no byte order mark and no
  unpaired surrogate, and neither has a duplicate member name. The decoded signature is octets.

`typ` is a label the issuer chooses between those two values. A verifier gives both the same
meaning, the same claim and method, and reports no difference between them. Any other `typ`, or
one that is not a text string, is malformed.

**The P-256 key.** The JWT names the P-256 key only by its thumbprint. The key itself is delivered
beside the JWT as a JSON Web Key (RFC 7517) with `kty` `EC`, `crv` `P-256` and `x` and `y` each the
unpadded base64url of 32 octets; other members are ignored, whatever JSON values they hold. A
delivered JWK that is not UTF-8 JSON free of duplicate member names and unpaired surrogates is not
considered. How it is delivered, and which key a
verifier accepts for a past time, is the using profile's choice: this document defines no trust
policy and no key registry. A verifier uses the delivered JWK whose RFC 7638 thumbprint is `kid`.
Its key identifier is that point in the SEC 1 compressed form of the `p256` key type (§3.3).

**What a verifier reads.** In place of the members of §3.1:

| §3.1 member | In a JWT binding |
|---|---|
| `binding_version` | `controller-binding/0` |
| `claim` | `same_controller_asserted` |
| `method` | `jwt_es256_pop/0` |
| `keys` | the P-256 key identifier and `sub`, in ascending order (§3.1) |
| `key_types` | `p256` and `ed25519`, in the order of `keys` |
| `issued_at`, `not_before` | `iat`, as a time |
| `not_after` | `exp`, as a time |
| `revocation` | `revocation_statement/0` |
| `nonce` | none (§9.6) |
| `sigs` | the JWS signature, by the P-256 key, and `pop`, by `sub` |

When no delivered JWK has the thumbprint `kid`, the verifier cannot tell which P-256 key the JWT
binds. `controller_binding_signatures` is then `NOT_CHECKED`, as for a key type it does not
implement (§3.3), and the record is not used (§6.2). A delivered JWK whose thumbprint is `kid` but
which is not a point on P-256 makes it `FAIL`. In either case the verifier names no bound keys,
since it does not know the P-256 key identifier.

**`jwt_es256_pop/0`.** Both signatures verify:

- the JWS signature is ES256 (RFC 7518 §3.4) by the P-256 key over the ASCII octets of
  `<header>.<payload>`, as the 64 octets r and s, each big-endian, r first. A verifier checks that
  the key is a point on P-256 (SEC 1 §2.3.4), that 1 ≤ r < n and 1 ≤ s < n, and that the
  signature verifies under FIPS 186-5. Both encodings (r, s) and (r, n − s) of one signature are
  accepted here (§9.6), unlike a `p256` signature of §4.1;
- `pop` is the Ed25519 signature by `sub` over the UTF-8 octets of the JCS (RFC 8785)
  serialization of the JSON object of the payload's members `iss`, `sub`, `kid`, `iat` and `exp`,
  with their values as the payload gives them.

Each key signs the other's identifier: the P-256 key signs `sub`, and the Ed25519 key signs `kid`,
the thumbprint of the P-256 key. `pop` does not cover `typ` or `cnf`; only the P-256 key signs
those, and the binding digest leaves them out too, so neither changes which binding a JWT is.

**Binding digest.** The binding digest of a JWT binding is the SHA-256 of the UTF-8 octets of the
JCS serialization of the JSON object of the payload's members `iss`, `sub`, `kid`, `iat`, `exp`
and `pop`: what `pop` signs, and `pop`. It covers neither the header nor `cnf` nor the JWS
signature, and it does not depend on how the payload is spelled. So every JWT the P-256 key signs
over the same `pop`, whatever its `typ`, `cnf`, member order or signature encoding, is the same
binding, and one revocation statement withdraws them all. It never equals the digest of a binding
record, whose signed object has the member `binding_version`. A revocation statement (§5) and a declared list (§5.1) name a JWT binding by
this digest, as they name a binding record, and each statement's `sig` is made as §4.1 gives for
its `key_id`'s type.

The window (§6.1) compares each T with `iat` and `exp` in whole seconds: `iat` ≤ T < `exp`.

A JWT binding is not a binding record under EB `-02`, which restates only the JSON form (§8). A
verifier never derives a `controller_binding` join from one.

## 4. Signature coverage

The **signing input** is the UTF-8 octets of the JCS (RFC 8785) serialization of the binding record
with `sigs` removed. Every other member is covered, including `claim`, `method`, both `keys`, the
claim type's added members, the three times, `revocation` and `nonce`.

**Both bound keys sign the same signing input.** `sigs[0].key_id` is `keys[0]` and `sigs[1].key_id`
is `keys[1]`, and each `sig` is that key's signature over the signing input, made as its key type
says (§4.1). A record that
lacks either signature, carries a signature that does not verify, or carries a third entry is not a
binding: `controller_binding_signatures` is `FAIL`. One key cannot bind another key to itself.
Because each key signs the other key's identifier, neither key holder can add or replace the other
key without that key's signature.

The **binding digest** is the SHA-256 of the signing input. It does not cover `sigs`, so a binding
keeps its digest if either key signs it again. A revocation statement (§5) and a join (§8) name a
binding by its digest. A revocation therefore reaches every copy of the record, whatever signatures
it carries. Two ceremonies over the same keys differ in `nonce` and so have two digests.

### 4.1 How each key type signs

A signature names what it signs: the signed object's version (`controller-binding/0` for a binding
record, `controller-binding-revocation/0` for a revocation statement, §5) and its **signed octets**
(the signing input of a binding record, or a revocation statement's octets of §5).

- **`ed25519`:** `sig` is 128 lowercase hexadecimal characters: the Ed25519 signature over the
  signed octets.
- **`bip340`:** `sig` is an object with exactly two members:

  | Member | Value |
  |---|---|
  | `created_at` | a non-negative integer, at most 2^53 − 1: the event's `created_at` |
  | `sig` | 128 lowercase hexadecimal characters: the event's BIP-340 signature |

  The **signing event** is the Nostr event (NIP-01) with `pubkey` the key identifier, `created_at`
  as above, `kind` 3374, `tags` an empty array, and `content` the text string `<version>:<digest>`,
  where `<version>` is the signed object's version and `<digest>` is the SHA-256 of the signed
  octets, in lowercase hexadecimal. A verifier rebuilds the event id as NIP-01 defines it, the
  SHA-256 of the UTF-8 octets of `[0,"<pubkey>",<created_at>,3374,[],"<content>"]` with no
  whitespace, and verifies `sig` over that id under BIP-340.

- **`p256`:** `sig` is 128 lowercase hexadecimal characters: the ECDSA signature (FIPS 186-5)
  over the signed octets with SHA-256, as the two integers r and s, each in 32 octets, big-endian,
  r first. It is never DER. Of the two encodings (r, s) and (r, n − s) of one ECDSA signature, where
  n is the order of P-256, only the one with s ≤ n / 2 is a `p256` signature. A verifier checks
  that the key identifier decodes to a point on P-256 (SEC 1 §2.3.4), that 1 ≤ r < n and
  1 ≤ s ≤ n / 2, and that the signature verifies under FIPS 186-5. Any of these failing is a
  signature that does not verify. A signer whose tool returns s > n / 2 replaces s with n − s,
  which is a valid signature over the same octets.

The `p256` form is ES256's signature (RFC 7518 §3.4) over the signed octets themselves. A key
holder makes it with any tool that signs given octets with ECDSA P-256 and SHA-256: a key
management service, a hardware security module, a platform key store or a JOSE library. A
signature the key made over other octets, such as a JWS signing input or a WebAuthn assertion,
does not verify over the signed octets, and the key holder signs the record again.

The `bip340` form exists so that a key holder signs with the tools that already hold a Nostr
key, which sign events and not arbitrary octets. The event is never published (§9.3), and
`created_at` is the signer's clock, which nothing checks; the binding's times are its own (CB-2).
The kind is provisional (CB-8).

## 5. Revocation

Either key holder can withdraw a binding. A **revocation statement** is a JSON object with exactly
these members:

| Member | Value |
|---|---|
| `revocation_version` | the text string `controller-binding-revocation/0` |
| `binding` | the binding digest (§4) |
| `key_id` | one of the binding's two `keys` |
| `revoked_at` | a time |
| `sig` | by `key_id`, as the binding's `key_types` gives that key's type (§4.1), over UTF-8 of JCS of the other four members |

A revocation statement **applies** to a binding when its form is valid, `binding` equals the
binding's digest, `key_id` is one of its `keys`, and `sig` verifies. From `revoked_at` on, the
binding is not in effect. A binding revoked after T was in effect at T. `revoked_at` is the revoking
key holder's statement, and nothing stops it from being dated earlier than the statement was made.
A key holder who backdates a revocation removes the binding's effect on the pairs it covered. Those
pairs then go back to where they would be with no binding (§6.2), never above.

Revocation statements are delivered beside the binding, and how is the using profile's choice. This
revision registers no place to fetch them from (CB-1). A verifier therefore knows only of the
statements it received, unless a using profile declares a list of them complete (§5.1).

### 5.1 A list declared complete

A using profile MAY name, for a binding, one **revocation list**, and the party that asserts it is
complete: that every revocation statement for the binding made by the list's `as_of` is in it. For
the profile, that party is the one that pins the list's octets, for example the run that publishes
them. The **revocation list** is a JSON array of revocation statements (§5), as transmitted.

The **declaration** is what the using profile gives the verifier beside the list: a JSON object
with exactly these members.

| Member | Value |
|---|---|
| `profile` | a text string: the using profile that names the list |
| `asserted_by` | a text string: the party the profile names as asserting that the list is complete |
| `binding` | the binding digest (§4) of the binding the list is for |
| `list_digest` | the SHA-256 of the list's octets as transmitted (IP §5.1) |
| `as_of` | a time: the list is asserted complete up to it |
| `max_age` | an integer from 0 to 2^53 − 1: the profile's freshness bound, in seconds |

**E** is the evaluation time: the time at which the verifier evaluates, as IP uses the term (the
evaluation time its vectors pin, IP §11.5). A using profile MAY pin E, for example to the time of
its run; otherwise E is the verifier's current time.

The declaration **counts** for a binding at the times T and the evaluation time E when all of these
hold, and otherwise it does not:

- it has exactly the members above, each in its form. One that does not is malformed;
- `binding` is the binding's digest. A list for another binding says nothing about this one;
- `list_digest` is the SHA-256 of the list's octets as received, and they are a JSON array;
- at least one T is asked about, and `as_of` is not earlier than any T, so the list covers every
  statement dated at or before T that was made by `as_of`. With no T, no declaration counts;
- `as_of` is not later than E, and E is at most `max_age` seconds after `as_of`, compared in whole
  seconds.

Each entry of the list is a received statement (§5): one that applies is a revocation whether or
not the declaration counts, a malformed declaration included, and one that does not apply is
ignored, as any received statement is.
When the list's octets are not a JSON array, it has no entries, and the declaration does not count.

A declaration that counts is the asserting party's statement, not the verifier's finding. It shows
that no statement in the list applies at T, and nothing more. A statement made after `as_of`, even
one whose `revoked_at` is earlier than T, can still withdraw the binding (§5), and the list does
not exclude it.

A declaration is not signed in this revision, so whoever supplies a verifier's inputs could write
any `asserted_by` and `max_age`. A verifier MUST take the declaration, `max_age` included, only
through the using profile's own channel, as the profile pins it, and MUST NOT take it from the party
presenting the evidence the binding is used for. It reports `asserted_by` as delivered by that
channel, not as authenticated. The using profile is what makes the declaration the asserting
party's, as it makes the list's octets theirs by pinning them. A signed declaration is still open
(CB-1).

## 6. Binding properties

### 6.1 The properties

A verifier reports each property in the IP §7.1 vocabulary, with its method. T is the time or times
the binding is asked about: for a pair under IP §6.7.4, each member's `issued_at`.

| Property | Check |
|---|---|
| `controller_binding_form` | the record is well formed (§3.1, §3.2) |
| `controller_binding_signatures` | both entries of `sigs` are present, name `keys` in order, and verify over the signing input by each key's type (§4, §4.1), with no third entry; for a JWT binding, both signatures of `jwt_es256_pop/0` verify (§3.4); `NOT_CHECKED` when the verifier does not implement `method` or a key type in `key_types` |
| `controller_binding_window` | the binding is in its window at every T: `not_before` ≤ T < `not_after`. The window is the signers' statement; the check is against it, not against when the keys were in fact held |
| `controller_binding_revocation` | `FAIL` when a received revocation statement applies with `revoked_at` ≤ some T, from a declared list (§5.1) or delivered otherwise; otherwise `PASS` when a declaration counts (§5.1); otherwise `NOT_CHECKED`, because a statement the verifier did not receive cannot be excluded (CB-1) |
| `controller_binding_credential` | `same_organization_credentialed` only: the credential is present, hashes to `credential.digest`, verifies by `credential.method` under `credential.issuer`, `credential.issuer` is accepted by the relying party's trust policy, and the credential names both bound keys. `FAIL` when any of these fails, as `responder_trust` does for an unaccepted key (IP §7.2). `NOT_PRESENT` when it was not delivered, `NOT_CHECKED` when the verifier does not implement `credential.method`, `INCONCLUSIVE` when the trust policy cannot decide |

When `controller_binding_form` is `FAIL`, no other binding property is reported. A property that
does not apply to the claim type is not reported. `controller_binding_revocation` is `PASS` only
under a declaration that counts (§5.1). Its method is then the declaration: a verifier reports the
`profile`, `asserted_by`, the list's digest and `as_of`, and presents the `PASS` as `asserted_by`'s
statement that the list was complete as of `as_of`, under that profile. With no declaration, or one
that does not count, a verifier reports what it would report with no list, and the list's entries
are still received statements.

### 6.2 When a binding applies to a pair

A binding **binds a pair** when its two `keys` are exactly the keys the pair's two members are
signed under, in either order.

A binding **applies** to a pair when it binds the pair, `controller_binding_form`,
`controller_binding_signatures` and `controller_binding_window` are `PASS`, and
`controller_binding_revocation` is not `FAIL`. A binding that is expired, revoked, signed by one
key, under a method the verifier does not implement, or malformed does not apply. Such a pair is
treated as if it had no binding.

`controller_binding_credential` does not decide whether a binding applies, whatever its status.
Both key holders signed the claim, and that alone states that their keys are not independent
issuers (§7). The credential only adds what a trusted issuer states (§7 item 2). A credential that
fails is reported, and its failure is a conformance failure of the credential, not of the two
signatures.

**No binding raises a result.** A binding that applies gives `FAIL` (§7 item 4). A binding that does
not apply gives what the pair would get with no binding. Neither ever gives `PASS`, and so no path
through a binding produces corroboration. A revocation statement, the window and a failed
signature can each stop a binding from applying, and so take the pair back to that baseline, never
above it. A verifier uses every binding it received for the pair (§9.1).

## 7. What a verifier reports

1. The claim type, the two bound keys, `delegator` where present, the window, and every property
   of §6 that applies.
2. **What the binding proves.** When `controller_binding_form` and `controller_binding_signatures`
   are both `PASS`, whatever the window and revocation, a verifier reports that the binding proves
   *control of each key when it signed the record*: whoever held each private key signed these
   bytes. It reports the claim as *stated by both key holders*. For
   `same_organization_credentialed` with `controller_binding_credential` `PASS`, it adds that a
   trusted issuer key stated the same. When either of those two properties is not `PASS`, the
   binding proves nothing, and the verifier says so. Whether the binding applies to a pair is
   reported separately (item 4).
3. **What it never proves.** A verifier MUST NOT present a binding as establishing:
   - who controls either key;
   - a person, name, account, organization identity or legal relationship;
   - that the keys were under one control at any time. The window, and the claim within it, are
     what both key holders stated, and the verifier reports them as that;
   - that two keys with no binding between them have distinct controllers;
   - that no revocation statement exists, when `controller_binding_revocation` is `PASS`. The
     `PASS` is the asserting party's statement about one list as of `as_of` (§5.1).

   A binding never raises a result (§6.2): it can make a pair redundant, never corroborating. The
   ceremony time is the signers' own statement (CB-2).
4. For a pair under IP §6.7.4, whether the binding binds the pair and whether it applies (§6.2),
   and the `issuer_independence` it gives:

   | The pair | `issuer_independence` | Shown as |
   |---|---|---|
   | both members signed by one key | `FAIL` | "redundant, not corroborating": same key |
   | two keys, and at least one binding received that applies to the pair | `FAIL` | "redundant, not corroborating": the binding's claim type and digest |
   | two keys, and no binding that applies | `NOT_CHECKED` | "not corroborating" |

**Why a binding gives `FAIL`, never `PASS`.** Each claim type is a statement by both key holders
that the two keys are not independent issuers: they have one controller, one acts for the other,
or they sit in one organization. Corroboration needs distinct controllers, and a binding is
evidence of the opposite. If a binding could give `PASS`, the holder of two keys could sign one
binding and turn two of their own signatures into corroboration. This is the rule the Evidence
Bundle applies to same-custody members ("redundant, not corroborating"), applied to keys. Evidence
that two keys have *distinct* controllers is still open (IP P-60).

## 8. The `controller_binding` join basis

### 8.1 Derivation

EB's `composed/v1` joins name a linkage basis from a closed list ("Joins"). EB `-02` adds
`controller_binding` with this derivation, and restates the binding record, its signing input,
revocation and §6.2 in its section "Controller Binding Records", so that the I-D cites no document
in this repository:

- `identifier_digest` is the binding digest (§4). `pointer` selects a key identifier in each
  member's root record, for example its `key_id`. The two selected values differ: they are the two
  keys.
- The binding record is delivered beside the block, as a population object is beside a History
  (IP §6.7.1). It is not a member of the block, so the composed digest binds the binding through
  `identifier_digest` alone.
- The two members are *linked* when all of these hold:
  - the delivered record's binding digest equals `identifier_digest`;
  - the two values `pointer` selects are the record's two `keys`, one in each root record;
  - the record applies (§6.2) to those two keys, with T each root record's `timestamp`. Times
    compare as instants; a `timestamp` may carry fractional seconds.
- Once the members are linked, `compare` gives `agree` or `mismatch` exactly as EB says. EB's join
  says two records are about the same thing. Under this basis, that thing is the activity of the
  keys' holders, as both of them stated it.
- A verifier that does not have the binding record, or does not implement this basis, reports the
  join as `not_derivable`, as EB requires for any basis it cannot derive. So does a verifier that
  has the record but does not implement its `method`, or a key type its `key_types` names (EB `-02`
  defines only `ed25519`). Under §6.2 such a record does not
  apply, but a verifier that cannot check the signatures cannot derive the join either, and a
  method it lacks must not fail a block a verifier with the method passes. A record that is
  malformed, signed by one key, outside its window or revoked does not apply, and the join derives
  `unjoined`. EB `-02` holds every key identifier in a binding record to 64 hexadecimal
  characters, and a verifier checks that form before it asks whether it implements a key type. A
  record that names a `p256` key is therefore malformed under EB `-02`, whatever key types the
  verifier implements: where the join reaches its binding record (each member has a key, as the
  next item says for an empty-history member), it derives `unjoined`, not `not_derivable`. An
  EB `-02` member's key is never a P-256 key in any case, so such a record could bind no pair of
  members.
- A member may be an EB `-02` *empty-history Bundle*: no records and no root, a stream with no
  history (never started, or cleared by starting a new stream with a new `log_id` under the same
  key). The join still derives. That member's key is the one that signed its `checkpoint.cose`,
  and its T is that checkpoint's `timestamp`. Linked gives `one_sided`, never `agree`, since
  nothing was compared; not linked gives `unjoined`; a member without a checkpoint that verifies
  has no key, and the join is `not_derivable`.
- A `controller_binding` join that derives `agree` is `redundant`: it is added to the cases in
  EB's "Observers and Redundancy". The linked members' keys are not independent issuers (§7), so
  their agreement is not corroboration.

This is how a composite joins two families of records: service records under a node key with a
personal agent's records under a holder key. The join shows the two records are under keys whose
holders bound them. It says nothing about who those holders are.

### 8.2 How it is registered

EB `-02` adds `controller_binding` to `join-basis` and to the redundancy cases ("Observers and
Redundancy"). EB `-01`, posted 2026-10-20, does not list it, and a `-01` verifier reads a
`composed/v1` block carrying it as malformed. So:

1. `controller_binding` is listed in `REGISTRY.md` under "composed/v1 join basis values" as
   **registered by EB `-02`**, alongside EB's four other values.
2. A producer MUST NOT put a `controller_binding` join in a `composed/v1` block until EB `-02` is
   posted. From then on it MAY, and a verifier that implements only `-01` still reads that block as
   malformed.
3. Before then, and for a verifier that does not implement the basis, the binding is used beside
   the composition, under IP §6.7.4. A verifier compares two members presented as corroborating,
   and the binding makes them redundant.

EB `-02` is co-authored; its authors agree to it at the bytes submitted (CB-5).

Conformance vectors for the join: `vectors/bundle/composed-controller-binding/` (Python and Go).

### 8.3 Declared and derived join states

The producer declares the join state it derived. A verifier that received a revocation statement
the producer did not have derives a different state: the binding does not apply, and the join is
`unjoined`. EB reports a declared state that does not match the derived one as
`join_state_mismatch`, which fails the block. That is EB's rule, and this document does not change
it (CB-7). A producer and a verifier that read one list a using profile declared complete (§5.1)
have the same statements from it, though either may also have others.

## 9. Security considerations

### 9.1 Who delivers a binding

Any party can deliver a binding record to a verifier. That includes the presenter of the pair, a
relying party, or a third party. A verifier uses every binding it received that binds the pair.

- **A presenter that leaves out a binding** gets the pair's no-binding result. That result is
  `NOT_CHECKED`, "not corroborating", so leaving out a binding gains the presenter no corroboration.
- **A third party that delivers an old binding** can make a pair redundant, but only with a record
  that both keys signed and that is in its window. If a key has changed hands since then, the
  binding still shows the old holder's statement. The old holder revokes it, or the window ends it.
  Until then, the pair is reported as redundant. This is the conservative direction: a pair that
  really is independent loses corroboration it could not have shown anyway (IP P-60).

### 9.2 Signed objects

The binding record, the revocation statement and the IP objects (the envelope, the refusal, the
absence record and the producer record of IP §11.5) are each signed over UTF-8 of JCS of a JSON
object. They are told apart by their member sets. The binding record and the revocation statement
also carry a version member that names them, `binding_version` and `revocation_version`, which no
other object has. A key holder SHOULD sign a binding record only when it has read the whole record,
and in particular the other key and the claim. A signature over JCS of an object someone else
composed is a signature over whatever that object says.

### 9.3 A `bip340` key and its Nostr identity

A `bip340` key is usually a Nostr identity that its holder uses elsewhere. A binding record names
it in the clear, so anyone shown the record can link the other key to everything that identity has
signed. A key holder SHOULD show the record only to the parties that need to verify it. Where the
record is listed publicly, the binding digest alone (§4) can name it. The digest does not cover
`sigs`, and every other member but `nonce` can be guessed: the keys from a list of candidates, the
times to the second. So `nonce` alone keeps a listed digest from being matched to a guessed pair
of keys. A binding record whose `key_types` names a `bip340` key MUST carry a `nonce` of at least
32 lowercase hexadecimal characters, and its key holders MUST draw it from at least 128 bits of a
cryptographically secure random source. A verifier checks the form (§3.1) and cannot check the
randomness. Which of these a using profile chooses is outside this document (CB-9).

The signing event of §4.1 is a valid Nostr event. A key holder SHOULD NOT publish it to a relay,
which would publish the link. Its kind and its `content` (a version and a digest) keep it from
being read as any other event: it is a signature over one binding record and nothing else.

### 9.4 A list declared complete

A declaration (§5.1) is only as good as the party the using profile names, and the verifier cannot
check that the list is in fact complete. A false declaration changes no result a binding gives:
`controller_binding_revocation` `PASS` and `NOT_CHECKED` both leave the binding applying (§6.2), so
the pair is redundant either way. What it changes is what the verifier reports: that the asserting
party stated no statement in the list applies, and a declaration taken from the wrong channel
(§5.1) misattributes that statement without changing a verdict. A declaration that does not
count, or a list that cannot be read, gives `NOT_CHECKED`, never `FAIL`. Only a statement that
applies gives `FAIL`, so a party that can corrupt a list's delivery cannot use it to stop a binding
from applying.

### 9.5 A `p256` key

A `p256` key is often a published key: an agent's key in DNS, a key in a registry, or a hardware
key whose public half its holder shows to many parties. Anyone who has it can match a listed
binding digest to it as for a `bip340` key (§9.3). A binding record whose `key_types` names a
`p256` key MUST carry a `nonce` of at least 32 lowercase hexadecimal characters, and its key
holders MUST draw it from at least 128 bits of a cryptographically secure random source. A
verifier checks the form (§3.1) and cannot check the randomness.

ECDSA lets anyone who sees a signature (r, s) make a second valid one, (r, n − s), over the same
octets. Only the low-S encoding is a `p256` signature (§4.1), so a binding record or revocation
statement whose `p256` signature was changed this way does not verify, and a signature has one
spelling wherever it is compared or stored.

### 9.6 A JWT binding

A JWT binding carries no `nonce`. Its binding digest (§3.4) covers `pop`, which only the Ed25519
key holder can make, so a party that has only the two keys cannot compute it. But Ed25519
signatures are deterministic (RFC 8032): anyone who has seen the JWT, or any JWT with the same
`iss`, `sub`, `kid`, `iat` and `exp`, has `pop` and can match a listed digest to its keys. A
binding record's `nonce` stays secret where the record is not shown (§9.3, §9.5); a JWT's `pop`
travels in every copy of the JWT. A key holder that wants the link kept to the parties it shows the
binding to SHOULD use a binding record with a `nonce` instead.

The P-256 key holder can sign a new JWT around an existing `pop` alone: another `typ`, no `cnf`,
another spelling of the payload. The digest leaves all of these out, so the new JWT is the same
binding, and a revocation statement by either key withdraws it too. A key holder that means two
separate bindings gives them different times, which changes `pop`.

ECDSA lets anyone who sees a JWS signature (r, s) make (r, n − s), which also verifies. The JWT
form accepts both, because a JOSE library does not normalize s, and nothing a verifier compares
depends on the JWS signature: the digest leaves it out, and two JWTs that differ only in it give
the same report. The JWT's octets are therefore not a stable name for a binding; its digest is.
A revocation statement by the P-256 key is not a JWT and keeps the low-S rule of §4.1.

The P-256 key is delivered beside the JWT, and nothing in the JWT shows when the key was held or
whether any certificate for it was valid at T. The window is the signers' statement (§6.1), and
which delivered key a verifier accepts is the using profile's trust policy (CB-10).

## 10. Vectors

The vectors are in `vectors/controller-binding-v0/`.
`python/scripts/generate_controller_binding_v0_vectors.py` generates them, and
`python/tests/test_controller_binding_v0_vectors.py` checks them. Each case is a pair of agreeing
halves (the producer record of IP §11.5) plus a binding record, and some cases add revocation
statements, a declared revocation list (§5.1) or a credential. They pin trust, verification policy,
contract and evaluation time as IP §11.5 does. A case with a declared list takes E (§5.1) from
`pins.evaluation_time`, as a using profile may pin it, and delivers the declaration in its inputs,
standing for the using profile's channel.

These formats are fixed for the vectors only and are not registered:

- the credential: `issued_at`, `issuer`, `keys` (the two bound keys, ascending), `organization`
  (an opaque label digest) and `sig`, where `sig` is Ed25519 by `issuer` over UTF-8 of JCS of the
  other members;
- its method, `Ed25519 over UTF-8 of JCS of the credential's other members (controller-binding-v0 §10, vectors only)`.

| Case | What it shows |
|---|---|
| `valid-same-controller` | a `same_controller_asserted` binding that applies: `issuer_independence` `FAIL`, redundant |
| `valid-delegated-by` | a `delegated_by` binding that applies: `FAIL`, redundant |
| `valid-same-organization-credentialed` | credential `PASS`, binding applies: `FAIL`, redundant |
| `credential-method-unimplemented` | credential `NOT_CHECKED`, binding still applies: `FAIL`, redundant |
| `revoked-after-the-pair` | a revocation dated after both halves: revocation `NOT_CHECKED`, binding applies |
| `expired` | window `FAIL`: the binding does not apply, `NOT_CHECKED` |
| `revoked` | a revocation by one bound key before the halves: revocation `FAIL`, `NOT_CHECKED` |
| `one-key-signed` | only one bound key signed: signatures `FAIL`, the record is not a binding, `NOT_CHECKED` |
| `same-key-halves` | both halves and both `keys` are one key: form `FAIL` (a key bound to itself is redundant), and `issuer_independence` `FAIL` by the same-key rule |
| `other-keys` | a valid binding of one half's key to a third key: it does not bind the pair, `NOT_CHECKED` |
| `credential-forged` | a credential naming the issuer and signed by another key: credential `FAIL`, and the binding still applies on the two keys' signatures: `FAIL`, redundant |
| `unknown-method` | a method this revision does not define, over two valid signatures: signatures `NOT_CHECKED`, the binding does not apply, `NOT_CHECKED` |
| `delegator-not-bound` | `delegated_by` whose `delegator` is neither bound key: form `FAIL`, `NOT_CHECKED` |
| `revocation-by-other-key` | a revocation before the halves, signed by a key the binding does not bind: it does not apply, so revocation is `NOT_CHECKED` and the binding applies |
| `valid-nostr-key` | a `same_controller_asserted` binding of a half's Ed25519 key to a `bip340` key, signed by the Nostr event of §4.1: form, signatures and window `PASS`. It does not bind the pair, whose other half is under another key: `NOT_CHECKED` |
| `nostr-key-read-as-ed25519` | the same keys and signatures with no `key_types`, so both keys are `ed25519`: the `bip340` key's object `sig` is not an Ed25519 signature, signatures `FAIL` |
| `nostr-wrong-digest` | the Nostr event's `content` names the digest of another record (another `nonce`): signatures `FAIL` |
| `nostr-other-kind` | the Nostr event is of kind 1 (a text note) over the right `content`: signatures `FAIL` |
| `nostr-revoked` | a revocation by the `bip340` key, signed by the Nostr event, before the halves: revocation `FAIL`, the binding does not apply |
| `nostr-nonce-short` | a binding with a `bip340` key whose `nonce` is `ceremony-1`: form `FAIL` (§3.1, §9.3) |
| `nostr-sig-malformed` | the `bip340` key's `sig` object carries a third member beside a valid signature: signatures `FAIL` |
| `nostr-created-at-negative` | the Nostr event is validly signed over a `created_at` of −1, which §4.1 does not allow: signatures `FAIL` |
| `nostr-created-at-text` | the same over a `created_at` written as text: signatures `FAIL` |
| `key-types-malformed` | `key_types` names one type for two keys: form `FAIL` |
| `key-types-unknown` | `key_types` names a token §3.3 does not list: signatures `NOT_CHECKED`, the binding does not apply; a revocation by that key signed with Ed25519 does not apply either, so revocation is `NOT_CHECKED` |
| `no-half-key-bound` | a valid binding of a third key to the `bip340` key, naming neither half's key: form, signatures and window `PASS`, it does not bind the pair, `NOT_CHECKED` |
| `complete-list` | a revocation list declared complete (§5.1) as of a time after both halves, with no statement in it: the declaration counts, revocation `PASS`, the binding applies: `FAIL`, redundant |
| `complete-list-statement-by-other-key` | the same with a statement before the halves by a key the binding does not bind: it does not apply and is ignored, revocation `PASS` |
| `complete-list-revoked` | the same with a statement by a bound key before the halves: revocation `FAIL`, the binding does not apply, `NOT_CHECKED` |
| `complete-list-stale` | `as_of` is the first half's time, earlier than the second's: the declaration does not count, revocation `NOT_CHECKED`, the binding applies |
| `complete-list-past-max-age` | `as_of` after the halves, but the evaluation time is more than `max_age` after it: does not count, `NOT_CHECKED` |
| `complete-list-as-of-future` | `as_of` after the evaluation time: does not count, `NOT_CHECKED` |
| `complete-list-other-binding` | the declaration names another binding of the same keys: does not count, `NOT_CHECKED` |
| `complete-list-digest-mismatch` | `list_digest` is not the digest of the list delivered: does not count, `NOT_CHECKED` |
| `complete-list-not-an-array` | the list's octets are a JSON object: it has no entries and does not count, `NOT_CHECKED`, never `FAIL` (§9.4) |
| `complete-list-large-max-age` | `as_of` three days before E under a `max_age` of 10^10 seconds: counts, revocation `PASS`. A verifier compares in seconds, so no `max_age` up to 2^53 − 1 overflows |
| `complete-list-extra-member` | the declaration has a seventh member, `sig`: it is malformed and does not count, `NOT_CHECKED` |
| `complete-list-max-age-negative` | `max_age` is −1: malformed, `NOT_CHECKED` |
| `complete-list-max-age-fractional` | `max_age` is 86400.5: malformed, `NOT_CHECKED` |
| `complete-list-max-age-too-large` | `max_age` is 2^53: malformed, `NOT_CHECKED` |
| `complete-list-as-of-malformed` | `as_of` is 30 February, which names no instant: malformed, `NOT_CHECKED` |
| `complete-list-malformed-revoked` | a malformed declaration beside a list holding a statement by a bound key before the halves: the entry is still a received statement, revocation `FAIL`, the binding does not apply |
| `valid-p256-key` | a `same_controller_asserted` binding of a half's Ed25519 key to a `p256` key, each signing as its type signs (§4.1): form, signatures and window `PASS`. It does not bind the pair: `NOT_CHECKED` |
| `valid-p256-nostr` | a valid binding of a `p256` key to a `bip340` key, naming neither half's key: form, signatures and window `PASS`, it does not bind the pair, `NOT_CHECKED`. With `valid-p256-key` it uses both prefixes, `02` and `03` |
| `p256-wrong-key` | the `p256` key's `sig` is a valid signature over the record by another P-256 key: signatures `FAIL` |
| `p256-other-record` | the `p256` key's `sig` is its valid signature over another record of the same keys (another `nonce`): signatures `FAIL` |
| `p256-high-s` | the `p256` signature with s replaced by n − s, which ECDSA alone accepts: signatures `FAIL` (§4.1, §9.5) |
| `p256-sig-uppercase` | the valid `p256` signature in uppercase hexadecimal: signatures `FAIL` |
| `p256-sig-der` | the `p256` signature DER-encoded, as hexadecimal: signatures `FAIL` |
| `p256-sig-r-zero` | a `p256` signature whose r is 0: signatures `FAIL` |
| `p256-sig-s-zero` | a `p256` signature whose s is 0: signatures `FAIL` |
| `p256-sig-r-is-n` | a `p256` signature whose r is n: signatures `FAIL` |
| `p256-sig-infinity` | a `p256` signature whose r and s make the verification sum the point at infinity: signatures `FAIL` |
| `p256-key-off-curve` | a `p256` key in its form whose x has no point on P-256, with the Ed25519 key's valid signature: signatures `FAIL`, not form |
| `p256-key-x-too-large` | a `p256` key in its form whose x is p + 5, which reduced mod p would be a point: signatures `FAIL`, not form |
| `p256-key-uncompressed` | a `p256` key in the uncompressed SEC 1 form, 130 characters: form `FAIL` |
| `p256-key-prefix-04` | a `p256` key of 66 characters starting `04`: form `FAIL` |
| `p256-key-uppercase` | a `p256` key in uppercase hexadecimal: form `FAIL` |
| `p256-key-read-as-ed25519` | an Ed25519 and a `p256` key with no `key_types`, so both are read as `ed25519`: the 66-character key is not in that form, form `FAIL` |
| `p256-nonce-short` | a binding with a `p256` key whose `nonce` is 31 lowercase hexadecimal characters: form `FAIL` (§3.1, §9.5). `valid-p256-nostr`'s `nonce` has exactly 32 |
| `p256-nonce-uppercase` | a binding with a `p256` key whose `nonce` is uppercase hexadecimal: form `FAIL` |
| `p256-revoked` | a revocation by the `p256` key before the halves: revocation `FAIL` |
| `valid-p256-pair` | two `p256` keys bound to each other, so a `p256` key is in the second slot: form, signatures and window `PASS`, it binds neither half's key, `NOT_CHECKED` |
| `p256-revoked-second-key` | a revocation by the `p256` key in the second slot of `valid-p256-pair`'s record, before the halves: revocation `FAIL` |
| `p256-revoked-high-s` | the same revocation with its signature's s replaced by n − s: it does not apply, revocation `NOT_CHECKED` |
| `jwt-valid` | a JWT binding (§3.4) of a half's Ed25519 key to a `p256` key, with `cnf`, its JWK delivered: form, signatures and window `PASS`. It does not bind the pair: `NOT_CHECKED` |
| `jwt-valid-high-s` | the same JWT with its ES256 s replaced by n − s: signatures `PASS`, and the same binding digest (§9.6) |
| `jwt-sub-sorts-first` | a JWT binding whose Ed25519 key sorts before its P-256 key, so `keys` lists `sub` first: `PASS` |
| `jwt-iat-negative-zero` | `iat` is written `-0`, which is 0: form, signatures and window `PASS` |
| `jwt-exp-max` | `exp` is 253402300799, 9999-12-31T23:59:59Z: `PASS` |
| `jwt-key-extra-members` | the delivered JWK carries `ext`, `key_ops`, a member whose number no double holds and one with a 5000-digit integer, all ignored: `PASS` |
| `jwt-key-lone-surrogate` | the only delivered JWK, otherwise the JWT's, carries a member holding an unpaired surrogate: it is not considered, signatures `NOT_CHECKED` |
| `jwt-valid-arbiter` | a JWT binding with `typ` `arbiter-key-binding+jwt` and no `cnf`: `PASS` |
| `jwt-window-bounds` | `iat` is the first half's time and `exp` one second after the second's: window `PASS` |
| `jwt-key-missing` | no JWK is delivered: signatures `NOT_CHECKED`, and no bound keys are reported |
| `jwt-key-other` | only another P-256 key's JWK is delivered, whose thumbprint is not `kid`: signatures `NOT_CHECKED` |
| `jwt-key-chosen-by-kid` | two JWKs are delivered, the JWT's second: the one whose thumbprint is `kid` is used, `PASS` |
| `jwt-key-off-curve` | the delivered JWK's thumbprint is `kid`, but its point is not on P-256: signatures `FAIL` |
| `jwt-es256-wrong-key` | the JWS is signed by another P-256 key under the JWT's `kid`: signatures `FAIL` |
| `jwt-pop-covers-typ` | `pop` signs the five members plus `typ`: signatures `FAIL` |
| `jwt-pop-other-key` | `pop` is a valid signature over the five members by another Ed25519 key: signatures `FAIL` |
| `jwt-sig-r-zero` | the JWS signature's r is 0: signatures `FAIL` |
| `jwt-sig-der` | the JWS signature is DER, not r and s in 64 octets: signatures `FAIL` |
| `jwt-alg-es384` | the header's `alg` is `ES384`: form `FAIL` |
| `jwt-typ-unknown` | the header's `typ` is `JWT`: form `FAIL` |
| `jwt-typ-not-text` | the header's `typ` is an array holding an accepted value: form `FAIL` |
| `jwt-header-extra-member` | the header carries `cty`: form `FAIL` |
| `jwt-kid-mismatch` | the payload's `kid` is not the header's: form `FAIL` |
| `jwt-cnf-mismatch` | `cnf.jwk` names another key than `sub`: form `FAIL` |
| `jwt-payload-extra-member` | the payload carries `nbf`: form `FAIL` |
| `jwt-duplicate-member` | the payload names `iss` twice: form `FAIL` |
| `jwt-iat-not-before-exp` | `iat` equals `exp`: form `FAIL` |
| `jwt-iat-fractional` | `iat` is written with a fraction: form `FAIL` |
| `jwt-iat-text` | `iat` is a text string: form `FAIL` |
| `jwt-exp-past-max` | `exp` is 253402300800, after 9999-12-31T23:59:59Z: form `FAIL` |
| `jwt-payload-bom` | the payload's JSON starts with a UTF-8 byte order mark: form `FAIL` |
| `jwt-sub-uppercase` | `sub` is uppercase hexadecimal: form `FAIL` |
| `jwt-padded` | the signature segment carries base64 padding, so the octets are neither a JWT nor a JSON object: form `FAIL` |
| `jwt-segment-noncanonical` | the signature segment's last character sets bits base64url leaves unused: form `FAIL` |
| `jwt-revoked-p256` | a revocation by the `p256` key naming `jwt-valid`'s digest, before the halves, given beside `jwt-valid-high-s`: revocation `FAIL`, since the two are one binding (§9.6) |
| `jwt-revoked-ed25519` | a revocation by the Ed25519 key, before the halves: revocation `FAIL` |
| `jwt-revoked-reissued` | the P-256 key signs a new JWT over `jwt-valid`'s `pop`, with `typ` `arbiter-key-binding+jwt` and no `cnf`; the Ed25519 key's revocation of `jwt-valid` withdraws it: revocation `FAIL` (§9.6) |
| `jwt-revoked-high-s` | a revocation by the `p256` key whose signature is high-S: it does not apply (§4.1), revocation `NOT_CHECKED` |
| `jwt-expired` | `exp` is the second half's time, so T < `exp` fails for it: window `FAIL` |

No case reaches `issuer_independence` `PASS`. Nothing in this revision gives it (IP P-60).

## 11. Open points

| Id | Point |
|---|---|
| CB-1 | Revocation distribution. No place to fetch revocation statements is registered. A using profile may declare its own list complete (§5.1), and under a declaration that counts `controller_binding_revocation` is `PASS`, as the asserting party's statement. With no such declaration it is `FAIL` or `NOT_CHECKED`, never `PASS`, and a binding still applies under `NOT_CHECKED`, because it only lowers a result. Still open: a registered source that every verifier can query, and a declaration signed by the asserting party. |
| CB-2 | The ceremony time is the signers' statement. Nothing anchors `issued_at`. A binding whose record is counter-signed by a time source or included in a log would show when the ceremony happened, and no such form is registered. |
| CB-3 | Credential format. `same_organization_credentialed` names its credential by digest and native method. No credential format is registered. The vectors fix one for themselves only (§10). |
| CB-4 | Delegation scope. `delegated_by` has no scope member. A scope would be a claim about authority, which this document does not make. |
| CB-5 | Registration of `controller_binding` as an EB join basis (§8). EB `-02` adds it to `join-basis` and to the redundancy cases; it takes effect for producers when `-02` is posted with its co-authors' agreement (§8.2). |
| CB-6 | More than two keys. A record binds exactly two keys. Three keys under one controller take three records, one per pair. |
| CB-7 | A revocation the producer of a `composed/v1` block did not have makes a declared `agree` a `join_state_mismatch` (§8.3). A later EB revision may report that join as `not_derivable`, or as a finding on the join alone, rather than failing the block. |
| CB-8 | The Nostr event kind of §4.1, 3374, is chosen from the kinds no NIP lists. It is provisional in `REGISTRY.md` and not registered with the NIPs. |
| CB-9 | Showing a `bip340` key. Whether a using profile lists a binding record, or only its digest, where anyone can read it is the using profile's choice (§9.3). A binding verifies the same either way. |
| CB-10 | The JWT encoding (§3.4). Open: whether the JWS signature must be low-S; the exact members `pop` signs, and whether it should cover `typ` and `cnf`; the accepted `typ` values; and how a verifier gets the P-256 key that held at a past time, when the proof that the key was held may be shorter-lived than the binding. Each of these may change §3.4 and its vectors. |

## 12. Changes

Changes to this revision are additive: a record, statement or verifier input that does not use
them gives every result it gave before.

| Change | What it adds |
|---|---|
| agent-action-capsule#458 | the `bip340` key type and how it signs (§3.3, §4.1, §9.3), the optional `key_types` member, and CB-8 and CB-9 |
| agent-action-capsule#482 | a revocation list a using profile declares complete (§5.1, §9.4), under which `controller_binding_revocation` can be `PASS` (§6.1); CB-1 narrowed |
| agent-action-capsule#948 | the `p256` key type (ECDSA P-256), its key identifier form and how it signs (§3.1, §3.3, §4.1, §9.5). Verifiers released before it report `controller_binding_form` `FAIL` on a record with a `p256` key, since its 66-character key identifier is not their 64-character form, and so never apply such a record; the version stays `controller-binding/0` |
| agent-action-capsule#957 | the JWT encoding of a binding between a `p256` and an `ed25519` key, its method `jwt_es256_pop/0` and its binding digest (§3.4, §9.6), and CB-10. Verifiers released before it report `controller_binding_form` `FAIL` on a JWT binding, which is not a JSON object, and so never apply it |
