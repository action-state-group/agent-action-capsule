#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Generate the controller binding vectors (``spec/controller-binding-v0.md``, cited as CB).

Each case is a pair of agreeing halves (the producer record of IP §11.5), presented as
corroborating, with a binding record and, where the case needs them, revocation statements or a
credential. CB §10 lists the cases:

- bindings that apply, one per claim type, plus ones whose credential method the verifier does not
  implement, whose credential is forged, revoked only after the halves, or revoked by a key the
  binding does not bind: ``issuer_independence`` ``FAIL``, redundant;
- bindings that do not apply: expired, revoked, signed by one key, naming other keys, under an
  undefined method, or naming a delegator that is not bound: ``issuer_independence`` stays
  ``NOT_CHECKED``;
- a binding of a key to itself over two halves under that key: form ``FAIL``, and ``FAIL`` by the
  same-key rule;
- bindings of an Ed25519 key to a ``bip340`` (Nostr) key, signed by the Nostr event of CB §4.1: a
  valid one, one read as two Ed25519 keys, one whose event names another digest, one whose event
  is of another kind, one revoked by the Nostr key, one whose nonce is too short and one whose
  ``sig`` object has a third member, and two whose validly signed event has a ``created_at`` that
  is negative or text. None binds the pair;
- ``key_types`` holding one token (form ``FAIL``) and naming an unlisted token (signatures
  ``NOT_CHECKED``, and a revocation by that key does not apply);
- a valid binding that names neither half's key: it does not bind the pair;
- bindings with a ``p256`` key (CB §3.3, §4.1, §9.5): an Ed25519 key bound to it and a ``p256`` key
  bound to the ``bip340`` key (valid, both prefixes); signatures that fail (another key, another
  record, high-S, DER, r or s out of range, the point at infinity, a key in its form off the curve
  or with x >= p); keys and nonces not in their form (form ``FAIL``); and a revocation by the
  ``p256`` key, which applies, and its high-S twin, which does not. None binds the pair;
- bindings given as a JWT (CB §3.4): valid ones (low-S and high-S ES256, each ``typ``, ``sub``
  sorting first, ``iat`` written ``-0``, the largest ``exp``, the window's bounds, the key chosen by
  ``kid``, a JWK with members to ignore); a P-256 key not delivered (signatures ``NOT_CHECKED``,
  no keys named), delivered only in a JWK with an unpaired surrogate, or off the curve; signatures that fail (ES256 by another key, ``pop`` over other
  members or by another key, r of 0, DER); headers and payloads not in their form (form ``FAIL``),
  a byte order mark and an ``exp`` past 9999 included; revocations by either key naming the
  binding digest, one high-S and one reaching a JWT signed again around the same ``pop``; and one
  expired. None binds the pair;
- a revocation list a using profile declared complete (CB §5.1): ones that count (revocation
  ``PASS``), including one under a ``max_age`` of 10^10 seconds and one that holds a statement by a
  key the binding does not bind (ignored); ones that hold a statement that applies (``FAIL``), under
  a declaration that counts and under a malformed one; and ones that do not count
  (``NOT_CHECKED``): stale, past the freshness bound, dated after the evaluation time, for another
  binding, with another digest, not a JSON array, and malformed declarations (an extra member, a
  ``max_age`` that is negative, fractional or 2^53, and an ``as_of`` that names no calendar date).

It states every expected status by hand from CB §6 and §7 and IP §6.7.4. Each case cites the
sections it comes from. Nothing here imports or runs a verifier. The credential and its method are
fixed for these vectors only and are not registered (CB §10).

Output: ``vectors/controller-binding-v0/`` (or ``--out DIR``). Deterministic: no clock, no
randomness. ``README.md`` is never rewritten; every file in the directory is listed in
``SHA256SUMS``. Dependencies: the standard library, ``cryptography`` (Ed25519 and P-256) and the
generators beside this script, for their encodings, keys, halves and contract. BIP-340 signing is
written here from BIP-340 itself, with the all-zero ``aux_rand``, so it is deterministic too.
P-256 signing is ``cryptography``'s RFC 6979 deterministic ECDSA, normalised to low-S.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import generate_coverage_declaration_v0_vectors as coverage_vectors
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from generate_coverage_declaration_v0_vectors import CONTRACT, CONTRACT_DIGEST, CONTRACT_REF, half
from generate_interop_profile_vectors import EC_SCHEMA, PROFILE, jcs, sha, shx

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = ROOT / "vectors" / "controller-binding-v0"
SET = "aac-controller-binding-v0"
SPEC = "spec/controller-binding-v0.md"
STATUS = ("Conformance vectors for the informational Controller Binding v0 (spec/controller-binding-v0.md) "
          "and its use in issuer independence (evidence-interop/3, §6.7.4). Every key is a test key derived "
          "from a public seed; never use one for anything else.")
J = "application/json"

SEED_LABELS = {
    "producer-c": "controller-binding-v0 vectors: a third producer key",
    "credential-issuer": "controller-binding-v0 vectors: credential issuer key",
    "other-issuer": "controller-binding-v0 vectors: key that is not the credential issuer",
    # The first of these labels whose key's hex starts below 03, so it sorts before a p256 key.
    "jwt-ed25519": "controller-binding-v0 vectors: an Ed25519 key that sorts first (233)",
}
PRIV = {name: Ed25519PrivateKey.from_private_bytes(sha(label.encode())) for name, label in SEED_LABELS.items()}
PRIV |= {name: coverage_vectors.PRIV[name] for name in ("producer-a", "producer-b")}
PUB = {name: k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex() for name, k in PRIV.items()}

# ---------------------------------------------------------------------------
# BIP-340 (Schnorr over secp256k1), signing only, from the BIP's specification
# ---------------------------------------------------------------------------

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _tagged(tag: str, msg: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def _double(p: tuple[int, int, int]) -> tuple[int, int, int]:
    x, y, z = p
    s = 4 * x * y * y % _P
    m = 3 * x * x % _P
    nx = (m * m - 2 * s) % _P
    return nx, (m * (s - nx) - 8 * pow(y, 4, _P)) % _P, 2 * y * z % _P


def _mul(pt: tuple[int, int], n: int) -> tuple[int, int]:
    """``n * pt`` for 0 < n < _N, in Jacobian coordinates (x/z^2, y/z^3), so that only the
    result needs a modular inversion."""
    assert 0 < n < _N
    px, py = pt
    x, y, z = px, py, 1
    for bit in bin(n)[3:]:
        x, y, z = _double((x, y, z))
        if bit == "1":
            # Add the affine (px, py). The sum so far is k * pt with 1 < k < _N - 1, so it is
            # neither pt nor its negative, and h is not 0.
            h = (px * z * z - x) % _P
            r = (py * z * z * z - y) % _P
            hh, hhh = h * h % _P, h * h * h % _P
            v = x * hh % _P
            nx = (r * r - hhh - 2 * v) % _P
            x, y, z = nx, (r * (v - nx) - y * hhh) % _P, z * h % _P
    zi = pow(z, -1, _P)
    return x * zi * zi % _P, y * zi * zi * zi % _P


def bip340_public(secret: bytes) -> str:
    return _mul(_G, int.from_bytes(secret, "big"))[0].to_bytes(32, "big").hex()


def bip340_sign(secret: bytes, msg: bytes) -> str:
    """BIP-340's default signing, with ``aux_rand`` all zero."""
    d0 = int.from_bytes(secret, "big")
    assert 1 <= d0 < _N
    pt = _mul(_G, d0)
    d = d0 if pt[1] % 2 == 0 else _N - d0
    px = pt[0].to_bytes(32, "big")
    t = (d ^ int.from_bytes(_tagged("BIP0340/aux", bytes(32)), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(_tagged("BIP0340/nonce", t + px + msg), "big") % _N
    r = _mul(_G, k0)
    k = k0 if r[1] % 2 == 0 else _N - k0
    rx = r[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged("BIP0340/challenge", rx + px + msg), "big") % _N
    return (rx + ((k + e * d) % _N).to_bytes(32, "big")).hex()


# CB §3.3 and §4.1: a ``bip340`` key, the operator's Nostr identity in these vectors.
NOSTR_LABEL = "controller-binding-v0 vectors: an operator's Nostr key (bip340)"
NOSTR_SECRET = sha(NOSTR_LABEL.encode())
NOSTR = "operator-nostr"
PUB[NOSTR] = bip340_public(NOSTR_SECRET)
NOSTR_KIND = 3374
CREATED_AT = 1790812800  # ISSUED, as the signer's clock gives it; nothing checks it (CB §4.1)
# CB §9.3: a record with a bip340 key carries a nonce of 128 random bits. Fixed here, so the
# vectors reproduce; a real ceremony draws it from a secure random source.
NOSTR_NONCES = [shx(f"controller-binding-v0 vectors: nonce {i}".encode())[:32] for i in (1, 2)]


# CB §3.3 and §4.1: ``p256`` keys. Each private scalar is SHA-256(seed_label) mod (n - 1) + 1.
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_LABELS = {
    "agent-p256": "controller-binding-v0 vectors: an agent's P-256 key (p256)",
    "device-p256": "controller-binding-v0 vectors: a device's P-256 key (p256)",
    "stranger-p256": "controller-binding-v0 vectors: a P-256 key the binding does not name (p256)",
}
P256_PRIV = {name: ec.derive_private_key(int.from_bytes(sha(label.encode()), "big") % (P256_N - 1) + 1,
                                        ec.SECP256R1()) for name, label in P256_LABELS.items()}
for _name, _key in P256_PRIV.items():
    PUB[_name] = _key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()
# The valid cases use both prefixes of the compressed form.
assert {PUB["agent-p256"][:2], PUB["device-p256"][:2]} == {"02", "03"}
# CB §9.5: a record with a p256 key carries a nonce of 128 random bits; fixed here. The first is
# longer than the 32-character minimum and the second is exactly 32.
P256_NONCES = [shx(f"controller-binding-v0 vectors: p256 nonce {i}".encode())[:n] for i, n in ((1, 40), (2, 32))]

# The key type of each key that is not ed25519.
KEY_TYPE = {NOSTR: "bip340", **{name: "p256" for name in P256_LABELS}}


def p256_rs(name: str, data: bytes) -> tuple[int, int]:
    """RFC 6979 deterministic ECDSA P-256 with SHA-256 over ``data``, low-S (CB §4.1)."""
    r, s = decode_dss_signature(P256_PRIV[name].sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    return r, min(s, P256_N - s)


def rs_hex(r: int, s: int) -> str:
    return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()


def p256_sig(name: str, data: bytes) -> str:
    """CB §4.1: a ``p256`` sig, r || s in 128 lowercase hex characters."""
    return rs_hex(*p256_rs(name, data))


def nostr_sig(version: str, signed_octets: bytes, *, kind: int = NOSTR_KIND, digest: str | None = None,
              created_at: Any = CREATED_AT) -> dict:
    """CB §4.1: the signing event's BIP-340 signature, with its ``created_at``."""
    content = f"{version}:{digest or shx(signed_octets)}"
    event = json.dumps([0, PUB[NOSTR], created_at, kind, [], content], separators=(",", ":"), ensure_ascii=False)
    return {"created_at": created_at, "sig": bip340_sign(NOSTR_SECRET, sha(event.encode()))}

BINDING_PROPS = ["controller_binding_form", "controller_binding_signatures", "controller_binding_window",
                 "controller_binding_revocation", "controller_binding_credential"]

# CB §3.2.
METHODS = {"same_controller_asserted": "dual_signature/0", "delegated_by": "dual_signature/0",
           "same_organization_credentialed": "dual_signature_credential/0"}
# CB §3.4: the method of a JWT binding.
JWT_METHOD = "jwt_es256_pop/0"
CREDENTIAL_METHOD = ("Ed25519 over UTF-8 of JCS of the credential's other members "
                     "(controller-binding-v0 §10, vectors only)")
ORGANIZATION = shx(b"controller-binding-v0 vectors: an organization label")

# CB §7 item 2: what a binding whose form and signatures pass proves, and what it states.
PROVES = "control of both keys at the ceremony"
STATES = {"same_controller_asserted": "both key holders state that one controller holds both keys",
          "delegated_by": "both key holders state that the delegator delegated to the other key",
          "same_organization_credentialed": "both key holders state that both keys are held within one organization"}
CREDENTIALED = "a trusted issuer key states that both keys are held within one organization"

# IP §6.7.4.
SHOWN = {"FAIL": "redundant, not corroborating", "NOT_CHECKED": "not corroborating"}
BECOMES = {"FAIL": "INSUFFICIENT", "NOT_CHECKED": "UNKNOWN"}

CLAIM = "the deal's step was completed"
HALF_TIMES = ("2026-10-15T00:00:20Z", "2026-10-15T00:00:21Z")
ISSUED = "2026-10-01T00:00:00Z"
NOT_AFTER = "2027-10-01T00:00:00Z"
EVAL = "2026-10-19T01:00:00Z"


def sign_as(signer: str, version: str, data: bytes) -> Any:
    """``signer``'s sig over ``data`` as its key type signs (CB §4.1)."""
    if signer == NOSTR:
        return nostr_sig(version, data)
    if KEY_TYPE.get(signer) == "p256":
        return p256_sig(signer, data)
    return PRIV[signer].sign(data).hex()


def signed(body: dict, signer: str) -> dict:
    version = body.get("revocation_version", "")
    return dict(body, sig=sign_as(signer, version, jcs(body).encode()))


def octets(value: dict) -> dict:
    return {"media_type": J, "octets_text": jcs(value)}


def binding(claim: str, holders: tuple[str, str], *, signers: tuple[str, ...] | None = None,
            not_after: str = NOT_AFTER, method: str | None = None, nonce: str = "ceremony-1",
            typed: bool | None = None, types: list[Any] | None = None, **added: Any) -> dict:
    """A binding record over the two named keys (CB §3), signed by ``signers`` (default: both keys,
    in the order of ``keys``) over the record without ``sigs`` (CB §4), each key as its type signs
    (CB §4.1). ``key_types`` is present when a key is the ``bip340`` or a ``p256`` key, unless
    ``typed`` is False; ``types`` sets it as given."""
    keys = sorted(PUB[h] for h in holders)
    by_key = {PUB[h]: h for h in holders}
    body = {"binding_version": "controller-binding/0", "claim": claim, "method": method or METHODS[claim],
            "keys": keys, "issued_at": ISSUED, "not_before": ISSUED, "not_after": not_after,
            "revocation": "revocation_statement/0", "nonce": nonce, **added}
    if typed if typed is not None else any(h in KEY_TYPE for h in holders):
        body["key_types"] = [KEY_TYPE.get(by_key[k], "ed25519") for k in keys]
    if types is not None:
        body["key_types"] = types
    names = signers if signers is not None else tuple(by_key[k] for k in keys)
    data = jcs(body).encode()
    return dict(body, sigs=[{"key_id": PUB[n], "sig": sign_as(n, "controller-binding/0", data)} for n in names])


def binding_digest(record: dict) -> str:
    """CB §4: SHA-256 of the signing input, the record without ``sigs``."""
    return shx(jcs({k: v for k, v in record.items() if k != "sigs"}).encode())


def revocation(record: dict, by: str, revoked_at: str) -> dict:
    """A revocation statement (CB §5), signed by ``by``."""
    return signed({"revocation_version": "controller-binding-revocation/0", "binding": binding_digest(record),
                   "key_id": PUB[by], "revoked_at": revoked_at}, by)


# CB §5.1: the declaration a using profile gives beside a revocation list.
LIST_PROFILE = "controller-binding-v0 vectors (CB §10)"
LIST_ASSERTED_BY = "the vectors' run that pins the revocation list"
LIST_AS_OF = "2026-10-19T00:00:00Z"
LIST_MAX_AGE = 86400


def declared(record: dict, statements: list[dict] | None = None, *, as_of: str = LIST_AS_OF,
             max_age: Any = LIST_MAX_AGE, binding: str | None = None, digest: str | None = None,
             text: str | None = None, extra: dict | None = None) -> dict:
    """A revocation list (a JSON array of statements, CB §5.1) and its declaration. ``binding``,
    ``digest`` and ``text`` replace the binding digest, the list digest and the list's octets;
    ``extra`` adds members."""
    octets_text = text if text is not None else jcs(statements or [])
    return {"declaration": {"profile": LIST_PROFILE, "asserted_by": LIST_ASSERTED_BY,
                            "binding": binding or binding_digest(record),
                            "list_digest": digest or shx(octets_text.encode()),
                            "as_of": as_of, "max_age": max_age, **(extra or {})},
            "media_type": J, "octets_text": octets_text}


def list_report(rl: dict, counts: bool) -> dict:
    """CB §6.1: a declaration's method, as a verifier reports it."""
    d = rl["declaration"]
    return {"profile": d["profile"], "asserted_by": d["asserted_by"],
            "list_digest": shx(rl["octets_text"].encode()), "as_of": d["as_of"], "counts": counts}


def credential(holders: tuple[str, str], signer: str) -> dict:
    """CB §10's credential: issued by the credential issuer key, signed by ``signer``."""
    return signed({"issued_at": ISSUED, "issuer": PUB["credential-issuer"], "keys": sorted(PUB[h] for h in holders),
                   "organization": ORGANIZATION}, signer)


def credentialed(holders: tuple[str, str], signer: str, method: str = CREDENTIAL_METHOD) -> tuple[dict, dict]:
    cred = octets(credential(holders, signer))
    record = binding("same_organization_credentialed", holders, credential={
        "issuer": PUB["credential-issuer"], "method": method, "digest": shx(cred["octets_text"].encode())})
    return record, cred


def pins() -> dict:
    trust = {"foreign_keys": sorted([PUB["producer-a"], PUB["producer-b"], PUB["producer-c"]]),
             "credential_issuers": [PUB["credential-issuer"]]}
    return {"trust_policy": trust,
            "verification_policy": {"online": False, "profiles_implemented": [PROFILE],
                                    "binding_methods_implemented": sorted({*METHODS.values(), JWT_METHOD}),
                                    "credential_methods_implemented": [CREDENTIAL_METHOD]},
            "contract_ref": CONTRACT_REF, "contract_digest": CONTRACT_DIGEST, "evaluation_time": EVAL}


# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------


def case(cid: str, title: str, cites: list[str], record: dict, props: dict, *, binds_pair: bool, applies: bool,
         independence: str, reason: str | None, second: str = "producer-b",
         revocations: list[dict] | None = None, cred: dict | None = None, fails: list[str],
         revocation_list: dict | None = None, list_counts: bool | None = None) -> dict:
    halves = [half(CLAIM, HALF_TIMES[0], "producer-a"), half(CLAIM, HALF_TIMES[1], second)]
    proves: list[str] = []
    if props.get("controller_binding_form") == "PASS" and props.get("controller_binding_signatures") == "PASS":
        proves = [PROVES, STATES[record["claim"]]]
        if props.get("controller_binding_credential") == "PASS":
            proves.append(CREDENTIALED)
    inputs: dict[str, Any] = {"halves": halves, "binding": octets(record)}
    if revocations is not None:
        inputs["revocations"] = [octets(r) for r in revocations]
    if cred is not None:
        inputs["credential"] = cred
    if revocation_list is not None:
        inputs["revocation_list"] = revocation_list
    expected = {
        "halves": {"signatures": ["PASS", "PASS"], "agree": True},
        "binding": {"claim": record["claim"], "binding_digest": binding_digest(record), "properties": props,
                    "binds_pair": binds_pair, "applies": applies, "proves": proves,
                    **({"revocation_list": list_report(revocation_list, bool(list_counts))}
                       if revocation_list is not None and props.get("controller_binding_form") == "PASS" else {})},
        "issuer_independence": {"status": independence, "shown_as": SHOWN[independence], "reason": reason,
                                "satisfied_becomes": {"r-corroborated": BECOMES[independence]}},
        "fails": fails,
    }
    return {"id": cid, "title": title, "cites": cites,
            "source": "derived: two producer records (IP §11.5) and a binding record (CB §3)",
            "mode": "presented", "pins": pins(), "inputs": inputs, "expected": expected}


def by_binding(record: dict) -> str:
    return f"controller binding {record['claim']} {binding_digest(record)}"


def ok(**over: str) -> dict:
    props = {"controller_binding_form": "PASS", "controller_binding_signatures": "PASS",
             "controller_binding_window": "PASS", "controller_binding_revocation": "NOT_CHECKED"}
    return props | over


def cases() -> list[dict]:
    ab = ("producer-a", "producer-b")
    out = []

    r = binding("same_controller_asserted", ab)
    out.append(case("valid-same-controller", "Both keys bind themselves as one controller's",
                    ["CB §3", "CB §4", "CB §6", "CB §7", "IP §6.7.4"], r, ok(),
                    binds_pair=True, applies=True, independence="FAIL", reason=by_binding(r), fails=[]))

    r = binding("delegated_by", ab, delegator=PUB["producer-a"])
    out.append(case("valid-delegated-by", "The first key delegated to the second, and both signed",
                    ["CB §3.2", "CB §6", "CB §7", "IP §6.7.4"], r, ok(),
                    binds_pair=True, applies=True, independence="FAIL", reason=by_binding(r), fails=[]))

    r, cred = credentialed(ab, "credential-issuer")
    out.append(case("valid-same-organization-credentialed",
                    "Both keys bind themselves as one organization's, with a credential from a trusted issuer",
                    ["CB §3.2", "CB §6", "CB §7", "IP §6.7.4"], r, ok(controller_binding_credential="PASS"),
                    binds_pair=True, applies=True, independence="FAIL", reason=by_binding(r), cred=cred, fails=[]))

    r, cred = credentialed(ab, "credential-issuer", method="org.example.credential-method-not-implemented")
    out.append(case("credential-method-unimplemented",
                    "A same-organization binding whose credential method the verifier does not implement",
                    ["CB §6.1", "CB §6.2", "IP §6.7.4"], r, ok(controller_binding_credential="NOT_CHECKED"),
                    binds_pair=True, applies=True, independence="FAIL", reason=by_binding(r), cred=cred, fails=[]))

    r = binding("same_controller_asserted", ab)
    out.append(case("revoked-after-the-pair", "A binding revoked by one key after both halves were signed",
                    ["CB §5", "CB §6.1", "IP §6.7.4"], r, ok(),
                    binds_pair=True, applies=True, independence="FAIL", reason=by_binding(r),
                    revocations=[revocation(r, "producer-b", "2026-10-18T00:00:00Z")], fails=[]))

    r = binding("same_controller_asserted", ab, not_after="2026-10-10T00:00:00Z")
    out.append(case("expired", "A binding whose window ended before the halves were signed",
                    ["CB §6.1", "CB §6.2", "IP §6.7.4"], r, ok(controller_binding_window="FAIL"),
                    binds_pair=True, applies=False, independence="NOT_CHECKED", reason=None,
                    fails=["controller_binding_window"]))

    r = binding("same_controller_asserted", ab)
    out.append(case("revoked", "A binding revoked by one key before the halves were signed",
                    ["CB §5", "CB §6.1", "CB §6.2", "IP §6.7.4"], r, ok(controller_binding_revocation="FAIL"),
                    binds_pair=True, applies=False, independence="NOT_CHECKED", reason=None,
                    revocations=[revocation(r, "producer-b", "2026-10-12T00:00:00Z")],
                    fails=["controller_binding_revocation"]))

    r = binding("same_controller_asserted", ab, signers=(min(ab, key=PUB.__getitem__),))
    out.append(case("one-key-signed", "A binding record signed by one of its two keys only",
                    ["CB §4", "CB §6.1", "CB §6.2", "IP §6.7.4"], r,
                    {"controller_binding_form": "PASS", "controller_binding_signatures": "FAIL",
                     "controller_binding_window": "PASS", "controller_binding_revocation": "NOT_CHECKED"},
                    binds_pair=True, applies=False, independence="NOT_CHECKED", reason=None,
                    fails=["controller_binding_signatures"]))

    r = binding("same_controller_asserted", ("producer-a", "producer-a"), signers=("producer-a", "producer-a"))
    out.append(case("same-key-halves", "Two halves under one key, and a binding of that key to itself",
                    ["CB §3.1", "CB §6.1", "IP §6.7.4"], r, {"controller_binding_form": "FAIL"},
                    binds_pair=True, applies=False, independence="FAIL", reason="same key", second="producer-a",
                    fails=["controller_binding_form"]))

    r = binding("same_controller_asserted", ("producer-a", "producer-c"))
    out.append(case("other-keys", "A valid binding of the first half's key to a third key",
                    ["CB §6.2", "IP §6.7.4"], r, ok(),
                    binds_pair=False, applies=False, independence="NOT_CHECKED", reason=None, fails=[]))

    r, cred = credentialed(ab, "other-issuer")
    out.append(case("credential-forged", "A credential that names the issuer and is signed by another key",
                    ["CB §6.1", "CB §6.2", "IP §6.7.4"], r, ok(controller_binding_credential="FAIL"),
                    binds_pair=True, applies=True, independence="FAIL", reason=by_binding(r), cred=cred,
                    fails=["controller_binding_credential"]))

    r = binding("same_controller_asserted", ab, method="single_signature/0")
    out.append(case("unknown-method", "A binding under a method this revision does not define, over two valid signatures",
                    ["CB §3.2", "CB §6.1", "CB §6.2", "IP §6.7.4"], r,
                    ok(controller_binding_signatures="NOT_CHECKED"),
                    binds_pair=True, applies=False, independence="NOT_CHECKED", reason=None, fails=[]))

    r = binding("delegated_by", ab, delegator=PUB["producer-c"])
    out.append(case("delegator-not-bound", "A delegation whose delegator is neither bound key",
                    ["CB §3.2", "CB §6.1", "IP §6.7.4"], r, {"controller_binding_form": "FAIL"},
                    binds_pair=True, applies=False, independence="NOT_CHECKED", reason=None,
                    fails=["controller_binding_form"]))

    r = binding("same_controller_asserted", ab)
    out.append(case("revocation-by-other-key", "A revocation before the halves, signed by a key the binding does not bind",
                    ["CB §5", "CB §6.1", "IP §6.7.4"], r, ok(),
                    binds_pair=True, applies=True, independence="FAIL", reason=by_binding(r),
                    revocations=[revocation(r, "producer-c", "2026-10-12T00:00:00Z")], fails=[]))

    an = ("producer-a", NOSTR)
    n1, n2 = NOSTR_NONCES
    r = binding("same_controller_asserted", an, nonce=n1)
    out.append(case("valid-nostr-key", "A half's Ed25519 key bound to a bip340 (Nostr) key, signed by the Nostr event",
                    ["CB §3.3", "CB §4.1", "CB §6.1", "CB §6.2", "IP §6.7.4"], r, ok(),
                    binds_pair=False, applies=False, independence="NOT_CHECKED", reason=None, fails=[]))

    r = binding("same_controller_asserted", an, typed=False, nonce=n1)
    out.append(case("nostr-key-read-as-ed25519", "The same keys and signatures with no key_types: both keys are ed25519",
                    ["CB §3.1", "CB §3.3", "CB §4.1", "CB §6.1"], r, ok(controller_binding_signatures="FAIL"),
                    binds_pair=False, applies=False, independence="NOT_CHECKED", reason=None,
                    fails=["controller_binding_signatures"]))

    r = binding("same_controller_asserted", an, nonce=n1)
    other = binding("same_controller_asserted", an, nonce=n2)
    r["sigs"] = [dict(s, sig=nostr_sig("controller-binding/0", b"", digest=binding_digest(other)))
                 if s["key_id"] == PUB[NOSTR] else s for s in r["sigs"]]
    out.append(case("nostr-wrong-digest", "The Nostr event names the digest of another record",
                    ["CB §4.1", "CB §6.1"], r, ok(controller_binding_signatures="FAIL"),
                    binds_pair=False, applies=False, independence="NOT_CHECKED", reason=None,
                    fails=["controller_binding_signatures"]))

    r = binding("same_controller_asserted", an, nonce=n1)
    signing_input = jcs({k: v for k, v in r.items() if k != "sigs"}).encode()
    r["sigs"] = [dict(s, sig=nostr_sig("controller-binding/0", signing_input, kind=1))
                 if s["key_id"] == PUB[NOSTR] else s for s in r["sigs"]]
    out.append(case("nostr-other-kind", "The Nostr event is a text note (kind 1) over the right content",
                    ["CB §4.1", "CB §6.1"], r, ok(controller_binding_signatures="FAIL"),
                    binds_pair=False, applies=False, independence="NOT_CHECKED", reason=None,
                    fails=["controller_binding_signatures"]))

    r = binding("same_controller_asserted", an, nonce=n1)
    out.append(case("nostr-revoked", "A revocation by the bip340 key, signed by the Nostr event, before the halves",
                    ["CB §4.1", "CB §5", "CB §6.1"], r, ok(controller_binding_revocation="FAIL"),
                    binds_pair=False, applies=False, independence="NOT_CHECKED", reason=None,
                    revocations=[revocation(r, NOSTR, "2026-10-12T00:00:00Z")],
                    fails=["controller_binding_revocation"]))

    r = binding("same_controller_asserted", an, nonce="ceremony-1")
    out.append(case("nostr-nonce-short", "A binding with a bip340 key whose nonce is not 32 hex characters",
                    ["CB §3.1", "CB §9.3", "CB §6.1"], r, {"controller_binding_form": "FAIL"},
                    binds_pair=False, applies=False, independence="NOT_CHECKED", reason=None,
                    fails=["controller_binding_form"]))

    r = binding("same_controller_asserted", an, nonce=n1)
    r["sigs"] = [dict(s, sig=dict(s["sig"], kind=NOSTR_KIND)) if s["key_id"] == PUB[NOSTR] else s
                 for s in r["sigs"]]
    out.append(case("nostr-sig-malformed", "The bip340 key's sig object carries a third member beside a valid signature",
                    ["CB §4.1", "CB §6.1"], r, ok(controller_binding_signatures="FAIL"),
                    binds_pair=False, applies=False, independence="NOT_CHECKED", reason=None,
                    fails=["controller_binding_signatures"]))

    signing_input = jcs({k: v for k, v in binding("same_controller_asserted", an, nonce=n1).items()
                         if k != "sigs"}).encode()
    for cid, created_at, what in [("nostr-created-at-negative", -1, "a negative created_at"),
                                  ("nostr-created-at-text", str(CREATED_AT), "a created_at written as text")]:
        r = binding("same_controller_asserted", an, nonce=n1)
        r["sigs"] = [dict(s, sig=nostr_sig("controller-binding/0", signing_input, created_at=created_at))
                     if s["key_id"] == PUB[NOSTR] else s for s in r["sigs"]]
        out.append(case(cid, f"The Nostr event, validly signed, has {what}",
                        ["CB §4.1", "CB §6.1"], r, ok(controller_binding_signatures="FAIL"),
                        binds_pair=False, applies=False, independence="NOT_CHECKED", reason=None,
                        fails=["controller_binding_signatures"]))

    # The token -0 is the integer 0, so the event is the one serialized with 0. Python has no integer
    # -0, so the token goes into the octets as text; no digest covers it (`sigs` is not signed).
    r = binding("same_controller_asserted", an, nonce=n1)
    r["sigs"] = [dict(s, sig=nostr_sig("controller-binding/0", signing_input, created_at=0))
                 if s["key_id"] == PUB[NOSTR] else s for s in r["sigs"]]
    c = case("nostr-created-at-negative-zero", "The Nostr event is signed over created_at 0, which the record writes -0",
             ["CB §4.1", "CB §6.1"], r, ok(),
             binds_pair=False, applies=False, independence="NOT_CHECKED", reason=None, fails=[])
    text = c["inputs"]["binding"]["octets_text"]
    assert text.count('"created_at":0,') == 1
    c["inputs"]["binding"]["octets_text"] = text.replace('"created_at":0,', '"created_at":-0,')
    out.append(c)

    r = binding("same_controller_asserted", ab, types=["ed25519"])
    out.append(case("key-types-malformed", "key_types names one type for two keys",
                    ["CB §3.1", "CB §6.1"], r, {"controller_binding_form": "FAIL"},
                    binds_pair=True, applies=False, independence="NOT_CHECKED", reason=None,
                    fails=["controller_binding_form"]))

    r = binding("same_controller_asserted", ab, types=["ed25519", "org.example.key-type"])
    second = next(h for h in ab if PUB[h] == r["keys"][1])
    out.append(case("key-types-unknown",
                    "A key type this revision does not list, and a revocation by that key signed with Ed25519",
                    ["CB §3.3", "CB §5", "CB §6.1", "CB §6.2", "IP §6.7.4"], r,
                    ok(controller_binding_signatures="NOT_CHECKED"),
                    binds_pair=True, applies=False, independence="NOT_CHECKED", reason=None,
                    revocations=[revocation(r, second, "2026-10-12T00:00:00Z")], fails=[]))

    r = binding("same_controller_asserted", ("producer-c", NOSTR), nonce=n1)
    out.append(case("no-half-key-bound", "A valid binding of a third key to the bip340 key: it names neither half's key",
                    ["CB §6.2", "IP §6.7.4"], r, ok(),
                    binds_pair=False, applies=False, independence="NOT_CHECKED", reason=None, fails=[]))

    # CB §5.1: a revocation list a using profile declared complete.
    def listed(cid: str, title: str, record: dict, rl: dict, counts: bool, status: str) -> None:
        applies = status != "FAIL"
        out.append(case(cid, title, ["CB §5", "CB §5.1", "CB §6.1", "CB §6.2", "IP §6.7.4"], record,
                        ok(controller_binding_revocation=status), binds_pair=True, applies=applies,
                        independence="FAIL" if applies else "NOT_CHECKED",
                        reason=by_binding(record) if applies else None,
                        revocation_list=rl, list_counts=counts,
                        fails=[] if applies else ["controller_binding_revocation"]))

    r = binding("same_controller_asserted", ab)
    listed("complete-list", "A revocation list declared complete after both halves, with no statement in it",
           r, declared(r), True, "PASS")

    listed("complete-list-statement-by-other-key",
           "A list declared complete that holds a statement by a key the binding does not bind: it is ignored",
           r, declared(r, [revocation(r, "producer-c", "2026-10-12T00:00:00Z")]), True, "PASS")

    listed("complete-list-revoked", "A list declared complete that holds a statement by a bound key before the halves",
           r, declared(r, [revocation(r, "producer-b", "2026-10-12T00:00:00Z")]), True, "FAIL")

    listed("complete-list-stale", "A list declared complete as of the first half's time, before the second half",
           r, declared(r, as_of=HALF_TIMES[0], max_age=7 * 86400), False, "NOT_CHECKED")

    listed("complete-list-past-max-age", "A list declared complete after the halves, but older than the freshness bound",
           r, declared(r, as_of="2026-10-16T00:00:00Z"), False, "NOT_CHECKED")

    listed("complete-list-as-of-future", "A list declared complete as of a time after the evaluation time",
           r, declared(r, as_of="2026-10-20T00:00:00Z"), False, "NOT_CHECKED")

    other = binding("same_controller_asserted", ab, nonce="ceremony-2")
    listed("complete-list-other-binding", "A list declared complete for another binding of the same keys",
           r, declared(r, binding=binding_digest(other)), False, "NOT_CHECKED")

    listed("complete-list-digest-mismatch", "A declaration whose list digest is not that of the list delivered",
           r, declared(r, digest=shx(b"[]\n")), False, "NOT_CHECKED")

    listed("complete-list-not-an-array", "A declared list whose octets are a JSON object, not an array",
           r, declared(r, text=jcs({"statements": []})), False, "NOT_CHECKED")

    listed("complete-list-large-max-age",
           "A list declared complete three days before E under a max_age of 10^10 seconds",
           r, declared(r, as_of="2026-10-16T00:00:00Z", max_age=10**10), True, "PASS")

    # CB §5.1: a declaration not in its form does not count; the list's entries are still read.
    sig = {"sig": "00" * 64}
    listed("complete-list-extra-member", "A declaration with a seventh member, sig",
           r, declared(r, extra=sig), False, "NOT_CHECKED")

    for cid, value, what in [("complete-list-max-age-negative", -1, "negative"),
                             ("complete-list-max-age-fractional", 86400.5, "fractional"),
                             ("complete-list-max-age-too-large", 2**53, "2^53, above 2^53 - 1")]:
        listed(cid, f"A declaration whose max_age is {what}", r, declared(r, max_age=value), False, "NOT_CHECKED")

    listed("complete-list-as-of-malformed", "A declaration whose as_of names no calendar date (30 February)",
           r, declared(r, as_of="2026-02-30T00:00:00Z"), False, "NOT_CHECKED")

    listed("complete-list-malformed-revoked",
           "A malformed declaration beside a list that holds a statement by a bound key before the halves",
           r, declared(r, [revocation(r, "producer-b", "2026-10-12T00:00:00Z")], extra=sig), False, "FAIL")

    out += p256_cases()
    out += jwt_cases()
    return out


def resigned(record: dict, p256: str, *, key: str | None = None, sig: Any = None, nonce: str | None = None,
             signed_by: str | None = None) -> dict:
    """``record`` with its ``p256`` key's identifier replaced by ``key`` (keys re-sorted, key_types
    following), its nonce by ``nonce``, and its ``p256`` entry's sig by ``sig`` (default: a valid sig
    by ``signed_by``, by default that key, over the new signing input). Every other key signs the new
    record again, so only the p256 side can fail (CB §4)."""
    old = PUB[p256]
    key = key or old
    pairs = sorted(zip(record["keys"], record["key_types"]), key=lambda kt: key if kt[0] == old else kt[0])
    body = {k: v for k, v in record.items() if k != "sigs"}
    body["keys"] = [key if k == old else k for k, _ in pairs]
    body["key_types"] = [t for _, t in pairs]
    if nonce is not None:
        body["nonce"] = nonce
    data = jcs(body).encode()
    names = {PUB[n]: n for n in PUB}
    sigs = []
    for k in body["keys"]:
        if k == key:
            entry = sig if sig is not None else sign_as(signed_by or p256, "controller-binding/0", data)
        else:
            entry = sign_as(names[k], "controller-binding/0", data)
        sigs.append({"key_id": k, "sig": entry})
    return dict(body, sigs=sigs)


def with_p256_sig(record: dict, p256: str, sig: str) -> dict:
    """``record`` with the ``p256`` key's sig replaced by ``sig``."""
    return dict(record, sigs=[dict(e, sig=sig) if e["key_id"] == PUB[p256] else e for e in record["sigs"]])


def p256_cases() -> list[dict]:
    """CB §3.3 and §4.1: the ``p256`` key type. None of these binds the pair, whose keys are both
    Ed25519; they pin each key's form, the signature's form and the ECDSA verification."""
    out = []
    agent = "agent-p256"
    aa = ("producer-a", agent)
    m1, m2 = P256_NONCES
    sig_fail = ok(controller_binding_signatures="FAIL")
    form_fail = {"controller_binding_form": "FAIL"}

    def add(cid: str, title: str, cites: list[str], record: dict, props: dict, **kw: Any) -> None:
        fails = [p for p, v in props.items() if v == "FAIL"]
        out.append(case(cid, title, cites, record, props, binds_pair=False, applies=False,
                        independence="NOT_CHECKED", reason=None, fails=fails, **kw))

    base = binding("same_controller_asserted", aa, nonce=m1)
    signing_input = jcs({k: v for k, v in base.items() if k != "sigs"}).encode()
    r_ok, s_ok = p256_rs(agent, signing_input)

    add("valid-p256-key", "A half's Ed25519 key bound to a p256 key, each signing as its type signs",
        ["CB §3.3", "CB §4.1", "CB §6.1", "CB §6.2", "IP §6.7.4"], base, ok())

    r = binding("same_controller_asserted", ("device-p256", NOSTR), nonce=m2)
    add("valid-p256-nostr", "A p256 key bound to a bip340 (Nostr) key: neither is a half's key",
        ["CB §3.3", "CB §4.1", "CB §6.1", "CB §6.2"], r, ok())

    add("p256-wrong-key", "The p256 key's sig is a valid signature over the record by another P-256 key",
        ["CB §4", "CB §4.1", "CB §6.1"], with_p256_sig(base, agent, p256_sig("stranger-p256", signing_input)),
        sig_fail)

    other = binding("same_controller_asserted", aa, nonce=m2)
    add("p256-other-record", "The p256 key's sig is over another record of the same keys (another nonce)",
        ["CB §4", "CB §4.1", "CB §6.1"],
        with_p256_sig(base, agent, p256_sig(agent, jcs({k: v for k, v in other.items() if k != "sigs"}).encode())),
        sig_fail)

    add("p256-high-s", "The p256 signature with s replaced by n - s: valid ECDSA, but not the low-S form",
        ["CB §4.1", "CB §6.1", "CB §9.5"], with_p256_sig(base, agent, rs_hex(r_ok, P256_N - s_ok)), sig_fail)

    add("p256-sig-uppercase", "The valid p256 signature in uppercase hex",
        ["CB §4.1", "CB §6.1"], with_p256_sig(base, agent, rs_hex(r_ok, s_ok).upper()), sig_fail)

    add("p256-sig-der", "The p256 signature in DER, as hex, instead of r || s",
        ["CB §4.1", "CB §6.1"], with_p256_sig(base, agent, encode_dss_signature(r_ok, s_ok).hex()), sig_fail)

    for cid, rr, ss, what in [("p256-sig-r-zero", 0, s_ok, "r is 0"),
                              ("p256-sig-s-zero", r_ok, 0, "s is 0"),
                              ("p256-sig-r-is-n", P256_N, s_ok, "r is n, the order of P-256")]:
        add(cid, f"A p256 signature whose {what}", ["CB §4.1", "CB §6.1"],
            with_p256_sig(base, agent, rs_hex(rr, ss)), sig_fail)

    # r and s chosen so that u1*G + u2*Q is the point at infinity: with d the key's scalar,
    # u1 + u2*d = (e + r*d) / s = 0 when r = -e / d mod n.
    e = int.from_bytes(sha(signing_input), "big")
    d = P256_PRIV[agent].private_numbers().private_value
    r_inf = (-e * pow(d, -1, P256_N)) % P256_N
    add("p256-sig-infinity", "A p256 signature for which the verification sum is the point at infinity",
        ["CB §4.1", "CB §6.1"], with_p256_sig(base, agent, rs_hex(r_inf, 1)), sig_fail)

    # A compressed key whose x has no y on P-256.
    x = 1
    while True:
        rhs = (pow(x, 3, P256_P) - 3 * x + P256_B) % P256_P
        if pow(rhs, (P256_P - 1) // 2, P256_P) not in (0, 1):
            break
        x += 1
    add("p256-key-off-curve", "A p256 key in its form whose x is not on P-256",
        ["CB §3.1", "CB §4.1", "CB §6.1"], resigned(base, agent, key="02" + x.to_bytes(32, "big").hex()), sig_fail)

    # x = 5 is on P-256, so a verifier that reduced p + 5 mod p would decode a point.
    add("p256-key-x-too-large", "A p256 key in its form whose x is p + 5, not below p",
        ["CB §3.1", "CB §4.1", "CB §6.1"], resigned(base, agent, key="02" + (P256_P + 5).to_bytes(32, "big").hex()),
        sig_fail)

    uncompressed = P256_PRIV[agent].public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint).hex()
    for cid, key, what in [("p256-key-uncompressed", uncompressed, "in the uncompressed SEC 1 form (130 characters)"),
                           ("p256-key-prefix-04", "04" + PUB[agent][2:], "of 66 characters starting 04"),
                           ("p256-key-uppercase", PUB[agent].upper(), "in uppercase hexadecimal")]:
        add(cid, f"A p256 key {what}", ["CB §3.1", "CB §3.3", "CB §6.1"], resigned(base, agent, key=key), form_fail)

    add("p256-key-read-as-ed25519", "A p256 key and an Ed25519 key with no key_types: both are read as ed25519",
        ["CB §3.1", "CB §3.3", "CB §6.1"], binding("same_controller_asserted", aa, typed=False, nonce=m1), form_fail)

    add("p256-nonce-short", "A binding with a p256 key whose nonce is 31 lowercase hex characters",
        ["CB §3.1", "CB §9.5", "CB §6.1"], binding("same_controller_asserted", aa, nonce=m2[:31]), form_fail)

    add("p256-nonce-uppercase", "A binding with a p256 key whose nonce is uppercase hex",
        ["CB §3.1", "CB §9.5", "CB §6.1"], binding("same_controller_asserted", aa, nonce=m1.upper()), form_fail)

    add("p256-revoked", "A revocation by the p256 key, before the halves",
        ["CB §4.1", "CB §5", "CB §6.1"], base, ok(controller_binding_revocation="FAIL"),
        revocations=[revocation(base, agent, "2026-10-12T00:00:00Z")])

    statement = revocation(base, agent, "2026-10-12T00:00:00Z")
    rs = bytes.fromhex(statement["sig"])
    statement["sig"] = rs_hex(int.from_bytes(rs[:32], "big"), P256_N - int.from_bytes(rs[32:], "big"))
    # Two p256 keys: the device key (02) sorts first, so the agent key is in the second slot.
    pair = binding("same_controller_asserted", ("device-p256", agent), nonce=m1)
    assert pair["keys"][1] == PUB[agent] and pair["key_types"] == ["p256", "p256"]
    add("valid-p256-pair", "Two p256 keys bound to each other, the second in the second slot: neither is a half's key",
        ["CB §3.3", "CB §4.1", "CB §6.1", "CB §6.2"], pair, ok())

    add("p256-revoked-second-key", "A revocation by the p256 key in the second slot, before the halves",
        ["CB §4.1", "CB §5", "CB §6.1"], pair, ok(controller_binding_revocation="FAIL"),
        revocations=[revocation(pair, agent, "2026-10-12T00:00:00Z")])

    add("p256-revoked-high-s", "The same revocation with its signature's s replaced by n - s: it does not apply",
        ["CB §4.1", "CB §5", "CB §6.1", "CB §9.5"], base, ok(), revocations=[statement])
    return out


# ---------------------------------------------------------------------------
# The JWT encoding (CB §3.4)
# ---------------------------------------------------------------------------

JWT = "application/jwt"
JWK = "application/jwk+json"
JWT_ISS = "spiffe://example.org/agent/a"
JWT_ARBITER_ISS = "https://example.com/arbiter"


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def epoch(t: str) -> int:
    """A §5.2 time as a NumericDate (CB §3.4)."""
    from datetime import datetime, timezone
    return int(datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())


def jwk_of(name: str, *, y_delta: int = 0) -> dict:
    """The JWK (RFC 7517) of a test P-256 key; ``y_delta`` moves y off the curve."""
    nums = P256_PRIV[name].public_key().public_numbers()
    return {"kty": "EC", "crv": "P-256", "x": b64(nums.x.to_bytes(32, "big")),
            "y": b64(((nums.y + y_delta) % P256_P).to_bytes(32, "big"))}


def thumbprint(jwk: dict) -> str:
    """RFC 7638 SHA-256 thumbprint of a P-256 JWK."""
    return b64(sha(jcs({k: jwk[k] for k in ("crv", "kty", "x", "y")}).encode()))


def jwt(*, p256: str = "agent-p256", ed: str = "producer-a", typ: str = "capsule-key-binding+jwt",
        iss: str = JWT_ISS, iat: str | int = ISSUED, exp: str | int = NOT_AFTER, cnf: bool = True,
        header: dict | None = None, payload: dict | None = None, pop_over: dict | None = None,
        pop_by: str | None = None, kid: str | None = None, signer: str | None = None, high_s: bool = False,
        sig: bytes | None = None, payload_text: str | None = None,
        respell: Callable[[str], str] | None = None) -> str:
    """A JWT binding (CB §3.4) of ``p256`` and ``ed``. ``header`` and ``payload`` add or replace
    members; ``pop_over`` replaces the object ``pop`` signs and ``pop_by`` its signer; ``kid``
    replaces the thumbprint; ``signer`` signs the JWS in place of ``p256``; ``high_s`` gives the
    (r, n - s) encoding; ``sig`` replaces the signature octets; ``payload_text`` the payload's JSON,
    and ``respell`` rewrites it. ``iat`` and ``exp`` are times or NumericDates."""
    kid = kid or thumbprint(jwk_of(p256))
    body = {"iss": iss, "sub": PUB[ed], "kid": kid, "iat": iat if isinstance(iat, int) else epoch(iat),
            "exp": exp if isinstance(exp, int) else epoch(exp)}
    pop = PRIV[pop_by or ed].sign(jcs(pop_over if pop_over is not None else body).encode()).hex()
    full = dict(body, pop=pop)
    if cnf:
        full["cnf"] = {"jwk": {"kty": "OKP", "crv": "Ed25519", "x": b64(bytes.fromhex(PUB[ed]))}}
    full |= payload or {}
    head = {"alg": "ES256", "typ": typ, "kid": kid} | (header or {})
    text = payload_text if payload_text is not None else jcs(full)
    if respell is not None:
        text = respell(text)
    signing_input = f"{b64(jcs(head).encode())}.{b64(text.encode())}"
    if sig is None:
        r, s = p256_rs(signer or p256, signing_input.encode())
        sig = (r.to_bytes(32, "big") + (P256_N - s if high_s else s).to_bytes(32, "big"))
    return f"{signing_input}.{b64(sig)}"


def jwt_digest(token: str) -> str:
    """CB §3.4: SHA-256 of JCS of the payload's iss, sub, kid, iat, exp and pop: what pop signs, and
    pop. It leaves out the header, cnf, the payload's spelling and the JWS signature."""
    pay = token.split(".")[1]
    payload = json.loads(base64.urlsafe_b64decode(pay + "=" * (-len(pay) % 4)).decode("utf-8"))
    return shx(jcs({k: payload[k] for k in ("iss", "sub", "kid", "iat", "exp", "pop")}).encode())


def jwt_keys(token: str, p256: str = "agent-p256", ed: str = "producer-a") -> list[str]:
    return sorted([PUB[p256], PUB[ed]])


def jwt_revocation(token: str, by: str, revoked_at: str, *, high_s: bool = False) -> dict:
    """A revocation statement (CB §5) naming a JWT binding by its digest."""
    statement = signed({"revocation_version": "controller-binding-revocation/0", "binding": jwt_digest(token),
                        "key_id": PUB[by], "revoked_at": revoked_at}, by)
    if high_s:
        rs = bytes.fromhex(statement["sig"])
        statement["sig"] = rs_hex(int.from_bytes(rs[:32], "big"), P256_N - int.from_bytes(rs[32:], "big"))
    return statement


def jwt_case(cid: str, title: str, cites: list[str], token: str, props: dict, *,
             jwks: list[dict] | None = None, keys: list[str] | None = None,
             revocations: list[dict] | None = None, jwk_texts: list[str] | None = None) -> dict:
    """A case whose binding is a JWT binding (CB §3.4), with the JWKs delivered beside it. It never
    binds the pair, whose halves are both under Ed25519 keys."""
    halves = [half(CLAIM, HALF_TIMES[0], "producer-a"), half(CLAIM, HALF_TIMES[1], "producer-b")]
    proves: list[str] = []
    if props.get("controller_binding_form") == "PASS" and props.get("controller_binding_signatures") == "PASS":
        proves = [PROVES, STATES["same_controller_asserted"]]
    inputs: dict[str, Any] = {"halves": halves, "binding": {"media_type": JWT, "octets_text": token},
                              "jwks": [{"media_type": JWK, "octets_text": t} for t in
                                       (jwk_texts if jwk_texts is not None else
                                        [jcs(k) for k in (jwks if jwks is not None else [jwk_of("agent-p256")])])]}
    if revocations is not None:
        inputs["revocations"] = [octets(r) for r in revocations]
    formed = props.get("controller_binding_form") == "PASS"
    binding_expected: dict[str, Any] = {"claim": "same_controller_asserted" if formed else None,
                                        "binding_digest": jwt_digest(token) if formed else None,
                                        "properties": props, "binds_pair": False, "applies": False,
                                        "proves": proves}
    if formed and keys != []:
        binding_expected["keys"] = keys if keys is not None else jwt_keys(token)
    fails = [p for p, v in props.items() if v == "FAIL"]
    return {"id": cid, "title": title, "cites": cites,
            "source": "derived: two producer records (IP §11.5) and a JWT binding (CB §3.4)",
            "mode": "presented", "pins": pins(), "inputs": inputs,
            "expected": {"halves": {"signatures": ["PASS", "PASS"], "agree": True}, "binding": binding_expected,
                         "issuer_independence": {"status": "NOT_CHECKED", "shown_as": SHOWN["NOT_CHECKED"],
                                                 "reason": None,
                                                 "satisfied_becomes": {"r-corroborated": BECOMES["NOT_CHECKED"]}},
                         "fails": fails}}


def jwt_cases() -> list[dict]:
    """CB §3.4: the JWT encoding of a binding between a ``p256`` and an ``ed25519`` key. None binds
    the pair; they pin the form, the two signatures, the binding digest, the window and revocation."""
    out = []
    cites = ["CB §3.4", "CB §6.1"]
    sig_fail = ok(controller_binding_signatures="FAIL")
    form_fail = {"controller_binding_form": "FAIL"}
    agent = "agent-p256"
    good = jwt()

    def add(cid: str, title: str, token: str, props: dict, extra: list[str] | None = None, **kw: Any) -> None:
        out.append(jwt_case(cid, title, cites + (extra or []), token, props, **kw))

    add("jwt-valid", "A JWT binding of a half's Ed25519 key to a p256 key: ES256 and pop both verify",
        good, ok(), ["CB §6.2", "IP §6.7.4"])
    high = jwt(high_s=True)
    assert jwt_digest(high) == jwt_digest(good) and high != good
    add("jwt-valid-high-s", "The same JWT with its ES256 s replaced by n - s: accepted, same binding digest",
        high, ok(), ["CB §9.6"])
    first = jwt(ed="jwt-ed25519")
    assert PUB["jwt-ed25519"] < PUB[agent]
    add("jwt-sub-sorts-first", "A JWT binding whose Ed25519 key sorts before its P-256 key: keys lists sub first",
        first, ok(), keys=[PUB["jwt-ed25519"], PUB[agent]])
    add("jwt-iat-negative-zero", "iat is written -0, which is 0: pop signs it as 0",
        jwt(iat=0, respell=lambda t: t.replace('"iat":0,', '"iat":-0,', 1)), ok())
    add("jwt-exp-max", "exp is 253402300799, 9999-12-31T23:59:59Z", jwt(exp=253402300799), ok())
    add("jwt-valid-arbiter", "A JWT binding with typ arbiter-key-binding+jwt and no cnf",
        jwt(typ="arbiter-key-binding+jwt", iss=JWT_ARBITER_ISS, cnf=False), ok())
    add("jwt-window-bounds", "iat is the first half's time and exp one second after the second's: in the window",
        jwt(iat=HALF_TIMES[0], exp="2026-10-15T00:00:22Z"), ok())

    # The P-256 key delivered beside the JWT.
    add("jwt-key-missing", "No JWK is delivered: which P-256 key the JWT binds is unknown",
        good, ok(controller_binding_signatures="NOT_CHECKED"), jwks=[], keys=[])
    add("jwt-key-other", "Only another P-256 key's JWK is delivered, whose thumbprint is not kid",
        good, ok(controller_binding_signatures="NOT_CHECKED"), jwks=[jwk_of("device-p256")], keys=[])
    add("jwt-key-chosen-by-kid", "Two JWKs are delivered; the one whose thumbprint is kid is used",
        good, ok(), jwks=[jwk_of("device-p256"), jwk_of(agent)])
    off = jwk_of(agent, y_delta=1)
    extra = jcs(jwk_of(agent))[:-1] + ',"e":' + "9" * 5000 + ',"ext":true,"key_ops":["verify"],"n":1e400}'
    out.append(jwt_case("jwt-key-extra-members", "The delivered JWK carries ext, key_ops, a number no double "
                        "holds and a 5000-digit integer; members other than kty, crv, x and y are ignored",
                        cites, good, ok(), jwk_texts=[extra]))
    lone = jcs(jwk_of(agent))[:-1] + ',"use":"\\ud800"}'
    out.append(jwt_case("jwt-key-lone-surrogate", "The only delivered JWK carries a member holding an unpaired "
                        "surrogate: it is not strict JSON and is not considered", cites, good,
                        ok(controller_binding_signatures="NOT_CHECKED"), keys=[], jwk_texts=[lone]))
    add("jwt-key-off-curve", "The delivered JWK's thumbprint is kid, but its point is not on P-256",
        jwt(kid=thumbprint(off)), sig_fail, jwks=[off], keys=[])

    # The two signatures.
    add("jwt-es256-wrong-key", "The JWS is signed by another P-256 key under the agent key's kid",
        jwt(signer="device-p256"), sig_fail)
    body = {"iss": JWT_ISS, "sub": PUB["producer-a"], "kid": thumbprint(jwk_of(agent)), "iat": epoch(ISSUED),
            "exp": epoch(NOT_AFTER)}
    add("jwt-pop-covers-typ", "pop is over the five members plus typ, not the five alone",
        jwt(pop_over=body | {"typ": "capsule-key-binding+jwt"}), sig_fail)
    add("jwt-pop-other-key", "pop is a valid signature over the five members by another Ed25519 key",
        jwt(pop_by="producer-b"), sig_fail)
    add("jwt-sig-r-zero", "The JWS signature's r is 0", jwt(sig=bytes(32) + (1).to_bytes(32, "big")), sig_fail)
    rr, ss = p256_rs(agent, good.rsplit(".", 1)[0].encode())
    add("jwt-sig-der", "The JWS signature in DER instead of r || s", jwt(sig=encode_dss_signature(rr, ss)), sig_fail)

    # Form.
    add("jwt-alg-es384", "The header's alg is ES384", jwt(header={"alg": "ES384"}), form_fail)
    add("jwt-typ-unknown", "The header's typ is JWT, which CB §3.4 does not list", jwt(typ="JWT"), form_fail)
    add("jwt-typ-not-text", "The header's typ is an array holding an accepted value",
        jwt(header={"typ": ["capsule-key-binding+jwt"]}), form_fail)
    add("jwt-header-extra-member", "The header carries a fourth member, cty", jwt(header={"cty": "JWT"}), form_fail)
    add("jwt-kid-mismatch", "The payload's kid is not the header's",
        jwt(payload={"kid": thumbprint(jwk_of("device-p256"))}), form_fail)
    add("jwt-cnf-mismatch", "cnf.jwk names another Ed25519 key than sub",
        jwt(payload={"cnf": {"jwk": {"kty": "OKP", "crv": "Ed25519", "x": b64(bytes.fromhex(PUB["producer-b"]))}}}),
        form_fail)
    add("jwt-payload-extra-member", "The payload carries nbf, which CB §3.4 does not list",
        jwt(payload={"nbf": epoch(ISSUED)}), form_fail)
    head, pay, sig = good.split(".")
    payload_text = jcs(json.loads(base64.urlsafe_b64decode(pay + "=" * (-len(pay) % 4))))
    add("jwt-duplicate-member", "The payload names iss twice",
        jwt(payload_text=f'{{"iss":"{JWT_ISS}",' + payload_text[1:]), form_fail)
    add("jwt-iat-not-before-exp", "iat equals exp", jwt(exp=ISSUED), form_fail)
    iat = f'"iat":{epoch(ISSUED)}'
    assert payload_text.count(iat) == 1
    add("jwt-iat-fractional", "iat is written with a fraction",
        jwt(payload_text=payload_text.replace(iat, iat + ".5")), form_fail)
    add("jwt-iat-text", "iat is a text string", jwt(payload={"iat": str(epoch(ISSUED))}), form_fail)
    add("jwt-exp-past-max", "exp is 253402300800, after 9999-12-31T23:59:59Z", jwt(exp=253402300800), form_fail)
    add("jwt-payload-bom", "The payload's JSON starts with a UTF-8 byte order mark",
        jwt(respell=lambda t: "\ufeff" + t), form_fail)
    add("jwt-sub-uppercase", "sub is in uppercase hexadecimal", jwt(payload={"sub": PUB["producer-a"].upper()}),
        form_fail)
    add("jwt-padded", "The signature segment carries base64 padding", f"{head}.{pay}.{sig}==", form_fail)
    # 64 octets are 86 characters whose last carries 2 bits: its 4 low bits must be 0.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    assert len(sig) == 86 and alphabet.index(sig[-1]) % 16 == 0
    add("jwt-segment-noncanonical", "The signature segment's last character sets bits base64url leaves unused",
        f"{head}.{pay}.{sig[:-1]}{alphabet[alphabet.index(sig[-1]) + 1]}", form_fail)

    # Revocation names the JWT binding by its digest.
    add("jwt-revoked-p256", "A revocation by the p256 key of jwt-valid's digest, before the halves, given beside "
        "jwt-valid-high-s: it applies, since both are one binding", high,
        ok(controller_binding_revocation="FAIL"), ["CB §5", "CB §9.6"],
        revocations=[jwt_revocation(good, agent, "2026-10-12T00:00:00Z")])
    add("jwt-revoked-ed25519", "A revocation by the Ed25519 key, before the halves", good,
        ok(controller_binding_revocation="FAIL"), ["CB §5"],
        revocations=[jwt_revocation(good, "producer-a", "2026-10-12T00:00:00Z")])
    reissued = jwt(typ="arbiter-key-binding+jwt", cnf=False, respell=lambda t: json.dumps(json.loads(t), indent=1))
    assert jwt_digest(reissued) == jwt_digest(good) and reissued.split(".")[1] != good.split(".")[1]
    add("jwt-revoked-reissued", "The P-256 key signs a new JWT over jwt-valid's pop, with another typ, no cnf and "
        "another spelling; the Ed25519 key's revocation of jwt-valid withdraws it", reissued,
        ok(controller_binding_revocation="FAIL"), ["CB §5", "CB §9.6"],
        revocations=[jwt_revocation(good, "producer-a", "2026-10-12T00:00:00Z")])
    add("jwt-revoked-high-s", "A revocation by the p256 key whose signature is high-S: it does not apply", good,
        ok(), ["CB §4.1", "CB §5"],
        revocations=[jwt_revocation(good, agent, "2026-10-12T00:00:00Z", high_s=True)])
    add("jwt-expired", "exp is the second half's time: T < exp fails for it", jwt(exp=HALF_TIMES[1]),
        ok(controller_binding_window="FAIL"))
    return out


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def _dump(value: Any) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def build() -> dict[str, bytes]:
    all_cases = cases()
    ids = [c["id"] for c in all_cases]
    assert len(ids) == len(set(ids)), "duplicate case id"
    labels = {**coverage_vectors.SEED_LABELS, **SEED_LABELS}
    corpus = {
        "set": SET,
        "status": STATUS,
        "profile": PROFILE,
        "spec": SPEC,
        "test_keys": {
            "note": ("TEST-ONLY. Each private key is the 32-byte Ed25519 seed SHA-256(seed_label), except "
                     "operator-nostr, whose BIP-340 secret key is SHA-256(seed_label), and the p256 keys, whose "
                     "P-256 scalar is SHA-256(seed_label) mod (n - 1) + 1."),
            "keys": {**{name: {"seed_label": labels[name], "public": PUB[name]}
                        for name in ("producer-a", "producer-b", "producer-c", "credential-issuer", "other-issuer")},
                     NOSTR: {"seed_label": NOSTR_LABEL, "public": PUB[NOSTR], "key_type": "bip340"},
                     **{name: {"seed_label": label, "public": PUB[name], "key_type": "p256"}
                        for name, label in P256_LABELS.items()}},
        },
        "contract": {"document": CONTRACT, "document_jcs": jcs(CONTRACT), "contract_ref": CONTRACT_REF,
                     "contract_digest": CONTRACT_DIGEST, "schema": EC_SCHEMA},
        "credential_method": CREDENTIAL_METHOD,
        "binding_properties": BINDING_PROPS,
        "count": len(all_cases),
        "cases": all_cases,
    }
    files = {"vectors.json": _dump(corpus)}
    files["manifest.json"] = _dump({
        "set": SET,
        "status": STATUS,
        "spec": SPEC,
        "generator": "python/scripts/generate_controller_binding_v0_vectors.py",
        "files": [{"path": name, "sha256": shx(data), "count": json.loads(data).get("count")}
                  for name, data in sorted(files.items())],
    })
    return files


def write(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name, data in build().items():
        (out / name).write_bytes(data)
    files = sorted((p.relative_to(out).as_posix(), p) for p in out.rglob("*") if p.is_file())
    lines = [f"{shx(p.read_bytes())}  {rel}" for rel, p in files if rel != "SHA256SUMS"]
    (out / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()
    write(args.out)


if __name__ == "__main__":
    main()
