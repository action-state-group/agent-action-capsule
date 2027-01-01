# SPDX-License-Identifier: BSD-3-Clause
"""The controller binding vectors (``vectors/controller-binding-v0/``).

Every case is run from its inputs alone, by an evaluator written here from
``spec/controller-binding-v0.md`` (CB) §3 to §7 and IP §6.7.4:

- the halves' signatures and agreement;
- the binding properties of CB §6.1, with each key signing as its type says (CB §3.3, §4.1): an
  ``ed25519`` key with Ed25519, a ``bip340`` key with a Nostr event checked here under BIP-340, a
  ``p256`` key with ECDSA P-256 checked by ``cryptography`` plus the low-S and range rules here;
- a revocation list a using profile declared complete, and whether its declaration counts
  (CB §5.1);
- whether the binding binds the pair and applies to it (CB §6.2);
- what it proves (CB §7 item 2);
- the pair's ``issuer_independence`` (CB §7 item 4).

All of it is compared with the case's whole ``expected`` block, which the generator states by
hand. Nothing here imports the generator. The test regenerates the corpus twice and requires
both runs to be byte-identical to the committed files. It also runs defective evaluators, each of
which must disagree with at least one case.
"""
from __future__ import annotations

import ast
import base64
import copy
import hashlib
import json
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature  # noqa: E402

from agent_action_capsule.canonical import jcs  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "vectors" / "controller-binding-v0"
GENERATOR = ROOT / "python" / "scripts" / "generate_controller_binding_v0_vectors.py"
HAND_WRITTEN = ("README.md",)
DATA = json.loads((VECTORS / "vectors.json").read_text(encoding="utf-8"))
CASES = DATA["cases"]
SPEC_TEXT = (ROOT / DATA["spec"]).read_text(encoding="utf-8")
IP_TEXT = (ROOT / "spec" / "interop-profile-v3.md").read_text(encoding="utf-8")

# CB §3.1 and §3.2.
COMMON = {"binding_version", "claim", "method", "keys", "issued_at", "not_before", "not_after", "revocation",
          "nonce", "sigs"}
CLAIMS = {"same_controller_asserted": ("dual_signature/0", set()),
          "delegated_by": ("dual_signature/0", {"delegator"}),
          "same_organization_credentialed": ("dual_signature_credential/0", {"credential"})}
REVOCATION_MEMBERS = {"revocation_version", "binding", "key_id", "revoked_at", "sig"}
CREDENTIAL_MEMBERS = {"issued_at", "issuer", "keys", "organization", "sig"}
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX128 = re.compile(r"[0-9a-f]{128}")
P256_KEY = re.compile(r"0[23][0-9a-f]{64}")
NONCE = re.compile(r"[0-9a-f]{32,}")
TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")

# CB §5.1: a declaration's members.
DECLARATION_MEMBERS = {"profile", "asserted_by", "binding", "list_digest", "as_of", "max_age"}

# CB §7 items 2 and 4; IP §6.7.4.
PROVES = "control of both keys at the ceremony"
STATES = {"same_controller_asserted": "both key holders state that one controller holds both keys",
          "delegated_by": "both key holders state that the delegator delegated to the other key",
          "same_organization_credentialed": "both key holders state that both keys are held within one organization"}
CREDENTIALED = "a trusted issuer key states that both keys are held within one organization"
SHOWN = {"FAIL": ("redundant, not corroborating", "INSUFFICIENT"),
         "NOT_CHECKED": ("not corroborating", "UNKNOWN"),
         "PASS": ("corroborating", None)}


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def is_hex64(v: Any) -> bool:
    return isinstance(v, str) and HEX64.fullmatch(v) is not None


def is_time(v: Any) -> bool:
    """IP §5.2: a time in the form, naming a real calendar instant."""
    if not (isinstance(v, str) and TIME.fullmatch(v)):
        return False
    try:
        datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


def ed25519_ok(key_hex: Any, sig_hex: Any, data: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex)).verify(bytes.fromhex(sig_hex), data)
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


# BIP-340 verification, written here from BIP-340's specification.
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _tagged(tag: str, msg: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def _jacobian_add(a: tuple[int, int, int], b: tuple[int, int, int]) -> tuple[int, int, int]:
    """The sum of any two points, each (X, Y, Z) for the affine (X/Z^2, Y/Z^3), Z = 0 the point at
    infinity."""
    (x1, y1, z1), (x2, y2, z2) = a, b
    if z1 == 0 or z2 == 0:
        return b if z1 == 0 else a
    u1, u2 = x1 * z2 * z2 % _P, x2 * z1 * z1 % _P
    s1, s2 = y1 * z2 * z2 * z2 % _P, y2 * z1 * z1 * z1 % _P
    if u1 == u2 and s1 != s2:
        return 1, 1, 0
    if u1 == u2:  # the tangent: slope 3x^2 / 2y
        num, den, z3 = 3 * x1 * x1 % _P, 2 * y1 % _P, 2 * y1 * z1 % _P
        u1 = u2 = x1
        s1 = y1
    else:
        num, den = (s2 - s1) % _P, (u2 - u1) % _P
        z3 = z1 * z2 * den % _P
    x3 = (num * num - (u1 + u2) * den * den) % _P
    return x3, (num * (u1 * den * den - x3) - s1 * den * den * den) % _P, z3


def _affine(p: tuple[int, int, int]) -> Any:
    if p[2] == 0:
        return None
    inverse = pow(p[2], _P - 2, _P)
    return p[0] * inverse * inverse % _P, p[1] * inverse * inverse * inverse % _P


def _add(a: Any, b: Any) -> Any:
    infinity = (1, 1, 0)
    return _affine(_jacobian_add((*a, 1) if a else infinity, (*b, 1) if b else infinity))


def _mul(pt: Any, n: int) -> Any:
    r, p = (1, 1, 0), (*pt, 1)
    for i in range(256):
        if (n >> i) & 1:
            r = _jacobian_add(r, p)
        p = _jacobian_add(p, p)
    return _affine(r)


def bip340_ok(key: bytes, msg: bytes, sig: bytes) -> bool:
    """BIP-340 Verify(pk, m, sig)."""
    if len(key) != 32 or len(sig) != 64:
        return False
    x = int.from_bytes(key, "big")
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if x >= _P or pow(y, 2, _P) != y_sq:
        return False
    pt = (x, y if y % 2 == 0 else _P - y)
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if r >= _P or s >= _N:
        return False
    e = int.from_bytes(_tagged("BIP0340/challenge", sig[:32] + key + msg), "big") % _N
    rr = _add(_mul(_G, s), _mul(pt, _N - e))
    return rr is not None and rr[1] % 2 == 0 and rr[0] == r


# CB §4.1.
NOSTR_KIND = 3374
KEY_TYPES = {"ed25519", "bip340", "p256"}
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def p256_ok(key_hex: str, sig: Any, data: bytes, rules: Rules) -> bool:
    """CB §4.1: ``sig`` is r || s in 128 lowercase hex, 1 <= r < n, 1 <= s <= n/2, and ECDSA P-256
    with SHA-256 over ``data`` verifies under the compressed key; ``cryptography`` decodes the key
    (refusing one not on the curve) and checks the signature."""
    if not (isinstance(sig, str) and HEX128.fullmatch(sig)):
        return False
    r, s = int.from_bytes(bytes.fromhex(sig[:64]), "big"), int.from_bytes(bytes.fromhex(sig[64:]), "big")
    if not (1 <= r < P256_N and 1 <= s < P256_N) or (rules.p256_low_s and s > P256_N // 2):
        return False
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(key_hex))
        key.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True
MAX_CREATED_AT = 2**53 - 1


def nostr_ok(key_hex: str, sig: Any, version: str, signed_octets: bytes, rules: Rules) -> bool:
    """CB §4.1: ``sig`` is ``{created_at, sig}``, the BIP-340 signature over the id of the Nostr
    event (NIP-01) of kind 3374, no tags, and content ``<version>:<SHA-256 of signed_octets>``."""
    if not (isinstance(sig, dict) and set(sig) == {"created_at", "sig"} and isinstance(sig["sig"], str)
            and HEX128.fullmatch(sig["sig"])):
        return False
    if rules.created_at_form and not (type(sig["created_at"]) is int and 0 <= sig["created_at"] <= MAX_CREATED_AT):
        return False
    content = f"{version}:{sha(signed_octets)}"
    for kind in ([NOSTR_KIND] if rules.event_kind else [NOSTR_KIND, 1]):
        event = json.dumps([0, key_hex, sig["created_at"], kind, [], content], separators=(",", ":"),
                           ensure_ascii=False)
        if bip340_ok(bytes.fromhex(key_hex), hashlib.sha256(event.encode()).digest(), bytes.fromhex(sig["sig"])):
            return True
    return False


def key_types(r: dict, rules: Rules) -> list[str]:
    """CB §3.1 and §3.3: the binding's key types, in the order of ``keys``; ``ed25519`` for both
    when ``key_types`` is absent."""
    if rules.key_types_read and "key_types" in r:
        return list(r["key_types"])
    return ["ed25519", "ed25519"]


def sig_ok(key_hex: str, key_type: str, sig: Any, version: str, signed_octets: bytes, rules: Rules) -> bool:
    if key_type == "bip340":
        return nostr_ok(key_hex, sig, version, signed_octets, rules)
    if key_type == "ed25519":
        return isinstance(sig, str) and HEX128.fullmatch(sig) is not None and ed25519_ok(key_hex, sig, signed_octets)
    if key_type == "p256":
        return p256_ok(key_hex, sig, signed_octets, rules)
    return False  # §3.3: a key type the verifier does not know never verifies


def without(d: dict, key: str) -> dict:
    return {k: v for k, v in d.items() if k != key}


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict:
    names = [k for k, _ in pairs]
    if len(names) != len(set(names)):
        raise ValueError(f"duplicate member name in {names}")  # IP §5.2: not well formed
    return dict(pairs)


def parse(octets_text: str) -> Any:
    return json.loads(octets_text, object_pairs_hook=_no_duplicates)


def digest_of(r: dict) -> str:
    """CB §4: the binding digest is SHA-256 of the signing input, the record without ``sigs``; a
    JWT binding's is SHA-256 of its JWS signing input (CB §3.4), carried as ``jwt_digest``."""
    if "jwt_digest" in r:
        return r["jwt_digest"]
    return sha(jcs(without(r, "sigs")))


# ---------------------------------------------------------------------------
# The evaluator, CB §3 to §7
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Rules:
    """Each field is one rule of CB; a defective evaluator replaces one."""

    distinct_keys: bool = True              # §3.1: a key bound to itself is malformed
    delegator_bound: bool = True            # §3.2: the delegator is one of the keys
    method_implemented: bool = True         # §3.2: an unimplemented method is NOT_CHECKED
    both_sign: bool = True                  # §4: both keys sign
    window: bool = True                     # §6.1
    revocation: bool = True                 # §5, §6.1
    revocation_by_bound_key: bool = True    # §5: only a bound key revokes
    revocation_from_revoked_at: bool = True  # §5: a later revocation leaves T untouched
    credential: bool = True                 # §6.1
    credential_decides: bool = False        # §6.2: the credential never decides application
    binds_pair: bool = True                 # §6.2
    binds_by_both_keys: bool = True         # §6.2: the record's two keys are the pair's, not merely alike in it
    not_checked_revocation_applies: bool = True  # §6.2: only a FAIL revocation blocks
    binding_gives: str = "FAIL"             # §7 item 4
    key_types_read: bool = True             # §3.3: key_types gives each key's type
    event_kind: bool = True                 # §4.1: the signing event is of kind 3374
    created_at_form: bool = True            # §4.1: created_at is an integer in 0..2^53-1
    bip340_nonce: bool = True               # §3.1, §9.3: a bip340 binding's nonce is 32+ hex
    p256_nonce: bool = True                 # §3.1, §9.5: a p256 binding's nonce is 32+ hex
    p256_key_form: bool = True              # §3.1, §3.3: a p256 key is 66 lowercase hex, 02 or 03 first
    p256_low_s: bool = True                 # §4.1, §9.5: only the low-S encoding is a p256 signature
    list_declared: bool = True              # §5.1: PASS only under a declaration that counts
    list_covers_t: bool = True              # §5.1: as_of is not earlier than any T
    list_max_age: bool = True               # §5.1: E is at most max_age seconds after as_of
    list_not_future: bool = True            # §5.1: as_of is not later than E
    list_names_binding: bool = True         # §5.1: the declaration names this binding
    list_digest: bool = True                # §5.1: list_digest is the list's octets' digest
    list_entries_read: bool = True          # §5.1: the list's entries are received statements
    list_unreadable_fails: bool = False     # §9.4: a list that cannot be read gives NOT_CHECKED, never FAIL
    list_max_age_overflows: bool = False    # §5.1: max_age up to 2^53 - 1 seconds, as a 64-bit nanosecond Duration overflows
    list_form_drops_entries: bool = False   # §5.1: a malformed declaration's list entries are still received
    jwt_high_s: bool = True                 # §3.4, §9.6: a JWT binding's ES256 signature may be high-S
    jwt_pop_five: bool = True               # §3.4: pop signs iss, sub, kid, iat and exp, nothing else
    jwt_key_by_kid: bool = True             # §3.4: the delivered JWK whose thumbprint is kid
    jwt_cnf_is_sub: bool = True             # §3.4: cnf.jwk names sub
    jwt_digest_pop_members: bool = True     # §3.4: the digest is of what pop signs, and pop


SPEC = Rules()


def form_ok(r: Any, rules: Rules) -> bool:
    if not isinstance(r, dict) or r.get("claim") not in CLAIMS:
        return False
    method, added = CLAIMS[r["claim"]]
    if set(r) - {"key_types"} != COMMON | added or r["binding_version"] != "controller-binding/0":
        return False
    if "key_types" in r and not (isinstance(r["key_types"], list) and len(r["key_types"]) == 2
                                 and all(isinstance(k, str) for k in r["key_types"])):
        return False
    if (rules.bip340_nonce and "bip340" in r.get("key_types", [])
            and not (isinstance(r["nonce"], str) and NONCE.fullmatch(r["nonce"]))):
        return False  # §3.1, §9.3
    if (rules.p256_nonce and "p256" in r.get("key_types", [])
            and not (isinstance(r["nonce"], str) and NONCE.fullmatch(r["nonce"]))):
        return False  # §3.1, §9.5
    other_claims = {m for c, (m, _) in CLAIMS.items() if c != r["claim"]} - {method}
    if not isinstance(r["method"], str) or r["method"] in other_claims:
        return False
    keys = r["keys"]
    types = r.get("key_types", ["ed25519", "ed25519"])

    def key_form(k: Any, t: str) -> bool:  # §3.1: each key in its type's form
        if t != "p256":
            return is_hex64(k)
        if not rules.p256_key_form:  # the defect: any SEC 1 encoding, in any case
            return isinstance(k, str) and re.fullmatch(r"(0[23][0-9a-fA-F]{64}|04[0-9a-fA-F]{128})", k) is not None
        return isinstance(k, str) and P256_KEY.fullmatch(k) is not None

    if not (isinstance(keys, list) and len(keys) == 2 and all(key_form(k, t) for k, t in zip(keys, types))
            and keys == sorted(keys)):
        return False
    if rules.distinct_keys and keys[0] == keys[1]:
        return False
    if not all(is_time(r[t]) for t in ("issued_at", "not_before", "not_after")):
        return False
    if not r["not_before"] <= r["issued_at"] < r["not_after"]:
        return False
    if r["revocation"] != "revocation_statement/0" or not isinstance(r["nonce"], str):
        return False
    if not isinstance(r["sigs"], list) or not all(isinstance(s, dict) and set(s) == {"key_id", "sig"}
                                                  for s in r["sigs"]):
        return False
    if "delegator" in added and rules.delegator_bound and r["delegator"] not in keys:
        return False
    if "credential" in added:
        c = r["credential"]
        if not (isinstance(c, dict) and set(c) == {"issuer", "method", "digest"} and is_hex64(c["issuer"])
                and isinstance(c["method"], str) and is_hex64(c["digest"])):
            return False
    return True


def signatures(r: dict, case: dict, rules: Rules) -> str:
    if rules.method_implemented and r["method"] not in case["pins"]["verification_policy"][
            "binding_methods_implemented"]:
        return "NOT_CHECKED"
    types = key_types(r, rules)
    if not set(types) <= KEY_TYPES:
        return "NOT_CHECKED"
    type_of = dict(zip(r["keys"], types))
    data = jcs(without(r, "sigs"))
    sigs = r["sigs"]
    if rules.both_sign:
        good = len(sigs) == 2 and [s["key_id"] for s in sigs] == r["keys"]
    else:
        good = 0 < len(sigs) <= 2 and all(s["key_id"] in r["keys"] for s in sigs)
    return "PASS" if good and all(sig_ok(s["key_id"], type_of[s["key_id"]], s["sig"], "controller-binding/0",
                                         data, rules) for s in sigs) else "FAIL"


def revocation_applies(statement: dict, r: dict, rules: Rules) -> bool:
    type_of = dict(zip(r["keys"], key_types(r, rules)))
    return (set(statement) == REVOCATION_MEMBERS
            and statement["revocation_version"] == "controller-binding-revocation/0"
            and statement["binding"] == digest_of(r)
            and (statement["key_id"] in r["keys"] or not rules.revocation_by_bound_key)
            and is_time(statement["revoked_at"])
            and sig_ok(statement["key_id"], type_of.get(statement["key_id"], "ed25519"), statement["sig"],
                       "controller-binding-revocation/0", jcs(without(statement, "sig")), rules))


def instant(t: str) -> datetime:
    return datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ")


def list_entries(case: dict) -> list | None:
    """CB §5.1: the declared list's entries, or None when its octets are not a JSON array."""
    rl = case["inputs"].get("revocation_list")
    if rl is None:
        return None
    try:
        value = parse(rl["octets_text"])
    except ValueError:
        return None
    return value if isinstance(value, list) else None


def declaration_form_ok(d: Any) -> bool:
    """CB §5.1: exactly the six members, each in its form."""
    return (isinstance(d, dict) and set(d) == DECLARATION_MEMBERS and isinstance(d["profile"], str)
            and isinstance(d["asserted_by"], str) and is_hex64(d["binding"]) and is_hex64(d["list_digest"])
            and is_time(d["as_of"]) and type(d["max_age"]) is int and 0 <= d["max_age"] <= MAX_CREATED_AT)


def declaration_counts(r: dict, case: dict, times: list[str], rules: Rules) -> bool:
    """CB §5.1: whether the declaration beside the list counts for this binding, at T and E. With
    no T it does not."""
    rl = case["inputs"].get("revocation_list")
    if rl is None or not times:
        return False
    d = rl["declaration"]
    if not declaration_form_ok(d):
        return False
    if list_entries(case) is None:
        return False
    if rules.list_max_age_overflows and d["max_age"] * 10**9 > 2**63 - 1:
        return False
    evaluated = case["pins"]["evaluation_time"]
    return ((d["binding"] == digest_of(r) or not rules.list_names_binding)
            and (d["list_digest"] == sha(rl["octets_text"].encode()) or not rules.list_digest)
            and (all(d["as_of"] >= t for t in times) or not rules.list_covers_t)
            and (d["as_of"] <= evaluated or not rules.list_not_future)
            and ((instant(evaluated) - instant(d["as_of"])).total_seconds() <= d["max_age"]
                 or not rules.list_max_age))


def revocation_status(r: dict, case: dict, times: list[str], rules: Rules) -> str:
    if not rules.revocation:
        return "NOT_CHECKED"
    statements = [parse(o["octets_text"]) for o in case["inputs"].get("revocations", [])]
    rl = case["inputs"].get("revocation_list")
    if rules.list_entries_read and not (rules.list_form_drops_entries and rl is not None
                                        and not declaration_form_ok(rl["declaration"])):
        statements += [e for e in list_entries(case) or [] if isinstance(e, dict)]
    for s in statements:
        if revocation_applies(s, r, rules) and (not rules.revocation_from_revoked_at
                                         or any(s["revoked_at"] <= t for t in times)):
            return "FAIL"
    if "revocation_list" in case["inputs"] and rules.list_unreadable_fails and list_entries(case) is None:
        return "FAIL"
    if declaration_counts(r, case, times, rules) or (not rules.list_declared and "revocation_list" not in case["inputs"]):
        return "PASS"
    return "NOT_CHECKED"


def list_report(r: dict, case: dict, times: list[str], rules: Rules) -> dict:
    """CB §6.1: the declaration, reported as the method of a PASS."""
    rl = case["inputs"]["revocation_list"]
    d = rl["declaration"]
    def text(name: str) -> str:  # as delivered; empty when not a text string
        return d.get(name) if isinstance(d.get(name), str) else ""
    return {"profile": text("profile"), "asserted_by": text("asserted_by"),
            "list_digest": sha(rl["octets_text"].encode()), "as_of": text("as_of"),
            "counts": declaration_counts(r, case, times, rules)}


def credential_status(r: dict, case: dict, rules: Rules) -> str:
    c = r["credential"]
    pins = case["pins"]
    if "credential" not in case["inputs"]:
        return "NOT_PRESENT"
    if c["method"] not in pins["verification_policy"]["credential_methods_implemented"]:
        return "NOT_CHECKED"
    if not rules.credential:
        return "PASS"
    octets = case["inputs"]["credential"]["octets_text"].encode()
    o = parse(octets.decode())
    good = (sha(octets) == c["digest"] and set(o) == CREDENTIAL_MEMBERS and o["issuer"] == c["issuer"]
            and c["issuer"] in pins["trust_policy"]["credential_issuers"] and o["keys"] == r["keys"]
            and ed25519_ok(o["issuer"], o["sig"], jcs(without(o, "sig"))))
    return "PASS" if good else "FAIL"


def binding_properties(r: Any, case: dict, times: list[str], rules: Rules) -> dict:
    if not form_ok(r, rules):
        return {"controller_binding_form": "FAIL"}
    props = {"controller_binding_form": "PASS", "controller_binding_signatures": signatures(r, case, rules),
             "controller_binding_window": "PASS" if not rules.window
             or all(r["not_before"] <= t < r["not_after"] for t in times) else "FAIL",
             "controller_binding_revocation": revocation_status(r, case, times, rules)}
    if r["claim"] == "same_organization_credentialed":
        props["controller_binding_credential"] = credential_status(r, case, rules)
    return props


# ---------------------------------------------------------------------------
# The JWT encoding, CB §3.4
# ---------------------------------------------------------------------------

JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
JWT_TYPES = {"capsule-key-binding+jwt", "arbiter-key-binding+jwt"}
JWT_METHOD = "jwt_es256_pop/0"
MAX_NUMERIC_DATE = 253402300799  # 9999-12-31T23:59:59Z


def b64url(segment: str) -> bytes | None:
    """Unpadded base64url that encodes back to itself, or None."""
    if not re.fullmatch(r"[A-Za-z0-9_-]*", segment) or len(segment) % 4 == 1:
        return None
    raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    return raw if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() == segment else None


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def numeric_date(v: Any) -> bool:
    return type(v) is int and 0 <= v <= MAX_NUMERIC_DATE


def jwt_parts(token: str, rules: Rules) -> tuple[dict, dict, bytes] | None:
    """CB §3.4's form: the header, the payload and the signature octets, or None."""
    if not JWT.fullmatch(token):
        return None  # neither a JWT nor, for these cases, a JSON object
    segments = token.split(".")
    raw = [b64url(x) for x in segments]
    if any(x is None for x in raw):
        return None
    try:
        header, payload = parse(raw[0].decode()), parse(raw[1].decode())
    except (ValueError, UnicodeDecodeError):
        return None
    if not (isinstance(header, dict) and set(header) == {"alg", "typ", "kid"} and header["alg"] == "ES256"
            and isinstance(header["typ"], str) and header["typ"] in JWT_TYPES and isinstance(header["kid"], str) and len(header["kid"]) == 43
            and b64url(header["kid"]) is not None):
        return None
    if not (isinstance(payload, dict) and set(payload) - {"cnf"} == {"iss", "sub", "kid", "iat", "exp", "pop"}):
        return None
    if not (isinstance(payload["iss"], str) and payload["iss"] and is_hex64(payload["sub"])
            and payload["kid"] == header["kid"] and numeric_date(payload["iat"]) and numeric_date(payload["exp"])
            and payload["iat"] < payload["exp"] and isinstance(payload["pop"], str)
            and HEX128.fullmatch(payload["pop"])):
        return None
    if rules.jwt_cnf_is_sub and "cnf" in payload and payload["cnf"] != {
            "jwk": {"kty": "OKP", "crv": "Ed25519", "x": b64(bytes.fromhex(payload["sub"]))}}:
        return None
    return header, payload, raw[2]


def jwk_key(case: dict, kid: str, rules: Rules) -> Any:
    """CB §3.4: the delivered JWK whose RFC 7638 thumbprint is kid, as (x, y, key or None)."""
    for o in case["inputs"].get("jwks", []):
        # Other members are ignored whatever number they hold; a JWK with an unpaired surrogate
        # is not UTF-8 JSON and is not considered.
        try:  # a number is kept as None, so it never passes as a coordinate
            j = json.loads(o["octets_text"], object_pairs_hook=_no_duplicates, parse_int=lambda _: None,
                           parse_float=lambda _: None)
            json.dumps(j, ensure_ascii=False).encode("utf-8")
        except ValueError:  # a duplicate member, or an unpaired surrogate (UnicodeEncodeError)
            continue
        if not isinstance(j, dict) or j.get("kty") != "EC" or j.get("crv") != "P-256":
            continue
        if not isinstance(j.get("x"), str) or not isinstance(j.get("y"), str):
            continue
        thumb = b64(hashlib.sha256(jcs({k: j[k] for k in ("crv", "kty", "x", "y")})).digest())
        if thumb != kid and rules.jwt_key_by_kid:
            continue
        x, y = b64url(j["x"]), b64url(j["y"])
        try:
            key = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"),
                                                ec.SECP256R1()).public_key()
        except (ValueError, TypeError):
            key = None  # not a point on P-256
        return x, y, key
    return None


def jwt_binding(case: dict, times: list[str], rules: Rules) -> dict:
    """A JWT binding's binding block (CB §3.4, §6, §7)."""
    token = case["inputs"]["binding"]["octets_text"]
    parts = jwt_parts(token, rules)
    if parts is None:
        return {"claim": None, "binding_digest": None, "properties": {"controller_binding_form": "FAIL"},
                "binds_pair": False, "applies": False, "proves": []}
    header, payload, sig = parts
    signing_input = token.rsplit(".", 1)[0].encode()
    digest = sha(jcs({k: payload[k] for k in ("iss", "sub", "kid", "iat", "exp", "pop")})
                 if rules.jwt_digest_pop_members else signing_input)
    found = jwk_key(case, header["kid"], rules)
    sub = payload["sub"]
    keys, types = [sub], ["ed25519"]
    if found is None:
        sigs = "NOT_CHECKED"
    elif found[2] is None:
        sigs = "FAIL"
    else:
        x, y, key = found
        p256 = ("03" if y[-1] % 2 else "02") + x.hex()
        keys, types = (([p256, sub], ["p256", "ed25519"]) if p256 < sub else ([sub, p256], ["ed25519", "p256"]))
        r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
        es256 = (len(sig) == 64 and 1 <= r < P256_N and 1 <= s < P256_N
                 and (rules.jwt_high_s or s <= P256_N // 2))
        if es256:
            try:
                key.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256()))
            except InvalidSignature:
                es256 = False
        over = ({k: payload[k] for k in ("iss", "sub", "kid", "iat", "exp")} if rules.jwt_pop_five
                else without(payload, "pop"))
        sigs = "PASS" if es256 and ed25519_ok(sub, payload["pop"], jcs(over)) else "FAIL"
    if rules.method_implemented and JWT_METHOD not in case["pins"]["verification_policy"][
            "binding_methods_implemented"]:
        sigs = "NOT_CHECKED"
    nb = datetime.fromtimestamp(payload["iat"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    na = datetime.fromtimestamp(payload["exp"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # The record a verifier reads in place of §3.1's (CB §3.4), for window and revocation.
    r = {"keys": keys, "key_types": types, "not_before": nb, "not_after": na, "jwt_digest": digest}
    props = {"controller_binding_form": "PASS", "controller_binding_signatures": sigs,
             "controller_binding_window": "PASS" if not rules.window or all(nb <= t < na for t in times) else "FAIL",
             "controller_binding_revocation": revocation_status(r, case, times, rules)}
    proves = [PROVES, STATES["same_controller_asserted"]] if sigs == "PASS" else []
    applies = False  # its halves are under two Ed25519 keys; a JWT binding names one
    out = {"claim": "same_controller_asserted", "binding_digest": digest, "properties": props,
           "binds_pair": False, "applies": applies, "proves": proves}
    if len(keys) == 2:  # until the P-256 key is known, no pair is named
        out["keys"] = keys
    return out


def evaluate(case: dict, rules: Rules = SPEC) -> dict:
    trusted = set(case["pins"]["trust_policy"]["foreign_keys"])
    halves = [parse(h["octets_text"]) for h in case["inputs"]["halves"]]
    sigs = ["PASS" if h["producer"] in trusted
            and ed25519_ok(h["producer"], h["sig"], jcs(without(h, "sig"))) else "FAIL" for h in halves]
    pair = sorted(h["producer"] for h in halves)
    times = [h["issued_at"] for h in halves]

    if case["inputs"]["binding"]["media_type"] == "application/jwt":
        status, reason = ("FAIL", "same key") if pair[0] == pair[1] else ("NOT_CHECKED", None)
        shown, becomes = SHOWN[status]
        return {"halves": {"signatures": sigs, "agree": halves[0]["claim"] == halves[1]["claim"]},
                "binding": jwt_binding(case, times, rules),
                "issuer_independence": {"status": status, "shown_as": shown, "reason": reason,
                                        "satisfied_becomes": {"r-corroborated": becomes}}}
    r = parse(case["inputs"]["binding"]["octets_text"])
    props = binding_properties(r, case, times, rules)
    keys = r.get("keys") if isinstance(r.get("keys"), list) else []
    if not rules.binds_pair:
        binds = True
    elif rules.binds_by_both_keys:
        binds = sorted(keys) == pair
    else:  # the defect: the halves' keys are "bound" when the record names both or neither of them
        binds = (pair[0] in keys) == (pair[1] in keys)
    blocking = {"FAIL"} if rules.not_checked_revocation_applies else {"FAIL", "NOT_CHECKED"}
    applies = (binds and all(props.get(p) == "PASS" for p in ("controller_binding_form",
                                                               "controller_binding_signatures",
                                                               "controller_binding_window"))
               and props.get("controller_binding_revocation") not in blocking
               and not (rules.credential_decides and props.get("controller_binding_credential") == "FAIL"))
    proves = []
    if props.get("controller_binding_form") == "PASS" and props.get("controller_binding_signatures") == "PASS":
        proves = [PROVES, STATES[r["claim"]]] + ([CREDENTIALED] if props.get("controller_binding_credential")
                                                  == "PASS" else [])
    digest = digest_of(r)
    binding_out = {"claim": r.get("claim"), "binding_digest": digest, "properties": props,
                   "binds_pair": binds, "applies": applies, "proves": proves}
    if "revocation_list" in case["inputs"] and props["controller_binding_form"] == "PASS":
        binding_out["revocation_list"] = list_report(r, case, times, rules)
    if pair[0] == pair[1]:
        status, reason = "FAIL", "same key"
    elif applies:
        status, reason = rules.binding_gives, f"controller binding {r['claim']} {digest}"
    else:
        status, reason = "NOT_CHECKED", None
    shown, becomes = SHOWN[status]
    return {"halves": {"signatures": sigs, "agree": halves[0]["claim"] == halves[1]["claim"]},
            "binding": binding_out,
            "issuer_independence": {"status": status, "shown_as": shown, "reason": reason,
                                    "satisfied_becomes": {"r-corroborated": becomes}}}


def comparable(expected: dict) -> dict:
    e = copy.deepcopy(expected)
    e.pop("fails")
    return e


# ---------------------------------------------------------------------------
# The vectors
# ---------------------------------------------------------------------------


def test_corpus_shape_and_pins():
    assert DATA["count"] == len(CASES) == 105
    assert sha(DATA["contract"]["document_jcs"].encode()) == DATA["contract"]["contract_digest"]
    for case in CASES:
        assert case["pins"]["contract_digest"] == DATA["contract"]["contract_digest"]
        assert case["pins"]["verification_policy"]["online"] is False
        assert case["source"].startswith("derived: ")
        jwt = case["inputs"]["binding"]["media_type"] == "application/jwt"
        assert jwt == bool(JWT.fullmatch(case["inputs"]["binding"]["octets_text"])) or case["id"] == "jwt-padded"
        # jwt-key-extra-members' and jwt-key-lone-surrogate's JWKs have no JCS form.
        jwks = [] if case["id"] in ("jwt-key-extra-members", "jwt-key-lone-surrogate") else case["inputs"].get("jwks", [])
        objects = [*case["inputs"]["halves"], *case["inputs"].get("revocations", []), *jwks]
        for o in objects + ([] if jwt else [case["inputs"]["binding"]]):
            text = o["octets_text"]
            if case["id"] == "nostr-created-at-negative-zero" and o is case["inputs"]["binding"]:
                # The one token the case is about: -0, which JCS writes 0.
                assert text.count('"created_at":-0,') == 1
                text = text.replace('"created_at":-0,', '"created_at":0,')
            assert text.encode() == jcs(parse(text)), case["id"]


def test_test_keys_derive_from_their_labels():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    for k in DATA["test_keys"]["keys"].values():
        secret = hashlib.sha256(k["seed_label"].encode()).digest()
        if k.get("key_type") == "bip340":
            assert _mul(_G, int.from_bytes(secret, "big"))[0].to_bytes(32, "big").hex() == k["public"]
            continue
        if k.get("key_type") == "p256":
            scalar = int.from_bytes(secret, "big") % (P256_N - 1) + 1
            public = ec.derive_private_key(scalar, ec.SECP256R1()).public_key()
            assert public.public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex() == k["public"]
            continue
        priv = Ed25519PrivateKey.from_private_bytes(secret)
        assert priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex() == k["public"]


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_case(case):
    assert evaluate(case) == comparable(case["expected"])


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_named_property_fails(case):
    props = evaluate(case)["binding"]["properties"]
    assert {p for p, s in props.items() if s == "FAIL"} == set(case["expected"]["fails"])


def test_required_cases_are_present():
    """The five the brief names, plus one valid binding per claim type."""
    ids = {c["id"] for c in CASES}
    assert {"valid-same-controller", "expired", "revoked", "one-key-signed", "same-key-halves"} <= ids
    claims = {c["expected"]["binding"]["claim"] for c in CASES if c["expected"]["binding"]["applies"]}
    assert claims == set(CLAIMS)


def test_a_binding_never_gives_pass():
    for case in CASES:
        assert case["expected"]["issuer_independence"]["status"] in {"FAIL", "NOT_CHECKED"}
        if case["expected"]["binding"]["applies"]:
            assert case["expected"]["issuer_independence"]["shown_as"] == "redundant, not corroborating"


def test_both_keys_sign_the_same_bytes():
    """CB §4: wherever signatures are expected to pass, both entries name the keys in order and
    verify over the one signing input."""
    for case in CASES:
        if case["inputs"]["binding"]["media_type"] == "application/jwt":
            continue  # CB §3.4: each key signs its own octets
        r = json.loads(case["inputs"]["binding"]["octets_text"])
        if case["expected"]["binding"]["properties"].get("controller_binding_signatures") != "PASS":
            continue
        data = jcs(without(r, "sigs"))
        type_of = dict(zip(r["keys"], key_types(r, SPEC)))
        assert [s["key_id"] for s in r["sigs"]] == r["keys"]
        assert all(sig_ok(s["key_id"], type_of[s["key_id"]], s["sig"], "controller-binding/0", data, SPEC)
                   for s in r["sigs"])


def test_one_key_signed_carries_a_valid_signature_by_one_bound_key():
    """The negative fails for the missing second signature, not for a broken first one."""
    case = next(c for c in CASES if c["id"] == "one-key-signed")
    r = json.loads(case["inputs"]["binding"]["octets_text"])
    assert len(r["sigs"]) == 1 and r["sigs"][0]["key_id"] in r["keys"]
    assert ed25519_ok(r["sigs"][0]["key_id"], r["sigs"][0]["sig"], jcs(without(r, "sigs")))


def test_spec_lists_every_case():
    section = SPEC_TEXT.split("## 10. Vectors", 1)[1].split("\n## ", 1)[0]
    assert set(re.findall(r"^\| `([a-z0-9-]+)` \|", section, re.M)) == {c["id"] for c in CASES}


def test_ip_points_to_this_document():
    section = IP_TEXT.split("#### 6.7.4", 1)[1].split("#### 6.7.5", 1)[0]
    assert "[CB §6.2]" in section and "never into `PASS`" in section


# ---------------------------------------------------------------------------
# Negative checks: each defective evaluator must disagree with some case
# ---------------------------------------------------------------------------

DEFECTS = {
    "a key may be bound to itself": replace(SPEC, distinct_keys=False),
    "any delegator": replace(SPEC, delegator_bound=False),
    "an undefined method is verified as dual_signature": replace(SPEC, method_implemented=False),
    "one signature is enough": replace(SPEC, both_sign=False),
    "window not checked": replace(SPEC, window=False),
    "revocation not checked": replace(SPEC, revocation=False),
    "any key may revoke": replace(SPEC, revocation_by_bound_key=False),
    "revocation reaches back": replace(SPEC, revocation_from_revoked_at=False),
    "credential not checked": replace(SPEC, credential=False),
    "a failed credential discards the signatures": replace(SPEC, credential_decides=True),
    "binding applies to any pair": replace(SPEC, binds_pair=False),
    "a pair is bound when the record names both or neither": replace(SPEC, binds_by_both_keys=False),
    "NOT_CHECKED revocation blocks a binding": replace(SPEC, not_checked_revocation_applies=False),
    "a binding gives PASS": replace(SPEC, binding_gives="PASS"),
    "a binding is ignored": replace(SPEC, binding_gives="NOT_CHECKED"),
    "key_types ignored: every key is ed25519": replace(SPEC, key_types_read=False),
    "a Nostr event of any kind signs": replace(SPEC, event_kind=False),
    "any nonce with a bip340 key": replace(SPEC, bip340_nonce=False),
    "any created_at": replace(SPEC, created_at_form=False),
    "any nonce with a p256 key": replace(SPEC, p256_nonce=False),
    "a p256 key in any SEC 1 encoding or case": replace(SPEC, p256_key_form=False),
    "a high-S p256 signature verifies": replace(SPEC, p256_low_s=False),
    "no declaration needed: PASS when nothing received applies": replace(SPEC, list_declared=False),
    "a list counts whatever T": replace(SPEC, list_covers_t=False),
    "no freshness bound": replace(SPEC, list_max_age=False),
    "a list may be dated after E": replace(SPEC, list_not_future=False),
    "a list counts for any binding": replace(SPEC, list_names_binding=False),
    "the list digest is not checked": replace(SPEC, list_digest=False),
    "a declared list's statements are not read": replace(SPEC, list_entries_read=False),
    "an unreadable list gives FAIL": replace(SPEC, list_unreadable_fails=True),
    "max_age as nanoseconds in 64 bits": replace(SPEC, list_max_age_overflows=True),
    "a malformed declaration drops the list's entries": replace(SPEC, list_form_drops_entries=True),
    "a JWT binding's ES256 signature must be low-S": replace(SPEC, jwt_high_s=False),
    "pop signs the whole payload but pop": replace(SPEC, jwt_pop_five=False),
    "the first delivered JWK is the JWT's key": replace(SPEC, jwt_key_by_kid=False),
    "cnf is not compared with sub": replace(SPEC, jwt_cnf_is_sub=False),
    "a JWT binding's digest is its JWS signing input": replace(SPEC, jwt_digest_pop_members=False),
}


@pytest.mark.parametrize("name", list(DEFECTS))
def test_every_defective_evaluator_is_caught(name):
    rules = DEFECTS[name]
    assert any(evaluate(c, rules) != comparable(c["expected"]) for c in CASES), name


def test_a_binding_naming_neither_half_is_the_case_that_catches_membership_agreement():
    """no-half-key-bound is the case a port deciding binds_pair by whether the record names both halves' keys
    alike fails on (agent-action-capsule#468): other-keys names one of them, so it does not tell.
    The p256 cases over two keys neither half is under (valid-p256-nostr, valid-p256-pair and the
    revocation of the latter) fail it too."""
    rules = DEFECTS["a pair is bound when the record names both or neither"]
    caught = [c["id"] for c in CASES if evaluate(c, rules) != comparable(c["expected"])]
    assert caught == ["no-half-key-bound", "valid-p256-nostr", "valid-p256-pair", "p256-revoked-second-key"]


def test_revocation_is_pass_only_under_a_declaration_that_counts():
    """CB §6.1: with no declared list, revocation is never PASS (CB-1); with one, PASS needs it to
    count, and FAIL comes only from a statement that applies (§9.4)."""
    for case in CASES:
        status = case["expected"]["binding"]["properties"].get("controller_binding_revocation")
        listed = case["expected"]["binding"].get("revocation_list")
        if listed is None:
            assert status != "PASS", case["id"]
        elif status == "PASS":
            assert listed["counts"], case["id"]
        elif not listed["counts"]:
            assert status == "NOT_CHECKED" or list_entries(case), case["id"]  # FAIL only by an entry


def test_no_time_no_declaration_counts():
    """CB §5.1: with no T asked about, a declaration does not count."""
    case = next(c for c in CASES if c["id"] == "complete-list")
    r = parse(case["inputs"]["binding"]["octets_text"])
    assert declaration_counts(r, case, [], SPEC) is False
    assert declaration_counts(r, case, [h for h in (parse(o["octets_text"])["issued_at"]
                                                    for o in case["inputs"]["halves"])], SPEC) is True


def test_is_time_needs_a_calendar_date():
    assert is_time("2026-02-28T00:00:00Z") and not is_time("2026-02-30T00:00:00Z")


def test_a_declared_list_never_changes_whether_a_binding_applies_unless_a_statement_does():
    """CB §9.4: PASS and NOT_CHECKED both leave the binding applying."""
    for case in CASES:
        b = case["expected"]["binding"]
        if "revocation_list" in b and b["properties"]["controller_binding_revocation"] != "FAIL":
            assert b["applies"], case["id"]


def test_ignoring_the_binding_is_the_unbound_keys_rule():
    """A verifier that ignores bindings gives NOT_CHECKED for every pair of distinct keys: the
    coverage-declaration corpus's unbound-keys case. The binding is what makes it FAIL."""
    rules = DEFECTS["a binding is ignored"]
    for case in CASES:
        got = evaluate(case, rules)["issuer_independence"]["status"]
        want = case["expected"]["issuer_independence"]["status"]
        if case["expected"]["binding"]["applies"]:
            assert (got, want) == ("NOT_CHECKED", "FAIL"), case["id"]


# ---------------------------------------------------------------------------
# Reproducibility and registration
# ---------------------------------------------------------------------------


def _generate(out: Path) -> None:
    for name in HAND_WRITTEN:
        shutil.copyfile(VECTORS / name, out / name)
    subprocess.run([sys.executable, str(GENERATOR), "--out", str(out)], check=True)


def _files(d: Path) -> list[str]:
    return sorted(p.relative_to(d).as_posix() for p in d.rglob("*") if p.is_file() and "__pycache__" not in p.parts)


def test_generator_is_deterministic_and_reproduces_every_file(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    _generate(a)
    _generate(b)
    committed = _files(VECTORS)
    assert committed == _files(a) == _files(b)
    for name in committed:
        assert (a / name).read_bytes() == (b / name).read_bytes() == (VECTORS / name).read_bytes(), name


def test_sha256sums_and_registration():
    listed = dict(reversed(line.split("  ", 1)) for line in (VECTORS / "SHA256SUMS").read_text().splitlines())
    assert set(listed) == set(_files(VECTORS)) - {"SHA256SUMS"}
    for name, digest in listed.items():
        assert sha((VECTORS / name).read_bytes()) == digest, name
    top = dict(reversed(line.split("  ", 1)) for line in (ROOT / "vectors" / "SHA256SUMS").read_text().splitlines())
    for name in set(_files(VECTORS)) - {"SHA256SUMS"}:
        assert top[f"controller-binding-v0/{name}"] == sha((VECTORS / name).read_bytes()), name
    corpora = json.loads((ROOT / "vectors" / "manifest.json").read_text())["corpora"]
    assert corpora["controller_binding_v0"] == "controller-binding-v0/manifest.json"
    assert "generate_controller_binding_v0_vectors.py" in (
        ROOT / "python" / "scripts" / "generate_all_vectors.py").read_text()


def test_does_not_import_the_generator():
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    modules = [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
    modules += [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
    assert not [m for m in modules if m.startswith("generate_")]


def test_evaluator_names_every_binding_property():
    assert set(DATA["binding_properties"]) == {p for c in CASES for p in c["expected"]["binding"]["properties"]}



def test_revocation_names_the_signing_input_not_the_signed_record():
    """CB §4: the digest leaves out ``sigs``, so a second signature by either key cannot dodge a
    revocation that names the binding."""
    case = next(c for c in CASES if c["id"] == "revoked")
    r = parse(case["inputs"]["binding"]["octets_text"])
    named = parse(case["inputs"]["revocations"][0]["octets_text"])["binding"]
    assert named == digest_of(r) != sha(jcs(r))
    resigned = dict(r, sigs=[dict(s, sig="00" * 64) for s in r["sigs"]])
    assert digest_of(resigned) == named


def test_parse_rejects_duplicate_member_names():
    with pytest.raises(ValueError):
        parse('{"a":1,"a":2}')


# BIP-340's own test vectors (bitcoin/bips, bip-0340/test-vectors.csv), rows 0, 1, 5, 6 and 9: the
# BIP-340 check above against the BIP's answers, two valid and three invalid.
BIP340_ROWS = [
    ("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
     True),
    ("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
     "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
     "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
     True),
    ("EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34",
     "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
     "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
     False),
    ("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
     "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
     "FFF97BD5755EEEA420453A14355235D382F6472F8568A18B2F057A14602975563CC27944640AC607CD107AE10923D9EF7A73C643E166BE5EBEAFA34B1AC553E2",
     False),
    ("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
     "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
     "0000000000000000000000000000000000000000000000000000000000000000123DDA8328AF9C23A94C1FEECFD123BA4FB73476F0D594DCB65C6425BD186051",
     False),
]


@pytest.mark.parametrize("row", range(len(BIP340_ROWS)))
def test_the_bip340_check_agrees_with_the_bips_vectors(row):
    key, msg, sig, valid = BIP340_ROWS[row]
    assert bip340_ok(bytes.fromhex(key), bytes.fromhex(msg), bytes.fromhex(sig)) is valid


# CB §4.1: x(R) can lie in [n, p), so a verifier compares x(R) mod n with r. The key was solved
# from the signature (Q = u2^-1 (R - u1 G), R the point with the least x >= n), so nobody holds its
# private key. The same triple is in each implementation's p256 unit tests.
X_R_WRAPS = {
    "key": "023779ece93630d3ecb41ca8f3f81dafb23ceb56e8e48fe1b28f013da5184eb640",
    "message": b"controller-binding-v0: x(R) >= n known-answer test",
    "sig": "00" * 31 + "03" + "00" * 31 + "01",
}


def test_p256_x_of_r_wraps_past_n():
    k = X_R_WRAPS
    assert p256_ok(k["key"], k["sig"], k["message"], SPEC)
    from agent_action_capsule.controller_binding import verify_p256

    assert verify_p256(bytes.fromhex(k["key"]), k["message"], bytes.fromhex(k["sig"]))
    assert not verify_p256(bytes.fromhex(k["key"]), k["message"] + b".", bytes.fromhex(k["sig"]))
