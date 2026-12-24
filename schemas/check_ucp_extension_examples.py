#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""
check_ucp_extension_examples.py

Checks the end-to-end example of docs/interop/ucp-extension.md (section 12),
version 2026-12-16: schemas/ucp-extension-v1.json, schemas/examples/ucp-extension/
and vectors/ucp-extension/, against UCP release v2026-08-25 at commit 87dd4b1f,
vendored in schemas/vendor/ucp/, and ACP 2026-04-17 at commit 7fdd78df,
vendored in schemas/vendor/acp/. The published 2026-12-06 schema,
schemas/ucp-extension-v0.json, must stay byte for byte unchanged.

Checks, numbered as the note's section 12 numbers them:

  1. the extension schema follows UCP's extension schema pattern;
  2. both profiles validate as UCP business and platform profiles, the
     business config validates against the extension schema, every
     advertised schema URL (capabilities, services, payment handlers) passes
     UCP's authority derivation (run here on the advertised URL, tested
     against UCP's own accept and reject table and malformed URLs; a URL a
     WHATWG parser could read differently fails closed), and the
     record keys are Ed25519 keys in the business keys[];
  3. UCP's intersection algorithm (highest shared version, then pruning) on
     the two profiles, with one-parent and no-parent variants, and
     per-message capability and version selection;
  4. each message validates for its direction and operation against the
     schema composed for that operation, with ucp-schema 1.4.1;
  5. AP2: merchant_authorization and the synthetic mandate (alg ES256), the
     session match, the extension member unchanged from consent to
     completion, and the payment handler: offered before consent, declared by
     both profiles, and offering the submitted instrument's type;
  6. webhooks: required headers, Content-Digest, strictly parsed
     Signature-Input and Signature, covered components, the RFC 9421
     signature under the key of the profile UCP-Agent names, the order and
     checkout ids, and the webhook_url;
  7. the order member: deal id and deal reference, one record per entry, the
     delivery in both snapshots and the completed return in the second, and
     each record's commitment to its entry as the same snapshot shows it;
  8. capsules (recomputed capsule_id, Class 1 verify, producer signature,
     record key), each capsule's role in the note's section 6 table by one
     record function with no protocol branch (the record's own names choose
     the 2026-12-16 or 2026-12-06 rules), the deal's one protocol reference
     and its optional approval proof, the deal capsule resolved through the
     order's reference, citations matched as whole references, the terms
     chain, the ARD entry and its commitment, and the buyer card;
  9. every check fails on a mutation made for it, with the expected
     diagnostic (MUTANTS below), and passes on valid variants (POSITIVES);
 10. proof files: the record-proofs/1 form and nothing else, each witness
     stamp (public checkpoint and Receipt restrictions, inclusion of the
     record's capsule_id, each Receipt by interop-profile-v3 section 6.2.2
     under the witness policy, the witnessed time only from a Receipt's iat)
     and each countersignature, with the results section 13 defines;
 11. the merchant's History card and a live Evidence Request answer, tied to
     the merchant by a record key (section 14);
 12. the ACP purchase: ACP's published schema rejects the member and nothing
     else, and admits it once its location is admitted; the same purchase,
     the ACP join and the same record function; and a deal begun under
     2026-12-06 read under the 2026-12-16 profile.

It also checks vectors/ucp-extension/SHA256SUMS,
schemas/vendor/ucp/SHA256SUMS and schemas/vendor/acp/SHA256SUMS against the
files present, and reruns the
generator into a temporary directory to confirm the committed files are its
exact output.

Checks 2 (profile validation) and 4 need the ucp-schema binary (UCP_SCHEMA, or
ucp-schema on PATH). When it is absent they are reported as skipped, unless
UCP_SCHEMA_REQUIRED=1 (set in CI), which makes its absence a failure.

Usage:
    python3 schemas/check_ucp_extension_examples.py
Exit 0: every check passed. Exit 1: a finding was printed. Exit 2: a harness
error.
"""
from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "schemas"))

try:
    import generate_ucp_extension_examples as gen
    import jsonschema
    from agent_action_capsule import cosekey
    from agent_action_capsule._ed25519_strict import verify_strict
    from agent_action_capsule.canonical import compute_capsule_id, jcs, json_digest
    from agent_action_capsule.interop_profile import cll
    from agent_action_capsule.interop_profile._cbor import decode as cbor_decode
    from agent_action_capsule.interop_profile._common import envelope_signing_input, is_profile_time
    from agent_action_capsule.producer_envelope import verify_record_signature
    from agent_action_capsule.verify import verify
    from agent_action_capsule.witness import check_anchor_receipt
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key
except ImportError as exc:  # pragma: no cover - harness error
    print(f"HARNESS ERROR: missing dependency: {exc}", file=sys.stderr)
    sys.exit(2)

EXAMPLES = ROOT / "schemas" / "examples" / "ucp-extension"
VECTORS = ROOT / "vectors" / "ucp-extension"
SCHEMA = ROOT / "schemas" / "ucp-extension-v1.json"
# The 2026-12-06 schema stays published unchanged (note, section 16).
SCHEMA_V0 = ROOT / "schemas" / "ucp-extension-v0.json"
SCHEMA_V0_SHA256 = "d6762ca92eed702b01edfb077df0524f20086d7c8d3f88c605f1d067db06b7f8"
ACP_VENDOR = ROOT / "schemas" / "vendor" / "acp"
VENDOR = ROOT / "schemas" / "vendor" / "ucp"
EXT, CHECKOUT, ORDER, AP2 = gen.EXT, gen.CHECKOUT, gen.ORDER, gen.AP2
UCP_REMOTE = gen.UCP_BASE
WIRE_VERSION = "draft-mih-scitt-agent-action-capsule-05"  # draft-06: producers emit -05
REQUIRED_WEBHOOK_COMPONENTS = ("@method", "@authority", "@path", "ucp-agent", "content-digest", "content-type")
CARRIER_DESCRIPTION = "Answers evidence requests about its own records; verify the commitment, not this entry"
WEBHOOKS = ("05-webhook-delivered.json", "06-webhook-returned.json")
CHECKOUTS = ("02-checkout-presented-response.json", "04-complete-checkout-response.json")

World = dict[str, Any]


# ---------------------------------------------------------------------------
# Loading and helpers
# ---------------------------------------------------------------------------


def load_world() -> World:
    examples = {p.relative_to(EXAMPLES).as_posix(): json.loads(p.read_text()) for p in sorted(EXAMPLES.rglob("*.json"))}
    vectors = {p.relative_to(VECTORS).as_posix(): p.read_bytes() for p in sorted(VECTORS.rglob("*")) if p.is_file()}
    return {"schema": json.loads(SCHEMA.read_text()), "ex": examples, "vec": vectors}


def vec_json(world: World, name: str) -> Any:
    return json.loads(world["vec"][name])


def served(world: World, uri: str) -> bytes | None:
    name = vec_json(world, "manifest.json")["served"].get(uri)
    return None if name is None else world["vec"].get(name)


def served_json(world: World, uri: str) -> Any:
    data = served(world, uri)
    return None if data is None else json.loads(data)


def body(world: World, name: str) -> dict:
    return json.loads(world["ex"][name]["body"])


def b64u_decode(text: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def es256_ok(jwk: dict, message: bytes, signature: bytes) -> bool:
    if len(signature) != 64 or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        return False
    numbers = ec.EllipticCurvePublicNumbers(int.from_bytes(b64u_decode(jwk["x"]), "big"),
                                            int.from_bytes(b64u_decode(jwk["y"]), "big"), ec.SECP256R1())
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    try:
        numbers.public_key().verify(der, message, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True


def key_by_kid(keys: list[dict], kid: str) -> dict | None:
    return next((k for k in keys if k.get("kid") == kid), None)


# ML-DSA record keys (note section 3): the JWK `alg` names, with the length of `pub` each fixes.
MLDSA_RECORD_KEYS = {"ML-DSA-65": (cosekey.ALG_MLDSA65, 1952), "ML-DSA-87": (cosekey.ALG_MLDSA87, 2592)}


def ed25519_record_key(key: dict) -> bool:
    return key.get("kty") == "OKP" and key.get("crv") == "Ed25519"


def mldsa_record_key(key: dict) -> cosekey.Key | None:
    """The COSE Key of an ML-DSA record key of the form of note section 3, or None: `kty` AKP,
    `alg` ML-DSA-65 or ML-DSA-87, `pub` base64url of the matching length, no `priv`, and a `use`
    and `key_ops`, when present, that allow verifying (`use` "sig", `key_ops` an array with
    "verify"). Anything else is passed over, never an error (section 6)."""
    alg = key.get("alg")
    spec = MLDSA_RECORD_KEYS.get(alg) if key.get("kty") == "AKP" and isinstance(alg, str) else None
    ops = key.get("key_ops", ["verify"])
    if spec is None or "priv" in key or key.get("use", "sig") != "sig" \
            or not (isinstance(ops, list) and "verify" in ops):
        return None
    try:
        pub = b64u_decode(key["pub"])
    except (KeyError, TypeError, ValueError):
        return None
    return cosekey.Key(cosekey.KTY_AKP, spec[0], 0, pub) if len(pub) == spec[1] else None


def mldsa_record_key_form(key: dict) -> bool:
    """Whether a `keys[]` entry is an AKP entry for an ML-DSA algorithm, a candidate or not."""
    return key.get("kty") == "AKP" and key.get("alg") in MLDSA_RECORD_KEYS


def record_kid_findings(keys: list[dict], record_kids: list[str]) -> list[str]:
    """What check 2 asks of `record_kids`: each names an entry of `keys[]` that is an Ed25519 key
    or an AKP ML-DSA entry. An AKP entry that is not a candidate (its `use` or `key_ops` do not
    allow verifying, say) is passed over by readers, so it does not make the profile invalid."""
    out = []
    for kid in record_kids:
        key = key_by_kid(keys, kid)
        if not key or not (ed25519_record_key(key) or mldsa_record_key_form(key)):
            out.append(f"record_kids names {kid}, not an Ed25519 or ML-DSA record key in the business keys[]")
    return out


def record_key_candidates(keys: list[dict], record_kids: list[str]) -> tuple[set[str], list[cosekey.Key]]:
    """The record keys `record_kids` names in `keys[]`: the hex of each Ed25519 key's raw bytes, and
    the ML-DSA keys as the candidates AAC's check is given (note section 6, matching a record)."""
    ed25519, mldsa = set(), []
    for kid in record_kids:
        key = key_by_kid(keys, kid)
        if key and ed25519_record_key(key):
            ed25519.add(b64u_decode(key["x"]).hex())
        elif key and (candidate := mldsa_record_key(key)):
            mldsa.append(candidate)
    return ed25519, mldsa


def record_attribution_finding(cap: dict, keys: list[dict], record_kids: list[str]) -> str | None:
    """Why a record is not attributed to a record key of the profile, or None when it is: AAC's
    producer-signature verdict is `authored` with the ML-DSA record keys as candidates, and its
    `key_id` names a listed Ed25519 key or a listed ML-DSA key."""
    ed25519, mldsa = record_key_candidates(keys, record_kids)
    verdict, messages = verify_record_signature(cap, mldsa)
    if verdict != "authored":
        return f"producer signature does not verify ({verdict}{': ' + messages[0] if messages else ''})"
    key_id = cap.get("key_id")
    try:
        key_id_bytes = bytes.fromhex(key_id)
    except (TypeError, ValueError):
        key_id_bytes = b""
    # AAC reads key_id's hex either case and has already checked it against the signing key's
    # thumbprint, under the hash its length selects; here it must also be a listed key's.
    named_mldsa = any(key_id_bytes == cosekey.thumbprint(k, h) for k in mldsa for h in ("sha256", "sha384"))
    if key_id not in ed25519 and not named_mldsa:
        return "capsule is not signed by a record key the business profile names"
    return None


def jws_es256_findings(label: str, header_b64: str, message: bytes, sig_b64: str, keys: list[dict]) -> list[str]:
    try:
        header = json.loads(b64u_decode(header_b64))
        signature = b64u_decode(sig_b64)
    except ValueError:
        return [f"{label}: header or signature is not base64url JSON"]
    if header.get("alg") != "ES256":
        return [f"{label}: protected header alg is {header.get('alg')!r}, not ES256"]
    key = key_by_kid(keys, header.get("kid", ""))
    if not key or not es256_ok(key, message, signature):
        return [f"{label}: signature does not verify under the key its kid names"]
    return []


# ---------------------------------------------------------------------------
# UCP rules reimplemented for the check
# ---------------------------------------------------------------------------


LDH_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")


def https_origin(url: str) -> tuple[str, int] | None:
    """(host, port) of an https URL whose authority is a plain DNS name and optional port, else None.
    Used for authority derivation and to require a well-formed https URI, never to compare origins.

    Anything a WHATWG URL parser could read differently fails closed instead of being reinterpreted:
    a backslash, userinfo, percent-encoding, a non-ASCII (U-label) host, and a host WHATWG parses as
    IPv4 (its last label a number, such as 127.1 or 0x7f.1) or IPv6. The default port is normalized.
    """
    if not url.isascii() or any(c in url for c in "\\ \t\r\n") or not url.startswith("https://"):
        return None
    try:
        parts = urlsplit(url)
        port = parts.port or 443
    except ValueError:
        return None
    host = (parts.hostname or "").rstrip(".")
    if any(c in parts.netloc for c in "@%[]"):
        return None
    labels = host.lower().split(".")
    if len(labels) < 2 or not all(LDH_LABEL.fullmatch(x) for x in labels) or not labels[-1][0].isalpha():
        return None
    return ".".join(labels), port


def authority_ok(name: str, url: str) -> bool:
    """UCP overview, Authority Binding, Derivation algorithm (lines 99-173 at the pin)."""
    parsed = https_origin(url)
    if parsed is None:
        return False
    labels = parsed[0].split(".")
    prefix = ".".join(reversed(labels))
    return name == prefix or name.startswith(prefix + ".")


# UCP's own table (overview lines 140-150), then malformed URLs the algorithm's steps 1-3 reject.
AUTHORITY_CASES = (
    ("dev.ucp.shopping.checkout", "https://ucp.dev/s.json", True),
    ("dev.ucp.shopping.checkout", "https://shopping.ucp.dev/s.json", True),
    ("com.example.payments.installments", "https://example.com/s.json", True),
    ("com.example.pay", "https://pay.example.com/s.json", True),
    ("com.example.pay", "https://example.com/s.json", True),
    ("com.example.pay", "https://evil.example/s.json", False),
    ("dev.ucp.shopping.checkout", "https://evil.example/s.json", False),
    ("com.examplecorp.pay", "https://example.com/s.json", False),
    ("com.example.pay", "https://cdn.example.com/s.json", False),
    ("dev.ucp.shopping.checkout", "https://ucp.dev@evil.example/s.json", False),
    ("dev.ucp.shopping.checkout", "https://ucp.dev:bogus/s.json", False),
    ("dev.ucp.shopping.checkout", "http://ucp.dev/s.json", False),
    ("com.example.pay", "https://203.0.113.10/s.json", False),
    ("com.example.pay", "https://localhost/s.json", False),
    ("dev.ucp.shopping.checkout", "https://UCP.dev./s.json", True),
    ("de.fass.pay", "https://faß.de/s.json", False),
    ("de.xn--fa-hia.pay", "https://faß.de/s.json", False),
    ("de.xn--fa-hia.pay", "https://xn--fa-hia.de/s.json", True),
    ("de.fass.pay", "https://xn--fa-hia.de/s.json", False),
    ("1.127.pay", "https://127.1/s.json", False),
    ("1.0x7f.pay", "https://0x7f.1/s.json", False),
    ("com.example.pay", "https://evil.example\\@example.com/s.json", False),
    ("com.example.pay", "https://exa%6Dple.com/s.json", False),
    ("com.example.pay", "https://example.com:443/s.json", True),
)


def parents(entry: dict) -> list[str]:
    extends = entry.get("extends")
    if extends is None:
        return []
    return [extends] if isinstance(extends, str) else list(extends)


def intersect(business: dict, platform: dict) -> dict[str, dict]:
    """UCP overview, Intersection Algorithm (lines 1030-1060): for each name both declare, the highest
    shared version; then prune extensions with no parent left, repeated until stable."""
    b, p = business["ucp"]["capabilities"], platform["ucp"]["capabilities"]
    shared: dict[str, dict] = {}
    for name, entries in b.items():
        common = sorted({e["version"] for e in entries} & {e["version"] for e in p.get(name, [])})
        if common:
            shared[name] = next(e for e in entries if e["version"] == common[-1])
    while True:
        pruned = {n: e for n, e in shared.items() if not parents(e) or any(x in shared for x in parents(e))}
        if pruned == shared:
            return shared
        shared = pruned


# ---------------------------------------------------------------------------
# ucp-schema
# ---------------------------------------------------------------------------


def ucp_schema_binary() -> str | None:
    return os.environ.get("UCP_SCHEMA") or shutil.which("ucp-schema")


class Validator:
    """Runs ucp-schema offline against a tree mirroring both schema hosts."""

    def __init__(self, binary: str, schema: dict) -> None:
        self.binary = binary
        self.dir = Path(tempfile.mkdtemp(prefix="ucpx-"))
        tree = self.dir / "tree"
        shutil.copytree(VENDOR / "schemas", tree / "schemas")
        # A URL that does not start with the remote base maps to its path under the local base.
        ext_path = tree / urlsplit(gen.EXT_SCHEMA).path.lstrip("/")
        ext_path.parent.mkdir(parents=True, exist_ok=True)
        ext_path.write_text(json.dumps(schema))
        self.tree = tree

    def run(self, payload: Any, *args: str, profile: dict | None = None) -> tuple[int, str]:
        payload_path = self.dir / "payload.json"
        payload_path.write_text(json.dumps(payload))
        cmd = [self.binary, "validate", *args, "--schema-local-base", str(self.tree),
               "--schema-remote-base", UCP_REMOTE]
        if profile is not None:
            (self.tree / "op-profile.json").write_text(json.dumps(profile))
            cmd += ["--profile", "op-profile.json"]
        proc = subprocess.run([*cmd, str(payload_path)], capture_output=True, text=True, cwd=self.dir)
        return proc.returncode, (proc.stdout + proc.stderr).strip()

    def close(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Checks: each returns a list of findings
# ---------------------------------------------------------------------------


def check_1_schema(world: World, _v: Validator | None) -> list[str]:
    s, out = world["schema"], []
    if hashlib.sha256(SCHEMA_V0.read_bytes()).hexdigest() != SCHEMA_V0_SHA256:
        out.append("the published 2026-12-06 schema (ucp-extension-v0.json) changed")
    if s.get("$id") != gen.EXT_SCHEMA or s.get("name") != EXT or s.get("version") != gen.EXT_VERSION:
        out.append("schema $id, name or version differs from the note")
    req = s.get("requires", {})
    if req.get("protocol", {}).get("min") != gen.UCP_VERSION:
        out.append("requires.protocol.min is not 2026-08-25")
    if "capabilities" in req:
        out.append("requires.capabilities present (the note, section 3, declares none)")
    for parent, base in ((CHECKOUT, "schemas/shopping/checkout.json"), (ORDER, "schemas/shopping/order.json")):
        d = s.get("$defs", {}).get(parent) or {}
        if f"{UCP_REMOTE}/{base}" not in [x.get("$ref") for x in d.get("allOf", [])]:
            out.append(f"$defs[{parent}] does not compose {base} with allOf")
        if not any(EXT in x.get("properties", {}) for x in d.get("allOf", [])):
            out.append(f"$defs[{parent}] adds no {EXT} member")
    return out


def advertised_schemas(profile: dict) -> list[tuple[str, str]]:
    ucp = profile["ucp"]
    out = []
    for group in ("capabilities", "services", "payment_handlers"):
        for name, entries in ucp.get(group, {}).items():
            out += [(name, e["schema"]) for e in entries if "schema" in e]
    return out


def check_2_profiles(world: World, v: Validator | None) -> list[str]:
    out = []
    for name, url, accepted in AUTHORITY_CASES:
        if authority_ok(name, url) != accepted:
            out.append(f"authority derivation disagrees with UCP on {name} at {url}")
    business, platform = world["ex"]["business-profile.json"], world["ex"]["platform-profile.json"]
    for label, profile in (("business", business), ("platform", platform)):
        for name, url in advertised_schemas(profile):
            if not authority_ok(name, url):
                out.append(f"{label} profile: {name} schema URL {url} fails authority binding")
        if v is not None:
            code, msg = v.run(profile, "--schema", str(v.tree / "schemas" / "profile.json"),
                              "--def", f"{label}_schema", "--op", "read")
            if code != 0:
                out.append(f"{label} profile is not a valid UCP {label} profile: {msg}")
    wrapper = dict(world["schema"], **{"$ref": "#/$defs/business_config"})
    config = business["ucp"]["capabilities"][EXT][0].get("config")
    errors = list(jsonschema.Draft202012Validator(wrapper).iter_errors(config))
    if errors:
        out.append(f"business config fails $defs/business_config: {errors[0].message}")
    if "config" in platform["ucp"]["capabilities"][EXT][0]:
        out.append("platform profile carries a config for the extension")
    out += record_kid_findings(business["keys"], (config or {}).get("record_kids", []))
    return out


def selected(message: dict) -> dict[str, tuple[int, str, list[str]]]:
    return {n: (len(e), e[0]["version"], parents(e[0])) for n, e in message["ucp"]["capabilities"].items()}


def check_3_negotiation(world: World, _v: Validator | None) -> list[str]:
    out = []
    business, platform = world["ex"]["business-profile.json"], world["ex"]["platform-profile.json"]
    for label, profile in (("business", business), ("platform", platform)):
        declared = [parents(e) for e in profile["ucp"]["capabilities"].get(EXT, [])]
        if not declared or any(sorted(d) != sorted([CHECKOUT, ORDER]) for d in declared):
            out.append(f"{label} profile: the extension does not declare both parents")
    negotiated = intersect(business, platform)
    if set(negotiated) != {CHECKOUT, ORDER, AP2, EXT}:
        out.append(f"intersection is {sorted(negotiated)}")
        return out
    for keep, expect in (({CHECKOUT, AP2, EXT}, True), ({ORDER, EXT}, True), ({EXT}, False)):
        p = copy.deepcopy(platform)
        p["ucp"]["capabilities"] = {n: e for n, e in p["ucp"]["capabilities"].items() if n in keep}
        if (EXT in intersect(business, p)) != expect:
            out.append(f"with only {sorted(keep - {EXT})} shared the extension is {'pruned' if expect else 'kept'}")

    def want(names: dict[str, list[str]]) -> dict[str, tuple[int, str, list[str]]]:
        return {n: (1, negotiated[n]["version"], ps) for n, ps in names.items()}

    for name in CHECKOUTS:
        got = selected(world["ex"][name])
        if got != want({CHECKOUT: [], AP2: [CHECKOUT], EXT: [CHECKOUT]}):
            out.append(f"{name} declares {got}")
    for name in WEBHOOKS:
        got = selected(body(world, name))
        if got != want({ORDER: [], EXT: [ORDER]}):
            out.append(f"{name} body declares {got}")
    return out


def op_local_profile(world: World) -> dict:
    """The platform profile restricted to the negotiated capabilities and versions of the checkout
    root (note, section 3)."""
    business, platform = world["ex"]["business-profile.json"], world["ex"]["platform-profile.json"]
    negotiated = intersect(business, platform)
    p = copy.deepcopy(platform)
    caps = {n: [e for e in entries if e["version"] == negotiated[n]["version"]]
            for n, entries in p["ucp"]["capabilities"].items() if n in negotiated and n != ORDER}
    for entries in caps.values():
        for e in entries:
            if "extends" in e:
                kept = [x for x in parents(e) if x in caps]
                e["extends"] = kept[0] if len(kept) == 1 else kept
    p["ucp"]["capabilities"] = caps
    return p


def check_4_composed(world: World, v: Validator | None) -> list[str]:
    if v is None:
        return []
    out, ex = [], world["ex"]
    profile = op_local_profile(world)
    runs = [
        ("01-create-checkout-request.json", ex["01-create-checkout-request.json"], ("--request", "--op", "create"), profile),
        ("03-complete-checkout-request.json", ex["03-complete-checkout-request.json"], ("--request", "--op", "complete"), profile),
        ("02-checkout-presented-response.json", ex["02-checkout-presented-response.json"], ("--response", "--op", "create"), None),
        ("04-complete-checkout-response.json", ex["04-complete-checkout-response.json"], ("--response", "--op", "complete"), None),
    ]
    runs += [(name, body(world, name), ("--response", "--op", "read"), None) for name in WEBHOOKS]
    for name, payload, args, prof in runs:
        code, msg = v.run(payload, *args, profile=prof)
        if code != 0:
            out.append(f"{name}: ucp-schema exit {code}: {msg}")
    return out


def check_5_ap2(world: World, _v: Validator | None) -> list[str]:
    out, ex = [], world["ex"]
    business, platform = ex["business-profile.json"], ex["platform-profile.json"]
    presented, completed = ex[CHECKOUTS[0]], ex[CHECKOUTS[1]]
    for name, signed in ((CHECKOUTS[0], presented), (CHECKOUTS[1], completed)):
        parts = signed.get("ap2", {}).get("merchant_authorization", "").split(".")
        if len(parts) != 3 or parts[1]:
            out.append(f"{name}: merchant_authorization is not a detached JWS")
            continue
        payload = {k: val for k, val in signed.items() if k != "ap2"}
        message = f"{parts[0]}.{gen.b64u(jcs(payload))}".encode("ascii")
        out += jws_es256_findings(f"{name} merchant_authorization", parts[0], message, parts[2], business["keys"])
    mandate = ex["03-complete-checkout-request.json"]["ap2"]["checkout_mandate"]
    parts = mandate.split(".")
    if len(parts) != 3:
        return out + ["checkout mandate is not a compact JWS"]
    out += jws_es256_findings("checkout mandate", parts[0], f"{parts[0]}.{parts[1]}".encode("ascii"), parts[2],
                              platform["keys"])
    try:
        embedded_bytes = b64u_decode(parts[1])
        embedded = json.loads(embedded_bytes)
    except ValueError:
        return out + ["checkout mandate payload is not base64url JSON"]
    if embedded_bytes != jcs(presented):
        out.append("checkout mandate does not embed the response presented for consent")
    for field in ("id", "totals", "line_items", EXT):
        if embedded.get(field) != completed.get(field):
            out.append(f"mandate's embedded checkout differs from the session in {field}")
    if presented.get(EXT) != completed.get(EXT):
        out.append("extension member changed between consent and completion")
    def declared(doc: dict) -> dict[str, tuple[str, dict]]:
        return {h["id"]: (name, h) for name, entries in doc["ucp"].get("payment_handlers", {}).items() for h in entries}

    offered, b_decl, p_decl = declared(presented), declared(business), declared(platform)
    if declared(completed).keys() != offered.keys():
        out.append("payment handlers changed between consent and completion")
    for hid, (name, _h) in offered.items():
        if b_decl.get(hid, ("",))[0] != name or p_decl.get(hid, ("",))[0] != name:
            out.append(f"offered payment handler {name}/{hid} is not declared by both profiles")
    for instrument in ex["03-complete-checkout-request.json"].get("payment", {}).get("instruments", []):
        hid = instrument.get("handler_id")
        if hid not in offered:
            out.append(f"payment instrument names handler {hid!r}, not one the checkout offered")
        elif instrument.get("type") not in {i.get("type") for i in offered[hid][1].get("available_instruments", [])}:
            out.append(f"payment handler {hid!r} does not offer instrument type {instrument.get('type')!r}")
    return out


SIG_INPUT = re.compile(r'^sig1=(\(((?:"[a-z0-9@-]+")(?: "[a-z0-9@-]+")*)\)((?:;[a-z]+=(?:"[^"\\]*"|[0-9]+))*))$')
SIG = re.compile(r"^sig1=:([A-Za-z0-9+/]+={0,2}):$")


def check_6_webhooks(world: World, _v: Validator | None) -> list[str]:
    out, ex = [], world["ex"]
    business_url = ex["ard-entry.json"]["url"]
    business = ex["business-profile.json"]
    completed = ex[CHECKOUTS[1]]
    webhook_url = ex["platform-profile.json"]["ucp"]["capabilities"][ORDER][0]["config"]["webhook_url"]
    for name in WEBHOOKS:
        req = ex[name]
        h = {k.lower(): val for k, val in req["headers"].items()}
        if not h.get("webhook-id"):
            out.append(f"{name}: Webhook-Id missing")
        if not re.fullmatch(r"[0-9]+", str(h.get("webhook-timestamp", ""))):
            out.append(f"{name}: Webhook-Timestamp missing or not a unix time")
        digest = "sha-256=:" + base64.b64encode(hashlib.sha256(req["body"].encode("utf-8")).digest()).decode() + ":"
        if h.get("content-digest") != digest:
            out.append(f"{name}: Content-Digest does not match the body bytes")
        if h.get("ucp-agent") != f'profile="{business_url}"':
            out.append(f"{name}: UCP-Agent does not name the business the checkout was made with")
        m, sm = SIG_INPUT.fullmatch(h.get("signature-input", "")), SIG.fullmatch(h.get("signature", ""))
        if not m or not sm:
            out.append(f"{name}: Signature-Input or Signature is not one well-formed sig1 member")
        else:
            params, components = m.group(1), [c.strip('"') for c in m.group(2).split(" ")]
            required = list(REQUIRED_WEBHOOK_COMPONENTS) + (["@query"] if urlsplit(req["target_uri"]).query else [])
            missing = [c for c in required if c not in components]
            if missing:
                out.append(f"{name}: signature does not cover {missing}")
            kid = re.search(r';keyid="([^"]*)"', m.group(3))
            key = key_by_kid(business["keys"], kid.group(1)) if kid else None
            try:
                raw = base64.b64decode(sm.group(1), validate=True)
                base = gen.signature_base(req["method"], req["target_uri"], req["headers"], components, params)
            except (binascii.Error, KeyError) as exc:
                out.append(f"{name}: signature or a covered component is unusable ({exc})")
                continue
            if not key or not es256_ok(key, base.encode("utf-8"), raw):
                out.append(f"{name}: RFC 9421 signature does not verify under the business key")
        b = json.loads(req["body"])
        if b.get("id") != completed.get("order", {}).get("id"):
            out.append(f"{name}: order id is not the one the completed checkout named")
        if b.get("checkout_id") != completed.get("id"):
            out.append(f"{name}: checkout_id is not the checkout's id")
        if req["target_uri"] != webhook_url:
            out.append(f"{name}: sent to {req['target_uri']}, not the platform's webhook_url")
    return out


def entry_of(b: dict, target: dict) -> list[dict]:
    pool = b.get("fulfillment", {}).get("events", []) if target["kind"] == "fulfillment_event" \
        else b.get("adjustments", [])
    return [e for e in pool if e.get("id") == target["id"]]


def check_7_order(world: World, _v: Validator | None) -> list[str]:
    out = []
    member = world["ex"][CHECKOUTS[1]][EXT]
    deals = set()
    for name in WEBHOOKS:
        b = body(world, name)
        m = b.get(EXT, {})
        if m.get("deal_id") != member.get("deal_id"):
            out.append(f"{name}: deal id differs from the checkout's")
        deals.add(json.dumps(m.get("deal"), sort_keys=True))
        records = m.get("records", [])
        targets = [json.dumps(r["target"], sort_keys=True) for r in records]
        if len(targets) != len(set(targets)):
            out.append(f"{name}: two records name one target")
        # The example seals every entry it shows: each event and adjustment has its record.
        entries = [("fulfillment_event", e["id"]) for e in b.get("fulfillment", {}).get("events", [])]
        entries += [("adjustment", e["id"]) for e in b.get("adjustments", [])]
        for kind, eid in entries:
            if not any(r["target"] == {"kind": kind, "id": eid} for r in records):
                out.append(f"{name}: {kind} {eid} has no record")
        for r in records:
            found = entry_of(b, r["target"])
            if len(found) != 1:
                out.append(f"{name}: record target {r['target']} names {len(found)} entries")
                continue
            cap = served_json(world, r["record"]["uri"]) or {}
            if cap.get("effect", {}).get("response_digest") != json_digest(found[0]):
                out.append(f"{name}: record for {r['target']['id']} does not commit to the entry as shown")
    if len(deals) != 1:
        out.append("delivered and returned carry different deal capsules")
    # The example's story: the delivery in both snapshots, the completed return in the second.
    for name in WEBHOOKS:
        if not entry_of(body(world, name), {"kind": "fulfillment_event", "id": "evt_2"}):
            out.append(f"{name}: the delivery is not listed in the snapshot")
    returns = entry_of(body(world, WEBHOOKS[1]), {"kind": "adjustment", "id": "adj_1"})
    if len(returns) != 1 or returns[0].get("status") != "completed":
        out.append("the completed return is not listed in the returned snapshot")
    return out


def capsule_refs(world: World) -> list[tuple[str, str, dict]]:
    """(label, role, reference) for every capsule reference the example carries."""
    ex = world["ex"]
    refs = [("sealed_terms", "terms", ex["business-profile.json"]["ucp"]["capabilities"][EXT][0]["config"]["sealed_terms"])]
    refs += [(f"{name} terms", "terms", ex[name][EXT]["terms"]) for name in CHECKOUTS]
    for name in WEBHOOKS:
        m = body(world, name)[EXT]
        refs.append((f"{name} deal", "deal", m["deal"]))
        refs += [(f"{name} record {r['target']['id']}", "entry", r["record"]) for r in m["records"]]
    return refs


def capsule_key(digest: str) -> tuple[str, str, str]:
    """A cross-record reference to a capsule, as draft-06 section Cross-record references gives it."""
    return ("agent-action-capsule", "SHA-256", digest)


PROTOCOL_TYPES = ("ucp.checkout", "acp.checkout_session")
APPROVAL_TYPES = ("ap2.checkout_mandate",)


def record_version(cap: dict) -> str | None:
    """The version whose names a record carries (note, section 16): its own signed names decide."""
    t = cap.get("effect", {}).get("type")
    if t in gen.TYPES_V1.values():
        return gen.EXT_VERSION
    if t in gen.TYPES_V0.values():
        return gen.EXT_VERSION_V0
    return None


def approval(cap: dict, mandate: str | None) -> str:
    """What a deal capsule says about the buyer's approval (note, section 6): never "approved" without a
    proof that matches."""
    proofs = [r for r in cap.get("references", []) if r.get("type") not in ("agent-action-capsule", *PROTOCOL_TYPES)]
    if not proofs:
        return "no approval proof"
    if len(proofs) > 1:
        return "more than one approval proof"
    if proofs[0].get("type") not in APPROVAL_TYPES:
        return f"unaccepted reference type {proofs[0].get('type')!r} (Unresolved, informational)"
    if mandate is None or proofs[0].get("digest_alg") != "SHA-256" or proofs[0].get("digest") != json_digest(mandate):
        return "approval proof does not match the mandate"
    return "approved by the AP2 checkout mandate"


def record_findings(label: str, role: str, cap: dict, ctx: dict) -> list[str]:
    """The note's section 6 table, for UCP and ACP alike: what each capsule commits to. ``ctx`` holds the
    purchase it is checked against: deal_id, sealed (standing terms digest), terms (the checkout's terms
    digest), completed (the protocol object the deal commits to), protocol (its artifact type), mandate
    (or None) and deal (the deal capsule's digest, for entries). The record's names choose the rules."""
    out, eff = [], cap.get("effect", {})
    cited = [(r.get("type"), r.get("digest_alg"), r.get("digest")) for r in cap.get("references", [])]
    version = record_version(cap)
    names = gen.TYPES_V1 if version == gen.EXT_VERSION else gen.TYPES_V0
    if cap.get("spec_version") != WIRE_VERSION:
        out.append(f"{label}: spec_version is not {WIRE_VERSION}")
    if eff.get("status") != "confirmed" or "response_digest" not in eff:
        out.append(f"{label}: effect is not a confirmed effect with a response_digest")
    if version is None or eff.get("type") != names[role]:
        out.append(f"{label}: effect.type is {eff.get('type')!r}, not {gen.TYPES_V1[role]} or {gen.TYPES_V0[role]}")
        return out
    if any(r.get("citation_purpose") != "acted_on" for r in cap.get("references", [])):
        out.append(f"{label}: a reference is not cited acted_on")
    if role == "terms" and ctx["sealed"] is None:
        # No profile retained from the checkout's time (note, section 16): only the comparison with
        # sealed_terms is skipped, and the reader says so.
        ctx.setdefault("notes", []).append(f"{label}: sealed terms not checked")
        capsule_refs = [c for c in cited if c[0] == "agent-action-capsule" and c[1] == "SHA-256"
                        and isinstance(c[2], str) and re.fullmatch(r"[0-9a-f]{64}", c[2])]
        if "external_ref" in eff and eff["external_ref"] != ctx["deal_id"]:
            out.append(f"{label}: terms capsule names another deal")
        elif "external_ref" in eff and (len(cited) != 1 or len(capsule_refs) != 1):
            out.append(f"{label}: per-buyer terms capsule does not cite one standing terms capsule")
        elif "external_ref" not in eff and cited:
            out.append(f"{label}: the standing terms capsule cites a record")
        if "request_digest" in eff:
            out.append(f"{label}: terms capsule carries a request_digest")
    elif role == "terms":
        standing = cap.get("capsule_id") == ctx["sealed"]
        if standing and ("external_ref" in eff or cited):
            out.append(f"{label}: the standing terms capsule names a deal or cites a record")
        if not standing and (eff.get("external_ref") != ctx["deal_id"] or cited != [capsule_key(ctx["sealed"])]):
            out.append(f"{label}: per-buyer terms capsule does not name the deal and cite the sealed terms")
        if "request_digest" in eff:
            out.append(f"{label}: terms capsule carries a request_digest")
    elif role == "deal":
        if eff.get("external_ref") != ctx["deal_id"]:
            out.append(f"{label}: deal capsule names another deal")
        if eff.get("response_digest") != json_digest(ctx["completed"]):
            out.append(f"{label}: deal capsule does not commit to the completed checkout")
        if capsule_key(ctx["terms"]) not in cited:
            out.append(f"{label}: deal capsule does not cite the checkout's terms capsule")
        if version == gen.EXT_VERSION:
            protocol = [r for r in cap.get("references", []) if r.get("type") in PROTOCOL_TYPES]
            if len(protocol) != 1:
                out.append(f"{label}: deal capsule carries {len(protocol)} protocol references, not one")
            elif protocol[0].get("digest") != eff.get("response_digest") or protocol[0].get("digest_alg") != "SHA-256":
                out.append(f"{label}: protocol reference does not equal response_digest")
            elif protocol[0].get("type") != ctx["protocol"]:
                out.append(f"{label}: protocol reference names {protocol[0].get('type')}, not the carrying protocol")
            if "request_digest" in eff:
                out.append(f"{label}: a 2026-12-16 deal capsule carries a request_digest")
            if approval(cap, ctx["mandate"]) == "approval proof does not match the mandate":
                out.append(f"{label}: approval proof does not match the mandate")
        else:
            # 2026-12-06: the mandate in request_digest, no protocol reference (the names imply UCP).
            if eff.get("request_digest") != json_digest(ctx["mandate"] or ""):
                out.append(f"{label}: deal capsule request_digest is not the JSON digest of the mandate string")
            if cited != [capsule_key(ctx["terms"])]:
                out.append(f"{label}: a 2026-12-06 deal capsule cites more than its terms")
    else:
        if eff.get("external_ref") != ctx["deal_id"] or "request_digest" in eff or capsule_key(ctx["deal"]) not in cited:
            out.append(f"{label}: order entry record does not name the deal and cite the deal capsule")
    return out


def deal_version_findings(label: str, caps: list[dict]) -> list[str]:
    """A deal finishes under the version it started with, beginning at its terms (note, section 16)."""
    versions = {record_version(c) for c in caps}
    return [] if len(versions) == 1 else [f"{label}: the deal's records mix the two sets of names, matching neither version"]


def ucp_context(world: World) -> dict:
    ex = world["ex"]
    completed = ex[CHECKOUTS[1]]
    return {"deal_id": completed[EXT]["deal_id"],
            "sealed": ex["business-profile.json"]["ucp"]["capabilities"][EXT][0]["config"]["sealed_terms"]["digest"],
            "terms": completed[EXT]["terms"]["digest"], "completed": completed, "protocol": "ucp.checkout",
            "mandate": ex["03-complete-checkout-request.json"]["ap2"]["checkout_mandate"],
            "deal": body(world, WEBHOOKS[0])[EXT]["deal"]["digest"]}


def verify_commitment(data: bytes) -> str | None:
    """evidence-commitment-carriers-v0 section 3 form and section 6 V2-V3, the checks a carrier-only reader runs."""
    c = json.loads(data)
    if c.get("profile") != "evidence-commitment/1" or not isinstance(c.get("sig"), dict):
        return "not an evidence-commitment/1"
    if c["sig"].get("alg") != "Ed25519" or c["sig"].get("canon") != "jcs":
        return "sig alg or canon is not Ed25519 / jcs"
    key = load_der_public_key(base64.b64decode(c["spki"], validate=True))
    if not isinstance(key, Ed25519PublicKey):
        return "spki is not Ed25519"
    raw = key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    if raw.hex() != c.get("key_id"):
        return "key_id is not the spki's key"
    unsigned = {k: val for k, val in c.items() if k != "sig"}
    if not verify_strict(raw, jcs(unsigned), b64u_decode(c["sig"]["value"])):
        return "commitment signature does not verify"
    if not base64.b64decode(c["checkpoint"]["bytes"], validate=True):
        return "checkpoint bytes are empty"
    for staple in [c["checkpoint"], *c["history_cards"]]:
        if hashlib.sha256(base64.b64decode(staple["bytes"], validate=True)).hexdigest() != staple["sha256"]:
            return "a stapled digest does not match its bytes"
    return None


def check_8_records(world: World, _v: Validator | None) -> list[str]:
    out, ex = [], world["ex"]
    business = ex["business-profile.json"]
    config = business["ucp"]["capabilities"][EXT][0]["config"]
    caps: list[dict] = []
    for label, role, ref in capsule_refs(world):
        cap = served_json(world, ref["uri"])
        if cap is None:
            out.append(f"{label}: {ref['uri']} resolves to no committed capsule")
            continue
        if not (compute_capsule_id(cap) == cap.get("capsule_id") == ref["digest"]):
            out.append(f"{label}: capsule_id, carried id and reference disagree")
        if not verify(cap).ok:
            out.append(f"{label}: capsule fails Class 1 verification")
        if (why := record_attribution_finding(cap, business["keys"], config["record_kids"])) is not None:
            out.append(f"{label}: {why}")
        out += record_findings(label, role, cap, ucp_context(world))
        caps.append(cap)
        if role == "deal":
            want = world.get("expect_approval", "approved by the AP2 checkout mandate")
            if (got := approval(cap, ucp_context(world)["mandate"])) != want:
                out.append(f"{label}: approval reads {got!r}, not {want!r}")
        if role == "terms":
            doc = served_json(world, ref.get("document_uri", ""))
            if doc is None or cap.get("effect", {}).get("response_digest") != json_digest(doc):
                out.append(f"{label}: terms file does not match the terms capsule")
    out += deal_version_findings("UCP deal", caps)
    ard = ex["ard-entry.json"]
    if ard.get("url") != gen.BUSINESS_PROFILE_URL or ard.get("type") != "application/json":
        out.append("ARD entry's artifact is not the business profile")
    atts = ard.get("trustManifest", {}).get("attestations", [])
    if len(atts) != 1 or set(atts[0]) != {"type", "uri", "mediaType", "digest", "description"} \
            or atts[0].get("description") != CARRIER_DESCRIPTION or atts[0].get("type") != "evidence-commitment/1" \
            or atts[0].get("mediaType") != "application/json" or https_origin(atts[0].get("uri", "")) is None:
        out.append("ARD attestation is not the carrier entry of carriers section 5.1")
    elif (data := served(world, atts[0]["uri"])) is None or \
            atts[0]["digest"] != "sha256:" + hashlib.sha256(data).hexdigest():
        out.append("ARD attestation digest does not match the commitment octets")
    elif (why := verify_commitment(data)) is not None:
        out.append(f"commitment: {why}")
    card = vec_json(world, "buyer-card.json")
    if card != gen.buyer_card():
        out.append("buyer-card.json is not the committed standard_history/5 card")
    pointer = ex["01-create-checkout-request.json"][EXT]["buyer_card"]
    if pointer["digest"] != hashlib.sha256(jcs(card)).hexdigest() or pointer["expected_pin"] != card.get("anchor") \
            or pointer["form"] not in config.get("card_forms", []) or pointer["form"] != card.get("derivation"):
        out.append("buyer card pointer does not name the committed card")
    if ex[CHECKOUTS[1]][EXT].get("buyer_card") != pointer:
        out.append("the completed checkout does not echo the buyer card pointer")
    return out


MLDSA_RECORD_VECTORS = ROOT / "vectors" / "pq-mldsa" / "record" / "vectors.json"


def mldsa_profile_keys(cose_keys: list[str]) -> tuple[list[dict], list[str]]:
    """`keys[]` entries in the JWK form of note section 3 for COSE Keys given as hex, and the
    `record_kids` naming them."""
    keys = []
    for i, hex_key in enumerate(cose_keys):
        key = cosekey.parse(bytes.fromhex(hex_key))
        name = next(n for n, (alg, _) in MLDSA_RECORD_KEYS.items() if alg == key.alg)
        keys.append({"kid": f"records-{i}", "kty": "AKP", "alg": name, "use": "sig", "pub": gen.b64u(key.pub)})
    return keys, [k["kid"] for k in keys]


def check_8b_mldsa_records(_world: World, _v: Validator | None) -> list[str]:
    """Checks 2 and 8's key handling for ML-DSA record keys, on the pq-mldsa record vectors: for
    each of ML-DSA-65 and ML-DSA-87 a right key attributes the record (whichever hash the
    signature's `kid` and the record's `key_id` use, and whichever case the `key_id` hex is
    in), and a wrong key or no key does not (the signature is unchecked, so the example check
    fails); an entry that is not a candidate is passed over by check 2, not refused."""
    if not cosekey.mldsa_available():
        return ["no ML-DSA backend (cryptography >= 48): ML-DSA record keys cannot be checked"]
    out = []
    cases = {c["name"]: c for c in json.loads(MLDSA_RECORD_VECTORS.read_text())["cases"]}
    rights = {"ML-DSA-65": ["mldsa65-kid-sha256-keyid-sha256-signer"],
              "ML-DSA-87": ["mldsa87-kid-sha256-keyid-sha256-signer", "mldsa87-kid-sha256-keyid-sha384-signer",
                            "mldsa87-kid-sha384-keyid-sha256-signer", "mldsa87-kid-sha384-keyid-sha384-signer"]}
    wrongs = {"ML-DSA-65": "mldsa65-key-unresolved-wrong-candidate", "ML-DSA-87": "mldsa65-kid-sha256-keyid-sha256-signer"}
    for alg, names in rights.items():
        for name in names:
            case = cases[name]
            keys, kids = mldsa_profile_keys(case["keys"])
            if findings := record_kid_findings(keys, kids):
                out.append(f"{alg} record {name}, its own key listed: {findings[0]}")
            for label, record in (("", case["record"]),
                                  (" with an upper-case key_id", dict(case["record"], key_id=case["record"]["key_id"].upper()))):
                if (why := record_attribution_finding(record, keys, kids)) is not None:
                    out.append(f"{alg} record {name}{label}, its own key listed: {why}")
        case = cases[names[0]]
        for label, listed in (("a wrong key", cases[wrongs[alg]]["keys"]), ("no key", [])):
            keys, kids = mldsa_profile_keys(listed)
            why = record_attribution_finding(case["record"], keys, kids)
            if why is None or "unchecked" not in why:
                out.append(f"{alg} record, {label} listed: reported {why!r}, not an unchecked signature")
        keys, kids = mldsa_profile_keys(case["keys"])
        if record_attribution_finding(case["record"], keys, []) is None:
            out.append(f"{alg} record, key in keys[] but not in record_kids: attributed")
        entry = keys[0]
        for label, change in (("with priv", {"priv": "AA"}), ("with use enc", {"use": "enc"}),
                              ("with key_ops sign", {"key_ops": ["sign"]}), ("with key_ops null", {"key_ops": None}),
                              ("with key_ops a string", {"key_ops": "verify"}),
                              ("with key_ops an object", {"key_ops": {"verify": False}}),
                              ("with a short pub", {"pub": "AAAA"}),
                              ("of another alg", {"alg": "ML-DSA-65" if alg == "ML-DSA-87" else "ML-DSA-87"})):
            if mldsa_record_key(dict(entry, **change)) is not None:
                out.append(f"{alg} record key {label} is accepted as a candidate")
        if mldsa_record_key(dict(entry, key_ops=["verify"])) is None or mldsa_record_key(entry) is None:
            out.append(f"{alg} record key of section 3 is not accepted as a candidate")
        # A profile that lists an entry that is not a candidate, beside a right Ed25519 key and
        # this key, stays valid (check 2), and the right key still attributes the record.
        passed_over = dict(entry, kid="passed-over", key_ops=["sign"])
        mixed = keys + [passed_over]
        if findings := record_kid_findings(mixed, kids + ["passed-over"]):
            out.append(f"{alg} profile with a passed-over entry is refused: {findings[0]}")
        if (why := record_attribution_finding(case["record"], mixed, kids + ["passed-over"])) is not None:
            out.append(f"{alg} record, beside a passed-over entry: {why}")
    return out


# ---------------------------------------------------------------------------
# Check 10: proof files (note, section 13)
# ---------------------------------------------------------------------------

PROOF_FILE_MEMBERS = {"type", "record", "stamps", "countersignatures"}
STAMP_MEMBERS = {"checkpoint", "inclusion_proof", "receipts"}
COUNTERSIGNATURE_MEMBERS = {"profile", "acceptance_digest", "received_at", "receiver", "sig"}
# CLL's Table 1 claims, the only payload claims a public checkpoint carries (interop-profile-v3 6.2.1).
CLL_CLAIMS = {"kind", "log_size", "prev_size", "issued_at", "cadence", "commitment", "prev_commitment",
              "consistency_proof"}


LOG_NAME = re.compile(r"[a-z0-9._-]{1,64}")


def strict_json(data: bytes) -> Any:
    """JSON with no repeated member name at any level; raises ValueError otherwise."""
    def pairs(items: list[tuple[str, Any]]) -> dict:
        if len({k for k, _ in items}) != len(items):
            raise ValueError("a member name repeats")
        return dict(items)

    return json.loads(data, object_pairs_hook=pairs)


def checkpoint_public_failure(octets: bytes) -> str | None:
    """Why a checkpoint is not a public one (note, 13.2): the 6.2.1 form, alg EdDSA, kid the 32 octets of a
    key, CWT_Claims with only iss and sub, and only CLL's claims."""
    try:
        cp = cll._decode_checkpoint(octets)
    except cll._Malformed as exc:
        return f"checkpoint: {exc}"
    header = cbor_decode(cp.protected).value
    if set(header) != {1, 4, 15} or header[1] != -8:
        return "checkpoint header carries more than alg EdDSA, kid and CWT_Claims"
    if not (isinstance(header[4], bytes) and len(header[4]) == 32):
        return "checkpoint kid is not a key identifier"
    if set(header[15]) != {1, 2}:
        return "checkpoint CWT_Claims carry more than iss and sub"
    if not isinstance(header[15][1], str) or https_origin(header[15][1]) is None \
            or urlsplit(header[15][1])[2:] != ("", "", "") or "@" in header[15][1] \
            or not isinstance(header[15][2], str) or not LOG_NAME.fullmatch(header[15][2]):
        return "checkpoint iss is not the merchant's HTTPS origin, or sub is not a log name"
    if set(cp.claims) - CLL_CLAIMS:
        return "checkpoint carries a claim outside CLL's Table 1"
    if not is_profile_time(cp.claims.get("issued_at")) or \
            ("cadence" in cp.claims and not (type(cp.claims["cadence"]) is int and cp.claims["cadence"] > 0)):
        return "checkpoint issued_at or cadence is not of its form"
    return None


def receipt_public_failure(octets: bytes) -> str | None:
    """Why a Receipt breaks the public-file restrictions (note, 13.2), or None. Its own form is left to
    the 6.2.2 check."""
    try:
        protected = cbor_decode(cbor_decode(octets).value.value[0]).value
    except Exception:  # noqa: BLE001 -- a Receipt not in the form fails the 6.2.2 check instead
        return None
    if not isinstance(protected, dict):
        return None
    if set(protected) - {1, 4, 15, 395}:
        return "a protected label outside alg, kid, CWT_Claims and vds"
    if 4 in protected and not (isinstance(protected[4], bytes) and len(protected[4]) == 32):
        return "kid is not a key identifier"
    if 15 in protected and (not isinstance(protected[15], dict) or set(protected[15]) != {6}):
        return "CWT_Claims carry more than iat"
    if 15 in protected and not (type(protected[15][6]) is int and protected[15][6] >= 0):
        return "iat is not a time"
    return None


def stamp_result(stamp: Any, capsule_id: str, record_keys: set[str], policy: dict) -> str:
    """One witness stamp's result (note, 13.2): verified, does not verify or not checked, with the
    witness and its time, the log signature, and each Receipt's own result."""
    if not isinstance(stamp, dict) or set(stamp) != STAMP_MEMBERS or not isinstance(stamp["receipts"], list) \
            or not stamp["receipts"]:
        return "does not verify (not of the stamp form, with one or more Receipts)"
    try:
        checkpoint, inclusion = b64u_decode(stamp["checkpoint"]), b64u_decode(stamp["inclusion_proof"])
    except (TypeError, ValueError):
        return "does not verify (not base64url)"
    if (why := checkpoint_public_failure(checkpoint)) is not None:
        return f"does not verify ({why})"
    cp = cll._decode_checkpoint(checkpoint)
    if (why := cll.inclusion_failure(cp.commitment, bytes.fromhex(capsule_id), inclusion)) is not None:
        return f"does not verify (not a stamp of this record: {why})"
    signed = cp.kid.hex() in record_keys and verify_strict(cp.kid, cll._sig_structure(cp.protected, cp.payload),
                                                           cp.signature)
    log_signature = "log signature by the merchant's record key" if signed else "log signature not attributed"
    anchor = hashlib.sha256(checkpoint).hexdigest()
    parts, passed, failed = [], [], False
    for i, text in enumerate(stamp["receipts"]):
        # Each Receipt is decoded and judged on its own: one that fails takes nothing from another.
        try:
            receipt = b64u_decode(text)
        except (TypeError, ValueError):
            parts.append(f"receipt {i} does not verify (not base64url)")
            failed = True
            continue
        if (why := receipt_public_failure(receipt)) is not None:
            parts.append(f"receipt {i} does not verify ({why})")
            failed = True
            continue
        report = check_anchor_receipt(anchor, receipt, policy)
        if report.status == "PASS":
            time = report.registration_time
            parts.append(f"receipt {i} {report.witness} verified " + (f"at {time}" if time is not None else "no time"))
            passed.append(report)
        elif report.status == "FAIL":
            parts.append(f"receipt {i} does not verify")
            failed = True
        else:
            parts.append(f"receipt {i} not checked")
    if passed:
        timed = [r for r in passed if r.registration_time is not None]
        chosen = min(timed, key=lambda r: r.registration_time) if timed else passed[0]
        head = f"verified ({chosen.witness}, " + (f"witnessed at {chosen.registration_time})" if timed
                                                  else "witnessed, no time)")
    else:
        head = "does not verify" if failed else "not checked"
    return "; ".join([head, log_signature, *parts])


def countersignature_result(cs: Any, capsule_id: str, record_keys: set[str]) -> str:
    """One countersignature's result (note, 13.3): never "checked", and never independent by key alone."""
    if not isinstance(cs, dict) or set(cs) != COUNTERSIGNATURE_MEMBERS:
        return "does not verify (not of the acceptance receipt form)"
    if cs["profile"] != gen.PROOFS_TYPE:
        return f"does not verify (profile {cs['profile']!r})"
    if cs["acceptance_digest"] != capsule_id:
        return "does not verify (names another record)"
    if not all(isinstance(cs[k], str) for k in COUNTERSIGNATURE_MEMBERS) \
            or not re.fullmatch(r"[0-9a-f]{64}", cs["receiver"]) or not re.fullmatch(r"[0-9a-f]{128}", cs["sig"]):
        return "does not verify (receiver or sig is not hex of the right length)"
    if not is_profile_time(cs["received_at"]):
        return "does not verify (received_at is not a time)"
    unsigned = {k: cs[k] for k in COUNTERSIGNATURE_MEMBERS - {"sig"}}
    if not verify_strict(bytes.fromhex(cs["receiver"]), jcs(unsigned), bytes.fromhex(cs["sig"])):
        return "does not verify (signature)"
    who = "the merchant's own key, not independent" if cs["receiver"] in record_keys else "independence not shown"
    return f"verified, saw this record ({who})"


def proof_link_result(world: World, ref: dict, record_keys: set[str]) -> str:
    """The result for one record the order links (note, 13.4). None of them blocks the purchase."""
    uri = ref.get("proofs")
    if uri is None:
        return "no proof file"
    data = served(world, uri)
    if data is None:
        return "could not fetch it"
    try:
        f = strict_json(data)
    except ValueError:
        return "proof file not usable: not JSON, or a member name repeats"
    if not isinstance(f, dict) or not {"type", "record"} <= set(f) or set(f) - PROOF_FILE_MEMBERS \
            or f["type"] != gen.PROOFS_TYPE or not all(isinstance(f.get(k, []), list) for k in ("stamps", "countersignatures")):
        return "proof file not usable: not of the record-proofs/1 form"
    if f["record"] != {"type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": ref["digest"]}:
        return "proof file not usable: about another record"
    policy = vec_json(world, "witness-policy.json")
    parts = [f"stamp {i} {stamp_result(s, ref['digest'], record_keys, policy)}" for i, s in enumerate(f.get("stamps", []))]
    parts += [f"countersignature {i} {countersignature_result(c, ref['digest'], record_keys)}"
              for i, c in enumerate(f.get("countersignatures", []))]
    return "; ".join(parts) or "proof file with no entries"


def expected_proofs() -> dict[str, str]:
    t = gen.unix(gen.STAMPED_AT)
    head = f"stamp 0 verified (witness-a, witnessed at {t}); log signature by the merchant's record key; " \
           f"receipt 0 witness-a verified at {t}"
    return {
        "deal": f"{head}; countersignature 0 verified, saw this record (the merchant's own key, not independent)",
        "evt_2": f"{head}; receipt 1 witness-b verified no time; countersignature 0 verified, saw this record "
                 "(independence not shown)",
        "adj_1": "no proof file",
    }


def business_record_keys(world: World) -> set[str]:
    business = world["ex"]["business-profile.json"]
    return record_key_candidates(business["keys"], business["ucp"]["capabilities"][EXT][0]["config"]["record_kids"])[0]


def check_10_proofs(world: World, _v: Validator | None) -> list[str]:
    out, keys = [], business_record_keys(world)
    want = expected_proofs()
    for webhook in WEBHOOKS:
        member = body(world, webhook)[EXT]
        links = [("deal", member["deal"])] + [(r["target"]["id"], r["record"]) for r in member["records"]]
        for name, ref in links:
            got = proof_link_result(world, ref, keys)
            if got != want.get(name):
                out.append(f"{webhook} {name}: {got}")
    # A proof file is outside the order and the record: no capsule digests one.
    digests = {hashlib.sha256(data).hexdigest() for n, data in world["vec"].items() if n.startswith("proofs/")}
    for n, data in world["vec"].items():
        if n.startswith("capsules/") and digests & set(re.findall(r"[0-9a-f]{64}", data.decode())):
            out.append(f"{n} digests a proof file")
    return out + added_stamp_findings(world)


# ---------------------------------------------------------------------------
# Check 11: the merchant's History card (note, section 14)
# ---------------------------------------------------------------------------


def answer_tie_failure(env: Any, record_keys: set[str]) -> str | None:
    """Why a signed answer is not tied to the merchant (note, 14, checks 1 to 3), or None."""
    required = {"profile", "request_digest", "subject", "anchor", "artifact_digest", "responder", "issued_at", "sig",
                "artifact"}
    if not isinstance(env, dict) or not required <= set(env) or set(env) - required - {"derivation", "verification",
                                                                                         "verification_content", "retention"}:
        return "not an Evidence Request answer (interop-profile-v3 6.2 members)"
    if env["profile"] != gen.ENVELOPE_PROFILE or not all(isinstance(env[k], str) for k in ("responder", "sig")) \
            or not is_profile_time(env["issued_at"]):
        return f"not an {gen.ENVELOPE_PROFILE} answer"
    message = envelope_signing_input(env)
    try:
        ok = message is not None and verify_strict(bytes.fromhex(env["responder"]), message, bytes.fromhex(env["sig"]))
    except ValueError:
        ok = False
    if not ok:
        return "its signature does not verify under its responder"
    if env["responder"] not in record_keys:
        return "its responder is not one of this merchant's record keys"
    try:
        artifact = b64u_decode(env.get("artifact", ""))
    except ValueError:
        return "its artifact is not base64url"
    if hashlib.sha256(artifact).hexdigest() != env.get("artifact_digest"):
        return "artifact_digest does not match the artifact"
    return None


def added_stamp_findings(world: World) -> list[str]:
    """A stamp added later changes the proof file only (note, 13): the new stamp verifies, the file
    reads as before plus it, and the order messages and capsules are the same bytes."""
    w = copy.deepcopy(world)
    before = {n: v for n, v in w["vec"].items() if not n.startswith("proofs/")}
    messages = json.dumps(w["ex"], sort_keys=True)
    ids = [vec_json(w, f"capsules/{n}.json")["capsule_id"] for n in
           ("terms-standing", gen.DEAL_ID, f"{gen.DEAL_ID}-evt_2", f"{gen.DEAL_ID}-adj_1")]
    log = gen.record_log([bytes.fromhex(i) for i in ids])
    later = gen.unix("2026-12-06T12:00:00Z")
    extra = gen.stamp(log, 2, [gen.witness_receipt(gen.WITNESS_B, log["checkpoint"], 1, 2, later)])
    name = f"proofs/{gen.DEAL_ID}-evt_2.proofs.json"
    try:
        f = json.loads(w["vec"][name])
        f["stamps"].append(extra)
    except (KeyError, TypeError, ValueError, AttributeError):
        return []  # the file is not usable: the link's own result already says so
    w["vec"][name] = json.dumps(f).encode()
    ref = next(r["record"] for r in body(w, WEBHOOKS[1])[EXT]["records"] if r["target"]["id"] == "evt_2")
    if proof_link_result(world, ref, business_record_keys(world)) != expected_proofs()["evt_2"]:
        return []  # the file as committed already fails; the link's own result says so
    got = proof_link_result(w, ref, business_record_keys(w))
    want = expected_proofs()["evt_2"].replace("; countersignature 0",
                                              f"; stamp 1 verified (witness-b, witnessed at {later}); log signature by "
                                              f"the merchant's record key; receipt 0 witness-b verified at {later}; "
                                              "countersignature 0")
    out = [] if got == want else [f"added stamp: {got}"]
    if {n: v for n, v in w["vec"].items() if not n.startswith("proofs/")} != before \
            or json.dumps(w["ex"], sort_keys=True) != messages:
        out.append("adding a stamp changed the order or a record")
    return out


def check_11_card(world: World, _v: Validator | None) -> list[str]:
    out, keys = [], business_record_keys(world)
    config = world["ex"]["business-profile.json"]["ucp"]["capabilities"][EXT][0]["config"]
    if (card := config.get("history_card")) is not None:
        data = served(world, card["uri"])
        if data is None:
            out.append("history card: no card (it could not be fetched)")
        else:
            try:
                env = strict_json(data)
            except ValueError:
                env = None
            if (why := answer_tie_failure(env, keys)) is not None:
                out.append(f"history card: no card ({why})")
            else:
                try:
                    form = json.loads(b64u_decode(env["artifact"])).get("derivation")
                except (ValueError, AttributeError):
                    form = None
                if form != card["form"]:
                    out.append("history card: no card (it is not a card of history_card.form)")
    if config.get("evidence_requests") is not None:
        # request_digest is over the octets the buyer transmitted, never a re-encoding of them.
        sent = world["vec"]["evidence-request.json"]
        try:
            request, env = strict_json(sent), strict_json(world["vec"]["evidence-answer.json"])
        except ValueError:
            request = env = None
        if not isinstance(request, dict) or not isinstance(env, dict):
            out.append("live answer: the request or answer is not JSON, or repeats a member name")
        elif env.get("request_digest") != hashlib.sha256(sent).hexdigest():
            out.append("live answer: it answers another request (request_digest)")
        elif env.get("subject") != request.get("subject"):
            out.append("live answer: its subject is not the request's")
        elif env.get("anchor", {}).get("digest") != request.get("coverage", {}).get("expected_pin"):
            out.append("live answer: its anchor is not the request's expected_pin")
        elif (why := answer_tie_failure(env, keys)) is not None:
            out.append(f"live answer: not the merchant's ({why})")
    return out


# ---------------------------------------------------------------------------
# Check 12: the same purchase under ACP, and a deal begun under 2026-12-06 (note, sections 15, 16)
# ---------------------------------------------------------------------------

ACP_SESSION = "acp/01-complete-checkout-session-response.json"
ACP_EVENT = "acp/02-order-event-delivered.json"
# OAS-WH EventDataOrder: the checkout Order with these also required.
EVENT_DATA_ORDER_REQUIRED = ("type", "checkout_session_id", "permalink_url", "status")


def acp_errors(schema: dict, ref: str, instance: Any) -> list[tuple[str, str]]:
    root = {"$ref": f"#/$defs/{ref}", "$defs": schema["$defs"]}
    v = jsonschema.Draft202012Validator(root)
    return sorted(("/".join(map(str, e.absolute_path)), e.message) for e in v.iter_errors(instance))


def acp_schema_findings(session: dict, event: dict) -> list[str]:
    out = []
    published = json.loads((ACP_VENDOR / "schema.agentic_checkout.json").read_text())
    # The member's location admitted, with the member's shape the extension's own (one schema for both
    # protocols), under names ACP's $defs do not use.
    admitted = copy.deepcopy(published)
    ext_defs = json.loads(SCHEMA.read_text())["$defs"]
    for name in ("capsule_ref", "terms_ref", "deal_id", "buyer_card", "record_entry", "checkout_member", "order_member"):
        assert f"aac_{name}" not in admitted["$defs"]
        admitted["$defs"][f"aac_{name}"] = json.loads(json.dumps(ext_defs[name]).replace('"#/$defs/', '"#/$defs/aac_'))
    admitted["$defs"]["CheckoutSessionBase"]["properties"][gen.ACP_MEMBER] = {"$ref": "#/$defs/aac_checkout_member"}
    admitted["$defs"]["Order"]["properties"][gen.ACP_MEMBER] = {"$ref": "#/$defs/aac_order_member"}
    for ref, instance, places in (("CheckoutSessionWithOrder", session, {"", "order"}), ("Order", event["data"], {""})):
        errors = acp_errors(published, ref, instance)
        member = f"'{gen.ACP_MEMBER}' was unexpected"
        others = [e for e in errors if member not in e[1]]
        if others:
            out.append(f"ACP's published schema rejects {ref} at {others[0][0] or '/'}: {others[0][1][:100]}")
        if {e[0] for e in errors if member in e[1]} != places:
            out.append(f"ACP's published schema does not reject the member of {ref} exactly where it is")
        if acp_errors(admitted, ref, instance):
            out.append(f"{ref} fails with the member's location admitted")
    return out


def acp_entries(data: dict) -> list[tuple[str, str]]:
    return [("fulfillment_event", e.get("id")) for f in data.get("fulfillments", []) for e in f.get("events", [])] + \
        [("adjustment", a.get("id")) for a in data.get("adjustments", [])]


def acp_entry_of(data: dict, target: dict) -> list[dict]:
    pools = {"fulfillment_event": [e for f in data.get("fulfillments", []) for e in f.get("events", [])],
             "adjustment": data.get("adjustments", [])}
    return [e for e in pools.get(target.get("kind"), []) if e.get("id") == target.get("id")]


def ucp_entries(order: dict) -> list[tuple[str, str]]:
    return [("fulfillment_event", e.get("id")) for e in order.get("fulfillment", {}).get("events", [])] + \
        [("adjustment", a.get("id")) for a in order.get("adjustments", [])]


def resolved_capsule(world: World, label: str, ref: dict | None, digest: str | None) -> tuple[dict | None, list[str]]:
    """A capsule a purchase links, held to check 8's identity: it resolves, its recomputed capsule_id, the
    carried id and the reference's digest agree, and it passes Class 1 verification."""
    cap = served_json(world, (ref or {}).get("uri", ""))
    if cap is None:
        return None, [f"{label}: does not resolve to a capsule"]
    out = []
    if not (compute_capsule_id(cap) == cap.get("capsule_id") == digest):
        out.append(f"{label}: capsule_id, carried id and reference disagree")
    if not verify(cap).ok:
        out.append(f"{label}: capsule fails Class 1 verification")
    return cap, out


def linked_records(world: World, label: str, member: dict, terms_ref: dict, ctx: dict,
                   entries: list[tuple[str, str]], entry_of_snapshot: Callable[[dict], list[dict]],
                   keys: list[dict], record_kids: list[str]) -> list[str]:
    """The record check every purchase runs, whatever carried it: the terms and their file, the deal and
    one record for each entry the snapshot shows, with no protocol branch."""
    out, caps = [], []
    targets = [json.dumps(r.get("target"), sort_keys=True) for r in member.get("records", [])]
    if len(targets) != len(set(targets)):
        out.append(f"{label}: two records name one target")
    for kind, eid in entries:
        if not any(r.get("target") == {"kind": kind, "id": eid} for r in member.get("records", [])):
            out.append(f"{label}: {kind} {eid} has no record")
    links = [("terms", "terms", terms_ref), ("deal", "deal", member.get("deal"))]
    links += [(f"record {r.get('target', {}).get('id')}", "entry", r.get("record")) for r in member.get("records", [])]
    for name, role, ref in links:
        cap, found = resolved_capsule(world, f"{label} {name}", ref, (ref or {}).get("digest"))
        out += found
        if cap is None:
            continue
        if (why := record_attribution_finding(cap, keys, record_kids)) is not None:
            out.append(f"{label} {name}: {why}")
        out += record_findings(f"{label} {name}", role, cap, ctx)
        caps.append(cap)
        if role == "terms":
            doc = served_json(world, ref.get("document_uri", ""))
            if doc is None or cap.get("effect", {}).get("response_digest") != json_digest(doc):
                out.append(f"{label} terms: terms file does not match the terms capsule")
        if role == "entry":
            target = next(r["target"] for r in member["records"] if r.get("record") is ref)
            if target.get("kind") not in ("fulfillment_event", "adjustment"):
                out.append(f"{label} {name}: target kind {target.get('kind')!r} is not one the extension defines")
                continue
            found_entries = entry_of_snapshot(target)
            if len(found_entries) != 1:
                out.append(f"{label} {name}: target names {len(found_entries)} entries")
            elif cap.get("effect", {}).get("response_digest") != json_digest(found_entries[0]):
                out.append(f"{label} {name}: does not commit to the entry as shown")
    return out + deal_version_findings(label, caps)


def check_12_acp_legacy(world: World, _v: Validator | None) -> list[str]:
    out, ex = [], world["ex"]
    business = ex["business-profile.json"]
    keys, kids = business["keys"], business["ucp"]["capabilities"][EXT][0]["config"]["record_kids"]
    session, event = ex[ACP_SESSION], ex[ACP_EVENT]
    data, member = event["data"], session.get(gen.ACP_MEMBER, {})
    out += acp_schema_findings(session, event)
    sealed_now = business["ucp"]["capabilities"][EXT][0]["config"]["sealed_terms"]["digest"]
    decl = [e for e in session.get("capabilities", {}).get("extensions", []) if e.get("name") == gen.ACP_EXT]
    if len(decl) != 1 or decl[0].get("extends") != gen.ACP_EXTENDS:
        out.append("the ACP session does not declare the extension and its two paths")
    if event.get("type") not in ("order_create", "order_update") or data.get("type") != "order" \
            or any(k not in data for k in EVENT_DATA_ORDER_REQUIRED):
        out.append("the ACP order event is not an OAS-WH WebhookEvent with an EventDataOrder")
    embedded_order = session.get("order", {})
    embedded = embedded_order.get(gen.ACP_MEMBER, {})
    if "deal" in embedded or "records" in embedded:
        out.append("the order embedded in the completed session carries a deal reference")
    elif embedded != {"deal_id": member.get("deal_id")}:
        out.append("the embedded order's member is not the session's deal id alone")
    if embedded_order.get("checkout_session_id") != session.get("id"):
        out.append("the embedded order's checkout_session_id is not the session's id")
    # The same purchase as the UCP one: deal id, terms capsule, currency, items with quantities, totals.
    ucp = ex[CHECKOUTS[1]]
    items = lambda lines: sorted((li["item"]["id"], li["quantity"]) for li in lines)  # noqa: E731
    totals = lambda ts: sorted((t["type"], t["amount"]) for t in ts)  # noqa: E731
    if member.get("deal_id") != ucp[EXT]["deal_id"] or member.get("terms") != ucp[EXT]["terms"] \
            or str(session.get("currency", "")).upper() != ucp["currency"].upper() \
            or items(session["line_items"]) != items(ucp["line_items"]) or totals(session["totals"]) != totals(ucp["totals"]):
        out.append("the ACP purchase is not the UCP purchase (deal id, terms, currency, items or totals)")
    # Joining under ACP (note, 15): checkout_session_id, the order id, the deal id.
    om = data.get(gen.ACP_MEMBER, {})
    if data.get("checkout_session_id") != session.get("id"):
        out.append("the ACP order event's checkout_session_id is not the session's id")
    if data.get("id") != session.get("order", {}).get("id"):
        out.append("the ACP order event's order id is not the one the session named")
    if om.get("deal_id") != member.get("deal_id"):
        out.append("the ACP order event's deal id is not the session's")
    ctx = {"deal_id": member.get("deal_id"), "sealed": sealed_now,
           "terms": member.get("terms", {}).get("digest"), "completed": session, "protocol": "acp.checkout_session",
           "mandate": None, "deal": om.get("deal", {}).get("digest")}
    out += linked_records(world, "ACP", om, member.get("terms", {}), ctx, acp_entries(data),
                          lambda t: acp_entry_of(data, t), keys, kids)
    deal = served_json(world, om.get("deal", {}).get("uri", "")) or {}
    if approval(deal, None) != "no approval proof":
        out.append(f"the ACP deal reads {approval(deal, None)!r}, not 'no approval proof'")
    # Whose records (note, 15): attributed with the retained profile, unattributed without one.
    if deal and record_attribution_finding(deal, [], []) is None:
        out.append("ACP records attribute without a retained merchant profile")
    # A deal begun under 2026-12-06, read under the current 2026-12-16 profile (note, 16): it passes.
    completed = vec_json(world, "legacy/04-complete-checkout-response.json")
    order = vec_json(world, "legacy/order.json")
    lm = order.get(EXT, {})
    if order.get("checkout_id") != completed.get("id") or order.get("id") != completed.get("order", {}).get("id") \
            or lm.get("deal_id") != completed[EXT]["deal_id"]:
        out.append("the 2026-12-06 deal's order does not join its checkout")
    # Its sealed terms are those of the profile retained at checkout, not today's (note, section 16).
    retained = vec_json(world, "legacy/business-profile.json")
    retained_entry = retained["ucp"]["capabilities"][EXT][0]
    if retained_entry.get("version") != gen.EXT_VERSION_V0:
        out.append("the retained profile is not the 2026-12-06 one")
    lctx = {"deal_id": completed[EXT]["deal_id"], "sealed": retained_entry["config"]["sealed_terms"]["digest"],
            "terms": completed[EXT]["terms"]["digest"], "completed": completed, "protocol": "ucp.checkout",
            "mandate": vec_json(world, "legacy/ap2-checkout-mandate.json")["checkout_mandate"],
            "deal": lm.get("deal", {}).get("digest")}
    # Its records are attributed by the keys of that retained profile, as its sealed terms are (note, 6, 16).
    rkeys, rkids = retained["keys"], retained_entry["config"]["record_kids"]
    out += linked_records(world, "2026-12-06 deal", lm, completed[EXT]["terms"], lctx, ucp_entries(order),
                          lambda t: entry_of(order, t), rkeys, rkids)
    # Against today's sealed terms the old deal would fail; with no retained profile it is not checked.
    if not linked_records(world, "x", lm, completed[EXT]["terms"], dict(lctx, sealed=sealed_now), ucp_entries(order),
                          lambda t: entry_of(order, t), rkeys, rkids):
        out.append("the 2026-12-06 deal passes against today's sealed terms: the retained profile is not what decides")
    # With no profile retained from the checkout, the reader has only today's: its keys attribute the
    # records while the old key stays listed (note, 6, Attribution), and every check but the
    # sealed_terms comparison still applies.
    unretained = dict(lctx, sealed=None)
    out += linked_records(world, "2026-12-06 deal without a retained profile", lm, completed[EXT]["terms"], unretained,
                          ucp_entries(order), lambda t: entry_of(order, t), keys, kids)
    if unretained.get("notes") != ["2026-12-06 deal without a retained profile terms: sealed terms not checked"]:
        out.append(f"without a retained profile the reader does not say 'sealed terms not checked': {unretained.get('notes')}")
    # With no binding for the key at all, each record is unattributed, and nothing else fails.
    unbound = linked_records(world, "2026-12-06 deal with no key binding", lm, completed[EXT]["terms"],
                             dict(lctx, sealed=None), ucp_entries(order), lambda t: entry_of(order, t), [], [])
    if len(unbound) != 2 + len(ucp_entries(order)) or \
            any("not signed by a record key the business profile names" not in f for f in unbound):
        out.append(f"with no key binding the records are not reported unattributed only: {unbound[:2]}")
    return out


CHECKS: list[tuple[str, Callable[[World, Validator | None], list[str]]]] = [
    ("1 schema pattern", check_1_schema),
    ("2 profiles and authority", check_2_profiles),
    ("3 negotiation and selection", check_3_negotiation),
    ("4 composed validation", check_4_composed),
    ("5 AP2", check_5_ap2),
    ("6 webhooks", check_6_webhooks),
    ("7 order member", check_7_order),
    ("8 records, ARD, card", check_8_records),
    ("8b ML-DSA record keys", check_8b_mldsa_records),
    ("10 proof files", check_10_proofs),
    ("11 merchant card", check_11_card),
    ("12 ACP and 2026-12-06 deals", check_12_acp_legacy),
]


# ---------------------------------------------------------------------------
# Mutants (check 9). Each breaks one property, re-signing whatever it must so that only that property
# is broken; the named check must then report a finding containing the expected text.
# ---------------------------------------------------------------------------


def resign_webhook(w: World, name: str, edit: Callable[[dict], None] | None = None,
                   components: list[str] | None = None) -> None:
    b = body(w, name)
    if edit:
        edit(b)
    h = w["ex"][name]["headers"]
    w["ex"][name] = gen.webhook(b, h["Webhook-Id"], int(h["Webhook-Timestamp"]), components)


def resign_checkouts(w: World, edit: Callable[[dict], None]) -> None:
    """Edit both checkout responses, re-sign them, and re-sign the mandate over the new presented one."""
    from generate_ucp_adapter_vectors import _private_scalar, sign_checkout

    for name in CHECKOUTS:
        payload = {k: val for k, val in w["ex"][name].items() if k != "ap2"}
        edit(payload)
        w["ex"][name] = sign_checkout(payload, _private_scalar())
    w["ex"]["03-complete-checkout-request.json"]["ap2"]["checkout_mandate"] = gen.sign_mandate(w["ex"][CHECKOUTS[0]])


def add_capsule(w: World, name: str, cap: dict) -> dict:
    uri = gen.record_uri(name)
    w["vec"][f"capsules/{name}.json"] = json.dumps(cap).encode()
    manifest = vec_json(w, "manifest.json")
    manifest["served"][uri] = f"capsules/{name}.json"
    w["vec"]["manifest.json"] = json.dumps(manifest).encode()
    return gen.ref(cap, uri)


def m_requires_caps(w: World) -> None:
    w["schema"]["requires"]["capabilities"] = {CHECKOUT: {"min": "2026-08-25"}}


def m_wrong_host(w: World) -> None:
    w["ex"]["business-profile.json"]["ucp"]["capabilities"][EXT][0]["schema"] = \
        "https://evil.example/ucp/2026-12-06/schemas/evidence_link.json"


def m_service_host(w: World) -> None:
    w["ex"]["business-profile.json"]["ucp"]["services"]["dev.ucp.shopping"][0]["schema"] = "https://evil.example/x.json"


def m_no_record_kids(w: World) -> None:
    del w["ex"]["business-profile.json"]["ucp"]["capabilities"][EXT][0]["config"]["record_kids"]


def m_response_both_parents(w: World) -> None:
    w["ex"][CHECKOUTS[1]]["ucp"]["capabilities"][EXT][0]["extends"] = [CHECKOUT, ORDER]


def m_platform_one_parent(w: World) -> None:
    w["ex"]["platform-profile.json"]["ucp"]["capabilities"][EXT][0]["extends"] = CHECKOUT


def m_member_type(w: World) -> None:
    w["ex"][CHECKOUTS[1]][EXT]["deal_id"] = 7


def m_request_deal_id(w: World) -> None:
    w["ex"]["01-create-checkout-request.json"][EXT]["deal_id"] = gen.DEAL_ID


def m_terms_changed(w: World) -> None:
    """A terms-only change after consent, re-signed by the business: only the mandate match catches it."""
    from generate_ucp_adapter_vectors import _private_scalar, sign_checkout

    payload = {k: val for k, val in w["ex"][CHECKOUTS[1]].items() if k != "ap2"}
    payload[EXT]["terms"]["digest"] = "0" * 64
    w["ex"][CHECKOUTS[1]] = sign_checkout(payload, _private_scalar())


def m_other_mandate(w: World) -> None:
    other = copy.deepcopy(w["ex"][CHECKOUTS[0]])
    other["id"] = "chk_other"
    w["ex"]["03-complete-checkout-request.json"]["ap2"]["checkout_mandate"] = gen.sign_mandate(other)


def m_alg_none(w: World) -> None:
    """merchant_authorization signed with ES256 under a header that declares another algorithm."""
    from generate_ucp_adapter_vectors import KID, _private_scalar, sign_es256

    signed = w["ex"][CHECKOUTS[1]]
    header = gen.b64u(json.dumps({"alg": "none", "kid": KID}, separators=(",", ":")).encode("ascii"))
    payload = {k: val for k, val in signed.items() if k != "ap2"}
    r, s = sign_es256(_private_scalar(), f"{header}.{gen.b64u(jcs(payload))}".encode("ascii"))
    signed["ap2"]["merchant_authorization"] = f"{header}..{gen.b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def m_unknown_handler(w: World) -> None:
    w["ex"]["03-complete-checkout-request.json"]["payment"]["instruments"][0]["handler_id"] = "other_handler"


def m_body_byte(w: World) -> None:
    w["ex"][WEBHOOKS[0]]["body"] = w["ex"][WEBHOOKS[0]]["body"].replace('"currency":"USD"', '"currency":"EUR"')


def m_no_webhook_id(w: World) -> None:
    del w["ex"][WEBHOOKS[1]]["headers"]["Webhook-Id"]


def m_uncovered_agent(w: World) -> None:
    resign_webhook(w, WEBHOOKS[0], components=["@method", "@authority", "@path", "content-digest", "content-type"])


def m_signature_garbage(w: World) -> None:
    h = w["ex"][WEBHOOKS[0]]["headers"]
    h["Signature"] = h["Signature"][:10] + "!" + h["Signature"][10:]


def m_deal_id_changed(w: World) -> None:
    resign_webhook(w, WEBHOOKS[1], lambda b: b[EXT].__setitem__("deal_id", "deal-other"))


def m_records_removed(w: World) -> None:
    resign_webhook(w, WEBHOOKS[1], lambda b: b[EXT].__setitem__("records", []))


def m_pending_record(w: World) -> None:
    """A valid, signed record of the return while pending, listed against the completed return."""
    pending = copy.deepcopy(body(w, WEBHOOKS[1])["adjustments"][0])
    pending["status"] = "pending"
    cap = gen.capsule(f"{gen.DEAL_ID}-adj_1-pending", "2026-12-05T09:00:01Z",
                      {"type": "commerce.order_entry", "external_ref": gen.DEAL_ID, "response_digest": json_digest(pending)},
                      [gen.cite(vec_json(w, f"capsules/{gen.DEAL_ID}.json"))])
    ref = add_capsule(w, f"{gen.DEAL_ID}-adj_1-pending", cap)

    def edit(b: dict) -> None:
        for r in b[EXT]["records"]:
            if r["target"]["id"] == "adj_1":
                r["record"] = ref

    resign_webhook(w, WEBHOOKS[1], edit)


def m_deal_is_terms(w: World) -> None:
    """Both webhooks point their deal reference at the (valid, signed) standing terms capsule."""
    terms = w["ex"]["business-profile.json"]["ucp"]["capabilities"][EXT][0]["config"]["sealed_terms"]
    ref = {k: terms[k] for k in ("type", "digest_alg", "digest", "uri")}
    for name in WEBHOOKS:
        resign_webhook(w, name, lambda b: b[EXT].__setitem__("deal", ref))


def m_terms_not_sealed(w: World) -> None:
    """The checkout names a valid per-buyer terms capsule that does not cite the sealed terms."""
    terms_doc = vec_json(w, "terms-standing.json")
    cap = gen.capsule("terms-unlinked", gen.COMPLETED_AT,
                      {"type": "commerce.terms", "external_ref": gen.DEAL_ID, "response_digest": json_digest(terms_doc)})
    ref = {**add_capsule(w, "terms-unlinked", cap), "document_uri": f"{gen.SHOP}/terms/standing.json"}
    resign_checkouts(w, lambda c: c[EXT].__setitem__("terms", ref))


def m_wrong_type_citation(w: World) -> None:
    """A valid, signed return record whose citation has the deal's digest under another type."""
    old = vec_json(w, f"capsules/{gen.DEAL_ID}-adj_1.json")
    refs = [dict(r, type="other-artifact") for r in old["references"]]
    cap = gen.capsule(f"{gen.DEAL_ID}-adj_1-retyped", old["timestamp"],
                      {k: old["effect"][k] for k in ("type", "external_ref", "response_digest")}, refs)
    ref = add_capsule(w, f"{gen.DEAL_ID}-adj_1-retyped", cap)

    def edit(b: dict) -> None:
        for r in b[EXT]["records"]:
            if r["target"]["id"] == "adj_1":
                r["record"] = ref

    resign_webhook(w, WEBHOOKS[1], edit)


def deal_variant(w: World, name: str, references: list[dict] | None = None, **effect: str | None) -> None:
    """A valid, signed deal capsule with its effect or references changed, and every entry record re-made
    to cite it, so that only the deal's own property is broken."""
    old = vec_json(w, f"capsules/{gen.DEAL_ID}.json")
    fields = {k: v for k, v in old["effect"].items() if k not in ("status", "effect_attestation")}
    fields = {k: v for k, v in {**fields, **effect}.items() if v is not None}
    deal = gen.capsule(name, old["timestamp"], fields, old["references"] if references is None else references)
    deal_ref = add_capsule(w, name, deal)
    remade: dict[str, dict] = {}
    for entry in ("evt_2", "adj_1"):
        e = vec_json(w, f"capsules/{gen.DEAL_ID}-{entry}.json")
        cap = gen.capsule(f"{name}-{entry}", e["timestamp"], {k: v for k, v in e["effect"].items()
                                                              if k not in ("status", "effect_attestation")},
                          [gen.cite(deal)])
        remade[entry] = add_capsule(w, f"{name}-{entry}", cap)

    def edit(b: dict) -> None:
        b[EXT]["deal"] = deal_ref
        for r in b[EXT]["records"]:
            r["record"] = remade[r["target"]["id"]]

    for webhook_name in WEBHOOKS:
        resign_webhook(w, webhook_name, edit)


def deal_refs(w: World, edit: Callable[[list[dict]], list[dict]]) -> list[dict]:
    return edit(copy.deepcopy(vec_json(w, f"capsules/{gen.DEAL_ID}.json")["references"]))


def m_deal_wrong_mandate(w: World) -> None:
    deal_variant(w, "deal-wrong-mandate", references=deal_refs(w, lambda rs: [
        dict(r, digest=json_digest("another mandate")) if r["type"] == "ap2.checkout_mandate" else r for r in rs]))


def m_protocol_mismatch(w: World) -> None:
    deal_variant(w, "deal-protocol-mismatch", references=deal_refs(w, lambda rs: [
        dict(r, digest="0" * 64) if r["type"] == "ucp.checkout" else r for r in rs]))


def m_protocol_missing(w: World) -> None:
    deal_variant(w, "deal-protocol-missing", references=deal_refs(w, lambda rs: [r for r in rs if r["type"] != "ucp.checkout"]))


def m_protocol_doubled(w: World) -> None:
    deal_variant(w, "deal-protocol-doubled", references=deal_refs(w, lambda rs: rs + [
        dict(r, type="acp.checkout_session") for r in rs if r["type"] == "ucp.checkout"]))


def m_protocol_other(w: World) -> None:
    deal_variant(w, "deal-protocol-other", references=deal_refs(w, lambda rs: [
        dict(r, type="acp.checkout_session") if r["type"] == "ucp.checkout" else r for r in rs]))


def m_deal_request_digest(w: World) -> None:
    mandate = w["ex"]["03-complete-checkout-request.json"]["ap2"]["checkout_mandate"]
    deal_variant(w, "deal-request-digest", request_digest=json_digest(mandate))


def m_mixed_names(w: World) -> None:
    """A commerce.deal whose return record carries the 2026-12-06 name: the deal mixes the two sets."""
    old = vec_json(w, f"capsules/{gen.DEAL_ID}-adj_1.json")
    cap = gen.capsule(f"{gen.DEAL_ID}-adj_1-old-name", old["timestamp"],
                      {**{k: old["effect"][k] for k in ("external_ref", "response_digest")}, "type": "ucp.order_entry"},
                      old["references"])
    ref = add_capsule(w, f"{gen.DEAL_ID}-adj_1-old-name", cap)

    def edit(b: dict) -> None:
        for r in b[EXT]["records"]:
            if r["target"]["id"] == "adj_1":
                r["record"] = ref

    resign_webhook(w, WEBHOOKS[1], edit)


def v_approval_absent(w: World) -> None:
    deal_variant(w, "deal-no-approval", deal_refs(w, lambda rs: [r for r in rs if r["type"] != "ap2.checkout_mandate"]))
    w["expect_approval"] = "no approval proof"


def v_approval_other_type(w: World) -> None:
    deal_variant(w, "deal-approval-other-type", deal_refs(w, lambda rs: [
        dict(r, type="example.approval") if r["type"] == "ap2.checkout_mandate" else r for r in rs]))
    w["expect_approval"] = "unaccepted reference type 'example.approval' (Unresolved, informational)"


def m_deal_wrong_checkout(w: World) -> None:
    deal_variant(w, "deal-wrong-checkout", response_digest=json_digest({"id": "chk_other"}))


def m_return_removed(w: World) -> None:
    def edit(b: dict) -> None:
        b["adjustments"] = []
        b[EXT]["records"] = [r for r in b[EXT]["records"] if r["target"]["id"] != "adj_1"]

    resign_webhook(w, WEBHOOKS[1], edit)


def m_handler_not_in_platform(w: World) -> None:
    w["ex"]["platform-profile.json"]["ucp"]["payment_handlers"] = {}


def m_ard_uri_hostless(w: World) -> None:
    att = w["ex"]["ard-entry.json"]["trustManifest"]["attestations"][0]
    manifest = vec_json(w, "manifest.json")
    manifest["served"]["https://"] = manifest["served"][att["uri"]]
    w["vec"]["manifest.json"] = json.dumps(manifest).encode()
    att["uri"] = "https://"


def m_signature_short(w: World) -> None:
    w["ex"][WEBHOOKS[0]]["headers"]["Signature"] = "sig1=:A:"


def m_capsule_tampered(w: World) -> None:
    cap = vec_json(w, f"capsules/{gen.DEAL_ID}-adj_1.json")
    cap["timestamp"] = "2026-12-06T10:00:00Z"
    w["vec"][f"capsules/{gen.DEAL_ID}-adj_1.json"] = json.dumps(cap).encode()


def m_other_key(w: World) -> None:
    w["ex"]["business-profile.json"]["keys"][1]["x"] = gen.b64u(bytes(range(32)))


def m_ard_description(w: World) -> None:
    del w["ex"]["ard-entry.json"]["trustManifest"]["attestations"][0]["description"]


def m_commitment_canon(w: World) -> None:
    """A commitment declaring another canonicalization, its carrier digest updated to match."""
    c = vec_json(w, "commitment.json")
    c["sig"]["canon"] = "other"
    data = jcs(c)
    w["vec"]["commitment.json"] = data
    w["ex"]["ard-entry.json"]["trustManifest"]["attestations"][0]["digest"] = "sha256:" + hashlib.sha256(data).hexdigest()


def m_card_digest(w: World) -> None:
    w["ex"]["01-create-checkout-request.json"][EXT]["buyer_card"]["digest"] = "1" * 64


def m_terms_file(w: World) -> None:
    terms = vec_json(w, "terms-standing.json")
    terms["returns"]["window_days"] = 14
    w["vec"]["terms-standing.json"] = json.dumps(terms).encode()


def m_commitment_empty_checkpoint(w: World) -> None:
    """The current commitment re-signed with empty checkpoint bytes and their digest, its carrier
    digest updated: only V3's non-empty rule refuses it."""
    carriers = gen.carriers
    data = carriers.octets_of(carriers.commitment(carriers.T2, [("book-a", carriers.LATER)], empty_checkpoint=True))
    w["vec"]["commitment.json"] = data
    w["ex"]["ard-entry.json"]["trustManifest"]["attestations"][0]["digest"] = "sha256:" + hashlib.sha256(data).hexdigest()


def proof_name(entry: str) -> str:
    return f"proofs/{gen.DEAL_ID}{'' if entry == 'deal' else '-' + entry}.proofs.json"


def edit_proofs(w: World, entry: str, edit: Callable[[dict], None]) -> None:
    f = vec_json(w, proof_name(entry))
    edit(f)
    w["vec"][proof_name(entry)] = json.dumps(f).encode()


def restamp(w: World, *, receipts: Callable[[bytes, int], list[bytes]] | None = None, **log_extra: Any) -> None:
    """The delivery record's stamp rebuilt over the same log, with the log or Receipt changes a mutant
    makes; receipts get the new checkpoint and the stamped time."""
    ids = [vec_json(w, f"capsules/{n}.json")["capsule_id"] for n in
           ("terms-standing", gen.DEAL_ID, f"{gen.DEAL_ID}-evt_2", f"{gen.DEAL_ID}-adj_1")]
    log = gen.record_log([bytes.fromhex(i) for i in ids], **log_extra)
    t = gen.unix(gen.STAMPED_AT)
    made = receipts(log["checkpoint"], t) if receipts else [
        gen.witness_receipt(gen.WITNESS_A, log["checkpoint"], 2, 3, t),
        gen.witness_receipt(gen.WITNESS_B, log["checkpoint"], 0, 1, None)]
    edit_proofs(w, "evt_2", lambda f: f.__setitem__("stamps", [gen.stamp(log, 2, made)]))


def flip_last(text: str) -> str:
    raw = bytearray(b64u_decode(text))
    raw[-1] ^= 1
    return gen.b64u(bytes(raw))


def m_stamp_changed(w: World) -> None:
    edit_proofs(w, "evt_2", lambda f: f["stamps"][0].__setitem__("checkpoint", flip_last(f["stamps"][0]["checkpoint"])))


def m_stamp_other_record(w: World) -> None:
    deal = vec_json(w, proof_name("deal"))
    edit_proofs(w, "evt_2", lambda f: f.__setitem__("stamps", deal["stamps"]))


def m_receipt_damaged(w: World) -> None:
    edit_proofs(w, "evt_2", lambda f: f["stamps"][0]["receipts"].__setitem__(1, flip_last(f["stamps"][0]["receipts"][1])))


def m_untimed_only(w: World) -> None:
    edit_proofs(w, "evt_2", lambda f: f["stamps"][0].__setitem__("receipts", f["stamps"][0]["receipts"][1:]))


def m_receipt_private_label(w: World) -> None:
    restamp(w, receipts=lambda cp, t: [gen.witness_receipt(gen.WITNESS_A, cp, 2, 3, t),
                                       gen.witness_receipt(gen.WITNESS_B, cp, 0, 1, None, {1: -8, 395: 1, -65537: 1})])


def m_receipt_extra_claim(w: World) -> None:
    restamp(w, receipts=lambda cp, t: [gen.witness_receipt(gen.WITNESS_A, cp, 2, 3, t, {1: -8, 395: 1, 15: {6: t, 1: "x"}}),
                                       gen.witness_receipt(gen.WITNESS_B, cp, 0, 1, None)])


def m_receipt_kid(w: World) -> None:
    restamp(w, receipts=lambda cp, t: [gen.witness_receipt(gen.WITNESS_A, cp, 2, 3, t, {1: -8, 395: 1, 4: b"witness-a"})])


def m_checkpoint_extra_claim(w: World) -> None:
    restamp(w, claims_extra={"merchant_note": "busy week"})


def m_checkpoint_kid(w: World) -> None:
    restamp(w, kid=b"records-2026")


def m_checkpoint_cwt(w: World) -> None:
    restamp(w, cwt_extra={6: 1797000000})


def m_countersignature_copied(w: World) -> None:
    deal = vec_json(w, proof_name("deal"))
    edit_proofs(w, "evt_2", lambda f: f.__setitem__("countersignatures", deal["countersignatures"]))


def m_countersign_v1(w: World) -> None:
    cap = vec_json(w, f"capsules/{gen.DEAL_ID}-evt_2.json")
    cs = gen.countersign(gen.COUNTERSIGNER, cap["capsule_id"], gen.COUNTERSIGNED_AT, profile="countersign/v1")
    edit_proofs(w, "evt_2", lambda f: f.__setitem__("countersignatures", [cs]))


def m_countersignature_forged(w: World) -> None:
    edit_proofs(w, "evt_2", lambda f: f["countersignatures"][0].__setitem__("received_at", "2026-12-01T00:00:00Z"))


def m_proof_file_other_record(w: World) -> None:
    w["vec"][proof_name("evt_2")] = w["vec"][proof_name("deal")]


def m_proof_file_malformed(w: World) -> None:
    w["vec"][proof_name("evt_2")] = b"{"


def m_proof_file_extra(w: World) -> None:
    edit_proofs(w, "evt_2", lambda f: f.__setitem__("note", "delivered to the front door"))


def m_proof_file_gone(w: World) -> None:
    manifest = vec_json(w, "manifest.json")
    del manifest["served"][gen.proofs_uri(f"{gen.DEAL_ID}-evt_2")]
    w["vec"]["manifest.json"] = json.dumps(manifest).encode()


def m_request_reencoded(w: World) -> None:
    """The live request re-encoded with whitespace: the answer's request_digest is over other octets."""
    w["vec"]["evidence-request.json"] = json.dumps(json.loads(w["vec"]["evidence-request.json"]), indent=2).encode()


def m_approval_alg(w: World) -> None:
    deal_variant(w, "deal-approval-alg", deal_refs(w, lambda rs: [
        dict(r, digest_alg="SHA-384") if r["type"] == "ap2.checkout_mandate" else r for r in rs]))


def m_receipt_not_base64(w: World) -> None:
    edit_proofs(w, "evt_2", lambda f: f["stamps"][0]["receipts"].__setitem__(1, "not base64url!"))


def m_receipts_empty(w: World) -> None:
    edit_proofs(w, "evt_2", lambda f: f["stamps"][0].__setitem__("receipts", []))


def m_received_at_text(w: World) -> None:
    cap = vec_json(w, f"capsules/{gen.DEAL_ID}-evt_2.json")
    cs = gen.countersign(gen.COUNTERSIGNER, cap["capsule_id"], "left at the blue door, 3pm")
    edit_proofs(w, "evt_2", lambda f: f.__setitem__("countersignatures", [cs]))


def m_checkpoint_cadence(w: World) -> None:
    restamp(w, claims_extra={"cadence": "daily, after the shop closes"})


def m_checkpoint_iss(w: World) -> None:
    restamp(w, cwt_extra={1: "Example Shop, 12 Main Street"})


def m_receipt_iat_text(w: World) -> None:
    restamp(w, receipts=lambda cp, t: [gen.witness_receipt(gen.WITNESS_A, cp, 2, 3, None, {1: -8, 395: 1, 15: {6: "noon"}}),
                                       gen.witness_receipt(gen.WITNESS_B, cp, 0, 1, None)])


def m_delivered_proofs_link(w: World) -> None:
    """The delivered snapshot links the delivery's record to the deal's proof file."""
    def edit(b: dict) -> None:
        b[EXT]["records"][0]["record"]["proofs"] = gen.proofs_uri(gen.DEAL_ID)

    resign_webhook(w, WEBHOOKS[0], edit)


def m_card_profile(w: World) -> None:
    """A card answer without profile, re-signed by the record key."""
    env = vec_json(w, "history-card.json")
    del env["profile"]
    env["sig"] = gen.record_key().sign(envelope_signing_input(env)).hex()
    w["vec"]["history-card.json"] = json.dumps(env).encode()


def m_card_duplicate_member(w: World) -> None:
    text = w["vec"]["history-card.json"].decode()
    w["vec"]["history-card.json"] = (text[:-1].rstrip().rstrip("}") + ', "issued_at": "2026-11-21T00:00:00Z"}').encode()


def m_acp_records_removed(w: World) -> None:
    w["ex"][ACP_EVENT]["data"][gen.ACP_MEMBER]["records"] = []


def m_legacy_terms_gone(w: World) -> None:
    manifest = vec_json(w, "manifest.json")
    del manifest["served"][gen.record_uri("legacy-terms-standing")]
    w["vec"]["manifest.json"] = json.dumps(manifest).encode()


def m_acp_entry_digest(w: World) -> None:
    rec = w["ex"][ACP_EVENT]["data"][gen.ACP_MEMBER]["records"][0]["record"]
    rec["digest"] = vec_json(w, f"capsules/acp-{gen.DEAL_ID}.json")["capsule_id"]


def m_acp_member_extra(w: World) -> None:
    w["ex"][ACP_EVENT]["data"][gen.ACP_MEMBER]["note"] = "free text"


def m_acp_duplicate_target(w: World) -> None:
    records = w["ex"][ACP_EVENT]["data"][gen.ACP_MEMBER]["records"]
    records.append(copy.deepcopy(records[0]))


def m_acp_target_kind(w: World) -> None:
    w["ex"][ACP_EVENT]["data"][gen.ACP_MEMBER]["records"][0]["target"]["kind"] = "refund"


def m_acp_currency(w: World) -> None:
    w["ex"][ACP_SESSION]["currency"] = "eur"
    rebuild_acp(w)


def m_acp_embedded_session(w: World) -> None:
    w["ex"][ACP_SESSION]["order"]["checkout_session_id"] = "cs_other"
    rebuild_acp(w)


def card_config(w: World) -> dict:
    return w["ex"]["business-profile.json"]["ucp"]["capabilities"][EXT][0]["config"]


def m_card_other_seller(w: World) -> None:
    card = gen.buyer_card()
    w["vec"]["history-card.json"] = json.dumps(gen.answer(gen.card_request(card, "history-card-publication"), card,
                                                          gen.label_key("another seller"), gen.CARD_ANSWERED_AT)).encode()


def m_card_signature(w: World) -> None:
    env = vec_json(w, "history-card.json")
    env["issued_at"] = "2026-11-21T00:00:00Z"
    w["vec"]["history-card.json"] = json.dumps(env).encode()


def m_card_gone(w: World) -> None:
    manifest = vec_json(w, "manifest.json")
    del manifest["served"][card_config(w)["history_card"]["uri"]]
    w["vec"]["manifest.json"] = json.dumps(manifest).encode()


def m_live_other_request(w: World) -> None:
    request = vec_json(w, "evidence-request.json")
    request["nonce"] = "buyer.example/2026-11-30/2"
    w["vec"]["evidence-request.json"] = json.dumps(request).encode()


def m_live_anchor(w: World) -> None:
    """A live answer under another anchor than the request pinned, re-signed by the record key."""
    env = vec_json(w, "evidence-answer.json")
    env["anchor"] = {"digest": "1" * 64}
    env["sig"] = gen.record_key().sign(envelope_signing_input(env)).hex()
    w["vec"]["evidence-answer.json"] = json.dumps(env).encode()


def m_checkpoint_sub(w: World) -> None:
    restamp(w, cwt_extra={2: "J. Smith, 12 Elm St"})


def m_checkpoint_iss_query(w: World) -> None:
    restamp(w, cwt_extra={1: "https://shop.example/?to=12-elm-st"})


def m_live_duplicate_anchor(w: World) -> None:
    """A conflicting anchor ahead of the signed one: a lenient parser keeps the last and still verifies."""
    text = w["vec"]["evidence-answer.json"].decode()
    w["vec"]["evidence-answer.json"] = ('{"anchor": {"digest": "' + "2" * 64 + '"}, ' + text.lstrip()[1:]).encode()


def m_live_not_json(w: World) -> None:
    w["vec"]["evidence-answer.json"] = b"<html>answer</html>"


def m_retained_key_rotated(w: World) -> None:
    """The retained profile no longer names the key the 2026-12-06 records were signed with."""
    p = vec_json(w, "legacy/business-profile.json")
    okp = next(k for k in p["keys"] if k.get("kty") == "OKP")
    okp.update(kid="records-rotated", x=gen.b64u(gen.raw_public(gen.label_key("rotated record key"))))
    p["ucp"]["capabilities"][EXT][0]["config"]["record_kids"] = ["records-rotated"]
    w["vec"]["legacy/business-profile.json"] = json.dumps(p).encode()


def m_unretained_terms_request_digest(w: World) -> None:
    """The legacy terms capsule re-made with a request_digest: refused even with no retained profile."""
    old = vec_json(w, "capsules/legacy-terms-standing.json")
    fields = {k: v for k, v in old["effect"].items() if k not in ("status", "effect_attestation")}
    cap = gen.capsule("legacy-terms-standing-rd", old["timestamp"], {**fields, "request_digest": "3" * 64},
                      old.get("references", []))
    terms_ref = add_capsule(w, "legacy-terms-standing-rd", cap)
    completed = vec_json(w, "legacy/04-complete-checkout-response.json")
    completed[EXT]["terms"] = {**completed[EXT]["terms"], **terms_ref}
    w["vec"]["legacy/04-complete-checkout-response.json"] = json.dumps(completed).encode()


def m_unretained_terms_cites(w: World) -> None:
    """The standing 2026-12-06 terms capsule re-made citing a record: refused with no retained profile."""
    old = vec_json(w, "capsules/legacy-terms-standing.json")
    deal = vec_json(w, f"capsules/legacy-{gen.DEAL_ID}.json")
    fields = {k: v for k, v in old["effect"].items() if k not in ("status", "effect_attestation")}
    cap = gen.capsule("legacy-terms-standing-cites", old["timestamp"], fields, [gen.cite(deal)])
    completed = vec_json(w, "legacy/04-complete-checkout-response.json")
    completed[EXT]["terms"] = {**completed[EXT]["terms"], **add_capsule(w, "legacy-terms-standing-cites", cap)}
    w["vec"]["legacy/04-complete-checkout-response.json"] = json.dumps(completed).encode()


def m_card_not_json(w: World) -> None:
    w["vec"]["history-card.json"] = b"<html>card</html>"


def v_card_retention(w: World) -> None:
    """A card answer carrying the optional retention commitment (interop-profile-v3 6.2), re-signed."""
    env = vec_json(w, "history-card.json")
    env["retention"] = {"digest": "4" * 64}
    env["sig"] = gen.record_key().sign(envelope_signing_input(env)).hex()
    w["vec"]["history-card.json"] = json.dumps(env).encode()


def v_card_only(w: World) -> None:
    del card_config(w)["evidence_requests"]


def v_evidence_only(w: World) -> None:
    del card_config(w)["history_card"]


def rebuild_acp(w: World) -> None:
    """Re-make the ACP deal over the session as it now is, and its entry record, so that a mutant of the
    session breaks only its own property."""
    session, data = w["ex"][ACP_SESSION], w["ex"][ACP_EVENT]["data"]
    terms = vec_json(w, "capsules/terms-standing.json")
    old = vec_json(w, f"capsules/acp-{gen.DEAL_ID}.json")
    deal = gen.capsule(f"acp-{gen.DEAL_ID}-remade", old["timestamp"],
                       {"type": "commerce.deal", "external_ref": gen.DEAL_ID, "response_digest": json_digest(session)},
                       [gen.cite(terms), gen.typed("acp.checkout_session", json_digest(session))])
    data[gen.ACP_MEMBER]["deal"] = add_capsule(w, f"acp-{gen.DEAL_ID}-remade", deal)
    e = vec_json(w, f"capsules/acp-{gen.DEAL_ID}-evt_2.json")
    entry = gen.capsule(f"acp-{gen.DEAL_ID}-remade-evt_2", e["timestamp"],
                        {k: v for k, v in e["effect"].items() if k not in ("status", "effect_attestation")}, [gen.cite(deal)])
    data[gen.ACP_MEMBER]["records"][0]["record"] = add_capsule(w, f"acp-{gen.DEAL_ID}-remade-evt_2", entry)


def m_acp_embedded_deal(w: World) -> None:
    w["ex"][ACP_SESSION]["order"][gen.ACP_MEMBER]["deal"] = w["ex"][ACP_EVENT]["data"][gen.ACP_MEMBER]["deal"]
    rebuild_acp(w)


def m_acp_other_error(w: World) -> None:
    w["ex"][ACP_SESSION]["status"] = "shipped"
    rebuild_acp(w)


def m_acp_session_id(w: World) -> None:
    w["ex"][ACP_EVENT]["data"]["checkout_session_id"] = "cs_other"


def m_acp_order_id(w: World) -> None:
    w["ex"][ACP_EVENT]["data"]["id"] = "ord_other"


def m_acp_ucp_protocol(w: World) -> None:
    """A valid ACP deal capsule whose protocol reference names UCP's checkout."""
    old = vec_json(w, f"capsules/acp-{gen.DEAL_ID}.json")
    refs = [dict(r, type="ucp.checkout") if r["type"] == "acp.checkout_session" else r for r in old["references"]]
    cap = gen.capsule(f"acp-{gen.DEAL_ID}-ucp-typed", old["timestamp"],
                      {k: v for k, v in old["effect"].items() if k not in ("status", "effect_attestation")}, refs)
    data = w["ex"][ACP_EVENT]["data"]
    data[gen.ACP_MEMBER]["deal"] = add_capsule(w, f"acp-{gen.DEAL_ID}-ucp-typed", cap)
    e = vec_json(w, f"capsules/acp-{gen.DEAL_ID}-evt_2.json")
    entry = gen.capsule(f"acp-{gen.DEAL_ID}-ucp-typed-evt_2", e["timestamp"],
                        {k: v for k, v in e["effect"].items() if k not in ("status", "effect_attestation")}, [gen.cite(cap)])
    data[gen.ACP_MEMBER]["records"][0]["record"] = add_capsule(w, f"acp-{gen.DEAL_ID}-ucp-typed-evt_2", entry)


def m_legacy_mixed(w: World) -> None:
    """The 2026-12-06 deal's return recorded under the new name: the deal mixes the two sets."""
    old = vec_json(w, f"capsules/legacy-{gen.DEAL_ID}-adj_1.json")
    cap = gen.capsule(f"legacy-{gen.DEAL_ID}-adj_1-new-name", old["timestamp"],
                      {"type": "commerce.order_entry", **{k: old["effect"][k] for k in ("external_ref", "response_digest")}},
                      old["references"])
    ref = add_capsule(w, f"legacy-{gen.DEAL_ID}-adj_1-new-name", cap)
    order = vec_json(w, "legacy/order.json")
    for r in order[EXT]["records"]:
        if r["target"]["id"] == "adj_1":
            r["record"] = ref
    w["vec"]["legacy/order.json"] = json.dumps(order).encode()


T = str(gen.unix(gen.STAMPED_AT))
STAMP_A = f"verified (witness-a, witnessed at {T}); log signature by the merchant's record key; receipt 0 witness-a verified at {T}"

MUTANTS: list[tuple[str, Callable[[World], None], str, str]] = [
    ("requires.capabilities declared", m_requires_caps, "1 schema pattern", "requires.capabilities"),
    ("extension schema URL on another host", m_wrong_host, "2 profiles and authority", "fails authority binding"),
    ("service schema URL on another host", m_service_host, "2 profiles and authority", "fails authority binding"),
    ("config without record_kids", m_no_record_kids, "2 profiles and authority", "business_config"),
    ("response names both parents", m_response_both_parents, "3 negotiation and selection", "declares"),
    ("platform declares one parent", m_platform_one_parent, "3 negotiation and selection", "both parents"),
    ("member deal_id not a string", m_member_type, "4 composed validation", "deal_id: 7 is not of type"),
    ("deal_id in a create request", m_request_deal_id, "4 composed validation", "'deal_id' was unexpected"),
    ("terms changed after consent, re-signed", m_terms_changed, "5 AP2", "consent and completion"),
    ("mandate of another checkout", m_other_mandate, "5 AP2", "does not embed"),
    ("merchant_authorization declares alg none", m_alg_none, "5 AP2", "not ES256"),
    ("instrument names an unknown handler", m_unknown_handler, "5 AP2", "not one the checkout offered"),
    ("platform does not declare the handler", m_handler_not_in_platform, "5 AP2", "not declared by both profiles"),
    ("webhook body byte changed", m_body_byte, "6 webhooks", "Content-Digest"),
    ("Webhook-Id missing", m_no_webhook_id, "6 webhooks", "Webhook-Id"),
    ("ucp-agent not covered, re-signed", m_uncovered_agent, "6 webhooks", "does not cover"),
    ("Signature byte sequence malformed", m_signature_garbage, "6 webhooks", "well-formed"),
    ("Signature one base64 character", m_signature_short, "6 webhooks", "unusable"),
    ("returned deal id changed, re-signed", m_deal_id_changed, "7 order member", "deal id differs"),
    ("returned records removed, re-signed", m_records_removed, "7 order member", "has no record"),
    ("pending-return record against the completed return", m_pending_record, "7 order member",
     "does not commit to the entry"),
    ("return and its record removed, re-signed", m_return_removed, "7 order member", "completed return"),
    ("deal reference points at the terms capsule", m_deal_is_terms, "8 records, ARD, card", "effect.type"),
    ("deal cites another mandate as its approval proof", m_deal_wrong_mandate, "8 records, ARD, card",
     "approval proof does not match"),
    ("deal protocol reference differs from response_digest", m_protocol_mismatch, "8 records, ARD, card",
     "does not equal response_digest"),
    ("deal protocol reference missing", m_protocol_missing, "8 records, ARD, card", "0 protocol references"),
    ("deal protocol reference doubled", m_protocol_doubled, "8 records, ARD, card", "2 protocol references"),
    ("deal protocol reference names ACP for a UCP purchase", m_protocol_other, "8 records, ARD, card",
     "not the carrying protocol"),
    ("2026-12-16 deal with the mandate in request_digest", m_deal_request_digest, "8 records, ARD, card",
     "carries a request_digest"),
    ("commerce.deal with a ucp.order_entry return", m_mixed_names, "8 records, ARD, card", "matching neither version"),
    ("deal capsule over another checkout", m_deal_wrong_checkout, "8 records, ARD, card",
     "does not commit to the completed checkout"),
    ("return record cites the deal under another type", m_wrong_type_citation, "8 records, ARD, card",
     "cite the deal capsule"),
    ("ARD attestation uri without a host", m_ard_uri_hostless, "8 records, ARD, card", "carrier entry"),
    ("checkout terms do not cite the sealed terms", m_terms_not_sealed, "8 records, ARD, card", "sealed terms"),
    ("record capsule tampered", m_capsule_tampered, "8 records, ARD, card", "disagree"),
    ("record key not the signer", m_other_key, "8 records, ARD, card", "record key"),
    ("ARD attestation without description", m_ard_description, "8 records, ARD, card", "carrier entry"),
    ("commitment canon not jcs, digest updated", m_commitment_canon, "8 records, ARD, card", "canon"),
    ("commitment checkpoint bytes empty, re-signed", m_commitment_empty_checkpoint, "8 records, ARD, card",
     "checkpoint bytes are empty"),
    ("buyer card digest changed", m_card_digest, "8 records, ARD, card", "buyer card pointer"),
    ("terms file changed", m_terms_file, "8 records, ARD, card", "terms file"),
    ("stamp's checkpoint changed", m_stamp_changed, "10 proof files", "evt_2: stamp 0 does not verify"),
    ("stamp from another record's proof file", m_stamp_other_record, "10 proof files", "not a stamp of this record"),
    ("damaged Receipt beside a passing one", m_receipt_damaged, "10 proof files", f"{STAMP_A}; receipt 1 does not verify;"),
    ("only the untimed Receipt", m_untimed_only, "10 proof files", "stamp 0 verified (witness-b, witnessed, no time)"),
    ("Receipt with a private-use label beside a passing one", m_receipt_private_label, "10 proof files",
     f"{STAMP_A}; receipt 1 does not verify (a protected label"),
    ("Receipt CWT_Claims carry more than iat", m_receipt_extra_claim, "10 proof files",
     "receipt 0 does not verify (CWT_Claims carry more than iat)"),
    ("Receipt kid not a key identifier", m_receipt_kid, "10 proof files", "kid is not a key identifier"),
    ("checkpoint claim outside CLL's Table 1", m_checkpoint_extra_claim, "10 proof files", "outside CLL's Table 1"),
    ("checkpoint kid not a key identifier", m_checkpoint_kid, "10 proof files", "checkpoint kid is not a key identifier"),
    ("checkpoint CWT_Claims carry more than iss and sub", m_checkpoint_cwt, "10 proof files", "more than iss and sub"),
    ("countersignature copied from another record", m_countersignature_copied, "10 proof files",
     "countersignature 0 does not verify (names another record)"),
    ("countersign/v1 offered as a countersignature", m_countersign_v1, "10 proof files", "does not verify (profile 'countersign/v1')"),
    ("countersignature member changed after signing", m_countersignature_forged, "10 proof files", "does not verify (signature)"),
    ("proof file about another record", m_proof_file_other_record, "10 proof files", "evt_2: proof file not usable: about another record"),
    ("proof file not JSON", m_proof_file_malformed, "10 proof files", "evt_2: proof file not usable: not JSON"),
    ("proof file with a free-text member", m_proof_file_extra, "10 proof files", "not of the record-proofs/1 form"),
    ("proof file cannot be fetched", m_proof_file_gone, "10 proof files", "evt_2: could not fetch it"),
    ("a valid card of another seller", m_card_other_seller, "11 merchant card", "not one of this merchant's record keys"),
    ("card answer changed after signing", m_card_signature, "11 merchant card", "signature does not verify"),
    ("card cannot be fetched", m_card_gone, "11 merchant card", "could not be fetched"),
    ("live answer to another request", m_live_other_request, "11 merchant card", "answers another request"),
    ("live request re-encoded with whitespace", m_request_reencoded, "11 merchant card", "answers another request"),
    ("live answer under another anchor, re-signed", m_live_anchor, "11 merchant card", "anchor is not the request's expected_pin"),
    ("checkpoint sub carries an address", m_checkpoint_sub, "10 proof files", "sub is not a log name"),
    ("checkpoint iss carries a query", m_checkpoint_iss_query, "10 proof files", "iss is not the merchant's HTTPS origin"),
    ("live answer with a repeated anchor", m_live_duplicate_anchor, "11 merchant card", "repeats a member name"),
    ("live answer that is not JSON", m_live_not_json, "11 merchant card", "live answer: the request or answer is not JSON"),
    ("retained profile no longer names the 2026-12-06 signer", m_retained_key_rotated, "12 ACP and 2026-12-06 deals",
     "not signed by a record key the business profile names"),
    ("2026-12-06 terms capsule with a request_digest", m_unretained_terms_request_digest, "12 ACP and 2026-12-06 deals",
     "without a retained profile terms: terms capsule carries a request_digest"),
    ("2026-12-06 standing terms citing a record", m_unretained_terms_cites, "12 ACP and 2026-12-06 deals",
     "without a retained profile terms: the standing terms capsule cites a record"),
    ("History card that is not JSON", m_card_not_json, "11 merchant card", "history card: no card (not an Evidence Request answer"),
    ("card answer without profile, re-signed", m_card_profile, "11 merchant card", "6.2 members"),
    ("card answer with a repeated member", m_card_duplicate_member, "11 merchant card", "not an Evidence Request answer"),
    ("approval proof under another digest algorithm", m_approval_alg, "8 records, ARD, card", "approval proof does not match"),
    ("malformed Receipt beside a passing one", m_receipt_not_base64, "10 proof files",
     f"{STAMP_A}; receipt 1 does not verify (not base64url)"),
    ("stamp with no Receipt", m_receipts_empty, "10 proof files", "one or more Receipts"),
    ("countersignature received_at carries free text", m_received_at_text, "10 proof files", "received_at is not a time"),
    ("checkpoint cadence carries free text", m_checkpoint_cadence, "10 proof files", "issued_at or cadence"),
    ("checkpoint iss is not an origin", m_checkpoint_iss, "10 proof files", "iss is not the merchant's HTTPS origin"),
    ("Receipt iat is text", m_receipt_iat_text, "10 proof files", "receipt 0 does not verify (iat is not a time)"),
    ("delivered snapshot links another record's proof file", m_delivered_proofs_link, "10 proof files",
     "05-webhook-delivered.json evt_2: proof file not usable: about another record"),
    ("ACP order event without records", m_acp_records_removed, "12 ACP and 2026-12-06 deals", "evt_2 has no record"),
    ("2026-12-06 terms capsule cannot be fetched", m_legacy_terms_gone, "12 ACP and 2026-12-06 deals",
     "2026-12-06 deal terms: does not resolve"),
    ("ACP entry reference names another capsule's digest", m_acp_entry_digest, "12 ACP and 2026-12-06 deals",
     "carried id and reference disagree"),
    ("ACP order member with an extra member", m_acp_member_extra, "12 ACP and 2026-12-06 deals",
     "fails with the member's location admitted"),
    ("ACP order names one target twice", m_acp_duplicate_target, "12 ACP and 2026-12-06 deals", "two records name one target"),
    ("ACP record target of an unknown kind", m_acp_target_kind, "12 ACP and 2026-12-06 deals", "fails with the member's location admitted"),
    ("ACP session in another currency", m_acp_currency, "12 ACP and 2026-12-06 deals", "is not the UCP purchase"),
    ("ACP embedded order names another session", m_acp_embedded_session, "12 ACP and 2026-12-06 deals",
     "embedded order's checkout_session_id"),
    ("ACP embedded order carries a deal reference", m_acp_embedded_deal, "12 ACP and 2026-12-06 deals",
     "carries a deal reference"),
    ("ACP session invalid outside the member", m_acp_other_error, "12 ACP and 2026-12-06 deals",
     "ACP's published schema rejects CheckoutSessionWithOrder"),
    ("ACP order event names another session", m_acp_session_id, "12 ACP and 2026-12-06 deals", "checkout_session_id"),
    ("ACP order event names another order", m_acp_order_id, "12 ACP and 2026-12-06 deals", "order id"),
    ("ACP deal's protocol reference names UCP", m_acp_ucp_protocol, "12 ACP and 2026-12-06 deals",
     "not the carrying protocol"),
    ("2026-12-06 deal with a commerce.order_entry return", m_legacy_mixed, "12 ACP and 2026-12-06 deals",
     "matching neither version"),
]


def v_query_target(w: World) -> None:
    """A webhook_url with a query, both webhooks sent there and signed over @query as well."""
    url = gen.WEBHOOK_URL + "?tenant=t1"
    w["ex"]["platform-profile.json"]["ucp"]["capabilities"][ORDER][0]["config"]["webhook_url"] = url
    for name in WEBHOOKS:
        h = w["ex"][name]["headers"]
        w["ex"][name] = gen.webhook(body(w, name), h["Webhook-Id"], int(h["Webhook-Timestamp"]),
                                    [*REQUIRED_WEBHOOK_COMPONENTS, "@query"], url)


# Valid variants: the named check must still pass on each.
POSITIVES: list[tuple[str, Callable[[World], None], str]] = [
    ("card answer with a retention commitment", v_card_retention, "11 merchant card"),
    ("query-bearing webhook target signed over @query", v_query_target, "6 webhooks"),
    ("deal with no approval proof", v_approval_absent, "8 records, ARD, card"),
    ("deal citing an approval proof of an unaccepted type", v_approval_other_type, "8 records, ARD, card"),
    ("History card without an Evidence Request endpoint", v_card_only, "11 merchant card"),
    ("Evidence Request endpoint without a History card", v_evidence_only, "11 merchant card"),
]


# ---------------------------------------------------------------------------
# Integrity and drift
# ---------------------------------------------------------------------------


def check_sums(directory: Path, own: frozenset[str] = frozenset()) -> list[str]:
    """SHA256SUMS lists every file in the directory but itself and the files named in own, once, with its digest."""
    out, listed = [], []
    label = directory.relative_to(ROOT) if directory.is_relative_to(ROOT) else directory
    for line in (directory / "SHA256SUMS").read_text().splitlines():
        digest, sep, name = line.partition("  ")
        if not sep or not re.fullmatch(r"[0-9a-f]{64}", digest):
            out.append(f"{label}/SHA256SUMS: malformed line {line!r}")
            continue
        listed.append(name)
        path = directory / name
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            out.append(f"{label}/SHA256SUMS: {name} does not match")
    present = sorted(p.relative_to(directory).as_posix() for p in directory.rglob("*")
                     if p.is_file() and p.name != "SHA256SUMS" and p.relative_to(directory).as_posix() not in own)
    if sorted(listed) != present:
        out.append(f"{label}/SHA256SUMS does not list exactly the files present")
    return out


def sums_self_test() -> list[str]:
    """The SHA256SUMS check fails when a row is removed (check 9)."""
    with tempfile.TemporaryDirectory() as tmp:
        copy_dir = Path(tmp) / "v"
        shutil.copytree(VECTORS, copy_dir)
        sums = copy_dir / "SHA256SUMS"
        sums.write_text("".join(sums.read_text().splitlines(keepends=True)[1:]))
        return [] if check_sums(copy_dir) else ["mutant SHA256SUMS row removed: check still passes"]


def check_drift() -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        ex_dir, vec_dir = Path(tmp) / "ex", Path(tmp) / "vec"
        vec_dir.mkdir()
        shutil.copy(VECTORS / "README.md", vec_dir / "README.md")
        gen.write(ex_dir, vec_dir)
        out = []
        for fresh_dir, committed_dir in ((ex_dir, EXAMPLES), (vec_dir, VECTORS)):
            fresh = {p.relative_to(fresh_dir).as_posix(): p.read_bytes() for p in fresh_dir.rglob("*") if p.is_file()}
            held = {p.relative_to(committed_dir).as_posix(): p.read_bytes() for p in committed_dir.rglob("*")
                    if p.is_file()}
            for name in sorted(set(fresh) | set(held)):
                if fresh.get(name) != held.get(name):
                    out.append(f"{committed_dir.relative_to(ROOT)}/{name} is not the generator's output")
        return out


def main() -> int:
    findings: list[str] = []
    findings += check_sums(VENDOR, frozenset({"README.md"}))  # README.md is this repository's, not upstream's
    findings += check_sums(ACP_VENDOR, frozenset({"README.md"}))
    findings += check_sums(VECTORS)
    findings += sums_self_test()
    findings += check_drift()
    binary = ucp_schema_binary()
    validator = None
    if binary is None:
        if os.environ.get("UCP_SCHEMA_REQUIRED") == "1":
            findings.append("ucp-schema not found and UCP_SCHEMA_REQUIRED=1")
        else:
            print("SKIP: ucp-schema not found; checks 2 (profile validation) and 4 skipped")
    else:
        validator = Validator(binary, json.loads(SCHEMA.read_text()))
    try:
        world = load_world()
        for name, fn in CHECKS:
            got = fn(world, validator)
            findings += [f"check {name}: {f}" for f in got]
            if not got:
                print(f"ok    check {name}")
        for label, mutate, target, expect in MUTANTS:
            if validator is None and target == "4 composed validation":
                print(f"SKIP  mutant {label} (needs ucp-schema)")
                continue
            w = copy.deepcopy(world)
            mutate(w)
            got = dict(CHECKS)[target](w, validator)
            if any(expect in f for f in got):
                print(f"ok    mutant {label} fails check {target}")
            else:
                findings.append(f"mutant {label}: check {target} did not report {expect!r} (got {got})")
        for label, vary, target in POSITIVES:
            w = copy.deepcopy(world)
            vary(w)
            got = dict(CHECKS)[target](w, validator)
            if got:
                findings.append(f"valid variant {label}: check {target} reported {got}")
            else:
                print(f"ok    valid variant {label} passes check {target}")
    finally:
        if validator is not None:
            validator.close()
    for f in findings:
        print(f"FAIL  {f}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
