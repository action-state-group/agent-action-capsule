#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""
check_ucp_extension_examples.py

Checks the end-to-end example of docs/interop/ucp-extension.md (section 12):
schemas/ucp-extension-v0.json, schemas/examples/ucp-extension/ and
vectors/ucp-extension/, against UCP release v2026-08-25 at commit 87dd4b1f,
vendored in schemas/vendor/ucp/.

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
     record key), each capsule's role in the note's section 6 table, the deal
     capsule resolved through the order's reference, citations matched as
     whole references, the terms chain, per-buyer locators on the checkout
     endpoint's origin, the
     ARD entry and its commitment, and the buyer card;
  9. every check above fails on a mutation made for it, with the expected
     diagnostic (MUTANTS below), and passes on valid variants (POSITIVES).

It also checks vectors/ucp-extension/SHA256SUMS and
schemas/vendor/ucp/SHA256SUMS against the files present, and reruns the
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
    from agent_action_capsule._ed25519_strict import verify_strict
    from agent_action_capsule.canonical import compute_capsule_id, jcs, json_digest
    from agent_action_capsule.producer_envelope import verify_record_signature
    from agent_action_capsule.verify import verify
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
SCHEMA = ROOT / "schemas" / "ucp-extension-v0.json"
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
    examples = {p.name: json.loads(p.read_text()) for p in sorted(EXAMPLES.glob("*.json"))}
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
    for kid in (config or {}).get("record_kids", []):
        key = key_by_kid(business["keys"], kid)
        if not key or key.get("kty") != "OKP" or key.get("crv") != "Ed25519":
            out.append(f"record_kids names {kid}, not an Ed25519 key in the business keys[]")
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


def origin(url: str) -> tuple[str, int] | None:
    return https_origin(url)


def role_findings(label: str, role: str, cap: dict, world: World) -> list[str]:
    """The note's section 6 table: what each capsule commits to."""
    out, eff = [], cap.get("effect", {})
    completed = world["ex"][CHECKOUTS[1]]
    deal_id = completed[EXT]["deal_id"]
    sealed = world["ex"]["business-profile.json"]["ucp"]["capabilities"][EXT][0]["config"]["sealed_terms"]["digest"]
    cited = [(r.get("type"), r.get("digest_alg"), r.get("digest")) for r in cap.get("references", [])]
    if cap.get("spec_version") != WIRE_VERSION:
        out.append(f"{label}: spec_version is not {WIRE_VERSION}")
    if eff.get("status") != "confirmed" or "response_digest" not in eff:
        out.append(f"{label}: effect is not a confirmed effect with a response_digest")
    want_type = {"terms": "ucp.terms", "deal": "ucp.deal", "entry": "ucp.order_entry"}[role]
    if eff.get("type") != want_type:
        out.append(f"{label}: effect.type is {eff.get('type')!r}, not {want_type}")
    if role == "terms":
        standing = cap.get("capsule_id") == sealed
        if standing and ("external_ref" in eff or cited):
            out.append(f"{label}: the standing terms capsule names a deal or cites a record")
        if not standing and (eff.get("external_ref") != deal_id or cited != [capsule_key(sealed)]):
            out.append(f"{label}: per-buyer terms capsule does not name the deal and cite the sealed terms")
        if "request_digest" in eff:
            out.append(f"{label}: terms capsule carries a request_digest")
    elif role == "deal":
        mandate = world["ex"]["03-complete-checkout-request.json"]["ap2"]["checkout_mandate"]
        if eff.get("external_ref") != deal_id:
            out.append(f"{label}: deal capsule names another deal")
        if eff.get("request_digest") != json_digest(mandate):
            out.append(f"{label}: deal capsule request_digest is not the JSON digest of the mandate string")
        if eff.get("response_digest") != json_digest(completed):
            out.append(f"{label}: deal capsule does not commit to the completed checkout")
        if capsule_key(completed[EXT]["terms"]["digest"]) not in cited:
            out.append(f"{label}: deal capsule does not cite the checkout's terms capsule")
    else:
        deal = body(world, WEBHOOKS[0])[EXT]["deal"]["digest"]
        if eff.get("external_ref") != deal_id or "request_digest" in eff or capsule_key(deal) not in cited:
            out.append(f"{label}: order entry record does not name the deal and cite the deal capsule")
    return out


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
    for staple in [c["checkpoint"], *c["history_cards"]]:
        if hashlib.sha256(base64.b64decode(staple["bytes"], validate=True)).hexdigest() != staple["sha256"]:
            return "a stapled digest does not match its bytes"
    return None


def check_8_records(world: World, _v: Validator | None) -> list[str]:
    out, ex = [], world["ex"]
    business = ex["business-profile.json"]
    config = business["ucp"]["capabilities"][EXT][0]["config"]
    record_keys = {b64u_decode(k["x"]).hex() for kid in config["record_kids"]
                   if (k := key_by_kid(business["keys"], kid)) and k.get("kty") == "OKP"}
    for label, role, ref in capsule_refs(world):
        cap = served_json(world, ref["uri"])
        if cap is None:
            out.append(f"{label}: {ref['uri']} resolves to no committed capsule")
            continue
        if not (compute_capsule_id(cap) == cap.get("capsule_id") == ref["digest"]):
            out.append(f"{label}: capsule_id, carried id and reference disagree")
        if not verify(cap).ok:
            out.append(f"{label}: capsule fails Class 1 verification")
        if verify_record_signature(cap)[0] != "authored":
            out.append(f"{label}: producer signature does not verify")
        if cap.get("key_id") not in record_keys:
            out.append(f"{label}: capsule is not signed by a record key the business profile names")
        out += role_findings(label, role, cap, world)
        if role == "terms" and cap.get("capsule_id") != config["sealed_terms"]["digest"]:
            # The checkout endpoint: the endpoints of the service that carries the checkout capability.
            service = business["ucp"]["services"].get(CHECKOUT.rsplit(".", 1)[0], [])
            endpoints = {origin(e["endpoint"]) for e in service} - {None}
            if origin(ref["uri"]) not in endpoints or origin(ref.get("document_uri", "")) not in endpoints:
                out.append(f"{label}: per-buyer terms locator is not on the checkout endpoint's origin (unresolved)")
        if role == "terms":
            doc = served_json(world, ref.get("document_uri", ""))
            if doc is None or cap.get("effect", {}).get("response_digest") != json_digest(doc):
                out.append(f"{label}: terms file does not match the terms capsule")
    ard = ex["ard-entry.json"]
    if ard.get("url") != gen.BUSINESS_PROFILE_URL or ard.get("type") != "application/json":
        out.append("ARD entry's artifact is not the business profile")
    atts = ard.get("trustManifest", {}).get("attestations", [])
    if len(atts) != 1 or set(atts[0]) != {"type", "uri", "mediaType", "digest", "description"} \
            or atts[0].get("description") != CARRIER_DESCRIPTION or atts[0].get("type") != "evidence-commitment/1" \
            or atts[0].get("mediaType") != "application/json" or origin(atts[0].get("uri", "")) is None:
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


CHECKS: list[tuple[str, Callable[[World, Validator | None], list[str]]]] = [
    ("1 schema pattern", check_1_schema),
    ("2 profiles and authority", check_2_profiles),
    ("3 negotiation and selection", check_3_negotiation),
    ("4 composed validation", check_4_composed),
    ("5 AP2", check_5_ap2),
    ("6 webhooks", check_6_webhooks),
    ("7 order member", check_7_order),
    ("8 records, ARD, card", check_8_records),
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


def add_capsule(w: World, name: str, cap: dict, uri: str | None = None) -> dict:
    uri = uri or gen.record_uri(name)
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
                      {"type": "ucp.order_entry", "external_ref": gen.DEAL_ID, "response_digest": json_digest(pending)},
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
                      {"type": "ucp.terms", "external_ref": gen.DEAL_ID, "response_digest": json_digest(terms_doc)})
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


def deal_variant(w: World, name: str, **effect: str) -> None:
    """Both webhooks point at a valid, signed ucp.deal capsule with one effect field changed."""
    old = vec_json(w, f"capsules/{gen.DEAL_ID}.json")
    fields = {k: old["effect"][k] for k in ("type", "external_ref", "request_digest", "response_digest")}
    cap = gen.capsule(name, old["timestamp"], {**fields, **effect}, old["references"])
    ref = add_capsule(w, name, cap)
    for webhook_name in WEBHOOKS:
        resign_webhook(w, webhook_name, lambda b: b[EXT].__setitem__("deal", ref))


def m_deal_wrong_mandate(w: World) -> None:
    deal_variant(w, "deal-wrong-mandate", request_digest=json_digest("another mandate"))


def m_deal_wrong_checkout(w: World) -> None:
    deal_variant(w, "deal-wrong-checkout", response_digest=json_digest({"id": "chk_other"}))


def per_buyer_terms(w: World, uri: str, doc_uri: str) -> None:
    """The checkout names a valid per-buyer terms capsule citing the sealed terms, at the given locators."""
    sealed = vec_json(w, "capsules/terms-standing.json")
    cap = gen.capsule("terms-buyer", gen.COMPLETED_AT,
                      {"type": "ucp.terms", "external_ref": gen.DEAL_ID,
                       "response_digest": json_digest(vec_json(w, "terms-standing.json"))}, [gen.cite(sealed)])
    manifest = vec_json(w, "manifest.json")
    manifest["served"][doc_uri] = "terms-standing.json"
    w["vec"]["manifest.json"] = json.dumps(manifest).encode()
    ref = {**add_capsule(w, "terms-buyer", cap, uri), "document_uri": doc_uri}
    resign_checkouts(w, lambda c: c[EXT].__setitem__("terms", ref))


def m_per_buyer_other_origin(w: World) -> None:
    per_buyer_terms(w, "https://terms.example/terms-buyer.json", "https://terms.example/buyer.json")


def m_per_buyer_other_service(w: World) -> None:
    """The foreign origin is another service the business advertises, not the checkout's."""
    w["ex"]["business-profile.json"]["ucp"]["services"]["com.example.terms"] = [
        {"version": "2026-08-25", "transport": "rest", "endpoint": "https://terms.example/api"}]
    m_per_buyer_other_origin(w)


def m_per_buyer_ambiguous_uri(w: World) -> None:
    """A locator a WHATWG parser reads as evil.example while urlsplit reads shop.example."""
    per_buyer_terms(w, "https://evil.example\\@shop.example/records/terms-buyer.json",
                    "https://evil.example\\@shop.example/terms/buyer.json")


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
    ("deal capsule over another mandate", m_deal_wrong_mandate, "8 records, ARD, card", "request_digest is not"),
    ("deal capsule over another checkout", m_deal_wrong_checkout, "8 records, ARD, card",
     "does not commit to the completed checkout"),
    ("return record cites the deal under another type", m_wrong_type_citation, "8 records, ARD, card",
     "cite the deal capsule"),
    ("per-buyer terms on another origin", m_per_buyer_other_origin, "8 records, ARD, card", "origin"),
    ("per-buyer terms on another advertised service's origin", m_per_buyer_other_service, "8 records, ARD, card",
     "origin"),
    ("per-buyer terms locator with backslash and userinfo", m_per_buyer_ambiguous_uri, "8 records, ARD, card",
     "origin"),
    ("ARD attestation uri without a host", m_ard_uri_hostless, "8 records, ARD, card", "carrier entry"),
    ("checkout terms do not cite the sealed terms", m_terms_not_sealed, "8 records, ARD, card", "sealed terms"),
    ("record capsule tampered", m_capsule_tampered, "8 records, ARD, card", "disagree"),
    ("record key not the signer", m_other_key, "8 records, ARD, card", "record key"),
    ("ARD attestation without description", m_ard_description, "8 records, ARD, card", "carrier entry"),
    ("commitment canon not jcs, digest updated", m_commitment_canon, "8 records, ARD, card", "canon"),
    ("buyer card digest changed", m_card_digest, "8 records, ARD, card", "buyer card pointer"),
    ("terms file changed", m_terms_file, "8 records, ARD, card", "terms file"),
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
    ("query-bearing webhook target signed over @query", v_query_target, "6 webhooks"),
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
