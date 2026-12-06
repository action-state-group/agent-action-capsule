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
     business config validates against the extension schema, every schema
     URL passes UCP's authority derivation (run here on the advertised URL,
     with UCP's own accept and reject table as its test cases), and the
     record keys are Ed25519 keys in the business keys[];
  3. UCP's intersection algorithm on the two profiles, including one-parent
     and no-parent variants, and per-message capability selection;
  4. each message validates for its direction and operation against the
     schema composed for that operation, with ucp-schema 1.4.1;
  5. AP2: merchant_authorization, the synthetic mandate, the session match,
     the extension member unchanged from consent to completion, and the deal
     capsule's request_digest;
  6. webhooks: required headers, Content-Digest, covered components, the
     RFC 9421 signature under the key of the profile UCP-Agent names, the
     order and checkout ids, and the webhook_url;
  7. the order member: deal id and deal reference, record targets, and each
     record's commitment to its entry;
  8. capsules (recomputed capsule_id, Class 1 verify, producer signature,
     record key), the deal and terms commitments, the ARD entry and its
     commitment, and the buyer card;
  9. every check above fails on a mutation made for it (MUTANTS below).

It also checks vectors/ucp-extension/SHA256SUMS and
schemas/vendor/ucp/SHA256SUMS, and reruns the generator into a temporary
directory to confirm the committed files are its exact output.

Check 4 needs the ucp-schema binary (UCP_SCHEMA, or ucp-schema on PATH). When
it is absent the check is reported as skipped, unless UCP_SCHEMA_REQUIRED=1
(set in CI), which makes its absence a failure.

Usage:
    python3 schemas/check_ucp_extension_examples.py
Exit 0: every check passed. Exit 1: a finding was printed. Exit 2: a harness
error.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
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
REQUIRED_WEBHOOK_COMPONENTS = ("@method", "@authority", "@path", "ucp-agent", "content-digest", "content-type")
CARRIER_DESCRIPTION = "Answers evidence requests about its own records; verify the commitment, not this entry"

World = dict[str, Any]


# ---------------------------------------------------------------------------
# Loading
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


def b64u_decode(text: str) -> bytes:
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


# ---------------------------------------------------------------------------
# UCP rules reimplemented for the check
# ---------------------------------------------------------------------------


def authority_ok(name: str, url: str) -> bool:
    """UCP overview, Authority Binding, Derivation algorithm (lines 99-173 at the pin)."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return False
    if parts.scheme != "https" or parts.username is not None or parts.password is not None or not host:
        return False
    host = host.lower().rstrip(".")
    labels = host.split(".")
    if len(labels) < 2 or all(label.isdigit() for label in labels) or ":" in host:
        return False
    prefix = ".".join(reversed(labels))
    return name == prefix or name.startswith(prefix + ".")


# UCP's own table (overview lines 140-150): (name, host, accepted).
AUTHORITY_TABLE = (
    ("dev.ucp.shopping.checkout", "ucp.dev", True),
    ("dev.ucp.shopping.checkout", "shopping.ucp.dev", True),
    ("com.example.payments.installments", "example.com", True),
    ("com.example.pay", "pay.example.com", True),
    ("com.example.pay", "example.com", True),
    ("com.example.pay", "evil.example", False),
    ("dev.ucp.shopping.checkout", "evil.example", False),
    ("com.examplecorp.pay", "example.com", False),
    ("com.example.pay", "cdn.example.com", False),
)


def parents(entry: dict) -> list[str]:
    extends = entry.get("extends")
    if extends is None:
        return []
    return [extends] if isinstance(extends, str) else list(extends)


def intersect(business: dict, platform: dict) -> dict[str, dict]:
    """UCP overview, Intersection Algorithm (lines 1030-1060): shared names and versions, then prune
    extensions with no parent left, repeated until stable."""
    b, p = business["ucp"]["capabilities"], platform["ucp"]["capabilities"]
    shared: dict[str, dict] = {}
    for name, entries in b.items():
        versions = {e["version"] for e in p.get(name, [])}
        match = [e for e in entries if e["version"] in versions]
        if match:
            shared[name] = match[0]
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
        d = s.get("$defs", {}).get(parent)
        refs = [x.get("$ref") for x in (d or {}).get("allOf", [])]
        if f"{UCP_REMOTE}/{base}" not in refs:
            out.append(f"$defs[{parent}] does not compose {base} with allOf")
        members = [x.get("properties", {}) for x in (d or {}).get("allOf", [])]
        if not any(EXT in m for m in members):
            out.append(f"$defs[{parent}] adds no {EXT} member")
    return out


def check_2_profiles(world: World, v: Validator | None) -> list[str]:
    out = []
    for name, host, accepted in AUTHORITY_TABLE:
        if authority_ok(name, f"https://{host}/schema.json") != accepted:
            out.append(f"authority derivation disagrees with UCP's table on {name} at {host}")
    business, platform = world["ex"]["business-profile.json"], world["ex"]["platform-profile.json"]
    for label, profile in (("business", business), ("platform", platform)):
        for cap, entries in profile["ucp"]["capabilities"].items():
            for e in entries:
                if not authority_ok(cap, e.get("schema", "")):
                    out.append(f"{label} profile: {cap} schema URL {e.get('schema')} fails authority binding")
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


def selected(message: dict) -> dict[str, list[str]]:
    return {n: parents(e[0]) for n, e in message["ucp"]["capabilities"].items()}


def check_3_negotiation(world: World, _v: Validator | None) -> list[str]:
    out = []
    business, platform = world["ex"]["business-profile.json"], world["ex"]["platform-profile.json"]
    if set(intersect(business, platform)) != {CHECKOUT, ORDER, AP2, EXT}:
        out.append(f"intersection is {sorted(intersect(business, platform))}")
    for keep, expect in (({CHECKOUT, AP2, EXT}, True), ({ORDER, EXT}, True), ({EXT}, False)):
        p = copy.deepcopy(platform)
        p["ucp"]["capabilities"] = {n: e for n, e in p["ucp"]["capabilities"].items() if n in keep}
        if (EXT in intersect(business, p)) != expect:
            out.append(f"with only {sorted(keep - {EXT})} shared the extension is "
                       f"{'pruned' if expect else 'kept'}")
    want_checkout = {CHECKOUT: [], AP2: [CHECKOUT], EXT: [CHECKOUT]}
    for name in ("02-checkout-presented-response.json", "04-complete-checkout-response.json"):
        if selected(world["ex"][name]) != want_checkout:
            out.append(f"{name} declares {selected(world['ex'][name])}")
    for name in ("05-webhook-delivered.json", "06-webhook-returned.json"):
        body = json.loads(world["ex"][name]["body"])
        if selected(body) != {ORDER: [], EXT: [ORDER]}:
            out.append(f"{name} body declares {selected(body)}")
    return out


def op_local_profile(world: World) -> dict:
    """The platform profile restricted to the negotiated set of the checkout root (note, section 3)."""
    business, platform = world["ex"]["business-profile.json"], world["ex"]["platform-profile.json"]
    negotiated = intersect(business, platform)
    p = copy.deepcopy(platform)
    caps = {n: e for n, e in p["ucp"]["capabilities"].items() if n in negotiated and n != ORDER}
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
        ("02-checkout-presented-response.json", ex["02-checkout-presented-response.json"], ("--response", "--op", "update"), None),
        ("04-complete-checkout-response.json", ex["04-complete-checkout-response.json"], ("--response", "--op", "complete"), None),
    ]
    for name in ("05-webhook-delivered.json", "06-webhook-returned.json"):
        runs.append((name, json.loads(ex[name]["body"]), ("--response", "--op", "read"), None))
    for name, payload, args, prof in runs:
        code, msg = v.run(payload, *args, profile=prof)
        if code != 0:
            out.append(f"{name}: ucp-schema exit {code}: {msg}")
    return out


def check_5_ap2(world: World, _v: Validator | None) -> list[str]:
    out, ex = [], world["ex"]
    business, platform = ex["business-profile.json"], ex["platform-profile.json"]
    presented, completed = ex["02-checkout-presented-response.json"], ex["04-complete-checkout-response.json"]
    for name, signed in (("02", presented), ("04", completed)):
        header_b64, empty, sig_b64 = signed["ap2"]["merchant_authorization"].split(".")
        header = json.loads(b64u_decode(header_b64))
        key = key_by_kid(business["keys"], header.get("kid", ""))
        body = {k: val for k, val in signed.items() if k != "ap2"}
        message = f"{header_b64}.{gen.b64u(jcs(body))}".encode("ascii")
        if empty or not key or not es256_ok(key, message, b64u_decode(sig_b64)):
            out.append(f"{name}: merchant_authorization does not verify with the business key")
    mandate = ex["03-complete-checkout-request.json"]["ap2"]["checkout_mandate"]
    try:
        h, p, s = mandate.split(".")
        header = json.loads(b64u_decode(h))
        embedded = json.loads(b64u_decode(p))
    except ValueError:
        return out + ["checkout mandate is not a compact JWS"]
    key = key_by_kid(platform["keys"], header.get("kid", ""))
    if not key or not es256_ok(key, f"{h}.{p}".encode("ascii"), b64u_decode(s)):
        out.append("checkout mandate does not verify with the platform key")
    if b64u_decode(p) != jcs(presented):
        out.append("checkout mandate does not embed the response presented for consent")
    for field in ("id", "totals", "line_items", EXT):
        if embedded.get(field) != completed.get(field):
            out.append(f"mandate's embedded checkout differs from the session in {field}")
    if presented.get(EXT) != completed.get(EXT):
        out.append("extension member changed between consent and completion")
    deal = vec_json(world, f"capsules/{gen.DEAL_ID}.json")
    if deal.get("effect", {}).get("request_digest") != json_digest(mandate):
        out.append("deal capsule request_digest is not the JSON digest of the mandate string")
    return out


def signature_base(request: dict, components: list[str], params: str) -> str:
    return gen.signature_base(request["method"], request["target_uri"], request["headers"], components, params)


def check_6_webhooks(world: World, _v: Validator | None) -> list[str]:
    out, ex = [], world["ex"]
    business_url = ex["ard-entry.json"]["url"]
    business = ex["business-profile.json"]
    completed = ex["04-complete-checkout-response.json"]
    webhook_url = ex["platform-profile.json"]["ucp"]["capabilities"][ORDER][0]["config"]["webhook_url"]
    for name in ("05-webhook-delivered.json", "06-webhook-returned.json"):
        req = ex[name]
        h = {k.lower(): val for k, val in req["headers"].items()}
        if not h.get("webhook-id"):
            out.append(f"{name}: Webhook-Id missing")
        if not str(h.get("webhook-timestamp", "")).isdigit():
            out.append(f"{name}: Webhook-Timestamp missing or not a unix time")
        digest = "sha-256=:" + base64.b64encode(hashlib.sha256(req["body"].encode("utf-8")).digest()).decode() + ":"
        if h.get("content-digest") != digest:
            out.append(f"{name}: Content-Digest does not match the body bytes")
        sig_input = h.get("signature-input", "")
        if not sig_input.startswith("sig1=("):
            out.append(f"{name}: Signature-Input is not one sig1 entry")
            continue
        params = sig_input[len("sig1="):]
        components = [c.strip('"') for c in params[1:params.index(")")].split()]
        missing = [c for c in REQUIRED_WEBHOOK_COMPONENTS if c not in components]
        if missing:
            out.append(f"{name}: signature does not cover {missing}")
        kid = params.split('keyid="', 1)[1].split('"', 1)[0] if 'keyid="' in params else ""
        if h.get("ucp-agent") != f'profile="{business_url}"':
            out.append(f"{name}: UCP-Agent does not name the business the checkout was made with")
        key = key_by_kid(business["keys"], kid)
        sig = h.get("signature", "")
        raw = base64.b64decode(sig[len("sig1=:"):-1]) if sig.startswith("sig1=:") and sig.endswith(":") else b""
        if not key or not es256_ok(key, signature_base(req, components, params).encode("utf-8"), raw):
            out.append(f"{name}: RFC 9421 signature does not verify under the business key")
        body = json.loads(req["body"])
        if body.get("id") != completed.get("order", {}).get("id"):
            out.append(f"{name}: order id is not the one the completed checkout named")
        if body.get("checkout_id") != completed.get("id"):
            out.append(f"{name}: checkout_id is not the checkout's id")
        if req["target_uri"] != webhook_url:
            out.append(f"{name}: sent to {req['target_uri']}, not the platform's webhook_url")
    return out


def entry_of(body: dict, target: dict) -> list[dict]:
    pool = body.get("fulfillment", {}).get("events", []) if target["kind"] == "fulfillment_event" \
        else body.get("adjustments", [])
    return [e for e in pool if e.get("id") == target["id"]]


def check_7_order(world: World, _v: Validator | None) -> list[str]:
    out, ex = [], world["ex"]
    member = ex["04-complete-checkout-response.json"][EXT]
    delivered = json.loads(ex["05-webhook-delivered.json"]["body"])
    returned = json.loads(ex["06-webhook-returned.json"]["body"])
    deals = set()
    for name, body in (("delivered", delivered), ("returned", returned)):
        m = body.get(EXT, {})
        if m.get("deal_id") != member.get("deal_id"):
            out.append(f"{name}: deal id differs from the checkout's")
        deals.add(json.dumps(m.get("deal"), sort_keys=True))
        targets = [json.dumps(r["target"], sort_keys=True) for r in m.get("records", [])]
        if len(targets) != len(set(targets)):
            out.append(f"{name}: two records name one target")
        for r in m.get("records", []):
            found = entry_of(body, r["target"])
            if len(found) != 1:
                out.append(f"{name}: record target {r['target']} names {len(found)} entries")
                continue
            data = served(world, r["record"]["uri"])
            cap = json.loads(data) if data else {}
            eff = cap.get("effect", {})
            if eff.get("response_digest") != json_digest(found[0]):
                out.append(f"{name}: record for {r['target']['id']} does not commit to the entry as shown")
            if eff.get("external_ref") != member.get("deal_id"):
                out.append(f"{name}: record for {r['target']['id']} names another deal")
            cited = [x.get("digest") for x in cap.get("references", [])]
            if m.get("deal", {}).get("digest") not in cited:
                out.append(f"{name}: record for {r['target']['id']} does not cite the deal capsule")
    if len(deals) != 1:
        out.append("delivered and returned carry different deal capsules")
    if not entry_of(returned, {"kind": "fulfillment_event", "id": "evt_2"}):
        out.append("the delivery is not listed in the returned snapshot")
    return out


def capsule_refs(world: World) -> list[tuple[str, dict]]:
    ex = world["ex"]
    refs = [("sealed_terms", ex["business-profile.json"]["ucp"]["capabilities"][EXT][0]["config"]["sealed_terms"])]
    for name in ("02-checkout-presented-response.json", "04-complete-checkout-response.json"):
        refs.append((f"{name} terms", ex[name][EXT]["terms"]))
    for name in ("05-webhook-delivered.json", "06-webhook-returned.json"):
        m = json.loads(ex[name]["body"])[EXT]
        refs.append((f"{name} deal", m["deal"]))
        refs += [(f"{name} record {r['target']['id']}", r["record"]) for r in m["records"]]
    return refs


def verify_commitment(data: bytes) -> str | None:
    """evidence-commitment-carriers-v0 section 6, the checks a carrier-only reader runs (V2-V3)."""
    c = json.loads(data)
    if c.get("profile") != "evidence-commitment/1" or not isinstance(c.get("sig"), dict):
        return "not an evidence-commitment/1"
    key = load_der_public_key(base64.b64decode(c["spki"]))
    if not isinstance(key, Ed25519PublicKey):
        return "spki is not Ed25519"
    raw = key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    if raw.hex() != c.get("key_id"):
        return "key_id is not the spki's key"
    body = {k: val for k, val in c.items() if k != "sig"}
    if c["sig"].get("alg") != "Ed25519" or not verify_strict(raw, jcs(body), b64u_decode(c["sig"]["value"])):
        return "commitment signature does not verify"
    for staple in [c["checkpoint"], *c["history_cards"]]:
        if hashlib.sha256(base64.b64decode(staple["bytes"])).hexdigest() != staple["sha256"]:
            return "a stapled digest does not match its bytes"
    return None


def check_8_records(world: World, _v: Validator | None) -> list[str]:
    out, ex = [], world["ex"]
    business = ex["business-profile.json"]
    config = business["ucp"]["capabilities"][EXT][0]["config"]
    record_keys = {b64u_decode(k["x"]).hex() for kid in config["record_kids"]
                   if (k := key_by_kid(business["keys"], kid)) and k.get("kty") == "OKP"}
    for label, ref in capsule_refs(world):
        data = served(world, ref["uri"])
        if data is None:
            out.append(f"{label}: {ref['uri']} resolves to no committed capsule")
            continue
        cap = json.loads(data)
        cid = compute_capsule_id(cap)
        if not (cid == cap.get("capsule_id") == ref["digest"]):
            out.append(f"{label}: capsule_id, carried id and reference disagree")
        if not verify(cap).ok:
            out.append(f"{label}: capsule fails Class 1 verification")
        if verify_record_signature(cap)[0] != "authored":
            out.append(f"{label}: producer signature does not verify")
        if cap.get("key_id") not in record_keys:
            out.append(f"{label}: capsule is not signed by a record key the business profile names")
    for label, ref in capsule_refs(world):
        if "document_uri" in ref:
            terms_cap, doc = served(world, ref["uri"]), served(world, ref["document_uri"])
            if terms_cap is None or doc is None or \
                    json.loads(terms_cap)["effect"]["response_digest"] != json_digest(json.loads(doc)):
                out.append(f"{label}: terms file does not match the terms capsule")
    completed = ex["04-complete-checkout-response.json"]
    deal = vec_json(world, f"capsules/{gen.DEAL_ID}.json")
    if deal["effect"].get("response_digest") != json_digest(completed):
        out.append("deal capsule does not commit to the completed checkout")
    if deal["effect"].get("external_ref") != completed[EXT]["deal_id"]:
        out.append("deal capsule names another deal")
    if completed[EXT]["terms"]["digest"] not in [r.get("digest") for r in deal.get("references", [])]:
        out.append("deal capsule does not cite the terms capsule")
    ard = ex["ard-entry.json"]
    if ard.get("url") != gen.BUSINESS_PROFILE_URL or ard.get("type") != "application/json":
        out.append("ARD entry's artifact is not the business profile")
    atts = ard.get("trustManifest", {}).get("attestations", [])
    if len(atts) != 1 or set(atts[0]) != {"type", "uri", "mediaType", "digest", "description"} \
            or atts[0].get("description") != CARRIER_DESCRIPTION or atts[0].get("type") != "evidence-commitment/1" \
            or atts[0].get("mediaType") != "application/json":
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
    if completed[EXT].get("buyer_card") != pointer:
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
# Mutants (check 9): each breaks one thing; the named check must then fail.
# ---------------------------------------------------------------------------


def set_body(world: World, name: str, edit: Callable[[dict], None]) -> None:
    body = json.loads(world["ex"][name]["body"])
    edit(body)
    world["ex"][name]["body"] = json.dumps(body, separators=(",", ":"), sort_keys=True)


def m_requires_caps(w: World) -> None:
    w["schema"]["requires"]["capabilities"] = {CHECKOUT: {"min": "2026-08-25"}}


def m_wrong_host(w: World) -> None:
    w["ex"]["business-profile.json"]["ucp"]["capabilities"][EXT][0]["schema"] = \
        "https://evil.example/ucp/2026-12-06/schemas/evidence_link.json"


def m_no_record_kids(w: World) -> None:
    del w["ex"]["business-profile.json"]["ucp"]["capabilities"][EXT][0]["config"]["record_kids"]


def m_response_both_parents(w: World) -> None:
    w["ex"]["04-complete-checkout-response.json"]["ucp"]["capabilities"][EXT][0]["extends"] = [CHECKOUT, ORDER]


def m_member_type(w: World) -> None:
    w["ex"]["04-complete-checkout-response.json"][EXT]["deal_id"] = 7


def m_request_deal_id(w: World) -> None:
    w["ex"]["01-create-checkout-request.json"][EXT]["deal_id"] = gen.DEAL_ID


def m_terms_changed(w: World) -> None:
    """A terms-only change after consent, re-signed by the business: only the mandate match catches it."""
    from generate_ucp_adapter_vectors import _private_scalar, sign_checkout

    completed = w["ex"]["04-complete-checkout-response.json"]
    body = {k: val for k, val in completed.items() if k != "ap2"}
    body[EXT]["terms"]["digest"] = "0" * 64
    w["ex"]["04-complete-checkout-response.json"] = sign_checkout(body, _private_scalar())


def m_other_mandate(w: World) -> None:
    other = copy.deepcopy(w["ex"]["02-checkout-presented-response.json"])
    other["id"] = "chk_other"
    w["ex"]["03-complete-checkout-request.json"]["ap2"]["checkout_mandate"] = gen.sign_mandate(other)


def m_body_byte(w: World) -> None:
    w["ex"]["05-webhook-delivered.json"]["body"] = w["ex"]["05-webhook-delivered.json"]["body"].replace(
        '"currency":"USD"', '"currency":"EUR"')


def m_no_webhook_id(w: World) -> None:
    del w["ex"]["06-webhook-returned.json"]["headers"]["Webhook-Id"]


def m_uncovered_agent(w: World) -> None:
    h = w["ex"]["05-webhook-delivered.json"]["headers"]
    h["Signature-Input"] = h["Signature-Input"].replace(' "ucp-agent"', "")


def m_deal_id_changed(w: World) -> None:
    set_body(w, "06-webhook-returned.json", lambda b: b[EXT].__setitem__("deal_id", "deal-other"))


def m_pending_return(w: World) -> None:
    set_body(w, "06-webhook-returned.json", lambda b: b["adjustments"][0].__setitem__("status", "pending"))


def m_capsule_tampered(w: World) -> None:
    cap = json.loads(w["vec"][f"capsules/{gen.DEAL_ID}-adj_1.json"])
    cap["timestamp"] = "2026-12-02T10:00:00Z"
    w["vec"][f"capsules/{gen.DEAL_ID}-adj_1.json"] = json.dumps(cap).encode()


def m_other_key(w: World) -> None:
    w["ex"]["business-profile.json"]["keys"][1]["x"] = gen.b64u(bytes(range(32)))


def m_ard_description(w: World) -> None:
    del w["ex"]["ard-entry.json"]["trustManifest"]["attestations"][0]["description"]


def m_card_digest(w: World) -> None:
    w["ex"]["01-create-checkout-request.json"][EXT]["buyer_card"]["digest"] = "1" * 64


def m_terms_file(w: World) -> None:
    terms = json.loads(w["vec"]["terms-standing.json"])
    terms["returns"]["window_days"] = 14
    w["vec"]["terms-standing.json"] = json.dumps(terms).encode()


MUTANTS: list[tuple[str, Callable[[World], None], str]] = [
    ("requires.capabilities declared", m_requires_caps, "1 schema pattern"),
    ("schema URL on another host", m_wrong_host, "2 profiles and authority"),
    ("config without record_kids", m_no_record_kids, "2 profiles and authority"),
    ("response names both parents", m_response_both_parents, "3 negotiation and selection"),
    ("member deal_id not a string", m_member_type, "4 composed validation"),
    ("deal_id in a create request", m_request_deal_id, "4 composed validation"),
    ("terms changed after consent, re-signed", m_terms_changed, "5 AP2"),
    ("mandate of another checkout", m_other_mandate, "5 AP2"),
    ("webhook body byte changed", m_body_byte, "6 webhooks"),
    ("Webhook-Id missing", m_no_webhook_id, "6 webhooks"),
    ("ucp-agent not covered", m_uncovered_agent, "6 webhooks"),
    ("returned deal id changed", m_deal_id_changed, "7 order member"),
    ("pending return against a completed record", m_pending_return, "7 order member"),
    ("record capsule tampered", m_capsule_tampered, "8 records, ARD, card"),
    ("record key not the signer", m_other_key, "8 records, ARD, card"),
    ("ARD attestation without description", m_ard_description, "8 records, ARD, card"),
    ("buyer card digest changed", m_card_digest, "8 records, ARD, card"),
    ("terms file changed", m_terms_file, "8 records, ARD, card"),
]


# ---------------------------------------------------------------------------
# Integrity and drift
# ---------------------------------------------------------------------------


def check_sums(directory: Path) -> list[str]:
    out = []
    for line in (directory / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ", 1)
        path = directory / name
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            out.append(f"{directory.relative_to(ROOT)}/SHA256SUMS: {name} does not match")
    return out


def check_drift() -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        ex_dir, vec_dir = Path(tmp) / "ex", Path(tmp) / "vec"
        if (VECTORS / "README.md").is_file():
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
    findings += check_sums(VENDOR)
    findings += check_sums(VECTORS)
    findings += check_drift()
    binary = ucp_schema_binary()
    required = os.environ.get("UCP_SCHEMA_REQUIRED") == "1"
    validator = None
    if binary is None:
        if required:
            findings.append("ucp-schema not found and UCP_SCHEMA_REQUIRED=1")
        else:
            print("SKIP: ucp-schema not found; checks 2 (profile validation) and 4 skipped")
    else:
        validator = Validator(binary, load_world()["schema"])
    try:
        world = load_world()
        for name, fn in CHECKS:
            got = fn(world, validator)
            findings += [f"check {name}: {f}" for f in got]
            if not got:
                print(f"ok    check {name}")
        for label, mutate, target in MUTANTS:
            if validator is None and target == "4 composed validation":
                print(f"SKIP  mutant {label} (needs ucp-schema)")
                continue
            w = copy.deepcopy(world)
            mutate(w)
            fn = dict(CHECKS)[target]
            if fn(w, validator):
                print(f"ok    mutant {label} fails check {target}")
            else:
                findings.append(f"mutant {label}: check {target} still passes")
    finally:
        if validator is not None:
            validator.close()
    for f in findings:
        print(f"FAIL  {f}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
