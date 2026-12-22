#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""
check_acp_extension_examples.py

Checks the end-to-end example of docs/interop/acp-extension.md (section 12),
version 2026-12-22: schemas/acp-extension-v1.json, schemas/examples/acp-extension/
and vectors/acp-extension/, against ACP 2026-04-17 at commit 7fdd78df, vendored
in schemas/vendor/acp/.

The records, proof files and card answers are checked by the UCP extension's
checker (schemas/check_ucp_extension_examples.py): the same record function,
proof-file results and answer tie, so both notes' records have one set of
checks. This file adds what ACP changes. Checks, numbered as the note's
section 12 numbers them:

  1. the extension schema, its shared shapes taken from the UCP extension's
     schema by $ref, and each carried member against its definition at its
     location;
  2. the evidence profile (form, record keys, URL tokens) and the discovery
     document (a DiscoveryResponse naming the extension and nothing about the
     merchant);
  3. negotiation: the versioned name in the request and in every declaration;
  4. every message against ACP's published JSON Schema as published and with
     the member's location admitted, and the order event's envelope;
  5. the checkout: the profile from create on, the card offered on update and
     echoed, profile, deal_id and terms fixed from the first response the
     agent may complete from, the presented member at completion, and no
     approval proof;
  6. the orders: both events join the completed session, the delivered event
     and the completed return;
  7. the records, by the UCP checker's record function, with the profile
     fetched at each event's receipt, and commerce.* names only;
  8. attribution: a session party's, a third party's ("merchant named by the
     presenter"), no profile, another profile, rotation and revocation, and
     ML-DSA record keys in an evidence profile;
  9. access: private locators on the ACP API's origin, a per-buyer terms case;
 10. proof files, the merchant's History card and live answer, and the ARD
     entry with its commitment;
 11. every check fails on a mutation made for it (MUTANTS), and passes on
     valid variants (POSITIVES);
 12. the committed files are exactly the generator's output.

It also checks vectors/acp-extension/SHA256SUMS and
schemas/vendor/acp/SHA256SUMS.

Usage:
    python3 schemas/check_acp_extension_examples.py
Exit 0: every check passed. Exit 1: a finding was printed. Exit 2: a harness
error.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "schemas"))

try:
    import check_ucp_extension_examples as ucp
    import generate_acp_extension_examples as agen
    import generate_ucp_extension_examples as gen
    import jsonschema
    from agent_action_capsule import cosekey
    from agent_action_capsule.canonical import json_digest
    from referencing import Registry, Resource
except ImportError as exc:  # pragma: no cover - harness error
    print(f"HARNESS ERROR: missing dependency: {exc}", file=sys.stderr)
    sys.exit(2)

EXAMPLES = agen.EXAMPLES
VECTORS = agen.VECTORS
SCHEMA = ROOT / "schemas" / "acp-extension-v1.json"
UCP_SCHEMA = ucp.SCHEMA
ACP_VENDOR = ucp.ACP_VENDOR
MEMBER = agen.MEMBER
SESSIONS = ("02-create-response.json", "04-update-response.json", "06-complete-response.json")
EVENTS = ("07-order-event-delivered.json", "08-order-event-returned.json")
CREATE, UPDATE, COMPLETE_REQ, COMPLETED = ("01-create-request.json", "03-update-request.json",
                                           "05-complete-request.json", "06-complete-response.json")
# Statuses from which the agent may call completeCheckoutSession (RFC-CHK section 4.4).
COMPLETABLE = ("ready_for_payment", "authentication_required")
# The members of the order the profile freezes (note, section 5).
FROZEN = ("profile", "deal_id", "terms")
TOKEN = re.compile(r"[0-9a-f]{32,}")
THIRD_PARTY = "signed by a key in this profile; merchant named by the presenter"
SHARED = ("buyer_card", "deal_id", "terms_ref", "order_member", "business_config")

World = dict[str, Any]


# ---------------------------------------------------------------------------
# Loading and helpers
# ---------------------------------------------------------------------------


def load_world() -> World:
    examples = {p.relative_to(EXAMPLES).as_posix(): json.loads(p.read_text()) for p in sorted(EXAMPLES.rglob("*.json"))}
    vectors = {p.relative_to(VECTORS).as_posix(): p.read_bytes() for p in sorted(VECTORS.rglob("*")) if p.is_file()}
    return {"schema": json.loads(SCHEMA.read_text()), "ex": examples, "vec": vectors}


def registry(world: World) -> Registry:
    """This extension's schema and the UCP extension's, by their $id, resolved offline."""
    ours, theirs = world["schema"], json.loads(UCP_SCHEMA.read_text())
    return Registry().with_resources([(s["$id"], Resource.from_contents(s)) for s in (ours, theirs)])


def ext_errors(world: World, name: str, instance: Any) -> list[str]:
    """Errors of ``instance`` against this extension's ``$defs/name``."""
    v = jsonschema.Draft202012Validator({"$ref": f"{world['schema']['$id']}#/$defs/{name}"}, registry=registry(world))
    return sorted(f"{'/'.join(map(str, e.absolute_path)) or '/'}: {e.message[:120]}" for e in v.iter_errors(instance))


def served(world: World, uri: str) -> bytes | None:
    return ucp.served(world, uri)


def served_json(world: World, uri: str) -> Any:
    data = served(world, uri)
    return None if data is None else json.loads(data)


def origin(url: str) -> str | None:
    """The https origin of a URL, the default port made explicit; None for anything else, including a
    port that is not 1 to 65535 (port 0 is not the default port)."""
    parts = urlsplit(url) if isinstance(url, str) else None
    if parts is None or parts.scheme != "https" or not parts.hostname:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port is not None and not 0 < port < 65536:
        return None
    return f"https://{parts.hostname.lower()}:{443 if port is None else port}"


def first_completable(world: World) -> dict:
    """The member of the first response from which the agent may complete the session (note, 5)."""
    for name in SESSIONS[:-1]:
        s = world["ex"][name]
        if s.get("status") in COMPLETABLE:
            return s.get(MEMBER, {})
    return {}


def profile_url(world: World) -> str | None:
    """The evidence profile's URL, as the first response the agent may complete from names it (note, 4)."""
    return first_completable(world).get("profile")


def receipt_profile(world: World, at: str) -> dict:
    """The profile at the session's URL as a reader fetches it at ``at`` (note, 4: fetched again at
    every receipt): the last version the manifest says that URL served from a time not after ``at``."""
    url = profile_url(world) or ""
    history = ucp.vec_json(world, "manifest.json").get("profile_versions", {})
    if history.get("url") != url:
        return served_json(world, url) or {}
    versions = [v for v in history.get("versions", []) if v["from"] <= at]
    if not versions:
        return {}
    return json.loads(world["vec"].get(max(versions, key=lambda v: v["from"])["file"], b"{}"))


def checkout_profile(world: World) -> dict:
    """The profile as the agent fetched it when the completed session was returned."""
    return receipt_profile(world, gen.COMPLETED_AT)


def keys_of(profile: dict) -> tuple[list[dict], list[str]]:
    return profile.get("keys", []), profile.get("config", {}).get("record_kids", [])


def record_key_hexes(profile: dict) -> set[str]:
    return ucp.record_key_candidates(*keys_of(profile))[0]


def event_time(world: World, name: str) -> str:
    """When the agent received an order event, as the manifest records it."""
    return ucp.vec_json(world, "manifest.json")["received_at"][name]


def third_party_report(cap: dict, profile: dict) -> str:
    """What a reader that was not a party to the session reports for a record and a profile it was
    handed (note, section 4): never "the merchant's"."""
    if ucp.record_attribution_finding(cap, *keys_of(profile)) is None:
        return THIRD_PARTY
    return "unattributed"


# ---------------------------------------------------------------------------
# Check 1: the schema and the members against it
# ---------------------------------------------------------------------------


def check_1_schema(world: World) -> list[str]:
    out, schema = [], world["schema"]
    try:
        jsonschema.Draft202012Validator.check_schema(schema)
    except jsonschema.SchemaError as exc:
        return [f"the extension schema is not a valid JSON Schema: {exc.message[:100]}"]
    if schema.get("name") != agen.EXT_NAME or schema.get("$id") != agen.EXT_SCHEMA:
        out.append("the schema's name or $id is not the extension's")
    ucp_id = json.loads(UCP_SCHEMA.read_text())["$id"]
    for shape in SHARED:
        if f'"{ucp_id}#/$defs/{shape}"' not in json.dumps(schema):
            out.append(f"the schema does not take {shape} from the UCP extension's schema")
    # A shape both schemas name is this schema's $ref to the UCP one, never a second definition.
    ucp_defs = set(json.loads(UCP_SCHEMA.read_text())["$defs"])
    if own := sorted(n for n in set(schema["$defs"]) & ucp_defs
                     if set(schema["$defs"][n]) - {"title", "description"} != {"$ref"}
                     or schema["$defs"][n]["$ref"] != f"{ucp_id}#/$defs/{n}"):
        out.append(f"the schema redefines the UCP extension's {own}")
    ex = world["ex"]
    places = [(UPDATE, "request_member", ex[UPDATE].get(MEMBER))]
    places += [(n, "session_member", ex[n].get(MEMBER)) for n in SESSIONS]
    places += [(f"{COMPLETED} order", "embedded_order_member", ex[COMPLETED].get("order", {}).get(MEMBER))]
    places += [(n, "order_member", ex[n]["data"].get(MEMBER)) for n in EVENTS]
    for label, name, member in places:
        if member is None:
            out.append(f"{label}: no {MEMBER} member")
        elif errors := ext_errors(world, name, member):
            out.append(f"{label}: the member fails $defs/{name}: {errors[0]}")
    for name in (CREATE, COMPLETE_REQ):
        if MEMBER in ex[name]:
            out.append(f"{name} carries the member")
    return out


# ---------------------------------------------------------------------------
# Check 2: the evidence profile and the discovery document (note, sections 3, 4)
# ---------------------------------------------------------------------------


def public_addresses(profile: dict, url: str | None) -> list[tuple[str, str]]:
    config = profile.get("config", {})
    out = [("profile", url or "")]
    out += [("sealed_terms uri", config.get("sealed_terms", {}).get("uri", "")),
            ("sealed_terms document_uri", config.get("sealed_terms", {}).get("document_uri", ""))]
    if "history_card" in config:
        out.append(("history_card uri", config["history_card"].get("uri", "")))
    if "evidence_requests" in config:
        out.append(("evidence_requests uri", config["evidence_requests"].get("uri", "")))
    return out


def check_2_profile_discovery(world: World) -> list[str]:
    out, ex = [], world["ex"]
    url = profile_url(world)
    api = ex["acp.json"].get("api_base_url", "")
    if url is None or origin(url) is None or origin(url) != origin(api):
        out.append("the session's profile URL is not on the ACP API's origin")
    versions = ucp.vec_json(world, "manifest.json").get("profile_versions", {}).get("versions", [])
    profiles = [("served", served_json(world, url or ""))]
    profiles += [(f"from {v['from']}", json.loads(world["vec"][v["file"]])) for v in versions]
    for label, profile in profiles:
        if profile is None:
            out.append(f"the evidence profile ({label}) cannot be fetched")
            continue
        if errors := ext_errors(world, "evidence_profile", profile):
            out.append(f"the evidence profile ({label}) fails $defs/evidence_profile: {errors[0]}")
        out += [f"the evidence profile ({label}): {f}" for f in ucp.record_kid_findings(*keys_of(profile))]
        # The fixture can show a token's length; drawing it at random is the merchant's (note, 4).
        for name, address in public_addresses(profile, url):
            path = urlsplit(address).path if isinstance(address, str) else ""
            if not TOKEN.search(path):
                out.append(f"the evidence profile ({label}): {name} carries no token of 128 bits")
    disc = ex["acp.json"]
    errors = ucp.acp_errors(json.loads((ACP_VENDOR / "schema.agentic_checkout.json").read_text()), "DiscoveryResponse", disc)
    if errors:
        out.append(f"acp.json is not a DiscoveryResponse: {errors[0][0] or '/'}: {errors[0][1][:100]}")
    entries = [e for e in disc.get("capabilities", {}).get("extensions", []) if str(e.get("name", "")).startswith(
        "org.agentactioncapsule.evidence_link")]
    if len(entries) != 1 or entries[0] != {"name": agen.EXT_NAME, "spec": agen.EXT_SPEC, "schema": agen.EXT_SCHEMA}:
        out.append("acp.json does not list the extension by its versioned name, spec and schema alone")
    text = json.dumps(disc)
    secret = [url or "", "record_kids", "sealed_terms"]
    for _, profile in profiles:
        secret += [a for _, a in public_addresses(profile or {}, None) if a]
        secret += [k.get(m) for k in (profile or {}).get("keys", []) for m in ("kid", "x", "pub") if k.get(m)]
    if any(s and s in text for s in secret) or TOKEN.search(text):
        out.append("acp.json names something of the merchant's (its profile, keys, terms or card)")
    return out


# ---------------------------------------------------------------------------
# Check 3: negotiation (note, section 3)
# ---------------------------------------------------------------------------


def check_3_negotiation(world: World) -> list[str]:
    out, ex = [], world["ex"]
    asked = ex[CREATE].get("capabilities", {}).get("extensions", [])
    if agen.EXT_NAME not in asked:
        out.append("the create request does not list the extension's versioned name (an unversioned name is not this extension's)")
    want = agen.declaration()
    for name in SESSIONS:
        decl = [e for e in ex[name].get("capabilities", {}).get("extensions", [])
                if str(e.get("name", "")).startswith("org.agentactioncapsule.evidence_link")]
        if len(decl) != 1 or decl[0].get("name") != want["name"] or set(decl[0].get("extends", [])) != set(want["extends"]) \
                or decl[0].get("schema") != want["schema"]:
            out.append(f"{name} does not declare the versioned extension with its four extends paths")
    return out


# ---------------------------------------------------------------------------
# Check 4: ACP's published schema, as published and with the member admitted (note, section 2, row 5)
# ---------------------------------------------------------------------------

# file -> (JS-CHK $def, the paths where the member is, the $def admitted there)
MESSAGES = {
    CREATE: ("CheckoutSessionCreateRequest", set()),
    "02-create-response.json": ("CheckoutSession", {""}),
    UPDATE: ("CheckoutSessionUpdateRequest", {""}),
    "04-update-response.json": ("CheckoutSession", {""}),
    COMPLETE_REQ: ("CheckoutSessionCompleteRequest", set()),
    COMPLETED: ("CheckoutSessionWithOrder", {"", "order"}),
}
ADMIT = {"CheckoutSessionCreateRequest": "request_member", "CheckoutSessionUpdateRequest": "request_member",
         "CheckoutSessionBase": "session_member", "Order": "order_member"}


def admitted_schema(world: World) -> dict:
    s = json.loads((ACP_VENDOR / "schema.agentic_checkout.json").read_text())
    for target, ours in ADMIT.items():
        s["$defs"][target]["properties"][MEMBER] = {"$ref": f"{world['schema']['$id']}#/$defs/{ours}"}
    return s


def jschk_errors(schema: dict, ref: str, instance: Any, reg: Registry | None = None) -> list[tuple[str, str]]:
    root = {"$ref": f"#/$defs/{ref}", "$defs": schema["$defs"]}
    v = jsonschema.Draft202012Validator(root, registry=reg) if reg else jsonschema.Draft202012Validator(root)
    return sorted(("/".join(map(str, e.absolute_path)), e.message) for e in v.iter_errors(instance))


def check_4_acp_schema(world: World) -> list[str]:
    out, ex = [], world["ex"]
    published = json.loads((ACP_VENDOR / "schema.agentic_checkout.json").read_text())
    admitted, reg = admitted_schema(world), registry(world)
    unexpected = f"'{MEMBER}' was unexpected"
    cases = [(name, ref, ex[name], places) for name, (ref, places) in MESSAGES.items()]
    cases += [(name, "Order", ex[name].get("data", {}), {""}) for name in EVENTS]
    for name, ref, instance, places in cases:
        errors = jschk_errors(published, ref, instance)
        others = [e for e in errors if unexpected not in e[1]]
        if others:
            out.append(f"{name}: ACP's published schema rejects {ref} at {others[0][0] or '/'}: {others[0][1][:100]}")
        if {e[0] for e in errors if unexpected in e[1]} != places:
            out.append(f"{name}: ACP's published schema does not reject the member exactly where it is")
        if bad := jschk_errors(admitted, ref, instance, reg):
            out.append(f"{name}: {ref} fails with the member's location admitted: {bad[0][0] or '/'}: {bad[0][1][:100]}")
    for name in EVENTS:
        event = ex[name]
        if set(event) != {"type", "data"} or not isinstance(event.get("type"), str):
            out.append(f"{name}: the envelope is not an OAS-WH WebhookEvent (type and data only)")
        if any(k not in event.get("data", {}) for k in ucp.EVENT_DATA_ORDER_REQUIRED) or event["data"].get("type") != "order":
            out.append(f"{name}: data is not an OAS-WH EventDataOrder")
    return out


# ---------------------------------------------------------------------------
# Check 5: the checkout (note, section 5)
# ---------------------------------------------------------------------------


def check_5_checkout(world: World) -> list[str]:
    out, ex = [], world["ex"]
    url = ex[SESSIONS[0]].get(MEMBER, {}).get("profile")
    if url is None or any(ex[n].get(MEMBER, {}).get("profile") != url for n in SESSIONS):
        out.append("a session response does not name the profile, from the create response on")
    card = ucp.vec_json(world, "buyer-card.json")
    if card != gen.buyer_card():
        out.append("buyer-card.json is not the committed standard_history/5 card")
    if len({ex[n].get("id") for n in SESSIONS}) != 1:
        out.append("the session responses name more than one session")
    pointer = ex[UPDATE].get(MEMBER, {}).get("buyer_card")
    # The create request carries no pointer, so the create response echoes none (note, 5).
    if "buyer_card" in ex[SESSIONS[0]].get(MEMBER, {}):
        out.append("the create response echoes a card no request offered")
    if pointer is None:
        if any("buyer_card" in ex[n].get(MEMBER, {}) for n in SESSIONS):
            out.append("a session echoes a card the update request did not offer")
    elif pointer != gen.card_pointer(card):
        out.append("the card pointer does not name the committed card")
    elif pointer.get("form") not in checkout_profile(world).get("config", {}).get("card_forms", []):
        out.append(f"the card pointer's form {pointer.get('form')!r} is not one the profile lists")
    # Responses up to the completion, in order: from the first completable one on, the frozen members hold.
    frozen = first_completable(world)
    if not all(k in frozen for k in FROZEN):
        out.append("no response the agent may complete from carries profile, deal_id and terms")
    seen = False
    for name in SESSIONS:
        member = ex[name].get(MEMBER, {})
        seen = seen or ex[name].get("status") in COMPLETABLE
        if seen and any(member.get(k) != frozen.get(k) for k in FROZEN):
            out.append(f"{name}: profile, deal_id or terms changed after the first response the agent may complete from")
    presented = ex[SESSIONS[-2]].get(MEMBER)
    if ex[COMPLETED].get(MEMBER) != presented:
        out.append("the completed session does not carry the presented member")
    if presented is not None and pointer is not None and presented.get("buyer_card") != pointer:
        out.append("the presented member does not echo the card pointer offered on update")
    if ex[COMPLETED].get("status") != "completed":
        out.append("the completed session's status is not completed")
    deal = served_json(world, ex[EVENTS[0]]["data"].get(MEMBER, {}).get("deal", {}).get("uri", "")) or {}
    if (got := ucp.approval(deal, None)) != "no approval proof":
        out.append(f"the ACP deal reads {got!r}, not 'no approval proof'")
    return out


# ---------------------------------------------------------------------------
# Check 6: the orders and the join (note, section 6)
# ---------------------------------------------------------------------------


def check_6_orders(world: World) -> list[str]:
    out, ex = [], world["ex"]
    completed = ex[COMPLETED]
    order = completed.get("order", {})
    if order.get("checkout_session_id") != completed.get("id"):
        out.append("the embedded order's checkout_session_id is not the session's id")
    if order.get(MEMBER) != {"deal_id": completed.get(MEMBER, {}).get("deal_id")}:
        out.append("the embedded order's member is not the session's deal id alone")
    deals = set()
    for name in EVENTS:
        data = ex[name].get("data", {})
        member = data.get(MEMBER, {})
        if data.get("id") != order.get("id"):
            out.append(f"{name}: the order id is not the one the completed session named")
        if data.get("checkout_session_id") != completed.get("id"):
            out.append(f"{name}: checkout_session_id is not the session's id")
        if member.get("deal_id") != completed.get(MEMBER, {}).get("deal_id"):
            out.append(f"{name}: the deal id is not the session's")
        deals.add(json.dumps(member.get("deal"), sort_keys=True))
        events = [e for f in data.get("fulfillments", []) for e in f.get("events", [])]
        if not any(e.get("id") == "evt_2" and e.get("type") == "delivered" for e in events):
            out.append(f"{name}: the delivered fulfillment event is not listed")
    if len(deals) != 1:
        out.append("the two events name different deal capsules")
    returns = [a for a in ex[EVENTS[1]].get("data", {}).get("adjustments", []) if a.get("type") == "return"]
    if len(returns) != 1 or returns[0].get("status") != "completed":
        out.append("the returned event does not carry one completed return")
    return out


# ---------------------------------------------------------------------------
# Check 7: the records (note, section 7; UCP-EXT section 6)
# ---------------------------------------------------------------------------


def context(world: World, member: dict) -> dict:
    session = world["ex"][COMPLETED]
    return {"deal_id": session.get(MEMBER, {}).get("deal_id"),
            "sealed": checkout_profile(world).get("config", {}).get("sealed_terms", {}).get("digest"),
            "terms": session.get(MEMBER, {}).get("terms", {}).get("digest"), "completed": session,
            "protocol": "acp.checkout_session", "mandate": None, "deal": member.get("deal", {}).get("digest")}


def event_records(world: World, name: str, keys: list[dict] | None = None, kids: list[str] | None = None,
                  ctx: dict | None = None) -> list[str]:
    data = world["ex"][name]["data"]
    member = data.get(MEMBER, {})
    if keys is None:
        keys, kids = keys_of(receipt_profile(world, event_time(world, name)))
    return ucp.linked_records(world, name, member, world["ex"][COMPLETED].get(MEMBER, {}).get("terms", {}),
                              ctx if ctx is not None else context(world, member), ucp.acp_entries(data),
                              lambda t: ucp.acp_entry_of(data, t), keys, kids or [])


def linked_capsules(world: World, name: str) -> list[dict]:
    member = world["ex"][name]["data"].get(MEMBER, {})
    refs = [world["ex"][COMPLETED].get(MEMBER, {}).get("terms"), member.get("deal")]
    refs += [r.get("record") for r in member.get("records", [])]
    return [c for c in (served_json(world, (r or {}).get("uri", "")) for r in refs) if c is not None]


def record_cap(world: World, name: str, target_id: str) -> dict:
    """The capsule an order event links for one entry, chosen by the entry's id."""
    member = world["ex"][name]["data"].get(MEMBER, {})
    ref = next((r.get("record") for r in member.get("records", []) if r.get("target", {}).get("id") == target_id), None)
    return served_json(world, (ref or {}).get("uri", "")) or {}


def check_7_records(world: World) -> list[str]:
    out = []
    for name in EVENTS:
        out += event_records(world, name)
        # The 2026-12-06 names imply UCP: an ACP deal's records are commerce.* throughout (note, 7).
        if any(ucp.record_version(c) != gen.EXT_VERSION for c in linked_capsules(world, name)):
            out.append(f"{name}: a record of the ACP deal carries the 2026-12-06 names, which imply UCP")
    # The standing terms: the whole reference, as the profile fetched at checkout gives it.
    terms = checkout_profile(world).get("config", {}).get("sealed_terms")
    if world["ex"][COMPLETED].get(MEMBER, {}).get("terms") != terms:
        out.append("the session's terms are not the sealed_terms of the profile fetched at checkout")
    return out


# ---------------------------------------------------------------------------
# Check 8: attribution (note, section 4)
# ---------------------------------------------------------------------------

MLDSA_RECORD_VECTORS = ucp.MLDSA_RECORD_VECTORS


def unattributed_only(findings: list[str], count: int) -> bool:
    return len(findings) == count and all("not signed by a record key the business profile names" in f for f in findings)


REVOKED_AT = "2026-12-04T12:00:00Z"


def revocation_findings(world: World, at_checkout: dict) -> list[str]:
    w = copy.deepcopy(world)
    manifest = ucp.vec_json(w, "manifest.json")
    history = manifest.get("profile_versions", {})
    if history.get("url") != profile_url(w):
        return []  # the session names another profile: check 7 already reports its records
    latest = json.loads(w["vec"][max(history["versions"], key=lambda v: v["from"])["file"]])
    old = gen.RECORD_KID
    latest["keys"] = [k for k in latest.get("keys", []) if k.get("kid") != old]
    latest["config"]["record_kids"] = [k for k in latest["config"].get("record_kids", []) if k != old]
    w["vec"]["evidence-profile-revoked.json"] = json.dumps(latest).encode()
    history["versions"].append({"from": REVOKED_AT, "file": "evidence-profile-revoked.json"})
    manifest["received_at"][EVENTS[0]] = "2026-12-04T13:00:00Z"
    w["vec"]["manifest.json"] = json.dumps(manifest).encode()
    out = []
    got = event_records(w, EVENTS[0])
    if not any("record evt_2: capsule is not signed by a record key" in f for f in got):
        out.append(f"a delivery received after its key's removal still attributes ({got})")
    if ucp.record_attribution_finding(record_cap(w, EVENTS[0], "evt_2"), *keys_of(at_checkout)) is not None:
        out.append("the cached copy does not list the removed key: the revocation case shows nothing")
    return out


def check_8_attribution(world: World) -> list[str]:
    out, ex = [], world["ex"]
    at_checkout = checkout_profile(world)
    current = served_json(world, profile_url(world) or "") or {}
    caps = {n: linked_capsules(world, n) for n in EVENTS}
    evt, adj = record_cap(world, EVENTS[0], "evt_2"), record_cap(world, EVENTS[1], "adj_1")
    # A third party holding only the handed-over files: never "the merchant's".
    # The wording is the note's sentence, written out here, never the constant the report uses.
    wording = "signed by a key in this profile; merchant named by the presenter"
    for cap in caps[EVENTS[1]]:
        if (got := third_party_report(cap, current)) != wording:
            out.append(f"a third party reports {cap.get('action_id')} as {got!r}, not {wording!r}")
    # The case the rule exists for: anyone can make a key and a profile, sign a record naming this
    # deal and say it is shop.example's. Handed only those files, a reader reports the same sentence.
    forger = gen.label_key("someone else's key")
    forged_profile = dict(current, keys=[agen.okp("forger", forger)],
                          config=dict(current.get("config", {}), record_kids=["forger"]))
    forged = agen.resign(evt, forger) if evt.get("capsule_id") else {}
    if (got := third_party_report(forged, forged_profile)) != wording:
        out.append(f"a third party reports a record signed by a key someone made as {got!r}, not {wording!r}")
    # No profile: every record unattributed, nothing else.
    for name in EVENTS:
        n = 2 + len(ex[name]["data"].get(MEMBER, {}).get("records", []))
        if not unattributed_only(event_records(world, name, [], []), n):
            out.append(f"{name}: without a profile the records are not reported unattributed only")
    # Rotation: the return is signed by the new key, which only the profile fetched after the rotation lists;
    # the delivery record still attributes through the same URL.
    if ucp.record_attribution_finding(adj, *keys_of(at_checkout)) is None:
        out.append("the return attributes under the copy fetched at checkout: no rotation is shown")
    if ucp.record_attribution_finding(adj, *keys_of(current)) is not None:
        out.append("the return does not attribute under the profile at the session's URL after the rotation")
    if ucp.record_attribution_finding(evt, *keys_of(current)) is not None:
        out.append("the delivery record no longer attributes after the rotation")
    # Revocation: the merchant removes the old key at the URL, and the delivery event reaches the agent
    # only after that. Read by the same record check, through the profile fetched at that receipt, the
    # delivery record does not attribute, though the copy cached at checkout still lists its key.
    out += revocation_findings(world, at_checkout)
    # ML-DSA record keys attribute through an evidence profile (UCP-EXT check 8b's vectors).
    if not cosekey.mldsa_available():
        out.append("no ML-DSA backend (cryptography >= 48): ML-DSA record keys cannot be checked")
    else:
        cases = {c["name"]: c for c in json.loads(MLDSA_RECORD_VECTORS.read_text())["cases"]}
        for name in ("mldsa65-kid-sha256-keyid-sha256-signer", "mldsa87-kid-sha384-keyid-sha384-signer"):
            keys, kids = ucp.mldsa_profile_keys(cases[name]["keys"])
            profile = dict(current, keys=keys, config=dict(current.get("config", {}), record_kids=kids))
            if errors := ext_errors(world, "evidence_profile", profile):
                out.append(f"an evidence profile with the {name} key fails the schema: {errors[0]}")
            if (why := ucp.record_attribution_finding(cases[name]["record"], keys, kids)) is not None:
                out.append(f"the {name} record does not attribute through an evidence profile: {why}")
    return out


# ---------------------------------------------------------------------------
# Check 9: access (note, section 7)
# ---------------------------------------------------------------------------


def private_locators(world: World) -> list[tuple[str, str]]:
    out = []
    for name in EVENTS:
        member = world["ex"][name]["data"].get(MEMBER, {})
        refs = [("deal", member.get("deal") or {})] + [(r.get("target", {}).get("id"), r.get("record") or {})
                                                       for r in member.get("records", [])]
        for label, ref in refs:
            out += [(f"{name} {label} {k}", ref[k]) for k in ("uri", "proofs") if k in ref]
    terms = world["ex"][COMPLETED].get(MEMBER, {}).get("terms", {})
    cap = served_json(world, terms.get("uri", "")) or {}
    if "external_ref" in cap.get("effect", {}):  # per-buyer terms: private
        out += [("terms uri", terms.get("uri", "")), ("terms document_uri", terms.get("document_uri", ""))]
    return out


def locator_findings(world: World, locators: list[tuple[str, str]]) -> list[str]:
    api = origin(world["ex"]["acp.json"].get("api_base_url", ""))
    return [f"{label} is not on the ACP API's origin" for label, url in locators if origin(url) != api]


def per_buyer_case(world: World, moved: str | None) -> list[str]:
    """A same-origin per-buyer terms capsule and file, held in memory (note, 7): both resolve through the
    record machinery and pass the record function; with ``moved`` ("uri" or "document_uri") on another
    origin, that locator alone is refused."""
    w = copy.deepcopy(world)
    standing = served_json(w, w["ex"][COMPLETED][MEMBER]["terms"]["uri"])
    terms = dict(gen.terms_file(), terms="per-buyer", buyer="cs_7f3a1c")
    cap = gen.capsule("terms-per-buyer", gen.TERMS_SEALED, {"type": gen.TYPES_V1["terms"], "external_ref": gen.DEAL_ID,
                                                            "response_digest": json_digest(terms)}, [gen.cite(standing)])
    ref = {**gen.ref(cap, f"{agen.API_BASE}/records/terms-per-buyer.json"),
           "document_uri": f"{agen.API_BASE}/terms/per-buyer.json"}
    if moved:
        ref[moved] = ref[moved].replace(agen.API_BASE, "https://elsewhere.example")
    manifest = ucp.vec_json(w, "manifest.json")
    manifest["served"][ref["uri"]] = "capsules/terms-per-buyer.json"
    manifest["served"][ref["document_uri"]] = "terms-per-buyer.json"
    w["vec"]["manifest.json"] = json.dumps(manifest).encode()
    w["vec"]["capsules/terms-per-buyer.json"] = json.dumps(cap).encode()
    w["vec"]["terms-per-buyer.json"] = json.dumps(terms).encode()
    w["ex"][COMPLETED][MEMBER]["terms"] = ref
    out = locator_findings(w, private_locators(w))
    held, found = ucp.resolved_capsule(w, "per-buyer terms", ref, ref["digest"])
    out += found
    doc = served_json(w, ref["document_uri"])
    if held is None or doc is None or held.get("effect", {}).get("response_digest") != json_digest(doc):
        out.append("per-buyer terms: terms file does not match the terms capsule")
    if held is not None:
        ctx = dict(context(w, w["ex"][EVENTS[0]]["data"][MEMBER]), terms=held["capsule_id"])
        out += ucp.record_findings("per-buyer terms", "terms", held, ctx)
    return out


def check_9_access(world: World) -> list[str]:
    out = locator_findings(world, private_locators(world))
    if got := per_buyer_case(world, None):
        out.append(f"a same-origin per-buyer terms capsule does not pass: {got[0]}")
    for moved in ("uri", "document_uri"):
        if not any(f"terms {moved} is not on the ACP API's origin" in f for f in per_buyer_case(world, moved)):
            out.append(f"a per-buyer terms {moved} on another origin is not refused")
    return out


# ---------------------------------------------------------------------------
# Check 10: proof files, the merchant's card, the ARD entry (note, sections 8, 11)
# ---------------------------------------------------------------------------


def check_10_proofs_card_ard(world: World) -> list[str]:
    out, ex = [], world["ex"]
    want = ucp.expected_proofs()
    for name in EVENTS:
        keys = record_key_hexes(receipt_profile(world, event_time(world, name)))
        member = ex[name]["data"].get(MEMBER, {})
        links = [("deal", member.get("deal", {}))] + [(r["target"]["id"], r["record"]) for r in member.get("records", [])]
        for label, ref in links:
            if (got := ucp.proof_link_result(world, ref, keys)) != want.get(label):
                out.append(f"{name} {label}: {got}")
    # Both are advertised in this example; each answer is tied by the profile as fetched when it was
    # obtained (its issued_at), the time the buyer read it.
    config = checkout_profile(world).get("config", {})
    for member in ("history_card", "evidence_requests"):
        if member not in config:
            out.append(f"the profile fetched at checkout does not advertise {member}")

    def keys_when(env: Any) -> set[str]:
        at = env.get("issued_at") if isinstance(env, dict) and isinstance(env.get("issued_at"), str) else gen.COMPLETED_AT
        return record_key_hexes(receipt_profile(world, at))

    if (card := config.get("history_card")) is not None:
        data = served(world, card.get("uri", ""))
        try:
            env = ucp.strict_json(data) if data is not None else None
        except ValueError:
            env = None
        if data is None:
            out.append("history card: no card (it could not be fetched)")
        elif (why := ucp.answer_tie_failure(env, keys_when(env))) is not None:
            out.append(f"history card: no card ({why})")
        else:
            try:
                form = json.loads(ucp.b64u_decode(env["artifact"])).get("derivation")
            except (ValueError, AttributeError):
                form = None
            if form != card.get("form"):
                out.append("history card: no card (it is not a card of history_card.form)")
    if config.get("evidence_requests") is not None:
        sent = world["vec"]["evidence-request.json"]
        try:
            request, env = ucp.strict_json(sent), ucp.strict_json(world["vec"]["evidence-answer.json"])
        except ValueError:
            request = env = None
        if not isinstance(request, dict) or not isinstance(env, dict):
            out.append("live answer: the request or answer is not JSON, or repeats a member name")
        elif env.get("request_digest") != hashlib.sha256(sent).hexdigest():
            out.append("live answer: it answers another request (request_digest)")
        elif env.get("subject") != request.get("subject") or \
                env.get("anchor", {}).get("digest") != request.get("coverage", {}).get("expected_pin"):
            out.append("live answer: its subject or anchor is not the request's")
        elif (why := ucp.answer_tie_failure(env, keys_when(env))) is not None:
            out.append(f"live answer: not the merchant's ({why})")
    ard = ex["ard-entry.json"]
    if ard.get("url") != f"{agen.SHOP}/.well-known/acp.json" or ard.get("type") != "application/json":
        out.append("the ARD entry's artifact is not the ACP discovery document")
    if profile_url(world) and profile_url(world) in json.dumps(ard):
        out.append("the ARD entry links the evidence profile")
    atts = ard.get("trustManifest", {}).get("attestations", [])
    if len(atts) != 1 or set(atts[0]) != {"type", "uri", "mediaType", "digest", "description"} \
            or atts[0].get("description") != ucp.CARRIER_DESCRIPTION or atts[0].get("type") != "evidence-commitment/1" \
            or atts[0].get("mediaType") != "application/json" or ucp.https_origin(atts[0].get("uri", "")) is None:
        out.append("the ARD attestation is not the carrier entry of carriers section 5.1")
    elif (data := served(world, atts[0]["uri"])) is None or atts[0]["digest"] != "sha256:" + hashlib.sha256(data).hexdigest():
        out.append("the ARD attestation digest does not match the commitment octets")
    elif (why := ucp.verify_commitment(data)) is not None:
        out.append(f"commitment: {why}")
    return out


CHECKS: list[tuple[str, Callable[[World], list[str]]]] = [
    ("1 schema and members", check_1_schema),
    ("2 profile and discovery", check_2_profile_discovery),
    ("3 negotiation", check_3_negotiation),
    ("4 ACP schema", check_4_acp_schema),
    ("5 checkout", check_5_checkout),
    ("6 orders", check_6_orders),
    ("7 records", check_7_records),
    ("8 attribution", check_8_attribution),
    ("9 access", check_9_access),
    ("10 proofs, card, ARD", check_10_proofs_card_ard),
]


# ---------------------------------------------------------------------------
# Mutants (check 11). Each breaks one property, re-signing or re-linking whatever it must so that only that
# property is broken; the named check must then report a finding containing the expected text.
# ---------------------------------------------------------------------------


def put_capsule(w: World, uri: str, cap: dict) -> None:
    name = ucp.vec_json(w, "manifest.json")["served"][uri]
    w["vec"][name] = json.dumps(cap).encode()


def member_of(w: World, name: str) -> dict:
    return w["ex"][name][MEMBER]


def m_terms_changed(w: World) -> None:
    member_of(w, COMPLETED)["terms"] = dict(member_of(w, COMPLETED)["terms"], digest="0" * 64)


def m_deal_id_changed(w: World) -> None:
    member_of(w, COMPLETED)["deal_id"] = "deal-other"


def m_auth_required_changed(w: World) -> None:
    """The update response asks for authentication (completable), and the completion changes the terms."""
    w["ex"][SESSIONS[1]]["status"] = "authentication_required"
    member_of(w, COMPLETED)["terms"] = dict(member_of(w, COMPLETED)["terms"], uri=agen.API_BASE + "/records/other.json")


def m_echo_dropped(w: World) -> None:
    del member_of(w, COMPLETED)["buyer_card"]


def m_profile_late(w: World) -> None:
    del member_of(w, SESSIONS[0])["profile"]


def m_card_unlisted_form(w: World) -> None:
    """The pointer and its echoes unchanged; the profile fetched at checkout no longer lists its form."""
    profile = json.loads(w["vec"]["evidence-profile-at-checkout.json"])
    profile["config"]["card_forms"] = ["other_history/1"]
    w["vec"]["evidence-profile-at-checkout.json"] = json.dumps(profile).encode()


def unsigned_effect(cap: dict, **changes: Any) -> dict:
    return {**{k: v for k, v in cap["effect"].items() if k not in ("status", "effect_attestation")}, **changes}


def replace_deal(w: World, deal: dict, entry_type: str | None = None) -> None:
    """Serve ``deal`` in place of the deal capsule, and rebuild every entry record to cite it (re-signed by
    the key that signed it, under ``entry_type`` when given), so the links stay whole."""
    uri = w["ex"][EVENTS[0]]["data"][MEMBER]["deal"]["uri"]
    put_capsule(w, uri, deal)
    for name in EVENTS:
        member = w["ex"][name]["data"][MEMBER]
        member["deal"] = dict(member["deal"], digest=deal["capsule_id"])
    rebuilt: dict[str, dict] = {}
    for name in EVENTS:
        for rec in w["ex"][name]["data"][MEMBER]["records"]:
            ref = rec["record"]
            if ref["uri"] not in rebuilt:
                old = served_json(w, ref["uri"])
                eff = unsigned_effect(old, **({"type": entry_type} if entry_type else {}))
                cap = gen.capsule(old["action_id"], old["timestamp"], eff, [gen.cite(deal)])
                if old["key_id"] == gen.raw_public(agen.new_record_key()).hex():
                    cap = agen.resign(cap, agen.new_record_key())
                put_capsule(w, ref["uri"], cap)
                rebuilt[ref["uri"]] = cap
            rec["record"] = dict(ref, digest=rebuilt[ref["uri"]]["capsule_id"])


def m_swapped_order(w: World) -> None:
    w["ex"][EVENTS[1]]["data"]["id"] = "ord_other"


def m_other_session(w: World) -> None:
    w["ex"][EVENTS[0]]["data"]["checkout_session_id"] = "cs_other"


def m_other_deal(w: World) -> None:
    """The returned event names another deal capsule (the same deal re-signed under another action id)."""
    data = w["ex"][EVENTS[1]]["data"]
    deal = served_json(w, data[MEMBER]["deal"]["uri"])
    other = gen.capsule("acp-deal-other", gen.COMPLETED_AT, deal["effect"], deal["references"])
    uri = agen.record_uri("acp-deal-other")
    manifest = ucp.vec_json(w, "manifest.json")
    manifest["served"][uri] = "capsules/acp-deal-other.json"
    w["vec"]["manifest.json"] = json.dumps(manifest).encode()
    w["vec"]["capsules/acp-deal-other.json"] = json.dumps(other).encode()
    data[MEMBER]["deal"] = gen.ref(other, uri)


def m_duplicate_event_id(w: World) -> None:
    data = w["ex"][EVENTS[1]]["data"]
    data["fulfillments"].append({"id": "ful_2", "type": "shipping",
                                 "events": [dict(agen.delivered_event(), occurred_at="2026-12-03T16:00:00Z")]})


def m_delivery_record_removed(w: World) -> None:
    member = w["ex"][EVENTS[1]]["data"][MEMBER]
    member["records"] = [r for r in member["records"] if r["target"]["id"] != "evt_2"]


def m_pending_return(w: World) -> None:
    """The completed return replaced by a pending one, with a fresh record for it, re-signed."""
    data = w["ex"][EVENTS[1]]["data"]
    data["adjustments"][0]["status"] = "pending"
    rec = next(r for r in data[MEMBER]["records"] if r["target"]["id"] == "adj_1")
    old = served_json(w, rec["record"]["uri"])
    eff = dict(old["effect"], response_digest=json_digest(data["adjustments"][0]))
    del eff["status"], eff["effect_attestation"]
    cap = agen.resign(gen.capsule(old["action_id"], old["timestamp"], eff, old["references"]), agen.new_record_key())
    put_capsule(w, rec["record"]["uri"], cap)
    rec["record"] = gen.ref(cap, rec["record"]["uri"])


def m_pending_record_reused(w: World) -> None:
    """A record made for the pending return, linked from the completed return."""
    data = w["ex"][EVENTS[1]]["data"]
    rec = next(r for r in data[MEMBER]["records"] if r["target"]["id"] == "adj_1")
    old = served_json(w, rec["record"]["uri"])
    pending = dict(data["adjustments"][0], status="pending")
    eff = dict(old["effect"], response_digest=json_digest(pending))
    del eff["status"], eff["effect_attestation"]
    cap = agen.resign(gen.capsule(old["action_id"], old["timestamp"], eff, old["references"]), agen.new_record_key())
    put_capsule(w, rec["record"]["uri"], cap)
    rec["record"] = gen.ref(cap, rec["record"]["uri"])


def m_legacy_deal(w: World) -> None:
    """A fully re-signed ACP deal under the 2026-12-06 names: ucp.deal with the request digest and no
    protocol reference, and its entries ucp.order_entry citing it. The standing terms stay the profile's."""
    completed = w["ex"][COMPLETED]
    terms = served_json(w, completed[MEMBER]["terms"]["uri"])
    deal = gen.capsule("acp-deal-7f3a1c", gen.COMPLETED_AT,
                       {"type": gen.TYPES_V0["deal"], "external_ref": gen.DEAL_ID, "request_digest": json_digest(""),
                        "response_digest": json_digest(completed)}, [gen.cite(terms)])
    replace_deal(w, deal, gen.TYPES_V0["entry"])


def m_unversioned_request(w: World) -> None:
    w["ex"][CREATE]["capabilities"]["extensions"] = ["org.agentactioncapsule.evidence_link"]


def m_declaration_three_paths(w: World) -> None:
    w["ex"][SESSIONS[1]]["capabilities"]["extensions"][0]["extends"] = agen.EXTENDS[:3]


def m_member_extra(w: World) -> None:
    member_of(w, SESSIONS[1])["note"] = "free text"


def m_embedded_deal(w: World) -> None:
    w["ex"][COMPLETED]["order"][MEMBER]["deal"] = w["ex"][EVENTS[0]]["data"][MEMBER]["deal"]


def m_complete_request_member(w: World) -> None:
    w["ex"][COMPLETE_REQ][MEMBER] = {}


def m_session_other_error(w: World) -> None:
    w["ex"][SESSIONS[1]]["status"] = "almost_ready"


def m_envelope_extra(w: World) -> None:
    w["ex"][EVENTS[0]]["signature"] = "v1=00"


def m_discovery_config(w: World) -> None:
    w["ex"]["acp.json"]["capabilities"]["extensions"][0]["profile"] = profile_url(w)


def m_discovery_token(w: World) -> None:
    """A per-merchant API base on a seller platform, carrying the merchant's History card token."""
    card = served_json(w, profile_url(w))["config"]["history_card"]["uri"]
    w["ex"]["acp.json"]["api_base_url"] = agen.API_BASE + "/m/" + TOKEN.search(card).group(0)


def m_short_token(w: World) -> None:
    """The profile served at a URL with a short token, named by every session response."""
    url = agen.API_BASE + "/evidence-profiles/ep_9c2e5b1d.json"
    manifest = ucp.vec_json(w, "manifest.json")
    manifest["served"][url] = manifest["served"].pop(profile_url(w))
    w["vec"]["manifest.json"] = json.dumps(manifest).encode()
    for name in SESSIONS:
        member_of(w, name)["profile"] = url


def m_profile_extra_member(w: World) -> None:
    profile = served_json(w, profile_url(w))
    profile["seller"] = "shop.example"
    w["vec"]["evidence-profile.json"] = json.dumps(profile).encode()


def m_another_profile(w: World) -> None:
    """From the update on, the session names another seller's profile: well formed, served, its own key."""
    other = gen.label_key("another seller")
    profile = served_json(w, profile_url(w))
    profile = dict(profile, keys=[agen.okp("other-2026", other)],
                   config=dict(profile["config"], record_kids=["other-2026"]))
    url = agen.API_BASE + "/evidence-profiles/ep_" + agen.token("another seller") + ".json"
    manifest = ucp.vec_json(w, "manifest.json")
    manifest["served"][url] = "another-profile.json"
    w["vec"]["manifest.json"] = json.dumps(manifest).encode()
    w["vec"]["another-profile.json"] = json.dumps(profile).encode()
    for name in SESSIONS[1:]:
        member_of(w, name)["profile"] = url


def m_rotation_lost(w: World) -> None:
    """The profile at the URL never lists the new key."""
    w["vec"]["evidence-profile.json"] = w["vec"]["evidence-profile-at-checkout.json"]


def m_entry_on_other_origin(w: World) -> None:
    rec = w["ex"][EVENTS[0]]["data"][MEMBER]["records"][0]["record"]
    rec["proofs"] = "https://elsewhere.example/records/evt_2.proofs.json"


def m_card_other_seller(w: World) -> None:
    card = json.loads(w["vec"]["history-card.json"])
    body = json.loads(ucp.b64u_decode(card["artifact"]))
    w["vec"]["history-card.json"] = json.dumps(
        gen.answer(gen.card_request(body, "history-card-publication"), body, gen.label_key("another seller"),
                   gen.CARD_ANSWERED_AT)).encode()


def m_proof_file_other_record(w: World) -> None:
    w["vec"]["proofs/acp-deal-7f3a1c-evt_2.proofs.json"] = w["vec"]["proofs/acp-deal-7f3a1c.proofs.json"]


def m_ard_profile(w: World) -> None:
    w["ex"]["ard-entry.json"]["url"] = profile_url(w)


def m_ard_digest(w: World) -> None:
    w["ex"]["ard-entry.json"]["trustManifest"]["attestations"][0]["digest"] = "sha256:" + "0" * 64


def m_approval_cited(w: World) -> None:
    """The deal cites an AP2 mandate digest: an approval proof ACP has no object for."""
    deal = served_json(w, w["ex"][EVENTS[0]]["data"][MEMBER]["deal"]["uri"])
    replace_deal(w, gen.capsule(deal["action_id"], deal["timestamp"], unsigned_effect(deal),
                                deal["references"] + [gen.typed("ap2.checkout_mandate", json_digest("mandate"))]))


def m_create_echo(w: World) -> None:
    member_of(w, SESSIONS[0])["buyer_card"] = w["ex"][UPDATE][MEMBER]["buyer_card"]


def m_update_other_session(w: World) -> None:
    w["ex"][SESSIONS[1]]["id"] = "cs_other"


def m_port_zero(w: World) -> None:
    rec = w["ex"][EVENTS[0]]["data"][MEMBER]["records"][0]["record"]
    rec["proofs"] = rec["proofs"].replace("https://shop.example/", "https://shop.example:0/")


def m_other_port(w: World) -> None:
    rec = w["ex"][EVENTS[0]]["data"][MEMBER]["records"][0]["record"]
    rec["proofs"] = rec["proofs"].replace("https://shop.example/", "https://shop.example:8443/")


def m_discovery_key(w: World) -> None:
    """The merchant's record key value in the discovery document, outside any hex token."""
    x = served_json(w, profile_url(w))["keys"][0]["x"]
    w["ex"]["acp.json"]["api_base_url"] = agen.API_BASE + "/k/" + x


def m_checkout_terms_moved(w: World) -> None:
    """The profile fetched at checkout names its standing terms at an address nothing serves."""
    profile = json.loads(w["vec"]["evidence-profile-at-checkout.json"])
    profile["config"]["sealed_terms"]["uri"] = agen.SHOP + "/records/terms_" + "0" * 32 + ".json"
    w["vec"]["evidence-profile-at-checkout.json"] = json.dumps(profile).encode()


def m_card_new_key(w: World) -> None:
    """The published card signed by the new record key, which the profile at the card's time lacks."""
    card = json.loads(w["vec"]["history-card.json"])
    body = json.loads(ucp.b64u_decode(card["artifact"]))
    w["vec"]["history-card.json"] = json.dumps(
        gen.answer(gen.card_request(body, "history-card-publication"), body, agen.new_record_key(),
                   gen.CARD_ANSWERED_AT)).encode()


def unadvertise(member: str) -> Callable[[World], None]:
    def mutate(w: World) -> None:
        profile = json.loads(w["vec"]["evidence-profile-at-checkout.json"])
        del profile["config"][member]
        w["vec"]["evidence-profile-at-checkout.json"] = json.dumps(profile).encode()
    return mutate


MUTANTS: list[tuple[str, Callable[[World], None], str, str]] = [
    ("terms changed at completion", m_terms_changed, "5 checkout", "changed after the first response"),
    ("deal id changed at completion", m_deal_id_changed, "5 checkout", "changed after the first response"),
    ("member changed on the authentication_required path", m_auth_required_changed, "5 checkout",
     "changed after the first response"),
    ("card echo dropped at completion", m_echo_dropped, "5 checkout", "does not carry the presented member"),
    ("profile missing from the create response", m_profile_late, "5 checkout", "from the create response on"),
    ("card in a form the profile does not list", m_card_unlisted_form, "5 checkout", "is not one the profile lists"),
    ("card echoed in the create response", m_create_echo, "5 checkout", "create response echoes a card"),
    ("update response of another session", m_update_other_session, "5 checkout", "more than one session"),
    ("entry proofs on port 0", m_port_zero, "9 access", "is not on the ACP API's origin"),
    ("entry proofs on another port", m_other_port, "9 access", "is not on the ACP API's origin"),
    ("record key value in the discovery document", m_discovery_key, "2 profile and discovery",
     "acp.json names something of the merchant's"),
    ("standing terms moved in the profile fetched at checkout", m_checkout_terms_moved, "7 records",
     "not the sealed_terms of the profile fetched at checkout"),
    ("card signed by a key the profile then lacked", m_card_new_key, "10 proofs, card, ARD",
     "not one of this merchant's record keys"),
    ("History card not advertised", unadvertise("history_card"), "10 proofs, card, ARD",
     "does not advertise history_card"),
    ("Evidence Request endpoint not advertised", unadvertise("evidence_requests"), "10 proofs, card, ARD",
     "does not advertise evidence_requests"),
    ("deal citing an approval proof", m_approval_cited, "5 checkout", "not 'no approval proof'"),
    ("returned event names another order", m_swapped_order, "6 orders", "the order id is not the one"),
    ("delivered event names another session", m_other_session, "6 orders", "checkout_session_id is not the session's"),
    ("returned event names another deal capsule", m_other_deal, "6 orders", "different deal capsules"),
    ("pending return in place of the completed one, re-signed", m_pending_return, "6 orders", "one completed return"),
    ("two events with one id", m_duplicate_event_id, "7 records", "target names 2 entries"),
    ("delivery record missing from the returned event", m_delivery_record_removed, "7 records", "evt_2 has no record"),
    ("pending return's record reused for the completed return", m_pending_record_reused, "7 records",
     "does not commit to the entry as shown"),
    ("ACP deal under the 2026-12-06 names, re-signed", m_legacy_deal, "7 records", "2026-12-06 names, which imply UCP"),
    ("unversioned name in the request", m_unversioned_request, "3 negotiation", "versioned name"),
    ("declaration without the order path", m_declaration_three_paths, "3 negotiation", "four extends paths"),
    ("session member with a free-text member", m_member_extra, "1 schema and members", "fails $defs/session_member"),
    ("embedded order carries the deal reference", m_embedded_deal, "1 schema and members",
     "fails $defs/embedded_order_member"),
    ("complete request carries the member", m_complete_request_member, "1 schema and members", "carries the member"),
    ("session invalid outside the member", m_session_other_error, "4 ACP schema", "ACP's published schema rejects"),
    ("order event envelope with an extra member", m_envelope_extra, "4 ACP schema", "not an OAS-WH WebhookEvent"),
    ("merchant configuration in the discovery document", m_discovery_config, "2 profile and discovery",
     "acp.json does not list the extension"),
    ("discovery document naming a merchant token", m_discovery_token, "2 profile and discovery",
     "acp.json names something of the merchant's"),
    ("profile URL with a short token", m_short_token, "2 profile and discovery", "profile carries no token of 128 bits"),
    ("evidence profile with an extra member", m_profile_extra_member, "2 profile and discovery",
     "fails $defs/evidence_profile"),
    ("another seller's profile named by the session", m_another_profile, "7 records",
     "not signed by a record key the business profile names"),
    ("profile at the URL never lists the rotated key", m_rotation_lost, "8 attribution",
     "does not attribute under the profile at the session's URL"),
    ("entry proofs on another origin", m_entry_on_other_origin, "9 access", "is not on the ACP API's origin"),
    ("a valid card of another seller", m_card_other_seller, "10 proofs, card, ARD", "not one of this merchant's record keys"),
    ("proof file about another record", m_proof_file_other_record, "10 proofs, card, ARD", "about another record"),
    ("ARD entry links the evidence profile", m_ard_profile, "10 proofs, card, ARD", "links the evidence profile"),
    ("ARD attestation with another digest", m_ard_digest, "10 proofs, card, ARD", "digest does not match"),
]


def v_ready_at_create(w: World) -> None:
    """The create response is already ready_for_payment, with deal_id and terms and no card; the update then
    offers the card, and the ready response echoes it."""
    ready = member_of(w, SESSIONS[1])
    w["ex"][SESSIONS[0]]["status"] = "ready_for_payment"
    w["ex"][SESSIONS[0]][MEMBER] = {k: v for k, v in ready.items() if k != "buyer_card"}


def v_no_card(w: World) -> None:
    """The buyer offers no card: no update member and no echo. Only check 5 reads it: the committed deal
    capsule still commits to the completion with the echo, so check 7 would report it."""
    w["ex"][UPDATE] = {}
    for name in SESSIONS[1:]:
        member_of(w, name).pop("buyer_card")


def v_unrecognized_event_type(w: World) -> None:
    w["ex"][EVENTS[1]]["type"] = "order_refund_issued"


POSITIVES: list[tuple[str, Callable[[World], None], str]] = [
    ("create response already ready_for_payment, card offered on update", v_ready_at_create, "5 checkout"),
    ("no card offered", v_no_card, "5 checkout"),
    ("an unrecognized order event type, accepted gracefully", v_unrecognized_event_type, "4 ACP schema"),
]


# ---------------------------------------------------------------------------
# Integrity and drift (check 12)
# ---------------------------------------------------------------------------


def check_drift(examples: Path = EXAMPLES) -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        ex_dir, vec_dir = Path(tmp) / "ex", Path(tmp) / "vec"
        vec_dir.mkdir()
        shutil.copy(VECTORS / "README.md", vec_dir / "README.md")
        agen.write(ex_dir, vec_dir)
        out = []
        for fresh_dir, committed_dir in ((ex_dir, examples), (vec_dir, VECTORS)):
            fresh = {p.relative_to(fresh_dir).as_posix(): p.read_bytes() for p in fresh_dir.rglob("*") if p.is_file()}
            held = {p.relative_to(committed_dir).as_posix(): p.read_bytes() for p in committed_dir.rglob("*") if p.is_file()}
            for name in sorted(set(fresh) | set(held)):
                if fresh.get(name) != held.get(name):
                    what = "missing" if name not in held else "extra" if name not in fresh else "not the generator's output"
                    label = committed_dir.relative_to(ROOT) if committed_dir.is_relative_to(ROOT) else committed_dir.name
                    out.append(f"{label}/{name} is {what}")
        return out


def drift_self_test() -> list[str]:
    """The drift check reports an extra file and a changed byte (check 11)."""
    with tempfile.TemporaryDirectory() as tmp:
        copy_dir = Path(tmp) / "ex"
        shutil.copytree(EXAMPLES, copy_dir)
        (copy_dir / "extra.json").write_text("{}\n")
        first = min(copy_dir.glob("0*.json"))
        first.write_bytes(first.read_bytes() + b" ")
        got = check_drift(copy_dir)
    if not any("extra.json is extra" in f for f in got) or not any(f"{first.name} is not the generator's" in f for f in got):
        return [f"mutant extra and changed example files: drift check reported {got}"]
    return []


def wording_self_test(world: World) -> list[str]:
    """Check 8 fails when the third-party report says "the merchant's" (check 11)."""
    global third_party_report
    saved = third_party_report
    third_party_report = lambda cap, profile: "the merchant's"  # noqa: E731
    try:
        got = check_8_attribution(world)
    finally:
        third_party_report = saved
    if not any("as \"the merchant's\"" in f for f in got):
        return [f"mutant third-party report reads the merchant's: check 8 reported {got}"]
    print("ok    mutant third-party report reads \"the merchant's\" fails check 8 attribution")
    return []


def main() -> int:
    findings: list[str] = []
    findings += ucp.check_sums(ACP_VENDOR, frozenset({"README.md"}))
    findings += ucp.check_sums(VECTORS)
    findings += check_drift()
    findings += drift_self_test()
    world = load_world()
    findings += wording_self_test(world)
    checks = dict(CHECKS)
    for name, fn in CHECKS:
        got = fn(world)
        findings += [f"check {name}: {f}" for f in got]
        if not got:
            print(f"ok    check {name}")
    for label, mutate, target, expect in MUTANTS:
        w = copy.deepcopy(world)
        mutate(w)
        got = checks[target](w)
        if any(expect in f for f in got):
            print(f"ok    mutant {label} fails check {target}")
        else:
            findings.append(f"mutant {label}: check {target} did not report {expect!r} (got {got})")
    for label, vary, target in POSITIVES:
        w = copy.deepcopy(world)
        vary(w)
        got = checks[target](w)
        if got:
            findings.append(f"valid variant {label}: check {target} reported {got}")
        else:
            print(f"ok    valid variant {label} passes check {target}")
    for f in findings:
        print(f"FAIL  {f}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
