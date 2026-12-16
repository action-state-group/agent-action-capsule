#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""
generate_ucp_extension_examples.py

Generates the end-to-end example of docs/interop/ucp-extension.md (version
2026-12-16): an ARD entry, the business and platform UCP profiles, a checkout
from create_checkout to complete_checkout with the AP2 Mandates Extension and
the evidence link extension, and two selected order webhooks (delivered, then
returned), under schemas/examples/ucp-extension/; the same purchase under ACP,
under schemas/examples/ucp-extension/acp/; and the capsules, terms file, buyer
card, evidence commitment, proof files, the merchant's History card and the
records of a deal begun under 2026-12-06 (legacy/), under
vectors/ucp-extension/.

Every key is a public test key: the business's AP2 and webhook key is the
RFC 7515 Appendix A.3 P-256 key (the UCP adapter vectors' key); the platform
key, the record key, the two witness keys and the countersigner's key are
derived from public labels. ES256 signatures use
RFC 6979 nonces and Ed25519 is deterministic, so the run is a pure function of
this file and the inputs it reads:

- vectors/ucp-extension/buyer-card.json (the buyer's standard_history/5 card, kept as committed);
- python/scripts/generate_ucp_adapter_vectors.py (ES256, AP2 signing input);
- python/scripts/generate_evidence_commitment_carriers_vectors.py (the commitment);
- python/scripts/generate_interop_profile_v0_vectors.py (MMR helpers for the log checkpoint);
- python/scripts/generate_anchor_witness_v1_vectors.py (the witness Receipt form).

The checkout mandate is synthetic: a compact JWS signed with the platform
profile's key whose payload is the JCS of the checkout response presented for
consent. A real AP2 mandate is an SD-JWT; see the note, section 12.

README.md files are hand-written and never rewritten.

Regenerate with:
    python3 schemas/generate_ucp_extension_examples.py
Then check with:
    python3 schemas/check_ucp_extension_examples.py
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from agent_action_capsule.canonical import compute_capsule_id, jcs, json_digest  # noqa: E402
from agent_action_capsule.interop_profile.cll import encode_inclusion  # noqa: E402
from agent_action_capsule.media_types import CAPSULE_ID_MEDIA_TYPE  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from scitt_cose.cose_sign1 import sign_sign1  # noqa: E402


def _load(name: str):
    path = ROOT / "python" / "scripts" / f"{name}.py"
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


adapter = _load("generate_ucp_adapter_vectors")
carriers = _load("generate_evidence_commitment_carriers_vectors")
mmr = _load("generate_interop_profile_v0_vectors")
cbor = mmr.cbor  # deterministic CBOR with integer and text map keys
anchor_witness = _load("generate_anchor_witness_v1_vectors")

EXAMPLES = ROOT / "schemas" / "examples" / "ucp-extension"
VECTORS = ROOT / "vectors" / "ucp-extension"
# The buyer's standard_history/5 card is the copy already committed in vectors/ucp-extension/; it
# was taken from the company-held standard-history-v0 corpus (vectors-5.json, case
# shop-purchases-counted).
CARD_SOURCE = VECTORS / "buyer-card.json"
CARD_ORIGIN = "company-held standard-history-v0 corpus, vectors-5.json, case shop-purchases-counted"
# Pinned so a change to the card is a deliberate edit of this file, not a silent regeneration.
CARD_SHA256 = "5541261dcf5420ccb11ef4a8bf1afbf4be9d30813f884276c011275e118d5ee0"

UCP_VERSION = "2026-08-25"
UCP_BASE = f"https://ucp.dev/{UCP_VERSION}"
EXT = "org.agentactioncapsule.shopping.evidence_link"
EXT_VERSION = "2026-12-16"
EXT_SCHEMA = f"https://agentactioncapsule.org/ucp/{EXT_VERSION}/schemas/evidence_link.json"
# A deal begun under the first version keeps its ucp.* names (note, section 16).
EXT_VERSION_V0 = "2026-12-06"
# ACP's extension field pattern admits no dots in a member name (note, section 15).
ACP_EXT = "org.agentactioncapsule.evidence_link"
ACP_MEMBER = "evidence_link"
ACP_EXTENDS = ["$.CheckoutSession.evidence_link", "$.Order.evidence_link"]
ACP_SESSION_ID = "cs_7f3a1c"
ACP_ORDER_ID = "ord_acp_7f3a1c"
PROOFS_TYPE = "record-proofs/1"
TYPES_V1 = {"terms": "commerce.terms", "deal": "commerce.deal", "entry": "commerce.order_entry"}
TYPES_V0 = {"terms": "ucp.terms", "deal": "ucp.deal", "entry": "ucp.order_entry"}
EXT_SPEC = "https://github.com/action-state-group/agent-action-capsule/blob/main/docs/interop/ucp-extension.md"
AP2 = "dev.ucp.common.payment.ap2_mandate"
CHECKOUT = "dev.ucp.shopping.checkout"
ORDER = "dev.ucp.shopping.order"

SHOP = "https://shop.example"
BUSINESS_PROFILE_URL = f"{SHOP}/.well-known/ucp"
PLATFORM = "https://platform.example"
PLATFORM_PROFILE_URL = f"{PLATFORM}/profiles/agent.json"
WEBHOOK_URL = f"{PLATFORM}/webhooks/ucp/orders"
BUYER_EVIDENCE = "https://buyer.example/evidence"

BUSINESS_KID = adapter.KID
PLATFORM_KID = "platform-2026"
RECORD_KID = "records-2026"
DEAL_ID = "deal-7f3a1c"
CHECKOUT_ID = "chk_7f3a1c"
ORDER_ID = "ord_7f3a1c"
TERMS_SEALED = "2026-11-01T00:00:00Z"
COMPLETED_AT = "2026-12-01T10:00:00Z"
DELIVERED_AT = "2026-12-03T15:00:00Z"
RETURNED_AT = "2026-12-05T09:00:00Z"
CHECKPOINT_AT = "2026-12-05T12:00:00Z"
STAMPED_AT = "2026-12-05T12:00:30Z"
COUNTERSIGNED_AT = "2026-12-03T15:05:00Z"
CARD_ANSWERED_AT = "2026-11-20T00:00:00Z"
LOG_ISS, LOG_SUB = SHOP, "records"
HANDLER = "com.example.test_tokenizer"
HANDLER_ID = "test_tokenizer"

RECORD_SEED = hashlib.sha256(b"ucp-extension example: record key").digest()


def label_key(label: str) -> Ed25519PrivateKey:
    """An Ed25519 test key derived from a public label."""
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"ucp-extension example: {label}".encode()).digest())


WITNESS_A, WITNESS_B = label_key("witness a"), label_key("witness b")
COUNTERSIGNER = label_key("countersigner")
PLATFORM_SCALAR = int.from_bytes(hashlib.sha256(b"ucp-extension example: platform key").digest(), "big") % (adapter.N - 1) + 1


def unix(rfc3339: str) -> int:
    from datetime import datetime

    return int(datetime.fromisoformat(rfc3339.replace("Z", "+00:00")).timestamp())


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def record_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(RECORD_SEED)


def raw_public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def platform_jwk() -> dict:
    x, y = adapter.scalar_mult(PLATFORM_SCALAR)
    return {"kid": PLATFORM_KID, "kty": "EC", "crv": "P-256",
            "x": b64u(x.to_bytes(32, "big")), "y": b64u(y.to_bytes(32, "big")), "use": "sig", "alg": "ES256"}


def business_keys() -> list[dict]:
    es256 = adapter.business_keys()["keys"][0]
    okp = {"kid": RECORD_KID, "kty": "OKP", "crv": "Ed25519", "x": b64u(raw_public(record_key())),
           "use": "sig", "alg": "EdDSA"}
    return [es256, okp]


def ref(capsule: dict, uri: str) -> dict:
    return {"type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": capsule["capsule_id"], "uri": uri}


def record_uri(name: str) -> str:
    return f"{SHOP}/records/{name}.json"


# ---------------------------------------------------------------------------
# Capsules (note, section 6)
# ---------------------------------------------------------------------------


def capsule(action_id: str, timestamp: str, effect: dict, references: list[dict] | None = None) -> dict:
    """A format-4 Capsule recording one confirmed effect, signed with the record key."""
    record: dict[str, Any] = {
        "spec_version": "draft-mih-scitt-agent-action-capsule-05",  # draft-06 producers emit -05
        "format_version": "4",
        "canonicalization_id": "jcs",
        "action_id": action_id,
        "action_type": "fyi",
        "operator": "shop.example",
        "developer": "shop.example/orders@1",
        "timestamp": timestamp,
        "assurance": {"effect_mode": "confirmed", "attestation_mode": "self_attested", "ledger_mode": "standalone"},
        "disposition": {"verdict_class": "executed", "decision": "accept", "approver": "policy", "human_disposed": False},
        "effect": {"status": "confirmed", "effect_attestation": "runtime_claimed", **effect},
    }
    if references:
        record["references"] = references
    record["capsule_id"] = compute_capsule_id(record)
    key = record_key()
    record["signature"] = sign_sign1(
        bytes.fromhex(record["capsule_id"]),
        alg="EdDSA",
        private_key_pem=key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()),
        protected={3: CAPSULE_ID_MEDIA_TYPE, 4: raw_public(key)},
        unprotected={},
    ).hex()
    record["key_id"] = raw_public(key).hex()
    return record


def cite(target: dict) -> dict:
    return {"type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": target["capsule_id"],
            "citation_purpose": "acted_on"}


def typed(artifact_type: str, digest: str) -> dict:
    """A typed reference to an object outside the records (note, section 6): the protocol object a
    deal commits to, or the approval proof."""
    return {"type": artifact_type, "digest_alg": "SHA-256", "digest": digest, "citation_purpose": "acted_on"}


def proofs_uri(name: str) -> str:
    return f"{SHOP}/records/{name}.proofs.json"


# ---------------------------------------------------------------------------
# Proof files (note, section 13)
# ---------------------------------------------------------------------------


def spki_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.DER,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).hex()


def record_log(entries: list[bytes], *, header_extra: dict | None = None, cwt_extra: dict | None = None,
               claims_extra: dict | None = None, kid: bytes | None = None) -> dict:
    """The merchant's Checkpointed Local Log over capsule ids (interop-profile-v2 section 6.2.1, with the
    note's entry rule: E is the 32 raw octets of a capsule_id), and one cll-checkpoint of it signed by
    the record key."""
    db: list[bytes] = []
    leaf_index: list[int] = []
    for e in entries:
        leaf_index.append(len(db))
        db.append(hashlib.sha256(b"\x00" + e).digest())
        g = 0
        while mmr.index_height(len(db)) > g:
            i = len(db)
            db.append(mmr.hash_pospair64(i + 1, db[i - (2 << g)], db[i - 1]))
            g += 1
    commitment = [db[p] for p in mmr.mmr_peaks(len(db) - 1)]
    key = record_key()
    # The extras exist for the checker's mutants: a public checkpoint carries none of them.
    protected = cbor({1: -8, 4: raw_public(key) if kid is None else kid, 15: {1: LOG_ISS, 2: LOG_SUB, **(cwt_extra or {})},
                      **(header_extra or {})})
    payload = cbor({"kind": "cll-checkpoint", "log_size": len(entries), "prev_size": 0,
                    "issued_at": CHECKPOINT_AT, "cadence": 86400,
                    "commitment": cbor(commitment), "prev_commitment": b"", **(claims_extra or {})})
    signature = key.sign(cbor(["Signature1", protected, b"", payload]))
    checkpoint = b"\xd2" + cbor([protected, {}, payload, signature])
    inclusion = []
    for n, i in enumerate(leaf_index):
        path = [db[j] for j in mmr.inclusion_path(i, len(db) - 1)]
        assert mmr.included_root(i, db[i], path) in commitment
        inclusion.append(encode_inclusion(n, path))
    return {"checkpoint": checkpoint, "inclusion": inclusion}


def witness_receipt(key: Ed25519PrivateKey, checkpoint: bytes, position: int, others: int,
                    iat: int | None, protected: dict | None = None) -> bytes:
    """A cll-witness-receipt (interop-profile-v2 section 6.2.2) over the checkpoint's anchor digest, from
    a witness log of ``others + 1`` entries with the anchor digest at ``position``."""
    entries = [hashlib.sha256(f"witness log entry {i}".encode()).digest() for i in range(others + 1)]
    entries[position] = hashlib.sha256(checkpoint).digest()
    return anchor_witness.receipt(key, iat=iat, entries=entries, index=position, protected=protected)


def stamp(log: dict, n: int, receipts: list[bytes]) -> dict:
    return {"checkpoint": b64u(log["checkpoint"]), "inclusion_proof": b64u(log["inclusion"][n]),
            "receipts": [b64u(r) for r in receipts]}


def countersign(key: Ed25519PrivateKey, capsule_id: str, received_at: str, profile: str = PROOFS_TYPE) -> dict:
    """The acceptance receipt form of interop-profile-v2 section 11.1.4, naming a record (note, 13.3)."""
    body = {"profile": profile, "acceptance_digest": capsule_id, "received_at": received_at,
            "receiver": raw_public(key).hex()}
    return {**body, "sig": key.sign(jcs(body)).hex()}


def proof_file(cap: dict, stamps: list[dict], countersignatures: list[dict]) -> dict:
    return {"type": PROOFS_TYPE,
            "record": {"type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": cap["capsule_id"]},
            "stamps": stamps, "countersignatures": countersignatures}


def witness_policy() -> dict:
    """The relying party's witness policy in the form of interop-profile-v2 section 6.2.2."""
    return {"witnesses": [{"name": "witness-a", "keys": [spki_hex(WITNESS_A)]},
                          {"name": "witness-b", "keys": [spki_hex(WITNESS_B)]}]}


# ---------------------------------------------------------------------------
# The merchant's History card (note, section 14)
# ---------------------------------------------------------------------------

ENVELOPE_PROFILE = "evidence-interop/2"


def answer(request: dict, card: dict, key: Ed25519PrivateKey, issued_at: str) -> dict:
    """An Evidence Request answer (interop-profile-v2 section 6.2, JSON frame) carrying the card as its
    artifact, signed by ``key`` over JCS of its signed members."""
    artifact = jcs(card)
    body = {"profile": ENVELOPE_PROFILE, "request_digest": hashlib.sha256(jcs(request)).hexdigest(),
            "subject": request["subject"], "anchor": {"digest": card["anchor"]},
            "artifact_digest": hashlib.sha256(artifact).hexdigest(), "responder": raw_public(key).hex(),
            "issued_at": issued_at}
    return {**body, "sig": key.sign(jcs(body)).hex(), "artifact": b64u(artifact)}


def card_request(card: dict, nonce: str) -> dict:
    return {"profile": ENVELOPE_PROFILE, "coverage": {"expected_pin": card["anchor"]}, "nonce": nonce,
            "subject": {"record": hashlib.sha256(jcs(card)).hexdigest()}}


# ---------------------------------------------------------------------------
# UCP objects
# ---------------------------------------------------------------------------


def terms_file() -> dict:
    return {
        "terms": "standing",
        "business": "shop.example",
        "effective": "2026-11-01",
        "returns": {"window_days": 30, "refund": "original_payment_method"},
        "card_forms_read": ["standard_history/5"],
        "card_use": "A buyer's history card is never required to buy. When read, it is used only as these terms state.",
    }


def entry(version: str, extends: str | list[str] | None = None, *, config: dict | None = None,
          schema: str | None = None, spec: str | None = None) -> dict:
    out: dict[str, Any] = {"version": version, "spec": spec, "schema": schema}
    if extends is not None:
        out["extends"] = extends
    if config is not None:
        out["config"] = config
    return out


def ucp_entry(name: str, extends: str | list[str] | None = None, config: dict | None = None) -> dict:
    paths = {
        CHECKOUT: ("specification/shopping/checkout", "schemas/shopping/checkout.json"),
        ORDER: ("specification/shopping/order", "schemas/shopping/order.json"),
        AP2: ("specification/payment/extensions/ap2-mandates", "schemas/common/payment_ap2_mandate.json"),
    }
    spec, schema = paths[name]
    return entry(UCP_VERSION, extends, config=config, schema=f"{UCP_BASE}/{schema}", spec=f"{UCP_BASE}/{spec}")


def ext_entry(extends: str | list[str], config: dict | None = None) -> dict:
    return entry(EXT_VERSION, extends, config=config, schema=EXT_SCHEMA, spec=EXT_SPEC)


def services(endpoint: str) -> dict:
    return {"dev.ucp.shopping": [{
        "version": UCP_VERSION, "spec": f"{UCP_BASE}/specification/overview/", "transport": "rest",
        "endpoint": endpoint, "schema": f"{UCP_BASE}/services/shopping/rest.openapi.json"}]}


def business_profile(terms_capsule: dict) -> dict:
    config = {
        "record_kids": [RECORD_KID],
        "card_forms": ["standard_history/5"],
        "sealed_terms": {**ref(terms_capsule, record_uri("terms-standing")),
                         "document_uri": f"{SHOP}/terms/standing.json"},
        "history_card": {"form": "standard_history/5", "uri": f"{SHOP}/history/card.json"},
        "evidence_requests": {"uri": f"{SHOP}/evidence"},
    }
    return {
        "ucp": {
            "version": UCP_VERSION,
            "services": services(f"{SHOP}/ucp/v1"),
            "capabilities": {
                CHECKOUT: [ucp_entry(CHECKOUT)],
                ORDER: [ucp_entry(ORDER)],
                AP2: [ucp_entry(AP2, CHECKOUT)],
                EXT: [ext_entry([CHECKOUT, ORDER], config)],
            },
            "payment_handlers": payment_handlers(),
        },
        "keys": business_keys(),
    }


def platform_profile() -> dict:
    return {
        "ucp": {
            "version": UCP_VERSION,
            "services": services(f"{PLATFORM}/ucp/v1"),
            "capabilities": {
                CHECKOUT: [ucp_entry(CHECKOUT)],
                ORDER: [ucp_entry(ORDER, config={"webhook_url": WEBHOOK_URL})],
                AP2: [ucp_entry(AP2, CHECKOUT)],
                EXT: [ext_entry([CHECKOUT, ORDER])],
            },
            "payment_handlers": payment_handlers(),
        },
        "keys": [platform_jwk()],
    }


def buyer_card() -> dict:
    data = CARD_SOURCE.read_bytes()
    assert hashlib.sha256(data).hexdigest() == CARD_SHA256, "buyer-card.json differs from the pinned card"
    return json.loads(data)


def card_pointer(card: dict) -> dict:
    return {"form": card["derivation"], "digest_alg": "SHA-256", "digest": hashlib.sha256(jcs(card)).hexdigest(),
            "expected_pin": card["anchor"], "uri": BUYER_EVIDENCE}


def payment_handlers() -> dict:
    """One test payment handler, declared by both profiles and named by the completion's instrument."""
    return {HANDLER: [{"id": HANDLER_ID, "version": "2026-08-25",
                       "spec": "https://example.com/ucp/test-tokenizer",
                       "schema": "https://example.com/ucp/test_tokenizer.json",
                       "available_instruments": [{"type": "card"}]}]}


def checkout_capabilities() -> dict:
    return {CHECKOUT: [ucp_entry(CHECKOUT)], AP2: [ucp_entry(AP2, CHECKOUT)], EXT: [ext_entry(CHECKOUT)]}


LINE_ITEM_ID = "li_1"


def checkout_response(status: str, member: dict, *, order: bool) -> dict:
    body: dict[str, Any] = {
        "ucp": {"version": UCP_VERSION, "status": "success", "capabilities": checkout_capabilities(),
                "payment_handlers": payment_handlers()},
        "id": CHECKOUT_ID,
        "status": status,
        "currency": "USD",
        "line_items": [{
            "id": LINE_ITEM_ID,
            "item": {"id": "item_123", "title": "Widget", "price": 2500},
            "quantity": 2,
            "totals": [{"type": "subtotal", "amount": 5000}, {"type": "total", "amount": 5000}],
        }],
        "totals": [{"type": "subtotal", "amount": 5000}, {"type": "tax", "amount": 400},
                   {"type": "total", "amount": 5400}],
        "links": [{"type": "terms_of_service", "url": f"{SHOP}/terms"}],
        EXT: member,
    }
    if order:
        body["order"] = {"id": ORDER_ID, "permalink_url": f"{SHOP}/orders/{ORDER_ID}"}
    return adapter.sign_checkout(body, adapter._private_scalar())


def sign_mandate(presented: dict) -> str:
    """Synthetic checkout mandate: compact ES256 JWS, platform key, payload = JCS(presented checkout)."""
    header = b64u(json.dumps({"alg": "ES256", "kid": PLATFORM_KID, "typ": "example+checkout-mandate"},
                             separators=(",", ":")).encode("ascii"))
    payload = b64u(jcs(presented))
    r, s = adapter.sign_es256(PLATFORM_SCALAR, f"{header}.{payload}".encode("ascii"))
    return f"{header}.{payload}.{b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def order_body(member: dict, *, returned: bool) -> dict:
    delivered = {"id": "evt_2", "occurred_at": DELIVERED_AT, "type": "delivered",
                 "line_items": [{"id": LINE_ITEM_ID, "quantity": 2}]}
    body: dict[str, Any] = {
        "ucp": {"version": UCP_VERSION, "capabilities": {ORDER: [ucp_entry(ORDER)], EXT: [ext_entry(ORDER)]}},
        "id": ORDER_ID,
        "checkout_id": CHECKOUT_ID,
        "permalink_url": f"{SHOP}/orders/{ORDER_ID}",
        "line_items": [{"id": LINE_ITEM_ID, "item": {"id": "item_123", "title": "Widget", "price": 2500},
                        "quantity": {"original": 2, "total": 1 if returned else 2, "fulfilled": 1 if returned else 2},
                        "totals": [{"type": "subtotal", "amount": 5000}, {"type": "total", "amount": 5000}],
                        "status": "fulfilled"}],
        "fulfillment": {"events": [delivered]},
        "currency": "USD",
        "totals": [{"type": "subtotal", "amount": 5000}, {"type": "tax", "amount": 400},
                   {"type": "total", "amount": 5400}],
        EXT: member,
    }
    if returned:
        body["adjustments"] = [{"id": "adj_1", "type": "return", "occurred_at": RETURNED_AT,
                                "status": "completed", "line_items": [{"id": LINE_ITEM_ID, "quantity": 1}],
                                "totals": [{"type": "total", "amount": -2700}]}]
    return body


def webhook(body: dict, webhook_id: str, timestamp: int, components: list[str] | None = None,
            target_uri: str = WEBHOOK_URL) -> dict:
    """An order webhook request signed per UCP's REST binding (RFC 9421, RFC 9530)."""
    raw = json.dumps(body, separators=(",", ":"), sort_keys=True)
    digest = "sha-256=:" + base64.b64encode(hashlib.sha256(raw.encode("utf-8")).digest()).decode() + ":"
    headers = {
        "Content-Type": "application/json",
        "UCP-Agent": f'profile="{BUSINESS_PROFILE_URL}"',
        "Webhook-Id": webhook_id,
        "Webhook-Timestamp": str(timestamp),
        "Content-Digest": digest,
    }
    if components is None:
        components = ["@method", "@authority", "@path", "ucp-agent", "content-digest", "content-type"]
    params = "(" + " ".join(f'"{c}"' for c in components) + f');keyid="{BUSINESS_KID}"'
    headers["Signature-Input"] = f"sig1={params}"
    base = signature_base("POST", target_uri, headers, components, params)
    r, s = adapter.sign_es256(adapter._private_scalar(), base.encode("utf-8"))
    headers["Signature"] = "sig1=:" + base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode() + ":"
    return {"method": "POST", "target_uri": target_uri, "headers": headers, "body": raw}


def signature_base(method: str, target_uri: str, headers: dict, components: list[str], params: str) -> str:
    """RFC 9421 section 2.5 signature base for the components UCP's REST binding signs."""
    from urllib.parse import urlsplit

    url = urlsplit(target_uri)
    lower = {k.lower(): v for k, v in headers.items()}
    lines = []
    for c in components:
        if c == "@method":
            value = method.upper()
        elif c == "@authority":
            value = url.netloc.lower()
        elif c == "@path":
            value = url.path
        elif c == "@query":
            value = "?" + url.query  # RFC 9421 section 2.2.7: "?" alone when there is no query
        else:
            value = lower[c]
        lines.append(f'"{c}": {value}')
    lines.append(f'"@signature-params": {params}')
    return "\n".join(lines)


def legacy_checkout(legacy_terms: dict) -> tuple[dict, str]:
    """The completed checkout and mandate of a deal made under 2026-12-06: the same checkout, its member
    naming the legacy terms capsule, and the extension entry at version 2026-12-06."""
    global EXT_VERSION, EXT_SCHEMA
    saved = EXT_VERSION, EXT_SCHEMA
    EXT_VERSION, EXT_SCHEMA = EXT_VERSION_V0, f"https://agentactioncapsule.org/ucp/{EXT_VERSION_V0}/schemas/evidence_link.json"
    try:
        terms_ref = {**ref(legacy_terms, record_uri("legacy-terms-standing")), "document_uri": f"{SHOP}/terms/standing.json"}
        member = {"deal_id": DEAL_ID, "terms": terms_ref}
        mandate = sign_mandate(checkout_response("ready_for_complete", member, order=False))
        return checkout_response("completed", member, order=True), mandate
    finally:
        EXT_VERSION, EXT_SCHEMA = saved


def legacy_profile(legacy_terms: dict) -> dict:
    """The business profile as a reader retained it when the 2026-12-06 deal's checkout was made: the
    extension at 2026-12-06, sealing the terms of that time, with neither 2026-12-16 member."""
    global EXT_VERSION, EXT_SCHEMA
    saved = EXT_VERSION, EXT_SCHEMA
    EXT_VERSION, EXT_SCHEMA = EXT_VERSION_V0, f"https://agentactioncapsule.org/ucp/{EXT_VERSION_V0}/schemas/evidence_link.json"
    try:
        profile = business_profile(legacy_terms)
    finally:
        EXT_VERSION, EXT_SCHEMA = saved
    config = profile["ucp"]["capabilities"][EXT][0]["config"]
    config["sealed_terms"] = {**ref(legacy_terms, record_uri("legacy-terms-standing")),
                              "document_uri": f"{SHOP}/terms/standing.json"}
    del config["history_card"], config["evidence_requests"]
    return profile


def ard_entry(commitment_octets: bytes) -> dict:
    return {
        "identifier": "urn:air:shop.example:shopping:shop",
        "displayName": "Example Shop",
        "type": "application/json",
        "url": BUSINESS_PROFILE_URL,
        "tags": ["evidence-request"],
        "trustManifest": {
            "identity": "shop.example",
            "attestations": [{
                "type": "evidence-commitment/1",
                "uri": f"{SHOP}/evidence/commitment.json",
                "mediaType": "application/json",
                "digest": "sha256:" + hashlib.sha256(commitment_octets).hexdigest(),
                "description": "Answers evidence requests about its own records; verify the commitment, not this entry",
            }],
        },
    }


# ---------------------------------------------------------------------------
# ACP (note, section 15): the same purchase, ACP 2026-04-17 at commit 7fdd78df
# ---------------------------------------------------------------------------


def acp_totals() -> list[dict]:
    return [{"type": "subtotal", "display_text": "Subtotal", "amount": 5000},
            {"type": "tax", "display_text": "Tax", "amount": 400},
            {"type": "total", "display_text": "Total", "amount": 5400}]


def acp_session(member: dict, order_member: dict) -> dict:
    """The CheckoutSessionWithOrder that completeCheckoutSession returns."""
    return {
        "id": ACP_SESSION_ID,
        "status": "completed",
        "currency": "usd",
        "line_items": [{"id": LINE_ITEM_ID, "item": {"id": "item_123", "name": "Widget", "unit_amount": 2500},
                        "quantity": 2,
                        "totals": [{"type": "subtotal", "display_text": "Subtotal", "amount": 5000},
                                   {"type": "total", "display_text": "Total", "amount": 5000}]}],
        "totals": acp_totals(),
        "fulfillment_options": [],
        "messages": [],
        "links": [{"type": "terms_of_use", "url": f"{SHOP}/terms"}],
        "capabilities": {"extensions": [{"name": ACP_EXT, "extends": ACP_EXTENDS, "spec": EXT_SPEC}]},
        ACP_MEMBER: member,
        "order": {"id": ACP_ORDER_ID, "checkout_session_id": ACP_SESSION_ID,
                  "permalink_url": f"{SHOP}/orders/{ACP_ORDER_ID}", ACP_MEMBER: order_member},
    }


def acp_order_event(member: dict) -> dict:
    """An order event the merchant POSTs by postOrderEvents (OAS-WH WebhookEvent, EventDataOrder)."""
    return {"type": "order_update", "data": {
        "type": "order", "id": ACP_ORDER_ID, "checkout_session_id": ACP_SESSION_ID,
        "permalink_url": f"{SHOP}/orders/{ACP_ORDER_ID}", "status": "completed",
        "fulfillments": [{"id": "ful_1", "type": "shipping", "status": "delivered",
                          "events": [{"id": "evt_2", "type": "delivered", "occurred_at": DELIVERED_AT}]}],
        "totals": acp_totals(),
        ACP_MEMBER: member,
    }}


def acp_entry(event: dict, target: dict) -> dict:
    """The entry a record target names in an ACP order: fulfillments[].events[] by id, or adjustments[]."""
    data = event["data"]
    if target["kind"] == "fulfillment_event":
        pool = [e for f in data.get("fulfillments", []) for e in f.get("events", [])]
    else:
        pool = data.get("adjustments", [])
    found = [e for e in pool if e.get("id") == target["id"]]
    assert len(found) == 1
    return found[0]


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------


def build() -> tuple[dict[str, Any], dict[str, Any]]:
    """Returns (examples, vectors): file name -> JSON value, or bytes for raw files."""
    terms = terms_file()
    terms_cap = capsule("terms-standing", TERMS_SEALED, {"type": TYPES_V1["terms"], "response_digest": json_digest(terms)})
    terms_ref = {**ref(terms_cap, record_uri("terms-standing")), "document_uri": f"{SHOP}/terms/standing.json"}
    card = buyer_card()
    pointer = card_pointer(card)

    create_request = {
        "line_items": [{"item": {"id": "item_123"}, "quantity": 2}],
        "currency": "USD",
        EXT: {"buyer_card": pointer},
    }
    member = {"deal_id": DEAL_ID, "terms": terms_ref, "buyer_card": pointer}
    presented = checkout_response("ready_for_complete", member, order=False)
    mandate = sign_mandate(presented)
    # The payment instrument follows UCP's own AP2 example; its token is a placeholder, and no capsule
    # digests it (the deal capsule commits to the mandate string only, note section 6).
    complete_request = {
        "payment": {"instruments": [{
            "id": "instr_1", "handler_id": HANDLER_ID, "type": "card", "selected": True,
            "display": {"description": "Visa **** 1234"},
            "credential": {"type": "PAYMENT_GATEWAY", "token": "example-payment-token"},
        }]},
        "ap2": {"checkout_mandate": mandate},
    }
    completed = checkout_response("completed", member, order=True)

    deal_cap = capsule(DEAL_ID, COMPLETED_AT, {"type": TYPES_V1["deal"], "external_ref": DEAL_ID,
                                 "response_digest": json_digest(completed)},
                       [cite(terms_cap), typed("ucp.checkout", json_digest(completed)),
                        typed("ap2.checkout_mandate", json_digest(mandate))])
    deal_ref = {**ref(deal_cap, record_uri(DEAL_ID)), "proofs": proofs_uri(DEAL_ID)}

    delivered_snapshot = order_body({"deal_id": DEAL_ID, "deal": deal_ref, "records": []}, returned=False)
    delivered_event = delivered_snapshot["fulfillment"]["events"][0]
    evt_cap = capsule(f"{DEAL_ID}-evt_2", "2026-12-03T15:00:05Z", {"type": TYPES_V1["entry"], "external_ref": DEAL_ID,
                                           "response_digest": json_digest(delivered_event)}, [cite(deal_cap)])
    evt_record = {"target": {"kind": "fulfillment_event", "id": "evt_2"},
                  "record": {**ref(evt_cap, record_uri(f"{DEAL_ID}-evt_2")), "proofs": proofs_uri(f"{DEAL_ID}-evt_2")}}
    delivered = order_body({"deal_id": DEAL_ID, "deal": deal_ref, "records": [evt_record]}, returned=False)

    returned_snapshot = order_body({"deal_id": DEAL_ID, "deal": deal_ref, "records": []}, returned=True)
    adjustment = returned_snapshot["adjustments"][0]
    adj_cap = capsule(f"{DEAL_ID}-adj_1", "2026-12-05T09:00:05Z", {"type": TYPES_V1["entry"], "external_ref": DEAL_ID,
                                           "response_digest": json_digest(adjustment)}, [cite(deal_cap)])
    adj_record = {"target": {"kind": "adjustment", "id": "adj_1"},
                  "record": ref(adj_cap, record_uri(f"{DEAL_ID}-adj_1"))}
    returned = order_body({"deal_id": DEAL_ID, "deal": deal_ref, "records": [evt_record, adj_record]},
                          returned=True)

    commitment_octets = carriers.CUR

    # Proof files: one log checkpoint over the four records, stamped by two witnesses (B gives no time).
    log = record_log([bytes.fromhex(c["capsule_id"]) for c in (terms_cap, deal_cap, evt_cap, adj_cap)])
    t = unix(STAMPED_AT)
    receipt_a = witness_receipt(WITNESS_A, log["checkpoint"], 2, 3, t)
    receipt_b = witness_receipt(WITNESS_B, log["checkpoint"], 0, 1, None)
    deal_proofs = proof_file(deal_cap, [stamp(log, 1, [receipt_a])],
                             [countersign(record_key(), deal_cap["capsule_id"], COMPLETED_AT)])
    evt_proofs = proof_file(evt_cap, [stamp(log, 2, [receipt_a, receipt_b])],
                            [countersign(COUNTERSIGNER, evt_cap["capsule_id"], COUNTERSIGNED_AT)])

    # The merchant's History card. The example reuses the corpus test card as the merchant's card: the
    # checks tie the signed answer to the merchant and read no card contents.
    published = answer(card_request(card, "history-card-publication"), card, record_key(), CARD_ANSWERED_AT)
    live_request = card_request(card, "buyer.example/2026-11-30/1")
    live = answer(live_request, card, record_key(), "2026-11-30T00:00:01Z")

    # ACP: the same deal id, terms capsule, item and total; the order inside the completed session
    # carries the deal id only.
    acp_member = {"deal_id": DEAL_ID, "terms": terms_ref}
    session = acp_session(acp_member, {"deal_id": DEAL_ID})
    acp_deal = capsule(f"acp-{DEAL_ID}", COMPLETED_AT, {"type": TYPES_V1["deal"], "external_ref": DEAL_ID,
                                                       "response_digest": json_digest(session)},
                       [cite(terms_cap), typed("acp.checkout_session", json_digest(session))])
    acp_deal_ref = ref(acp_deal, record_uri(f"acp-{DEAL_ID}"))
    acp_target = {"kind": "fulfillment_event", "id": "evt_2"}
    acp_snapshot = acp_order_event({"deal_id": DEAL_ID, "deal": acp_deal_ref, "records": []})
    acp_evt = capsule(f"acp-{DEAL_ID}-evt_2", "2026-12-03T15:00:05Z",
                      {"type": TYPES_V1["entry"], "external_ref": DEAL_ID,
                       "response_digest": json_digest(acp_entry(acp_snapshot, acp_target))}, [cite(acp_deal)])
    acp_event = acp_order_event({"deal_id": DEAL_ID, "deal": acp_deal_ref, "records": [
        {"target": acp_target, "record": ref(acp_evt, record_uri(f"acp-{DEAL_ID}-evt_2"))}]})

    # A deal begun under 2026-12-06 (note, section 16): ucp.* records, the mandate in request_digest,
    # and a return recorded after the merchant's profile moved to 2026-12-16.
    legacy_terms = capsule("legacy-terms-standing", "2026-10-01T00:00:00Z",
                           {"type": TYPES_V0["terms"], "response_digest": json_digest(terms)})
    legacy_completed, legacy_mandate = legacy_checkout(legacy_terms)
    legacy_deal = capsule(f"legacy-{DEAL_ID}", COMPLETED_AT,
                          {"type": TYPES_V0["deal"], "external_ref": DEAL_ID, "request_digest": json_digest(legacy_mandate),
                           "response_digest": json_digest(legacy_completed)}, [cite(legacy_terms)])
    legacy_deal_ref = ref(legacy_deal, record_uri(f"legacy-{DEAL_ID}"))
    legacy_snapshot = order_body({"deal_id": DEAL_ID, "deal": legacy_deal_ref, "records": []}, returned=True)
    legacy_adj = capsule(f"legacy-{DEAL_ID}-adj_1", "2026-12-17T09:00:05Z",
                         {"type": TYPES_V0["entry"], "external_ref": DEAL_ID,
                          "response_digest": json_digest(legacy_snapshot["adjustments"][0])}, [cite(legacy_deal)])
    legacy_evt = capsule(f"legacy-{DEAL_ID}-evt_2", "2026-12-03T15:00:05Z",
                         {"type": TYPES_V0["entry"], "external_ref": DEAL_ID,
                          "response_digest": json_digest(legacy_snapshot["fulfillment"]["events"][0])}, [cite(legacy_deal)])
    legacy_order = order_body({"deal_id": DEAL_ID, "deal": legacy_deal_ref, "records": [
        {"target": {"kind": "fulfillment_event", "id": "evt_2"}, "record": ref(legacy_evt, record_uri(f"legacy-{DEAL_ID}-evt_2"))},
        {"target": {"kind": "adjustment", "id": "adj_1"}, "record": ref(legacy_adj, record_uri(f"legacy-{DEAL_ID}-adj_1"))},
    ]}, returned=True)

    examples: dict[str, Any] = {
        "ard-entry.json": ard_entry(commitment_octets),
        "business-profile.json": business_profile(terms_cap),
        "platform-profile.json": platform_profile(),
        "01-create-checkout-request.json": create_request,
        "02-checkout-presented-response.json": presented,
        "03-complete-checkout-request.json": complete_request,
        "04-complete-checkout-response.json": completed,
        "05-webhook-delivered.json": webhook(delivered, "whk_0001", unix(DELIVERED_AT)),
        "06-webhook-returned.json": webhook(returned, "whk_0002", unix(RETURNED_AT)),
        "acp/01-complete-checkout-session-response.json": session,
        "acp/02-order-event-delivered.json": acp_event,
    }
    capsules = {"terms-standing": terms_cap, DEAL_ID: deal_cap, f"{DEAL_ID}-evt_2": evt_cap,
                f"{DEAL_ID}-adj_1": adj_cap, f"acp-{DEAL_ID}": acp_deal, f"acp-{DEAL_ID}-evt_2": acp_evt,
                "legacy-terms-standing": legacy_terms, f"legacy-{DEAL_ID}": legacy_deal,
                f"legacy-{DEAL_ID}-evt_2": legacy_evt, f"legacy-{DEAL_ID}-adj_1": legacy_adj}
    vectors: dict[str, Any] = {f"capsules/{name}.json": cap for name, cap in capsules.items()}
    vectors["terms-standing.json"] = terms
    vectors["buyer-card.json"] = card
    vectors["commitment.json"] = commitment_octets
    vectors[f"proofs/{DEAL_ID}.proofs.json"] = deal_proofs
    vectors[f"proofs/{DEAL_ID}-evt_2.proofs.json"] = evt_proofs
    vectors["witness-policy.json"] = witness_policy()
    vectors["history-card.json"] = published
    # The request as the buyer transmitted it: its digest is over these octets (interop-profile-v2 §6.2).
    vectors["evidence-request.json"] = jcs(live_request)
    vectors["evidence-answer.json"] = live
    vectors["legacy/04-complete-checkout-response.json"] = legacy_completed
    vectors["legacy/ap2-checkout-mandate.json"] = {"checkout_mandate": legacy_mandate}
    vectors["legacy/order.json"] = legacy_order
    vectors["legacy/business-profile.json"] = legacy_profile(legacy_terms)
    served = {record_uri(name): f"capsules/{name}.json" for name in capsules}
    served[f"{SHOP}/terms/standing.json"] = "terms-standing.json"
    served[f"{SHOP}/evidence/commitment.json"] = "commitment.json"
    served[proofs_uri(DEAL_ID)] = f"proofs/{DEAL_ID}.proofs.json"
    served[proofs_uri(f"{DEAL_ID}-evt_2")] = f"proofs/{DEAL_ID}-evt_2.proofs.json"
    served[f"{SHOP}/history/card.json"] = "history-card.json"
    vectors["manifest.json"] = {
        "set": "aac-ucp-extension-example-v1",
        "version": EXT_VERSION,
        "note": "docs/interop/ucp-extension.md",
        "ucp_commit": "87dd4b1fcff9105d68173120897237fa784c74ef",
        "acp_commit": "7fdd78df677a94dce04c770644b0fbbb1401272b",
        "served": dict(sorted(served.items())),
        "card_source": {"file": "buyer-card.json", "origin": CARD_ORIGIN},
        "merchant_card": "history-card.json carries the same corpus test card as the merchant's card; the checks read only its signed answer",
    }
    return examples, vectors


def encode(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def write(examples_dir: Path, vectors_dir: Path) -> None:
    examples, vectors = build()
    for directory, files in ((examples_dir, examples), (vectors_dir, vectors)):
        directory.mkdir(parents=True, exist_ok=True)
        for name, value in files.items():
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(encode(value))
    names = sorted(p.relative_to(vectors_dir).as_posix() for p in vectors_dir.rglob("*")
                   if p.is_file() and p.name != "SHA256SUMS")
    sums = "".join(f"{hashlib.sha256((vectors_dir / n).read_bytes()).hexdigest()}  {n}\n" for n in names)
    (vectors_dir / "SHA256SUMS").write_text(sums)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--examples", type=Path, default=EXAMPLES)
    parser.add_argument("--vectors", type=Path, default=VECTORS)
    args = parser.parse_args()
    write(args.examples, args.vectors)


if __name__ == "__main__":
    main()
