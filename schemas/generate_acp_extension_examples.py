#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""
generate_acp_extension_examples.py

Generates the end-to-end example of docs/interop/acp-extension.md (version
2026-12-22) under ACP 2026-04-17: the discovery document, an ARD entry, a
checkout session from create (no card pointer) through an update that offers
the buyer's card to completion, and two order events (delivered, then a
completed return), under schemas/examples/acp-extension/; and the evidence
profile (as served now and as the agent fetched it at checkout), the capsules,
terms file, buyer card, evidence commitment, proof files and the merchant's
History card, under vectors/acp-extension/.

The records, proof files and card answer are built by the UCP extension's
generator (schemas/generate_ucp_extension_examples.py), so both notes' records
come from one implementation. The merchant rotates its record key between the
delivery and the return: the return record is signed by the new key, which the
profile at the session's URL lists by then (note, section 4).

Every key is a public test key derived from a public label, and Ed25519 is
deterministic, so the run is a pure function of this file, the UCP generator
and the inputs it reads. The URL tokens are derived from labels too: the
example shows their length; a merchant draws them at random (note, section 4).

README.md files are hand-written and never rewritten.

Regenerate with:
    python3 schemas/generate_acp_extension_examples.py
Then check with:
    python3 schemas/check_acp_extension_examples.py
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "schemas"))

import generate_ucp_extension_examples as gen  # noqa: E402
from agent_action_capsule.canonical import jcs, json_digest  # noqa: E402
from agent_action_capsule.media_types import CAPSULE_ID_MEDIA_TYPE  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from scitt_cose.cose_sign1 import sign_sign1  # noqa: E402

EXAMPLES = ROOT / "schemas" / "examples" / "acp-extension"
VECTORS = ROOT / "vectors" / "acp-extension"

ACP_VERSION = "2026-04-17"
ACP_COMMIT = "7fdd78df677a94dce04c770644b0fbbb1401272b"
EXT_VERSION = "2026-12-22"
EXT_NAME = f"org.agentactioncapsule.evidence_link@{EXT_VERSION}"
MEMBER = "evidence_link"
EXTENDS = ["$.CheckoutSessionCreateRequest.evidence_link", "$.CheckoutSessionUpdateRequest.evidence_link",
           "$.CheckoutSession.evidence_link", "$.Order.evidence_link"]
EXT_SCHEMA = f"https://agentactioncapsule.org/acp/{EXT_VERSION}/schemas/evidence_link.json"
EXT_SPEC = "https://github.com/action-state-group/agent-action-capsule/blob/main/docs/interop/acp-extension.md"
PROFILE_TYPE = "evidence-profile/1"

SHOP = gen.SHOP
API_BASE = f"{SHOP}/acp"
SESSION_ID = gen.ACP_SESSION_ID
ORDER_ID = gen.ACP_ORDER_ID
DEAL_ID = gen.DEAL_ID
ITEM_ID = "item_123"
LINE_ITEM_ID = gen.LINE_ITEM_ID
ROTATED_AT = "2026-12-04T00:00:00Z"
# When the agent received each order event, and so fetched the profile again (note, section 4).
RECEIVED_AT = {"07-order-event-delivered.json": "2026-12-03T15:00:10Z",
               "08-order-event-returned.json": "2026-12-05T09:00:10Z"}
NEW_RECORD_KID = "records-2027"


def token(label: str) -> str:
    """A 32-hex-digit (128-bit) URL token. Derived from a label so the example is reproducible; a
    merchant draws each one from a cryptographic random generator (note, section 4)."""
    return hashlib.sha256(f"acp-extension example: {label}".encode()).digest()[:16].hex()


# Public addresses: each carries a token (note, section 4).
PROFILE_URL = f"{API_BASE}/evidence-profiles/ep_{token('evidence profile')}.json"
TERMS_CAPSULE_URL = f"{SHOP}/records/terms_{token('standing terms capsule')}.json"
TERMS_FILE_URL = f"{SHOP}/terms/standing_{token('standing terms file')}.json"
HISTORY_CARD_URL = f"{SHOP}/history/card_{token('history card')}.json"
EVIDENCE_URL = f"{SHOP}/evidence/er_{token('evidence requests')}"
COMMITMENT_URL = f"{SHOP}/evidence/commitment.json"


def record_uri(name: str) -> str:
    """A private record, served on the ACP API's origin under the session's authentication (note, 7)."""
    return f"{API_BASE}/records/{name}.json"


def proofs_uri(name: str) -> str:
    return f"{API_BASE}/records/{name}.proofs.json"


def new_record_key() -> Ed25519PrivateKey:
    """The record key the merchant rotates to between the delivery and the return."""
    return gen.label_key("acp record key 2027")


def okp(kid: str, key: Ed25519PrivateKey) -> dict:
    return {"kid": kid, "kty": "OKP", "crv": "Ed25519", "x": gen.b64u(gen.raw_public(key)), "use": "sig", "alg": "EdDSA"}


def resign(record: dict, key: Ed25519PrivateKey) -> dict:
    """The same capsule signed by another record key: capsule_id excludes signature and key_id."""
    out = dict(record)
    out["signature"] = sign_sign1(
        bytes.fromhex(record["capsule_id"]), alg="EdDSA",
        private_key_pem=key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()),
        protected={3: CAPSULE_ID_MEDIA_TYPE, 4: gen.raw_public(key)}, unprotected={},
    ).hex()
    out["key_id"] = gen.raw_public(key).hex()
    return out


# ---------------------------------------------------------------------------
# The merchant's documents (note, sections 3, 4, 8)
# ---------------------------------------------------------------------------


def terms_ref(terms_cap: dict) -> dict:
    return {**gen.ref(terms_cap, TERMS_CAPSULE_URL), "document_uri": TERMS_FILE_URL}


def evidence_profile(terms_cap: dict, *, rotated: bool) -> dict:
    """evidence-profile/1 at PROFILE_URL: before the rotation it lists one record key; after it, both."""
    keys = [okp(gen.RECORD_KID, gen.record_key())]
    if rotated:
        keys.append(okp(NEW_RECORD_KID, new_record_key()))
    return {
        "type": PROFILE_TYPE,
        "keys": keys,
        "config": {
            "record_kids": [k["kid"] for k in keys],
            "card_forms": ["standard_history/5"],
            "sealed_terms": terms_ref(terms_cap),
            "history_card": {"form": "standard_history/5", "uri": HISTORY_CARD_URL},
            "evidence_requests": {"uri": EVIDENCE_URL},
        },
    }


def discovery() -> dict:
    """/.well-known/acp.json (RFC-DISC section 4.2): the extension by name and links only."""
    return {
        "protocol": {"name": "acp", "version": ACP_VERSION, "supported_versions": [ACP_VERSION]},
        "api_base_url": API_BASE,
        "transports": ["rest"],
        "capabilities": {"services": ["checkout", "orders"],
                         "extensions": [{"name": EXT_NAME, "spec": EXT_SPEC, "schema": EXT_SCHEMA}]},
    }


def ard_entry(commitment_octets: bytes) -> dict:
    return {
        "identifier": "urn:air:shop.example:shopping:shop-acp",
        "displayName": "Example Shop",
        "type": "application/json",
        "url": f"{SHOP}/.well-known/acp.json",
        "tags": ["evidence-request"],
        "trustManifest": {
            "identity": "shop.example",
            "attestations": [{
                "type": "evidence-commitment/1",
                "uri": COMMITMENT_URL,
                "mediaType": "application/json",
                "digest": "sha256:" + hashlib.sha256(commitment_octets).hexdigest(),
                "description": "Answers evidence requests about its own records; verify the commitment, not this entry",
            }],
        },
    }


# ---------------------------------------------------------------------------
# ACP messages (note, sections 3, 5, 6)
# ---------------------------------------------------------------------------


def declaration() -> dict:
    return {"name": EXT_NAME, "extends": EXTENDS, "schema": EXT_SCHEMA, "spec": EXT_SPEC}


def totals() -> list[dict]:
    return [{"type": "subtotal", "display_text": "Subtotal", "amount": 2500},
            {"type": "tax", "display_text": "Tax", "amount": 200},
            {"type": "total", "display_text": "Total", "amount": 2700}]


def session(status: str, member: dict, order_member: dict | None = None) -> dict:
    """A CheckoutSession, or with ``order_member`` the CheckoutSessionWithOrder completion returns."""
    body: dict[str, Any] = {
        "id": SESSION_ID,
        "status": status,
        "currency": "usd",
        "line_items": [{"id": LINE_ITEM_ID, "item": {"id": ITEM_ID, "name": "Widget", "unit_amount": 2500},
                        "quantity": 1,
                        "totals": [{"type": "subtotal", "display_text": "Subtotal", "amount": 2500},
                                   {"type": "total", "display_text": "Total", "amount": 2500}]}],
        "totals": totals(),
        "fulfillment_options": [],
        "messages": [],
        "links": [{"type": "terms_of_use", "url": f"{SHOP}/terms"}],
        "capabilities": {"extensions": [declaration()]},
        MEMBER: member,
    }
    if order_member is not None:
        body["order"] = {"id": ORDER_ID, "checkout_session_id": SESSION_ID,
                         "permalink_url": f"{SHOP}/orders/{ORDER_ID}", MEMBER: order_member}
    return body


def delivered_event() -> dict:
    return {"id": "evt_2", "type": "delivered", "occurred_at": gen.DELIVERED_AT}


def return_adjustment() -> dict:
    return {"id": "adj_1", "type": "return", "occurred_at": gen.RETURNED_AT, "status": "completed",
            "line_items": [{"id": LINE_ITEM_ID, "quantity": 1}], "amount": 2700, "currency": "usd"}


def order_event(member: dict, *, returned: bool) -> dict:
    """An order event the merchant POSTs by postOrderEvents (OAS-WH WebhookEvent, EventDataOrder): the
    full order (RFC-ORD section 6)."""
    data: dict[str, Any] = {
        "type": "order", "id": ORDER_ID, "checkout_session_id": SESSION_ID,
        "permalink_url": f"{SHOP}/orders/{ORDER_ID}", "status": "completed",
        "fulfillments": [{"id": "ful_1", "type": "shipping", "status": "delivered", "events": [delivered_event()]}],
        "totals": totals(),
    }
    if returned:
        data["adjustments"] = [return_adjustment()]
    data[MEMBER] = member
    return {"type": "order_update", "data": data}


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------


def build() -> tuple[dict[str, Any], dict[str, Any]]:
    """Returns (examples, vectors): file name -> JSON value, or bytes for raw files."""
    terms = gen.terms_file()
    terms_cap = gen.capsule("terms-standing", gen.TERMS_SEALED,
                            {"type": gen.TYPES_V1["terms"], "response_digest": json_digest(terms)})
    card = gen.buyer_card()
    pointer = gen.card_pointer(card)
    tref = terms_ref(terms_cap)

    create_request = {"line_items": [{"id": ITEM_ID}], "currency": "usd",
                      "capabilities": {"extensions": [EXT_NAME]}}
    created = session("not_ready_for_payment", {"profile": PROFILE_URL})
    update_request = {MEMBER: {"buyer_card": pointer}}
    member = {"profile": PROFILE_URL, "deal_id": DEAL_ID, "terms": tref, "buyer_card": pointer}
    ready = session("ready_for_payment", member)
    complete_request = {"payment_data": {"handler_id": "test_tokenizer",
                                         "instrument": {"type": "card",
                                                        "credential": {"type": "spt", "token": "example-payment-token"}}}}
    completed = session("completed", member, {"deal_id": DEAL_ID})

    deal_name = f"acp-{DEAL_ID}"
    deal_cap = gen.capsule(deal_name, gen.COMPLETED_AT,
                           {"type": gen.TYPES_V1["deal"], "external_ref": DEAL_ID, "response_digest": json_digest(completed)},
                           [gen.cite(terms_cap), gen.typed("acp.checkout_session", json_digest(completed))])
    deal_ref = {**gen.ref(deal_cap, record_uri(deal_name)), "proofs": proofs_uri(deal_name)}

    evt_name, adj_name = f"{deal_name}-evt_2", f"{deal_name}-adj_1"
    evt_cap = gen.capsule(evt_name, "2026-12-03T15:00:05Z",
                          {"type": gen.TYPES_V1["entry"], "external_ref": DEAL_ID,
                           "response_digest": json_digest(delivered_event())}, [gen.cite(deal_cap)])
    evt_record = {"target": {"kind": "fulfillment_event", "id": "evt_2"},
                  "record": {**gen.ref(evt_cap, record_uri(evt_name)), "proofs": proofs_uri(evt_name)}}
    delivered = order_event({"deal_id": DEAL_ID, "deal": deal_ref, "records": [evt_record]}, returned=False)

    # The return comes after the rotation: signed by the new record key (note, section 4).
    adj_cap = resign(gen.capsule(adj_name, "2026-12-05T09:00:05Z",
                                 {"type": gen.TYPES_V1["entry"], "external_ref": DEAL_ID,
                                  "response_digest": json_digest(return_adjustment())}, [gen.cite(deal_cap)]),
                     new_record_key())
    adj_record = {"target": {"kind": "adjustment", "id": "adj_1"}, "record": gen.ref(adj_cap, record_uri(adj_name))}
    returned = order_event({"deal_id": DEAL_ID, "deal": deal_ref, "records": [evt_record, adj_record]}, returned=True)

    commitment_octets = gen.carriers.CUR

    # Proof files (UCP-EXT section 13): one log checkpoint over the four records, two witnesses.
    log = gen.record_log([bytes.fromhex(c["capsule_id"]) for c in (terms_cap, deal_cap, evt_cap, adj_cap)])
    t = gen.unix(gen.STAMPED_AT)
    receipt_a = gen.witness_receipt(gen.WITNESS_A, log["checkpoint"], 2, 3, t)
    receipt_b = gen.witness_receipt(gen.WITNESS_B, log["checkpoint"], 0, 1, None)
    deal_proofs = gen.proof_file(deal_cap, [gen.stamp(log, 1, [receipt_a])],
                                 [gen.countersign(gen.record_key(), deal_cap["capsule_id"], gen.COMPLETED_AT)])
    evt_proofs = gen.proof_file(evt_cap, [gen.stamp(log, 2, [receipt_a, receipt_b])],
                                [gen.countersign(gen.COUNTERSIGNER, evt_cap["capsule_id"], gen.COUNTERSIGNED_AT)])

    # The merchant's History card (UCP-EXT section 14), signed by the record key the profile names.
    published = gen.answer(gen.card_request(card, "history-card-publication"), card, gen.record_key(), gen.CARD_ANSWERED_AT)
    live_request = gen.card_request(card, "buyer.example/2026-11-30/acp")
    live = gen.answer(live_request, card, gen.record_key(), "2026-11-30T00:00:01Z")

    examples: dict[str, Any] = {
        "acp.json": discovery(),
        "ard-entry.json": ard_entry(commitment_octets),
        "01-create-request.json": create_request,
        "02-create-response.json": created,
        "03-update-request.json": update_request,
        "04-update-response.json": ready,
        "05-complete-request.json": complete_request,
        "06-complete-response.json": completed,
        "07-order-event-delivered.json": delivered,
        "08-order-event-returned.json": returned,
    }
    capsules = {"terms-standing": terms_cap, deal_name: deal_cap, evt_name: evt_cap, adj_name: adj_cap}
    vectors: dict[str, Any] = {f"capsules/{name}.json": cap for name, cap in capsules.items()}
    vectors["evidence-profile.json"] = evidence_profile(terms_cap, rotated=True)
    vectors["evidence-profile-at-checkout.json"] = evidence_profile(terms_cap, rotated=False)
    vectors["terms-standing.json"] = terms
    vectors["buyer-card.json"] = card
    vectors["commitment.json"] = commitment_octets
    vectors[f"proofs/{deal_name}.proofs.json"] = deal_proofs
    vectors[f"proofs/{evt_name}.proofs.json"] = evt_proofs
    vectors["witness-policy.json"] = gen.witness_policy()
    vectors["history-card.json"] = published
    # The request as the buyer transmitted it: its digest is over these octets (interop-profile-v3 §6.2).
    vectors["evidence-request.json"] = jcs(live_request)
    vectors["evidence-answer.json"] = live
    served = {record_uri(name): f"capsules/{name}.json" for name in capsules if name != "terms-standing"}
    served[TERMS_CAPSULE_URL] = "capsules/terms-standing.json"
    served[TERMS_FILE_URL] = "terms-standing.json"
    served[PROFILE_URL] = "evidence-profile.json"
    served[COMMITMENT_URL] = "commitment.json"
    served[proofs_uri(deal_name)] = f"proofs/{deal_name}.proofs.json"
    served[proofs_uri(evt_name)] = f"proofs/{evt_name}.proofs.json"
    served[HISTORY_CARD_URL] = "history-card.json"
    vectors["manifest.json"] = {
        "set": "aac-acp-extension-example-v1",
        "version": EXT_VERSION,
        "note": "docs/interop/acp-extension.md",
        "acp_version": ACP_VERSION,
        "acp_commit": ACP_COMMIT,
        "served": dict(sorted(served.items())),
        # What the profile URL served over time: a reader fetching it at time t gets the last version
        # whose "from" is not after t. The first is the copy the agent fetched at checkout.
        "profile_versions": {"url": PROFILE_URL, "versions": [
            {"from": gen.TERMS_SEALED, "file": "evidence-profile-at-checkout.json",
             "description": "the evidence profile before the merchant added its new record key"},
            {"from": ROTATED_AT, "file": "evidence-profile.json",
             "description": "the evidence profile after the merchant added its new record key"},
        ]},
        "received_at": RECEIVED_AT,
        "card_source": {"file": "buyer-card.json", "origin": gen.CARD_ORIGIN},
        "merchant_card": "history-card.json carries the same corpus test card as the merchant's card; the checks read only its signed answer",
    }
    return examples, vectors


def write(examples_dir: Path, vectors_dir: Path) -> None:
    examples, vectors = build()
    for directory, files in ((examples_dir, examples), (vectors_dir, vectors)):
        directory.mkdir(parents=True, exist_ok=True)
        for name, value in files.items():
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(gen.encode(value))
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
