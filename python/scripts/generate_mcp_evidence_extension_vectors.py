#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Generate the MCP evidence extension vectors in ../../vectors/mcp-evidence-extension-v0/.

Every expected result is written by hand below from spec/mcp-evidence-extension-v0.md and the
Evidence Request sections it maps onto, and each case cites them. The generator runs no responder
and no verifier, and signs nothing. It reads request and reply octets from two existing sets, pins
each source file by SHA-256, frames the octets as MCP JSON-RPC messages over the extension, and
writes the cases:

- vectors/interop-profile-v3/vectors.json, cases ``carriage-invariance`` (a deterministic CBOR
  request and its artifact response) and ``carriage-mcp-rehashes-json`` (an envelope over a JSON
  re-encoding of that request);
- vectors/interop/composition/mcp-example/: a JCS request and two signed refusals.

The must-fail cases alter octets in transit or break a rule of the extension's own (settings,
wake payload, event citation digest). Output: ``cases.json``, ``manifest.json`` and
``SHA256SUMS`` (``--out DIR`` to redirect). ``README.md`` is hand-written. Deterministic: no
clock, randomness or keys.

Run: cd python && python scripts/generate_mcp_evidence_extension_vectors.py
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

import cbor2

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vector_layout import dumps  # noqa: E402

from agent_action_capsule.canonical import jcs  # noqa: E402
from agent_action_capsule.evidence_request import parse_reply  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "vectors" / "mcp-evidence-extension-v0"
DOC = "spec/mcp-evidence-extension-v0.md"
IDENTIFIER = "org.agentactioncapsule/evidence-request"
SETTINGS = {"revision": "v0"}
EVENTS = "io.modelcontextprotocol/events"
WAKE_EVENT = "evidence_request.arrived"
PROTOCOL_VERSION = "2026-07-28"
RESPONDER = "e84fed8190a6116016bf68ef2fc1780a919e9ed2d9f88efb895a954ffd7f0117"

IP_SET = "vectors/interop-profile-v3/vectors.json"
EXAMPLE = "vectors/interop/composition/mcp-example"
SOURCES = [IP_SET, f"{EXAMPLE}/tools-call-evidence-request.json",
           f"{EXAMPLE}/refusal-policy-declined.json", f"{EXAMPLE}/answer-retention-expired.json"]


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load(rel: str):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


IP_CASES = {c["id"]: c for c in load(IP_SET)["cases"]}
CBOR_CALL = IP_CASES["carriage-invariance"]["inputs"]["mcp"]
REHASH_CALL = IP_CASES["carriage-mcp-rehashes-json"]["inputs"]["mcp"]
JSON_CALL = load(f"{EXAMPLE}/tools-call-evidence-request.json")
DECLINED = load(f"{EXAMPLE}/refusal-policy-declined.json")
EXPIRED = load(f"{EXAMPLE}/answer-retention-expired.json")

CBOR_REQUEST = unb64u(CBOR_CALL["call"]["arguments"]["request"])
JSON_REQUEST = unb64u(JSON_CALL["params"]["arguments"]["request"])
CBOR_REPLY = unb64u(CBOR_CALL["result"]["structuredContent"]["reply"])
REHASH_REPLY = unb64u(REHASH_CALL["result"]["structuredContent"]["reply"])
# The octets the rehashing responder digested: the JCS re-encoding of the CBOR request. Checked
# against that envelope's request_digest, so the case below carries what that responder received.
REENCODED_REQUEST = jcs(cbor2.loads(CBOR_REQUEST))
if hashlib.sha256(REENCODED_REQUEST).hexdigest() != parse_reply(REHASH_REPLY, "cbor").request_digest:
    raise SystemExit("carriage-mcp-rehashes-json no longer digests the JCS re-encoding of its request")

# The sections a case cites: this document's, then ER -04's, then ER -05's.
EXCHANGE_SECTIONS = {"doc": ["§3.3", "§4"], "er_04": ["§4", "§11.1", "§11.4"], "er_05": ["§4", "§11.1", "§11.4"]}


def client_meta(with_extension: bool) -> dict:
    caps: dict = {}
    if with_extension:
        caps = {"extensions": {IDENTIFIER: dict(SETTINGS)}}
    return {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientCapabilities": caps}


def call(rid: int, request: bytes, media_type: str, *, with_extension: bool = True) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {
        "_meta": client_meta(with_extension),
        "name": "evidence_request",
        "arguments": {"request": b64u(request), "media_type": media_type}}}


def complete(rid: int, reply: bytes, media_type: str, *, is_error: bool = False) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "result": {
        "resultType": "complete", "content": [], "isError": is_error,
        "structuredContent": {"reply": b64u(reply), "media_type": media_type}}}


def discover(settings) -> dict:
    extensions = {EVENTS: {"listChanged": True}}
    if settings is not None:
        extensions[IDENTIFIER] = settings
    return {"jsonrpc": "2.0", "id": 1, "result": {"resultType": "complete",
                                                   "capabilities": {"extensions": extensions}}}


def discover_cases() -> list[dict]:
    base = {"kind": "discover", "section": {"doc": ["§3.2", "§3.4"], "er_04": ["§11.4"], "er_05": ["§11.4"]}}
    rows = [
        ("discover-declares-v0", "The server declares this revision: exactly {\"revision\": \"v0\"}.",
         dict(SETTINGS), True, False),
        ("discover-no-entry", "No entry for the identifier. The extension is not offered; the ER's tools may "
         "still be called (§3.4), and nothing here is an absence.", None, False, False),
        ("discover-extra-member", "MUST FAIL: a settings member this revision does not define. Not this "
         "revision's declaration.", {"revision": "v0", "media_types": ["application/json"]}, False, True),
        ("discover-other-revision", "MUST FAIL: another revision string. Not this revision's declaration.",
         {"revision": "v1"}, False, True),
    ]
    return [dict(base, id=i, must_fail=f, description=d, input=discover(s), expect={"declares_v0": e})
            for i, d, s, e, f in rows]


def exchange(cid, description, sent, sent_media_type, received_call, result, expect, *, must_fail=False) -> dict:
    """A requester sent ``sent`` labeled ``sent_media_type``; ``received_call`` is the tools/call as the
    responder received it, which differs from what was sent only when an intermediary changed it.
    ``expect.sent_digest`` is SHA-256 of the octets sent, ``expect.received_digest`` that of the octets
    decoded from the received call."""
    return {"id": cid, "kind": "exchange", "section": EXCHANGE_SECTIONS, "must_fail": must_fail,
            "description": description,
            "sent_request_hex": sent.hex(), "sent_media_type": sent_media_type,
            "call": received_call, "result": result,
            "expect": dict({"sent_digest": sha256(sent)}, **expect)}


def reply_expect(outcome: str, request: bytes, reply: bytes, **extra) -> dict:
    return dict({"received_digest": sha256(request), "outcome": outcome, "reply_sha256": sha256(reply),
                 "binds": True, "verifies": True}, **extra)


def no_reply(outcome: str, request: bytes) -> dict:
    return {"received_digest": sha256(request), "outcome": outcome}


def exchange_cases() -> list[dict]:
    declined = unb64u(DECLINED["result"]["structuredContent"]["reply"])
    expired = unb64u(EXPIRED["result"]["structuredContent"]["reply"])
    json_mt, cbor_mt = "application/json", "application/cbor"
    flipped = bytearray(CBOR_REPLY)
    # One octet of the envelope's artifact bytes, which artifact_digest covers.
    at = CBOR_REPLY.index(b'{"example"') + 2
    flipped[at] ^= 0x01
    # A transit re-encoding of the CBOR envelope as JSON (the library's JSON form of the same envelope):
    # the octets change, and the label with them.
    cbor_as_json = parse_reply(CBOR_REPLY, "cbor").encode("json")
    j, c = JSON_REQUEST, CBOR_REQUEST
    return [
        exchange("exchange-artifact-cbor",
                 "An artifact response to a deterministic CBOR request (IP carriage-invariance), over the extension.",
                 c, cbor_mt, call(2, c, cbor_mt), complete(2, CBOR_REPLY, cbor_mt),
                 reply_expect("artifact", c, CBOR_REPLY, self_verifies=True)),
        exchange("exchange-refusal-policy-declined",
                 "A signed refusal, policy_declined, to a JCS request (mcp-example).",
                 j, json_mt, call(8, j, json_mt), complete(8, declined, json_mt),
                 reply_expect("refusal", j, declined, reason="policy_declined")),
        exchange("exchange-refusal-retention-expired",
                 "A signed refusal, retention_expired, to the same request: a separate reply.",
                 j, json_mt, call(8, j, json_mt), complete(8, expired, json_mt),
                 reply_expect("refusal", j, expired, reason="retention_expired")),
        exchange("exchange-refusal-with-error-flag",
                 "The refusal with isError true. The reply position decides: still the refusal (ER §11.4).",
                 j, json_mt, call(8, j, json_mt), complete(8, declined, json_mt, is_error=True),
                 reply_expect("refusal", j, declined, reason="policy_declined")),
        exchange("exchange-pending-input-required",
                 "A result asking for further input, with no reply: pending (ER §4.3).",
                 j, json_mt, call(8, j, json_mt),
                 {"jsonrpc": "2.0", "id": 8, "result": {"resultType": "input_required", "isError": False, "content": []}},
                 no_reply("pending", j)),
        exchange("exchange-error-not-authorized",
                 "MUST FAIL as a refusal: isError true, no structuredContent, text saying the caller is not authorized. "
                 "A transport condition, never a refusal (ER §11.1 rule 5).",
                 j, json_mt, call(8, j, json_mt),
                 {"jsonrpc": "2.0", "id": 8, "result": {"resultType": "complete", "isError": True,
                                                        "content": [{"type": "text", "text": "caller not authorized"}]}},
                 no_reply("transport_condition", j), must_fail=True),
        exchange("exchange-jsonrpc-error",
                 "MUST FAIL as a refusal: a JSON-RPC error. A transport condition (ER §11.4 Reply).",
                 j, json_mt, call(8, j, json_mt),
                 {"jsonrpc": "2.0", "id": 8, "error": {"code": -32602, "message": "Invalid params"}},
                 no_reply("transport_condition", j), must_fail=True),
        exchange("exchange-reply-octet-altered",
                 "MUST FAIL: one octet of the envelope's artifact bytes altered in transit. It parses and binds, "
                 "and does not verify (artifact_digest).",
                 c, cbor_mt, call(2, c, cbor_mt), complete(2, bytes(flipped), cbor_mt),
                 reply_expect("artifact", c, bytes(flipped), verifies=False, self_verifies=False), must_fail=True),
        exchange("exchange-reply-reencoded-json",
                 "MUST FAIL: the CBOR envelope re-encoded as JSON in transit and labeled application/json. The label "
                 "is not the request's, so it is not a reply (ER §11.4 Reply): a transport condition.",
                 c, cbor_mt, call(2, c, cbor_mt), complete(2, cbor_as_json, json_mt),
                 no_reply("transport_condition", c), must_fail=True),
        exchange("exchange-request-reencoded",
                 "MUST FAIL: an intermediary re-encoded the CBOR request as JCS JSON in transit, and the responder "
                 "digested the octets it received (IP carriage-mcp-rehashes-json). The received digest is not the "
                 "sent one; the envelope verifies on its own (self_verifies) and does not bind to the octets sent.",
                 c, cbor_mt, call(2, REENCODED_REQUEST, json_mt), complete(2, REHASH_REPLY, cbor_mt),
                 reply_expect("artifact", REENCODED_REQUEST, REHASH_REPLY, binds=False, verifies=False,
                              self_verifies=True), must_fail=True),
    ]


def carriage_cases() -> list[dict]:
    return [{
        "id": "carriage-client-declaration-invariant",
        "kind": "carriage",
        "must_fail": False,
        "section": {"doc": ["§2", "§3.3"], "er_04": ["§11.1 rule 4"], "er_05": ["§11.1 rule 4"]},
        "description": "The same request sent with and without the client's extension declaration, under two "
                       "JSON-RPC ids. The declaration and _meta are carriage: one request digest.",
        "calls": [call(2, CBOR_REQUEST, "application/cbor", with_extension=True),
                  call(3, CBOR_REQUEST, "application/cbor", with_extension=False)],
        "expect": {"request_digest": sha256(CBOR_REQUEST), "equal": True},
    }]


WAKE_LISTING = {
    "name": WAKE_EVENT,
    "inputSchema": {"type": "object", "additionalProperties": False},
    "payloadSchema": {"type": "object",
                      "properties": {"kind": {"enum": ["request", "reply"]},
                                     "request_digest": {"type": "string"},
                                     "carriage_id": {"type": "string"}},
                      "required": ["kind", "request_digest"],
                      "additionalProperties": False},
}


def occurrence(data: dict, event_id: str = "c-0001", **extra) -> dict:
    return dict({"eventId": event_id, "name": WAKE_EVENT, "timestamp": "2026-12-12T12:00:00Z", "data": data}, **extra)


WAKE = occurrence({"kind": "request", "request_digest": sha256(CBOR_REQUEST), "carriage_id": "c-0001"})


def wake_cases() -> list[dict]:
    sec = {"doc": ["§3.3", "§5"], "er_04": ["§11.5"], "er_05": ["§11.5"]}
    carries_bytes = copy.deepcopy(WAKE)
    carries_bytes["data"]["request"] = b64u(CBOR_REQUEST)
    empty_properties = copy.deepcopy(WAKE_LISTING)
    empty_properties["inputSchema"]["properties"] = {}
    open_payload = copy.deepcopy(WAKE_LISTING)
    del open_payload["payloadSchema"]["additionalProperties"]
    return [
        {"id": "wake-listing", "kind": "wake", "section": sec, "must_fail": False,
         "description": "The events/list entry in the form §5 shows.",
         "listing": WAKE_LISTING, "expect": {"conforms": True}},
        {"id": "wake-listing-empty-properties", "kind": "wake", "section": sec, "must_fail": False,
         "description": "An inputSchema with an empty properties map: it still admits no arguments (ER §11.5).",
         "listing": empty_properties, "expect": {"conforms": True}},
        {"id": "wake-listing-open-payload", "kind": "wake", "section": sec, "must_fail": True,
         "description": "MUST FAIL: a payloadSchema that admits members beyond the wake's (ER §11.5: exactly those).",
         "listing": open_payload, "expect": {"conforms": False}},
        {"id": "wake-poll-occurrence", "kind": "wake", "section": sec, "must_fail": False,
         "description": "A wake of kind request in an events/poll result; eventId is the carriage_id.",
         "poll_result": {"jsonrpc": "2.0", "id": 9, "result": {"resultType": "complete", "events": [WAKE]}},
         "expect": {"conforms": True, "request_digest": sha256(CBOR_REQUEST)}},
        {"id": "wake-carries-request", "kind": "wake", "section": sec, "must_fail": True,
         "description": "MUST FAIL: the wake's data carries the request octets in an extra member (ER §11.5: never the bytes).",
         "poll_result": {"jsonrpc": "2.0", "id": 9, "result": {"resultType": "complete", "events": [carries_bytes]}},
         "expect": {"conforms": False}},
        {"id": "wake-event-id-differs", "kind": "wake", "section": sec, "must_fail": True,
         "description": "MUST FAIL: a carriage_id exists and eventId is not it (ER §11.5).",
         "poll_result": {"jsonrpc": "2.0", "id": 9, "result": {"resultType": "complete",
                                                               "events": [dict(WAKE, eventId="e-77")]}},
         "expect": {"conforms": False}},
    ]


def event_digest(occ: dict) -> str:
    """§6.2: SHA-256 over JCS of eventId, name, timestamp and data only."""
    return sha256(jcs({k: occ[k] for k in ("eventId", "name", "timestamp", "data")}))


def record_cases() -> list[dict]:
    sec = {"doc": ["§6"], "aac_07": ["§5.5.5"], "aac_08": ["§5.5.5"]}
    pushed = dict(WAKE, cursor="cur-0042")
    good = {"type": "mcp-event-occurrence", "digest_alg": "SHA-256", "digest": event_digest(WAKE),
            "citation_purpose": "responds_to"}
    with_cursor = dict(good, digest=sha256(jcs(pushed)))
    return [
        {"id": "record-cites-wake", "kind": "record", "section": sec, "must_fail": False,
         "description": "A references entry naming the wake that triggered the action, delivered on push with a "
                        "cursor. The digest leaves cursor out, so it equals that of the poll delivery in wake-poll-occurrence.",
         "occurrence": pushed, "reference": good, "expect": {"matches": True}},
        {"id": "record-digest-with-cursor", "kind": "record", "section": sec, "must_fail": True,
         "description": "MUST FAIL: the digest taken over the occurrence with cursor included.",
         "occurrence": pushed, "reference": with_cursor, "expect": {"matches": False}},
    ]


def cases() -> list[dict]:
    out = discover_cases() + exchange_cases() + carriage_cases() + wake_cases() + record_cases()
    ids = [c["id"] for c in out]
    if len(set(ids)) != len(ids):
        raise SystemExit("duplicate case id")
    return out


def write(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    doc = {
        "binding": DOC,
        "status": "experimental",
        "provenance": "spec-derived",
        "generator": "python/scripts/generate_mcp_evidence_extension_vectors.py",
        "description": (
            "Evidence Request request and reply octets, reused from existing sets, framed as MCP JSON-RPC "
            "messages over the extension. Kinds: discover (the server's declaration), exchange (a tools/call and "
            "its result: digest, classification, binding, verification), carriage (the client declaration is "
            "carriage), wake (the ER's MCP Events wake), record (a Capsule references entry citing an event)."
        ),
        "identifier": IDENTIFIER,
        "settings": SETTINGS,
        "responder_key": RESPONDER,
        "sources": [{"path": p, "sha256": sha256((ROOT / p).read_bytes())} for p in SOURCES],
        "cases": cases(),
    }
    text = dumps(doc)
    (out / "cases.json").write_text(text, encoding="utf-8")
    manifest = {
        "binding": DOC,
        "provenance": "spec-derived",
        "generator": doc["generator"],
        "files": [{"path": "cases.json", "sha256": sha256(text.encode("utf-8")), "count": len(doc["cases"])}],
    }
    (out / "manifest.json").write_text(dumps(manifest), encoding="utf-8")
    lines = [f"{sha256(p.read_bytes())}  {p.name}"
             for p in sorted(out.iterdir()) if p.is_file() and p.name != "SHA256SUMS"]
    (out / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=OUT)
    write(parser.parse_args().out)


if __name__ == "__main__":
    main()
