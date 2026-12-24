# SPDX-License-Identifier: BSD-3-Clause
"""The MCP evidence extension vectors are reproducible and agree with spec/mcp-evidence-extension-v0.md.

The generator states the expected values. This test re-runs it and requires byte-identical output.
It then checks every exchange case with this package's own Evidence Request code: the request
octets through ``interop_profile.carriage.mcp_request_octets``, the result through
``classify_mcp_result``, and every reply through ``evidence_request.parse_reply``,
``Envelope.verify`` / ``Envelope.verify_for`` and ``verify_refusal_offline`` / ``check_refusal``.
The discover, wake and record cases are checked by a small reader written here from §3.2, §5 and
§6.2 of the document, since no other implementation reads them.
"""
from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import cbor2
import pytest

from agent_action_capsule import evidence_request as er
from agent_action_capsule.canonical import jcs
from agent_action_capsule.interop_profile.carriage import classify_mcp_result, mcp_request_octets

ROOT = Path(__file__).resolve().parents[2]
DIR = ROOT / "vectors" / "mcp-evidence-extension-v0"
DATA = json.loads((DIR / "cases.json").read_text(encoding="utf-8"))
CASES = DATA["cases"]
IDENTIFIER = DATA["identifier"]
RESPONDER = DATA["responder_key"]
BINDING = {"application/json": "json", "application/cbor": "cbor"}
WAKE_EVENT = "evidence_request.arrived"
WAKE_MEMBERS = {"kind", "request_digest", "carriage_id"}


def by_kind(kind):
    return [pytest.param(c, id=c["id"]) for c in CASES if c["kind"] == kind]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- §3.2: the server's declaration -----------------------------------------------------------

def declares_v0(discover_result: dict) -> bool:
    """§3.2: the identifier's settings object says revision "v0". Other members are ignored."""
    extensions = discover_result.get("result", {}).get("capabilities", {}).get("extensions", {})
    return extensions.get(IDENTIFIER, {}).get("revision") == "v0"


@pytest.mark.parametrize("case", by_kind("discover"))
def test_discover(case):
    assert declares_v0(case["input"]) is case["expect"]["declares_v0"]


# --- §4: the exchange, read with the package's own carriage and ER code ------------------------

def read_exchange(case) -> dict:
    """The requester's reading: it classifies and binds against what it sent, not against the call as
    the responder received it (ER §11.1 rules 1, 3, 6)."""
    sent = bytes.fromhex(case["sent_request_hex"])
    media_type = case["sent_media_type"]
    received, _ = mcp_request_octets(case["call"]["params"])
    got = {"sent_digest": sha256(sent), "received_digest": sha256(received)}
    result = case["result"].get("result")  # None for a JSON-RPC error
    input_required = isinstance(result, dict) and result.get("resultType") == "input_required"
    classified = classify_mcp_result(result, media_type, input_required=input_required)
    if classified.outcome != "reply":
        got["outcome"] = classified.outcome
        return got
    (reply,) = classified.replies
    parsed = er.parse_reply(reply, BINDING[media_type])
    got["reply_sha256"] = sha256(reply)
    got["binds"] = parsed.request_digest == sha256(sent)
    if isinstance(parsed, er.Refusal):
        check = er.check_refusal(json.loads(reply)) if media_type == "application/json" else er.check_refusal_cbor(reply)
        got["outcome"], got["reason"] = "refusal", parsed.reason
        got["verifies"] = (parsed.key_id == RESPONDER and er.verify_refusal_offline(parsed)
                           and check.conformant and got["binds"])
        return got
    got["outcome"] = "artifact"
    got["self_verifies"] = _passes(parsed.verify)
    got["verifies"] = _passes(lambda: parsed.verify_for(sent, RESPONDER))
    return got


def _passes(check) -> bool:
    try:
        check()
    except er.VerificationError:
        return False
    return True


@pytest.mark.parametrize("case", by_kind("exchange"))
def test_exchange(case):
    assert read_exchange(case) == case["expect"]


def test_every_case_says_whether_it_must_fail():
    assert all(isinstance(c.get("must_fail"), bool) for c in CASES)
    for case in CASES:
        assert case["must_fail"] is case["description"].startswith("MUST FAIL"), case["id"]


def test_every_must_fail_exchange_is_not_a_verified_reply():
    """R4 for the exchange cases: no case marked must_fail reads as a reply that binds and verifies."""
    flagged = [c for c in CASES if c["kind"] == "exchange" and c["must_fail"]]
    assert flagged
    for case in flagged:
        got = read_exchange(case)
        assert not (got["outcome"] in {"artifact", "refusal"} and got.get("verifies")), case["id"]


# --- each must-fail case fails for the reason it states ---------------------------------------

def case_of(case_id: str) -> dict:
    return next(c for c in CASES if c["id"] == case_id)


def reply_of(case: dict, media_type: str) -> bytes:
    (reply,) = classify_mcp_result(case["result"]["result"], media_type).replies
    return reply


def sent_of(case: dict) -> bytes:
    return bytes.fromhex(case["sent_request_hex"])


def test_the_altered_reply_differs_by_one_artifact_octet():
    altered, good = (case_of(i) for i in ("exchange-reply-octet-altered", "exchange-artifact-cbor"))
    before, after = reply_of(good, "application/cbor"), reply_of(altered, "application/cbor")
    assert len(before) == len(after)
    assert sum(a != b for a, b in zip(before, after)) == 1
    with pytest.raises(er.VerificationError, match="artifact does not hash"):
        er.parse_reply(after, "cbor").verify_for(sent_of(altered), RESPONDER)


def test_the_transport_conditions_have_their_stated_shape():
    denied = case_of("exchange-error-not-authorized")["result"]["result"]
    assert denied["isError"] is True and "structuredContent" not in denied
    assert "not authorized" in denied["content"][0]["text"]
    error = case_of("exchange-jsonrpc-error")["result"]
    assert "error" in error and "result" not in error
    relabeled = case_of("exchange-reply-reencoded-json")
    assert relabeled["sent_media_type"] == "application/cbor"
    # Under its own label it is a good reply to the request sent: only the label stops it.
    er.parse_reply(reply_of(relabeled, "application/json"), "json").verify_for(sent_of(relabeled), RESPONDER)


def test_the_rehashing_responder_digested_a_re_encoding_of_what_it_received():
    case, good = (case_of(i) for i in ("exchange-request-reencoded", "exchange-artifact-cbor"))
    assert case["call"]["params"]["arguments"] == good["call"]["params"]["arguments"]
    envelope = er.parse_reply(reply_of(case, "application/cbor"), "cbor")
    envelope.verify_for(jcs(cbor2.loads(sent_of(case))), RESPONDER)
    with pytest.raises(er.VerificationError, match="request_digest"):
        envelope.verify_for(sent_of(case), RESPONDER)


def test_the_other_must_fail_cases_differ_from_a_passing_case_in_one_thing():
    settings = case_of("discover-other-revision")["input"]["result"]["capabilities"]["extensions"]
    assert settings[IDENTIFIER] == {"revision": "v1"}

    expected = json.loads(json.dumps(case_of("wake-listing")["listing"]))
    del expected["payloadSchema"]["additionalProperties"]
    assert case_of("wake-listing-open-payload")["listing"] == expected

    (good,) = case_of("wake-poll-occurrence")["poll_result"]["result"]["events"]
    (carries,) = case_of("wake-carries-request")["poll_result"]["result"]["events"]
    request = sent_of(case_of("exchange-artifact-cbor"))
    encoded = base64.urlsafe_b64encode(request).rstrip(b"=").decode("ascii")
    assert carries == dict(good, data=dict(good["data"], request=encoded))
    (renamed,) = case_of("wake-event-id-differs")["poll_result"]["result"]["events"]
    assert renamed == dict(good, eventId="e-77")

    cited, with_cursor = (case_of(i) for i in ("record-cites-wake", "record-digest-with-cursor"))
    assert with_cursor["occurrence"] == cited["occurrence"]
    assert with_cursor["reference"] == dict(cited["reference"], digest=sha256(jcs(cited["occurrence"])))


# --- §2, ER §11.1 rule 4: the client's declaration is carriage ---------------------------------

@pytest.mark.parametrize("case", by_kind("carriage"))
def test_client_declaration_is_carriage(case):
    assert len({c["id"] for c in case["calls"]}) == len(case["calls"]), "two JSON-RPC ids"
    digests = {sha256(mcp_request_octets(c["params"])[0]) for c in case["calls"]}
    assert (len(digests) == 1) is case["expect"]["equal"]
    assert digests == {case["expect"]["request_digest"]}
    metas = [json.dumps(c["params"]["_meta"], sort_keys=True) for c in case["calls"]]
    assert metas[0] != metas[1], "the two calls must differ in their carriage"


# --- §5: the wake ------------------------------------------------------------------------------

def listing_conforms(listing: dict) -> bool:
    """ER §11.5: an inputSchema that admits no arguments and a payloadSchema that admits exactly the
    wake's members. Read structurally: any schema of this simple shape that says so conforms."""
    inputs = listing.get("inputSchema", {})
    payload = listing.get("payloadSchema", {})
    return (listing.get("name") == WAKE_EVENT
            and inputs.get("type") == "object" and inputs.get("additionalProperties") is False
            and not inputs.get("properties") and not inputs.get("required")
            and payload.get("additionalProperties") is False
            and set(payload.get("properties", {})) == WAKE_MEMBERS
            and set(payload.get("required", [])) == {"kind", "request_digest"})


def occurrence_conforms(occ: dict) -> bool:
    data = occ.get("data")
    if occ.get("name") != WAKE_EVENT or not isinstance(data, dict):
        return False
    if not set(data) <= WAKE_MEMBERS or not {"kind", "request_digest"} <= set(data):
        return False
    if data["kind"] not in {"request", "reply"}:
        return False
    return "carriage_id" not in data or occ.get("eventId") == data["carriage_id"]


@pytest.mark.parametrize("case", by_kind("wake"))
def test_wake(case):
    if "listing" in case:
        assert listing_conforms(case["listing"]) is case["expect"]["conforms"]
        return
    (occ,) = case["poll_result"]["result"]["events"]
    assert occurrence_conforms(occ) is case["expect"]["conforms"]
    if case["expect"]["conforms"]:
        assert occ["data"]["request_digest"] == case["expect"]["request_digest"]


def test_the_wake_points_at_the_exchanged_request():
    """The poll wake's request_digest is the digest of the artifact case's request octets."""
    wake = next(c for c in CASES if c["id"] == "wake-poll-occurrence")
    exchange = next(c for c in CASES if c["id"] == "exchange-artifact-cbor")
    assert wake["expect"]["request_digest"] == sha256(bytes.fromhex(exchange["sent_request_hex"]))


# --- §6.2: a Capsule references entry citing an event ------------------------------------------

def event_digest(occ: dict) -> str:
    return sha256(jcs({k: occ[k] for k in ("eventId", "name", "timestamp", "data")}))


def test_the_cited_digest_is_the_poll_deliverys():
    """§6.2: push (with a cursor) and poll (without) give one digest for one occurrence."""
    record = next(c for c in CASES if c["id"] == "record-cites-wake")
    (polled,) = next(c for c in CASES if c["id"] == "wake-poll-occurrence")["poll_result"]["result"]["events"]
    assert "cursor" in record["occurrence"] and "cursor" not in polled
    assert record["reference"]["digest"] == event_digest(polled)


@pytest.mark.parametrize("case", by_kind("record"))
def test_record_reference(case):
    ref = case["reference"]
    assert set(ref) == {"type", "digest_alg", "digest", "citation_purpose"}
    assert (ref["type"], ref["digest_alg"], ref["citation_purpose"]) == ("mcp-event-occurrence", "SHA-256", "responds_to")
    assert (ref["digest"] == event_digest(case["occurrence"])) is case["expect"]["matches"]


# --- files ---------------------------------------------------------------------------------------

def test_generator_reproduces_every_file_byte_for_byte(tmp_path):
    (tmp_path / "README.md").write_bytes((DIR / "README.md").read_bytes())
    script = ROOT / "python" / "scripts" / "generate_mcp_evidence_extension_vectors.py"
    subprocess.run([sys.executable, str(script), "--out", str(tmp_path)], check=True)
    for path in DIR.iterdir():
        assert (tmp_path / path.name).read_bytes() == path.read_bytes(), path.name


def test_sources_are_pinned():
    for source in DATA["sources"]:
        assert sha256((ROOT / source["path"]).read_bytes()) == source["sha256"], source["path"]


def test_the_readme_lists_every_case():
    readme = (DIR / "README.md").read_text(encoding="utf-8")
    for case in CASES:
        assert f"`{case['id']}`" in readme, case["id"]


def test_manifest_matches_the_file():
    manifest = json.loads((DIR / "manifest.json").read_text(encoding="utf-8"))
    entry = manifest["files"][0]
    assert entry["path"] == "cases.json"
    assert entry["sha256"] == sha256((DIR / "cases.json").read_bytes())
    assert entry["count"] == len(CASES)
