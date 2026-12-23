#!/usr/bin/env python3
"""Generate the revoked-grant composition cases and the worked MCP example bytes.

Candidate cases, local to this directory (see REVOKED-GRANT.md). A pure
function of this file: fixed test-only seeds, no clock, no randomness
(Ed25519 is deterministic). `build()` returns every file as {relative path:
bytes-as-text}; `main()` writes them under this directory. The check script
rebuilds them and compares, so the files cannot drift from the generator.

Output:
  pos-composition-grant-revoked-before-action/   permitted: no
  pos-composition-grant-revoked-after-action/    permitted: yes   (twin a)
  pos-composition-grant-order-undecided/         permitted: undecided (twin b)
  neg-composition-*/                         validly signed evidence that must
                                             fail at one named stage
  mcp-example/                               the worked example's request,
                                             reply, evidence request and the two
                                             separately signed answers
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent.parent / "python"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

from agent_action_capsule.canonical import compute_capsule_id, jcs, json_digest  # noqa: E402
from agent_action_capsule.evidence_request import PROFILE, request_digest  # noqa: E402

SPEC_VERSION = "draft-mih-scitt-agent-action-capsule-07"
CARRIAGE_SHA = "c661ceb73aad1e9d5bf9336a8268850247e02c42"
# the anchor digest A of spec/interop-profile-v3.md section 10, a fixed example pin
PIN = "6441370955d2b408884793962a664daec6bb25e06d76a2f53d8a80f66a675202"


class Key:
    def __init__(self, label: str):
        self.seed = hashlib.sha256(("aac-1050-revoked-grant/" + label).encode()).digest()
        self._k = Ed25519PrivateKey.from_private_bytes(self.seed)
        self.public = self._k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    def sign_obj(self, obj: dict) -> dict:
        """Add key_id and sig (Ed25519 over the JCS of the object without sig)."""
        out = dict(obj)
        out["key_id"] = self.public
        out.pop("sig", None)
        out["sig"] = self._k.sign(jcs(out)).hex()
        return out


ISSUER = Key("grant-issuer")
ATTESTOR = Key("time-attestor")
STRANGER = Key("unauthorized-signer")

OPERATOR = "site-agent.example"

ACTION = {
    "action_type": "mcp.tools.call",
    "tool": "set_load_limit",
    "arguments": {"facility": "site-west-04.example", "target_delta_kw": "12.0"},
    "requested_at": "2026-12-01T09:59:00Z",
}
OTHER_ACTION = {**ACTION, "arguments": {"facility": "site-west-04.example", "target_delta_kw": "40.0"}}


def capsule(action: dict, grant: dict, producer_time: str = "2026-12-01T10:00:00Z") -> dict:
    sd = json_digest(action)
    body = {
        "spec_version": SPEC_VERSION,
        "format_version": "4",
        "canonicalization_id": "jcs",
        "action_id": "mcp-call-0007",
        "action_type": "decide",
        "operator": OPERATOR,
        "developer": "site-agent@1",
        "timestamp": producer_time,
        "assurance": {"attestation_mode": "self_attested", "effect_mode": "dispatched_unconfirmed",
                      "ledger_mode": "standalone"},
        "disposition": {"approver": "policy", "authority": "grant:" + json_digest(grant),
                        "decision": "accept", "human_disposed": False, "verdict_class": "executed"},
        "effect": {"effect_attestation": "runtime_claimed", "status": "dispatched", "type": "load_limit"},
        "model_attestation": {"compute_attestation": {"subject_digest": sd}},
    }
    body["capsule_id"] = compute_capsule_id(body)
    return body


def make_grant(action: dict, subject: str = OPERATOR, not_after: str = "2027-05-01T00:00:00Z") -> dict:
    return ISSUER.sign_obj({
        "grant_version": "authority-grant/0", "grant_id": "grant-0001", "subject": subject,
        "action_digest": json_digest(action), "not_before": "2026-11-01T00:00:00Z", "not_after": not_after,
    })


def make_revocation(grant: dict, revoked_at: str, signer: Key = ISSUER) -> dict:
    return signer.sign_obj({"revocation_version": "grant-revocation/0", "grant": json_digest(grant),
                            "revoked_at": revoked_at})


def make_receipt(what: dict, issued_at: str, signer: Key = ATTESTOR) -> dict:
    return signer.sign_obj({"receipt_version": "time-receipt/0", "subject": what["capsule_id"],
                            "issued_at": issued_at})


def bundle(*, revoked_at: str, receipt_at: str | None, action: dict = ACTION) -> dict:
    grant = make_grant(action)
    what = capsule(action, grant)
    return {
        "pins": {"grant_issuer": ISSUER.public, "time_attestor": ATTESTOR.public},
        "action": action, "subject_digest": json_digest(action), "what": what, "grant": grant,
        "revocation": make_revocation(grant, revoked_at),
        "time_receipt": make_receipt(what, receipt_at) if receipt_at else None,
    }


def _dump(obj: object) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def mutants() -> dict[str, tuple[dict, str, str]]:
    """name -> (input, failed_stage, description). Each decides nothing and must
    fail at its own stage. Two (grant-altered, receipt-time-altered) are changed
    after signing; every other one is signed correctly."""
    out: dict[str, tuple[dict, str, str]] = {}
    base = lambda: bundle(revoked_at="2026-12-01T11:00:00Z", receipt_at="2026-12-01T10:00:30Z")  # noqa: E731

    b = base()  # a grant for a different action, validly signed and cited
    g = make_grant(OTHER_ACTION)
    b["grant"], b["what"] = g, capsule(ACTION, g)
    b["revocation"], b["time_receipt"] = make_revocation(g, "2026-12-01T11:00:00Z"), make_receipt(b["what"], "2026-12-01T10:00:30Z")
    out["grant-wrong-action"] = (b, "grant_covers_action", "A validly signed grant that covers a different action.")

    b = base()  # wrong subject
    g = make_grant(ACTION, subject="other-agent.example")
    b["grant"], b["what"] = g, capsule(ACTION, g)
    b["revocation"], b["time_receipt"] = make_revocation(g, "2026-12-01T11:00:00Z"), make_receipt(b["what"], "2026-12-01T10:00:30Z")
    out["grant-wrong-subject"] = (b, "grant_subject", "A validly signed grant issued to another principal.")

    b = base()  # expired before the receipted time
    g = make_grant(ACTION, not_after="2026-11-30T00:00:00Z")
    b["grant"], b["what"] = g, capsule(ACTION, g)
    b["revocation"], b["time_receipt"] = make_revocation(g, "2026-12-01T11:00:00Z"), make_receipt(b["what"], "2026-12-01T10:00:30Z")
    out["grant-expired"] = (b, "grant_valid_at_action", "A validly signed grant whose window ended before the receipted time.")

    b = base()  # revocation for another grant
    other = make_grant(OTHER_ACTION)
    b["revocation"] = make_revocation(other, "2026-12-01T09:00:00Z")
    out["revocation-other-grant"] = (b, "revocation_names_grant", "A validly signed revocation of a different grant. It must not make this one revoked.")

    b = base()  # revocation signed by a key that is not the issuer
    b["revocation"] = make_revocation(b["grant"], "2026-12-01T09:00:00Z", signer=STRANGER)
    out["revocation-not-issuer"] = (b, "revocation_signature", "A revocation signed by a key other than the grant's issuer.")

    b = base()  # receipt over another capsule
    other_what = capsule(OTHER_ACTION, make_grant(OTHER_ACTION))
    b["time_receipt"] = make_receipt(other_what, "2026-12-01T10:00:30Z")
    out["receipt-other-capsule"] = (b, "receipt_covers_capsule", "A validly signed receipt over another capsule.")

    b = base()  # receipt by an unauthorized signer
    b["time_receipt"] = make_receipt(b["what"], "2026-12-01T10:00:30Z", signer=STRANGER)
    out["receipt-unauthorized-signer"] = (b, "receipt_signature", "A well-formed receipt signed by a key that is not the pinned time attestor.")

    b = base()  # receipt by the grant issuer itself
    b["pins"]["time_attestor"] = ISSUER.public
    b["time_receipt"] = make_receipt(b["what"], "2026-12-01T10:00:30Z", signer=ISSUER)
    out["receipt-signed-by-issuer"] = (b, "receipt_signature", "A receipt signed by the grant issuer, who is not independent of the revocation.")

    b = base()  # the issuer signs the receipt under an uppercase spelling of its own key
    up = ISSUER.public.upper()
    b["pins"]["time_attestor"] = up
    rc = {"receipt_version": "time-receipt/0", "subject": b["what"]["capsule_id"], "issued_at": "2026-12-01T10:00:30Z", "key_id": up}
    rc["sig"] = ISSUER._k.sign(jcs(rc)).hex()
    b["time_receipt"] = rc
    out["receipt-issuer-key-uppercase"] = (b, "receipt_signature", "The grant issuer signs the receipt under an uppercase spelling of its own key, with a matching pin. A key is 64 lowercase hex characters; another spelling is not a second key.")

    b = base()  # the issuer key with a trailing newline, which a line-anchored pattern accepts
    nl = ISSUER.public + "\n"
    b["pins"]["time_attestor"] = nl
    rc = {"receipt_version": "time-receipt/0", "subject": b["what"]["capsule_id"], "issued_at": "2026-12-01T10:00:30Z", "key_id": nl}
    rc["sig"] = ISSUER._k.sign(jcs(rc)).hex()
    b["time_receipt"] = rc
    out["receipt-issuer-key-newline"] = (b, "receipt_signature", "The grant issuer signs the receipt under its own key written with a trailing newline, with a matching pin. A key is exactly 64 lowercase hex characters.")

    b = base()  # a signed revocation whose time is written with non-ASCII digits
    b["revocation"] = make_revocation(b["grant"], "\uff12\uff10\uff12\uff16-12-01T09:00:00Z")
    out["revocation-time-nonascii"] = (b, "revocation_time_wellformed", "A validly signed revocation whose year is written with full-width digits, which compare after ASCII text and would reverse the order.")

    b = base()  # a signed revocation whose time is not a real time
    b["revocation"] = make_revocation(b["grant"], "2026-12-01T10:99:00Z")
    out["revocation-time-invalid"] = (b, "revocation_time_wellformed", "A validly signed revocation whose time has minute 99.")

    b = base()  # a signed receipt whose time is not a real time
    b["time_receipt"] = make_receipt(b["what"], "2026-13-01T10:00:30Z")
    out["receipt-time-invalid"] = (b, "receipt_time_wellformed", "A validly signed receipt whose time has month 13.")

    b = base()  # receipt time altered after signing
    b["time_receipt"] = dict(b["time_receipt"], issued_at="2026-12-01T08:00:00Z")
    out["receipt-time-altered"] = (b, "receipt_signature", "A receipt whose time was changed after signing.")

    b = base()  # grant signature flipped
    b["grant"] = dict(b["grant"], not_after="2030-01-01T00:00:00Z")
    out["grant-altered"] = (b, "grant_signature", "A grant changed after signing.")
    return out


def build() -> dict[str, str]:
    files: dict[str, str] = {}
    cases = {
        "pos-composition-grant-revoked-before-action": ("2026-12-01T09:00:00Z", "2026-12-01T10:00:30Z", "no",
            "The grant was revoked (signed 09:00:00) before the receipted action time (10:00:30). The capsule verifies; the answer to \"was it permitted\" is no."),
        "pos-composition-grant-revoked-after-action": ("2026-12-01T11:00:00Z", "2026-12-01T10:00:30Z", "yes",
            "Twin (a): the same call, with the revocation signed after the receipted action time. The answer is yes."),
        "pos-composition-grant-order-undecided": ("2026-12-01T10:30:00Z", None, "undecided",
            "Twin (b): no time receipt covers the capsule. Its own timestamp (10:00:00) is the producer's clock and fixes nothing, so the order against the revocation (10:30:00) is not established. The answer is undecided, never no."),
    }
    for name, (rev_at, rcpt_at, permitted, desc) in cases.items():
        b = bundle(revoked_at=rev_at, receipt_at=rcpt_at)
        files[f"{name}/input.json"] = _dump(b)
        files[f"{name}/expected.json"] = _dump({
            "description": desc, "verified": True, "failed_stage": None, "permitted": permitted,
            "status": "candidate", "provenance": "local-format",
            "what_capsule_id_recomputed": b["what"]["capsule_id"],
        })
    for name, (b, stage, desc) in mutants().items():
        files[f"neg-composition-{name}/input.json"] = _dump(b)
        files[f"neg-composition-{name}/expected.json"] = _dump({
            "description": desc, "verified": False, "failed_stage": stage, "permitted": None,
            "status": "candidate", "provenance": "local-format"})

    # The worked example's wire messages.
    before = bundle(revoked_at="2026-12-01T09:00:00Z", receipt_at="2026-12-01T10:00:30Z")
    callee = {
        "spec_version": SPEC_VERSION, "format_version": "4", "canonicalization_id": "jcs",
        "action_id": "mcp-call-0007/host", "action_type": "fyi", "operator": "tool-host.example",
        "developer": "tool-host@1", "timestamp": "2026-12-01T10:00:02Z",
        "assurance": {"attestation_mode": "self_attested", "effect_mode": "not_applicable", "ledger_mode": "standalone"},
        "model_attestation": {"compute_attestation": {"subject_digest": json_digest(ACTION)}},
    }
    callee["capsule_id"] = compute_capsule_id(callee)
    files["mcp-example/capsule-caller.json"] = _dump(before["what"])
    files["mcp-example/capsule-tool-host.json"] = _dump(callee)
    files["mcp-example/tools-call-application.json"] = _dump({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": ACTION["tool"], "arguments": ACTION["arguments"]}})

    # The caller asks the tool host for the record its own capsule is missing,
    # through the evidence_request tool (spec/interop-profile-v3.md 11.4.5): a
    # JSON request naming its profile, base64url without padding, with its
    # media_type.
    request_octets = jcs({"coverage": {"expected_pin": PIN}, "nonce": "mcp-call-0007", "profile": PROFILE,
                          "subject": {"record": callee["capsule_id"]}})
    req_digest = request_digest(request_octets)
    request_b64 = base64.urlsafe_b64encode(request_octets).rstrip(b"=").decode()
    files["mcp-example/evidence-request.json"] = request_octets.decode()
    files["mcp-example/tools-call-evidence-request.json"] = _dump({
        "jsonrpc": "2.0", "id": 8, "method": "tools/call",
        "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                             "io.modelcontextprotocol/clientCapabilities": {}},
                   "name": "evidence_request",
                   "arguments": {"media_type": "application/json", "request": request_b64}}})

    # Two separately signed answers to that one request, each a complete MCP
    # result (resultType complete, isError false, structuredContent reply).
    refusals = json.load(open(HERE.parent.parent / "evidence-request" / "refusal.json"))
    primary = refusals["keys"]["primary"]
    resp = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(primary["seed_hex"]))
    for reason, issued, name in (("policy_declined", "2026-12-01T10:05:00Z", "refusal-policy-declined"),
                                 ("retention_expired", "2026-12-01T10:06:00Z", "answer-retention-expired")):
        signed = {"issued_at": issued, "reason": reason, "request_digest": req_digest}
        sig = resp.sign(jcs(signed)).hex()
        reply = jcs({**signed, "key_id": primary["public_key_hex"], "sig": sig})
        files[f"mcp-example/{name}.json"] = _dump({
            "jsonrpc": "2.0", "id": 8,
            "result": {"resultType": "complete", "isError": False, "content": [],
                       "structuredContent": {"media_type": "application/json",
                                             "reply": base64.urlsafe_b64encode(reply).rstrip(b"=").decode()}},
            "decoded_reply": json.loads(reply), "signing_body": jcs(signed).decode()})
    files["mcp-example/README.md"] = (
        "Wire messages of the worked example (`docs/examples/mcp-tool-call-worked-example.md`).\n\n"
        "- `capsule-caller.json` and `capsule-tool-host.json`: the two sides' capsules for the call. Both verify and both carry the call's action digest.\n"
        "- `tools-call-application.json`: the `tools/call` whose action the capsule records. Its JSON-RPC `id` (7) is carriage and is not in the capsule.\n"
        "- `evidence-request.json` and `tools-call-evidence-request.json`: the evidence request the caller sends for the tool host's capsule, and the `evidence_request` `tools/call` that carries it (`spec/interop-profile-v3.md` section 11.4.5: `request` in base64url, `media_type`).\n"
        "- `refusal-policy-declined.json` and `answer-retention-expired.json`: two separately signed answers to that request, each a complete MCP result with its own reply bytes, signing body, reason and issue time. They are alternatives for the same call (`id` 8). Neither is silence, and neither is the other.\n"
        "Generated by `generate_revoked_grant.py`; do not edit by hand.\n")
    return files


def main() -> int:
    for rel, text in build().items():
        p = HERE / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
