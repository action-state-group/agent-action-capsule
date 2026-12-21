#!/usr/bin/env python3
"""Revoked-grant composition checker (candidate, case-local formats).

One agent action, one Agent Action Capsule (WHAT), and an authority leg (CAN):
a signed grant, a signed revocation of that grant, and a signed time receipt
over the capsule. The question is "was the action permitted when it ran".
Answers: "yes", "no", or "undecided". Never "no" for lack of evidence.

The grant, revocation and time receipt formats here are candidates local to
this case. No spec text defines them. Run: verify_revoked_grant.py <input.json>
Exit 0: the evidence checks passed and `permitted` is yes, no or undecided.
Exit 2: a stage failed, `failed_stage` names it, `permitted` is null.

An input is:
  { "pins": {"grant_issuer": <hex>, "time_attestor": <hex>},
    "action": {...}, "subject_digest": <hex>, "what": <capsule>,
    "grant": {...}, "revocation": {...}, "time_receipt": {...} | null }

What fixes "before": the capsule's receipted time (the time receipt's
`issued_at`, signed by a time attestor that is neither the grant issuer nor
the capsule's producer) against the revocation's signed time (`revoked_at`,
signed by the grant's issuer). The capsule's own `timestamp` is the producer's
clock and never fixes order. With no valid receipt the order is not
established and the answer is "undecided". An equal time is not "before" in
either direction, so it is also "undecided".
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime

try:
    from agent_action_capsule import verify as aac_verify
    from agent_action_capsule._ed25519_strict import verify_strict
    from agent_action_capsule.canonical import jcs, json_digest
except Exception:  # running from the repo tree without an install
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "python"))
    from agent_action_capsule import verify as aac_verify
    from agent_action_capsule._ed25519_strict import verify_strict
    from agent_action_capsule.canonical import jcs, json_digest

STAGES = [
    "subject_digest_recompute",   # action -> SHA-256(JCS(action)) == subject_digest
    "what_class1",                # the capsule passes Class-1 verification
    "what_binds_subject",         # capsule.compute_attestation.subject_digest == subject_digest
    "grant_signature",            # grant signed by the pinned grant issuer key
    "grant_cited",                # capsule.disposition.authority names this exact grant by digest
    "grant_subject",              # grant.subject == the capsule's acting principal (operator)
    "grant_covers_action",        # grant.action_digest == subject_digest
    "revocation_signature",       # revocation signed by a key, over the revocation without sig
    "revocation_names_grant",     # revocation.grant == digest of the grant, by the grant's issuer
    "revocation_time_wellformed",  # revoked_at is a real RFC 3339 UTC time to the second
    "receipt_present_or_undecided",  # no receipt: order is not established -> undecided
    "receipt_signature",          # receipt signed by the pinned time attestor, not the issuer
    "receipt_covers_capsule",     # receipt.subject == the capsule_id
    "receipt_time_wellformed",    # issued_at is a real RFC 3339 UTC time to the second
    "grant_valid_at_action",      # the receipted time is inside the grant's validity window
    "order",                      # receipted time against the revocation's signed time
]

_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_KEY = re.compile(r"[0-9a-f]{64}")


def _sig_ok(obj: dict, key_hex: object) -> bool:
    sig = obj.get("sig")
    # A key is 64 lowercase hex characters. Another spelling of the same key
    # would let one key pass as two, so it is not a key.
    if not (isinstance(key_hex, str) and _KEY.fullmatch(key_hex) and isinstance(sig, str)):
        return False
    try:
        body = jcs({k: v for k, v in obj.items() if k != "sig"})
        return bool(verify_strict(bytes.fromhex(key_hex), body, bytes.fromhex(sig)))
    except Exception:
        return False


def _time(value: object) -> str | None:
    """A real RFC 3339 UTC time to the second; such strings compare chronologically."""
    if not (isinstance(value, str) and _TIME.fullmatch(value)):
        return None
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return value


def check(bundle: dict):
    pins = bundle["pins"]
    action, what, sd = bundle["action"], bundle["what"], bundle["subject_digest"]
    grant, rev, rcpt = bundle["grant"], bundle["revocation"], bundle.get("time_receipt")
    r: dict[str, bool] = {}

    def stop(stage: str):
        return stage, None, r

    r["subject_digest_recompute"] = json_digest(action) == sd
    if not r["subject_digest_recompute"]:
        return stop("subject_digest_recompute")

    r["what_class1"] = bool(aac_verify(what).ok)
    if not r["what_class1"]:
        return stop("what_class1")

    ca = what.get("model_attestation", {}).get("compute_attestation", {}) or {}
    r["what_binds_subject"] = ca.get("subject_digest") == sd
    if not r["what_binds_subject"]:
        return stop("what_binds_subject")

    r["grant_signature"] = grant.get("key_id") == pins["grant_issuer"] and _sig_ok(grant, grant.get("key_id"))
    if not r["grant_signature"]:
        return stop("grant_signature")

    authority = (what.get("disposition") or {}).get("authority")
    r["grant_cited"] = authority == "grant:" + json_digest(grant)
    if not r["grant_cited"]:
        return stop("grant_cited")

    r["grant_subject"] = grant.get("subject") == what.get("operator")
    if not r["grant_subject"]:
        return stop("grant_subject")

    r["grant_covers_action"] = grant.get("action_digest") == sd
    if not r["grant_covers_action"]:
        return stop("grant_covers_action")

    r["revocation_signature"] = rev.get("key_id") == pins["grant_issuer"] and _sig_ok(rev, rev.get("key_id"))
    if not r["revocation_signature"]:
        return stop("revocation_signature")

    r["revocation_names_grant"] = rev.get("grant") == json_digest(grant) and rev.get("key_id") == grant.get("key_id")
    if not r["revocation_names_grant"]:
        return stop("revocation_names_grant")

    revoked_at = _time(rev.get("revoked_at"))
    r["revocation_time_wellformed"] = revoked_at is not None
    if revoked_at is None:
        return stop("revocation_time_wellformed")

    if rcpt is None:
        r["receipt_present_or_undecided"] = False
        return None, "undecided", r
    r["receipt_present_or_undecided"] = True

    r["receipt_signature"] = (
        rcpt.get("key_id") == pins["time_attestor"]
        and rcpt.get("key_id") != grant.get("key_id")
        and _sig_ok(rcpt, rcpt.get("key_id"))
    )
    if not r["receipt_signature"]:
        return stop("receipt_signature")

    r["receipt_covers_capsule"] = rcpt.get("subject") == what.get("capsule_id")
    if not r["receipt_covers_capsule"]:
        return stop("receipt_covers_capsule")

    at = _time(rcpt.get("issued_at"))
    r["receipt_time_wellformed"] = at is not None
    if at is None:
        return stop("receipt_time_wellformed")
    nb, na = _time(grant.get("not_before")), _time(grant.get("not_after"))
    r["grant_valid_at_action"] = nb is not None and na is not None and nb <= at <= na
    if not r["grant_valid_at_action"]:
        return stop("grant_valid_at_action")

    r["order"] = True
    if at < revoked_at:
        return None, "yes", r
    if at > revoked_at:
        return None, "no", r
    return None, "undecided", r


def main() -> int:
    if len(sys.argv) < 2:
        print(json.dumps({"error": "usage: verify_revoked_grant.py <input.json>"}))
        return 64
    failed, permitted, results = check(json.load(open(sys.argv[1])))
    print(json.dumps({"verified": failed is None, "failed_stage": failed, "permitted": permitted,
                      "stages": results}, indent=2))
    return 0 if failed is None else 2


if __name__ == "__main__":
    sys.exit(main())
