#!/usr/bin/env python3
"""Generate the disclosure policy file corpus (vectors/disclosure-policy/).

The policy file is non-normative tooling: no specification owns it. Each case
holds one Capsule, the record (member name to preimage) the producer keeps,
the policy file text and the recipient to build for. The expected result is
written here by hand (the error code or the exact member list), and the
generator fails if the reference disagrees, so the implementation never
decides an expected result.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from agent_action_capsule import build_disclosure_envelope_from_policy, compute_capsule_id, json_digest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from generate_vectors import c_executed, seal  # noqa: E402

OUT = Path(__file__).resolve().parents[2] / "vectors" / "disclosure-policy"

AGENT_INPUT = {"amount": "500.00", "sku": "PO-9981"}
AGENT_OUTPUT = {"accepted": True, "order_id": "order-7"}

POLICY = json.dumps(
    {
        "format_version": "1",
        "recipients": {
            "auditor": {"disclose": ["agent_input", "agent_output"]},
            "customer": {"disclose": ["agent_output"]},
            "nobody": {"disclose": []},
        },
    },
    indent=2,
)


def capsule(**digests) -> dict:
    base = seal({**c_executed(), "model_attestation": {"compute_attestation": {}}})
    compute = base["model_attestation"]["compute_attestation"]
    for key, value in digests.items():
        compute[key] = json_digest(value)
    base["capsule_id"] = compute_capsule_id(base)
    return base


BOTH = capsule(agent_input_digest=AGENT_INPUT, agent_output_digest=AGENT_OUTPUT)
INPUT_ONLY = capsule(agent_input_digest=AGENT_INPUT)
NULL_INPUT = capsule(agent_input_digest=None)
RECORD = {"agent_input": AGENT_INPUT, "agent_output": AGENT_OUTPUT}


def nested(depth: int):
    """``depth`` nested arrays around ``null``: ``nested(1)`` is ``[null]``."""
    value = None
    for _ in range(depth):
        value = [value]
    return value


# The envelope adds two levels around a preimage, so 126 is the deepest preimage
# whose envelope text nests 128 levels.
AT_LIMIT = nested(126)
PAST_LIMIT = nested(127)
AT_LIMIT_CAPSULE = capsule(agent_input_digest=AT_LIMIT)
PAST_LIMIT_CAPSULE = capsule(agent_input_digest=PAST_LIMIT)
LONG_INTEGER = "9" * 4301


def policy(recipients: dict, **extra) -> str:
    return json.dumps({"format_version": "1", "recipients": recipients, **extra}, indent=2)


# (name, description, capsule, record, policy text, recipient, expected[, synthetic_nesting])
# synthetic_nesting maps a record member to a depth: the runner replaces that member's
# preimage with that many nested arrays around null, because the text of such a case
# would itself nest past the limit every reader enforces.
# expected: {"members": [...]} for a built envelope, {"error_code": "..."} for a refusal.
CASES = [
    ("pos-two-recipients-auditor", "one Capsule, the auditor recipient gets both eligible fields",
     BOTH, RECORD, POLICY, "auditor", {"members": ["agent_input", "agent_output"]}),
    ("pos-two-recipients-customer", "the same Capsule and record, the customer recipient gets only agent_output",
     BOTH, RECORD, POLICY, "customer", {"members": ["agent_output"]}),
    ("pos-empty-disclose", "a recipient with an empty disclose list gets the Capsule and no disclosure",
     BOTH, RECORD, POLICY, "nobody", {"members": []}),
    ("pos-null-preimage", "a record member that is present and null is disclosed when the Capsule commits to its digest",
     NULL_INPUT, {"agent_input": None}, policy({"auditor": {"disclose": ["agent_input"]}}), "auditor",
     {"members": ["agent_input"]}),
    ("neg-unknown-recipient", "a recipient id that is not named exactly (case differs) builds no envelope",
     BOTH, RECORD, POLICY, "Auditor", {"error_code": "policy_unknown_recipient"}),
    ("neg-empty-recipient", "an empty recipient id builds no envelope",
     BOTH, RECORD, POLICY, "", {"error_code": "policy_recipient_required"}),
    ("neg-duplicate-recipient-key", "a recipient id repeated as an object name is ambiguous and refuses the policy",
     BOTH, RECORD,
     '{"format_version":"1","recipients":{"auditor":{"disclose":["agent_input"]},"auditor":{"disclose":["agent_input","agent_output"]}}}',
     "auditor", {"error_code": "policy_malformed"}),
    ("neg-duplicate-root-key", "a repeated object name at the top level refuses the policy",
     BOTH, RECORD,
     '{"format_version":"1","format_version":"1","recipients":{"auditor":{"disclose":[]}}}',
     "auditor", {"error_code": "policy_malformed"}),
    ("neg-member-not-in-record", "a member the recipient is allowed but the record does not hold refuses the whole build",
     BOTH, {"agent_input": AGENT_INPUT}, POLICY, "customer", {"error_code": "policy_member_not_in_record"}),
    ("neg-malformed-json", "text that is not JSON builds no envelope",
     BOTH, RECORD, '{"format_version": "1", "recipients": ', "auditor", {"error_code": "policy_malformed"}),
    ("neg-unknown-key", "an unknown top-level key refuses the policy",
     BOTH, RECORD, policy({"auditor": {"disclose": []}}, note="x"), "auditor", {"error_code": "policy_malformed"}),
    ("neg-unknown-recipient-key", "an unknown key inside a recipient refuses the policy",
     BOTH, RECORD, policy({"auditor": {"disclose": [], "also": ["agent_input"]}}), "auditor",
     {"error_code": "policy_malformed"}),
    ("neg-bad-format-version", "an unsupported format_version refuses the policy",
     BOTH, RECORD, POLICY.replace('"format_version": "1"', '"format_version": "2"'), "auditor",
     {"error_code": "policy_malformed"}),
    ("neg-empty-recipients", "a policy with no recipients refuses",
     BOTH, RECORD, policy({}), "auditor", {"error_code": "policy_malformed"}),
    ("neg-ineligible-member", "a member outside the disclosure-eligibility table refuses the policy",
     BOTH, RECORD, policy({"auditor": {"disclose": ["agent_input"]}, "customer": {"disclose": ["secret"]}}), "auditor",
     {"error_code": "disclosure_ineligible_field"}),
    ("neg-duplicate-member", "a member repeated in one disclose list refuses the policy",
     BOTH, RECORD, policy({"auditor": {"disclose": ["agent_input", "agent_input"]}}), "auditor",
     {"error_code": "policy_malformed"}),
    ("neg-duplicate-member-before-ineligible", "a member repeated in a list is refused as malformed even when the name is also outside the registry",
     BOTH, RECORD, policy({"auditor": {"disclose": ["secret", "secret"]}}), "auditor",
     {"error_code": "policy_malformed"}),
    ("neg-first-invalid-recipient-in-sorted-order", "with two invalid recipients the refusal is the first by recipient id in sorted order",
     BOTH, RECORD, policy({"b": {"disclose": ["secret"]}, "a": {"disclose": ["agent_input", "agent_input"]}}), "a",
     {"error_code": "policy_malformed"}),
    ("neg-duplicate-then-syntax-error", "a repeated object name followed by a syntax error is refused as malformed",
     BOTH, RECORD, '{"format_version":"1","format_version":"1",}', "auditor", {"error_code": "policy_malformed"}),
    ("neg-no-committed-digest", "DE-2 still runs: the Capsule commits no digest for an allowed member",
     INPUT_ONLY, RECORD, POLICY, "customer", {"error_code": "disclosure_no_committed_digest"}),
    ("neg-digest-mismatch", "DE-3 still runs: the record's preimage does not match the committed digest",
     BOTH, {"agent_input": {"amount": "1.00", "sku": "PO-9981"}, "agent_output": AGENT_OUTPUT}, POLICY, "auditor",
     {"error_code": "disclosure_mismatch"}),
    ("neg-first-refusal-in-member-order", "with two failing members the first refusal is the one for agent_input, the first in sorted order",
     INPUT_ONLY, {"agent_input": {"amount": "1.00"}, "agent_output": AGENT_OUTPUT}, POLICY, "auditor",
     {"error_code": "disclosure_mismatch"}),
    ("neg-long-integer-after-ineligible-recipient",
     "an earlier recipient in sorted order lists an ineligible member and a later one holds a 4,301-digit integer: the refusal is the earlier recipient's, in every language",
     BOTH, RECORD,
     '{"format_version":"1","recipients":{"a":{"disclose":["secret"]},"b":{"disclose":[' + LONG_INTEGER + ']}}}',
     "a", {"error_code": "disclosure_ineligible_field"}),
    ("neg-long-integer-in-disclose",
     "a 4,301-digit integer where a member name is expected refuses the policy as malformed",
     BOTH, RECORD, '{"format_version":"1","recipients":{"a":{"disclose":[' + LONG_INTEGER + ']}}}', "a",
     {"error_code": "policy_malformed"}),
    ("pos-preimage-at-envelope-limit",
     "a preimage nested 126 levels builds: the envelope's own text nests 128 levels, the shared limit",
     AT_LIMIT_CAPSULE, {"agent_input": AT_LIMIT}, policy({"auditor": {"disclose": ["agent_input"]}}), "auditor",
     {"members": ["agent_input"]}),
    ("neg-preimage-past-envelope-limit",
     "a preimage nested 127 levels matches its committed digest but the envelope's text would nest 129 levels: refused, no envelope",
     PAST_LIMIT_CAPSULE, {"agent_input": None}, policy({"auditor": {"disclose": ["agent_input"]}}), "auditor",
     {"error_code": "disclosure_mismatch"}, {"agent_input": 127}),
    ("neg-byte-order-mark", "a leading byte order mark refuses the policy",
     BOTH, RECORD, "﻿" + POLICY, "auditor", {"error_code": "policy_malformed"}),
    ("neg-lone-surrogate", "a lone surrogate escape in a recipient id refuses the policy",
     BOTH, RECORD, '{"format_version":"1","recipients":{"a\\ud800":{"disclose":[]}}}', "auditor",
     {"error_code": "policy_malformed"}),
]


def materialize(record, synthetic):
    return {**record, **{member: nested(depth) for member, depth in (synthetic or {}).items()}}


def run(case_capsule, record, text, recipient):
    try:
        envelope = build_disclosure_envelope_from_policy(case_capsule, record, text, recipient)
    except ValueError as err:
        return {"error_code": str(err).split(":", 1)[0]}
    assert envelope["capsule"] == case_capsule
    return {"members": sorted(envelope["disclosures"])}


def main() -> None:
    OUT.mkdir(exist_ok=True)
    manifest = {
        "format_version": "1",
        "tooling": "non-normative: no specification owns the disclosure policy file",
        "count": len(CASES),
        "cases": [],
    }
    for name, description, case_capsule, record, text, recipient, expected, *rest in CASES:
        synthetic = rest[0] if rest else None
        got = run(case_capsule, materialize(record, synthetic), text, recipient)
        if got != expected:
            raise SystemExit(f"{name}: reference gave {got}, hand-written expectation is {expected}")
        kind = "positive" if "members" in expected else "negative"
        directory = OUT / name
        directory.mkdir(exist_ok=True)
        (directory / "input.json").write_text(
            json.dumps(
                {
                    "capsule": case_capsule,
                    "record": record,
                    **({"synthetic_nesting": synthetic} if synthetic else {}),
                    "policy": text,
                    "recipient": recipient,
                },
                indent=None if name == "pos-preimage-at-envelope-limit" else 2,
            )
            + "\n",
            encoding="utf-8",
        )
        result = {"description": description, "kind": kind, "ok": kind == "positive", **expected, "provenance": "spec-derived"}
        if kind == "positive":
            result["error_code"] = None
        else:
            result["members"] = None
        (directory / "expected.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        manifest["cases"].append({"name": name, "kind": kind, "description": description, "provenance": "spec-derived"})
    (OUT / "vectors.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
