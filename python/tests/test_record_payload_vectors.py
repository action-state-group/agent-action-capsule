# SPDX-License-Identifier: BSD-3-Clause
"""vectors/evidence-request/record-payload.json and checkpoint-forms.json, whole replies checked by
``verify_record_payload_reply`` (profile §6.2.1, §6.2.3)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_action_capsule import cosekey
from agent_action_capsule import evidence_request as er
from agent_action_capsule.interop_profile import TrustPolicy

DIR = Path(__file__).resolve().parents[2] / "vectors" / "evidence-request"
CORPORA = {name: json.loads((DIR / name).read_text(encoding="utf-8"))
           for name in ("record-payload.json", "checkpoint-forms.json")}
CASES = [pytest.param(c, id=c["id"]) for corpus in CORPORA.values() for c in corpus["cases"]]


def _octets(message: dict) -> bytes:
    return message["octets_text"].encode() if "octets_text" in message else bytes.fromhex(message["octets_hex"])


def _check(inputs: dict) -> bytes | er.Refusal:
    media_type = inputs["request"]["media_type"]
    return er.verify_record_payload_reply(
        _octets(inputs["request"]), _octets(inputs["reply"]), responder=inputs["responder"],
        trust=TrustPolicy.from_dict({"log_keys": inputs["log_keys"]}), anchor_digest=inputs["anchor"],
        held_header=inputs.get("held_header"), binding="json" if media_type == "application/json" else "cbor")


@pytest.mark.parametrize("case", CASES)
def test_reply(case: dict) -> None:
    inputs, expect = case["inputs"], case["expect"]
    alg = inputs["log_keys"][0].get("alg")
    if alg is not None and not cosekey.mldsa_available(alg):
        pytest.skip("cryptography has no ML-DSA here")
    if expect["outcome"] == "payload":
        assert _check(inputs) == bytes.fromhex(expect["payload_hex"])
    elif expect["outcome"] == "refusal":
        got = _check(inputs)
        assert isinstance(got, er.Refusal) and got.reason == expect["reason"]
    elif expect["step"] == "request":
        with pytest.raises(ValueError, match="the request does not ask"):
            _check(inputs)
    else:
        with pytest.raises(er.VerificationError) as failed:
            _check(inputs)
        found = "anchor_inclusion is" in str(failed.value)
        assert found == ("anchor_inclusion" in expect), failed.value
        if found:
            assert f"anchor_inclusion is {expect['anchor_inclusion']}: {expect['step']}:" in str(failed.value)


def test_every_check_has_its_negative() -> None:
    """Each step a checkpoint or a payload can fail is failed by some case, and each algorithm passes."""
    steps = {c.values[0]["expect"].get("step") for c in CASES}
    assert steps >= {"request", "refusal", "envelope", "record_payload/1",
                     *(f"step {n}" for n in (3, 5, 6, 7, 8, 9, 10, 12, 13))}
    for corpus in CORPORA.values():
        assert corpus["count"] == len(corpus["cases"])
