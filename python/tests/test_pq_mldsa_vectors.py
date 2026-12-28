# SPDX-License-Identifier: BSD-3-Clause
"""vectors/pq-mldsa/envelope and /record, and vectors/cnsa-sha384/record: ML-DSA Producer
Envelopes and record verdicts (AAC -07, Signature algorithms).

Every case of the shared corpus must give the vector's finding codes, verified
alg and public key, as the Go verifier does. ML-DSA needs ``cryptography>=48``;
the dev extra pins it, so the positive cases run in CI.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_action_capsule import cosekey
from agent_action_capsule.producer_envelope import verify_producer_envelope, verify_record_signature

CORPUS = json.loads(
    (Path(__file__).resolve().parents[2] / "vectors/pq-mldsa/envelope/vectors.json").read_text(encoding="utf-8")
)
CASES = {case["name"]: case for case in CORPUS["cases"]}
RECORD_CORPUS = json.loads(
    (Path(__file__).resolve().parents[2] / "vectors/pq-mldsa/record/vectors.json").read_text(encoding="utf-8")
)
RECORD_CASES = {case["name"]: case for case in RECORD_CORPUS["cases"]}
CNSA_RECORD_CORPUS = json.loads(
    (Path(__file__).resolve().parents[2] / "vectors/cnsa-sha384/record/vectors.json").read_text(encoding="utf-8")
)
CNSA_RECORD_CASES = {case["name"]: case for case in CNSA_RECORD_CORPUS["cases"]}



def test_ml_dsa_backend_is_available() -> None:
    # The dev extra pins cryptography>=48. A supported test environment without
    # an ML-DSA backend must fail here, not skip the vectors that need one.
    assert cosekey.mldsa_available(), "cryptography>=48 with an ML-DSA backend is required"


def _keys(case: dict) -> list[cosekey.Key]:
    return [cosekey.parse(bytes.fromhex(encoded)) for encoded in case["keys"]]


def test_corpus_is_complete() -> None:
    assert CORPUS["count"] == len(CORPUS["cases"]) == len(CASES) > 0


@pytest.mark.parametrize("name", list(CASES))
def test_pq_envelope_vector(name: str) -> None:
    case = CASES[name]
    result = verify_producer_envelope(case["capsule_id"], bytes.fromhex(case["envelope"]), _keys(case))
    expected = case["expected"]
    assert result.ok is expected["ok"]
    assert [finding.code for finding in result.findings] == expected["finding_codes"]
    assert result.signature_checked
    if expected["ok"]:
        assert result.alg == expected["alg"]
        assert result.public_key is not None and result.public_key.hex() == expected["public_key_hex"]
    else:
        # As Go: no verified algorithm and no authenticated key on a failure.
        assert result.public_key is None
        assert result.alg == 0


@pytest.mark.parametrize("name", ["mldsa65-valid", "mldsa87-cnsa-valid"])
def test_ml_dsa_without_keys_is_unresolved(name: str) -> None:
    case = CASES[name]
    result = verify_producer_envelope(case["capsule_id"], bytes.fromhex(case["envelope"]))
    assert not result.ok
    assert [finding.code for finding in result.findings] == ["envelope_key_unresolved"]


def test_ed25519_without_keys_still_verifies() -> None:
    case = CASES["ed25519-valid-with-keys"]
    assert verify_producer_envelope(case["capsule_id"], bytes.fromhex(case["envelope"])).ok


def test_record_corpus_is_complete() -> None:
    assert RECORD_CORPUS["count"] == len(RECORD_CORPUS["cases"]) == len(RECORD_CASES) == 23


@pytest.mark.parametrize("name", list(RECORD_CASES))
def test_pq_record_vector(name: str) -> None:
    case = RECORD_CASES[name]
    verdict, messages = verify_record_signature(case["record"], _keys(case))
    assert verdict == case["expected"]["verdict"], messages


def test_cnsa_record_corpus_is_complete() -> None:
    assert CNSA_RECORD_CORPUS["count"] == len(CNSA_RECORD_CORPUS["cases"]) == len(CNSA_RECORD_CASES) == 18


@pytest.mark.parametrize("name", list(CNSA_RECORD_CASES))
def test_cnsa_record_vector(name: str) -> None:
    # This package does not implement the CNSA 2.0 profile.
    case = CNSA_RECORD_CASES[name]
    verdict, messages = verify_record_signature(case["record"], _keys(case))
    assert verdict == case["expected"]["without_profile"], messages
