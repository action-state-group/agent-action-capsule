# SPDX-License-Identifier: Apache-2.0
"""vectors/evidence-request/history-card-mldsa.json against history_card.check_history_card_2_with_keys.

The cards are written once by the Rust crate: Ed25519 (-8, -19), ML-DSA-65 (-49) and ML-DSA-87
(-50) checkpoints, checked under trusted keys per log.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from agent_action_capsule import cosekey  # noqa: E402
from agent_action_capsule import history_card as hc  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "vectors" / "evidence-request"
CORPUS = json.loads((VECTORS / "history-card-mldsa.json").read_text("utf-8"))
CASES = CORPUS["cases"]
MLDSA = {-49, -50}


def _keys(case: dict) -> list[hc.TrustedKey]:
    return [hc.TrustedKey(t["log_id"], bytes.fromhex(CORPUS["keys"][t["key"]])) for t in case["trusted"]]


def _needs_backend(case: dict) -> bool:
    return case["alg"] in MLDSA and not cosekey.mldsa_available(case["alg"])


def test_corpus_header() -> None:
    assert CORPUS["draft"] == "draft-mih-agent-evidence-request-03"
    assert CORPUS["count"] == len(CASES)
    assert {c["alg"] for c in CASES if c["expect"] is None} == {-8, -19, -49, -50}


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["id"])
def test_keyed(case: dict) -> None:
    if _needs_backend(case):
        # Without an ML-DSA backend a card that reaches the signature check is never valid: it
        # raises, and one rejected before that check is still checkpoint_invalid.
        try:
            got = hc.check_history_card_2_with_keys(case["card"], case["anchor"], _keys(case))
        except cosekey.BackendUnavailable:
            return
        assert got == case["expect"] != None  # noqa: E711
        return
    assert hc.check_history_card_2_with_keys(case["card"], case["anchor"], _keys(case)) == case["expect"]


@pytest.mark.parametrize("case", [c for c in CASES if "log_keys" in c], ids=lambda c: c["id"])
def test_the_ed25519_only_entry_point_is_unchanged(case: dict) -> None:
    assert hc.check_history_card_2(case["card"], case["anchor"], case["log_keys"]) == case["expect_unkeyed"]


def test_the_negative_cases_are_present() -> None:
    ids = {c["id"] for c in CASES if c["expect"] is not None}
    for name in ("kid-swap", "kid-wrong-form", "crit", "wrong-key", "other-log-only", "no-keys", "changed-signature"):
        assert f"alg-49-{name}" in ids and f"alg-50-{name}" in ids
    assert {"alg-unknown-es256", "alg-mldsa65-signature-under-mldsa87", "alg-8-iss-not-text",
            "alg-49-sub-not-text"} <= ids


def test_the_corpus_reads_the_same_keyed_as_unkeyed() -> None:
    old = json.loads((VECTORS / "history-card-2.json").read_text("utf-8"))
    keys = [hc.TrustedKey("https://log.example", bytes.fromhex(k)) for k in old["log_keys"]]
    valid = 0
    for case in old["cases"]:
        want = hc.check_history_card_2(case["card"], case["anchor"], old["log_keys"])
        assert hc.check_history_card_2_with_keys(case["card"], case["anchor"], keys) == want, case["id"]
        valid += want is None
    assert valid


def test_a_missing_ml_dsa_backend_is_not_a_valid_card(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable(alg: int, pub: bytes):  # noqa: ANN202
        raise cosekey.BackendUnavailable("no ML-DSA")

    monkeypatch.setattr(cosekey, "_mldsa_public_key", unavailable)
    case = next(c for c in CASES if c["id"] == "alg-49-legacy-writer")
    with pytest.raises(cosekey.BackendUnavailable):
        hc.check_history_card_2_with_keys(case["card"], case["anchor"], _keys(case))
    # A card that never reaches an ML-DSA check is unaffected.
    other = next(c for c in CASES if c["id"] == "alg-49-no-keys")
    assert hc.check_history_card_2_with_keys(other["card"], other["anchor"], _keys(other)) == "checkpoint_invalid"
    ed = next(c for c in CASES if c["id"] == "alg-8-legacy-writer")
    assert hc.check_history_card_2_with_keys(ed["card"], ed["anchor"], _keys(ed)) is None


def test_trusted_key_ids() -> None:
    ed = hc.TrustedKey("l", bytes(32))
    assert ed.key_id(-8) == bytes(32) and ed.key_id(-19) == bytes(32) and ed.key_id(-49) is None
    ml = hc.TrustedKey("l", bytes(1952))
    assert ml.key_id(-49) is not None and len(ml.key_id(-49)) == 32 and ml.key_id(-50) is None
    assert hc.TrustedKey("l", b"short").key_id(-8) is None
