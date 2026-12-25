# SPDX-License-Identifier: BSD-3-Clause
"""The builders write record-keys/v1: only the keys the records name, once
each, in record order, at most 16."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from mldsa_signing import ml_dsa_envelope

from agent_action_capsule import cosekey
from agent_action_capsule.bundle import (
    BundleBuildError,
    build_evidence_bundle,
    build_unproven_bundle,
    verify_bundle,
)
from agent_action_capsule.canonical import jcs
from agent_action_capsule.record_keys import add_record_keys

VECTORS = Path(__file__).parents[2] / "vectors" / "bundle" / "record-keys" / "vectors.json"
RECORDS = next(c for c in json.loads(VECTORS.read_text())["cases"] if c["id"] == "seventeen-named-keys")["bundle"]["records"]


def signed(n: int) -> tuple[dict, cosekey.Key]:
    """The vector's record ``n``, signed again by a key of its own."""
    record = dict(RECORDS[n])
    envelope, key, kid = ml_dsa_envelope(record["capsule_id"], -49)
    record["signature"], record["key_id"] = envelope.hex(), kid.hex()
    return record, key


def entries(bundle: dict) -> list[str]:
    return bundle["extensions"]["record-keys/v1"]["cose_keys"]


def test_only_named_keys_in_record_order():
    (a, ka), (b, kb), (_, unnamed) = signed(0), signed(1), signed(2)
    built = build_unproven_bundle([a, b], root=a["capsule_id"], candidate_keys=[unnamed, kb, ka])
    assert [cosekey.parse(bytes.fromhex(e)).pub for e in entries(built)] == [ka.pub, kb.pub]
    result = verify_bundle(built, strict=True)
    assert [r.key_source for r in result.records] == ["bundle", "bundle"]


def test_a_shared_key_is_written_once():
    a, ka = signed(0)
    bundle = {"records": [a, dict(a)]}
    assert add_record_keys(bundle, [ka, ka]) == []
    assert len(entries(bundle)) == 1


def test_the_first_16_are_carried_and_the_rest_reported(caplog):
    made = [signed(n) for n in range(17)]
    records = [r for r, _ in made]
    keys = [k for _, k in reversed(made)]
    left: list[list[str]] = []
    built = build_unproven_bundle(records, root=records[0]["capsule_id"], candidate_keys=keys, left_out_record_keys=left.append)
    assert [cosekey.parse(bytes.fromhex(e)).pub for e in entries(built)] == [k.pub for _, k in made[:16]]
    assert left == [[records[16]["key_id"]]]
    assert verify_bundle(built, strict=True).records[16].signature == "unchecked"
    for _ in range(2):
        caplog.clear()
        build_unproven_bundle(records, root=records[0]["capsule_id"], candidate_keys=keys)
        assert records[16]["key_id"] in caplog.text


def test_nothing_is_reported_when_the_bundle_is_refused():
    made = [signed(n) for n in range(17)]
    records = [r for r, _ in made]
    bad = records[16]["signature"]
    records[16]["signature"] = bad[:-2] + ("01" if bad.endswith("00") else "00")
    left: list[list[str]] = []
    with pytest.raises(BundleBuildError):
        build_unproven_bundle(
            records, root=records[0]["capsule_id"], candidate_keys=[k for _, k in made], left_out_record_keys=left.append
        )
    assert left == []


def test_no_block_without_a_key():
    a, _ = signed(0)
    assert "extensions" not in build_unproven_bundle([a], root=a["capsule_id"])


def test_the_log_builder_writes_the_block_and_refuses_a_callers():
    pytest.importorskip("cll")
    from test_bundle_producer import Records, StoredRecord, make_log

    record, key = signed(0)
    cid = record["capsule_id"]
    capsule = {k: v for k, v in record.items() if k not in ("signature", "key_id")}
    held = Records()
    held.held[cid] = StoredRecord(jcs(capsule), bytes.fromhex(record["signature"]))
    source = make_log([cid], held)
    built = build_evidence_bundle(source, root=cid, interval_from=1, candidate_keys=[key])
    assert [cosekey.parse(bytes.fromhex(e)).pub for e in entries(built)] == [key.pub]
    assert verify_bundle(built, strict=True).records[0].key_source == "bundle"
    with pytest.raises(BundleBuildError, match="kinds this producer owns"):
        build_evidence_bundle(source, root=cid, interval_from=1, extensions={"record-keys/v1": {"cose_keys": []}})
