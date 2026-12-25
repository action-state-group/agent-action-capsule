"""Every case of vectors/bundle/record-keys/ is read as it states."""

import copy
import json
from pathlib import Path

import cbor2
import pytest

from agent_action_capsule import cosekey
from agent_action_capsule.bundle import verify_bundle
from agent_action_capsule.producer_envelope import AUTHORED, INVALID, UNCHECKED

VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "bundle" / "record-keys" / "vectors.json"
CORPUS = json.loads(VECTORS.read_text(encoding="utf-8"))
VERDICTS = {"verified": AUTHORED, "not checked": UNCHECKED, "does not verify": INVALID}


@pytest.mark.parametrize(
    "reshape",
    [
        lambda p, u, _, s: [p, u, None, s],
        lambda p, u, d, s: {0: p, 1: u, 2: d, 3: s},
        lambda p, u, d, s: [cbor2.dumps({**cbor2.loads(p), "x": 1}), u, d, s],
        lambda p, u, d, s: [cbor2.dumps({**cbor2.loads(p), **{n: 1 for n in range(10, 24)}}, canonical=True), u, d, s],
    ],
    ids=["null-payload", "map-for-array", "text-label", "17-headers"],
)
def test_an_envelope_of_the_wrong_shape_names_no_key(reshape):
    case = next(c for c in CORPUS["cases"] if c["id"] == "carried-key")
    bundle = copy.deepcopy(case["bundle"])
    envelope = cbor2.loads(bytes.fromhex(bundle["records"][0]["signature"]))
    protected, unprotected, payload, signature = envelope.value
    shaped = cbor2.CBORTag(envelope.tag, reshape(protected, dict(unprotected), payload, signature))
    bundle["records"][0]["signature"] = cbor2.dumps(shaped).hex()
    result = verify_bundle(bundle, strict=True)
    assert [i.reason for i in result.record_keys.ignored] == ["unnamed"]


def test_has_the_cases_it_counts():
    assert CORPUS["count"] == len(CORPUS["cases"]) > 0


@pytest.mark.parametrize("case", CORPUS["cases"], ids=lambda case: case["id"])
def test_vector(case):
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    keys = [cosekey.parse(bytes.fromhex(text)) for text in case["caller_keys"]]
    result = verify_bundle(case["bundle"], strict=True, candidate_keys=keys)
    expect = case["expect"]
    want = expect.get("records", [expect])
    assert [r.signature for r in result.records] == [VERDICTS[w["producer_signature"]] for w in want]
    assert [r.key_source for r in result.records] == [w.get("key_source") for w in want]
    report = result.record_keys
    ignored = [{"index": i.index, "reason": i.reason} for i in report.ignored] if report else []
    assert ignored == expect["ignored"]
    assert bool(report and report.malformed_block) == expect["malformed_block"]
    for extension in result.extensions:
        if extension.kind == "record-keys/v1":
            assert extension.status == ("uninterpreted" if expect["malformed_block"] else "interpreted")

    without = copy.deepcopy(case["bundle"])
    without.get("extensions", {}).pop("record-keys/v1", None)
    plain = verify_bundle(without, strict=True, candidate_keys=keys)
    assert {r.signature for r in plain.records} == {VERDICTS[case["producer_signature_without_kind"]]}
    assert plain.record_keys is None
