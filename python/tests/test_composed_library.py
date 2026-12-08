# SPDX-License-Identifier: BSD-3-Clause
"""``agent_action_capsule.composed`` over the composed/v1 vectors.

The library runs every case of ``vectors/bundle/composed/`` (-01 joins),
``vectors/bundle/composed-controller-binding/`` (-02 ``controller_binding``
joins and empty-history members), ``vectors/bundle/composed-history/`` (-03
History members and ``same_key``) and ``vectors/bundle/composed-key-source/``
(-03 member keys) and is compared with each case's whole ``expect``, as
``go/bundle`` does. ``test_bundle_composed_cb_vectors.py`` and
``test_bundle_composed_vectors.py`` stay the independent readings.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

pytest.importorskip("cll")

from agent_action_capsule import composed as c  # noqa: E402
from agent_action_capsule.bundle import bundle_digest, verify_bundle  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def _cases(name: str) -> list:
    return json.loads((ROOT / "vectors" / "bundle" / name / "vectors.json").read_text(encoding="utf-8"))["cases"]


COMPOSED = _cases("composed")
BINDING = _cases("composed-controller-binding")
HISTORY = _cases("composed-history")
KEY_SOURCE = _cases("composed-key-source")


def _block(container: dict) -> dict:
    return container["extensions"][c.COMPOSED_KIND]


def expect_shape(result: c.ComposedResult) -> dict:
    """A ComposedResult in the vectors' ``expect`` vocabulary."""
    members = {}
    for m in result.members:
        claims = None
        if m.bundle is not None:
            claims = {
                "graph_closure": m.bundle.graph_closure.status,
                "interval_coverage": m.bundle.interval_coverage.status,
                "per_record_membership": m.bundle.per_record_membership.status,
            }
        member = {"outcome": m.outcome, "body": m.body, "digest": m.digest, "claims": claims}
        if m.bundle is not None and m.bundle.history is not None:
            member["history"] = {"state": m.bundle.history["state"], "since": m.bundle.history["since"]}
        if m.response_signature:
            def binding(finding: str, findings: list = m.findings) -> str:
                return "mismatch" if finding in findings else "matches"

            member["response"] = {
                "request_digest": binding("response_request_digest_mismatch"),
                "artifact_digest": binding("response_artifact_digest_mismatch"),
                "signature": m.response_signature,
            }
        if m.history is not None:
            h = m.history
            member["history_member"] = {
                "derivation": h.derivation, "envelope_signature": h.envelope_signature,
                "artifact_digest": h.artifact_digest, "request_digest": h.request_digest,
                "artifact_anchor": h.artifact_anchor, "anchor_checkpoint": h.anchor_checkpoint,
                "key": h.key or None, "time": h.time or None,
            }
        members[m.id] = member
    closure = {"status": result.composition_closure.status, "missing": list(result.composition_closure.missing)}
    if result.composition_closure.status == "withheld":
        closure["finding"] = result.composition_closure.findings[0]
    corroboration = []
    for x in result.corroboration:
        value = {"members": list(x.members), "result": x.result}
        for key, field in (("reason", x.reason), ("report", x.report), ("qualifier", x.qualifier)):
            if field:
                value[key] = field
        corroboration.append(value)
    return {
        "composed_digest": result.composed_digest.recomputed,
        "status": result.status,
        "members": members,
        "composition_closure": closure,
        "joins": [_join_shape(j) for j in result.joins],
        "corroboration": corroboration,
    }


def _join_shape(j: c.ComposedJoinResult) -> dict:
    out = {"members": list(j.members), "declared": j.declared, "derived": j.derived or None, "result": j.result}
    if j.keys:
        out["keys"] = [{"member": k.member, "key": k.key} for k in j.keys]
    if j.key_sources:
        out["key_sources"] = [{"member": k.member, "source": k.source} for k in j.key_sources]
    if j.history_times is not None:
        t = j.history_times
        out["history_times"] = {"history": t.history, "history_time": t.history_time, "record": t.record,
                                "record_time": t.record_time, "relation": t.relation}
    return out


def _want(case: dict) -> dict:
    skip = {"canonical_preimage", "composed_digest_equals_case", "strict", "verdict"}
    return {k: v for k, v in case["expect"].items() if k not in skip}


def _composed(result):
    assert len(result.extensions) == 1
    extension = result.extensions[0]
    assert extension.kind == c.COMPOSED_KIND and extension.integrity_covered
    assert extension.composed.status == extension.status
    return extension.composed


@pytest.mark.parametrize("case", COMPOSED, ids=[x["id"] for x in COMPOSED])
def test_composed_vectors(case):
    block = _block(case["container"])
    assert c.composed_digest_preimage(block).decode() == case["expect"]["canonical_preimage"]
    assert c.composed_digest(block) == case["expect"]["composed_digest"] == block["composed_digest"]
    result = verify_bundle(case["container"])
    assert result.graph_closure.status == "pass"
    composed = _composed(result)
    assert composed.status == case["expect"]["status"], composed.findings
    assert composed.composed_digest.matches
    assert composed.composed_digest.recomputed != result.bundle_digest
    assert expect_shape(composed) == _want(case)
    for member in block["members"]:
        if "bundle" in member:
            assert member["digest"] == bundle_digest(member["bundle"])


def _options(case: dict) -> c.ComposedOptions:
    return c.ComposedOptions(
        controller_bindings=case["controller_bindings"], binding_revocations=case["binding_revocations"]
    )


@pytest.mark.parametrize("case", BINDING, ids=[x["id"] for x in BINDING])
def test_controller_binding_vectors(case):
    assert len(BINDING) == 14
    block = _block(case["container"])
    assert c.composed_digest_preimage(block).decode() == case["expect"]["canonical_preimage"]
    composed = _composed(verify_bundle(case["container"], composed_options=_options(case)))
    assert composed.status == case["expect"]["status"], composed.findings
    assert expect_shape(composed) == _want(case)


@pytest.mark.parametrize("case", BINDING, ids=[x["id"] for x in BINDING])
def test_controller_binding_needs_the_delivered_record(case):
    composed = _composed(verify_bundle(case["container"]))
    assert composed.joins[0].result == "not_derivable"
    assert composed.corroboration[0].result == "not_applicable"


def _composed_generator():
    import sys

    scripts = str(ROOT / "python" / "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    import generate_bundle_composed_vectors

    return generate_bundle_composed_vectors


def _linked() -> dict:
    return next(x for x in BINDING if x["id"] == "controller-binding-linked")


def _verify(container: dict, case: dict, bindings=None):
    options = c.ComposedOptions(
        controller_bindings=case["controller_bindings"] if bindings is None else bindings, binding_revocations=[]
    )
    return _composed(verify_bundle(container, composed_options=options))


def test_a_failed_signature_never_corroborates():
    case = _linked()
    mutations = {
        "second signature from the first key": lambda r: r["sigs"][1].update(sig=r["sigs"][0]["sig"]),
        "one signature": lambda r: r.update(sigs=r["sigs"][:1]),
        "third signature": lambda r: r.update(sigs=r["sigs"] + [r["sigs"][0]]),
        "sigs out of key order": lambda r: r.update(sigs=[r["sigs"][1], r["sigs"][0]]),
    }
    for name, mutate in mutations.items():
        record = copy.deepcopy(case["controller_bindings"][0])
        mutate(record)
        composed = _verify(case["container"], case, [record])
        assert composed.joins[0].derived == "unjoined", name
        assert composed.joins[0].result == "join_state_mismatch", name
        assert composed.corroboration[0].result == "not_applicable", name


def test_a_record_naming_another_key_has_no_key():
    """-03: a root record's key is the one its producer signature verifies
    under. A record that names another key in key_id was not signed by it,
    so it has no key and the join is not derivable (#663)."""
    case = _linked()
    container = copy.deepcopy(case["container"])
    members = _block(container)["members"]
    first = members[0]["bundle"]["records"][0]
    second = members[1]["bundle"]["records"][0]
    second["key_id"] = first["key_id"]
    result = _verify(container, case).joins[0]
    assert result.derived == "" and result.result == "not_derivable"
    assert [(k.member, k.source) for k in result.key_sources] == [
        ("responder-a", c.KEY_SOURCE_RECORD_SIGNATURE), ("responder-b", c.KEY_SOURCE_NONE)]


def test_a_join_without_digest_is_not_derivable_and_pointer_is_optional():
    """-03: a join without identifier_digest names no binding; pointer is
    optional, since each key is read from its root record's signature."""
    case = _linked()
    for member, want in (("identifier_digest", "not_derivable"), ("pointer", "derived_matches")):
        container = copy.deepcopy(case["container"])
        block = _block(container)
        join = block["joins"][0]
        del join[member]
        join["state"] = "unjoined"
        for m in block["members"]:
            if "bundle" in m:
                m["digest"] = bundle_digest(m["bundle"])
        if member == "pointer":
            join["state"] = "agree"
        block["composed_digest"] = c.composed_digest(block)
        assert _verify(container, case).joins[0].result == want, member


def test_fractional_record_time_compares_as_an_instant():
    case = _linked()
    for stamp, derived in {
        "2026-10-02T12:10:00.5Z": "agree",
        "2027-09-30T23:59:59.999Z": "agree",
        "2027-10-01T00:00:00.0Z": "unjoined",
        "2026-09-30T23:59:59.9Z": "unjoined",
        "2026-10-02T12:10:00+00:00": "unjoined",
    }.items():
        container = copy.deepcopy(case["container"])
        bundle = _block(container)["members"][0]["bundle"]
        record = {k: v for k, v in bundle["records"][0].items() if k not in ("capsule_id", "key_id", "signature")}
        record["timestamp"] = stamp
        # Re-sealed with the vectors' test key, so the time stays signed.
        bundle["records"][0] = _composed_generator().seal(record, _composed_generator().RESPONDER_A)
        bundle["root"] = bundle["records"][0]["capsule_id"]
        assert _verify(container, case).joins[0].derived == derived, stamp


def test_binding_form_rules_of_minus_02():
    base = _linked()["controller_bindings"][0]
    keys = base["keys"]
    cases = {
        "empty nonce": lambda r: r.update(nonce=""),
        "keys descending": lambda r: r.update(keys=[keys[1], keys[0]]),
        "sig not hex": lambda r: r["sigs"][0].update(sig="zz"),
        "key_types one entry": lambda r: r.update(key_types=["ed25519"]),
        "extra member": lambda r: r.update(x="y"),
    }
    for name, mutate in cases.items():
        record = copy.deepcopy(base)
        mutate(record)
        assert c._binding_report(record, [], [])[1] is False, name
    typed = copy.deepcopy(base)
    typed["key_types"] = ["ed25519", "x-example-type"]
    typed["sigs"][1]["sig"] = {"x": "y"}
    assert c._binding_report(typed, [], [])[1] is True
    assert c._ed25519_keys(typed) is False
    # bip340 is not a -02 key type: its short nonce does not make the record malformed.
    typed["key_types"] = ["ed25519", "bip340"]
    assert c._binding_report(typed, [], [])[1] is True
    assert c._implemented(typed) is False


def test_a_delivered_record_that_is_not_an_object_is_skipped():
    case = next(x for x in BINDING if x["id"] == "controller-binding-linked")
    opts = c.ComposedOptions(controller_bindings=["not an object", 7, None, *case["controller_bindings"]])
    result = verify_bundle(case["container"], composed_options=opts)
    joins = next(e.composed for e in result.extensions if e.composed is not None).joins
    assert [j.derived for j in joins] == ["agree"]


def test_an_unserializable_sig_is_malformed_under_ed25519_and_unimplemented_otherwise():
    # A float where a sig-hex belongs: the digest leaves sigs out, so the record
    # still matches its join.
    case = _linked()
    record = copy.deepcopy(case["controller_bindings"][0])
    record["sigs"][0]["sig"] = 1.5
    assert _verify(case["container"], case, [record]).joins[0].derived == "unjoined"
    record["key_types"] = ["ed25519", "x-example-type"]
    container = copy.deepcopy(case["container"])
    block = _block(container)
    block["joins"][0]["identifier_digest"] = hashlib.sha256(
        c.jcs({k: v for k, v in record.items() if k != "sigs"})
    ).hexdigest()
    for m in block["members"]:
        if "bundle" in m:
            m["digest"] = bundle_digest(m["bundle"])
    block["composed_digest"] = c.composed_digest(block)
    assert _verify(container, case, [record]).joins[0].result == "not_derivable"
    # Still held to -02's form: an empty nonce is malformed whatever the key types.
    record["nonce"] = ""
    container = copy.deepcopy(case["container"])
    block = _block(container)
    block["joins"][0]["identifier_digest"] = hashlib.sha256(
        c.jcs({k: v for k, v in record.items() if k != "sigs"})
    ).hexdigest()
    for m in block["members"]:
        if "bundle" in m:
            m["digest"] = bundle_digest(m["bundle"])
    block["composed_digest"] = c.composed_digest(block)
    assert _verify(container, case, [record]).joins[0].derived == "unjoined"


@pytest.mark.parametrize("case", HISTORY, ids=[x["id"] for x in HISTORY])
def test_history_vectors(case):
    """-03 History members and the same_key basis: the whole expect, or, for a
    malformed block, a failed check with no composition result."""
    composed = _composed(verify_bundle(case["container"], composed_options=_options(case)))
    if case["expect"].get("malformed"):
        assert composed.status == "fail" and composed.malformed and not composed.joins, composed.findings
        return
    block = _block(case["container"])
    assert c.composed_digest_preimage(block).decode() == case["expect"]["canonical_preimage"]
    assert composed.status == case["expect"]["status"], composed.findings
    assert expect_shape(composed) == _want(case)


def test_history_member_missing_keeps_the_composed_digest():
    by_id = {x["id"]: x for x in HISTORY}
    assert by_id["history-member-missing"]["expect"]["composed_digest"] == \
        by_id["history-two-parties"]["expect"]["composed_digest"]


def _history_case(case_id: str) -> dict:
    return next(x for x in HISTORY if x["id"] == case_id)


def test_history_without_an_ed25519_verifier_is_unverified_not_a_crash(monkeypatch):
    """No 'cryptography' installed: the envelope signature is not checked,
    which is neither failed nor absent, and the History has no join view."""
    from agent_action_capsule.interop_profile import _common

    def missing(*_args, **_kwargs):
        raise ImportError("no cryptography")

    monkeypatch.setattr(_common, "ed25519_verify_hex", missing)
    composed = _composed(verify_bundle(_history_case("history-two-parties")["container"]))
    assert composed.status == "withheld", composed.findings
    for m in composed.members:
        if m.history is not None:
            assert m.history.envelope_signature == c.REFUSAL_SIGNATURE_UNVERIFIED and not m.history.key
    assert {j.result for j in composed.joins if "history-a" in j.members} == {"not_derivable"}


def test_history_without_a_cll_verifier_is_unverified_not_failed(monkeypatch):
    """No CLL verifier installed: the anchor checkpoint is unverified, the
    block is withheld, never failed."""
    import builtins

    real_import = builtins.__import__

    def no_cll(name, *args, **kwargs):
        if name.startswith("cll"):
            raise ImportError("no cll")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_cll)
    history = c._checkpoint_time(b"\xd2\x84")
    assert history == (None, c.HISTORY_UNVERIFIED)


def test_same_key_without_a_signature_verifier_is_not_derivable(monkeypatch):
    """No 'cryptography' installed: a root record's producer signature cannot
    be checked, so a same_key join between two Bundles is not derivable."""
    import builtins

    real_import = builtins.__import__

    def no_producer_envelope(name, globals=None, locals=None, fromlist=(), level=0):
        if name.endswith("producer_envelope") or (level and fromlist and "verify_record_signature" in fromlist):
            raise ImportError("no cryptography")
        return real_import(name, globals, locals, fromlist, level)

    case = copy.deepcopy(_history_case("history-two-parties"))
    block = _block(case["container"])
    block["joins"].append({"members": ["responder-a", "responder-b"], "basis": "same_key", "state": "unjoined"})
    block["composed_digest"] = c.composed_digest(block)
    monkeypatch.setattr(builtins, "__import__", no_producer_envelope)
    composed = _composed(verify_bundle(case["container"]))
    by_pair = {j.members: j.result for j in composed.joins}
    assert by_pair[("responder-a", "responder-b")] == "not_derivable"
    assert c._signer_side(block["members"][0]["bundle"]["records"][0], ()) is None


@pytest.mark.parametrize("case", KEY_SOURCE, ids=[x["id"] for x in KEY_SOURCE])
def test_key_source_vectors(case):
    """-03 key sources under controller_binding and same_key (#663): the
    whole expect."""
    block = _block(case["container"])
    assert c.composed_digest_preimage(block).decode() == case["expect"]["canonical_preimage"]
    composed = _composed(verify_bundle(case["container"], composed_options=_options(case)))
    assert composed.status == case["expect"]["status"], composed.findings
    assert expect_shape(composed) == _want(case)
