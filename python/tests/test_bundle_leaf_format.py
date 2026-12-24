# SPDX-License-Identifier: BSD-3-Clause
"""The ``leaf`` member (Bundle -05 "The leaf of an entry"): a Bundle from a log
in either MMR leaf format verifies when it names its format, and only then."""
from __future__ import annotations

import copy

import pytest

pytest.importorskip("cll")

from test_bundle_producer import Records, capsule, make_log  # noqa: E402

from agent_action_capsule.bundle import (  # noqa: E402
    build_evidence_bundle,
    record_logged_under_checkpoint,
    verify_bundle,
)

NEW, OLD = "mmr-profile-01", "cll-02"
MODES = pytest.mark.parametrize("interval_from", [1, 2, None], ids=["whole-log", "suffix", "producer-selected"])


def build(leaf: str, interval_from: int | None) -> dict:
    # Five entries: from the third on, a leaf's MMR position is not its seq.
    records, ids, parent = Records(), [], None
    for i in range(5):
        record = capsule(f"r{i}", parent=parent)
        records.put(record)
        parent = record["capsule_id"]
        ids.append(parent)
    source = make_log(ids, records, leaf=leaf)
    # The closure stops at the interval: a record below it cannot be carried.
    depth = 5 - (interval_from or 1)
    return build_evidence_bundle(source, root=ids[-1], closure_depth=depth, interval_from=interval_from)


def claims(bundle: dict) -> dict:
    return {name: (claim.status, claim.findings) for name, claim in verify_bundle(bundle, strict=True).claims}


def membership(bundle: dict) -> str:
    return claims(bundle)["per_record_membership"][0]


@MODES
@pytest.mark.parametrize("leaf", [NEW, OLD])
def test_a_built_bundle_names_its_leaf_and_verifies(leaf, interval_from):
    bundle = build(leaf, interval_from)
    assert bundle["completeness_certificate"].get("leaf") == (NEW if leaf == NEW else None)
    assert membership(bundle) == "pass"
    assert claims(bundle)["interval_coverage"][0] == ("withheld" if interval_from is None else "pass")
    assert all(record_logged_under_checkpoint(bundle, r["capsule_id"]) for r in bundle["records"])


@MODES
def test_naming_the_older_leaf_changes_nothing_but_the_digest(interval_from):
    bundle = build(OLD, interval_from)
    named = copy.deepcopy(bundle)
    named["completeness_certificate"]["leaf"] = OLD
    assert claims(named) == claims(bundle)
    assert verify_bundle(named).bundle_digest != verify_bundle(bundle).bundle_digest


@MODES
@pytest.mark.parametrize("log, stated", [(NEW, None), (NEW, OLD), (OLD, NEW)])
def test_the_other_leaf_fails_and_is_never_tried(log, stated, interval_from):
    bundle = build(log, interval_from)
    bundle["completeness_certificate"].pop("leaf", None)
    if stated is not None:
        bundle["completeness_certificate"]["leaf"] = stated
    assert membership(bundle) == "fail"
    assert not any(record_logged_under_checkpoint(bundle, r["capsule_id"]) for r in bundle["records"])


@MODES
@pytest.mark.parametrize("log", [NEW, OLD])
@pytest.mark.parametrize("value", [None, "", "MMR-PROFILE-01", "cll-03", 1, True, [], {}, [NEW]], ids=repr)
def test_any_other_value_is_invalid(value, log, interval_from):
    bundle = build(log, interval_from)
    bundle["completeness_certificate"]["leaf"] = value
    got = claims(bundle)
    assert got["per_record_membership"] == ("fail", ("leaf_format_invalid",))
    if interval_from is None:
        assert got["interval_coverage"][0] == "withheld"
    else:
        assert got["interval_coverage"] == ("fail", ("leaf_format_invalid",))
    assert not any(record_logged_under_checkpoint(bundle, r["capsule_id"]) for r in bundle["records"])


def test_a_log_package_that_knows_one_leaf_checks_that_leaf_only(monkeypatch):
    """checkpointed-local-log 0.18 takes no leaf_format. A Bundle that names the
    other leaf cannot be checked with it, which is not a finding against it."""
    from cll.checkpoint import core

    ranged = {leaf: build(leaf, 1) for leaf in (OLD, NEW)}
    picked = {leaf: build(leaf, None) for leaf in (OLD, NEW)}
    monkeypatch.delattr(core, "detect_leaf_format")
    assert membership(ranged[OLD]) == membership(picked[OLD]) == "pass"
    assert claims(picked[NEW])["per_record_membership"] == ("withheld", ("membership_verifier_unavailable",))
    assert claims(ranged[NEW])["per_record_membership"] == ("fail", ("completeness_verifier_unavailable",))
    assert not any(record_logged_under_checkpoint(picked[NEW], r["capsule_id"]) for r in picked[NEW]["records"])
