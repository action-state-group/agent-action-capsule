# SPDX-License-Identifier: BSD-3-Clause
"""A non-string where the verifier expects a string.

The closed-set lookups use a ``frozenset`` or a ``dict``, and a list or an
object is unhashable, so the lookup used to raise and ``verify()`` reported
only ``verifier_internal_error``. Now:

- a string-typed member of disposition, effect, chain, assurance or a
  constraints[] entry that holds
  any other JSON type fails check 1 with ``field_not_string`` ("REQUIRED
  fields present and typed", §6). The never-reject rule for unregistered
  values (§4, §12) covers well-typed strings only;
- the provenance_mode enums refuse it with ``provenance_mode_invalid``.

In no case is the result ``verifier_internal_error``.
"""
import copy
import json
from pathlib import Path

import pytest

from agent_action_capsule import verify
from agent_action_capsule.canonical import compute_capsule_id
from agent_action_capsule.parse import parse_capsule

VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "capsule"


def _record(path: tuple[str, ...], value) -> dict:
    """A verifying record with ``value`` placed at ``path``, id recomputed."""
    capsule = json.loads((VECTORS / "pos-executed-confirmed" / "input.json").read_text())
    capsule = copy.deepcopy(capsule)
    target = capsule
    for key in path[:-1]:
        target = target.setdefault(key, {})
    target[path[-1]] = value
    capsule.pop("capsule_id", None)
    capsule["capsule_id"] = compute_capsule_id(capsule)
    return capsule


def _codes(result, severity: str) -> list[str]:
    return [f.code for f in result.findings if f.severity == severity]


def test_the_base_record_verifies():
    assert verify(_record(("action_id",), "closed-set-base")).ok


CONTAINER_VALUES = [[], {}, ["human"], {"human": 1}, 7, True, None]
CONTAINER_IDS = ["list", "object", "list-of-member", "object-keyed-by-member", "number", "boolean", "null"]
CONTAINERS = pytest.mark.parametrize("value", CONTAINER_VALUES, ids=CONTAINER_IDS)


@CONTAINERS
@pytest.mark.parametrize(
    "path",
    [
        ("disposition", "approver"),
        ("disposition", "decision"),
        ("disposition", "verdict_class"),
        ("effect", "status"),
        ("effect", "type"),
        ("effect", "irreversibility_class"),
        ("effect", "effect_attestation"),
        ("effect", "external_ref"),
        ("effect", "request_digest"),
        ("effect", "response_digest"),
        ("disposition", "reason_digest"),
        ("assurance", "effect_mode"),
        ("assurance", "attestation_mode"),
        ("assurance", "ledger_mode"),
        ("assurance", "cross_party_rung"),
    ],
)
def test_a_non_string_in_a_string_field_fails_check_1(path, value):
    result = verify(_record(path, value))
    assert not result.ok
    if path == ("disposition", "approver") and value is None:
        # A null approver is absent, as it always was.
        assert "missing_required_field" in _codes(result, "error")
        return
    typed = [f for f in result.findings if f.code == "field_not_string"]
    assert [(f.check, f.severity) for f in typed] == [(1, "error")]
    assert ".".join(path) in typed[0].detail
    assert "verifier_internal_error" not in _codes(result, "error")
    # A type error is not an unknown value: check 8 stays silent on it.
    assert "unknown_registry_value" not in _codes(result, "info")


@CONTAINERS
def test_a_non_string_chain_relation_fails_check_1(value):
    capsule = _record(("chain",), {"parent_capsule_id": "a" * 64, "relation": value})
    result = verify(capsule)
    assert not result.ok
    assert "field_not_string" in _codes(result, "error")
    assert "verifier_internal_error" not in _codes(result, "error")


@CONTAINERS
def test_a_non_string_epoch_id_fails_check_1(value):
    result = verify(_record(("epoch_id",), value))
    assert not result.ok
    assert [f.detail for f in result.findings if f.code == "field_not_string"] == [
        "epoch_id MUST be a string when present (§5.1)"
    ]


@CONTAINERS
def test_a_non_string_correlator_fails_check_1_and_derives_no_bilateral_rung(value):
    capsule = _record(
        ("cross_party",),
        {"initiator_ref": "1" * 64, "counterparty_ref": "2" * 64, "correlator": value, "substantive": True},
    )
    result = verify(capsule)
    assert not result.ok
    assert "field_not_string" in _codes(result, "error")
    # Only a non-empty string correlates the two halves, as in Go, TS and Rust.
    assert result.assurance["cross_party_rung"] == "unilateral_fallback"


def test_disposition_authority_is_not_string_typed():
    """§5.4 types authority only as "an opaque reference", not as a string."""
    result = verify(_record(("disposition", "authority"), {"ref": "policy-7"}))
    assert "field_not_string" not in _codes(result, "error")


@pytest.mark.parametrize("value", [[], {}, ["backfilled"]])
def test_a_container_as_provenance_mode_is_invalid_not_a_crash(value):
    result = verify(_record(("provenance_mode", "mode"), value))
    assert not result.ok
    assert "provenance_mode_invalid" in _codes(result, "error")
    assert "verifier_internal_error" not in _codes(result, "error")


def test_an_unregistered_string_is_still_informational():
    """The never-reject rule is unchanged for a well-typed unregistered value."""
    result = verify(_record(("effect", "type"), "x-unregistered"))
    assert result.ok
    assert "unknown_registry_value" in _codes(result, "info")


@pytest.mark.parametrize("value", [[], {}])
def test_a_container_as_time_rung_is_invalid_not_a_crash(value):
    capsule = _record(
        ("provenance_mode",),
        {
            "mode": "backfilled",
            "source_ref": {"type": "t", "digest_alg": "SHA-256", "digest": "d"},
            "source_asserted_at": "2026-01-01T00:00:00Z",
            "import_batch": "b",
            "imported_at": "2026-01-02T00:00:00Z",
            "time_rung": value,
        },
    )
    result = verify(capsule)
    assert "verifier_internal_error" not in _codes(result, "error")
    assert "provenance_mode_invalid" in _codes(result, "error")


@CONTAINERS
@pytest.mark.parametrize("member", ["source_asserted_at", "import_batch", "imported_at"])
def test_a_non_string_provenance_field_fails_check_1(member, value):
    provenance_mode = {
        "mode": "backfilled",
        "source_ref": {"type": "t", "digest_alg": "SHA-256", "digest": "d"},
        "source_asserted_at": "2026-01-01T00:00:00Z",
        "import_batch": "b",
        "imported_at": "2026-01-02T00:00:00Z",
        member: value,
    }
    result = verify(_record(("provenance_mode",), provenance_mode))
    assert not result.ok
    typed = [f for f in result.findings if f.code == "field_not_string"]
    assert [(f.check, f.detail) for f in typed] == [
        (1, f"provenance_mode.{member} MUST be a string when present (§6 check 1)")
    ]


# A null declarant is missing, not mistyped: test_an_absent_or_null_declarant_is_missing.
@pytest.mark.parametrize(
    "member,value",
    [
        pytest.param(member, value, id=f"{member}-{value_id}")
        for member in ["declarant", "retained_until", "not_retained_after"]
        for value, value_id in zip(CONTAINER_VALUES, CONTAINER_IDS)
        if not (member == "declarant" and value is None)
    ],
)
def test_a_non_string_retention_field_fails_check_1(member, value):
    retention = {"declarant": "ACME-CO", "retained_until": "2027-01-01T00:00:00Z", member: value}
    reference = {"type": "x-artifact", "digest_alg": "SHA-256", "digest": "3" * 64}
    result = verify(_record(("references",), [reference, {**reference, "retention": retention}]))
    assert not result.ok
    typed = [f for f in result.findings if f.code == "field_not_string"]
    assert [(f.check, f.detail) for f in typed] == [
        (1, f"references[1].retention.{member} MUST be a string when present (§5.5.5)")
    ]


def _retention(retention):
    reference = {"type": "x-artifact", "digest_alg": "SHA-256", "digest": "3" * 64}
    return verify(_record(("references",), [reference, {**reference, "retention": retention}]))


def _check_1(result):
    return [(f.code, f.detail) for f in result.findings if f.check == 1 and f.severity == "error"]


@pytest.mark.parametrize("value", [[], "2027", 7, True, None], ids=["list", "string", "number", "boolean", "null"])
def test_a_non_object_retention_fails_check_1(value):
    result = _retention(value)
    assert not result.ok
    assert _check_1(result) == [("field_not_object", "references[1].retention MUST be a JSON object when present (§5.5.5)")]


@pytest.mark.parametrize(
    "retention",
    [{"retained_until": "2027-01-01T00:00:00Z"}, {"declarant": None, "not_retained_after": "2027-01-01T00:00:00Z"}],
    ids=["absent", "null"],
)
def test_an_absent_or_null_declarant_is_missing(retention):
    result = _retention(retention)
    assert not result.ok
    assert _check_1(result) == [("missing_required_field", "references[1].retention.declarant is REQUIRED (§5.5.5)")]


def test_a_retention_with_no_bound_is_empty():
    result = _retention({"declarant": "ACME-CO"})
    assert not result.ok
    assert _check_1(result) == [
        ("retention_empty", "references[1].retention MUST carry retained_until or not_retained_after (§5.5.5)")
    ]


def test_retention_findings_come_in_a_fixed_order():
    result = _retention({"declarant": None})
    assert [code for code, _ in _check_1(result)] == ["missing_required_field", "retention_empty"]


@pytest.mark.parametrize(
    "retention",
    [
        {"declarant": "ACME-CO", "retained_until": "2027-01-01T00:00:00Z"},
        {"declarant": "ACME-CO", "not_retained_after": "2030-01-01T00:00:00Z"},
        {"declarant": "ACME-CO", "retained_until": "2027-01-01T00:00:00Z", "not_retained_after": "2030-01-01T00:00:00Z"},
    ],
    ids=["floor", "ceiling", "window"],
)
def test_a_well_formed_retention_passes(retention):
    assert _retention(retention).ok


@pytest.mark.parametrize("member", ["retained_until", "not_retained_after"])
@pytest.mark.parametrize("value", ["", "soon", "2027", "2027-01-01", "2027-01-01T00:00:00", "2027-02-30T00:00:00Z"])
def test_a_retention_bound_that_is_no_date_time_fails_check_1(member, value):
    result = _retention({"declarant": "ACME-CO", member: value})
    assert not result.ok
    assert _check_1(result) == [
        ("field_not_rfc3339", f"references[1].retention.{member} MUST be an RFC 3339 date-time (§5.5.5)")
    ]
    assert result.declared_retention == []


# (path of the member, its finding code, what the detail asks for, values that pass)
TYPED_MEMBERS = [
    ("cross_party.substantive", "field_not_bool", "a boolean when present (§5.3)", [True, False]),
    ("disposition.expiry_policy", "field_not_object", "a JSON object when present (§5.4)",
     [{}, {"ttl_seconds": 60}, {"on_expiry": "expired"}]),
    ("disposition.expiry_policy.ttl_seconds", "field_not_integer", "a JSON integer when present (§5.4)", [0, 3600]),
    ("disposition.expiry_policy.on_expiry", "field_not_string", "a string when present (§5.4)", ["expired", "later"]),
    ("constraints[1].id", "field_not_string", "a string when present (§8.1)", ["caps"]),
    ("constraints[1].check_type", "field_not_string", "a string when present (§8.1)", ["policy"]),
    ("constraints[1].method", "field_not_string", "a string when present (§8.1)", ["exact_match"]),
    ("constraints[1].evidence_digest", "field_not_string", "a string when present (§8.1)", ["5" * 64]),
    ("constraints[1].blocking", "field_not_bool", "a boolean when present (§8.1)", [True, False]),
]
EVERY_TYPE = [None, True, 7, "yes", ["x"], {"x": 1}]


def _typed(path: str, value):
    """The result for a record with ``value`` at ``path``; constraints[1] is the
    second of two entries, the first of which is empty."""
    *blocks, member = path.split(".")
    if blocks[0] == "constraints[1]":
        return verify(_record(("constraints",), [{}, {member: value}]))
    return verify(_record((*blocks, member), value))


@pytest.mark.parametrize("path,code,what,good", TYPED_MEMBERS, ids=[row[0] for row in TYPED_MEMBERS])
def test_a_typed_member_of_another_json_type_fails_check_1(path, code, what, good):
    for value in good:
        assert code not in _codes(_typed(path, value), "error"), value
    kinds = {type(value) for value in good}
    for value in EVERY_TYPE:
        if type(value) in kinds:
            continue
        result = _typed(path, value)
        assert not result.ok
        assert _check_1(result) == [(code, f"{path} MUST be {what}")], value


@pytest.mark.parametrize("value", [None, True, 7, "caps", ["caps"]])
def test_a_constraints_entry_that_is_no_object_fails_check_1(value):
    result = verify(_record(("constraints",), [{}, value]))
    assert not result.ok
    assert _check_1(result) == [("field_not_object", "constraints[1] MUST be a JSON object (§8.1)")]


@pytest.mark.parametrize("value", [True, "3", [3], {"n": 3}])
def test_a_leaf_index_that_is_no_integer_fails_check_1(value):
    def result(index):
        coordinates = {"log_id": "log.example", "leaf_index": index, "inclusion_proof": {}}
        return verify(_record(("references",), [
            {"type": "x-artifact", "digest_alg": "SHA-256", "digest": "3" * 64, "log_coordinates": coordinates}
        ]))

    assert result(3).ok
    assert _check_1(result(value)) == [
        ("reference_log_coordinates_malformed",
         "references[0].log_coordinates.leaf_index MUST be a JSON integer (§5.5.5)")
    ]


def test_a_float_is_not_an_integer():
    # The float has no Capsule ID of its own, so the record keeps another one's.
    capsule = _record(("disposition", "expiry_policy"), {"ttl_seconds": 60})
    capsule["disposition"]["expiry_policy"]["ttl_seconds"] = 60.0
    codes = [code for code, _ in _check_1(verify(capsule))]
    assert codes[:2] == ["float_in_digest_field", "field_not_integer"]


def test_the_well_typed_vector_is_one_the_producer_writes():
    record = json.loads((VECTORS / "pos-typed-members" / "input.json").read_text())
    assert parse_capsule(record).seal()["capsule_id"] == record["capsule_id"]
