# SPDX-License-Identifier: BSD-3-Clause
"""``verify --transparent`` reports ``anchored`` only when every registration
check passed: the Receipt proves this statement's own log entry, the statement
carries ``iss`` and ``sub``, and its payload is the raw Capsule ID of a Capsule
that was given and verified (draft-mih-scitt-agent-action-capsule-08,
Registration and Receipts)."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

pytest.importorskip("scitt_cose")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from scitt_cose import attach_receipts, build_receipt, build_signed_statement

from agent_action_capsule import compute_capsule_id, cosekey
from agent_action_capsule.anchor import _expected_entry_hash
from agent_action_capsule.cli import main
from agent_action_capsule.media_types import CAPSULE_ID_MEDIA_TYPE
from agent_action_capsule.transparent import verify_transparent

VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "capsule"
CAPSULE = json.loads((VECTORS / "pos-executed-confirmed" / "input.json").read_text(encoding="utf-8"))
CAPSULE_ID = CAPSULE["capsule_id"]
JSON_TYPE = "application/agent-action-capsule+json"


def _keypair() -> tuple[bytes, bytes]:
    key = Ed25519PrivateKey.generate()
    return (
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
        key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo),
    )


ISSUER, ISSUER_PUB = _keypair()
LOG, LOG_PUB = _keypair()


def _statement(payload: bytes, content_type: str = CAPSULE_ID_MEDIA_TYPE) -> bytes:
    return build_signed_statement(
        payload, alg="EdDSA", private_key_pem=ISSUER, issuer="urn:example:issuer", subject="s",
        content_type=content_type,
    )


def _without_claims(payload: bytes) -> bytes:
    """A signed statement whose protected header carries no CWT iss and sub."""
    import cbor2
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    protected = cbor2.dumps({1: -8, 3: CAPSULE_ID_MEDIA_TYPE})
    signature = load_pem_private_key(ISSUER, None).sign(cbor2.dumps(["Signature1", protected, b"", payload]))
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]))


def _receipt(entry: str) -> bytes:
    return build_receipt(
        leaf_entry_hex=entry, leaf_index=0, tree_entries_hex=[entry], alg="EdDSA", log_private_key_pem=LOG,
        iss="did:web:ts.example", sub="s", kid=b"log-key", iat=1795651200,
    )


def _signed(capsule: dict) -> dict:
    """``capsule`` with a Producer Envelope over its Capsule ID, as a ledger holds it."""
    import cbor2

    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    protected = cbor2.dumps({1: -8, 3: CAPSULE_ID_MEDIA_TYPE, 4: public}, canonical=True)
    payload = bytes.fromhex(capsule["capsule_id"])
    signature = key.sign(cbor2.dumps(["Signature1", protected, b"", payload]))
    envelope = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]))
    return {**capsule, "signature": envelope.hex(), "key_id": public.hex()}


def _registered(statement: bytes, scheme: str = "sig_structure") -> bytes:
    return attach_receipts(statement, [_receipt(_expected_entry_hash(statement, scheme))])


@pytest.fixture
def check(tmp_path):
    def run(message: bytes, *, log_key: bool = True, leaf: str | None = None, capsule: object = None, keys=()):
        paths = {"statement": message, "issuer": ISSUER_PUB, "log": LOG_PUB}
        for name, data in paths.items():
            (tmp_path / name).write_bytes(data)
        capsule_path = None
        if capsule is not None:
            text = capsule if isinstance(capsule, str) else json.dumps(capsule)
            (tmp_path / "capsule.json").write_text(text, encoding="utf-8")
            capsule_path = str(tmp_path / "capsule.json")
        return verify_transparent(
            statement_path=str(tmp_path / "statement"), issuer_key_path=str(tmp_path / "issuer"),
            log_key_path=str(tmp_path / "log") if log_key else None, leaf_entry_hex=leaf, capsule_path=capsule_path,
            producer_keys=keys,
        )

    return run


@pytest.mark.parametrize("scheme", ["sig_structure", "legacy"])
@pytest.mark.parametrize("give_leaf", [True, False])
def test_every_check_passed_is_anchored(check, scheme, give_leaf):
    statement = _statement(bytes.fromhex(CAPSULE_ID))
    leaf = _expected_entry_hash(statement, scheme) if give_leaf else None
    report = check(_registered(statement, scheme), leaf=leaf, capsule=CAPSULE)
    assert report.ok, report.substrate_errors
    assert report.attestation_tier == "anchored"
    assert report.tier_reasons == []
    assert report.payload.capsule_id == report.authenticated_capsule_id == CAPSULE_ID


@pytest.mark.parametrize("content_type", [CAPSULE_ID_MEDIA_TYPE, JSON_TYPE])
@pytest.mark.parametrize("give_leaf", [True, False])
def test_a_receipt_for_another_entry_does_not_verify(check, content_type, give_leaf):
    other = _expected_entry_hash(_statement(bytes(32)), "sig_structure")
    payload = bytes.fromhex(CAPSULE_ID) if content_type == CAPSULE_ID_MEDIA_TYPE else json.dumps(CAPSULE).encode()
    message = attach_receipts(_statement(payload, content_type), [_receipt(other)])
    capsule = CAPSULE if content_type == CAPSULE_ID_MEDIA_TYPE else None
    report = check(message, leaf=other if give_leaf else None, capsule=capsule)
    assert report.receipt_verified is False
    assert report.attestation_tier == "self_attested"
    assert not report.ok
    assert any("--leaf-entry-hex" in e for e in report.substrate_errors) is give_leaf


def test_one_receipt_of_this_entry_among_others_verifies(check):
    statement = _statement(bytes.fromhex(CAPSULE_ID))
    own = _receipt(_expected_entry_hash(statement, "legacy"))
    report = check(attach_receipts(statement, [_receipt("ab" * 32), own]), capsule=CAPSULE)
    assert report.ok and report.attestation_tier == "anchored", report.substrate_errors


def test_a_statement_registered_again_with_its_first_receipt_verifies(check):
    """A service that hashes the statement bytes hashes the first Receipt too."""
    once = _registered(_statement(bytes.fromhex(CAPSULE_ID)), "legacy")
    second = _receipt(_expected_entry_hash(once, "legacy"))
    message = attach_receipts(once, [second])
    leaf = _expected_entry_hash(once, "legacy")
    report = check(message, leaf=leaf, capsule=CAPSULE)
    assert report.ok and report.attestation_tier == "anchored", report.substrate_errors
    # The second Receipt alone proves no entry of the bare statement.
    assert check(attach_receipts(_statement(bytes.fromhex(CAPSULE_ID)), [second]), capsule=CAPSULE).receipt_verified is False


def test_without_the_capsule_the_receipt_verifies_and_the_tier_stays(check):
    report = check(_registered(_statement(bytes.fromhex(CAPSULE_ID))))
    assert report.ok and report.receipt_verified is True
    assert report.attestation_tier == "self_attested"
    assert len(report.tier_reasons) == 1 and "--capsule" in report.tier_reasons[0]


def test_a_statement_that_carries_the_capsule_is_not_a_registration(check):
    message = _registered(_statement(json.dumps(CAPSULE).encode(), JSON_TYPE))
    report = check(message)
    assert report.ok and report.receipt_verified is True and report.payload.ok
    assert report.attestation_tier == "self_attested"
    assert len(report.tier_reasons) == 1 and "Capsule ID" in report.tier_reasons[0]
    refused = check(message, capsule=CAPSULE)
    assert not refused.ok and refused.attestation_tier == "self_attested"


def test_a_statement_without_iss_and_sub_is_not_anchored(check):
    report = check(_registered(_without_claims(bytes.fromhex(CAPSULE_ID))), capsule=CAPSULE)
    assert report.signature_verified is True and report.receipt_verified is True
    assert report.attestation_tier == "self_attested"
    assert any("iss" in r and "sub" in r for r in report.tier_reasons)


@pytest.mark.parametrize("payload,content_type", [(bytes(31), CAPSULE_ID_MEDIA_TYPE), (b"{", JSON_TYPE)])
def test_a_payload_that_cannot_be_read_says_why(check, payload, content_type):
    report = check(_registered(_statement(payload, content_type)))
    assert report.receipt_verified is True and not report.ok
    assert report.attestation_tier == "self_attested" and len(report.tier_reasons) == 1


def _changed(**members) -> dict:
    return {**copy.deepcopy(CAPSULE), **members}


def _resealed(**members) -> dict:
    capsule = _changed(**members)
    capsule["capsule_id"] = compute_capsule_id({k: v for k, v in capsule.items() if k != "capsule_id"})
    return capsule


@pytest.mark.parametrize(
    "capsule",
    [_resealed(operator="someone-else"), _changed(operator="someone-else"), "{", "[]"],
    ids=["another-capsule", "changed-after-sealing", "not-json", "not-an-object"],
)
@pytest.mark.parametrize("log_key", [True, False])
def test_a_capsule_that_is_not_the_registered_one_fails(check, capsule, log_key):
    report = check(_registered(_statement(bytes.fromhex(CAPSULE_ID))), capsule=capsule, log_key=log_key)
    assert not report.ok
    assert report.attestation_tier == "self_attested"
    assert bool(report.tier_reasons) is log_key


def test_a_capsule_that_fails_class_1_is_not_anchored(check):
    """The ID recomputes and is the registered one; the Capsule itself fails."""
    capsule = _resealed(action_type="execute")
    report = check(_registered(_statement(bytes.fromhex(capsule["capsule_id"]))), capsule=capsule)
    assert report.payload.capsule_id == report.authenticated_capsule_id
    assert not report.ok and report.attestation_tier == "self_attested"


def test_the_capsules_producer_envelope_is_checked_too(check):
    message = _registered(_statement(bytes.fromhex(CAPSULE_ID)))
    signed = _signed(CAPSULE)
    report = check(message, capsule=signed)
    assert (report.ok, report.attestation_tier, report.producer_signature) == (True, "anchored", "authored")
    assert check(message, capsule=CAPSULE).producer_signature == "unclaimed"
    broken = signed["signature"][:-2] + ("00" if signed["signature"][-2:] != "00" else "01")
    for bad in (
        {**signed, "signature": broken},
        {**signed, "key_id": _signed(CAPSULE)["key_id"]},
        {k: v for k, v in signed.items() if k != "key_id"},
    ):
        report = check(message, capsule=bad)
        assert (report.ok, report.attestation_tier, report.producer_signature) == (False, "self_attested", "invalid")
        assert report.payload.ok and len(report.tier_reasons) == 1 and "Producer Envelope" in report.tier_reasons[0]


def test_an_ml_dsa_envelope_needs_the_producers_key(check):
    cases = json.loads((VECTORS.parent / "pq-mldsa/record/vectors.json").read_text(encoding="utf-8"))["cases"]
    case = next(c for c in cases if c["name"] == "mldsa65-kid-sha256-keyid-sha256-signer")
    message = _registered(_statement(bytes.fromhex(case["record"]["capsule_id"])))
    report = check(message, capsule=case["record"])
    assert (report.ok, report.attestation_tier, report.producer_signature) == (True, "self_attested", "unchecked")
    assert "--producer-key" in report.tier_reasons[0]
    if not cosekey.mldsa_available():
        pytest.skip("no ML-DSA backend")
    keys = [cosekey.parse(bytes.fromhex(k)) for k in case["keys"]]
    assert check(message, capsule=case["record"], keys=keys).attestation_tier == "anchored"


def test_a_failed_receipt_beside_one_that_verifies_is_named_in_one_line(check):
    statement = _statement(bytes.fromhex(CAPSULE_ID))
    good, other = _receipt(_expected_entry_hash(statement, "sig_structure")), _receipt("ab" * 32)
    for receipts, number in (([other, good], 1), ([good, other], 2)):
        report = check(attach_receipts(statement, receipts), capsule=CAPSULE)
        assert report.ok and report.attestation_tier == "anchored"
        assert report.substrate_errors == []
        assert len(report.receipt_findings) == 1
        assert report.receipt_findings[0].startswith(f"receipt {number} of 2 does not verify")
    report = check(attach_receipts(statement, [other]), capsule=CAPSULE)
    assert report.substrate_errors and report.receipt_findings == []


def test_the_command_takes_the_producers_key(tmp_path, capsys):
    statement = _statement(bytes.fromhex(CAPSULE_ID))
    for name, data in {
        "s": _registered(statement), "i": ISSUER_PUB, "l": LOG_PUB, "c": json.dumps(_signed(CAPSULE)).encode(),
        "k": bytes.fromhex(json.loads(
            (VECTORS.parent / "pq-mldsa/record/vectors.json").read_text(encoding="utf-8")
        )["cases"][0]["keys"][0]),
    }.items():
        (tmp_path / name).write_bytes(data)
    base = ["verify", "--transparent", str(tmp_path / "s"), "--issuer-key", str(tmp_path / "i"),
            "--log-key", str(tmp_path / "l"), "--capsule", str(tmp_path / "c"), "--producer-key"]
    assert main([*base, str(tmp_path / "k")]) == 0
    assert "producer_signature : authored" in capsys.readouterr().out
    assert main([*base, str(tmp_path / "c")]) == 2
    assert "COSE_Key" in capsys.readouterr().err


def test_the_command_says_why_a_statement_is_not_anchored(tmp_path, capsys):
    statement = _statement(bytes.fromhex(CAPSULE_ID))
    for name, data in {
        "s": _registered(statement), "i": ISSUER_PUB, "l": LOG_PUB, "c": json.dumps(CAPSULE).encode(),
    }.items():
        (tmp_path / name).write_bytes(data)
    base = ["verify", "--transparent", str(tmp_path / "s"), "--issuer-key", str(tmp_path / "i"),
            "--log-key", str(tmp_path / "l")]
    assert main(base) == 0
    out = capsys.readouterr().out
    assert "attestation_tier   : self_attested" in out
    assert "[NOT ANCHORED]" in out and "--capsule" in out
    assert main([*base, "--capsule", str(tmp_path / "c")]) == 0
    out = capsys.readouterr().out
    assert "attestation_tier   : anchored" in out and "[NOT ANCHORED]" not in out
    assert main([*base, "--leaf-entry-hex", hashlib.sha256(b"another").hexdigest()]) == 1
    assert "is not the log entry of this statement" in capsys.readouterr().out
    assert main([*base, "--capsule", str(tmp_path / "missing")]) == 2
