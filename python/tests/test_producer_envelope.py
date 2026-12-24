# SPDX-License-Identifier: BSD-3-Clause
from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from scitt_cose.cose_sign1 import sign_sign1

from agent_action_capsule.producer_envelope import CONTENT_TYPE, verify_producer_envelope

VECTORS = Path(__file__).resolve().parents[2] / "vectors/producer-envelope"


def _key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes(range(32)))


def _pem(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _public_key(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _envelope(*, content_type: str = CONTENT_TYPE, unprotected: dict | None = None) -> tuple[str, bytes]:
    key = _key()
    payload = bytes(range(32, 64))
    encoded = sign_sign1(
        payload,
        alg="EdDSA",
        private_key_pem=_pem(key),
        protected={3: content_type, 4: _public_key(key)},
        unprotected=unprotected or {},
    )
    return payload.hex(), encoded


def test_verify_producer_envelope() -> None:
    capsule_id, encoded = _envelope()
    result = verify_producer_envelope(capsule_id, encoded)
    assert result.ok, result.findings
    assert result.public_key == _public_key(_key())


def test_verify_producer_envelope_rejects_payload_mismatch() -> None:
    _, encoded = _envelope()
    result = verify_producer_envelope(bytes(range(64, 96)).hex(), encoded)
    assert not result.ok
    assert result.findings[0].code == "envelope_payload_mismatch"


@pytest.mark.parametrize("capsule_id", ["", "A" * 64, "0" * 63, "z" * 64, None, 7])
def test_verify_producer_envelope_rejects_malformed_capsule_id(capsule_id) -> None:
    result = verify_producer_envelope(capsule_id, b"")
    assert not result.ok
    assert result.findings[0].code == "capsule_id_malformed"


@pytest.mark.parametrize("encoded", [b"", b"not-cbor", b"\xd2\x80", None, 7])
def test_verify_producer_envelope_never_raises_on_malformed_input(encoded) -> None:
    result = verify_producer_envelope("00" * 32, encoded)
    assert not result.ok
    assert result.findings[0].code == "envelope_malformed"


def test_verify_producer_envelope_rejects_wrong_content_type() -> None:
    capsule_id, encoded = _envelope(content_type="application/octet-stream")
    result = verify_producer_envelope(capsule_id, encoded)
    assert not result.ok
    assert result.findings[0].code == "envelope_content_type_mismatch"


def test_verify_producer_envelope_rejects_unprotected_header() -> None:
    capsule_id, encoded = _envelope(unprotected={9: True})
    result = verify_producer_envelope(capsule_id, encoded)
    assert not result.ok
    assert result.findings[0].code == "envelope_malformed"


def test_producer_envelope_vectors() -> None:
    manifest = json.loads((VECTORS / "vectors.json").read_text(encoding="utf-8"))
    assert manifest["count"] == len(manifest["cases"])
    for case in manifest["cases"]:
        directory = VECTORS / case["name"]
        capsule_id = (directory / "capsule_id.txt").read_text(encoding="ascii").strip()
        encoded = (directory / "envelope.cose").read_bytes()
        expected = json.loads((directory / "expected.json").read_text(encoding="utf-8"))
        result = verify_producer_envelope(capsule_id, encoded)
        assert result.ok is expected["ok"], (case["name"], result.findings)
        assert [finding.code for finding in result.findings] == expected["finding_codes"]
        public_key_hex = result.public_key.hex() if result.public_key is not None else None
        assert public_key_hex == expected["public_key_hex"]


# -- ML-DSA (-49, -50): candidate keys, thumbprint key_id, bounds, not-checked --

import hashlib  # noqa: E402

import cbor2  # noqa: E402

from agent_action_capsule import cosekey  # noqa: E402
from agent_action_capsule import producer_envelope as pe  # noqa: E402

needs_mldsa = pytest.mark.skipif(not cosekey.mldsa_available(), reason="needs cryptography>=48 with ML-DSA")


def _mldsa_key(alg: int):
    from cryptography.hazmat.primitives.asymmetric import mldsa

    cls = mldsa.MLDSA65PrivateKey if alg == -49 else mldsa.MLDSA87PrivateKey
    private = cls.from_seed_bytes(bytes(range(32)) + bytes(0))  # fixed seed, deterministic keys
    pub = private.public_key().public_bytes_raw()
    return private, cosekey.Key(cosekey.KTY_AKP, alg, 0, pub)


def _cose_key_bytes(key: cosekey.Key, *, wide_kty: bool = False) -> bytes:
    kty = b"\x18\x07" if wide_kty else b"\x07"
    return b"\xa3\x01" + kty + b"\x03" + cbor2.dumps(key.alg) + b"\x20" + cbor2.dumps(key.pub)


def _signed(alg: int, *, kid_hash: str = "sha256", extra: dict | None = None, record: dict | None = None):
    private, key = _mldsa_key(alg)
    kid = cosekey.thumbprint(key, kid_hash)
    payload = bytes(range(32, 64))
    protected = {1: alg, 3: CONTENT_TYPE, 4: kid, **(extra or {})}
    protected_bytes = cbor2.dumps(protected, canonical=True)
    signature = private.sign(pe._sig_structure(protected_bytes, payload))
    envelope = cbor2.dumps(cbor2.CBORTag(18, [protected_bytes, {}, payload, signature]))
    return payload.hex(), envelope, key, kid


@needs_mldsa
@pytest.mark.parametrize("alg,kid_hash", [(-49, "sha256"), (-50, "sha256"), (-50, "sha384")])
def test_ml_dsa_envelope_verifies_under_candidate(alg: int, kid_hash: str) -> None:
    capsule_id, envelope, key, kid = _signed(alg, kid_hash=kid_hash)
    result = verify_producer_envelope(capsule_id, envelope, [key])
    assert result.ok and result.alg == alg and result.kid == kid and result.public_key == key.pub
    assert verify_producer_envelope(capsule_id, envelope).findings[0].code == "envelope_key_unresolved"


@needs_mldsa
def test_ml_dsa_wrong_kid_hash_length_for_65_is_kid_invalid() -> None:
    capsule_id, envelope, key, _ = _signed(-49, kid_hash="sha384")
    assert [f.code for f in verify_producer_envelope(capsule_id, envelope, [key]).findings] == ["envelope_kid_invalid"]


@needs_mldsa
def test_ml_dsa_bad_signature_and_key_mismatch() -> None:
    capsule_id, envelope, key, _ = _signed(-49)
    tampered = bytearray(envelope)
    tampered[-1] ^= 1
    codes = [f.code for f in verify_producer_envelope(capsule_id, bytes(tampered), [key]).findings]
    assert codes == ["envelope_signature_invalid"]
    wrong_alg = cosekey.Key(cosekey.KTY_AKP, -50, 0, key.pub)  # same pub, other alg: other thumbprint
    assert [f.code for f in verify_producer_envelope(capsule_id, envelope, [wrong_alg]).findings] == [
        "envelope_key_unresolved"
    ]


def test_candidate_key_accepts_non_shortest_integer_like_go() -> None:
    _, key = _mldsa_key(-49) if cosekey.mldsa_available() else (None, cosekey.Key(cosekey.KTY_AKP, -49, 0, bytes(1952)))
    assert cosekey.parse(_cose_key_bytes(key)) == cosekey.parse(_cose_key_bytes(key, wide_kty=True)) == key


@pytest.mark.parametrize(
    "data",
    [b"", b"\xa0", b"\xbf\xff", b"\xa1\x01\x07\x00", b"\xa3\x01\x07\x03\x38\x30\x20\x41\x00"],
)
def test_cosekey_parse_refuses_invalid_keys(data: bytes) -> None:
    with pytest.raises(ValueError):
        cosekey.parse(data)


def test_cosekey_parse_refuses_what_go_refuses() -> None:
    pub = bytes(1952)
    # AKP -49 with pub (-1) of 1952 bytes parses; each variant below adds one defect.
    assert cosekey.parse(b"\xa3\x01\x07\x03\x38\x30\x20\x59\x07\xa0" + pub).pub == pub
    dup_label = b"\xa4\x01\x01\x01\x07\x03\x38\x30\x20\x59\x07\xa0" + pub
    nested_dup = b"\xa4\x01\x07\x03\x38\x30\x20\x59\x07\xa0" + pub + b"\x09\xa2\x01\x01\x01\x02"
    seventeen = b"\xa4\x01\x07\x03\x38\x30\x20\x59\x07\xa0" + pub + b"\x09\x91" + bytes(17)
    deep = b"\xa4\x01\x07\x03\x38\x30\x20\x59\x07\xa0" + pub + b"\x09" + b"\x81" * 5 + b"\x00"
    huge = b"\xa4\x01\x07\x03\x38\x30\x20\x59\x07\xa0" + pub + b"\x09\x1b" + b"\xff" * 8
    def tags(n: int) -> bytes:
        return b"\xa4\x01\x07\x03\x38\x30\x20\x59\x07\xa0" + pub + b"\x09" + b"\xc6" * n + b"\x00"

    for bad in (dup_label, nested_dup, seventeen, deep, huge, tags(5), tags(5000)):
        with pytest.raises(ValueError):
            cosekey.parse(bad)
    # Go's limits: a tag chain of four and a 2**60 integer are accepted.
    assert cosekey.parse(tags(4)).pub == pub
    wide = b"\xa4\x01\x07\x03\x38\x30\x20\x59\x07\xa0" + pub + b"\x09\x1b\x10" + bytes(7)
    assert cosekey.parse(wide).pub == pub
    wide_tag = b"\xa4\x01\x07\x03\x38\x30\x20\x59\x07\xa0" + pub + b"\x09\xdb\x10" + bytes(7) + b"\x00"
    assert cosekey.parse(wide_tag).pub == pub


def test_candidate_with_unsupported_kty_is_skipped_not_fatal() -> None:
    odd = cosekey.Key(99, -49, 0, b"")
    assert cosekey.select(bytes(32), [odd]) is None
    assert cosekey.thumbprint(odd, "sha256") is None


def test_cosekey_parse_refuses_private_material() -> None:
    okp = b"\xa4\x01\x01\x20\x06\x21\x58\x20" + bytes(32) + b"\x23\x58\x20" + bytes(32)
    with pytest.raises(ValueError, match="private"):
        cosekey.parse(okp)


@needs_mldsa
def test_envelope_size_bound_is_8192() -> None:
    capsule_id, envelope, key, _ = _signed(-49)
    assert verify_producer_envelope(capsule_id, envelope + bytes(8192 - len(envelope)), [key]).findings[0].code == (
        "envelope_malformed"
    )  # at the bound: reaches the decoder (trailing bytes)
    over = verify_producer_envelope(capsule_id, envelope + bytes(8193 - len(envelope)), [key])
    assert [f.code for f in over.findings] == ["envelope_too_large"]


@needs_mldsa
def test_nested_container_over_sixteen_elements_is_malformed() -> None:
    capsule_id, envelope, key, _ = _signed(-49, extra={9: list(range(17))})
    assert [f.code for f in verify_producer_envelope(capsule_id, envelope, [key]).findings] == ["envelope_malformed"]
    capsule_id, envelope, key, _ = _signed(-49, extra={9: list(range(16))})
    assert [f.code for f in verify_producer_envelope(capsule_id, envelope, [key]).findings] == [
        "envelope_protected_headers_invalid"
    ]


def _record(alg: int, **kw):
    record = {"canonicalization_id": "jcs", "capsule_version": 4, "action": "demo"}
    capsule_id = pe._record_capsule_id(record)
    private, key = _mldsa_key(alg)
    kid = cosekey.thumbprint(key, kw.get("kid_hash", "sha256"))
    payload = bytes.fromhex(capsule_id)
    protected_bytes = cbor2.dumps({1: alg, 3: CONTENT_TYPE, 4: kid}, canonical=True)
    signature = private.sign(pe._sig_structure(protected_bytes, payload))
    envelope = cbor2.dumps(cbor2.CBORTag(18, [protected_bytes, {}, payload, signature]))
    return {**record, "signature": envelope.hex(), "key_id": kid.hex()}, key


@needs_mldsa
@pytest.mark.parametrize("alg", [-49, -50])
def test_record_with_ml_dsa_signature_is_authored_through_candidates(alg: int) -> None:
    record, key = _record(alg)
    assert pe.verify_record_signature(record, [key]) == (pe.AUTHORED, [])
    # key_id is bound to the thumbprint: another well-formed id is invalid
    forged = {**record, "key_id": hashlib.sha256(b"other").hexdigest()}
    assert pe.verify_record_signature(forged, [key])[0] == pe.INVALID
    # the raw ML-DSA public key is not the key_id
    assert pe.verify_record_signature({**record, "key_id": key.pub.hex()}, [key])[0] == pe.INVALID
    # no candidates: unresolved, a check that could not run (AAC -07 Key discovery)
    verdict, messages = pe.verify_record_signature(record)
    assert verdict == pe.UNCHECKED
    assert messages == [
        f"capsule_id={record.get('capsule_id', '<none>')}: producer envelope key not resolved "
        "(envelope_key_unresolved): no candidate key has the COSE Key Thumbprint in kid"
    ]
    assert "ML-DSA signature does not verify" in pe.verify_record_signature(
        {**record, "signature": record["signature"][:-2] + "00"}, [key]
    )[1][0]


@needs_mldsa
def test_record_unchecked_when_backend_missing_and_key_id_still_bound(monkeypatch: pytest.MonkeyPatch) -> None:
    record, key = _record(-49)

    def unavailable(*_a, **_k):
        raise cosekey.BackendUnavailable("no ML-DSA backend")

    monkeypatch.setattr(cosekey, "_mldsa_public_key", unavailable)
    verdict, messages = pe.verify_record_signature(record, [key])
    assert verdict == pe.UNCHECKED and "not checked" in messages[0]
    capsule_id = pe._record_capsule_id(record)
    result = verify_producer_envelope(capsule_id, bytes.fromhex(record["signature"]), [key])
    assert (result.ok, result.findings, result.signature_checked) == (False, [], False)
    forged = {**record, "key_id": hashlib.sha256(b"other").hexdigest()}
    assert pe.verify_record_signature(forged, [key])[0] == pe.INVALID


MIXED_HASHES = [("sha256", "sha384"), ("sha384", "sha256")]


@needs_mldsa
@pytest.mark.parametrize("kid_hash,key_id_hash", MIXED_HASHES)
def test_record_key_id_may_use_the_other_thumbprint_hash(
    kid_hash: str, key_id_hash: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    record, key = _record(-50, kid_hash=kid_hash)
    record["key_id"] = cosekey.thumbprint(key, key_id_hash).hex()
    other = cosekey.Key(cosekey.KTY_AKP, -50, 0, bytes(2592))
    forged = {**record, "key_id": cosekey.thumbprint(other, key_id_hash).hex()}
    assert pe.verify_record_signature(record, [other, key]) == (pe.AUTHORED, [])
    # another candidate's thumbprint does not name the key that signed
    assert pe.verify_record_signature(forged, [other, key])[0] == pe.INVALID

    def unavailable(*_a, **_k):
        raise cosekey.BackendUnavailable("no ML-DSA backend")

    monkeypatch.setattr(cosekey, "_mldsa_public_key", unavailable)
    assert pe.verify_record_signature(record, [other, key])[0] == pe.UNCHECKED
    assert pe.verify_record_signature(forged, [other, key])[0] == pe.INVALID


@needs_mldsa
def test_record_with_ml_dsa_65_refuses_a_sha384_key_id() -> None:
    record, key = _record(-49)
    record["key_id"] = cosekey.thumbprint(key, "sha384").hex()
    assert pe.verify_record_signature(record, [key])[0] == pe.INVALID


@needs_mldsa
@pytest.mark.parametrize("alg", [-49, -50])
def test_record_unresolved_key_is_unchecked_only_when_key_id_could_name_it(alg: int) -> None:
    record, key = _record(alg)
    # same hash as kid, another value: known not to bind, even with no key
    other = {**record, "key_id": hashlib.sha256(b"other").hexdigest()}
    assert pe.verify_record_signature(other)[0] == pe.INVALID
    # not a thumbprint length, or not hex
    assert pe.verify_record_signature({**record, "key_id": "00" * 31})[0] == pe.INVALID
    assert pe.verify_record_signature({**record, "key_id": "zz" * 32})[0] == pe.INVALID
    # a 48-byte (SHA-384) key_id is allowed for -50 only
    wide = {**record, "key_id": cosekey.thumbprint(key, "sha384").hex()}
    assert pe.verify_record_signature(wide)[0] == (pe.UNCHECKED if alg == -50 else pe.INVALID)
    # the matching key resolves it and the signature is checked: a bad one is invalid
    bad = {**record, "signature": record["signature"][:-2] + ("00" if record["signature"][-2:] != "00" else "01")}
    assert pe.verify_record_signature(bad)[0] == pe.UNCHECKED
    assert pe.verify_record_signature(bad, [key])[0] == pe.INVALID


@needs_mldsa
def test_record_key_mismatch_stays_invalid_and_says_key_error() -> None:
    # alg -49, but kid is the thumbprint of an AKP key whose alg is -50
    record = {"canonicalization_id": "jcs", "capsule_version": 4, "action": "demo"}
    private, key = _mldsa_key(-49)
    wrong_alg = cosekey.Key(cosekey.KTY_AKP, -50, 0, key.pub)
    kid = cosekey.thumbprint(wrong_alg, "sha256")
    payload = bytes.fromhex(pe._record_capsule_id(record))
    protected_bytes = cbor2.dumps({1: -49, 3: CONTENT_TYPE, 4: kid}, canonical=True)
    signature = private.sign(pe._sig_structure(protected_bytes, payload))
    envelope = cbor2.dumps(cbor2.CBORTag(18, [protected_bytes, {}, payload, signature]))
    record = {**record, "signature": envelope.hex(), "key_id": kid.hex()}
    verdict, messages = pe.verify_record_signature(record, [wrong_alg])
    assert verdict == pe.INVALID
    assert "producer envelope key error (envelope_key_mismatch)" in messages[0]
    # with no candidates the same record is unresolved
    assert pe.verify_record_signature(record)[0] == pe.UNCHECKED


# #322: a small-order key verifies a forged signature over any message, so a
# verifier must refuse the key itself. Key = signature R = the identity point,
# S = 0.
_IDENTITY = b"\x01" + bytes(31)
# The same point as y = p + 1 (a non-canonical alias of the identity) and the
# order-2 point y = p - 1.
_IDENTITY_ALIAS = bytes.fromhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
_ORDER_2 = bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")


def _forged(key: bytes) -> tuple[str, bytes]:
    import cbor2

    payload = bytes(range(32, 64))
    protected = cbor2.dumps({1: -8, 3: CONTENT_TYPE, 4: key})
    return payload.hex(), cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, _IDENTITY + bytes(32)]))


@pytest.mark.parametrize("key", [_IDENTITY, _IDENTITY_ALIAS, _ORDER_2, bytes(32)])
def test_verify_producer_envelope_refuses_small_order_key(key: bytes) -> None:
    capsule_id, encoded = _forged(key)
    result = verify_producer_envelope(capsule_id, encoded)
    assert not result.ok
    assert [f.code for f in result.findings] == ["envelope_signature_invalid"]


def test_small_order_key_predicate_and_cosekey_verify() -> None:
    from agent_action_capsule import cosekey
    from agent_action_capsule._ed25519_strict import small_order_key

    assert all(small_order_key(k) for k in (_IDENTITY, _IDENTITY_ALIAS, _ORDER_2, bytes(32)))
    assert not small_order_key(_public_key(_key()))
    # y = p is the order-4 point's alias, the sign bit is ignored, and only 32 octets are a key.
    y_p = bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
    assert small_order_key(y_p) and small_order_key(y_p[:31] + b"\xff")
    assert small_order_key(_IDENTITY[:31] + b"\x80")
    assert not small_order_key(bytes(31)) and not small_order_key(bytes(33)) and not small_order_key(b"")
    forged = cosekey.Key(kty=cosekey.KTY_OKP, pub=_IDENTITY, crv=cosekey.CRV_ED25519, alg=cosekey.ALG_EDDSA)
    assert not cosekey.verify(forged, cosekey.ALG_EDDSA, b"any message", _IDENTITY + bytes(32))


def test_ed25519_19_is_a_receipt_alg_not_an_envelope_alg() -> None:
    """RFC 9864 alg -19 is accepted on receipts only: a Producer Envelope
    carrying it is refused (AAC draft -07), though its signature is valid."""
    import cbor2

    key = _key()
    payload = bytes(range(32, 64))
    protected = cbor2.dumps({1: -19, 3: CONTENT_TYPE, 4: _public_key(key)}, canonical=True)
    signature = key.sign(cbor2.dumps(["Signature1", protected, b"", payload]))
    encoded = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]))
    result = verify_producer_envelope(payload.hex(), encoded)
    assert not result.ok
    assert result.findings[0].code == "envelope_algorithm_mismatch"


def test_cosekey_ed25519_beside_eddsa() -> None:
    """An OKP key may carry alg -8 or -19, and verifies under either; the
    Producer Envelope table still lists -8 only."""
    from agent_action_capsule import cosekey

    key = _key()
    public = _public_key(key)
    message = b"message"
    signature = key.sign(message)
    okp = cosekey.Key(cosekey.KTY_OKP, 0, cosekey.CRV_ED25519, public)
    for alg in (cosekey.ALG_EDDSA, cosekey.ALG_ED25519):
        assert cosekey.verify(okp, alg, message, signature)
        assert not cosekey.verify(okp, alg, b"other", signature)
        assert not cosekey.verify(okp, alg, message, signature[:-1])
    assert cosekey.ALG_ED25519 not in cosekey.ALGORITHMS
    assert not cosekey.verify(okp, -7, message, signature)


def _raw_envelope(protected: dict) -> bytes:
    """An unsigned envelope with exactly this protected header."""
    return cbor2.dumps(
        cbor2.CBORTag(18, [cbor2.dumps(protected, canonical=True), {}, bytes(32), bytes(64)]), canonical=True
    )


@pytest.mark.parametrize(
    "protected,code",
    [
        ({1: -8, 3: CONTENT_TYPE, 4: bytes(32), 2**63: 0}, "envelope_protected_headers_invalid"),
        ({1: 2**63, 3: CONTENT_TYPE, 4: bytes(32)}, "envelope_algorithm_mismatch"),
    ],
    ids=["label-past-int64", "alg-past-int64"],
)
@pytest.mark.parametrize("library", ["installed", "before-0.8.0"])
def test_integer_past_int64_names_the_member_it_breaks(protected, code, library, monkeypatch) -> None:
    if library == "before-0.8.0":
        # 0.7.0 and earlier: no ``statement`` keyword and no statement limits.
        installed, options = pe.strict_decode, pe._DECODE_OPTIONS

        def old_strict_decode(data):
            return installed(data, **options)

        assert pe._decode_options(old_strict_decode) == {}
        monkeypatch.setattr(pe, "strict_decode", old_strict_decode)
        monkeypatch.setattr(pe, "_DECODE_OPTIONS", {})
    result = verify_producer_envelope("00" * 32, _raw_envelope(protected))
    assert not result.ok
    assert [f.code for f in result.findings] == [code]


@pytest.mark.parametrize(
    "encoded",
    [
        b"\xd2" + b"\x81" * 8000 + b"\x00",
        _raw_envelope({1: -8, 3: CONTENT_TYPE, 4: bytes(32), 5: [0] * 4000}),
    ],
    ids=["nested-8000-levels", "container-of-4000"],
)
def test_oversized_structure_is_malformed_and_never_raises(encoded) -> None:
    result = verify_producer_envelope("00" * 32, encoded)
    assert [f.code for f in result.findings] == ["envelope_malformed"]
