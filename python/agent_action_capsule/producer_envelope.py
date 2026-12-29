# SPDX-License-Identifier: BSD-3-Clause
"""Verify AAC producer envelopes over signer-independent Capsule IDs.

This optional module requires ``agent-action-capsule[envelope]``. It reuses the
public ``scitt-cose`` COSE_Sign1 verifier for EdDSA and adds the exact AAC
profile checks: raw 32-byte Capsule-ID payload, the algorithms of
:data:`agent_action_capsule.cosekey.ALGORITHMS` (EdDSA -8, ML-DSA-65 -49,
ML-DSA-87 -50), the AAC Capsule-ID media type, the ``kid`` each algorithm
fixes, an empty unprotected map, and the CBOR encoding rules (shortest-form,
definite-length, no tag but the outer tag 18). It mirrors the Go verifier
``envelope.VerifyWithKeys``. Signer authorization is deliberately outside this
cryptographic self-attestation verdict.
"""
from __future__ import annotations

import inspect
import re
from collections.abc import Sequence
from dataclasses import dataclass, field

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from scitt_cose.cose_sign1 import CoseError, strict_decode, verify_sign1

from . import cosekey
from ._ed25519_strict import small_order_key
from .canonical import too_deep
from .media_types import CAPSULE_ID_MEDIA_TYPE

CONTENT_TYPE = CAPSULE_ID_MEDIA_TYPE
# The content type of an envelope over a SHA-384 Capsule ID (the CNSA 2.0
# profile, which this package does not implement).
_CONTENT_TYPE_SHA384 = CONTENT_TYPE + "-sha384"
_CONTENT_TYPE_RULE = f"protected content type (label 3) MUST be {CONTENT_TYPE!r}"
COSE_ALGORITHM_EDDSA = cosekey.ALG_EDDSA
COSE_ALGORITHM_MLDSA65 = cosekey.ALG_MLDSA65
COSE_ALGORITHM_MLDSA87 = cosekey.ALG_MLDSA87
# An ML-DSA-87 envelope is 4746 bytes, 4762 with a SHA-384 kid
# (vectors/pq-mldsa/envelope).
MAX_ENVELOPE_BYTES = 8192
# Decoder bounds of the Go verifier: a conforming envelope nests two levels deep
# and its largest container has four elements, so these only cap the work spent
# on input that is invalid anyway.
_MAX_NESTED_LEVELS = 8
_MAX_CONTAINER = 16

_CAPSULE_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_PROTECTED_LABELS = frozenset({1, 3, 4})

# scitt-cose 0.8.0 made strict_decode apply its Signed Statement limits by
# default. This profile has its own, tighter bounds and names its own findings
# (a protected label past int64 is an extra label, not a parse error), so ask
# for the encoding rules alone where the installed library offers the choice.
def _decode_options(decode) -> dict:
    return {"statement": False} if "statement" in inspect.signature(decode).parameters else {}


_DECODE_OPTIONS = _decode_options(strict_decode)


@dataclass(frozen=True)
class Finding:
    """One structured producer-envelope verification failure."""

    code: str
    detail: str


@dataclass
class VerificationResult:
    """Never-raising result returned by :func:`verify_producer_envelope`."""

    ok: bool = False
    findings: list[Finding] = field(default_factory=list)
    capsule_id: str = ""
    # The authenticated key: the raw Ed25519 key for -8, the AKP ``pub`` of the
    # selected candidate for -49 and -50.
    public_key: bytes | None = None
    # ``alg`` is the verified COSE algorithm (0 unless the signature verified or,
    # for ``signature_checked`` False, was well formed but unchecked), as the
    # Go result's ``Alg``. ``kid`` is the protected ``kid`` of an ML-DSA
    # envelope once its algorithm and ``kid`` checks passed, and of any
    # verified envelope; None otherwise.
    alg: int = 0
    kid: bytes | None = None
    # False when every structural check passed but this runtime cannot check
    # the signature algorithm (no ML-DSA backend). ``ok`` is then False with no
    # finding: the signature was not checked, which is not a failed signature.
    signature_checked: bool = True
    detail: str = ""


def _failed(result: VerificationResult, code: str, detail: str) -> VerificationResult:
    result.findings.append(Finding(code, detail))
    return result


def _is_sha384_envelope(data: object) -> bool:
    """Whether ``data`` is an envelope under the SHA-384 content type, which is
    refused for that, not for the length of the Capsule ID it is checked against."""
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_ENVELOPE_BYTES:
        return False
    try:
        return _decode_envelope(bytes(data))[1].get(3) == _CONTENT_TYPE_SHA384
    except Exception:  # parser boundary: never raise
        return False


def _plain_map(value: object) -> dict:
    if not hasattr(value, "items"):
        raise CoseError("header is not a CBOR map")
    return dict(value.items())  # type: ignore[union-attr]


def _untagged(data: bytes) -> bool:
    """Whether no data item in ``data`` carries a CBOR tag.

    ``data`` has already passed ``strict_decode``, so it is one well-formed,
    definite-length item and only the heads need walking. cbor2 resolves some
    tags into other types (tag 2 into an integer, tag 55799 into its content),
    so a tag is visible only in the encoded bytes.
    """
    offset, pending = 0, 1
    while pending:
        pending -= 1
        major, info = data[offset] >> 5, data[offset] & 31
        width = {24: 1, 25: 2, 26: 4, 27: 8}.get(info, 0)
        argument = int.from_bytes(data[offset + 1 : offset + 1 + width], "big") if width else info
        offset += 1 + width
        if major == 6:
            return False
        if major in (2, 3):
            offset += argument
        elif major == 4:
            pending += argument
        elif major == 5:
            pending += 2 * argument
    return True


def _within_limits(value: object, depth: int = 0) -> bool:
    """The Go decoder's depth, array and map bounds, applied to a decoded item."""
    if depth > _MAX_NESTED_LEVELS:
        return False
    if isinstance(value, cbor2.CBORTag):
        return _within_limits(value.value, depth + 1)
    if isinstance(value, (list, tuple)):
        return len(value) <= _MAX_CONTAINER and all(_within_limits(v, depth + 1) for v in value)
    if isinstance(value, dict):
        return len(value) <= _MAX_CONTAINER and all(
            _within_limits(k, depth + 1) and _within_limits(v, depth + 1) for k, v in value.items()
        )
    return True


def _sig_structure(protected: bytes, payload: bytes) -> bytes:
    """The RFC 9052 Sig_structure of COSE_Sign1 with an empty external AAD."""
    return cbor2.dumps(["Signature1", protected, b"", payload])


def _decode_envelope(data: bytes) -> tuple[bytes, dict, bytes, bytes]:
    """The protected header bytes and map, payload and signature of a
    COSE_Sign1 of this profile's shape; raises on anything else."""
    outer = strict_decode(data, **_DECODE_OPTIONS)
    if outer.tag != 18 or not isinstance(outer.value, (list, tuple)) or len(outer.value) != 4:
        raise CoseError("top-level value MUST be a four-element COSE_Sign1 tag 18")
    # strict_decode has already required the shortest form of every
    # argument and float, inside the protected header too. The profile
    # also allows no tag but the single outer tag 18.
    if data[0] != 0xD2 or not _untagged(data[1:]):
        raise CoseError("only the outer COSE_Sign1 tag 18 may be a CBOR tag")
    protected_bytes, unprotected_value, payload_value, signature_value = outer.value
    if not isinstance(protected_bytes, bytes) or not protected_bytes:
        raise CoseError("protected header MUST be a non-empty byte string")
    if not _untagged(protected_bytes):
        raise CoseError("protected header MUST NOT contain a CBOR tag")
    protected = _plain_map(cbor2.loads(protected_bytes))
    if not _within_limits(outer.value, 1) or not _within_limits(protected):
        raise CoseError("CBOR nesting or container size exceeds the limit")
    # Labels are CBOR integers. Python treats True as 1 and -8.0 as -8, so
    # check types explicitly, as the Go decoder's int64 labels do.
    if any(type(label) is not int for label in protected):
        raise CoseError("protected header labels MUST be integers")
    unprotected = _plain_map(unprotected_value)
    if unprotected:
        raise CoseError("unprotected header MUST be an empty map")
    if not isinstance(payload_value, bytes):
        raise CoseError("attached payload MUST be a byte string")
    if not isinstance(signature_value, bytes):
        raise CoseError("signature MUST be a byte string")
    return protected_bytes, protected, payload_value, signature_value


def envelope_header(envelope: bytes) -> tuple[int, bytes] | None:
    """The protected ``alg`` and ``kid`` of an envelope of this profile's shape.

    It verifies nothing and never raises.
    """
    try:
        _, protected, _, _ = _decode_envelope(envelope)
    except Exception:  # hostile bytes: whatever the decoder raises, no header
        return None
    alg, kid = protected.get(1), protected.get(4)
    return (alg, kid) if type(alg) is int and isinstance(kid, bytes) else None


def verify_producer_envelope(
    capsule_id: str, data: bytes, keys: Sequence[cosekey.Key] | None = None
) -> VerificationResult:
    """Authenticate one producer envelope against ``capsule_id``.

    The function never raises on malformed or unverifiable input. EdDSA (-8)
    verifies under the raw key in ``kid``. ML-DSA-65 (-49) and ML-DSA-87 (-50)
    verify under the ``keys`` candidate whose COSE Key Thumbprint equals ``kid``
    (SHA-256 for a 32-byte ``kid``, SHA-384 for a 48-byte one, -50 only); the
    caller supplies the candidates out of band, and with none the envelope is
    ``envelope_key_unresolved``. A successful result returns the authenticated
    public key and the algorithm. Whether that key is authorized for the
    Capsule's operator or developer is a caller policy.

    A runtime without an ML-DSA backend reports a structurally valid ML-DSA
    envelope as ``ok=False``, no finding and ``signature_checked=False``. ``ok=False`` with ``signature_checked=False`` is
    not a failed signature: check it before treating ``ok=False`` as invalid.
    """
    result = VerificationResult(capsule_id=capsule_id)
    if not isinstance(capsule_id, str) or _CAPSULE_ID_RE.fullmatch(capsule_id) is None:
        if _is_sha384_envelope(data):
            return _failed(result, "envelope_content_type_mismatch", _CONTENT_TYPE_RULE)
        return _failed(result, "capsule_id_malformed", "capsule_id MUST be 64 lowercase hexadecimal characters")
    expected_payload = bytes.fromhex(capsule_id)
    if not isinstance(data, (bytes, bytearray)):
        return _failed(result, "envelope_malformed", "producer envelope MUST be bytes")
    data = bytes(data)
    if len(data) > MAX_ENVELOPE_BYTES:
        return _failed(
            result,
            "envelope_too_large",
            f"producer envelope is {len(data)} bytes; maximum is {MAX_ENVELOPE_BYTES}",
        )

    try:
        protected_bytes, protected, payload_value, signature_value = _decode_envelope(data)
    except Exception as exc:  # parser boundary: never raise
        return _failed(result, "envelope_malformed", str(exc))

    algorithm = protected.get(1)
    spec = cosekey.ALGORITHMS.get(algorithm) if type(algorithm) is int else None
    if spec is None:
        return _failed(
            result,
            "envelope_algorithm_mismatch",
            "protected alg (label 1) MUST be EdDSA (-8), ML-DSA-65 (-49) or ML-DSA-87 (-50)",
        )
    if type(protected.get(3)) is not str or protected.get(3) != CONTENT_TYPE:
        return _failed(
            result,
            "envelope_content_type_mismatch",
            _CONTENT_TYPE_RULE,
        )
    kid = protected.get(4)
    if not isinstance(kid, bytes) or len(kid) not in spec.kid_sizes:
        return _failed(result, "envelope_kid_invalid", _KID_RULES[algorithm])
    if set(protected) != _PROTECTED_LABELS:
        return _failed(
            result,
            "envelope_protected_headers_invalid",
            "protected header MUST contain exactly alg, content type, and kid",
        )
    if payload_value != expected_payload:
        return _failed(result, "envelope_payload_mismatch", "attached payload MUST equal the raw 32-byte Capsule ID")
    if len(signature_value) != spec.signature_size:
        return _failed(
            result,
            "envelope_signature_invalid",
            "Ed25519 signature MUST be 64 bytes"
            if algorithm == COSE_ALGORITHM_EDDSA
            else f"signature MUST be {spec.signature_size} bytes for alg {algorithm}",
        )

    if algorithm == COSE_ALGORITHM_EDDSA:
        if small_order_key(kid):
            return _failed(result, "envelope_signature_invalid", "Ed25519 key is of small order")
        try:
            pem = Ed25519PublicKey.from_public_bytes(kid).public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            verify_sign1(data, public_key_pem=pem, understood_labels=_PROTECTED_LABELS)
        except (CoseError, ValueError) as exc:
            return _failed(result, "envelope_signature_invalid", str(exc))
        result.ok = True
        result.public_key = kid
        result.alg = algorithm
        result.kid = kid
        return result

    result.kid = kid
    selected = cosekey.select(kid, keys)
    if selected is None:
        return _failed(result, "envelope_key_unresolved", "no candidate key has the COSE Key Thumbprint in kid")
    if selected.kty != cosekey.KTY_AKP or selected.alg != algorithm:
        return _failed(
            result,
            "envelope_key_mismatch",
            f"the key kid selects is kty {selected.kty} alg {selected.alg}; "
            f"alg {algorithm} needs an AKP key with that alg",
        )
    try:
        verified = cosekey.verify(selected, algorithm, _sig_structure(protected_bytes, payload_value), signature_value)
    except cosekey.BackendUnavailable as exc:
        result.alg = algorithm
        result.signature_checked = False
        result.detail = f"signature not checked: {exc}"
        return result
    if not verified:
        return _failed(result, "envelope_signature_invalid", f"signature verification failed for alg {algorithm}")
    result.ok = True
    result.alg = algorithm
    result.public_key = selected.pub
    return result


_KID_RULES = {
    COSE_ALGORITHM_EDDSA: "protected kid (label 4) MUST be the raw 32-byte Ed25519 public key",
    COSE_ALGORITHM_MLDSA65: (
        "protected kid (label 4) MUST be the 32-byte SHA-256 COSE Key Thumbprint of the ML-DSA-65 key"
    ),
    COSE_ALGORITHM_MLDSA87: (
        "protected kid (label 4) MUST be the 32-byte SHA-256 or 48-byte SHA-384 COSE Key Thumbprint "
        "of the ML-DSA-87 key"
    ),
}


__all__ = [
    "AUTHORED",
    "INVALID",
    "UNCLAIMED",
    "CONTENT_TYPE",
    "UNCHECKED",
    "COSE_ALGORITHM_EDDSA",
    "COSE_ALGORITHM_MLDSA65",
    "COSE_ALGORITHM_MLDSA87",
    "Finding",
    "VerificationResult",
    "verify_producer_envelope",
    "verify_record_signature",
]


# -- a record's producer signature ---------------------------------------------

AUTHORED = "authored"
UNCLAIMED = "unclaimed"
INVALID = "invalid"
# The envelope is well formed and names key_id, but its signature could not be
# checked: this runtime has no ML-DSA backend, or no candidate key matches its
# kid. Neither authored nor forged.
UNCHECKED = "unchecked"


def _record_capsule_id(record: dict) -> str:
    """The Capsule ID ``record`` declares by its ``canonicalization_id``.

    ``jcs`` (format 4) commits every member but ``capsule_id`` and the
    local-only envelope fields. Any other value, including the withdrawn
    ``jcs-n`` and an absent or ``null`` slot, raises ``ValueError``. So does
    any ``digest_alg``: a declared one is never SHA-256, and this package does
    not implement the CNSA 2.0 profile, whose ID is a SHA-384 digest.
    """
    import hashlib

    from .canonical import LOCAL_ONLY_FIELDS, jcs

    algorithm = record.get("canonicalization_id")
    if algorithm != "jcs":
        raise ValueError(f"cannot compute capsule_id with canonicalization_id {algorithm!r}")
    if "digest_alg" in record:
        raise ValueError(f"digest_alg {record['digest_alg']!r} is not supported")
    canonical = {k: v for k, v in record.items() if k != "capsule_id" and k not in LOCAL_ONLY_FIELDS}
    return hashlib.sha256(jcs(canonical)).hexdigest()


def _key_id_binds(key_id: bytes, result: VerificationResult, keys: Sequence[cosekey.Key] | None) -> bool:
    """Whether ``key_id`` names the key of a verified or unchecked envelope.

    -8 names it by the raw key. -49 and -50 name it by a COSE Key Thumbprint
    under the hash ``key_id``'s length selects (SHA-384 for -50 only), which
    need not be the hash ``kid`` uses.
    """
    if result.alg == COSE_ALGORITHM_EDDSA:
        return result.public_key == key_id
    if not result.ok and result.signature_checked:
        return False
    algorithm = cosekey.thumbprint_hash(key_id)
    if algorithm is None or (algorithm == "sha384" and result.alg != COSE_ALGORITHM_MLDSA87):
        return False
    if result.public_key is not None:
        key = cosekey.Key(cosekey.KTY_AKP, result.alg, 0, result.public_key)
    else:  # unchecked: the candidate kid selected
        key = cosekey.select(result.kid, keys)
    return key is not None and cosekey.thumbprint(key, algorithm) == key_id


def _protected_alg(envelope: bytes) -> int | None:
    """The protected ``alg`` of an envelope that already passed the structural checks."""
    protected_bytes = strict_decode(envelope).value[0]
    alg = cbor2.loads(protected_bytes).get(1)
    return alg if type(alg) is int else None


def _key_id_could_bind(key_id: bytes, kid: bytes | None, alg: int | None) -> bool:
    """Whether ``key_id`` could name the key ``kid`` names, with no key to check.

    ``key_id`` must be a thumbprint length its alg allows (SHA-384 for -50
    only). Under the same hash as ``kid`` it names that key only if it equals
    ``kid``; under the other hash (ML-DSA-87 only) it cannot be told apart
    without the key.
    """
    algorithm = cosekey.thumbprint_hash(key_id)
    if kid is None or algorithm is None or (algorithm == "sha384" and alg != COSE_ALGORITHM_MLDSA87):
        return False
    return key_id == kid if len(key_id) == len(kid) else True


def verify_record_signature(record: object, keys: Sequence[cosekey.Key] | None = None) -> tuple[str, list[str]]:
    """Grade a record's producer signature: ``authored``, ``unclaimed``, ``invalid`` or ``unchecked``.

    ``record["signature"]`` is the hex producer envelope and ``record["key_id"]``
    the hex key identifier: the raw Ed25519 public key for EdDSA (-8), a COSE
    Key Thumbprint of the ML-DSA key for -49 and -50, under the hash ``key_id``'s
    own length selects, whichever ``kid`` uses (SHA-384 for -50 only), whose key
    the caller supplies in ``keys``. Neither present is
    ``unclaimed`` (an unsigned record, not a forgery); one without the other,
    or an envelope that does not verify over the Capsule ID recomputed from the
    record's own content (``jcs``) with ``key_id`` bound to its key, is
    ``invalid``; so is a signed record that declares a ``digest_alg``, which
    this package does not implement. A structurally valid envelope whose ML-DSA signature this
    runtime cannot check, and whose ``key_id`` matches, is ``unchecked``; so is
    one whose ``kid`` no candidate key matches (``envelope_key_unresolved``),
    when ``key_id`` could name that key: a check that could not run, never a
    pass. A candidate with the wrong ``kty`` or ``alg``
    (``envelope_key_mismatch``) is ``invalid``. The
    carried ``capsule_id`` is not read. Returns ``(verdict, messages)``;
    ``messages`` is empty unless ``invalid`` or ``unchecked``. Never raises.
    """
    if not isinstance(record, dict):
        return INVALID, ["not a mapping"]
    if too_deep(record):
        return INVALID, ["record is nested too deeply"]
    cid = record.get("capsule_id", "<none>")
    has_signature, has_key_id = "signature" in record, "key_id" in record
    if not has_signature and not has_key_id:
        return UNCLAIMED, []
    if has_signature != has_key_id:
        return INVALID, [f"capsule_id={cid}: only one of signature/key_id present -- malformed producer envelope"]
    try:
        for member in ("signature", "key_id"):
            # bytes.fromhex would also take whitespace; every port reads hex digits only.
            if not isinstance(record[member], str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2})+", record[member]):
                raise ValueError(f"{member} is not hex")
        result = verify_producer_envelope(_record_capsule_id(record), bytes.fromhex(record["signature"]), keys)
        key_id = bytes.fromhex(record["key_id"])
        code = result.findings[0].code if result.findings else ""
        if code == "envelope_key_unresolved":
            # No candidate key: the signature could not be checked, which AAC
            # -07 Key discovery reports apart from an invalid one. key_id must
            # still be one that could name the key kid names.
            if _key_id_could_bind(key_id, result.kid, _protected_alg(bytes.fromhex(record["signature"]))):
                return UNCHECKED, [
                    f"capsule_id={cid}: producer envelope key not resolved ({code}): {result.findings[0].detail}"
                ]
            bound = False
        else:
            bound = _key_id_binds(key_id, result, keys)
        ok = result.ok and bound
        unchecked = not result.ok and not result.signature_checked and bound
    except (KeyError, ValueError, TypeError, RecursionError) as exc:
        return INVALID, [f"capsule_id={cid}: producer envelope malformed: {type(exc).__name__}: {exc}"]
    if ok:
        return AUTHORED, []
    if unchecked:
        return UNCHECKED, [f"capsule_id={cid}: {result.detail}"]
    if code == "envelope_key_mismatch":
        return INVALID, [f"capsule_id={cid}: producer envelope key error ({code}): {result.findings[0].detail}"]
    # An ML-DSA envelope that got as far as key selection names its kid.
    kind = "ML-DSA" if result.kid is not None and result.alg != COSE_ALGORITHM_EDDSA else "Ed25519"
    return INVALID, [
        f"capsule_id={cid}: self-attested {kind} signature does not verify against key_id -- "
        "content, signature, or key_id was tampered or forged"
    ]
