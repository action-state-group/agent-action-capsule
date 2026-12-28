# SPDX-License-Identifier: BSD-3-Clause
"""OPTIONAL two-layer composition: SCITT/COSE substrate + Class-1 payload.

This module is imported only on the ``--transparent`` path and **requires the
optional ``scitt-cose`` package** (``pip install 'agent-action-capsule[transparent]'``).
Importing it without ``scitt-cose`` installed raises ``ImportError``, which the
CLI catches and turns into an actionable message — never a traceback.

Division of labour follows the spec: the **substrate** (COSE_Sign1 signature +
RFC 9162 receipt / inclusion proof) is verified *by reference* to SCITT/COSE —
we call ``scitt-cose`` and do NOT reimplement it (spec §3.2/§6). The **payload**
(the Agent Action Capsule) is this profile's Class-1 verification.

Attestation honesty (Registration and Receipts, MUST NOT): ``anchored`` is
reported ONLY when a Receipt proves this statement's own log entry and the
statement's payload is the raw Capsule ID of a Capsule that was given and
verified. Anything less is ``self_attested``; an unverifiable signature is
``signature-invalid``.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Hard dependency on the optional extra — import error propagates to the CLI.
from scitt_cose import (  # type: ignore
    CoseError,
    extract_receipts,
    parse_signed_statement,
    verify_receipt,
)

from . import VerificationResult, cosekey, verify
from ._ed25519_strict import strict_encoding
from .canonical import loads_capsule
from .media_types import CAPSULE_ID_MEDIA_TYPE
from .producer_envelope import AUTHORED, UNCHECKED, UNCLAIMED, verify_record_signature

#: RFC 9943 Section 6 makes the CWT ``iss`` and ``sub`` claims MUST on a
#: Receipt, and the ``kid`` header MUST when neither ``x5t`` nor ``x5chain`` is
#: in the protected header. scitt-cose surfaces them and leaves the MUST to the
#: profile, so this profile requires them.
#:
#: The ``ts.agentactioncapsule.org`` witness issued receipts carrying none of
#: the three until capsule-anchor#103, and published interop runs cite such
#: receipts. A receipt whose ``iat`` is before this cutoff and which lacks a
#: header is therefore reported in ``receipt_findings`` instead of failing.
#: ``iat`` is in the protected header the log key signs, so only that key's
#: holder can place a receipt before the cutoff; a receipt without an integer
#: ``iat`` gets no exception. Any log key's holder can backdate ``iat``, but
#: the caller already trusts that key for inclusion, and a backdated receipt
#: still reports the finding.
#:
#: The cutoff must not be earlier than the fixed witness's deploy, or
#: receipts the unfixed witness issued in between fail. It is 2026-11-26T21:30:21Z,
#: when the deploy record reported revision capsule-witness-00015-cbd
#: (capsule-anchor e117b23b) serving all traffic, an upper bound on the moment
#: the unfixed witness stopped issuing receipts (agent-action-capsule#712).
LEGACY_RECEIPT_IAT_CUTOFF = 1795728621

#: COSE header labels (RFC 9052 Section 3.1, RFC 9360 Section 2).
_HDR_KID = 4
_HDR_X5CHAIN = 33
_HDR_X5T = 34
#: The unprotected header that holds attached Receipts (RFC 9942).
_HDR_RECEIPTS = 394


class SubstrateInputError(Exception):
    """The Signed Statement / key material could not be read or decoded."""


@dataclass
class TransparentReport:
    signature_verified: bool | None = None
    receipt_present: bool = False
    receipt_verified: bool | None = None
    attestation_tier: str = "signature-invalid"
    content_type: str | None = None
    authenticated_capsule_id: str | None = None
    substrate_errors: list[str] = field(default_factory=list)
    receipt_findings: list[str] = field(default_factory=list)
    #: :func:`verify_record_signature`'s verdict on the Producer Envelope the
    #: given Capsule carries (``signature`` and ``key_id``), ``unclaimed`` when
    #: it carries none; None when no Capsule was compared.
    producer_signature: str | None = None
    #: Why a statement whose receipt verified is not ``anchored``.
    tier_reasons: list[str] = field(default_factory=list)
    payload: VerificationResult | None = None
    ok: bool = False


def _read(path: str) -> bytes:
    return Path(path).read_bytes()


def _eddsa_not_strict(cose: bytes, key_pem: bytes) -> bool:
    """True when ``cose`` is a COSE_Sign1 signed EdDSA (-8) or Ed25519 (-19) under the Ed25519
    ``key_pem`` and its signature fails strict Ed25519's conditions on A, R
    and S. ``scitt_cose`` verifies with ``cryptography``, which accepts a
    small-order key, and a small-order key verifies a forged signature over
    any message. Anything this cannot read is left to ``scitt_cose``."""
    import cbor2
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

    try:
        key = load_pem_public_key(key_pem)
        outer = cbor2.loads(cose)
        value = outer.value if isinstance(outer, cbor2.CBORTag) else outer
        protected = cbor2.loads(value[0]) if value[0] else {}
        signature = value[3]
    except Exception:  # noqa: BLE001 -- scitt_cose has already judged what it could read
        return False
    # scitt_cose 0.6.0 verifies an Ed25519 key under alg -8 (EdDSA) or -19
    # (Ed25519); 0.5.0 admitted only -8, so the dependency floor is 0.6.0.
    # Any other alg is left to scitt_cose, which refuses it.
    if not isinstance(key, Ed25519PublicKey) or not isinstance(protected, dict) or protected.get(1) not in (-8, -19):
        return False
    raw = key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return not (isinstance(signature, bytes) and strict_encoding(raw, signature))


def _names_x509_key(ext: dict) -> bool:
    """A well-formed ``x5t`` ([hash alg, non-empty bstr]) or ``x5chain`` (a
    non-empty bstr or non-empty array of them), RFC 9360 Section 2."""
    x5t = ext.get(_HDR_X5T)
    if (
        isinstance(x5t, (list, tuple)) and len(x5t) == 2
        and isinstance(x5t[0], (int, str)) and not isinstance(x5t[0], bool)
        and isinstance(x5t[1], bytes) and x5t[1]
    ):
        return True
    chain = ext.get(_HDR_X5CHAIN)
    if isinstance(chain, bytes):
        return bool(chain)
    return isinstance(chain, (list, tuple)) and bool(chain) and all(isinstance(c, bytes) and c for c in chain)


def _missing_receipt_headers(res) -> list[str]:
    """The RFC 9943 Section 6 Receipt headers a verified ``res`` lacks."""
    missing = []
    if not (isinstance(res.issuer, str) and res.issuer):
        missing.append("iss")
    if not (isinstance(res.subject, str) and res.subject):
        missing.append("sub")
    ext = res.protected_header_ext or {}
    kid = ext.get(_HDR_KID)
    if not (isinstance(kid, bytes) and kid) and not _names_x509_key(ext):
        missing.append("kid")
    return missing


def _log_entries(msg: bytes) -> list[tuple[str, ...]]:
    """For each Receipt attached to ``msg``, the entries the log can hold for
    the signed statement, as the service hashes them (:mod:`.anchor`): the
    SHA-256 of its Sig_structure, of its bytes with no Receipt, and of its
    bytes with the Receipts attached before this one, when it was registered
    again. One element when no Receipt is attached; empty tuples when ``msg``
    has no embedded payload."""
    import cbor2

    from .anchor import ENTRY_HASH_SCHEME_LEGACY, ENTRY_HASH_SCHEME_SIG_STRUCTURE, _expected_entry_hash

    outer = cbor2.loads(msg)  # its signature verified, so it is a COSE_Sign1
    sign1 = outer.value if isinstance(outer, cbor2.CBORTag) else outer
    protected, unprotected, payload, signature = sign1
    receipts = unprotected.get(_HDR_RECEIPTS) if isinstance(unprotected, Mapping) else None
    receipts = list(receipts) if isinstance(receipts, (list, tuple)) else []
    if not isinstance(payload, bytes):
        return [()] * max(1, len(receipts))

    def with_receipts(count: int) -> bytes:
        header = {
            k: receipts[:count] if k == _HDR_RECEIPTS else v
            for k, v in unprotected.items()
            if k != _HDR_RECEIPTS or count
        } if isinstance(unprotected, Mapping) else unprotected
        parts = [protected, header, payload, signature]
        return cbor2.dumps(cbor2.CBORTag(outer.tag, parts) if isinstance(outer, cbor2.CBORTag) else parts)

    bare = with_receipts(0)
    fixed = (
        _expected_entry_hash(bare, ENTRY_HASH_SCHEME_SIG_STRUCTURE),
        _expected_entry_hash(bare, ENTRY_HASH_SCHEME_LEGACY),
    )
    return [
        fixed if n == 0 else (*fixed, _expected_entry_hash(with_receipts(n), ENTRY_HASH_SCHEME_LEGACY))
        for n in range(max(1, len(receipts)))
    ]


def _any_receipt_verifies(
    receipts: list[bytes], entries: list[tuple[str, ...]], log_key: bytes, report: TransparentReport
) -> bool:
    """Whether a Receipt proves this statement. When one does, each that does
    not becomes one line of ``receipt_findings``; when none does, their reasons
    are errors."""
    failed: dict[int, list[str]] = {}
    for number, (receipt, own) in enumerate(zip(receipts, entries), start=1):
        errors: list[str] = []
        if not _receipt_verifies(receipt, own, log_key, report, errors):
            failed[number] = errors
    if len(failed) == len(receipts):
        for errors in failed.values():
            report.substrate_errors.extend(errors)
        return False
    for number, errors in failed.items():
        why = "; ".join(errors) or "it proves another log entry"
        report.receipt_findings.append(f"receipt {number} of {len(receipts)} does not verify: {why}")
    return True


def _receipt_verifies(
    receipt: bytes, entries: tuple[str, ...], log_key: bytes, report: TransparentReport, errors: list[str]
) -> bool:
    """Whether ``receipt`` proves one of this statement's ``entries`` under the
    log key; ``errors`` gets the reasons when it does not."""
    results = [verify_receipt(receipt, leaf_entry_hex=e, log_public_key_pem=log_key) for e in entries]
    res = next((r for r in results if r.ok), results[0] if results else None)
    if res is None:
        return False
    if not res.ok:
        errors.extend(res.errors)
        return False
    if _eddsa_not_strict(receipt, log_key):
        errors.append("receipt EdDSA signature is not strict Ed25519")
        return False
    missing = _missing_receipt_headers(res)
    if missing:
        text = "receipt lacks " + ", ".join(missing) + " (RFC 9943 Section 6)"
        iat = res.iat
        if not (isinstance(iat, int) and not isinstance(iat, bool) and iat < LEGACY_RECEIPT_IAT_CUTOFF):
            errors.append(text)
            return False
        report.receipt_findings.append(text + f"; accepted as issued before the cutoff (iat {iat})")
    return True


def _not_anchored(report: TransparentReport, reason: str) -> TransparentReport:
    """``report`` with ``tier_reasons`` as it is returned: ``reason`` when
    nothing else says why, and none at all without a verified receipt, which is
    then the reason itself."""
    if report.receipt_verified is not True:
        report.tier_reasons = []
    elif not report.tier_reasons:
        report.tier_reasons = [reason]
    return report


def _nonempty_text(value: object) -> bool:
    return isinstance(value, str) and value != ""


_UNREADABLE = object()


def _load_capsule(data: bytes, what: str, report: TransparentReport) -> Any:
    try:
        return loads_capsule(data)
    except ValueError as exc:  # JSONDecodeError, UnicodeDecodeError, NestingTooDeepError
        report.substrate_errors.append(f"{what} is not valid JSON: {exc}")
        return _UNREADABLE


def _is_registered_capsule(
    path: str, producer_keys: Sequence[cosekey.Key], report: TransparentReport
) -> bool:
    """Whether the Capsule at ``path`` passes Class 1 and recomputes to the
    Capsule ID the statement registers, and its Producer Envelope, when it
    carries one, is not invalid."""
    capsule = _load_capsule(_read(path), "--capsule", report)
    if capsule is _UNREADABLE:
        return False
    report.payload = verify(capsule)  # never raises
    if report.payload.capsule_id != report.authenticated_capsule_id:
        report.substrate_errors.append("the Capsule does not recompute to the Capsule ID of this statement")
        return False
    report.producer_signature, messages = verify_record_signature(capsule, producer_keys)
    if report.producer_signature in (AUTHORED, UNCLAIMED):
        return report.payload.ok
    if report.producer_signature == UNCHECKED:
        report.tier_reasons.append(
            "the Capsule's Producer Envelope could not be checked (an ML-DSA one needs --producer-key): "
            + "; ".join(messages)
        )
        return report.payload.ok
    report.substrate_errors.extend(messages)
    report.tier_reasons.append("the Capsule's Producer Envelope does not verify")
    return False


def verify_transparent(
    *,
    statement_path: str,
    issuer_key_path: str,
    log_key_path: str | None = None,
    leaf_entry_hex: str | None = None,
    capsule_path: str | None = None,
    producer_keys: Sequence[cosekey.Key] = (),
) -> TransparentReport:
    """Verify a SCITT Signed Statement: substrate layer (scitt-cose) then payload
    layer (Class-1). With ``log_key_path`` an attached Receipt must prove this
    statement's own log entry; ``leaf_entry_hex``, when given, must be that
    entry. ``capsule_path`` is the Capsule a Capsule-ID statement registers.
    ``attestation_tier`` is ``anchored`` only when the Receipt verified, the
    statement carries ``iss`` and ``sub``, and that Capsule was given, passes
    Class 1, recomputes to the payload and, when it carries a Producer Envelope,
    that verifies (an ML-DSA one under one of ``producer_keys``); ``tier_reasons`` says what was
    missing when the Receipt verified and the rest did not. Returns a
    structured report; raises only ``SubstrateInputError`` / ``OSError`` for
    unreadable inputs."""
    report = TransparentReport()

    msg = _read(statement_path)
    issuer_key = _read(issuer_key_path)

    # ---- substrate STEP 1: signature (scitt-cose) ---------------------------
    parsed = parse_signed_statement(msg, public_key_pem=issuer_key)  # never raises
    report.signature_verified = parsed.get("signature_verified")
    report.content_type = parsed.get("content_type")
    if report.signature_verified is True and _eddsa_not_strict(msg, issuer_key):
        report.signature_verified = False

    if report.signature_verified is not True:
        report.attestation_tier = "signature-invalid"
        report.substrate_errors.append("COSE_Sign1 signature did not verify under the issuer key")
        report.ok = False
        return report  # do not trust / verify an unauthenticated payload

    # ---- substrate STEP 1b: receipt / inclusion proof (optional) ------------
    # The entry a Receipt must prove is computed from this statement; a given
    # --leaf-entry-hex can only name one of them, never another entry.
    receipt_requested = bool(log_key_path)
    entries = _log_entries(msg)
    entry_ok = True
    if leaf_entry_hex is not None:
        leaf = leaf_entry_hex.strip().lower()
        entries = [tuple(e for e in own if e == leaf) for own in entries]
        entry_ok = any(entries)
        if not entry_ok:
            report.substrate_errors.append(
                f"--leaf-entry-hex {leaf_entry_hex} is not the log entry of this statement"
            )
    try:
        receipts = extract_receipts(msg)
    except CoseError as exc:
        receipts = []
        report.substrate_errors.append(f"could not read receipts: {exc}")
    report.receipt_present = bool(receipts)

    if receipts and receipt_requested:
        log_key = _read(log_key_path)  # type: ignore[arg-type]
        report.receipt_verified = _any_receipt_verifies(receipts, entries, log_key, report)
    elif receipts:
        report.receipt_verified = None
        report.substrate_errors.append("receipt present but not verified: pass --log-key to verify it")
    elif receipt_requested:
        # The caller asked to verify a receipt but the statement carries none:
        # explain why the combined verdict below will be ok=False (they expected
        # a Transparent Statement and got a bare Signed Statement).
        report.receipt_verified = False
        report.substrate_errors.append(
            "receipt verification requested (--log-key) but the Signed Statement carries no receipt"
        )

    # ---- payload STEP 2: what the AUTHENTICATED payload is -------------------
    report.attestation_tier = "self_attested"
    payload_bytes = parsed.get("payload")
    if not isinstance(payload_bytes, (bytes, bytearray)):
        report.substrate_errors.append("authenticated statement carried no payload")
        return report
    if report.content_type == CAPSULE_ID_MEDIA_TYPE:
        if len(payload_bytes) != 32:
            report.substrate_errors.append("authenticated Capsule-ID payload is not 32 bytes")
            return _not_anchored(report, "the payload is not a raw Capsule ID")
        report.authenticated_capsule_id = bytes(payload_bytes).hex()
        payload_ok = capsule_path is None or _is_registered_capsule(capsule_path, producer_keys, report)
        if capsule_path is None:
            report.tier_reasons.append("no Capsule was compared with this Capsule ID: pass --capsule")
    else:
        capsule = _load_capsule(bytes(payload_bytes), "authenticated payload", report)
        if capsule is _UNREADABLE:
            return _not_anchored(report, "the payload is not a raw Capsule ID")
        report.payload = verify(capsule)  # never raises
        payload_ok = report.payload.ok
        report.tier_reasons.append("the statement carries a Capsule, not the raw Capsule ID a registration carries")
        if capsule_path is not None:
            payload_ok = False
            report.substrate_errors.append("--capsule applies to a statement over a Capsule ID; this one carries a Capsule")
    absent = [name for name, key in (("iss", "issuer"), ("sub", "subject")) if not _nonempty_text(parsed.get(key))]
    if absent:
        report.tier_reasons.append("the statement lacks " + " and ".join(absent) + " (RFC 9943)")

    # Combined verdict: substrate authenticated AND payload ok. If a receipt
    # check was explicitly requested, it must also have verified.
    receipt_ok = not receipt_requested or report.receipt_verified is True
    report.ok = payload_ok and receipt_ok and entry_ok
    # The tier (Registration and Receipts): anchored ONLY when the receipt and
    # every check above passed. Without a verified receipt, that is the reason.
    if report.receipt_verified is True and report.ok and not report.tier_reasons:
        report.attestation_tier = "anchored"
        return report
    return _not_anchored(report, "the Capsule given with --capsule did not check out against this Capsule ID")
