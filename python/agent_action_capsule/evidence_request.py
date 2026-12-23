# SPDX-License-Identifier: Apache-2.0
"""The evidence request interaction of ``draft-mih-agent-evidence-request-00``.

A requester asks a responder for evidence about a **subject**, under a
**coverage** constraint. The interaction ends in exactly one of three
outcomes: an artifact, a signed refusal, or the requester's own record that
nothing arrived (a recorded absence). This module implements what both sides
must agree on, and the responder's decision logic:

* :func:`parse_request`: the request map in its JSON or CBOR binding, checked
  against -00 (the six subject forms and -03's ``checkpoint_range``, exactly one coverage member, the
  optional fields), raising :class:`RequestError` with the exact refusal
  reason when it is not well formed.
* :func:`request_digest`: SHA-256 over the request bytes as received.
* :func:`resolve`: exact-match resolution against an :class:`EvidenceStore`,
  giving the anchor to serve under or the most specific refusal reason.
* :func:`answer`: one request in, one :class:`Artifact` or signed
  :class:`Refusal` out.
* :func:`sign_refusal`, :func:`check_refusal`, :func:`verify_refusal_offline`:
  the signed refusal.
* :func:`sign_envelope`: the signed :class:`Envelope` an artifact travels in
  under the interop profile (:data:`PROFILE`). -00 fixes no members for the
  artifact response, so the envelope is the profile's
  (``spec/interop-profile-v3.md`` §6.2), not a reading of -00.
* :func:`parse_reply`, :meth:`Envelope.verify`, :meth:`Envelope.verify_for`:
  a requester reads a reply (an envelope or a refusal) in either binding and
  authenticates an envelope. :func:`check_cll_material`,
  :func:`verify_cll_inclusion` and :func:`verify_cll_consistency` check the
  profile's Checkpointed Local Log material (§6.2.1). Building artifacts or
  material from a log is not here: that belongs to the store.
* :func:`verify_record_payload_reply`: a requester checks a whole
  ``record_payload/1`` reply (§6.2.3).
* :func:`record_outcome`, :func:`compare_observations`,
  :func:`classify_refusal`, :func:`classify_absence` and
  :func:`commitment_well_formed`: the three-state discipline, caller
  invariance and retention commitments, as a requester or auditor applies them.
* :func:`recognize_unavailable_window` and :func:`display_absence`: -02 §4.7
  unavailable-window statements, which ones a reader recognizes and how it
  shows an absence one covers.

**Wire shapes.** -00 leaves several shapes open; this module follows the
readings the conformance vectors in ``vectors/evidence-request/`` document
(their README lists them as A1 to A14):

* A subject is a map with exactly one member, named by the form token:
  ``{"full_history": null}``, ``{"checkpoints": null}``, ``{"record":
  <digest>}``, ``{"range": [a, b]}`` (unsigned, ``a <= b``),
  ``{"checkpoint_range": [a, b]}`` (-03; checkpoint positions, likewise),
  ``{"correlation": "<id>"}``, ``{"exchange": <digest>}`` (A1, A6).
* A digest is SHA-256 as 64 lowercase hex characters, as text in both
  bindings (A2). Nothing is ever matched by prefix or with case folding.
* ``coverage`` is ``{"expected_pin": <digest>}`` or ``{"min_freshness":
  <size or time>}``: an unsigned integer is a log size, text an RFC 3339 UTC
  time (A3). Each member present is checked first, so a non-conforming value
  is ``request_malformed`` even beside the other member; only then is both,
  or neither (an absent ``coverage`` included), ``coverage_unsatisfiable``
  (A4). A ``coverage`` that is not a map is ``request_malformed``.
* ``deadline`` is an RFC 3339 UTC time; ``nonce`` and ``route`` are text
  (A5). ``derivation`` is a registered token (``name/N``) or the digest of a
  definition (A14). Members -00 does not define are ignored (§3).
* A refusal is ``{request_digest, reason, issued_at, key_id, sig}``: Ed25519
  over the RFC 8785 serialization of ``issued_at``, ``reason`` and
  ``request_digest``, with ``key_id`` the raw public key and ``sig`` in
  lowercase hex (A7).

**Bindings.** The JSON binding is UTF-8 JSON; a duplicate member name makes
it not well formed. The CBOR binding is accepted only in core deterministic
encoding (RFC 8949 §4.2.1, as -00 §10 requires of the stream binding's
frames), so the same request has one encoding and one digest: shortest
arguments, definite lengths, text map keys in bytewise order with no
repeats, and no tags, floats, byte strings, negative integers or integers
above 2^53 - 1, at any depth. In both bindings an integer a defined member
reads must be in 0 to 2^53 - 1.

**Caller invariance by construction.** :func:`answer` asks the store for the
artifact with the subject, the derivation and the resolved anchor only: the
store never sees the requester, the nonce, the route, the deadline or the
time. Two requesters asking for the same subject under the same anchor get
the same artifact (§5); only a refusal's ``request_digest`` differs.

**Checkpoint writes are pull-only by default.** A ``min_freshness`` request
that no held anchor satisfies makes :func:`answer` call
:meth:`EvidenceStore.force_checkpoint` (a write, the work §3.2 permits) only
when the request carries a ``deadline`` and the node opted in with
``allow_forced_checkpoint=True``.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Protocol

from . import _ed25519_strict
from ._ed25519_strict import verify_strict
from .canonical import MAX_NESTING_DEPTH, jcs, json_text_too_deep
from .interop_profile import _cbor
from .interop_profile import cll as _cll
from .interop_profile._common import (
    FAIL,
    MATERIAL_KINDS,
    NOT_CHECKED,
    PASS,
    PropertyReport,
    TrustPolicy,
    b64url_decode,
    is_profile_time,
    no_lone_surrogate,
)

__all__ = [
    "DRAFT",
    "SUBPROTOCOL",
    "DERIVATION_HISTORY_CARD",
    "DERIVATION_HISTORY_CARD_2",
    "SUBJECT_CHECKPOINT_RANGE",
    "SUBJECT_FORMS",
    "COVERAGE_MEMBERS",
    "REASON_NOT_AUTHORIZED",
    "REASON_NO_SUCH_SUBJECT",
    "REASON_COVERAGE_UNSATISFIABLE",
    "REASON_DERIVATION_UNSUPPORTED",
    "REASON_POLICY_DECLINED",
    "REASON_DEADLINE_UNMET",
    "REASON_REQUEST_MALFORMED",
    "REASON_RETENTION_EXPIRED",
    "REASON_CAPACITY_EXCEEDED",
    "REASON_REQUEST_UNAUTHENTICATED",
    "REFUSAL_REASONS",
    "OUTCOMES",
    "REQUEST_STATES",
    "SIGNED_MEMBERS",
    "refusal_signed_members",
    "RequestError",
    "Decline",
    "Subject",
    "Coverage",
    "Request",
    "Anchor",
    "Resolution",
    "EvidenceStore",
    "Signer",
    "Artifact",
    "PROFILE",
    "PROFILES",
    "DERIVATION_RECORD_PAYLOAD",
    "refuse_unsupported_profile",
    "verify_record_payload_reply",
    "Envelope",
    "sign_envelope",
    "VerificationError",
    "parse_reply",
    "check_cll_material",
    "verify_cll_inclusion",
    "verify_cll_consistency",
    "encode_cll_inclusion_proof",
    "encode_cll_consistency_proof",
    "Refusal",
    "RefusalCheck",
    "is_digest",
    "parse_utc",
    "parse_request",
    "request_digest",
    "resolve",
    "answer",
    "sign_refusal",
    "check_refusal",
    "check_refusal_cbor",
    "verify_refusal_offline",
    "record_outcome",
    "compare_observations",
    "classify_refusal",
    "classify_absence",
    "commitment_well_formed",
    "UNAVAILABLE_REASON_CLASSES",
    "UNAVAILABLE_SHOWN_AS",
    "UNAVAILABLE_SIGNED_MEMBERS",
    "RegistrationReceipt",
    "StatementReading",
    "StatementLabel",
    "AbsenceDisplay",
    "recognize_unavailable_window",
    "display_absence",
]

DRAFT = "draft-mih-agent-evidence-request-00"

#: The stream binding's subprotocol identifier (§10, §13).
SUBPROTOCOL = "evidence-request/1"

#: The interoperability profile whose artifact envelope :class:`Envelope`
#: implements (``spec/interop-profile-v3.md`` §6.2). It also signs a refusal's
#: ``policy_digest`` when present (§6.3, P-69). -00 says what an artifact
#: response carries but fixes no wire members (§4.1); the profile does.
PROFILE = "evidence-interop/3"

#: Every profile identifier whose envelope :class:`Envelope` reads. The
#: earlier ones, ``evidence-interop/0`` to ``/2``, are superseded.
PROFILES = frozenset({PROFILE})

#: The one derivation -00 registers (§8.1, §13).
DERIVATION_HISTORY_CARD = "history_card/1"
#: -03 §8.1.2; checked by :mod:`agent_action_capsule.history_card`.
DERIVATION_HISTORY_CARD_2 = "history_card/2"
#: -05 "The Record Payload"; checked by :func:`verify_record_payload_reply`.
DERIVATION_RECORD_PAYLOAD = _cll.RECORD_PAYLOAD

#: The six subject forms of -02's §3.1 table, in the draft's order. ``checkpoint_range``
#: (-03) is not among them, so a list built from this one for a profile that pins -02
#: (``evidence-interop/3``) names no token beyond that profile.
SUBJECT_FORMS = ("full_history", "checkpoints", "record", "range", "correlation", "exchange")
#: -03 §3.1 adds a seventh form: the checkpoints at positions a through b. It has its
#: own token so that a responder can list it without ``checkpoints``.
SUBJECT_CHECKPOINT_RANGE = "checkpoint_range"
_REQUEST_FORMS = SUBJECT_FORMS + (SUBJECT_CHECKPOINT_RANGE,)

#: The two coverage members (§3.2).
COVERAGE_MEMBERS = ("expected_pin", "min_freshness")

REASON_NOT_AUTHORIZED = "not_authorized"
REASON_NO_SUCH_SUBJECT = "no_such_subject"
REASON_COVERAGE_UNSATISFIABLE = "coverage_unsatisfiable"
REASON_DERIVATION_UNSUPPORTED = "derivation_unsupported"
REASON_POLICY_DECLINED = "policy_declined"
REASON_DEADLINE_UNMET = "deadline_unmet"
REASON_REQUEST_MALFORMED = "request_malformed"
REASON_RETENTION_EXPIRED = "retention_expired"
#: -02: a limit of the responder's own (load, size, a transient fault).
REASON_CAPACITY_EXCEEDED = "capacity_exceeded"
#: -02: a requester authentication a deployment profile defines does not verify.
REASON_REQUEST_UNAUTHENTICATED = "request_unauthenticated"

#: The registered refusal reasons (§4.2, §13): the eight of -00 and the two
#: -02 adds. Matching is exact: a different case, or a token such as
#: ``no_such_record``, is not registered.
REFUSAL_REASONS = frozenset(
    {
        REASON_NOT_AUTHORIZED,
        REASON_NO_SUCH_SUBJECT,
        REASON_COVERAGE_UNSATISFIABLE,
        REASON_DERIVATION_UNSUPPORTED,
        REASON_POLICY_DECLINED,
        REASON_DEADLINE_UNMET,
        REASON_REQUEST_MALFORMED,
        REASON_RETENTION_EXPIRED,
        REASON_CAPACITY_EXCEEDED,
        REASON_REQUEST_UNAUTHENTICATED,
    }
)

#: The three outcomes (§4) and the one request state that is not an outcome
#: (§4.3).
OUTCOMES = ("artifact", "refusal", "recorded_absence")
REQUEST_STATES = ("pending",)

#: The refusal members the signature covers (A7). Under
#: ``evidence-interop/3`` the signature also covers ``policy_digest`` when the
#: refusal carries it (:func:`refusal_signed_members`).
SIGNED_MEMBERS = ("issued_at", "reason", "request_digest")


def refusal_signed_members(profile: str | None = None) -> tuple[str, ...]:
    """The members a refusal's signature covers when its request asked for
    ``profile`` (``None`` for ER alone, read as A7): :data:`SIGNED_MEMBERS`,
    plus ``policy_digest`` under :data:`PROFILE` (profile §6.3). Each is signed
    when present. Under every other identifier a ``policy_digest`` the
    refusal carries is outside the signature and binds nothing."""
    return SIGNED_MEMBERS + (("policy_digest",) if profile == PROFILE else ())


_MAX_UINT = (1 << 53) - 1
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_UTC = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z\Z")
_DERIVATION_TOKEN = re.compile(r".+/[0-9]+\Z", re.DOTALL)


# --- values ----------------------------------------------------------------


def is_digest(value: Any) -> bool:
    """True for a digest as the vectors read -00: SHA-256 as 64 lowercase hex (A2)."""
    return isinstance(value, str) and _HEX64.match(value) is not None


def _is_uint(value: Any) -> bool:
    return type(value) is int and 0 <= value <= _MAX_UINT


def _is_hex_of_len(value: Any, nbytes: int) -> bool:
    return isinstance(value, str) and len(value) == 2 * nbytes and re.fullmatch(r"[0-9a-f]*", value) is not None


def _require_key_form(key_id: Any) -> None:
    if not _is_hex_of_len(key_id, 32):
        raise ValueError("the signer's key_id is not an Ed25519 public key (64 lowercase hex characters)")


def _require_signature_form(sig: Any) -> None:
    """The form only, not a verification: a caller may sign with a placeholder
    and sign again."""
    if not _is_hex_of_len(sig, 64):
        raise ValueError("the signer did not return an Ed25519 signature (128 lowercase hex characters)")


def parse_utc(value: Any) -> tuple[int, int] | None:
    """Parse ``YYYY-MM-DDTHH:MM:SS[.fraction]Z`` (upper-case ``T`` and ``Z``, UTC
    only, at most nine fraction digits) to ``(epoch_seconds, nanoseconds)``,
    which order as instants. Anything else, including an impossible date, is
    ``None``."""
    if not isinstance(value, str):
        return None
    m = _UTC.match(value)
    if m is None:
        return None
    year, month, day, hour, minute, second = (int(g) for g in m.groups()[:6])
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days_in_month = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
    if not (1 <= month <= 12 and 1 <= day <= days_in_month[month - 1] and hour <= 23 and minute <= 59
            and second <= 59):
        return None
    # Days since 1970-01-01 in the proleptic Gregorian calendar (Hinnant's
    # days_from_civil), so years 0000 to 9999 all order correctly.
    y = year - 1 if month <= 2 else year
    era, yoe = divmod(y, 400)
    doy = (153 * (month - 3 if month > 2 else month + 9) + 2) // 5 + day - 1
    days = era * 146_097 + yoe * 365 + yoe // 4 - yoe // 100 + doy - 719_468
    seconds = days * 86_400 + hour * 3_600 + minute * 60 + second
    return seconds, int((m.group(7) or "").ljust(9, "0"))


class _OutsideModel:
    """A received JSON number no defined member accepts (negative, or too
    large to be read exactly). Kept, so an unknown member holding one is
    still ignored."""


_OUTSIDE = _OutsideModel()


class _DuplicateMember(ValueError):
    pass


def _json_object(pairs: list) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise _DuplicateMember(key)
        out[key] = value
    return out


def _json_int(text: str) -> Any:
    # Checking the text first keeps a huge literal from reaching int().
    if text.startswith("-") or len(text) > 16:
        _json_float(text)  # still a number a double can hold, or malformed
        return _OUTSIDE
    return int(text)


def _json_float(text: str) -> Any:
    # A number beyond the range of a double (1e999) is not one JSON readers
    # agree on: malformed, as in the reference implementations.
    if math.isinf(float(text)):
        raise ValueError(f"number {text[:20]} is out of range")
    return _OUTSIDE


def _reject_constant(text: str) -> Any:
    raise ValueError(f"{text} is not JSON")


def _decode_json(data: bytes) -> Any:
    try:
        text = data.decode("utf-8")
        if json_text_too_deep(text):
            raise ValueError(f"nested more than {MAX_NESTING_DEPTH} levels deep")
        return json.loads(
            text,
            object_pairs_hook=_json_object,
            parse_int=_json_int,
            parse_float=_json_float,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise RequestError(REASON_REQUEST_MALFORMED, f"not well-formed JSON: {exc}") from exc


def _cbor_in_model(value: Any, request: bool) -> bool:
    if value is None or isinstance(value, (bool, str)):
        return True
    if type(value) is int:
        return 0 <= value <= _MAX_UINT or not request
    if isinstance(value, list):
        return all(_cbor_in_model(v, request) for v in value)
    if isinstance(value, dict):
        return all(isinstance(k, str) and _cbor_in_model(v, request) for k, v in value.items())
    return False  # a tag, a byte string or a float


def _decode_cbor(data: bytes, *, request: bool) -> Any:
    """Decode one CBOR item with text map keys and no duplicates. A request
    (``request=True``) must also be in core deterministic encoding with every
    integer in 0 to 2^53 - 1; a refusal frame need not be, since its signature
    covers the RFC 8785 body, not the frame."""
    try:
        decoded = _cbor.decode(data)
    except _cbor.CborError as exc:
        raise RequestError(REASON_REQUEST_MALFORMED, f"not well-formed CBOR: {exc}") from exc
    if decoded.duplicate_keys:
        raise RequestError(REASON_REQUEST_MALFORMED, "a duplicate map key")
    if decoded.irregular or not _cbor_in_model(decoded.value, request):
        raise RequestError(REASON_REQUEST_MALFORMED, "a value outside the request data model")
    if request and not decoded.deterministic:
        raise RequestError(REASON_REQUEST_MALFORMED, "not in core deterministic encoding")
    return decoded.value


# --- the request -------------------------------------------------------------


class RequestError(ValueError):
    """A request is not well formed. ``reason`` is the refusal reason to answer
    with: ``request_malformed``, or ``coverage_unsatisfiable`` for a coverage
    carrying both members or neither (§3.2)."""

    def __init__(self, reason: str, message: str):
        super().__init__(f"{reason}: {message}")
        self.reason = reason


def _malformed(message: str) -> RequestError:
    return RequestError(REASON_REQUEST_MALFORMED, message)


@dataclass(frozen=True)
class Subject:
    """What a request asks about (§3.1). ``content`` is ``None`` for
    ``full_history`` and ``checkpoints``, a digest for ``record`` and
    ``exchange``, ``(a, b)`` for ``range`` and for ``checkpoint_range``
    (-03 §3.1, checkpoint positions), the identifier for
    ``correlation``."""

    form: str
    content: None | str | tuple[int, int] = None

    def to_wire(self) -> dict:
        content = list(self.content) if isinstance(self.content, tuple) else self.content
        return {self.form: content}


@dataclass(frozen=True)
class Coverage:
    """The coverage constraint (§3.2): exactly one member is set.
    ``min_freshness`` is a log size (``int``) or an RFC 3339 UTC time (``str``)."""

    expected_pin: str | None = None
    min_freshness: None | int | str = None


@dataclass(frozen=True)
class Request:
    """A well-formed request (§3)."""

    subject: Subject
    coverage: Coverage
    derivation: str | None = None
    deadline: str | None = None
    nonce: str | None = None
    route: str | None = None


def _parse_subject(value: Any) -> Subject:
    if not isinstance(value, dict):
        raise _malformed("subject is not a map")
    if len(value) != 1:
        raise _malformed("subject must have exactly one member")
    ((form, content),) = value.items()
    if form not in _REQUEST_FORMS:
        raise _malformed("subject form is not one of the defined forms")
    if form == SUBJECT_CHECKPOINT_RANGE:
        # -03 §3.1: a range of checkpoint positions, as for range.
        if not (isinstance(content, list) and len(content) == 2 and all(_is_uint(v) for v in content)):
            raise _malformed("a checkpoint_range is not two unsigned integers")
        if content[0] > content[1]:
            raise _malformed("checkpoint_range start is after its end")
        return Subject(form, (content[0], content[1]))
    if form in ("full_history", "checkpoints"):
        if content is not None:
            raise _malformed("this subject form carries no content")
        return Subject(form)
    if form in ("record", "exchange"):
        if not is_digest(content):
            raise _malformed("subject digest is not 64 lowercase hex")
        return Subject(form, content)
    if form == "correlation":
        if not isinstance(content, str) or not content:
            raise _malformed("correlation is not non-empty text")
        return Subject(form, content)
    if not (isinstance(content, list) and len(content) == 2 and all(_is_uint(v) for v in content)):
        raise _malformed("range is not two unsigned integers")
    a, b = content
    if a > b:
        raise _malformed("range start is after its end")
    return Subject(form, (a, b))


def _parse_derivation(value: Any) -> str:
    if not isinstance(value, str):
        raise _malformed("derivation is not text")
    if is_digest(value) or _DERIVATION_TOKEN.match(value):
        return value
    raise _malformed("derivation is neither a registered token nor a digest")


def _parse_coverage(value: Any) -> Coverage:
    if not isinstance(value, dict):
        raise _malformed("coverage is not a map")
    pin, freshness = value.get("expected_pin"), value.get("min_freshness")
    # Each member present is checked before the exactly-one rule (A4 ruling).
    if "expected_pin" in value and not is_digest(pin):
        raise _malformed("expected_pin is not a digest")
    if "min_freshness" in value and not (_is_uint(freshness) or parse_utc(freshness) is not None):
        raise _malformed("min_freshness is neither a size nor an RFC 3339 UTC time")
    if ("expected_pin" in value) == ("min_freshness" in value):
        raise RequestError(
            REASON_COVERAGE_UNSATISFIABLE, "coverage must carry exactly one of expected_pin, min_freshness"
        )
    return Coverage(expected_pin=pin, min_freshness=freshness)


def _optional_text(data: dict, key: str) -> str | None:
    value = data.get(key)
    if key in data and not isinstance(value, str):
        raise _malformed(f"{key} is not text")
    return value


def _decode_request(request_bytes: bytes, binding: str) -> dict:
    """The request map, its members not yet checked."""
    if binding == "json":
        data = _decode_json(request_bytes)
    elif binding == "cbor":
        data = _decode_cbor(request_bytes, request=True)
    else:
        raise ValueError(f"binding must be 'json' or 'cbor', not {binding!r}")
    if not isinstance(data, dict):
        raise _malformed("the request is not a map")
    return data


def parse_request(request_bytes: bytes, *, binding: str = "json") -> Request:
    """Parse and check a request from its bytes as received.

    ``binding`` is ``"json"`` or ``"cbor"`` (core deterministic encoding only).
    Raises :class:`RequestError` carrying the refusal reason when the request
    is not well formed.
    """
    data = _decode_request(request_bytes, binding)
    if "subject" not in data:
        raise _malformed("subject is missing")
    subject = _parse_subject(data["subject"])
    derivation = _parse_derivation(data["derivation"]) if "derivation" in data else None
    deadline = _optional_text(data, "deadline")
    if deadline is not None and parse_utc(deadline) is None:
        raise _malformed("deadline is not an RFC 3339 UTC time")
    nonce = _optional_text(data, "nonce")
    route = _optional_text(data, "route")
    # An absent coverage carries neither member (A4); a present one that is
    # not a map, null included, is malformed.
    coverage = _parse_coverage(data.get("coverage", {}))
    return Request(subject, coverage, derivation, deadline, nonce, route)


def request_digest(request_bytes: bytes) -> str:
    """The request digest (§4.2 item 1): SHA-256 of the request bytes **as
    received**, never of a re-serialized form, as lowercase hex."""
    return hashlib.sha256(request_bytes).hexdigest()


# --- resolution --------------------------------------------------------------


@dataclass(frozen=True)
class Anchor:
    """A coverage anchor the responder holds: a commitment (for example a
    checkpoint) over its log of ``size`` records, issued at ``issued_at``
    (RFC 3339 UTC), identified by ``digest``."""

    digest: str
    size: int
    issued_at: str


@dataclass(frozen=True)
class Resolution:
    """The resolution of a well-formed request: refuse with ``reason``, or
    serve under ``anchor`` (one the responder holds) or ``exchange_half`` (the
    requester's own exchange half, pinned by its digest, §3.2)."""

    reason: str | None = None
    anchor: Anchor | None = None
    exchange_half: str | None = None

    @property
    def anchor_digest(self) -> str | None:
        """The digest of the anchor served under, as the response identifies it."""
        return self.anchor.digest if self.anchor is not None else self.exchange_half


class Decline(Exception):
    """Raised by :meth:`EvidenceStore.artifact` to refuse instead of serving,
    for example ``capacity_exceeded`` for a subject larger than the node serves
    (-02 §11: a size limit is the responder's own, not policy).
    ``reason`` must be a registered token; :func:`answer` signs the refusal."""

    def __init__(self, reason: str, message: str = ""):
        if reason not in REFUSAL_REASONS:
            raise ValueError(f"{reason!r} is not a registered refusal reason")
        super().__init__(f"{reason}: {message}" if message else reason)
        self.reason = reason


class Signer(Protocol):
    """The node key that signs refusals."""

    key_id: str

    def sign(self, body: bytes) -> tuple[str, str]:
        """Return ``(sig_hex, key_id)`` for ``body``: an Ed25519 signature and the
        raw public key, both lowercase hex. :func:`sign_refusal` and
        :func:`sign_envelope` raise :class:`ValueError` for any other form."""
        ...


class EvidenceStore(Protocol):
    """What :func:`resolve` and :func:`answer` read. Every lookup is exact: a
    store never matches by prefix, case folding or any other approximation."""

    def holds_record(self, digest: str) -> bool:
        """True when a record with exactly this digest is held."""
        ...

    def holds_correlation(self, correlation_id: str) -> bool:
        """True when any held record carries exactly this correlation identifier."""
        ...

    def cites_exchange(self, half_digest: str) -> bool:
        """True when any held record cites exactly this exchange half."""
        ...

    def positional_ordering(self) -> bool:
        """True when the coverage mechanism defines record positions (``range``)."""
        ...

    def anchors(self) -> Sequence[Anchor]:
        """The coverage anchors held. For a ``checkpoint_range`` subject (-03 §8.1.3) they
        are the stream's checkpoints in the order issued, so an anchor's index is its
        checkpoint position."""
        ...

    def derivation_forms(self, derivation: str) -> Collection[str] | None:
        """For a supported derivation (a token or a definition digest), the
        subject forms it is supported for; ``None`` when it is not supported."""
        ...

    def artifact(self, subject: Subject, derivation: str | None, resolution: Resolution) -> Any:
        """The artifact for ``subject`` (and ``derivation``) under the resolved
        anchor, with its verification material: opaque to this module, and a
        function of these arguments and the store's contents only (§5). Raises
        :class:`Decline` to refuse instead."""
        ...

    def force_checkpoint(self, signer: Signer) -> None:
        """Issue a fresh commitment now. Called only when the request carries a
        deadline and the node passed ``allow_forced_checkpoint=True``."""
        ...


def _freshest(anchors: Iterable[Anchor], floor: int | str) -> Anchor | None:
    """Among the anchors meeting ``floor``, the one covering the largest log,
    then the latest issued (the last such on a tie), so the choice depends
    only on the anchors held, never on the caller."""
    best, best_key = None, None
    floor_time = parse_utc(floor) if isinstance(floor, str) else None
    for anchor in anchors:
        issued = parse_utc(anchor.issued_at)
        meets = anchor.size >= floor if floor_time is None else issued is not None and issued >= floor_time
        if not meets:
            continue
        key = (anchor.size, issued or (-(1 << 63), 0))
        if best_key is None or key >= best_key:
            best, best_key = anchor, key
    return best


def resolve(request: Request, store: EvidenceStore, *, uniform_policy_declined: bool = False) -> Resolution:
    """Resolve a well-formed ``request`` against ``store`` exactly (§3.1-§3.3, §4.2).

    The checks run in this order, each giving the most specific reason it can:

    1. the derivation: not supported at all is ``derivation_unsupported``;
       supported but not for this subject form is ``no_such_subject``;
    2. the subject: not held is ``no_such_subject``; a ``range`` under a
       mechanism with no positional ordering is ``coverage_unsatisfiable``;
    3. the coverage: an ``expected_pin`` must be a held anchor, or for an
       ``exchange`` subject the requester's own half; a ``min_freshness`` needs
       an anchor at least that large, or issued no earlier than that time; a
       ``range`` must end inside the anchor. Otherwise
       ``coverage_unsatisfiable``: never an artifact under weaker coverage.

    ``uniform_policy_declined`` is the responder posture of §4.2 and §12:
    answer ``policy_declined`` wherever ``no_such_subject`` would disclose
    whether a subject is held.
    """
    subject = request.subject
    not_held = Resolution(REASON_POLICY_DECLINED if uniform_policy_declined else REASON_NO_SUCH_SUBJECT)

    if request.derivation is not None:
        forms = store.derivation_forms(request.derivation)
        if forms is None:
            return Resolution(REASON_DERIVATION_UNSUPPORTED)
        if subject.form not in forms:
            return not_held
        # -03 §8.1: a history card never answers checkpoint_range.
        if request.derivation in (DERIVATION_HISTORY_CARD, DERIVATION_HISTORY_CARD_2) and \
                subject.form == SUBJECT_CHECKPOINT_RANGE:
            return not_held

    if subject.form == "record":
        held = store.holds_record(subject.content)
    elif subject.form == "correlation":
        held = store.holds_correlation(subject.content)
    elif subject.form == "exchange":
        held = store.cites_exchange(subject.content)
    elif subject.form == "range":
        if not store.positional_ordering():
            return Resolution(REASON_COVERAGE_UNSATISFIABLE)
        held = True
    else:  # full_history, checkpoints, checkpoint_range
        held = True
    if not held:
        return not_held

    pin = request.coverage.expected_pin
    if pin is not None:
        if subject.form == "exchange" and subject.content == pin:
            return Resolution(exchange_half=pin)
        anchor = next((a for a in store.anchors() if a.digest == pin), None)
    else:
        anchor = _freshest(store.anchors(), request.coverage.min_freshness)
    if anchor is None:
        return Resolution(REASON_COVERAGE_UNSATISFIABLE)
    if subject.form == "range" and subject.content[1] >= anchor.size:
        return Resolution(REASON_COVERAGE_UNSATISFIABLE)
    if subject.form == SUBJECT_CHECKPOINT_RANGE:
        # -03 §8.1.3: b must not be past the anchor's checkpoint position.
        position = [a.digest for a in store.anchors()].index(anchor.digest)
        if subject.content[1] > position:
            return Resolution(REASON_COVERAGE_UNSATISFIABLE)
    return Resolution(anchor=anchor)


# --- the answer ----------------------------------------------------------------


@dataclass(frozen=True)
class Artifact:
    """The granting outcome (§4.1): ``body`` is what the store built for
    ``subject`` under the resolved anchor ``anchor`` (its digest)."""

    subject: Subject
    anchor: str
    body: Any
    derivation: str | None = None


def _json_model(value: Any) -> Any:
    """The JSON binding of the profile's data model: byte strings as unpadded
    base64url (profile §4)."""
    if isinstance(value, (bytes, bytearray)):
        return base64.urlsafe_b64encode(bytes(value)).rstrip(b"=").decode("ascii")
    if isinstance(value, (list, tuple)):
        return [_json_model(item) for item in value]
    if isinstance(value, dict):
        return {key: _json_model(item) for key, item in value.items()}
    return value


@dataclass(frozen=True)
class Envelope:
    """The artifact response in the interop profile's form
    (``spec/interop-profile-v3.md`` §6.2, profile :data:`PROFILE`): the
    artifact octets and each item of verification material travel beside the
    signed members, which carry their digests. ``sig`` is Ed25519 by
    ``responder`` over the JCS of the signed members (:meth:`signing_body`).
    Build one with :func:`sign_envelope`."""

    request_digest: str
    subject: Subject
    anchor_digest: str
    artifact: bytes
    responder: str
    issued_at: str
    derivation: str | None = None
    #: Under ``min_freshness``: the size or time the anchor attains, in the
    #: type the request used.
    freshness: int | str | None = None
    #: ``(kind, octets)`` per item of verification material, in order.
    verification: tuple[tuple[str, bytes], ...] = ()
    profile: str = PROFILE
    sig: str = ""
    #: The signed ``artifact_digest`` and ``verification`` digests as a reply
    #: carried them (:func:`parse_reply`). ``None`` for an envelope built here:
    #: then they are the digests of ``artifact`` and of each item.
    #: :meth:`verify` checks that the octets hash to them.
    artifact_digest: str | None = None
    verification_digests: tuple[str, ...] | None = None

    def signed_members(self) -> dict:
        """The members the signature covers (§6.2), as a JSON-model map."""
        anchor: dict[str, Any] = {"digest": self.anchor_digest}
        if self.freshness is not None:
            anchor["freshness"] = self.freshness
        artifact_digest = self.artifact_digest
        if artifact_digest is None:
            artifact_digest = hashlib.sha256(self.artifact).hexdigest()
        digests = self.verification_digests
        if digests is None:
            digests = tuple(hashlib.sha256(octets).hexdigest() for _, octets in self.verification)
        out: dict[str, Any] = {
            "profile": self.profile,
            "request_digest": self.request_digest,
            "subject": self.subject.to_wire(),
            "anchor": anchor,
            "artifact_digest": artifact_digest,
            "responder": self.responder,
            "issued_at": self.issued_at,
        }
        if self.derivation is not None:
            out["derivation"] = self.derivation
        if self.verification:
            out["verification"] = [
                {"kind": kind, "digest": digest} for (kind, _), digest in zip(self.verification, digests)
            ]
        return out

    def signing_body(self) -> bytes:
        """The bytes the signature covers: RFC 8785 of :meth:`signed_members`,
        whatever the frame's encoding (profile §5.1)."""
        return jcs(self.signed_members())

    def to_value(self) -> dict:
        """The whole envelope in the profile's data model (byte strings as
        ``bytes``)."""
        out = dict(self.signed_members(), sig=self.sig, artifact=bytes(self.artifact))
        if self.verification:
            out["verification_content"] = [bytes(octets) for _, octets in self.verification]
        return out

    def encode(self, binding: str = "json") -> bytes:
        """The reply octets in ``binding``: JCS JSON with byte strings as
        unpadded base64url, or core deterministic CBOR with byte strings."""
        if binding == "json":
            return jcs(_json_model(self.to_value()))
        if binding == "cbor":
            return _cbor.encode(self.to_value())
        raise ValueError(f"binding must be 'json' or 'cbor', not {binding!r}")

    def verify(self) -> None:
        """Check the envelope offline: ``sig`` is a strict Ed25519 signature
        by ``responder`` over :meth:`signing_body`, ``artifact`` hashes to the
        signed ``artifact_digest``, and each verification item hashes to the
        digest at its position. Raises :class:`VerificationError` naming the
        first check that fails.

        This does not decide whether ``responder`` is a key you trust, nor
        whether the envelope answers your request: :meth:`verify_for` does."""
        if self.verification_digests is not None and len(self.verification_digests) != len(self.verification):
            raise VerificationError(
                f"{len(self.verification_digests)} verification entries but {len(self.verification)} items")
        if not _is_hex_of_len(self.sig, 64):
            raise VerificationError("envelope signature is not 128 lowercase hex characters")
        if not _is_hex_of_len(self.responder, 32):
            raise VerificationError("responder is not an Ed25519 public key")
        try:
            body = self.signing_body()
        except (TypeError, ValueError, RecursionError) as exc:
            raise VerificationError(f"the signed members have no RFC 8785 form: {exc}") from None
        if not _ed25519_verifies(self.responder, self.sig, body):
            raise VerificationError("signature does not verify")
        members = self.signed_members()
        if hashlib.sha256(self.artifact).hexdigest() != members["artifact_digest"]:
            raise VerificationError("artifact does not hash to its signed digest")
        for i, ((_, octets), entry) in enumerate(zip(self.verification, members.get("verification", ()))):
            if hashlib.sha256(octets).hexdigest() != entry["digest"]:
                raise VerificationError(f"verification item {i} does not hash to its signed digest")

    def verify_for(self, request_bytes: bytes, responder: str, *, profile: str = PROFILE) -> None:
        """:meth:`verify`, and that the envelope names ``profile``, the
        identifier your request asked for (profile §3.3 step 5), is signed by ``responder`` (the key
        you pinned for the responder, as lowercase hex) and answers the
        request whose octets you sent were ``request_bytes`` (§6.2
        ``request_digest``). Raises :class:`VerificationError`, and
        :class:`ValueError` for a ``profile`` not in :data:`PROFILES`."""
        if profile not in PROFILES:
            raise ValueError(f"profile must be one of {sorted(PROFILES)}")
        if self.profile != profile:
            raise VerificationError(f"profile is {self.profile!r}, not the {profile!r} requested")
        if self.responder != responder:
            raise VerificationError("the envelope is signed by another key than the responder's")
        if self.request_digest != request_digest(request_bytes):
            raise VerificationError("request_digest is not the digest of the request sent")
        self.verify()


def sign_envelope(
    request_bytes: bytes,
    subject: Subject,
    anchor_digest: str,
    artifact: bytes,
    *,
    signer: Signer,
    issued_at: str,
    derivation: str | None = None,
    freshness: int | str | None = None,
    verification: Iterable[tuple[str, bytes]] = (),
    profile: str = PROFILE,
) -> Envelope:
    """Build and sign the profile envelope (§6.2) for an artifact served under
    ``anchor_digest`` in answer to the request whose octets as received are
    ``request_bytes``. ``artifact`` is the canonical artifact's octets, the
    same for every requester (ER §5). Raises :class:`ValueError`, before
    anything is signed, for an envelope the profile does not allow: a subject
    or derivation a request could not carry, an ``anchor_digest`` that is not
    a digest, an empty ``artifact`` under any derivation but
    ``record_payload/1`` (§6.2), an ``issued_at`` not in the §5.2
    time form, a ``freshness`` that is neither a size nor a §5.2 time, a
    ``profile`` not in :data:`PROFILES`, or a signer whose ``key_id`` is not in
    the Ed25519 form. Raises it after signing when the signature is not: the
    profile's verifiers read Ed25519 only. Sign under the identifier the
    request asked for (profile §3.3)."""
    if profile not in PROFILES:
        raise ValueError(f"profile must be one of {sorted(PROFILES)}")
    try:
        _parse_subject(subject.to_wire())
        if derivation is not None:
            _parse_derivation(derivation)
    except RequestError as err:
        raise ValueError(f"not an envelope a request could ask for: {err}") from None
    if not is_digest(anchor_digest):
        raise ValueError("anchor_digest must be 64 lowercase hex")
    if not artifact and derivation != DERIVATION_RECORD_PAYLOAD:
        raise ValueError("artifact must not be empty (profile §6.2)")
    if not is_profile_time(issued_at):
        raise ValueError("issued_at must be YYYY-MM-DDTHH:MM:SSZ (profile §5.2)")
    if freshness is not None and not (_is_uint(freshness) or is_profile_time(freshness)):
        raise ValueError("freshness must be a size (0 to 2^53 - 1) or a YYYY-MM-DDTHH:MM:SSZ time")
    responder = signer.key_id
    _require_key_form(responder)
    stub = Envelope(
        request_digest=request_digest(request_bytes),
        subject=subject,
        anchor_digest=anchor_digest,
        artifact=bytes(artifact),
        responder=responder,
        issued_at=issued_at,
        derivation=derivation,
        freshness=freshness,
        verification=tuple((kind, bytes(octets)) for kind, octets in verification),
        profile=profile,
    )
    sig, key_id = signer.sign(stub.signing_body())
    if key_id != stub.responder:
        raise ValueError("the signer signed under a key other than its key_id")
    _require_signature_form(sig)
    return replace(stub, sig=sig)


# --- reading a reply ---------------------------------------------------------------


class VerificationError(ValueError):
    """A reply that cannot be read as exactly one envelope or refusal, an
    envelope that does not verify, or verification material that does not
    prove what it claims. The message names the first failing check."""


def _reply_value(value: Any) -> Any:
    """A decoded CBOR reply in the profile's data model, byte strings
    included. A tag, or a negative or too large integer, becomes
    :data:`_OUTSIDE`, so an unknown member holding one is still ignored; a
    map with a key that is not text becomes one too. A float or an
    indefinite length never gets here: the profile's decoder flags or
    refuses them as outside the §5.2 data model, and the frame is refused."""
    if value is None or isinstance(value, (bool, str, bytes)):
        return value
    if type(value) is int:
        return value if 0 <= value <= _MAX_UINT else _OUTSIDE
    if isinstance(value, list):
        return [_reply_value(item) for item in value]
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            return _OUTSIDE
        return {key: _reply_value(item) for key, item in value.items()}
    return _OUTSIDE


def _decode_reply(octets: bytes, binding: str) -> dict:
    if binding == "json":
        try:
            value = _decode_json(octets)
        except RequestError as exc:
            if isinstance(exc.__cause__, _DuplicateMember):
                raise VerificationError(f"reply: a duplicate member {exc.__cause__}") from None
            raise VerificationError(f"reply: not well-formed JSON: {exc.__cause__}") from None
        if not no_lone_surrogate(value):
            raise VerificationError("reply: a text holds an unpaired surrogate")
    elif binding == "cbor":
        # The signature covers RFC 8785 of the signed members whatever the
        # frame (profile §5.1), so a frame need not be deterministic CBOR. It
        # must stay in the §5.2 data model, as the profile's reference
        # verifier reads it: a float or an indefinite length anywhere refuses it.
        try:
            decoded = _cbor.decode(octets)
        except _cbor.CborError as exc:
            raise VerificationError(f"reply: not well-formed CBOR: {exc}") from None
        if decoded.duplicate_keys or decoded.irregular:
            raise VerificationError("reply: a duplicate map key or an irregular encoding")
        value = _reply_value(decoded.value)
    else:
        raise ValueError(f"binding must be 'json' or 'cbor', not {binding!r}")
    if not isinstance(value, dict):
        raise VerificationError("reply is not a map")
    return value


def _text_members(fields: Mapping[str, Any], required: Sequence[str], optional: Sequence[str] = ()) -> dict:
    out = {}
    for name in (*required, *optional):
        if name not in fields:
            if name in required:
                raise VerificationError(f"{name} is missing")
            continue
        if not isinstance(fields[name], str):
            raise VerificationError(f"{name} is not a text string")
        out[name] = fields[name]
    return out


def _opaque_bytes(value: Any, binding: str) -> bytes | None:
    """Opaque bytes as the binding carries them (profile §4): a byte string
    in CBOR; in JSON, unpadded base64url in its one canonical spelling."""
    if binding == "cbor":
        return value if isinstance(value, bytes) else None
    octets = b64url_decode(value)
    if octets is None or _json_model(octets) != value:
        return None
    return octets


def _read_envelope(fields: Mapping[str, Any], binding: str) -> Envelope:
    text = _text_members(
        fields, ("profile", "request_digest", "artifact_digest", "responder", "issued_at", "sig"), ("derivation",)
    )
    if text.get("derivation") == "":
        raise VerificationError("derivation is present and empty")
    try:
        subject = _parse_subject(fields.get("subject"))
    except RequestError:
        raise VerificationError("envelope subject is not one form with conforming content") from None
    anchor = fields.get("anchor")
    if not isinstance(anchor, dict):
        raise VerificationError("anchor is not a map")
    if not isinstance(anchor.get("digest"), str):
        raise VerificationError("anchor.digest is not a text string")
    extra = sorted(set(anchor) - {"digest", "freshness"})
    if extra:
        raise VerificationError(f"anchor member {extra[0]!r} is not digest or freshness")
    freshness = anchor.get("freshness")
    if "freshness" in anchor and not (isinstance(freshness, str) or _is_uint(freshness)):
        raise VerificationError("anchor.freshness is neither a size nor a time")
    entries: list = []
    if "verification" in fields:
        if not isinstance(fields["verification"], list):
            raise VerificationError("verification is not an array")
        if not fields["verification"]:
            # Present means there is material (profile §6.2): an empty array
            # would be signed, but signed_members omits it, so it is refused.
            raise VerificationError("verification is present and empty")
        for entry in fields["verification"]:
            if not (isinstance(entry, dict) and set(entry) == {"kind", "digest"}
                    and isinstance(entry["kind"], str) and isinstance(entry["digest"], str)):
                raise VerificationError("a verification entry is not {kind, digest}")
            entries.append(entry)
    artifact = _opaque_bytes(fields.get("artifact"), binding)
    if artifact is None:
        raise VerificationError("artifact is not opaque bytes in this binding")
    items: list = []
    if "verification_content" in fields:
        if not isinstance(fields["verification_content"], list):
            raise VerificationError("verification_content is not an array")
        for raw in fields["verification_content"]:
            octets = _opaque_bytes(raw, binding)
            if octets is None:
                raise VerificationError("a verification_content item is not opaque bytes in this binding")
            items.append(octets)
    if len(entries) != len(items):
        raise VerificationError(f"{len(entries)} verification entries but {len(items)} items")
    return Envelope(
        request_digest=text["request_digest"],
        subject=subject,
        anchor_digest=anchor["digest"],
        artifact=artifact,
        responder=text["responder"],
        issued_at=text["issued_at"],
        derivation=text.get("derivation"),
        freshness=freshness,
        verification=tuple((e["kind"], octets) for e, octets in zip(entries, items)),
        profile=text["profile"],
        sig=text["sig"],
        artifact_digest=text["artifact_digest"],
        verification_digests=tuple(e["digest"] for e in entries),
    )


def parse_reply(octets: bytes, binding: str = "json") -> Envelope | Refusal:
    """Read reply octets as carried, in ``binding`` (``"json"`` or
    ``"cbor"``): the inverse of :meth:`Envelope.encode` and of a refusal's
    encodings. A map carrying ``artifact_digest`` is an :class:`Envelope`
    (profile §6.2), one carrying ``reason`` a :class:`Refusal` (§4.2).

    Raises :class:`VerificationError` for a reply that is not exactly one of
    them with members of the right types: one that is not well formed (a
    duplicate member, say), carries both or neither, or misses a member.
    Parsing authenticates nothing: call :meth:`Envelope.verify_for`, or
    :func:`verify_refusal_offline` and :func:`check_refusal`."""
    fields = _decode_reply(octets, binding)
    is_envelope, is_refusal = "artifact_digest" in fields, "reason" in fields
    if is_envelope and is_refusal:
        raise VerificationError("reply carries both artifact_digest and reason")
    if is_refusal:
        # policy_digest is read as carried text: whether it is signed, and so must be a digest,
        # depends on the request (profile §6.3), so check_refusal and verify_refusal_offline judge it.
        text = _text_members(fields, ("request_digest", "reason", "issued_at", "key_id", "sig"),
                             ("detail", "policy_digest"))
        return Refusal(**text)
    if is_envelope:
        return _read_envelope(fields, binding)
    raise VerificationError("reply is neither an envelope nor a refusal; a transport condition")


# --- Checkpointed Local Log material (profile §6.2.1) -----------------------------------


def verify_cll_inclusion(peaks: Sequence[bytes], entry: bytes, inclusion: bytes) -> None:
    """Check ``cll-inclusion-proof`` octets: that ``entry`` is a leaf whose
    path reaches one of ``peaks``, a checkpoint's commitment (profile §6.2.1
    step 13; MMR §6.2). Raises :class:`VerificationError`."""
    failure = _cll.inclusion_failure(peaks, entry, inclusion)
    if failure:
        raise VerificationError(failure)


def verify_cll_consistency(old_peaks: Sequence[bytes], new_peaks: Sequence[bytes], consistency: bytes) -> None:
    """Check MMR consistency proof octets, as a checkpoint's ``consistency_proof``
    claim or a history card carries them: that the commitment
    ``new_peaks`` extends the commitment ``old_peaks`` (profile §6.2.1 step
    12; MMR §8.1). Raises :class:`VerificationError`."""
    failure = _cll.consistency_failure(old_peaks, new_peaks, consistency)
    if failure:
        raise VerificationError(failure)


def encode_cll_inclusion_proof(leaf: int, path: Sequence[bytes]) -> bytes:
    """The ``cll-inclusion-proof`` octets for zero-based leaf ``leaf`` and its
    inclusion path, the siblings from the leaf up to its peak: deterministic
    CBOR of ``[MMR node index, path]`` (profile §6.2.1). The log computes the
    path; this only encodes it, as Go's ``EncodeCLLInclusionProof`` and Rust's
    ``encode_inclusion_proof`` do. Raises ``ValueError`` when the leaf's node
    index is not a profile integer or the path is longer than any MMR can
    have."""
    return _cll.encode_inclusion(leaf, path)


def encode_cll_consistency_proof(old_size: int, new_size: int, old_peaks: Sequence[bytes],
                                 paths: Sequence[Sequence[bytes]], new_peaks: Sequence[bytes]) -> bytes:
    """The MMR consistency proof octets proving that the MMR of
    ``old_size`` nodes, whose peaks are ``old_peaks``, extends to the MMR of
    ``new_size`` nodes, whose peaks are ``new_peaks``, given each old peak's
    path into the new MMR: deterministic CBOR of ``[tree-size-1,
    tree-size-2, consistency-paths, right-peaks]`` (CLL §4.3; MMR
    §8.1). The right peaks are the new peaks no old peak's path reaches.
    Same octets as Rust's ``encode_consistency_proof`` and Go's
    ``EncodeCLLConsistencyProof``. Raises ``ValueError`` when the paths do
    not reach ``new_peaks``, so no such proof exists."""
    return _cll.encode_consistency(old_size, new_size, old_peaks, paths, new_peaks)


def check_cll_material(envelope: Envelope, trust: TrustPolicy, *, held_header: Any = None) -> PropertyReport:
    """The profile's ``anchor_inclusion`` for an envelope carrying
    Checkpointed Local Log material (§6.2.1, steps 1 to 14): the checkpoint
    is the envelope's anchor, signed by a log key ``trust`` accepts for its
    issuer and stream as of its ``issued_at``, and the artifact's digest is a
    committed entry under it. Under ``record_payload/1`` the committed entry is
    the record, and the artifact is the payload its header commits (§6.2.3);
    ``held_header`` is that header when you hold it independently.

    Returns the §7.1 report: ``PASS``, ``FAIL``, ``NOT_PRESENT`` (no
    material), ``NOT_CHECKED`` (a subject, derivation or kind this revision
    has no method for, or an envelope that does not :meth:`~Envelope.verify`,
    whose material is never checked, or one of another profile) or
    ``INCONCLUSIVE``. This decides anchor inclusion only; authenticate the
    envelope with :meth:`Envelope.verify_for` as well."""
    if envelope.profile not in PROFILES:
        return PropertyReport("anchor_inclusion", NOT_CHECKED, "§6.2.1 Checkpointed Local Log procedure",
                              f"the envelope is not one of {sorted(PROFILES)}, so this profile's kinds do not apply")
    try:
        envelope.verify()
        bound = PASS
    except VerificationError:
        bound = FAIL
    prerequisites = dict.fromkeys(("envelope_signature", "artifact_digest", "verification_binding"), bound)
    return _cll.check_anchor_inclusion(
        envelope.signed_members(),
        [octets for _, octets in envelope.verification],
        prerequisites,
        trust,
        frozenset(MATERIAL_KINDS),
        held_header,
    )


def verify_record_payload_reply(request_bytes: bytes, reply: bytes, *, responder: str, trust: TrustPolicy,
                                anchor_digest: str, held_header: Any = None,
                                binding: str = "json") -> bytes | Refusal:
    """Check a whole ``record_payload/1`` reply as the requester (ER -05 "The Record Payload",
    profile §6.2.3): the payload the record commits, or the responder's signed refusal.

    ``request_bytes`` are the request's octets exactly as sent, ``responder`` the responder's key as
    pinned (lowercase hex), ``trust`` the policy listing the checkpoint keys accepted, and
    ``anchor_digest`` the checkpoint digest the request pinned, each obtained independently of the
    reply. ``held_header`` is the record's header as a JSON value, when the requester holds it
    independently, for example from a page it verified. ``binding`` is that of both messages.

    Raises :class:`ValueError` for a request that does not ask this question under
    :data:`PROFILE` with that pin, and :class:`VerificationError` for a reply that fails a check,
    which is never a refusal."""
    try:
        request = parse_request(request_bytes, binding=binding)
        profile = _decode_request(request_bytes, binding).get("profile")
    except RequestError as exc:
        raise ValueError(f"the request sent is not well formed: {exc}") from None
    if profile != PROFILE or request.derivation != DERIVATION_RECORD_PAYLOAD or \
            request.subject.form != "record" or request.coverage.expected_pin != anchor_digest:
        raise ValueError(f"the request does not ask {DERIVATION_RECORD_PAYLOAD} of a record under {PROFILE}, "
                         "pinning that anchor")
    parsed = parse_reply(reply, binding)
    if isinstance(parsed, Refusal):
        if parsed.key_id != responder or parsed.request_digest != request_digest(request_bytes) or \
                not is_profile_time(parsed.issued_at) or not check_refusal(parsed.to_dict(), profile=PROFILE).conformant:
            raise VerificationError("the refusal is not the responder's conforming answer to this request")
        return parsed
    parsed.verify_for(request_bytes, responder)
    if not is_profile_time(parsed.issued_at):
        raise VerificationError("issued_at is not in the profile's time form")
    if parsed.subject != request.subject or parsed.derivation != request.derivation:
        raise VerificationError("the envelope answers another subject or derivation")
    if parsed.anchor_digest != anchor_digest:
        raise VerificationError("the envelope's anchor is not the checkpoint pinned")
    report = check_cll_material(parsed, trust, held_header=held_header)
    if report.status != PASS:
        raise VerificationError(f"anchor_inclusion is {report.status}: {report.detail}")
    return parsed.artifact


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def answer(
    request_bytes: bytes,
    *,
    store: EvidenceStore,
    signer: Signer,
    binding: str = "json",
    now: str | None = None,
    allow_forced_checkpoint: bool = False,
    uniform_policy_declined: bool = False,
) -> Artifact | Refusal:
    """Answer one evidence request from ``store``: an :class:`Artifact`, or a
    :class:`Refusal` signed by ``signer`` over the digest of ``request_bytes``
    as received. Never raises for any request bytes; a ``signer`` that does not
    sign in the Ed25519 forms raises :class:`ValueError` (:func:`sign_refusal`).

    ``now`` overrides the refusal's issuance time (for deterministic tests).
    ``allow_forced_checkpoint`` is the node's opt-in to writing in response to
    a read (see the module docstring); ``uniform_policy_declined`` is passed to
    :func:`resolve`.
    """
    digest = request_digest(request_bytes)
    issued_at = now or _now_iso()

    def refuse(reason: str) -> Refusal:
        return sign_refusal(digest, reason, signer=signer, issued_at=issued_at)

    try:
        request = parse_request(request_bytes, binding=binding)
    except RequestError as exc:
        return refuse(exc.reason)

    resolution = resolve(request, store, uniform_policy_declined=uniform_policy_declined)
    if (
        resolution.reason == REASON_COVERAGE_UNSATISFIABLE
        and request.coverage.min_freshness is not None
        and request.deadline is not None
        and allow_forced_checkpoint
    ):
        # min_freshness under a deadline licenses the work, and this node
        # opted in: commit now and resolve once more.
        store.force_checkpoint(signer)
        resolution = resolve(request, store, uniform_policy_declined=uniform_policy_declined)
    if resolution.reason is not None:
        return refuse(resolution.reason)

    try:
        body = store.artifact(request.subject, request.derivation, resolution)
    except Decline as exc:
        return refuse(exc.reason)
    return Artifact(request.subject, resolution.anchor_digest, body, request.derivation)


# --- the signed refusal -----------------------------------------------------------


def _signing_body(members: Mapping[str, Any], profile: str | None = None) -> bytes:
    return jcs({k: members[k] for k in refusal_signed_members(profile) if k in members})


def _signature_holds(members: Mapping[str, Any], profile: str | None) -> tuple[bool, bool]:
    """Profile §6.3: whether the signature verifies over the signing input of ``profile`` (for an
    identifier not in :data:`PROFILES`, of ER alone or of :data:`PROFILE`), and whether it verifies
    over one whose rules the refusal meets, so a ``policy_digest`` that input signs is a digest."""
    rules = [profile] if profile is None or profile in PROFILES else [None, PROFILE]
    verified = well_formed = False
    for p in rules:
        if _ed25519_verifies(members.get("key_id"), members.get("sig"), _signing_body(members, p)):
            verified = True
            well_formed = well_formed or "policy_digest" not in refusal_signed_members(p) \
                or "policy_digest" not in members or is_digest(members["policy_digest"])
    return verified, well_formed


@dataclass(frozen=True)
class Refusal:
    """A signed refusal (§4.2) in the vectors' profile (A7). ``detail`` is
    optional human-readable text outside the signature (profile P-6): it is
    not authenticated, and the token, not the prose, is the answer. ``None``
    and ``""`` are both absent on the wire. ``policy_digest`` is the SHA-256
    of the responder's signed disclosure policy, signed only when the request
    asked for :data:`PROFILE` (profile §6.3); ``None`` is absent. A refusal
    carries no profile member, so which members are signed is a property of
    the request it answers, and every method that needs it takes ``profile``."""

    request_digest: str
    reason: str
    issued_at: str
    key_id: str
    sig: str
    detail: str | None = None
    policy_digest: str | None = None

    def signing_body(self, profile: str | None = None) -> bytes:
        """The bytes the signature covers: RFC 8785 of ``issued_at``,
        ``reason`` and ``request_digest``, and of ``policy_digest`` when
        present and ``profile`` is :data:`PROFILE`. For text members that
        are ASCII, as every conforming refusal's are, this is the same bytes
        as sorted, compact JSON."""
        return _signing_body(self.to_dict(), profile)

    def to_dict(self) -> dict:
        """The refusal object in the JSON binding."""
        out = {
            "request_digest": self.request_digest,
            "reason": self.reason,
            "issued_at": self.issued_at,
            "key_id": self.key_id,
            "sig": self.sig,
        }
        if self.detail:
            out["detail"] = self.detail
        if self.policy_digest is not None:
            out["policy_digest"] = self.policy_digest
        return out

    def to_cbor(self) -> bytes:
        """The refusal map in the CBOR binding, in core deterministic encoding
        (§10): keys in the bytewise order of their encodings. The signature is
        still over the RFC 8785 body."""
        entries = []
        for key, value in self.to_dict().items():
            k, v = key.encode("utf-8"), value.encode("utf-8")
            entries.append((_cbor.encode_head(3, len(k)) + k, _cbor.encode_head(3, len(v)) + v))
        entries.sort()
        return _cbor.encode_head(5, len(entries)) + b"".join(k + v for k, v in entries)


def sign_refusal(
    request_digest: str, reason: str, *, signer: Signer, issued_at: str, detail: str | None = None,
    policy_digest: str | None = None, profile: str | None = None,
) -> Refusal:
    """Build and sign one :class:`Refusal`. Raises :class:`ValueError` unless
    ``reason`` is a registered token, ``request_digest`` a digest and
    ``issued_at`` an RFC 3339 UTC time: a responder never signs a
    non-conforming refusal. ``detail`` rides outside the signed members: the
    signature is the same with or without it.

    ``profile`` is the identifier the refused request asked for. A
    ``policy_digest`` is signed with the rest, so it needs ``profile``
    :data:`PROFILE` (profile §6.3) and must be a digest; under any other
    identifier it would ride unsigned, so this raises :class:`ValueError`
    instead of building that refusal. Also raises it when the signer returns a
    key identifier or signature that is not in the Ed25519 form."""
    if reason not in REFUSAL_REASONS:
        raise ValueError(f"{reason!r} is not a registered refusal reason")
    if not is_digest(request_digest):
        raise ValueError("request_digest must be 64 lowercase hex")
    if parse_utc(issued_at) is None:
        raise ValueError("issued_at must be an RFC 3339 UTC time")
    if policy_digest is not None:
        if profile != PROFILE:
            raise ValueError(f"policy_digest is signed only under {PROFILE}; the request asked for {profile!r}")
        if not is_digest(policy_digest):
            raise ValueError("policy_digest must be 64 lowercase hex")
    stub = Refusal(request_digest=request_digest, reason=reason, issued_at=issued_at, key_id="", sig="",
                   policy_digest=policy_digest)
    sig, key_id = signer.sign(stub.signing_body(profile))
    _require_key_form(key_id)
    _require_signature_form(sig)
    return Refusal(
        request_digest=request_digest, reason=reason, issued_at=issued_at, key_id=key_id, sig=sig,
        detail=detail or None, policy_digest=policy_digest,
    )


def refuse_unsupported_profile(request_bytes: bytes, *, signer: Signer, issued_at: str,
                               binding: str = "json") -> Refusal | None:
    """The refusal a responder of this profile owes a well-formed request that does not ask for
    :data:`PROFILE` (profile §3.3 steps 2 and 4), or None when it does ask for it:
    ``request_malformed`` over the ER members only, with a ``detail`` that says why and lists the
    supported identifiers. Raises :class:`RequestError` for a request that is not well formed."""
    parse_request(request_bytes, binding=binding)
    fields = _decode_request(request_bytes, binding)
    if fields.get("profile") == PROFILE:
        return None
    why = "the request names a profile this responder does not support" if "profile" in fields else \
        "the request names no profile"
    return sign_refusal(request_digest(request_bytes), REASON_REQUEST_MALFORMED, signer=signer, issued_at=issued_at,
                        detail=f"{why}; supported profiles: {', '.join(sorted(PROFILES))}")


def _ed25519_verifies(key_hex: Any, sig_hex: Any, body: bytes) -> bool:
    """Strict Ed25519 (:mod:`._ed25519_strict`): a small-order or
    non-canonical key or R, or S >= L, never verifies."""
    if not _is_hex_of_len(key_hex, 32) or not _is_hex_of_len(sig_hex, 64):
        return False
    return verify_strict(bytes.fromhex(key_hex), body, bytes.fromhex(sig_hex))


def verify_refusal_offline(refusal: Refusal, *, profile: str | None = None) -> bool:
    """True when ``refusal.sig`` is an Ed25519 signature by the key whose raw
    public bytes are ``refusal.key_id`` over the refusal's signing body under
    ``profile``, the identifier the refused request asked for
    (:meth:`Refusal.signing_body`). Malformed input is a verification
    failure, never an exception.

    This is the signature alone, under the key the refusal names. To accept a
    refusal as a responder's answer to your request, also require that
    ``key_id`` is that responder's key, ``request_digest`` the digest of the
    bytes you sent, and :func:`check_refusal` conformant. Needs the
    ``cryptography`` package (the ``envelope`` extra); without it this raises
    :class:`ImportError` rather than report a refusal as unsigned.
    """
    try:
        return _signature_holds(refusal.to_dict(), profile)[1]
    except (TypeError, ValueError, RecursionError):  # members that have no RFC 8785 form
        return False


@dataclass(frozen=True)
class RefusalCheck:
    """Three separate answers about a received refusal object (§4.2, A13):
    whether the signature verifies under the object's own ``key_id``, whether
    ``reason`` is exactly one registered token, and both of these plus every
    member §4.2 requires present and well formed. A valid signature over an
    unregistered reason is not a conforming refusal, and is still the
    responder's signed act."""

    signature_valid: bool
    reason_registered: bool
    conformant: bool


def check_refusal(obj: Any, *, profile: str | None = None) -> RefusalCheck:
    """Check a refusal object in the JSON binding (a decoded map): its shape
    and self-consistency, not who signed it (see :func:`verify_refusal_offline`).
    ``profile`` is the identifier the refused request asked for: under
    :data:`PROFILE` a ``policy_digest`` the refusal carries is signed and
    must be a digest (profile §6.3); when the request named no profile it is
    outside the signature; under an identifier not in :data:`PROFILES` the
    signature passes over either signing input."""
    if not isinstance(obj, Mapping):
        return RefusalCheck(False, False, False)
    try:
        signature_valid, signed_well_formed = _signature_holds(obj, profile)
    except (TypeError, ValueError, RecursionError):
        signature_valid = signed_well_formed = False
    reason = obj.get("reason")
    reason_registered = isinstance(reason, str) and reason in REFUSAL_REASONS
    well_formed = is_digest(obj.get("request_digest")) and parse_utc(obj.get("issued_at")) is not None
    return RefusalCheck(signature_valid, reason_registered, signed_well_formed and reason_registered and well_formed)


def check_refusal_cbor(frame: bytes, *, profile: str | None = None) -> RefusalCheck:
    """:func:`check_refusal` for a refusal frame in the CBOR binding."""
    try:
        obj = _decode_cbor(frame, request=False)
    except RequestError:
        return RefusalCheck(False, False, False)
    return check_refusal(obj, profile=profile)


# --- outcomes, invariance, retention -------------------------------------------------


def record_outcome(received: str, *, window_open: bool, artifact_verified: bool = False,
                   refusal: RefusalCheck | None = None) -> str:
    """The one state a requester records an interaction as (§4, §4.5).

    ``received`` is ``"artifact"``, ``"refusal"``, ``"nothing"``,
    ``"transport_error"`` or ``"subprotocol_not_offered"``; for a refusal,
    ``refusal`` is its :func:`check_refusal` result. A signed refusal is the
    responder's act and is never an absence, whatever the window:
    ``"refusal"`` when conforming, ``"refusal_nonconformant"`` when signed but
    not conforming (an unregistered reason, A13, or a required member missing
    or malformed). A refusal whose signature does not verify is not the
    responder's act (``"refusal_signature_invalid"``). Silence, a transport
    error or a peer not offering the subprotocol is never a refusal: it is
    ``"pending"`` while the waiting window is open (§4.3, A8) and
    ``"recorded_absence"`` once it closes.
    """
    if received == "artifact":
        return "artifact_verified" if artifact_verified else "artifact_verification_failed"
    if received == "refusal":
        if refusal is None or not refusal.signature_valid:
            return "refusal_signature_invalid"
        return "refusal" if refusal.conformant else "refusal_nonconformant"
    if received in ("nothing", "transport_error", "subprotocol_not_offered"):
        return "pending" if window_open else "recorded_absence"
    raise ValueError(f"unknown observation {received!r}")


def compare_observations(observations: Iterable[tuple[str, bytes]]) -> str:
    """Caller invariance (§5) over ``(resolved_anchor, artifact_bytes)`` pairs
    for one subject: ``"holds"`` when every artifact is byte-identical,
    ``"violated"`` when not, ``"not_comparable"`` when the anchors differ.
    Verification material may differ and is not compared (A12)."""
    pairs = list(observations)
    if len({anchor for anchor, _ in pairs}) > 1:
        return "not_comparable"
    return "holds" if len({bytes(artifact) for _, artifact in pairs}) <= 1 else "violated"


_KEEPS_THE_PROMISE = frozenset(
    {
        REASON_NOT_AUTHORIZED,
        REASON_COVERAGE_UNSATISFIABLE,
        REASON_DERIVATION_UNSUPPORTED,
        REASON_REQUEST_MALFORMED,
        REASON_REQUEST_UNAUTHENTICATED,
        REASON_CAPACITY_EXCEEDED,
    }
)


def classify_refusal(commitment: str, reason: str) -> str:
    """How a refusal with ``reason`` stands against a retention commitment (§9)
    that is ``"in_force"``, ``"lapsed"`` or ``"none"``.

    Inside ``until`` only the reasons about the request or the responder's
    capability keep the promise (``"no_breach"``), and ``capacity_exceeded``
    is never a breach (-02: flooding must not manufacture one); any other is a
    ``"breach"`` (A9). After it, ``retention_expired`` is ``"correct"``,
    ``no_such_subject`` the ``"wrong_token"`` (a lapsed promise must not read
    as never held), and the rest ``"no_breach"`` (A10).
    """
    if commitment == "none":
        return "no_commitment"
    if commitment == "in_force":
        return "no_breach" if reason in _KEEPS_THE_PROMISE else "breach"
    if commitment == "lapsed":
        if reason == REASON_RETENTION_EXPIRED:
            return "correct"
        return "wrong_token" if reason == REASON_NO_SUCH_SUBJECT else "no_breach"
    raise ValueError(f"unknown commitment state {commitment!r}")


def classify_absence(commitment: str) -> str:
    """A recorded absence under a commitment in force is attributable to the
    committed party; otherwise it records only the attempt (§4.4, §9). Either
    way it stays a recorded absence, never a refusal."""
    return "attributable_absence" if commitment == "in_force" else "attempt_only"


def commitment_well_formed(commitment: Any) -> bool:
    """A retention commitment (§9): non-empty ``evidence_stream`` text, an
    ``until`` RFC 3339 UTC time, and a ``subject`` a digest or a position
    under a checkpoint identifies: ``record``, ``exchange`` or ``range``
    (A11)."""
    if not isinstance(commitment, Mapping):
        return False
    stream = commitment.get("evidence_stream")
    if not isinstance(stream, str) or not stream or parse_utc(commitment.get("until")) is None:
        return False
    try:
        subject = _parse_subject(commitment.get("subject"))
    except RequestError:
        return False
    return subject.form in ("record", "exchange", "range")


# --- unavailable-window statements (-02 §4.7) ------------------------------------------

#: The closed list of reason classes (-02 §4.7). Not a registry: it changes
#: only with a revision of the draft.
UNAVAILABLE_REASON_CLASSES = ("flood", "maintenance", "outage", "other_declared")

#: How a reader shows an absence a statement covers (-02 §4.7 item 1).
UNAVAILABLE_SHOWN_AS = "no answer; holder states unavailability"

#: The statement members the signature covers, in the vectors' profile: those
#: of these present, in RFC 8785 form (-02 §4.7 item 3 leaves the format to
#: the deployment; ``unavailable-window.json`` ``signature_profile``).
UNAVAILABLE_SIGNED_MEMBERS = ("end", "reason_class", "start")


@dataclass(frozen=True)
class RegistrationReceipt:
    """One receipt on a checkpoint whose coverage includes a statement: the
    time it attests, and whether it comes from a transparency service the
    reader accepts as independent of the responder. Which services a reader
    accepts is reader policy; a service the responder operates or controls is
    never one (-02 §4.7)."""

    time: str
    accepted: bool


@dataclass(frozen=True)
class StatementReading:
    """Whether a reader recognizes an unavailable-window statement. When it
    does, ``why`` is ``None`` and ``registration_time`` is the earliest time an
    accepted receipt attests, as that receipt spells it (the first given, when
    several attest that instant). When not, ``why`` is
    ``"malformed"``, ``"not_signed_by_responder"`` or ``"not_registered"``, and
    the reader treats the statement as if it did not exist."""

    recognized: bool
    why: str | None = None
    registration_time: str | None = None


def recognize_unavailable_window(statement: Any, receipts: Iterable[RegistrationReceipt],
                                 responder_key: str) -> StatementReading:
    """Read one unavailable-window statement (-02 §4.7) as a reader holding
    ``receipts`` for it, for the responder whose key is ``responder_key``
    (lowercase hex of the raw Ed25519 key a response would be authenticated
    by).

    It is malformed unless ``reason_class`` is one of
    :data:`UNAVAILABLE_REASON_CLASSES` exactly and ``start`` and ``end`` are
    RFC 3339 UTC times with ``end`` not earlier than ``start``. It is signed
    by the responder when ``key_id`` is ``responder_key`` and ``sig`` is a
    strict Ed25519 signature under it over :data:`UNAVAILABLE_SIGNED_MEMBERS`.
    It is registered when at least one accepted receipt attests a time. Other
    members are ignored and are never the reason. Needs the ``cryptography``
    package (the ``envelope`` extra)."""
    if not isinstance(statement, Mapping):
        return StatementReading(False, "malformed")
    start, end = parse_utc(statement.get("start")), parse_utc(statement.get("end"))
    reason_class = statement.get("reason_class")
    if (not isinstance(reason_class, str) or reason_class not in UNAVAILABLE_REASON_CLASSES or start is None
            or end is None or end < start):
        return StatementReading(False, "malformed")
    key_id, sig = statement.get("key_id"), statement.get("sig")
    if key_id != responder_key or not _is_hex_of_len(key_id, 32) or not _is_hex_of_len(sig, 64):
        return StatementReading(False, "not_signed_by_responder")
    body = jcs({k: statement[k] for k in UNAVAILABLE_SIGNED_MEMBERS if k in statement})
    if not _ed25519_strict.verify_strict(bytes.fromhex(key_id), body, bytes.fromhex(sig)):
        return StatementReading(False, "not_signed_by_responder")
    attested = [(parse_utc(r.time), r.time) for r in receipts if r.accepted]
    attested = [(instant, text) for instant, text in attested if instant is not None]
    if not attested:
        return StatementReading(False, "not_registered")
    # On a tie the first receipt given wins, as in the Go and Rust readers.
    return StatementReading(True, registration_time=min(attested, key=lambda a: a[0])[1])


@dataclass(frozen=True)
class StatementLabel:
    """What a reader shows for one statement covering an absence (-02 §4.7
    items 1 to 3): its reason class, its stated period from ``start`` to
    ``end``, its registration time, and whether that time is later than the
    close of the absence's waiting window ("stated afterwards"). It is the
    responder's own statement, never proof that it was attacked or flooded."""

    reason_class: str
    registration_time: str
    stated_afterwards: bool
    stated_period: tuple[str, str]


@dataclass(frozen=True)
class AbsenceDisplay:
    """How a reader shows a recorded state beside the statements it holds.
    ``covered_by`` lists the ids of the covering statements in the order
    given, and ``labels`` maps each to its :class:`StatementLabel`."""

    state: str
    shown_as: str
    covered_by: tuple[str, ...]
    labels: Mapping[str, StatementLabel]


def display_absence(state: str, statements: Iterable[tuple[str, Any, Iterable[RegistrationReceipt]]], *,
                    responder_key: str, sent_at: str | None = None,
                    closed_at: str | None = None) -> AbsenceDisplay:
    """How a reader shows the request recorded as ``state`` (a
    :func:`record_outcome` state) beside ``statements``, each an ``(id,
    statement, receipts)`` triple with distinct ids (-02 §4.7).

    Only a ``"recorded_absence"`` can be covered: any other state, a refusal
    or a pending request among them, is shown as itself and no statement
    covers it. For an absence, ``sent_at`` and ``closed_at`` are its waiting
    window, RFC 3339 UTC times (:class:`ValueError` otherwise). A statement
    covers it when :func:`recognize_unavailable_window` recognizes it for
    ``responder_key`` and its period, both ends included, shares an instant
    with the window, both ends included. A covered absence is shown as
    :data:`UNAVAILABLE_SHOWN_AS` with a label per covering statement; one with
    no covering statement as ``"recorded_absence"``. The absence record and
    its retention classification (:func:`classify_absence`) are unchanged."""
    if state != "recorded_absence":
        return AbsenceDisplay(state, state, (), {})
    opened, closed = parse_utc(sent_at), parse_utc(closed_at)
    if opened is None or closed is None:
        raise ValueError("a recorded absence needs sent_at and closed_at as RFC 3339 UTC times")
    covered_by, labels = [], {}
    for statement_id, statement, receipts in statements:
        reading = recognize_unavailable_window(statement, receipts, responder_key)
        if not reading.recognized:
            continue
        if parse_utc(statement["start"]) > closed or parse_utc(statement["end"]) < opened:
            continue
        covered_by.append(statement_id)
        labels[statement_id] = StatementLabel(
            reason_class=statement["reason_class"],
            registration_time=reading.registration_time,
            stated_afterwards=parse_utc(reading.registration_time) > closed,
            stated_period=(statement["start"], statement["end"]),
        )
    shown_as = UNAVAILABLE_SHOWN_AS if covered_by else "recorded_absence"
    return AbsenceDisplay(state, shown_as, tuple(covered_by), labels)
