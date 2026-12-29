# SPDX-License-Identifier: BSD-3-Clause
"""Disclosure Envelope reference verifier (draft-mih-agent-disclosure-envelope-00).

Verifies a Disclosure Envelope — ``{"capsule": {...}, "disclosures": {...}}`` —
by running Class 1 verification (:func:`agent_action_capsule.verify.verify`)
over ``capsule`` unmodified, and independently recomputing the JSON-DIGEST of
each provided disclosure to compare against the digest committed inside
``capsule``. Reuses the profile's single canonicalization primitive
(:func:`agent_action_capsule.canonical.json_digest`); this module defines no
second hashing path.
"""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .canonical import (
    MAX_NESTING_DEPTH,
    FloatInDigestError,
    UnsafeIntegerError,
    json_digest,
    json_text_too_deep,
)
from .registries import DISCLOSURE_ELIGIBLE_FIELDS
from .verify import VerificationResult, verify

# DE-2: a committed digest is exactly 64 lowercase hexadecimal characters.
_HEX64 = re.compile(r"[0-9a-f]{64}")
_SALT = re.compile(r"(?:[0-9a-f]{2}){16,}")

MATCH = "disclosure_match"
MISMATCH = "disclosure_mismatch"
#: A member under a commitment mark this reader does not know: not compared.
UNCHECKED = "disclosure_unchecked"
#: The mark of a digest taken over a ``{"salt", "value"}`` pair (registry section 10).
COMMITMENT_SALTED_PAIR = "salted-pair/1"
INELIGIBLE = "disclosure_ineligible_field"
NO_COMMITTED_DIGEST = "disclosure_no_committed_digest"


@dataclass(frozen=True)
class DisclosureFinding:
    member: str
    code: str


@dataclass
class DisclosureEnvelopeResult:
    """Result of verifying a Disclosure Envelope (DE-1 through DE-3).

    ``capsule_result`` is the unmodified Class 1 result for ``envelope["capsule"]``
    and is never gated by disclosure outcomes; ``disclosure_findings`` carries one
    finding per provided ``disclosures`` member. ``ok`` is true only when both the
    capsule verifies AND every provided disclosure matches its committed digest.
    """

    capsule_result: VerificationResult
    disclosure_findings: list[DisclosureFinding] = field(default_factory=list)

    @property
    def disclosures_checked(self) -> int:
        return len(self.disclosure_findings)

    @property
    def disclosures_matched(self) -> int:
        return sum(1 for f in self.disclosure_findings if f.code == MATCH)

    @property
    def ok(self) -> bool:
        return self.capsule_result.ok and all(f.code == MATCH for f in self.disclosure_findings)


def verify_disclosure_envelope(envelope: Any) -> DisclosureEnvelopeResult:
    """Verify a Disclosure Envelope. Never raises (mirrors :func:`verify`'s contract)."""
    if not isinstance(envelope, Mapping):
        return DisclosureEnvelopeResult(capsule_result=verify(envelope))

    capsule = envelope.get("capsule")
    capsule_result = verify(capsule)

    disclosures = envelope.get("disclosures")
    findings: list[DisclosureFinding] = []
    if isinstance(disclosures, Mapping):
        for member, value in sorted(disclosures.items()):
            if member not in DISCLOSURE_ELIGIBLE_FIELDS:
                findings.append(DisclosureFinding(member, INELIGIBLE))
                continue

            stored = _committed_digest(capsule, DISCLOSURE_ELIGIBLE_FIELDS[member])
            if not isinstance(stored, str) or _HEX64.fullmatch(stored) is None:
                findings.append(DisclosureFinding(member, NO_COMMITTED_DIGEST))
                continue

            refused = _commitment_finding(capsule, member, value)
            if refused:
                findings.append(DisclosureFinding(member, refused))
                continue

            try:
                computed = json_digest(value)
                matches = computed == stored
            except (FloatInDigestError, UnsafeIntegerError, TypeError, ValueError):
                matches = False

            findings.append(DisclosureFinding(member, MATCH if matches else MISMATCH))

    return DisclosureEnvelopeResult(capsule_result=capsule_result, disclosure_findings=findings)


def build_disclosure_envelope(capsule: Mapping[str, Any], disclosures: Mapping[str, Any]) -> dict[str, Any]:
    """Build a disclosure envelope after enforcing DE-1 through DE-3.

    Raises :class:`ValueError` whose message starts with the verifier finding
    code for an ineligible member, missing commitment, or digest mismatch,
    for the first failing member in sorted order. The envelope's own JSON text
    nests at most 128 levels (capsule draft, Conventions), and the envelope
    adds two levels around a preimage (``disclosures`` and the envelope
    object) and one around the Capsule, so a preimage nested deeper than 126
    levels, or a Capsule deeper than 127, is refused as ``disclosure_mismatch``
    (for the Capsule, with the detail ``capsule``): no envelope is built that a
    strict reader of its text would refuse. This pure function neither reads a
    store or ledger nor depends on emit.
    """
    for member in sorted(disclosures):
        value = disclosures[member]
        path = DISCLOSURE_ELIGIBLE_FIELDS.get(member)
        if path is None:
            raise ValueError(f"{INELIGIBLE}: {member}")
        stored = _committed_digest(capsule, path)
        if not isinstance(stored, str) or _HEX64.fullmatch(stored) is None:
            raise ValueError(f"{NO_COMMITTED_DIGEST}: {member}")
        refused = _commitment_finding(capsule, member, value)
        if refused:
            raise ValueError(f"{refused}: {member}")
        try:
            computed = json_digest(value)
        except (FloatInDigestError, UnsafeIntegerError, TypeError, ValueError) as err:
            raise ValueError(f"{MISMATCH}: {member}") from err
        if computed != stored:
            raise ValueError(f"{MISMATCH}: {member}")
        if _unsafe_nesting({"disclosures": {member: value}}):
            raise ValueError(f"{MISMATCH}: {member}")
    if _unsafe_nesting({"capsule": capsule}):
        # A bounded walk first: it stops a deep, self-containing or non-JSON value
        # before json.dumps expands it to text.
        raise ValueError(f"{MISMATCH}: capsule")
    try:
        # Then the text json.dumps writes for it, the text a reader would get: a
        # Mapping that is not a dict, a NaN or a dict whose items() shows a level
        # its values() hides cannot be read back.
        text = json.dumps({"capsule": capsule}, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as err:
        raise ValueError(f"{MISMATCH}: capsule") from err
    if json_text_too_deep(text):
        raise ValueError(f"{MISMATCH}: capsule")
    return {"capsule": capsule, "disclosures": dict(disclosures)}


def _unsafe_nesting(value: Any) -> bool:
    """Whether ``value`` nests more than MAX_NESTING_DEPTH levels or holds anything but
    what a JSON decoder produces: exactly ``dict`` (with ``str`` keys), ``list``,
    ``str``, ``int``, ``float``, ``bool`` and ``None``. A subclass, a tuple or any
    other type is refused by its exact type, because a subclass can show a
    different view of itself to the serializer than to a walk. One depth-first
    walk that stops at the first problem, so a value that contains itself or
    shares a subtree is refused before anything expands it.
    """
    stack = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        kind = type(node)
        if kind is dict:
            if depth >= MAX_NESTING_DEPTH:
                return True
            for key, child in node.items():
                if type(key) is not str:
                    return True
                stack.append((child, depth + 1))
        elif kind is list:
            if depth >= MAX_NESTING_DEPTH:
                return True
            stack.extend((child, depth + 1) for child in node)
        elif kind not in (str, int, float, bool, type(None)):
            return True
    return False


def _commitment_finding(capsule: Any, member: str, value: Any) -> str | None:
    """What a commitment mark refuses before any digest is computed."""
    name = f"{member}_commitment"
    compute = _committed_digest(capsule, "model_attestation.compute_attestation")
    if not isinstance(compute, Mapping) or name not in compute:
        return None
    if compute[name] != COMMITMENT_SALTED_PAIR:
        return UNCHECKED
    if (
        isinstance(value, Mapping)
        and set(value) == {"salt", "value"}
        and isinstance(value["salt"], str)
        and _SALT.fullmatch(value["salt"])
    ):
        return None
    return MISMATCH


def _committed_digest(capsule: Any, path: str) -> Any:
    current = capsule
    parts = path.split(".")
    for member in parts[:-1]:
        if not isinstance(current, Mapping):
            return None
        current = current.get(member)
    return current.get(parts[-1]) if isinstance(current, Mapping) else None
