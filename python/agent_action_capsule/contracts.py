# SPDX-License-Identifier: BSD-3-Clause
"""Typed producer-side carriers and structural constants.

The carriers here are the *producer* path: their constructors enforce the
invariants the spec states a producer MUST NOT violate, so a non-conforming
Capsule cannot be built or sealed (§5.4 disposition honesty + closed approver
enum; §5.2 the confirmed-effect binding and the status/digest table). The
*consumer* path is the verifier (verify.py), which never raises and instead
reports findings over arbitrary bytes.
"""
from __future__ import annotations

import re
from calendar import monthrange
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from typing import Any

__all__ = [
    "HEX64",
    "is_hex64",
    "is_reference_digest",
    "is_rfc3339",
    "is_source_time",
    "EFFECT_STATUSES",
    "NEVER_DISPATCH_VERDICT_CLASSES",
    "VALID_APPROVERS",
    "ATTESTATION_MODES",
    "EFFECT_MODES",
    "LEDGER_MODES",
    "LEDGER_MODE_RANK",
    "CROSS_PARTY_RUNGS",
    "CROSS_PARTY_RUNG_RANK",
    "DOMAIN_VALUES",
    "PROVENANCE_VALUES",
    "PROVENANCE_RANK",
    "PROVENANCE_MODES",
    "TIME_RUNGS",
    "TIME_RUNG_RANK",
    "derive_effect_mode",
    "Disposition",
    "ExpiryPolicy",
    "EffectRecord",
    "AssuranceBlock",
    "CrossParty",
    "Chain",
    "ProvenanceMode",
    "ConstraintRecord",
    "LogCoordinates",
    "ReferenceEntry",
    "ModelAttestation",
    "SelfReportedReasoning",
    "InvariantError",
]

HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")


# A Constraint Record name (§8.1): snake_case, or namespaced (§11.1) with a URI or a
# reverse-DNS prefix. Only the dotted form is checked, not that the domain exists.
_CONSTRAINT_NAME = re.compile(
    r"[a-z][a-z0-9]*(_[a-z0-9]+)*"
    r"|[A-Za-z][A-Za-z0-9+.-]*:\S+"
    r"|[a-z][a-z0-9_-]*(\.[A-Za-z0-9_-]+)+([/:]\S+)?"
)


def is_hex64(v: Any) -> bool:
    return isinstance(v, str) and bool(HEX64.match(v))


#: The digest algorithms the profile defines, with the length of a digest in
#: lower-case hex. This package computes SHA-256 only; a ``references`` entry
#: may name either.
DIGEST_HEX_LENGTHS: dict[str, int] = {"SHA-256": 64, "SHA-384": 96}
_LOWER_HEX = re.compile(r"[0-9a-f]+")


def is_reference_digest(digest: Any, digest_alg: Any) -> bool:
    """Whether ``digest`` has the form ``digest_alg`` gives it, False for an
    algorithm the profile does not define."""
    return (
        isinstance(digest_alg, str)
        and isinstance(digest, str)
        and len(digest) == DIGEST_HEX_LENGTHS.get(digest_alg)
        and _LOWER_HEX.fullmatch(digest) is not None
    )


_RFC3339 = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?(?:[Zz]|([+-])([0-9]{2}):([0-9]{2}))"
)


def is_rfc3339(v: Any) -> bool:
    """Whether ``v`` is an RFC 3339 date-time: a calendar date in years 0000 to
    9999, any offset or fraction, second 60 only where a leap second can be: the
    last minute of a month in UTC (RFC 3339 section 5.7)."""
    match = _RFC3339.fullmatch(v) if isinstance(v, str) else None
    if match is None:
        return False
    day = match.group(1)
    hour, minute, second = (int(match.group(n)) for n in (2, 3, 4))
    offset_hour, offset_minute = (int(match.group(n) or 0) for n in (6, 7))
    try:
        # datetime starts at year 1; 0000 and 2000 are both leap years.
        local = date.fromisoformat("2000" + day[4:] if day.startswith("0000") else day)
    except ValueError:
        return False
    if hour > 23 or minute > 59 or second > 60 or offset_hour > 23 or offset_minute > 59:
        return False
    if second < 60:
        return True
    offset = offset_hour * 60 + offset_minute
    utc_minute = hour * 60 + minute + (offset if match.group(5) == "-" else -offset)
    last_day = monthrange(local.year, local.month)[1]
    # 23:59 UTC on the local day, or on the day before it.
    return (utc_minute, local.day) in ((1439, last_day), (-1, 1))


def is_source_time(v: Any) -> bool:
    """Whether ``v`` is an RFC 3339 date-time whose offset may be absent: a
    source that states no time zone is carried as given, and none is assumed.
    Second 60 is then allowed at any minute, as its UTC minute is not known."""
    if is_rfc3339(v):
        return True
    return isinstance(v, str) and is_rfc3339(v[:17] + v[17:19].replace("60", "59") + v[19:] + "Z")


# Effect Record reserved statuses (§5.2).
EFFECT_STATUSES = frozenset({"planned", "dispatched", "confirmed", "failed", "reverted"})

# verdict_class values that by their kind never dispatch an effect (§5.4.2): each
# REQUIRES the derived effect_mode to be "not_applicable". `resolved` is in the
# set (the non-executing closure, per the pairing rule). timeout / errored /
# executed are deliberately NOT in the set.
NEVER_DISPATCH_VERDICT_CLASSES = frozenset(
    {
        "blocked",
        "hitl_dispatched",
        "denied",
        "engine_failure",
        "deferred",
        "needs_decision",
        "expired",
        "escalated",
        "resolved",
    }
)

# disposition.approver is a closed enum (§5.4), not registry-governed.
VALID_APPROVERS = frozenset({"human", "policy", "counterparty"})

# assurance closed enums (§5.3).
ATTESTATION_MODES = frozenset({"self_attested", "anchored"})
EFFECT_MODES = frozenset({"not_applicable", "dispatched_unconfirmed", "confirmed"})
LEDGER_MODES = frozenset({"standalone", "chained", "anchored"})
LEDGER_MODE_RANK = {"standalone": 0, "chained": 1, "anchored": 2}

# assurance.cross_party_rung — the fourth, orthogonal assurance axis (§5.3
# Cross-party assurance): closed enum, never-grades-up gradient.
CROSS_PARTY_RUNGS = frozenset({"unilateral_fallback", "acknowledged_receipt", "full_bilateral"})
CROSS_PARTY_RUNG_RANK = {"unilateral_fallback": 0, "acknowledged_receipt": 1, "full_bilateral": 2}

# §-02 domain and provenance registry seeds (REGISTRY.md §8/§9).
# domain: the capsule's epistemic role — "action" (default), "memory", or "reasoning".
# provenance: dedup rank signal — "gate"(3) > "runtime"(2) > "collector"(1).
# Both are open/registry-governed; unknown values are informational, never rejected.
DOMAIN_VALUES = frozenset({"action", "memory", "reasoning"})
PROVENANCE_VALUES = frozenset({"gate", "runtime", "collector"})
PROVENANCE_RANK = {"gate": 3, "runtime": 2, "collector": 1}

# §5.3(bis) provenance_mode — a MODE on the ordinary record, not a distinct
# record type (REGISTRY.md §12). Deliberately a different key from the
# unrelated `provenance` dedup-rank signal above; the two never collide.
PROVENANCE_MODES = frozenset({"contemporaneous", "backfilled"})
TIME_RUNGS = frozenset({"self_attested", "witnessed"})
TIME_RUNG_RANK = {"self_attested": 0, "witnessed": 1}

# Open-items predicate verdict_class set (§5.4.4).
OPEN_ITEM_VERDICT_CLASSES = frozenset(
    {"deferred", "needs_decision", "hitl_dispatched", "escalated", "blocked"}
)


class InvariantError(ValueError):
    """A producer-side invariant the spec states a Producer MUST NOT violate."""


def derive_effect_mode(effect: Mapping[str, Any] | None) -> str:
    """Derive ``assurance.effect_mode`` from the Effect Record (§5.2).

    - no Effect Record / status "planned" -> "not_applicable"
      (planned asserts no execution; the planned carve). It sees no
      verdict: for an errored Capsule without an ``effect`` member the
      verifier derives "dispatched_unconfirmed" itself (§5.4.2);
    - status "confirmed" with a well-formed response_digest -> "confirmed";
      "confirmed" WITHOUT one demotes to "dispatched_unconfirmed" (the
      confirmed-effect binding failed — check 3 reports it as an error);
    - status "dispatched" / "failed" / "reverted" -> "dispatched_unconfirmed";
    - missing or unknown status -> "dispatched_unconfirmed" (never "confirmed").
    """
    if effect is None:
        return "not_applicable"
    status = effect.get("status")
    if status == "planned":
        return "not_applicable"
    if status == "confirmed":
        return "confirmed" if is_hex64(effect.get("response_digest")) else "dispatched_unconfirmed"
    # dispatched / failed / reverted / missing / unknown
    return "dispatched_unconfirmed"


@dataclass(frozen=True)
class ExpiryPolicy:
    """§5.4 expiry_policy (deferral dispositions only)."""

    ttl_seconds: int
    on_expiry: str

    def __post_init__(self) -> None:
        # "integer count of seconds, never a duration string" (§5.4). bool is an
        # int subclass but is not a count of seconds.
        if isinstance(self.ttl_seconds, bool) or not isinstance(self.ttl_seconds, int):
            raise InvariantError("expiry_policy.ttl_seconds MUST be an integer (§5.4)")
        if self.on_expiry not in ("expired", "escalated"):
            raise InvariantError("expiry_policy.on_expiry MUST be 'expired' or 'escalated' (§5.4)")


@dataclass(frozen=True)
class Disposition:
    """§5.4 disposition block. The honesty invariant and the closed approver enum
    are enforced here so a violating Capsule cannot be constructed."""

    decision: str
    approver: str
    human_disposed: bool = False
    authority: str | None = None
    verdict_class: str | None = None
    reason_digest: str | None = None
    expiry_policy: ExpiryPolicy | None = None

    def __post_init__(self) -> None:
        # decision is REQUIRED (§5.4) — a non-empty string. Defense-in-depth so a
        # directly-constructed Disposition(decision=None) also fails, not only the
        # strict parse path. (Registry-governed value; not enum-checked here.)
        if not isinstance(self.decision, str) or not self.decision:
            raise InvariantError("disposition.decision is REQUIRED and a non-empty string (§5.4)")
        # Closed approver enum (§5.4): an unknown approver value is not a
        # conforming Capsule.
        if self.approver not in VALID_APPROVERS:
            raise InvariantError(
                f"disposition.approver MUST be one of {sorted(VALID_APPROVERS)} "
                f"(§5.4); got {self.approver!r}"
            )
        if not isinstance(self.human_disposed, bool):
            raise InvariantError("disposition.human_disposed MUST be a boolean (§5.4)")
        if self.verdict_class == "failed":
            raise InvariantError("'failed' is an effect.status, never a verdict_class (§5.4)")
        if self.expiry_policy is not None and self.decision != "deferred":
            raise InvariantError("disposition.expiry_policy is for a deferral only (§5.4)")
        # Honesty invariant (§5.4): human_disposed=true REQUIRES approver "human".
        if self.human_disposed and self.approver != "human":
            raise InvariantError(
                "human_disposed=true REQUIRES approver='human' (§5.4); a producer "
                f"MUST NOT claim a human disposed what a {self.approver!r} did"
            )
        if self.reason_digest is not None and not is_hex64(self.reason_digest):
            raise InvariantError("disposition.reason_digest MUST be a 64-hex JSON-DIGEST (§5.4)")


@dataclass(frozen=True)
class EffectRecord:
    """§5.2 Effect Record. The confirmed-effect binding and the status/digest
    table are enforced at construction."""

    status: str
    type: str | None = None
    request_digest: str | None = None
    response_digest: str | None = None
    external_ref: str | None = None
    irreversibility_class: str | None = None
    effect_attestation: str | None = None

    def __post_init__(self) -> None:
        # status is REQUIRED (§5.2) — a non-empty string. Defense-in-depth so a
        # directly-constructed EffectRecord(status=None) fails with a structured
        # InvariantError rather than a downstream error.
        if not isinstance(self.status, str) or not self.status:
            raise InvariantError("effect.status is REQUIRED and a non-empty string (§5.2)")
        if self.status not in EFFECT_STATUSES:
            raise InvariantError(
                f"effect.status MUST be one of {sorted(EFFECT_STATUSES)} (§5.2); got {self.status!r}"
            )
        # The confirmed-effect invariant (§5.2): MUST NOT emit confirmed without a
        # well-formed response_digest over the observed response.
        if self.status == "confirmed" and not is_hex64(self.response_digest):
            raise InvariantError(
                "effect.status 'confirmed' REQUIRES a 64-hex response_digest over "
                "the observed response (§5.2 confirmed-effect invariant)"
            )
        # Status/digest table (§5.2).
        # A planned effect MAY carry request_digest: the request a decider is
        # asked to dispose (§5.2, §5.4.4 deferral binding rule).
        if self.status == "planned" and self.response_digest is not None:
            raise InvariantError(
                "effect.status 'planned': response_digest MUST be absent (§5.2)"
            )
        if self.status == "dispatched" and self.response_digest is not None:
            raise InvariantError(
                "effect.status 'dispatched': response_digest MUST be absent (§5.2)"
            )
        for name in ("request_digest", "response_digest"):
            v = getattr(self, name)
            if v is not None and not is_hex64(v):
                raise InvariantError(f"effect.{name} MUST be a 64-hex JSON-DIGEST when present")


@dataclass(frozen=True)
class AssuranceBlock:
    """§5.3 assurance object — three closed-enum modes plus the OPTIONAL,
    orthogonal cross_party_rung (§5.3 Cross-party assurance)."""

    attestation_mode: str
    effect_mode: str
    ledger_mode: str
    cross_party_rung: str | None = None

    def __post_init__(self) -> None:
        if self.attestation_mode not in ATTESTATION_MODES:
            raise InvariantError("assurance.attestation_mode invalid (§5.3)")
        if self.effect_mode not in EFFECT_MODES:
            raise InvariantError("assurance.effect_mode invalid (§5.3)")
        if self.ledger_mode not in LEDGER_MODES:
            raise InvariantError("assurance.ledger_mode invalid (§5.3)")
        if self.cross_party_rung is not None and self.cross_party_rung not in CROSS_PARTY_RUNGS:
            raise InvariantError("assurance.cross_party_rung invalid (§5.3 Cross-party assurance)")


@dataclass(frozen=True)
class CrossParty:
    """§5.3 Cross-party assurance evidence block. A producer MUST NOT claim a
    cross_party_rung this evidence does not support (enforced in verify.py,
    since this is the producer-side shape only)."""

    initiator_ref: str
    counterparty_ref: str | None = None
    correlator: str | None = None
    substantive: bool | None = None

    def __post_init__(self) -> None:
        if not is_hex64(self.initiator_ref):
            raise InvariantError(
                "cross_party.initiator_ref MUST be a 64-hex JSON-DIGEST (§5.3 Cross-party assurance)"
            )
        if self.counterparty_ref is not None and not is_hex64(self.counterparty_ref):
            raise InvariantError(
                "cross_party.counterparty_ref MUST be a 64-hex JSON-DIGEST when present (§5.3 Cross-party assurance)"
            )
        if self.counterparty_ref is not None and not self.correlator:
            raise InvariantError(
                "cross_party.correlator is REQUIRED when counterparty_ref is present (§5.3 Cross-party assurance)"
            )
        if self.counterparty_ref is None and (self.correlator is not None or self.substantive is not None):
            raise InvariantError(
                "cross_party.correlator and .substantive are meaningful only when "
                "counterparty_ref is present (§5.3 Cross-party assurance)"
            )


@dataclass(frozen=True)
class Chain:
    """§5.4.4 chain block {parent_capsule_id, relation}. relation is
    registry-governed; an unknown value is informational (not rejected), so it is
    NOT enum-checked here."""

    parent_capsule_id: str
    relation: str

    def __post_init__(self) -> None:
        if not is_hex64(self.parent_capsule_id):
            raise InvariantError("chain.parent_capsule_id MUST be a 64-hex capsule_id (§5.1, §5.4.4)")
        if not isinstance(self.relation, str) or not self.relation:
            raise InvariantError("chain.relation MUST be a non-empty string")


@dataclass(frozen=True)
class ProvenanceMode:
    """§5.3(bis) provenance_mode block — a MODE on the ordinary Capsule, not a
    distinct record type. mode='backfilled' REQUIRES the four companion
    fields; time_rung is meaningful only when mode='backfilled'. The
    time_rung overclaim discipline (§9 xref support) needs the sibling
    references[] block and is enforced in verify.py, not here."""

    mode: str
    source_ref: ReferenceEntry | None = None
    source_asserted_at: str | None = None
    import_batch: str | None = None
    imported_at: str | None = None
    time_rung: str | None = None

    def __post_init__(self) -> None:
        if self.mode not in PROVENANCE_MODES:
            raise InvariantError(
                f"provenance_mode.mode MUST be one of {sorted(PROVENANCE_MODES)} "
                f"(§5.3(bis) Provenance mode); got {self.mode!r}"
            )
        companions = {
            "source_ref": self.source_ref,
            "source_asserted_at": self.source_asserted_at,
            "import_batch": self.import_batch,
            "imported_at": self.imported_at,
        }
        if self.mode == "backfilled":
            missing = [name for name, v in companions.items() if v is None]
            if missing:
                raise InvariantError(
                    "provenance_mode.mode='backfilled' REQUIRES source_ref, "
                    "source_asserted_at, import_batch, and imported_at "
                    f"(§5.3(bis) Provenance mode); missing {missing}"
                )
        else:
            present = [name for name, v in companions.items() if v is not None]
            if present or self.time_rung is not None:
                raise InvariantError(
                    "provenance_mode.source_ref/.source_asserted_at/"
                    ".import_batch/.imported_at/.time_rung are meaningful "
                    "only when mode='backfilled' (§5.3(bis) Provenance mode); "
                    f"present with mode={self.mode!r}: "
                    f"{present + (['time_rung'] if self.time_rung is not None else [])}"
                )
        if self.time_rung is not None and self.time_rung not in TIME_RUNGS:
            raise InvariantError(
                f"provenance_mode.time_rung MUST be one of {sorted(TIME_RUNGS)} "
                f"(§5.3(bis) Provenance mode); got {self.time_rung!r}"
            )
        for name in ("source_asserted_at", "import_batch", "imported_at"):
            v = companions[name]
            if v is not None and (not isinstance(v, str) or not v):
                raise InvariantError(
                    f"provenance_mode.{name} MUST be a non-empty string when present "
                    "(§5.3(bis) Provenance mode)"
                )


@dataclass(frozen=True)
class LogCoordinates:
    """§5.5.5 references[] entry log_coordinates — an upgrade, not a second
    identity: present as a unit (all three members) when the cited record has
    been registered to an append-only log a verifier can consult.
    ``inclusion_proof`` is opaque; Class 1 records it as structural only and
    MUST NOT treat it as independently verified (§5.5.5), so it is not typed
    or validated here beyond presence, mirroring the Go verifier's checks."""

    log_id: Any
    leaf_index: Any
    inclusion_proof: Any

    def __post_init__(self) -> None:
        for name in ("log_id", "leaf_index", "inclusion_proof"):
            if getattr(self, name) is None:
                raise InvariantError(
                    f"reference.log_coordinates.{name} is REQUIRED when "
                    "log_coordinates is present (§5.5.5)"
                )


@dataclass(frozen=True)
class ReferenceEntry:
    """§5.5.5 references[] entry — a CPB typed digest reference to a record
    outside this Capsule's own `chain` scope. `type`/`digest_alg`/`digest`
    identify the cited record; only the `agent-action-capsule`/`SHA-256`
    self-identity context constrains `digest` to 64-lowercase-hex — CPB owns
    digest representation and comparison context for every other type/algorithm
    combination, so a foreign reference stays open and is not constrained here.
    `citation_purpose` is registry-governed (§12); an unknown value is
    informational, so it is NOT enum-checked here, mirroring `chain.relation`.
    The "MUST NOT duplicate chain.parent_capsule_id" boundary rule needs the
    sibling `chain` block and is enforced at `Capsule.__post_init__` instead."""

    type: str
    digest_alg: str
    digest: str
    citation_purpose: str | None = None
    log_coordinates: LogCoordinates | None = None
    # §5.5.5 retention declaration: {declarant, retained_until, not_retained_after}.
    # Its form is Class 1's check, which Capsule.seal() runs.
    retention: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        for name in ("type", "digest_alg", "digest"):
            v = getattr(self, name)
            if not isinstance(v, str) or not v:
                raise InvariantError(f"reference.{name} MUST be a non-empty string (§5.5.5)")
        if self.type == "agent-action-capsule" and self.digest_alg == "SHA-256" and not is_hex64(self.digest):
            raise InvariantError(
                "reference.digest MUST be an AAC Capsule ID (64-hex) for "
                "agent-action-capsule/SHA-256 (§5.5.5)"
            )
        if self.citation_purpose is not None and (
            not isinstance(self.citation_purpose, str) or not self.citation_purpose
        ):
            raise InvariantError("reference.citation_purpose MUST be a non-empty string when present (§5.5.5)")


@dataclass(frozen=True)
class ConstraintRecord:
    """§8.1 Constraint Record — the public verdict of one deterministic check.
    Represented as data only; manifest-aware checking is Class 2 (out of scope)."""

    id: str
    result: str
    severity: str | None = None
    blocking: bool | None = None
    check_type: str | None = None
    method: str | None = None
    evidence_digest: str | None = None

    def __post_init__(self) -> None:
        # A bare name has the seeded names' form; a namespaced one has its own (§8.1).
        for name in ("id", "check_type", "method"):
            v = getattr(self, name)
            if (name == "id" or v is not None) and (not isinstance(v, str) or not _CONSTRAINT_NAME.fullmatch(v)):
                raise InvariantError(
                    f"constraint.{name} MUST be lowercase snake_case, or namespaced with a URI "
                    f"or a reverse-DNS prefix (§8.1); got {v!r}"
                )
        if self.result not in ("pass", "fail", "n/a"):
            raise InvariantError("constraint.result MUST be 'pass', 'fail', or 'n/a' (§8.1)")
        if self.evidence_digest is not None and not is_hex64(self.evidence_digest):
            raise InvariantError("constraint.evidence_digest MUST be a 64-hex JSON-DIGEST when present")


@dataclass(frozen=True)
class ModelAttestation:
    """Model identity and compute-context block — committed to capsule_id.

    All fields enter the canonical capsule form and therefore the capsule_id
    digest. model_id and provider are optional: a compute-only block (no model
    identity) is valid for producers that cannot name the model but still want
    to commit I/O digests. When present, model_id and provider MUST appear
    together (both or neither).

    compute_attestation is best-effort from inference metadata:
    {"agent_input_digest": "...", "agent_output_digest": "...", "runtime": "..."}.
    Absent when the runtime does not surface this information.
    """

    model_id: str | None = None
    provider: str | None = None
    compute_attestation: dict | None = None

    def __post_init__(self) -> None:
        # model_id and provider MUST appear together when either is given.
        if (self.model_id is None) != (self.provider is None):
            raise InvariantError(
                "model_attestation.model_id and .provider MUST both be present "
                "or both absent — supply both or neither"
            )
        if self.model_id is not None and (not isinstance(self.model_id, str) or not self.model_id):
            raise InvariantError("model_attestation.model_id MUST be a non-empty string")
        if self.provider is not None and (not isinstance(self.provider, str) or not self.provider):
            raise InvariantError("model_attestation.provider MUST be a non-empty string")
        if self.compute_attestation is not None and not isinstance(self.compute_attestation, dict):
            raise InvariantError("model_attestation.compute_attestation MUST be an object when present")


@dataclass(frozen=True)
class SelfReportedReasoning:
    """Self-reported reasoning trace — §-02 first-class layer.

    A digest of the CoT or reasoning content that produced this action.
    Explicitly self-reported and unattested: the producer asserts the digest,
    and CoT faithfulness is not verifiable (models are known to produce
    unfaithful CoT). Distinct from disposition.reason_digest (the gate's
    verdict rationale) and from domain='reasoning' (a standalone reasoning
    capsule rather than an action capsule).

    Committed to capsule_id so any post-seal tamper is detectable.
    """

    digest: str

    def __post_init__(self) -> None:
        if not is_hex64(self.digest):
            raise InvariantError("self_reported_reasoning.digest MUST be a 64-hex JSON-DIGEST (§-02)")
