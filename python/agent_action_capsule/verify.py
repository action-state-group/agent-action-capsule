# SPDX-License-Identifier: BSD-3-Clause
"""Class 1 verifier (§6).

A verifier validates a Capsule from its own bytes without trusting the producer.
It MUST return a structured result and never throw (§6); a single ``ok`` boolean
gates trust in every other reported field; findings are reported in a fixed
order. Unknown registry values are informational and never a rejection (§4, §12).

This is the Class 1 surface only. Substrate verification (the COSE_Sign1
signature, registration, the Receipt's inclusion proof) is the SCITT/COSE
substrate's, by reference (§6) and is not performed here; consequently this
payload verifier never derives ``anchored`` and reports a claimed ``anchored``
mode as an unverifiable overclaim (§5.3, §registration). Class 2 / manifest-aware
verification (§8.2) is out of scope.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from .canonical import (
    CANONICALIZATION_JCS,
    MAX_SAFE_INTEGER,
    FloatInDigestError,
    UnsafeIntegerError,
    compute_capsule_id,
    too_deep,
)
from .contracts import (
    CROSS_PARTY_RUNG_RANK,
    DIGEST_HEX_LENGTHS,
    DOMAIN_VALUES,
    LEDGER_MODE_RANK,
    NEVER_DISPATCH_VERDICT_CLASSES,
    OPEN_ITEM_VERDICT_CLASSES,
    PROVENANCE_MODES,
    PROVENANCE_VALUES,
    TIME_RUNGS,
    VALID_APPROVERS,
    derive_effect_mode,
    is_hex64,
    is_reference_digest,
    is_rfc3339,
    is_source_time,
)
from .registries import load_registries

__all__ = ["Finding", "VerificationResult", "verify", "verify_store"]


# The artifact types this profile declares (§5.5.5): a Capsule, named by its
# Capsule ID, and a Re-anchor Statement, named by its JCS digest. Every other
# ``type`` in a ``references`` entry needs a declaration a deployment or citing
# profile names.
AAC_ARTIFACT_TYPE = "agent-action-capsule"
REANCHOR_ARTIFACT_TYPE = "agent-action-capsule-reanchor"
AAC_ARTIFACT_TYPES = (AAC_ARTIFACT_TYPE, REANCHOR_ARTIFACT_TYPE)

REQUIRED_FIELDS = (
    "spec_version",
    "format_version",
    "capsule_id",
    "action_id",
    "action_type",
    "operator",
    "developer",
    "timestamp",
)

# effect_mode ordering for overclaim detection (§5.3): "confirmed" is the only
# upgrade; not_applicable and dispatched_unconfirmed are not ordered above one
# another (a never-dispatch verdict needs not_applicable; that is check 4, not an
# overclaim).
_EFFECT_MODE_RANK = {"not_applicable": 0, "dispatched_unconfirmed": 0, "confirmed": 1}
_ATTESTATION_RANK = {"self_attested": 0, "anchored": 1}


def _derive_cross_party_rung(cross_party: Mapping[str, Any] | None) -> str | None:
    """Derive assurance.cross_party_rung (§5.3 Cross-party assurance) from the
    top-level cross_party evidence block alone — a structural check over the
    block's own bytes, never a dereference of the digests it cites (mirrors how
    ledger_mode "chained" is derived from chain-block presence, §5.3)."""
    if cross_party is None:
        return None
    counterparty_ref = cross_party.get("counterparty_ref")
    correlator = cross_party.get("correlator")
    if not is_hex64(counterparty_ref) or not isinstance(correlator, str) or not correlator:
        return "unilateral_fallback"
    return "full_bilateral" if cross_party.get("substantive") is True else "acknowledged_receipt"

# Which capsule field maps to which registry, for the unknown-value check (§6 #8).
_REGISTRY_FIELDS = (
    ("verdict_class", ("disposition", "verdict_class")),
    ("disposition.decision", ("disposition", "decision")),
    ("effect.type", ("effect", "type")),
    ("irreversibility_class", ("effect", "irreversibility_class")),
    ("effect_attestation", ("effect", "effect_attestation")),
    ("chain.relation", ("chain", "relation")),
)

# String-typed members of the blocks, in check-1 emission order. A value of
# any other JSON type (a number, a boolean, null, a list, an object) fails
# check 1 ("REQUIRED fields present and typed", §6). The never-reject rule for
# unregistered values (§4, §12) covers well-typed strings only: a list where a
# string belongs is a type error, not an unknown value. The top-level epoch_id
# and decision_id are checked the same way, just before these. disposition.authority is not
# here: §5.4 types it only as "an opaque reference", not as a string.
_STRING_MEMBERS = (
    ("disposition", "decision"),
    ("disposition", "verdict_class"),
    ("disposition", "reason_digest"),
    ("effect", "status"),
    ("effect", "type"),
    ("effect", "irreversibility_class"),
    ("effect", "effect_attestation"),
    ("effect", "external_ref"),
    ("effect", "request_digest"),
    ("effect", "response_digest"),
    ("chain", "relation"),
    ("cross_party", "correlator"),
    ("assurance", "effect_mode"),
    ("assurance", "attestation_mode"),
    ("assurance", "ledger_mode"),
    ("assurance", "cross_party_rung"),
    ("provenance_mode", "source_asserted_at"),
    ("provenance_mode", "import_batch"),
    ("provenance_mode", "imported_at"),
)

# String-typed members of a constraints[] entry (§8.1), checked the same way.
_CONSTRAINT_STRING_MEMBERS = ("id", "check_type", "method", "evidence_digest")

# String-typed members of a references[] entry's retention object (§5.5.5),
# checked the same way, in this order, within each entry's findings.
_RETENTION_STRING_MEMBERS = ("declarant", "retained_until", "not_retained_after")
_RETENTION_BOUNDS = ("retained_until", "not_retained_after")


def _retention_findings(retention: Any, path: str) -> list:
    """Check-1 findings for a references[] entry's retention (§5.5.5), in order:
    the object itself, its REQUIRED declarant (absent or null is missing, as for
    disposition.approver), the type of each member, the RFC 3339 form of each
    bound, and at least one bound."""
    if not isinstance(retention, Mapping):
        return [Finding("field_not_object", f"{path} MUST be a JSON object when present (§5.5.5)", check=1)]
    findings = []
    for fld in _RETENTION_STRING_MEMBERS:
        value = retention.get(fld)
        if fld == "declarant" and value is None:
            findings.append(Finding("missing_required_field", f"{path}.declarant is REQUIRED (§5.5.5)", check=1))
        elif fld in retention and not isinstance(value, str):
            findings.append(Finding("field_not_string", f"{path}.{fld} MUST be a string when present (§5.5.5)", check=1))
        elif fld in _RETENTION_BOUNDS and fld in retention and not is_rfc3339(value):
            findings.append(Finding("field_not_rfc3339", f"{path}.{fld} MUST be an RFC 3339 date-time (§5.5.5)", check=1))
    if not any(bound in retention for bound in _RETENTION_BOUNDS):
        findings.append(Finding(
            "retention_empty", f"{path} MUST carry retained_until or not_retained_after (§5.5.5)", check=1
        ))
    return findings


def _declared_retention(capsule: Mapping[str, Any]) -> list[dict[str, Any]]:
    """:attr:`VerificationResult.declared_retention` of ``capsule``."""
    refs = capsule.get("references")
    if capsule.get("format_version") != "4" or not isinstance(refs, list):
        return []
    return [
        {"reference": i, **{fld: ref["retention"][fld] for fld in _RETENTION_STRING_MEMBERS if fld in ref["retention"]}}
        for i, ref in enumerate(refs)
        if isinstance(ref, Mapping) and "retention" in ref and not _retention_findings(ref["retention"], "")
    ]


@dataclass(frozen=True)
class Finding:
    """One structured verification finding.

    ``severity``: 'error' gates ``ok``; 'warning' is a non-gating defensive flag
    (e.g. the disposition-honesty assert of §6, which is structurally guaranteed
    at construction and is NOT a live gating check); 'info' is advisory.
    ``check``: the §6 Class-1 check number (1..8) the finding belongs to, or None
    for the defensive/structural-pre-checks that are not in the §6 enumeration.

    ``detail`` can repeat text from the record as it is, control characters
    included: escape them before you print it.
    """

    code: str
    detail: str
    severity: str = "error"
    check: int | None = None

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return f"[{self.severity}] check {self.check} {self.code}: {self.detail}"


@dataclass
class VerificationResult:
    ok: bool
    findings: list[Finding] = field(default_factory=list)
    assurance: dict[str, Any] = field(default_factory=dict)
    capsule_id: str | None = None
    # What the record says a named party undertakes about how long a cited item
    # is kept, as carried (§5.5.5). The verifier checked only that each value
    # is a string and each bound an RFC 3339 date-time, never that the promise
    # is or will be kept. One entry per
    # references[] entry with a well-formed retention object: its position as
    # "reference", and the declarant, retained_until and not_retained_after it
    # has. A malformed one is in findings instead, and a member the draft does
    # not name is left out. The strings are the record's own, control
    # characters included: escape them before you print them.
    declared_retention: list[dict[str, Any]] = field(default_factory=list)

    @property
    def errors(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "error"]


def _obj(capsule: Mapping[str, Any], key: str) -> Mapping[str, Any] | None:
    v = capsule.get(key)
    return v if isinstance(v, Mapping) else None


def _digest_form_error(ref: Mapping[str, Any]) -> str | None:
    """What a typed digest of an artifact type this profile declares lacks:
    the length its ``digest_alg`` fixes, in lower-case hex. None for a foreign
    type, and for a digest_alg this document does not define, which names a
    different target (Digest as identity), not a malformed entry."""
    ref_type, digest_alg, digest = ref.get("type"), ref.get("digest_alg"), ref.get("digest")
    if (
        ref_type not in AAC_ARTIFACT_TYPES or not isinstance(digest_alg, str) or digest_alg not in DIGEST_HEX_LENGTHS
        or not isinstance(digest, str) or not digest or is_reference_digest(digest, digest_alg)
    ):
        return None
    return f"digest MUST be {DIGEST_HEX_LENGTHS[digest_alg]} lowercase hex for {ref_type}/{digest_alg}"


def _reference_findings(
    capsule: Mapping[str, Any], registries: Mapping[str, frozenset]
) -> list[Finding]:
    """§5.5.5 ``references[]`` findings, over raw bytes, without resolving cited
    artifacts. CPB owns digest representation and comparison context, so a
    foreign reference is never constrained to AAC's SHA-256 hex encoding. Log
    coordinates are recorded claims only; Class 1 never authenticates their
    inclusion proofs. Mirrors the Go verifier's ``referenceFindings`` 1:1,
    including which §6 check each finding is attributed to (checks 1, 6, 8) so
    callers can splice these findings into the same fixed check order."""
    if capsule.get("format_version") != "4":
        return []
    if "references" not in capsule:
        return []
    raw = capsule["references"]
    if not isinstance(raw, list):
        return [Finding("references_malformed", "references MUST be an array (§5.5.5)", check=1)]
    findings: list[Finding] = []
    chain = _obj(capsule, "chain")
    parent = chain.get("parent_capsule_id") if chain else None
    known_purposes = registries.get("citation_purpose", frozenset())
    for i, raw_ref in enumerate(raw):
        path = f"references[{i}]"
        ref = raw_ref if isinstance(raw_ref, Mapping) else None
        if ref is None:
            findings.append(Finding("reference_malformed", f"{path} MUST be an object (§5.5.5)", check=1))
            continue
        for fld in ("type", "digest_alg", "digest"):
            value = ref.get(fld)
            if not isinstance(value, str) or not value:
                findings.append(Finding(
                    "reference_malformed", f"{path}.{fld} MUST be a non-empty string (§5.5.5)", check=1
                ))
        # Compare only a known AAC identity context, never equal-looking digests
        # belonging to a different artifact type or hash algorithm (CPB §7).
        digest, digest_alg, ref_type = ref.get("digest"), ref.get("digest_alg"), ref.get("type")
        well_formed = all(isinstance(v, str) and v for v in (ref_type, digest_alg, digest))
        form_error = _digest_form_error(ref)
        if form_error is not None:
            findings.append(Finding("reference_malformed", f"{path}.{form_error} (§5.5.5)", check=1))
        if ref_type == AAC_ARTIFACT_TYPE and digest_alg == "SHA-256":
            if isinstance(parent, str) and parent != "" and digest == parent:
                findings.append(Finding(
                    "reference_duplicates_chain_parent",
                    f"{path} duplicates chain.parent_capsule_id (§5.5.5)",
                    check=6,
                ))
        # This verifier accepts only AAC's own artifact types and never discovers
        # one from a registry snapshot (CPB Cross-Profile Comparability). Only a
        # well-formed reference is Unresolved; a malformed one is check 1's.
        if well_formed and ref_type not in AAC_ARTIFACT_TYPES:
            findings.append(Finding(
                "reference_type_unresolved",
                f"{path}.type is not agent-action-capsule or agent-action-capsule-reanchor, the artifact types this verifier accepts; Unresolved (cause: context), informational, not rejected (§5.5.5)",
                severity="info", check=8,
            ))
        if "citation_purpose" in ref:
            purpose = ref.get("citation_purpose")
            if not isinstance(purpose, str) or not purpose:
                findings.append(Finding(
                    "reference_malformed", f"{path}.citation_purpose MUST be a non-empty string (§5.5.5)", check=1
                ))
            elif purpose not in known_purposes:
                findings.append(Finding(
                    "unknown_registry_value",
                    f"{path}.citation_purpose is not seeded; informational, not rejected (§12)",
                    severity="info", check=8,
                ))
        if "retention" in ref:
            findings.extend(_retention_findings(ref["retention"], f"{path}.retention"))
        if "log_coordinates" in ref:
            coordinates = ref.get("log_coordinates")
            if not isinstance(coordinates, Mapping):
                findings.append(Finding(
                    "reference_log_coordinates_malformed", f"{path}.log_coordinates MUST be an object (§5.5.5)", check=1
                ))
                continue
            for fld in ("log_id", "leaf_index", "inclusion_proof"):
                if fld not in coordinates or coordinates.get(fld) is None:
                    findings.append(Finding(
                        "reference_log_coordinates_malformed",
                        f"{path}.log_coordinates requires {fld} (§5.5.5)",
                        check=1,
                    ))
                elif fld == "leaf_index" and not _is_integer(coordinates[fld]):
                    findings.append(Finding(
                        "reference_log_coordinates_malformed",
                        f"{path}.log_coordinates.leaf_index MUST be a JSON integer (§5.5.5)",
                        check=1,
                    ))
    return findings


# At most this many ``float_in_digest_field`` (and, separately,
# ``unsafe_integer_in_digest_field``) findings are reported; the verdict needs
# only one. Each quotes at most _MAX_PATH_CHARS characters of its path, then
# "...". The Rust, Go and TS verifiers use the same limits.
_MAX_PATH_FINDINGS = 64
_MAX_PATH_CHARS = 256

_END = object()


def _is_integer(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _typed_member_findings(capsule: Mapping[str, Any]) -> list[Finding]:
    """Check-1 findings for the typed members that are not strings directly in a
    block: cross_party.substantive, disposition.expiry_policy and each
    constraints[] entry, in this order. An absent member is not reported."""
    findings: list[Finding] = []

    def check(holder: Mapping[str, Any], member: str, path: str, typed: bool, code: str, what: str, section: str) -> None:
        if member in holder and not typed:
            findings.append(Finding(code, f"{path}.{member} MUST be {what} when present ({section})", check=1))

    cross_party = _obj(capsule, "cross_party")
    if cross_party is not None:
        check(cross_party, "substantive", "cross_party", isinstance(cross_party.get("substantive"), bool),
              "field_not_bool", "a boolean", "§5.3")
    disposition = _obj(capsule, "disposition")
    if disposition is not None and "expiry_policy" in disposition:
        policy = disposition["expiry_policy"]
        if isinstance(policy, Mapping):
            path = "disposition.expiry_policy"
            check(policy, "ttl_seconds", path, _is_integer(policy.get("ttl_seconds")),
                  "field_not_integer", "a JSON integer", "§5.4")
            check(policy, "on_expiry", path, isinstance(policy.get("on_expiry"), str),
                  "field_not_string", "a string", "§5.4")
        else:
            check(disposition, "expiry_policy", "disposition", False, "field_not_object", "a JSON object", "§5.4")
    constraints = capsule.get("constraints")
    for i, entry in enumerate(constraints if isinstance(constraints, list) else ()):
        path = f"constraints[{i}]"
        if not isinstance(entry, Mapping):
            findings.append(Finding("field_not_object", f"{path} MUST be a JSON object (§8.1)", check=1))
            continue
        for member in _CONSTRAINT_STRING_MEMBERS:
            check(entry, member, path, isinstance(entry.get(member), str), "field_not_string", "a string", "§8.1")
        check(entry, "blocking", path, isinstance(entry.get("blocking"), bool), "field_not_bool", "a boolean", "§8.1")
    return findings


def _is_float(v: Any) -> bool:
    return isinstance(v, float)


def _is_unsafe_int(v: Any) -> bool:
    # Integers outside the IEEE-754-double safe range are a digest-reproducibility
    # hazard (see canonical.MAX_SAFE_INTEGER). bool is an int subclass but is
    # never a numeric value here.
    return isinstance(v, int) and not isinstance(v, bool) and (v > MAX_SAFE_INTEGER or v < -MAX_SAFE_INTEGER)


def _children(v: Any) -> Iterator[tuple[str | int, Any]] | None:
    # Object members in code point order of their keys: the Rust and Go byte
    # order, so a capped list is the same prefix in every implementation.
    if isinstance(v, Mapping):
        return ((str(k), v[k]) for k in sorted(v, key=str))
    if isinstance(v, (list, tuple)):
        return enumerate(v)
    return None


def _number_paths(v: Any, matches: Callable[[Any], bool], limit: int, max_chars: int) -> list[str]:
    """The first ``limit`` JSON paths at which ``matches`` holds, each cut to
    ``max_chars`` characters followed by ``...``.

    Depth-first without recursion, keeping only the step (key or index) of each
    open container: a path is written only for a number that matches, so the
    work is linear in the input plus the paths returned.
    """
    out: list[str] = []
    if limit <= 0:
        return out
    root = _children(v)
    if root is None:
        return [_join([], max_chars)] if matches(v) else out
    # Each open container with its id. An in-memory value can contain itself,
    # which JSON cannot; it is refused rather than walked forever.
    stack = [(root, id(v))]
    open_ids = {id(v)}
    steps: list[str | int] = []  # steps[i] reached stack[i + 1]
    while stack:
        nxt = next(stack[-1][0], _END)
        if nxt is _END:
            open_ids.discard(stack.pop()[1])
            if steps:
                steps.pop()
            continue
        step, child = nxt
        kids = _children(child)
        if kids is not None:
            if id(child) in open_ids:
                raise ValueError("value contains itself")
            stack.append((kids, id(child)))
            open_ids.add(id(child))
            steps.append(step)
        elif matches(child):
            steps.append(step)
            out.append(_join(steps, max_chars))
            steps.pop()
            if len(out) >= limit:
                break
    return out


def _join(steps: list[str | int], max_chars: int) -> str:
    """``a.b[0]`` from its steps; past ``max_chars`` characters the rest is
    dropped and ``...`` marks the cut."""
    text = ""
    for step in steps:
        room = max_chars - len(text)
        if isinstance(step, int):
            piece = f"[{step}]"
        else:
            # Slice first, so a huge key is not copied whole for each finding.
            piece = ("." if text else "") + step[: room + 1]
        if len(piece) > room:
            return text + piece[:room] + "..."
        text += piece
    return text or "<root>"


def _text(v: Any) -> str | None:
    """``v`` when it is a string, else ``None``. Closed sets are looked up by
    string only: a list or an object is unhashable, and looking one up in a
    ``frozenset`` or ``dict`` raises instead of answering "not a member"."""
    return v if isinstance(v, str) else None


# Parent classes whose `supersedes` child is bound to the parent's action
# (§5.4.4 deferral binding rule): the open-item classes plus `expired`.
_DEFERRAL_BINDING_PARENT_CLASSES = OPEN_ITEM_VERDICT_CLASSES | {"expired"}

# The check-6 error codes of the deferral binding rule; a child carrying any of
# them does not close its parent (§5.4.4).
DEFERRAL_BINDING_CODES = frozenset({
    "supersedes_action_mismatch",
    "supersedes_effect_type_mismatch",
    "supersedes_request_digest_mismatch",
})


def _verdict_class(capsule: Mapping[str, Any]) -> str | None:
    """disposition.verdict_class when it is a string; a mistyped value is a
    check-1 failure on its own Capsule and binds nothing here."""
    disposition = capsule.get("disposition")
    value = disposition.get("verdict_class") if isinstance(disposition, Mapping) else None
    return value if isinstance(value, str) else None


def _store_capsule(entries: Iterable[Mapping[str, Any]], capsule_id: str) -> Mapping[str, Any] | None:
    """The first Capsule in ``entries`` that recomputes to ``capsule_id`` (check
    2's profile and digest). A carried capsule_id alone never selects a Capsule,
    so a forged copy cannot stand in for the real one (§5.4.4)."""
    for item in entries:
        if item.get("capsule_id") != capsule_id:
            continue
        if item.get("format_version") != "4" or item.get("canonicalization_id") != CANONICALIZATION_JCS:
            continue
        # A value that contains itself would never finish canonicalizing.
        if too_deep(item):
            continue
        try:
            if compute_capsule_id(dict(item)) == capsule_id:
                return item
        except Exception:  # noqa: BLE001 -- an uncomputable candidate is not the parent
            continue
    return None


class _StoreIndex:
    """A store read by ``capsule_id`` for check 6 and every later use of a chain
    parent, built once per call.

    An object entry is the parent only when its ``capsule_id`` recomputes from
    its content; its other findings are its own result's. A bare id string is
    accepted as asserted by the caller.
    """

    def __init__(self, store: Iterable[Any]) -> None:
        self._objects: dict[str, list[Mapping[str, Any]]] = {}
        self._asserted: set[str] = set()
        self._checked: dict[str, Mapping[str, Any] | None] = {}
        for item in store:
            if isinstance(item, Mapping):
                cid = item.get("capsule_id")
                if isinstance(cid, str):
                    self._objects.setdefault(cid, []).append(item)
            elif isinstance(item, str):
                self._asserted.add(item)

    def capsule(self, capsule_id: str) -> Mapping[str, Any] | None:
        """The first object entry that recomputes to ``capsule_id``, or
        ``None``. Each id is checked once."""
        if capsule_id not in self._checked:
            self._checked[capsule_id] = _store_capsule(self._objects.get(capsule_id, ()), capsule_id)
        return self._checked[capsule_id]

    def parent_error(self, capsule_id: str) -> str | None:
        """``None`` when ``capsule_id`` resolves, else the check-6 error code:
        ``chain_parent_invalid`` when the store holds it only as objects that do
        not recompute to it, ``chain_parent_missing`` when it does not name it."""
        if capsule_id in self._asserted or self.capsule(capsule_id) is not None:
            return None
        return "chain_parent_invalid" if capsule_id in self._objects else "chain_parent_missing"


def _effect_anchor(
    parent: Mapping[str, Any], index: _StoreIndex
) -> tuple[Mapping[str, Any] | None, bool]:
    """The Effect Record farthest up the bound path from ``parent`` (§5.4.4), and
    whether the walk reached the end of that path. The walk is incomplete when
    an earlier Capsule is known only by an identifier or does not recompute."""
    seen: set[str] = set()
    anchor: Mapping[str, Any] | None = None
    node: Mapping[str, Any] = parent
    while _verdict_class(node) in _DEFERRAL_BINDING_PARENT_CLASSES:
        effect = node.get("effect")
        if isinstance(effect, Mapping):
            anchor = effect
        chain = node.get("chain")
        if not isinstance(chain, Mapping) or chain.get("relation") != "supersedes":
            break
        up = chain.get("parent_capsule_id")
        if not isinstance(up, str) or up in seen:
            break
        seen.add(up)
        upper = index.capsule(up)
        if upper is None:
            return anchor, False
        node = upper
    return anchor, True


def _deferral_binding_findings(
    capsule: Mapping[str, Any], parent: Mapping[str, Any], index: _StoreIndex
) -> list[Finding]:
    """§5.4.4 deferral binding rule for a `supersedes` child over ``parent``.

    Runs only when the parent's verdict_class is an open-item class or
    `expired`. Comparisons are made only on string values; a mistyped field is
    already a check-1 failure on the Capsule that carries it."""
    parent_class = _verdict_class(parent)
    if parent_class not in _DEFERRAL_BINDING_PARENT_CLASSES:
        return []
    findings: list[Finding] = []
    parent_action = parent.get("action_id")
    child_action = capsule.get("action_id")
    if isinstance(parent_action, str) and child_action != parent_action:
        findings.append(Finding(
            "supersedes_action_mismatch",
            f"supersedes over a {parent_class} parent MUST carry the parent's action_id "
            f"{parent_action!r}; found {child_action!r} (§5.4.4 deferral binding rule)",
            check=6,
        ))
    effect = capsule.get("effect")
    child_effect = effect if isinstance(effect, Mapping) else None
    if _verdict_class(capsule) != "executed" and child_effect is None:
        return findings
    anchor, complete = _effect_anchor(parent, index)
    if not complete:
        findings.append(Finding(
            "deferral_binding_not_evaluated",
            "an earlier Capsule on the bound supersedes path is in the store only as an "
            "identifier or does not recompute; the effect binding was not evaluated (§5.4.4)",
            severity="info", check=6,
        ))
        return findings
    if anchor is None:
        return findings
    child_effect = child_effect or {}
    anchor_type = anchor.get("type")
    if isinstance(anchor_type, str) and child_effect.get("type") != anchor_type:
        findings.append(Finding(
            "supersedes_effect_type_mismatch",
            f"effect.type MUST equal {anchor_type!r}, the first Effect Record up the "
            "supersedes chain (§5.4.4 deferral binding rule)",
            check=6,
        ))
    anchor_request = anchor.get("request_digest")
    if isinstance(anchor_request, str) and child_effect.get("request_digest") != anchor_request:
        findings.append(Finding(
            "supersedes_request_digest_mismatch",
            f"effect.request_digest MUST equal {anchor_request}, the first Effect Record "
            "up the supersedes chain (§5.4.4 deferral binding rule)",
            check=6,
        ))
    return findings


def verify(
    capsule: Any,
    *,
    store: Iterable[Any] | None = None,
    registries: Mapping[str, frozenset] | None = None,
) -> VerificationResult:
    """Run Class 1 verification (§6) over a single Capsule. Never raises.

    ``store`` is what check 6 resolves the chain parent in. An object in it
    counts as the parent only when its ``capsule_id`` recomputes from its
    content (``chain_parent_invalid`` otherwise). A bare id string in the store
    is accepted as asserted by the caller.
    """
    return _verify_one(capsule, store, None, registries)


def _verify_one(
    capsule: Any,
    store: Iterable[Any] | None,
    index: _StoreIndex | None,
    registries: Mapping[str, frozenset] | None,
) -> VerificationResult:
    """:func:`verify`, taking an ``index`` already built over the store."""
    findings: list[Finding] = []
    # Refused before any check walks it, as Go, TypeScript and Rust refuse it.
    if too_deep(capsule):
        findings.append(Finding("verifier_internal_error", "Capsule is nested too deeply or contains itself"))
        return VerificationResult(ok=False, findings=findings)
    try:
        if index is None and store is not None:
            index = _StoreIndex(store)
        return _verify(capsule, findings, index, registries)
    except Exception as exc:  # never throw (§6)
        findings.append(Finding("verifier_internal_error", repr(exc)))
        return VerificationResult(ok=False, findings=findings)


def _verify(capsule, findings, index, registries) -> VerificationResult:
    if registries is None:
        registries = load_registries()

    if not isinstance(capsule, Mapping):
        findings.append(Finding("not_an_object", "Capsule is not a JSON object", check=1))
        return VerificationResult(ok=False, findings=findings)

    effect = _obj(capsule, "effect")
    disposition = _obj(capsule, "disposition")
    chain = _obj(capsule, "chain")
    cross_party = _obj(capsule, "cross_party")

    # References contribute to checks 1, 6 and 8; bucket by check so they can
    # be spliced into the same fixed check order as the rest of the verifier.
    reference_checks: dict[int, list[Finding]] = {}
    for finding in _reference_findings(capsule, registries):
        if finding.check is not None:
            reference_checks.setdefault(finding.check, []).append(finding)

    # ---- Check 1: Structural ------------------------------------------------
    for fld in REQUIRED_FIELDS:
        if fld not in capsule:
            findings.append(Finding("missing_required_field", f"{fld} is REQUIRED (§5.1)", check=1))
        elif not isinstance(capsule[fld], str):
            findings.append(Finding("field_not_string", f"{fld} MUST be a string (§5.1)", check=1))
    cid = capsule.get("capsule_id")
    if isinstance(cid, str) and "digest_alg" not in capsule and not is_hex64(cid):
        findings.append(Finding("capsule_id_malformed", "capsule_id MUST be 64 lowercase hex (§5.1)", check=1))
    at = capsule.get("action_type")
    if at is not None and at not in ("fyi", "decide"):
        findings.append(Finding("action_type_invalid", "action_type MUST be 'fyi' or 'decide' (§5.1)", check=1))
    fv = capsule.get("format_version")
    if isinstance(fv, str) and fv != "4":
        findings.append(Finding(
            "unsupported_format_version",
            f"format_version {fv!r} is not supported; expected \"4\" (§5.1)",
            check=1,
        ))
    elif fv == "4":
        if "canonicalization_id" not in capsule:
            findings.append(Finding(
                "canonicalization_id_missing",
                "format_version '4' REQUIRES canonicalization_id='jcs' (§5.1)",
                check=1,
            ))
        elif not isinstance(capsule["canonicalization_id"], str):
            findings.append(Finding(
                "canonicalization_id_not_string",
                "canonicalization_id MUST be a string (§5.1)",
                check=1,
            ))
        elif capsule["canonicalization_id"] != CANONICALIZATION_JCS:
            findings.append(Finding(
                "canonicalization_profile_mismatch",
                "format_version '4' REQUIRES canonicalization_id='jcs' (§5.1)",
                check=1,
            ))
        elif "digest_alg" in capsule:
            findings.append(Finding(
                "digest_alg_unsupported",
                "digest_alg is not implemented by this verifier (§5.1, CNSA 2.0 profile)",
                check=1,
            ))
    for fld in ("effect", "assurance", "disposition", "chain", "cross_party", "self_reported_reasoning", "provenance_mode"):
        if fld in capsule and not isinstance(capsule[fld], Mapping):
            findings.append(Finding("block_not_object", f"{fld} MUST be a JSON object when present", check=1))
    for fld in ("domain", "provenance"):
        if fld in capsule and not isinstance(capsule[fld], str):
            findings.append(Finding(f"{fld}_not_string", f"{fld} MUST be a string when present (§-02)", check=1))
    if "constraints" in capsule and not isinstance(capsule["constraints"], list):
        findings.append(Finding("constraints_not_array", "constraints MUST be an array when present (§8.1)", check=1))
    for p in _number_paths(capsule, _is_float, _MAX_PATH_FINDINGS, _MAX_PATH_CHARS):
        findings.append(Finding("float_in_digest_field", f"floating-point value at {p}; §5.1 forbids it", check=1))
    for p in _number_paths(capsule, _is_unsafe_int, _MAX_PATH_FINDINGS, _MAX_PATH_CHARS):
        findings.append(Finding(
            "unsafe_integer_in_digest_field",
            f"integer outside the JS-safe range (+/-{MAX_SAFE_INTEGER}) at {p}; "
            "large integers MUST be exact decimal strings for cross-impl digest "
            "reproducibility (impl guard ahead of -00; see -01 flag)",
            check=1,
        ))

    # Structural approver enum (check 1) + the defensive disposition-honesty
    # assert (§6). Honesty is structurally guaranteed at construction and is NOT
    # one of the gating §6 checks; the verifier SHOULD assert it defensively over
    # arbitrary bytes, but reports it as a non-gating 'warning' (not an error),
    # so ok still reflects the gating checks.
    if disposition is not None:
        approver = disposition.get("approver")
        if approver is None:
            findings.append(Finding("missing_required_field", "disposition.approver is REQUIRED (§5.4)", check=1))
        elif not isinstance(approver, str):
            findings.append(Finding("field_not_string", "disposition.approver MUST be a string (§5.4)", check=1))
        elif approver not in VALID_APPROVERS:
            # Closed enum, structural — NOT an unknown-registry finding (§6).
            findings.append(Finding("approver_invalid", f"disposition.approver MUST be human|policy|counterparty (§5.4); got {approver!r}", check=1))
        if "decision" not in disposition:
            findings.append(Finding("missing_required_field", "disposition.decision is REQUIRED (§5.4)", check=1))
        hd = disposition.get("human_disposed")
        if not isinstance(hd, bool):
            findings.append(Finding("field_not_bool", "disposition.human_disposed is REQUIRED and boolean (§5.4)", check=1))
        elif hd and approver != "human":
            findings.append(Finding(
                "dishonest_human_disposed",
                "human_disposed=true with a non-human approver (§5.4). Structurally "
                "unconstructable by a conforming producer; reported as a non-gating "
                "defensive warning, not a §6 gating check.",
                severity="warning",
            ))

    if "epoch_id" in capsule and not isinstance(capsule["epoch_id"], str):
        findings.append(Finding("field_not_string", "epoch_id MUST be a string when present (§5.1)", check=1))
    if "decision_id" in capsule and not isinstance(capsule["decision_id"], str):
        findings.append(Finding("field_not_string", "decision_id MUST be a string when present (§5.1)", check=1))
    for block, member in _STRING_MEMBERS:
        blk = _obj(capsule, block)
        if blk is not None and member in blk and not isinstance(blk[member], str):
            findings.append(Finding("field_not_string", f"{block}.{member} MUST be a string when present (§6 check 1)", check=1))
    findings.extend(_typed_member_findings(capsule))
    if chain is not None:
        if not is_hex64(chain.get("parent_capsule_id")):
            findings.append(Finding("chain_parent_malformed", "chain.parent_capsule_id MUST be a 64-hex capsule_id (§5.4.4)", check=1))
        if "relation" not in chain:
            findings.append(Finding("missing_required_field", "chain.relation is REQUIRED when a chain block is present (§5.4.4)", check=1))

    findings.extend(reference_checks.get(1, []))

    # ---- Check 2: Identity --------------------------------------------------
    recomputed = None
    identity_profile_valid = (
        fv == "4" and capsule.get("canonicalization_id") == CANONICALIZATION_JCS and "digest_alg" not in capsule
    )
    # Only a format, canonicalization or digest algorithm declaration stops the
    # computation (§6 check 1); a malformed capsule_id does not. A missing
    # recomputed ID already records that no computation was attempted, so do
    # not add a derived capsule_id_uncomputable finding for the same cause.
    if identity_profile_valid:
        try:
            recomputed = compute_capsule_id(dict(capsule))
        except (FloatInDigestError, UnsafeIntegerError):
            pass  # already reported structurally in check 1
        except Exception as exc:
            findings.append(Finding("capsule_id_uncomputable", repr(exc), check=2))
        if recomputed is not None and "capsule_id" in capsule and recomputed != cid:
            findings.append(Finding("capsule_id_mismatch", f"recomputed {recomputed} != carried {cid}", check=2))

    # ---- Check 3: Confirmed-effect binding ----------------------------------
    if effect is not None and effect.get("status") == "confirmed" and not is_hex64(effect.get("response_digest")):
        findings.append(Finding("confirmed_without_response", "effect.status 'confirmed' requires a 64-hex response_digest (§5.2)", check=3))

    effect_mode = derive_effect_mode(effect)

    # ---- Check 4: Verdict/effect orthogonality ------------------------------
    verdict_class = disposition.get("verdict_class") if disposition else None
    if isinstance(verdict_class, str) and verdict_class in NEVER_DISPATCH_VERDICT_CLASSES and effect_mode != "not_applicable":
        findings.append(Finding(
            "verdict_effect_conflict",
            f"verdict_class {verdict_class!r} never dispatches, but derived effect_mode is {effect_mode!r} (§5.4.2)",
            check=4,
        ))

    # An errored Capsule that carries no `effect` member at all does not say what
    # happened. That is reported, not refused, and never read as "nothing
    # happened": the derived effect_mode is not "not_applicable".
    errored_without_effect = verdict_class == "errored" and "effect" not in capsule
    if errored_without_effect:
        findings.append(Finding(
            "errored_effect_unknown",
            "verdict_class 'errored' without an effect: whether the effect happened is not known, and it may have happened in part (§5.4.2)",
            severity="info", check=4,
        ))
    elif verdict_class == "errored" and effect_mode != "dispatched_unconfirmed":
        findings.append(Finding(
            "verdict_effect_conflict",
            f"verdict_class 'errored' requires effect_mode 'dispatched_unconfirmed', but derived effect_mode is {effect_mode!r} (§5.4.2)",
            check=4,
        ))

    # ---- Check 5: Effect-attestation matrix ---------------------------------
    ea = effect.get("effect_attestation") if effect else None
    if effect_mode in ("confirmed", "dispatched_unconfirmed"):
        if ea is None:
            findings.append(Finding("effect_attestation_missing", f"effect_attestation REQUIRED for effect_mode {effect_mode!r} (§5.2)", check=5))
    else:  # not_applicable (includes the planned carve and the no-effect case)
        if ea is not None:
            findings.append(Finding("effect_attestation_present", "effect_attestation MUST be absent for effect_mode 'not_applicable' (§5.2)", check=5))

    # ---- Check 6: Chain semantics (store-level) -----------------------------
    # The parent must be located in the store and, when the store holds it as an
    # object, validate: its capsule_id recomputes from its content (§5.4.4),
    # else chain_parent_invalid. The parent's other findings are its own
    # result's. A bare id string in the store is accepted as asserted by the
    # caller.
    if chain is not None:
        parent = chain.get("parent_capsule_id")
        error = index.parent_error(parent) if index is not None and isinstance(parent, str) else None
        if index is None:
            findings.append(Finding("chain_check_store_level", "chain parent-existence and concurrent-supersedes are store-level checks (§6); not run without a store", severity="info", check=6))
        elif error == "chain_parent_missing":
            findings.append(Finding(error, f"chain parent {parent} not found in the store (§6)", check=6))
        elif error == "chain_parent_invalid":
            findings.append(Finding(error, f"chain parent {parent} is in the store but its content does not match that capsule_id (§6)", check=6))
        elif isinstance(parent, str) and chain.get("relation") == "supersedes":
            parent_capsule = index.capsule(parent)
            if parent_capsule is None:
                findings.append(Finding(
                    "deferral_binding_not_evaluated",
                    f"chain parent {parent} is in the store only as an identifier or does not "
                    "recompute; the deferral binding rule was not evaluated (§5.4.4)",
                    severity="info", check=6,
                ))
            else:
                findings.extend(_deferral_binding_findings(capsule, parent_capsule, index))

    findings.extend(reference_checks.get(6, []))

    # ---- Check 7: Assurance reconciliation ----------------------------------
    derived = {
        "effect_mode": "dispatched_unconfirmed" if errored_without_effect else effect_mode,
        "attestation_mode": "self_attested",  # no receipt verified at this layer
        "ledger_mode": "chained" if chain is not None else "standalone",
    }
    derived_cross_party_rung = _derive_cross_party_rung(cross_party)
    if cross_party is not None:
        derived["cross_party_rung"] = derived_cross_party_rung
    stated = capsule.get("assurance")
    if isinstance(stated, Mapping):
        sm = _text(stated.get("effect_mode"))
        if sm in _EFFECT_MODE_RANK and _EFFECT_MODE_RANK[sm] > _EFFECT_MODE_RANK.get(derived["effect_mode"], 0):
            findings.append(Finding("assurance_overclaim", f"claimed effect_mode {sm!r} but verifier derived {derived['effect_mode']!r} (§5.3)", check=7))
        sa = _text(stated.get("attestation_mode"))
        if sa in _ATTESTATION_RANK and _ATTESTATION_RANK[sa] > _ATTESTATION_RANK[derived["attestation_mode"]]:
            findings.append(Finding("assurance_overclaim", f"claimed attestation_mode {sa!r} but no Receipt verified at this layer (§5.3)", severity="info", check=7))
        sl = _text(stated.get("ledger_mode"))
        if sl in LEDGER_MODE_RANK and LEDGER_MODE_RANK[sl] > LEDGER_MODE_RANK[derived["ledger_mode"]]:
            findings.append(Finding("assurance_overclaim", f"claimed ledger_mode {sl!r} but verifier derived {derived['ledger_mode']!r} (§5.3)", severity="info", check=7))
        sc = _text(stated.get("cross_party_rung"))
        derived_rank = CROSS_PARTY_RUNG_RANK.get(derived_cross_party_rung, 0)
        if sc in CROSS_PARTY_RUNG_RANK and CROSS_PARTY_RUNG_RANK[sc] > derived_rank:
            findings.append(Finding("assurance_overclaim", f"claimed cross_party_rung {sc!r} but verifier derived {derived_cross_party_rung!r} (§5.3 Cross-party assurance)", severity="info", check=7))

    # ---- Check 8: Unknown registry values -----------------------------------
    # A value not seeded in the six §12 registries is informational (never a
    # rejection — §4, §12).
    for reg_name, (block, member) in _REGISTRY_FIELDS:
        blk = _obj(capsule, block)
        if blk is None:
            continue
        val = blk.get(member)
        if val is None:
            continue
        # A value that is not a string is a type error, reported by check 1;
        # only a well-typed value can be an unknown one.
        if not isinstance(val, str):
            continue
        seeded = registries.get(reg_name, frozenset())
        if val in seeded:
            continue
        findings.append(Finding("unknown_registry_value", f"{block}.{member}={val!r} is not a seeded {reg_name} value; informational, not rejected (§12)", severity="info", check=8))
        if reg_name == "effect_attestation":
            findings.append(Finding("effect_attestation_graded_floor", "unknown effect_attestation graded no stronger than 'runtime_claimed' (§5.2)", severity="info", check=8))

    findings.extend(reference_checks.get(8, []))

    # ---- Check 9: Provenance mode -------------------------------------------
    # A backfilled record's occurrence-time claim is capped at self-attested
    # unless a witnessed reference is cited (§5.3(bis) Provenance mode). Unlike
    # the informational overclaim treatment check 7 gives attestation_mode /
    # ledger_mode / cross_party_rung, a provenance_mode time-assurance overclaim
    # and the imported_at==source_asserted_at laundering shape both gate `ok` —
    # this profile treats them as falsifiable dishonesty claims, not merely
    # unverifiable ones.
    pm = _obj(capsule, "provenance_mode")
    if pm is not None:
        mode = pm.get("mode")
        if not isinstance(mode, str) or mode not in PROVENANCE_MODES:
            findings.append(Finding(
                "provenance_mode_invalid",
                f"provenance_mode.mode MUST be one of {sorted(PROVENANCE_MODES)} "
                f"(§5.3(bis) Provenance mode); got {mode!r}",
                check=9,
            ))
        else:
            derived["provenance_mode"] = mode

        if mode == "backfilled":
            for req in ("source_ref", "source_asserted_at", "import_batch", "imported_at"):
                if req not in pm or pm.get(req) in (None, ""):
                    findings.append(Finding(
                        "provenance_mode_missing_required_field",
                        f"provenance_mode.{req} is REQUIRED when mode='backfilled' "
                        "(§5.3(bis) Provenance mode)",
                        check=9,
                    ))
            source_ref = pm.get("source_ref")
            if isinstance(source_ref, Mapping):
                for req in ("type", "digest_alg", "digest"):
                    v = source_ref.get(req)
                    if not isinstance(v, str) or not v:
                        findings.append(Finding(
                            "provenance_mode_source_ref_malformed",
                            f"provenance_mode.source_ref.{req} MUST be a non-empty "
                            "string (§5.3(bis) Provenance mode)",
                            check=9,
                        ))
                form_error = _digest_form_error(source_ref)
                if form_error is not None:
                    findings.append(Finding(
                        "provenance_mode_source_ref_malformed",
                        f"provenance_mode.source_ref.{form_error} (§5.3(bis) Provenance mode)",
                        check=9,
                    ))
            elif "source_ref" in pm:
                findings.append(Finding(
                    "provenance_mode_source_ref_malformed",
                    "provenance_mode.source_ref MUST be a JSON object when present "
                    "(§5.3(bis) Provenance mode)",
                    check=9,
                ))

            for req in ("source_asserted_at", "imported_at"):
                v = pm.get(req)
                valid = is_source_time if req == "source_asserted_at" else is_rfc3339
                if isinstance(v, str) and v and not valid(v):
                    findings.append(Finding(
                        "provenance_mode_time_malformed",
                        f"provenance_mode.{req} MUST be an RFC 3339 date-time (§5.3(bis) Provenance mode)",
                        check=9,
                    ))

            # Laundering shape: an equal imported_at/source_asserted_at is exactly
            # the byte pattern that would make a backfilled import look
            # contemporaneous. Never treated as corroboration (§5.3(bis)).
            imported_at = pm.get("imported_at")
            source_asserted_at = pm.get("source_asserted_at")
            if (
                isinstance(imported_at, str) and isinstance(source_asserted_at, str)
                and imported_at == source_asserted_at
            ):
                findings.append(Finding(
                    "provenance_time_laundering_shape",
                    "provenance_mode.imported_at equals source_asserted_at on a "
                    "backfilled record; this is the shape a laundering producer "
                    "would construct to make an import look contemporaneous "
                    "(§5.3(bis) Provenance mode)",
                    check=9,
                ))

            time_rung = pm.get("time_rung")
            if time_rung is not None and (not isinstance(time_rung, str) or time_rung not in TIME_RUNGS):
                findings.append(Finding(
                    "provenance_mode_invalid",
                    f"provenance_mode.time_rung MUST be one of {sorted(TIME_RUNGS)} "
                    f"(§5.3(bis) Provenance mode); got {time_rung!r}",
                    check=9,
                ))
                time_rung = None  # unrecognized; excluded from the derived cap below

            # time_rung="witnessed" REQUIRES a well-formed references[] entry
            # citing corroborates_source_time (§5.3(bis), REGISTRY.md §11): its
            # digest_alg is one the profile defines and its digest has that
            # algorithm's form. The derived cap is rederived from that evidence,
            # never from the claim.
            has_corroboration = False
            raw_refs = capsule.get("references")
            if isinstance(raw_refs, list):
                for r in raw_refs:
                    if (
                        isinstance(r, Mapping)
                        and r.get("citation_purpose") == "corroborates_source_time"
                        and isinstance(r.get("type"), str) and r.get("type")
                        and is_reference_digest(r.get("digest"), r.get("digest_alg"))
                    ):
                        has_corroboration = True
                        break

            if time_rung == "witnessed" and not has_corroboration:
                findings.append(Finding(
                    "provenance_time_rung_overclaim",
                    "provenance_mode.time_rung='witnessed' claimed without a "
                    "well-formed references[] entry citing citation_purpose="
                    "'corroborates_source_time' (§5.3(bis) Provenance mode)",
                    check=9,
                ))

            derived["provenance_time_rung"] = "witnessed" if has_corroboration else "self_attested"
        elif mode == "contemporaneous":
            orphaned = [
                f for f in ("source_ref", "source_asserted_at", "import_batch", "imported_at", "time_rung")
                if f in pm and pm.get(f) is not None
            ]
            if orphaned:
                findings.append(Finding(
                    "provenance_mode_invalid",
                    f"provenance_mode fields {orphaned} are meaningful only when "
                    "mode='backfilled' (§5.3(bis) Provenance mode)",
                    check=9,
                ))

    # ---- domain / provenance unknown-value (§-02; not a §6-enumerated check) --
    # Type mismatches are already reported above (check 1); here we only check
    # string values that aren't in the seeded registry — informational, never a
    # rejection (the never-reject invariant, §4, §12).
    domain_val = capsule.get("domain")
    if isinstance(domain_val, str) and domain_val not in DOMAIN_VALUES and not domain_val.startswith("x-"):
        findings.append(Finding(
            "domain_unknown_value",
            f"domain={domain_val!r} is not a seeded value; informational, not rejected (§-02 REGISTRY §8)",
            severity="info",
        ))
    provenance_val = capsule.get("provenance")
    if isinstance(provenance_val, str) and provenance_val not in PROVENANCE_VALUES and not provenance_val.startswith("x-"):
        findings.append(Finding(
            "provenance_unknown_value",
            f"provenance={provenance_val!r} is not a seeded value; informational, not rejected (§-02 REGISTRY §9)",
            severity="info",
        ))

    ok = not any(f.severity == "error" for f in findings)
    return VerificationResult(
        ok=ok, findings=findings, assurance=derived, capsule_id=recomputed,
        declared_retention=_declared_retention(capsule),
    )


def verify_store(
    capsules: list[Any],
    *,
    registries: Mapping[str, frozenset] | None = None,
) -> list[VerificationResult]:
    """Verify a ledger of Capsules in order, running the store-level chain checks
    of §6/§5.4.4 (parent existence + concurrent-supersedes). ``capsules`` is in
    ledger order; the earliest supersedes over a given parent is authoritative.
    A parent is resolved as :func:`verify` resolves it, and one that does not
    recompute governs nothing here either."""
    if registries is None:
        registries = load_registries()
    # One index for every Capsule, so each parent is validated once.
    index = _StoreIndex(capsules)
    results = [_verify_one(c, capsules, index, registries) for c in capsules]

    # Concurrent-supersedes (§5.4.4): earliest in ledger order is authoritative;
    # any later supersedes over the same parent surfaces as an (info) finding.
    # A supersedes that violates the deferral binding rule, or names a parent
    # that does not recompute, does not close its parent, so it is not a
    # candidate for the earliest authoritative one.
    seen_parent: set[str] = set()
    for c, res in zip(capsules, results):
        if not isinstance(c, Mapping):
            continue
        chain = c.get("chain")
        if not isinstance(chain, Mapping):
            continue
        if chain.get("relation") != "supersedes":
            continue
        if any(f.code in DEFERRAL_BINDING_CODES or f.code == "chain_parent_invalid" for f in res.findings):
            continue
        parent = chain.get("parent_capsule_id")
        if not isinstance(parent, str):
            continue
        if parent in seen_parent:
            res.findings.append(Finding("concurrent_supersedes", f"a later supersedes over parent {parent}; the earliest is authoritative (§5.4.4)", severity="info", check=6))
        else:
            seen_parent.add(parent)

    # Duplicates (§5.3(bis) Provenance mode; REGISTRY.md §6): a duplicates-linked
    # pair is counted once, the contemporaneous parent governing. Parent
    # existence is already checked generically by check 6 (chain_parent_missing);
    # this pass records the collapse and flags — informationally, since intent
    # cannot be verified structurally — a parent that is itself backfilled,
    # since "duplicates" is defined to cite the contemporaneous record.
    for c, res in zip(capsules, results):
        if not isinstance(c, Mapping):
            continue
        chain = c.get("chain")
        if not isinstance(chain, Mapping) or chain.get("relation") != "duplicates":
            continue
        parent_id = chain.get("parent_capsule_id")
        if not isinstance(parent_id, str):
            continue
        # A parent that does not recompute is no record to count this one with.
        if any(f.code == "chain_parent_invalid" for f in res.findings):
            continue
        res.findings.append(Finding(
            "duplicate_collapsed",
            f"chain.relation='duplicates' over parent {parent_id}; verifiers and "
            "downstream evidence evaluators MUST count this pair once, the "
            "contemporaneous parent governing (§5.3(bis) Provenance mode)",
            severity="info", check=9,
        ))
        parent = index.capsule(parent_id)
        if parent is not None:
            parent_pm = parent.get("provenance_mode")
            if isinstance(parent_pm, Mapping) and parent_pm.get("mode") == "backfilled":
                res.findings.append(Finding(
                    "duplicate_parent_not_contemporaneous",
                    f"chain.relation='duplicates' parent {parent_id} is itself "
                    "provenance_mode.mode='backfilled'; 'duplicates' is defined to "
                    "cite the contemporaneous record (§5.3(bis) Provenance mode)",
                    severity="info", check=9,
                ))
    return results
