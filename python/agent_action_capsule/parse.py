# SPDX-License-Identifier: BSD-3-Clause
"""Producer/typed path: build and seal a Capsule, or strictly parse one.

``Capsule.seal()`` computes ``capsule_id`` per §5.1 (the JSON-DIGEST of the
canonical capsule form). ``parse_capsule`` builds the typed carriers from a dict
and therefore RAISES (InvariantError) on a non-conforming Capsule — the strict
producer/round-trip path, as distinct from ``verify()`` which never raises.
"""
from __future__ import annotations

import warnings
from collections.abc import Mapping
from dataclasses import dataclass, field, fields, replace
from typing import Any

from .canonical import (
    CANONICALIZATION_JCS,
    MAX_NESTING_DEPTH,
    NestingTooDeepError,
    compute_capsule_id,
    jcs,
)
from .contracts import (
    AssuranceBlock,
    Chain,
    ConstraintRecord,
    CrossParty,
    Disposition,
    EffectRecord,
    ExpiryPolicy,
    InvariantError,
    LogCoordinates,
    ModelAttestation,
    ProvenanceMode,
    ReferenceEntry,
    SelfReportedReasoning,
)

__all__ = ["Capsule", "parse_capsule"]


def _plain(v: Any, depth: int = 0) -> Any:
    """``v`` copied, with every mapping in it as a dict, the only JSON object
    ``jcs`` takes."""
    if isinstance(v, (Mapping, list)) and depth >= MAX_NESTING_DEPTH:
        raise NestingTooDeepError(f"nested more than {MAX_NESTING_DEPTH} levels deep")
    if isinstance(v, Mapping):
        return {k: _plain(x, depth + 1) for k, x in v.items()}
    if isinstance(v, list):
        return [_plain(x, depth + 1) for x in v]
    return v


def _block_to_dict(obj: Any) -> dict:
    """Dataclass -> dict, dropping members whose value is None."""
    out: dict[str, Any] = {}
    for f in fields(obj):
        v = getattr(obj, f.name)
        if v is None:
            continue
        if isinstance(v, (ExpiryPolicy, LogCoordinates, ReferenceEntry)):
            v = _block_to_dict(v)
        out[f.name] = _plain(v)
    return out


def _holds(given: Any, typed: Any) -> bool:
    """Whether ``given`` says all that ``typed`` says, and at most adds members."""
    if isinstance(given, dict) and isinstance(typed, dict):
        return all(k in given and _holds(given[k], v) for k, v in typed.items())
    if isinstance(given, list) and isinstance(typed, list):
        return len(given) == len(typed) and all(map(_holds, given, typed))
    return jcs(given) == jcs(typed)


@dataclass(frozen=True)
class Capsule:
    """The Agent Action Capsule record (§5.1) plus its typed sub-blocks."""

    spec_version: str
    format_version: str
    action_id: str
    action_type: str
    operator: str
    developer: str
    timestamp: str
    domain: str | None = None
    provenance: str | None = None
    provenance_mode: ProvenanceMode | None = None
    effect: EffectRecord | None = None
    assurance: AssuranceBlock | None = None
    disposition: Disposition | None = None
    chain: Chain | None = None
    cross_party: CrossParty | None = None
    constraints: tuple[ConstraintRecord, ...] = ()
    # Tri-state (§5.5.5, {{xref}}): None -> `references` key omitted (absent);
    # `()` -> `"references": []` is emitted (present-and-empty); a non-empty
    # tuple -> the entries are emitted. Absent and empty are semantically the
    # same ("no such citation") but are DISTINCT bytes and therefore distinct
    # capsule_id digests, so this field must not collapse the two like
    # `constraints` does.
    references: tuple[ReferenceEntry, ...] | None = None
    model_attestation: ModelAttestation | None = None
    self_reported_reasoning: SelfReportedReasoning | None = None
    canonicalization_id: str | None = None
    epoch_id: str | None = None
    decision_id: str | None = None
    # Members this class does not name, such as a profile's own top-level ones.
    # They are part of the committed bytes, so ``seal()`` writes them as given.
    extensions: Mapping[str, Any] | None = None
    # From parse_capsule: a named member that its typed form does not hold in full
    # (an unknown name inside it, a null, an empty array), as name -> (the JCS bytes
    # of that typed form, a copy of the member as given). Written as given for as long
    # as the form has the same bytes.
    _given: Mapping[str, tuple[bytes | None, Any]] = field(default_factory=dict, repr=False, hash=False)

    def __post_init__(self) -> None:
        from .contracts import NEVER_DISPATCH_VERDICT_CLASSES

        if self.format_version != "4":
            raise InvariantError(
                f"unsupported format_version {self.format_version!r}; expected '4' (§5.1)"
            )
        if self.canonicalization_id != CANONICALIZATION_JCS:
            raise InvariantError(
                "format_version '4' REQUIRES canonicalization_id='jcs' (§5.1)"
            )

        if self.extensions is not None:
            object.__setattr__(self, "extensions", _plain(self.extensions))
        self._check_extensions()

        if self.disposition is not None and self.effect is not None:
            vc = self.disposition.verdict_class
            if vc in NEVER_DISPATCH_VERDICT_CLASSES and self.effect.status in (
                "dispatched", "confirmed", "failed", "reverted"
            ):
                raise InvariantError(
                    f"verdict_class {vc!r} is in NEVER_DISPATCH_VERDICT_CLASSES (§5.4.2) "
                    f"and is incompatible with effect.status {self.effect.status!r}; "
                    "a producer MUST NOT emit an effect for a categorically non-dispatching action"
                )

        # Boundary rule ({{xref}}, §5.5.5): a references[] entry MUST NOT
        # duplicate chain.parent_capsule_id — the same-stream parent is stated
        # once, in chain, never redundantly in references.
        if self.chain is not None and self.references:
            for ref in self.references:
                if (
                    ref.type == "agent-action-capsule"
                    and ref.digest_alg == "SHA-256"
                    and ref.digest == self.chain.parent_capsule_id
                ):
                    raise InvariantError(
                        "a references[] entry MUST NOT duplicate "
                        "chain.parent_capsule_id (§5.5.5); a producer citing its "
                        "own same-stream parent states that once, in chain, "
                        "never redundantly in references"
                    )

    def _check_extensions(self) -> None:
        named = sorted(set(self.extensions or ()) & _NAMED_MEMBERS)
        if named:
            raise InvariantError(f"extensions MUST NOT hold a member this class names: {named}")

    def to_dict(self) -> dict:
        """The envelope as a JSON object (without capsule_id)."""
        out: dict[str, Any] = {
            "spec_version": self.spec_version,
            "format_version": self.format_version,
            "action_id": self.action_id,
            "action_type": self.action_type,
            "operator": self.operator,
            "developer": self.developer,
            "timestamp": self.timestamp,
        }
        if self.canonicalization_id is not None:
            out["canonicalization_id"] = self.canonicalization_id
        if self.epoch_id is not None:
            out["epoch_id"] = self.epoch_id
        if self.decision_id is not None:
            out["decision_id"] = self.decision_id
        if self.domain is not None:
            out["domain"] = self.domain
        if self.provenance is not None:
            out["provenance"] = self.provenance
        if self.provenance_mode is not None:
            out["provenance_mode"] = _block_to_dict(self.provenance_mode)
        if self.model_attestation is not None:
            out["model_attestation"] = _block_to_dict(self.model_attestation)
        if self.self_reported_reasoning is not None:
            out["self_reported_reasoning"] = _block_to_dict(self.self_reported_reasoning)
        if self.effect is not None:
            out["effect"] = _block_to_dict(self.effect)
        if self.assurance is not None:
            out["assurance"] = _block_to_dict(self.assurance)
        if self.disposition is not None:
            out["disposition"] = _block_to_dict(self.disposition)
        if self.constraints:
            out["constraints"] = [_block_to_dict(c) for c in self.constraints]
        if self.references is not None:
            out["references"] = [_block_to_dict(r) for r in self.references]
        if self.chain is not None:
            out["chain"] = _block_to_dict(self.chain)
        if self.cross_party is not None:
            out["cross_party"] = _block_to_dict(self.cross_party)
        for name, (typed, given) in self._given.items():
            now = jcs(out[name]) if name in out else None
            if now == typed:
                out[name] = _plain(given)
            elif now is not None and typed is not None:
                raise InvariantError(
                    f"{name} was changed, and as parsed it holds members that its typed form does not; "
                    "build the Capsule from a dict that has the change"
                )
        self._check_extensions()
        out.update(_plain(self.extensions or {}))
        return out

    def seal(self) -> dict:
        """Return the full Capsule dict with ``capsule_id`` computed over the
        canonical capsule form (§5.1). Raises InvariantError when the Capsule
        would fail Class 1 verification or claims an assurance mode its own
        bytes do not support (§5.3).

        An ``errored`` Capsule without an ``effect`` is sealed, with a
        ``FutureWarning``: a producer MUST record the ``effect`` (§5.4.2), and
        a later release will refuse the Capsule. Refusing it now would drop
        the record of a failed run written by producers already released."""
        from .verify import verify

        body = self.to_dict()
        cid = compute_capsule_id(body)
        # capsule_id is excluded from its own digest; place it on the sealed dict.
        sealed = {"spec_version": body["spec_version"], "format_version": body["format_version"], "capsule_id": cid}
        for k, v in body.items():
            if k not in sealed:
                sealed[k] = v
        findings = verify(sealed).findings
        for finding in findings:
            if finding.severity == "error" or finding.code == "assurance_overclaim":
                raise InvariantError(f"{finding.code}: {finding.detail}")
        if any(finding.code == "errored_effect_unknown" for finding in findings):
            warnings.warn(
                "errored_effect_unknown: an 'errored' Capsule was sealed without an effect. A producer MUST "
                "record the effect (§5.4.2), for an action that ran and threw with status 'dispatched' or "
                "'failed'; a later release will refuse this Capsule.",
                FutureWarning,
                stacklevel=2,
            )
        return sealed


_NAMED_MEMBERS = frozenset(f.name for f in fields(Capsule) if f.name != "_given") | {
    "capsule_id", "signature", "key_id", "digest_alg",
}


def _block(d: Mapping[str, Any], key: str) -> Mapping[str, Any] | None:
    """A sub-block on the strict parse path: absent -> None, present-and-an-object
    -> the object, present-but-wrong-typed -> InvariantError (NEVER a silent drop).

    The earlier ``_opt`` returned None for a present-but-non-object block, so a
    malformed ``effect: "garbage"`` or ``disposition: [...]`` vanished instead of
    being rejected. The verifier reports such a block (block_not_object, check 1);
    the strict producer/round-trip path must refuse to build from it."""
    if key not in d:
        return None
    v = d[key]
    if not isinstance(v, Mapping):
        raise InvariantError(
            f"{key} MUST be a JSON object when present (§5.1); got {type(v).__name__}"
        )
    return v


def parse_capsule(d: Mapping[str, Any]) -> Capsule:
    """Strictly build typed carriers from a Capsule dict. Raises InvariantError on
    a non-conforming Capsule (the producer/round-trip path).

    Every member is kept, so ``seal()`` gives the same capsule_id. Unknown
    top-level members are in ``Capsule.extensions``. A block that holds more than
    its typed form is kept as given, and can be removed but not changed."""
    if not isinstance(d, Mapping):
        raise InvariantError("Capsule must be a JSON object")
    try:
        d = _plain(d)
    except NestingTooDeepError as exc:
        raise InvariantError(f"the Capsule is {exc}") from exc
    for fld in ("spec_version", "format_version", "action_id", "action_type", "operator", "developer", "timestamp"):
        if not isinstance(d.get(fld), str):
            raise InvariantError(f"{fld} is REQUIRED and MUST be a string (§5.1)")
    canonicalization_id = d.get("canonicalization_id")
    if "canonicalization_id" in d and not isinstance(canonicalization_id, str):
        raise InvariantError("canonicalization_id MUST be a string when present (§5.1)")
    if "digest_alg" in d:
        # Dropping it would name the bytes under another digest algorithm.
        raise InvariantError("digest_alg is not implemented by this package (§5.1, CNSA 2.0 profile)")

    eff = _block(d, "effect")
    if eff is not None and "status" not in eff:
        # Without this guard, EffectRecord(**...) below raises a bare TypeError
        # (missing positional 'status') instead of a structured InvariantError.
        raise InvariantError("effect.status is REQUIRED when an effect is present (§5.2)")
    if eff and eff["status"] in ("planned", "dispatched") and "response_digest" in eff:
        raise InvariantError(f"effect.response_digest MUST be absent when status is {eff['status']!r} (§5.2)")
    effect = EffectRecord(**{k: eff.get(k) for k in (
        "status", "type", "request_digest", "response_digest", "external_ref",
        "irreversibility_class", "effect_attestation") if k in eff}) if eff else None

    asr = _block(d, "assurance")
    assurance = AssuranceBlock(
        attestation_mode=asr.get("attestation_mode"),
        effect_mode=asr.get("effect_mode"),
        ledger_mode=asr.get("ledger_mode"),
        cross_party_rung=asr.get("cross_party_rung"),
    ) if asr else None

    dis = _block(d, "disposition")
    disposition = None
    if dis:
        for req in ("decision", "human_disposed"):
            if req not in dis:
                raise InvariantError(f"disposition.{req} is REQUIRED (§5.4)")
        expiry = None
        if "expiry_policy" in dis:
            ep = dis["expiry_policy"]
            if not isinstance(ep, dict) or dis["decision"] != "deferred":
                raise InvariantError("disposition.expiry_policy MUST be an object, on a deferral only (§5.4)")
            expiry = ExpiryPolicy(ttl_seconds=ep.get("ttl_seconds"), on_expiry=ep.get("on_expiry"))
        disposition = Disposition(
            decision=dis.get("decision"),
            approver=dis.get("approver"),
            human_disposed=dis["human_disposed"],
            authority=dis.get("authority"),
            verdict_class=dis.get("verdict_class"),
            reason_digest=dis.get("reason_digest"),
            expiry_policy=expiry,
        )

    chn = _block(d, "chain")
    chain = Chain(parent_capsule_id=chn.get("parent_capsule_id"), relation=chn.get("relation")) if chn else None

    cpb = _block(d, "cross_party")
    cross_party = CrossParty(
        initiator_ref=cpb.get("initiator_ref"),
        counterparty_ref=cpb.get("counterparty_ref"),
        correlator=cpb.get("correlator"),
        substantive=cpb.get("substantive"),
    ) if cpb else None

    pm = _block(d, "provenance_mode")
    provenance_mode = None
    if pm:
        mode = pm.get("mode")
        if not isinstance(mode, str) or not mode:
            raise InvariantError(
                "provenance_mode.mode is REQUIRED and a non-empty string (§5.3(bis) Provenance mode)"
            )
        pm_source_ref = None
        if "source_ref" in pm:
            sr_raw = pm["source_ref"]
            if not isinstance(sr_raw, Mapping):
                raise InvariantError(
                    "provenance_mode.source_ref MUST be a JSON object when present (§5.3(bis) Provenance mode)"
                )
            for req in ("type", "digest_alg", "digest"):
                if req not in sr_raw:
                    raise InvariantError(
                        f"provenance_mode.source_ref.{req} is REQUIRED when source_ref "
                        "is present (§5.3(bis) Provenance mode)"
                    )
            pm_source_ref = ReferenceEntry(
                type=sr_raw.get("type"), digest_alg=sr_raw.get("digest_alg"), digest=sr_raw.get("digest"),
            )
        provenance_mode = ProvenanceMode(
            mode=mode,
            source_ref=pm_source_ref,
            source_asserted_at=pm.get("source_asserted_at"),
            import_batch=pm.get("import_batch"),
            imported_at=pm.get("imported_at"),
            time_rung=pm.get("time_rung"),
        )

    cons = d.get("constraints")
    constraints: tuple[ConstraintRecord, ...] = ()
    if cons is not None:
        if not isinstance(cons, list):
            raise InvariantError("constraints MUST be an array when present (§8.1)")
        for c in cons:
            if not isinstance(c, Mapping):
                raise InvariantError("each constraint MUST be a JSON object (§8.1)")
            for req in ("id", "result"):
                if req not in c:
                    raise InvariantError(f"constraints[].{req} is REQUIRED (§8.1)")
        constraints = tuple(
            ConstraintRecord(**{k: c.get(k) for k in (
                "id", "result", "severity", "blocking", "check_type", "method", "evidence_digest") if k in c})
            for c in cons
        )

    # Tri-state (§5.5.5): key absent -> None; key present -> a (possibly empty)
    # tuple, never silently dropped or collapsed with absent (see Capsule.references).
    references: tuple[ReferenceEntry, ...] | None = None
    if "references" in d:
        refs_raw = d["references"]
        if not isinstance(refs_raw, list):
            raise InvariantError("references MUST be an array when present (§5.5.5)")
        entries = []
        for r in refs_raw:
            if not isinstance(r, Mapping):
                raise InvariantError("each references[] entry MUST be a JSON object (§5.5.5)")
            for req in ("type", "digest_alg", "digest"):
                if req not in r:
                    raise InvariantError(f"references[].{req} is REQUIRED (§5.5.5)")
            log_coordinates = None
            if "log_coordinates" in r:
                lc_raw = r["log_coordinates"]
                if not isinstance(lc_raw, Mapping):
                    raise InvariantError(
                        "references[].log_coordinates MUST be a JSON object when present (§5.5.5)"
                    )
                log_coordinates = LogCoordinates(
                    log_id=lc_raw.get("log_id"),
                    leaf_index=lc_raw.get("leaf_index"),
                    inclusion_proof=lc_raw.get("inclusion_proof"),
                )
            entries.append(ReferenceEntry(
                type=r.get("type"),
                digest_alg=r.get("digest_alg"),
                digest=r.get("digest"),
                citation_purpose=r.get("citation_purpose"),
                retention=r.get("retention"),
                log_coordinates=log_coordinates,
            ))
        references = tuple(entries)

    ma = _block(d, "model_attestation")
    model_attestation = None
    if ma:
        model_attestation = ModelAttestation(
            model_id=ma.get("model_id"),
            provider=ma.get("provider"),
            compute_attestation=ma.get("compute_attestation"),
        )

    srr_d = _block(d, "self_reported_reasoning")
    self_reported_reasoning = None
    if srr_d:
        digest = srr_d.get("digest")
        if not isinstance(digest, str):
            raise InvariantError("self_reported_reasoning.digest is REQUIRED and MUST be a string (§-02)")
        self_reported_reasoning = SelfReportedReasoning(digest=digest)

    domain = d.get("domain")
    if domain is not None and not isinstance(domain, str):
        raise InvariantError("domain MUST be a string when present (§-02)")
    provenance = d.get("provenance")
    if provenance is not None and not isinstance(provenance, str):
        raise InvariantError("provenance MUST be a string when present (§-02)")

    for fld in ("epoch_id", "decision_id"):
        if fld in d and not isinstance(d[fld], str):
            raise InvariantError(f"{fld} MUST be a string when present (§5.1)")

    capsule = Capsule(
        spec_version=d["spec_version"], format_version=d["format_version"],
        action_id=d["action_id"], action_type=d["action_type"], operator=d["operator"],
        developer=d["developer"], timestamp=d["timestamp"],
        canonicalization_id=canonicalization_id,
        domain=domain, provenance=provenance, provenance_mode=provenance_mode,
        effect=effect, assurance=assurance, disposition=disposition, chain=chain,
        cross_party=cross_party, constraints=constraints, references=references,
        model_attestation=model_attestation,
        self_reported_reasoning=self_reported_reasoning,
        epoch_id=d.get("epoch_id"), decision_id=d.get("decision_id"),
    )
    named = capsule.to_dict()
    kept = {}
    for name in _NAMED_MEMBERS & d.keys() - {"capsule_id", "signature", "key_id"}:
        try:
            if name in named and not _holds(d[name], named[name]):
                raise InvariantError(f"{name} would be sealed with another value than the one given (§3)")
            typed = jcs(named[name]) if name in named else None
            if typed != jcs(d[name]):
                kept[name] = (typed, _plain(d[name]))
        except (TypeError, ValueError) as exc:
            if isinstance(exc, InvariantError):
                raise
            raise InvariantError(f"{name} cannot be sealed: {exc}") from exc
    extensions = {k: v for k, v in d.items() if k not in _NAMED_MEMBERS}
    return replace(capsule, extensions=extensions or None, _given=kept)
