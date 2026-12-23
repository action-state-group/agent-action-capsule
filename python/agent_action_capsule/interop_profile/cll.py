# SPDX-License-Identifier: BSD-3-Clause
"""``anchor_inclusion`` for Checkpointed Local Log material (profile §6.2.1, steps 1 to 14) and for
the payload of a record, ``record_payload/1`` (§6.2.3).

The steps run in order and the first that yields a status decides. Step 4 needs the envelope's
own ``envelope_signature``, ``artifact_digest`` and ``verification_binding`` statuses, so the
caller passes them in.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from .. import cosekey
from . import _mmr
from ._cbor import CborError, Tag, decode, encode, encode_head
from ._common import (
    CLL_KINDS,
    FAIL,
    INCONCLUSIVE,
    MATERIAL_KINDS,
    NOT_CHECKED,
    NOT_PRESENT,
    PASS,
    PropertyReport,
    TrustPolicy,
    is_digest,
    is_uint,
    jcs_or_none,
    member_of,
    no_lone_surrogate,
    parse_json,
    parse_time,
    sha256_hex,
    to_profile_time,
)

__all__ = ["check_anchor_inclusion", "inclusion_failure", "consistency_failure", "encode_inclusion",
           "encode_consistency", "CHECKPOINT", "INCLUSION", "PREIMAGE", "HEADER", "RECORD_PAYLOAD"]

CHECKPOINT, INCLUSION, PREIMAGE, HEADER = MATERIAL_KINDS
#: The derivation whose artifact is the payload a record's header commits (ER -05 "The Record Payload").
RECORD_PAYLOAD = "record_payload/1"
#: The Capsule member that carries the record's Evidence Layer header itself (§6.2.3).
RECORD_HEADER_MEMBER = "evidence_record_header"
_PROPERTY = "anchor_inclusion"
_BASE_METHOD = "§6.2.1 Checkpointed Local Log procedure"
# An index is an unsigned integer below 2^53 (§5.2), so a tree has fewer than 64 levels: no
# inclusion path, consistency path list or peak list longer than 64 can be valid. Longer input is
# refused before any hashing.
_MAX_PATH = 64
# The greatest node height in an MMR whose indices stay below 2^53. A path that would climb above
# it names no node of such an MMR, and following it would take a position past the 8 octets the
# interior hash writes it in. Go's evidencerequest uses the same bound.
_MAX_HEIGHT = 52


# The largest profile integer (§5.2).
_MAX_INTEGER = (1 << 53) - 1


def _path_fits(index: int, length: int) -> bool:
    return _mmr.index_height(index) + length <= _MAX_HEIGHT


def _report(status: str, detail: str, method: str = _BASE_METHOD) -> PropertyReport:
    return PropertyReport(_PROPERTY, status, method, detail)


class _Malformed(Exception):
    pass


def _peak_list(raw: Any, size: int, label: str) -> list[bytes]:
    """A ``commitment`` at ``size`` nodes: the 32-octet peaks concatenated tallest first, with no
    framing (CLL §4.2). The size fixes their number."""
    if not isinstance(raw, bytes):
        raise _Malformed(f"{label} is not a byte string")
    count = len(_mmr.peaks(size - 1)) if size else 0
    if len(raw) != 32 * count:
        raise _Malformed(f"{label} is not 32 octets for each of the {count} peaks of its size")
    return [raw[i:i + 32] for i in range(0, len(raw), 32)]


class _Checkpoint:
    __slots__ = ("protected", "payload", "signature", "alg", "kid", "crit", "iss", "sub", "claims",
                 "commitment", "prev_commitment")


def _decode_checkpoint(octets: bytes) -> _Checkpoint:
    """Step 7: the one fixed COSE_Sign1 form of a CLL checkpoint, decoded and checked."""
    try:
        outer = decode(octets)
    except CborError as exc:
        raise _Malformed(f"checkpoint: {exc}") from exc
    if not outer.well_formed:
        raise _Malformed("checkpoint has a duplicate map key")
    tagged = outer.value
    if not isinstance(tagged, Tag) or tagged.number != 18:
        raise _Malformed("checkpoint is not CBOR tag 18")
    body = tagged.value
    if not isinstance(body, list) or len(body) != 4:
        raise _Malformed("COSE_Sign1 is not a four-element array")
    protected, unprotected, payload, signature = body
    if unprotected != {}:
        raise _Malformed("unprotected header is not empty")
    if payload is None:
        raise _Malformed("payload is detached")
    if not all(isinstance(x, bytes) for x in (protected, payload, signature)):
        raise _Malformed("COSE_Sign1 member has the wrong type")
    cp = _Checkpoint()
    cp.protected, cp.payload, cp.signature = protected, payload, signature
    try:
        hdr, claims = decode(protected), decode(payload)
    except CborError as exc:
        raise _Malformed(f"checkpoint header or payload: {exc}") from exc
    if not hdr.well_formed or not claims.well_formed:
        raise _Malformed("checkpoint header or payload has a duplicate map key")
    h = hdr.value
    if not isinstance(h, dict) or 1 not in h or 4 not in h:
        raise _Malformed("protected header lacks alg or kid")
    cwt = h.get(15)
    if not isinstance(cwt, dict) or not isinstance(cwt.get(1), str) or not isinstance(cwt.get(2), str):
        raise _Malformed("protected header lacks CWT_Claims with text-string iss and sub")
    cp.alg, cp.kid, cp.crit, cp.iss, cp.sub = h[1], h[4], 2 in h, cwt[1], cwt[2]
    c = claims.value
    if not isinstance(c, dict):
        raise _Malformed("payload is not a claims map")
    if c.get("kind") != "cll-checkpoint":
        raise _Malformed("kind claim is not cll-checkpoint")
    log_size, prev_size = c.get("log_size"), c.get("prev_size")
    if not (is_uint(log_size) and is_uint(prev_size)) or prev_size > log_size:
        raise _Malformed("log_size or prev_size is not a valid unsigned integer pair")
    if not (_mmr.complete(log_size) and _mmr.complete(prev_size)):
        raise _Malformed("log_size or prev_size is not a complete MMR size")
    if "leaf_count" in c and not (is_uint(c["leaf_count"]) and c["leaf_count"] == _mmr.leaf_count(log_size)):
        raise _Malformed("leaf_count is not the number of entries at log_size")
    if parse_time(c.get("issued_at")) is None:
        raise _Malformed("issued_at is not an RFC 3339 text string")
    cp.commitment = _peak_list(c.get("commitment"), log_size, "commitment")
    cp.prev_commitment = _peak_list(c.get("prev_commitment"), prev_size, "prev_commitment")
    cp.claims = c
    return cp


def _sig_structure(protected: bytes, payload: bytes) -> bytes:
    """The ``Signature1`` Sig_structure with an empty external AAD (RFC 9052 §4.4)."""
    out = encode_head(4, 4) + encode_head(3, 10) + b"Signature1"
    for part in (protected, b"", payload):
        out += encode_head(2, len(part)) + part
    return out


def _bstr32_list(v: Any) -> bool:
    return isinstance(v, list) and len(v) <= _MAX_PATH and all(isinstance(x, bytes) and len(x) == 32 for x in v)


def _decode_proof(octets: bytes, label: str) -> Any:
    """Proof octets are deterministic CBOR (§6.2.1)."""
    try:
        d = decode(octets)
    except CborError as exc:
        raise _Malformed(f"{label}: {exc}") from exc
    if not d.deterministic or not d.well_formed:
        raise _Malformed(f"{label} is not deterministic CBOR")
    return d.value


def _signature_status(cp: _Checkpoint, kid: str, listed: cosekey.Key | None) -> tuple[str, str]:
    """Steps 9 and 10 for a key the policy accepts: resolve its public key and verify the signature
    under it (CLL §4.1)."""
    if cp.alg in (cosekey.ALG_ED25519, cosekey.ALG_EDDSA):
        key = listed or cosekey.Key(cosekey.KTY_OKP, 0, cosekey.CRV_ED25519, cp.kid)
        identifier = key.pub
    else:
        if listed is None:
            return INCONCLUSIVE, "step 9: the trust policy gives no public key for this ML-DSA key identifier"
        key = listed
        identifier = cosekey.thumbprint(key, "sha256")
    if identifier != cp.kid:
        return FAIL, f"step 10: kid {kid} is not the identifier of the key the trust policy gives"
    try:
        ok = cosekey.verify(key, cp.alg, _sig_structure(cp.protected, cp.payload), cp.signature)
    except cosekey.BackendUnavailable as exc:
        return NOT_CHECKED, f"step 10: {exc}"
    return (PASS, "") if ok else (FAIL, "step 10: the checkpoint's COSE_Sign1 signature does not verify")


def embedded_consistency_failure(cp: _Checkpoint) -> str | None:
    """Why the checkpoint's own ``consistency_proof`` breaks CLL §4.4 steps 6 to 8 (§6.2.1 step 12),
    or None when it does not."""
    old, new, proof = cp.claims["prev_size"], cp.claims["log_size"], cp.claims.get("consistency_proof")
    if old == 0 or old == new:
        if "consistency_proof" in cp.claims:
            return "consistency_proof is present where the log did not grow from an earlier checkpoint"
        return "commitment differs from prev_commitment at one size" if old == new and \
            cp.commitment != cp.prev_commitment else None
    if not isinstance(proof, bytes):
        return "consistency_proof is absent or is not a byte string"
    return consistency_failure(cp.prev_commitment, cp.commitment, proof, (old, new))


_ALG_NAMES = {cosekey.ALG_ED25519: "Ed25519", cosekey.ALG_EDDSA: "Ed25519", cosekey.ALG_MLDSA65: "ML-DSA-65",
              cosekey.ALG_MLDSA87: "ML-DSA-87"}


def check_anchor_inclusion(
    envelope: Mapping[str, Any],
    material: Sequence[bytes] | None,
    prerequisites: Mapping[str, str],
    trust: TrustPolicy,
    kinds_implemented: frozenset,
    held_header: Any = None,
) -> PropertyReport:
    """Run §6.2.1 steps 1 to 14 for one envelope, with the readings of §6.2.3 when its derivation is
    ``record_payload/1``.

    ``material`` is the decoded ``verification_content`` octets, in order, or None when the
    envelope carried none that decodes. ``prerequisites`` holds the statuses of
    ``envelope_signature``, ``artifact_digest`` and ``verification_binding``. ``held_header`` is the
    record's header as a JSON value, when the requester holds it independently of the response.
    """
    subject = envelope.get("subject")
    payload = envelope.get("derivation") == RECORD_PAYLOAD
    # Step 1.
    if not (isinstance(subject, dict) and list(subject) == ["record"]) or ("derivation" in envelope and not payload):
        why = "the derivation has no method here" if "derivation" in envelope and not payload else \
            "the subject is not the record form"
        return _report(NOT_CHECKED, f"step 1: {why}; no kind in this revision defines one (P-13)")
    # Step 2.
    verification = envelope.get("verification")
    if verification is None or verification == []:
        return _report(NOT_PRESENT, "step 2: the envelope carries no verification material")
    if not isinstance(verification, list):
        return _report(NOT_CHECKED, "step 3: verification is not an array of entries")
    # Step 3.
    allowed = MATERIAL_KINDS if payload else CLL_KINDS
    kinds = [e.get("kind") if isinstance(e, dict) else None for e in verification]
    unknown = [k for k in kinds if k not in allowed or not member_of(k, kinds_implemented)]
    if unknown:
        return _report(NOT_CHECKED, f"step 3: kind {unknown[0]!r} is not implemented (§6.2)")
    repeated = [k for k in allowed if kinds.count(k) > 1]
    if repeated:
        return _report(FAIL, f"step 3: kind {repeated[0]} appears more than once")
    for need in (CHECKPOINT, INCLUSION, PREIMAGE) if payload else CLL_KINDS:
        if need not in kinds:
            return _report(NOT_PRESENT, f"step 3: no {need} entry")
    # Step 4. Material not bound to a verified envelope is never checked.
    unverified = [p for p in ("envelope_signature", "artifact_digest", "verification_binding")
                  if prerequisites.get(p) != PASS]
    if unverified or material is None or len(material) != len(verification):
        return _report(NOT_CHECKED, f"step 4: {', '.join(unverified) or 'verification_binding'} is not PASS")
    items = dict(zip(kinds, material))
    # Step 5.
    record, artifact_digest = subject["record"], envelope.get("artifact_digest")
    if payload:
        if sha256_hex(items[PREIMAGE]) != record:
            return _report(FAIL, "step 5: the record-preimage is not the subject record (§6.2.3)")
    elif record != artifact_digest:
        return _report(NOT_CHECKED, "step 5: subject.record is not the artifact digest; outside the "
                                    "scope of the cll-* kinds (P-31)")
    # Step 6.
    anchor = envelope.get("anchor")
    anchor_digest = anchor.get("digest") if isinstance(anchor, dict) else None
    if verification[kinds.index(CHECKPOINT)].get("digest") != anchor_digest:
        return _report(FAIL, "step 6: the cll-checkpoint entry's digest is not anchor.digest")
    # Step 7.
    try:
        cp = _decode_checkpoint(items[CHECKPOINT])
    except _Malformed as exc:
        return _report(FAIL, f"step 7: {exc}")
    # Step 8.
    if cp.crit or type(cp.alg) is not int or cp.alg not in _ALG_NAMES:
        return _report(NOT_CHECKED, "step 8: only the four algorithms of CLL §4.1 with no crit are checked")
    # Step 9. The log key, as of the checkpoint's own issued_at.
    if not isinstance(cp.kid, bytes) or len(cp.kid) != 32:
        return _report(FAIL, "step 9: kid is not a 32-octet key identifier")
    kid = cp.kid.hex()
    key_status = trust.accepts_log_key(cp.iss, cp.sub, kid, cp.claims["issued_at"])
    if key_status == FAIL:
        return _report(FAIL, "step 9: the trust policy does not accept this key for "
                             f"(iss {cp.iss!r}, sub {cp.sub!r}) as of the checkpoint's issued_at")
    if key_status == INCONCLUSIVE:
        return _report(INCONCLUSIVE, "step 9: the trust policy cannot resolve the log key's status")
    # Step 10.
    status, detail = _signature_status(cp, kid, trust.log_public_keys.get((cp.iss, cp.sub, kid)))
    if status != PASS:
        return _report(status, detail)
    # Step 11.
    if isinstance(anchor, dict) and "freshness" in anchor:
        fresh = anchor["freshness"]
        if is_uint(fresh):
            if fresh != cp.claims["log_size"]:
                return _report(FAIL, "step 11: anchor.freshness is not the checkpoint's log_size")
        elif fresh != to_profile_time(parse_time(cp.claims["issued_at"])):
            return _report(FAIL, "step 11: anchor.freshness is not the checkpoint's issued_at")
    # Step 12.
    failure = embedded_consistency_failure(cp)
    if failure:
        return _report(FAIL, f"step 12: {failure}")
    # Step 13.
    if not is_digest(record):
        return _report(FAIL, "step 13: subject.record is not a digest")
    failure = inclusion_failure(cp.commitment, bytes.fromhex(record), items[INCLUSION], cp.claims["log_size"])
    if failure:
        return _report(FAIL, f"step 13: {failure}")
    method = f"CLL-04 checkpoint ({_ALG_NAMES[cp.alg]}) + MMR-01 inclusion"
    if payload:
        failure = payload_failure(items[PREIMAGE], items.get(HEADER), artifact_digest, held_header)
        if failure:
            return _report(FAIL, f"record_payload/1: {failure}")
        method += f" + {RECORD_PAYLOAD}"
    # Step 14.
    return _report(PASS, "steps 1 to 14", method)


def payload_failure(preimage: bytes, carried: bytes | None, artifact_digest: Any, held_header: Any = None) -> str | None:
    """Why the record in ``preimage`` does not commit ``artifact_digest`` as its one payload (§6.2.3),
    or None when it does. The record's own digest is the caller's to check."""
    # A record may hold numbers §5.2 does not allow; only its members' names must be unambiguous.
    # Such a number inside its header has no JCS form here, so it is never read as another value.
    parsed = parse_json(preimage, outside=object())
    if parsed is None or parsed.duplicate_keys or not isinstance(parsed.value, dict) or \
            not no_lone_surrogate(parsed.value):
        return "the record-preimage is not one JSON object with no duplicate member"
    record = parsed.value
    committed: Any = record
    for part in ("model_attestation", "compute_attestation", "agent_input_digest"):
        committed = committed.get(part) if isinstance(committed, dict) else None
    if RECORD_HEADER_MEMBER in record:
        if carried is not None:
            return "a record-header is carried beside a record that carries its own header"
        header, body = record[RECORD_HEADER_MEMBER], jcs_or_none(record[RECORD_HEADER_MEMBER])
        if body is not None and sha256_hex(body) == committed:
            return "the record binds its header both by commitment and by carrying it"
    else:
        if carried is None:
            return "the record does not carry its header and the material has no record-header"
        other = parse_json(carried)
        if other is None or not other.well_formed:
            return "the record-header is not one well-formed JSON value"
        header, body = other.value, jcs_or_none(other.value)
        if body is None or sha256_hex(body) != committed:
            return "the record does not commit the carried record-header"
    if not isinstance(header, dict) or body is None:
        return "the record's header is not a JSON object"
    payloads = header.get("payload_commitments")
    if not isinstance(payloads, list) or len(payloads) != 1:
        return "the record's header does not name exactly one payload commitment"
    if not is_digest(payloads[0]) or payloads[0] != artifact_digest:
        return "the artifact is not the payload the record's header commits"
    if held_header is not None and jcs_or_none(held_header) != body:
        return "the record's header is not the one the requester holds"
    return None


def inclusion_failure(peaks: Sequence[bytes], entry: bytes, octets: bytes, log_size: int | None = None) -> str | None:
    """Why ``cll-inclusion-proof`` octets do not prove ``entry`` a leaf whose path reaches one of
    ``peaks`` (§6.2.1 step 13), or None when they do. ``log_size``, when given, bounds the index."""
    try:
        proof = _decode_proof(octets, "inclusion proof")
    except _Malformed as exc:
        return str(exc)
    if not (isinstance(proof, list) and len(proof) == 2 and is_uint(proof[0]) and _bstr32_list(proof[1])):
        return "inclusion proof is not [index, [32-octet byte strings]]"
    index, path = proof
    if _mmr.index_height(index) != 0:
        return "index is not a leaf"
    if log_size is not None and index >= log_size:
        return "index is not below log_size"
    if not _path_fits(index, len(path)):
        return "the inclusion path is longer than any MMR can have"
    if _mmr.included_root(index, _mmr.leaf_value(entry), path) not in peaks:
        return "the inclusion path reaches no peak of commitment"
    return None


def consistency_failure(old_peaks: Sequence[bytes], new_peaks: Sequence[bytes], octets: bytes,
                        sizes: tuple[int, int] | None = None) -> str | None:
    """Why MMR consistency proof octets do not prove the commitment ``new_peaks`` extends
    ``old_peaks`` (§6.2.1 step 12; MMR §8.1, §8.1.1), or None when they do. ``sizes``, when given, are
    the tree sizes the proof must name."""
    try:
        proof = _decode_proof(octets, "consistency proof")
    except _Malformed as exc:
        return str(exc)
    if not (isinstance(proof, list) and len(proof) == 4):
        return "consistency proof is not a four-element array"
    size1, size2, paths, right = proof
    if not (is_uint(size1) and is_uint(size2) and size1 >= 1 and isinstance(paths, list)
            and len(paths) <= _MAX_PATH and all(_bstr32_list(p) for p in paths) and _bstr32_list(right)):
        return "consistency proof is malformed"
    if sizes is not None and (size1, size2) != sizes:
        return "the proof's tree sizes are not prev_size and log_size"
    if size1 > size2:
        return "tree-size-1 exceeds tree-size-2"
    old_indices = _mmr.peaks(size1 - 1)
    if not len(old_indices) == len(paths) == len(old_peaks):
        return "peak count, path count and prev_commitment length differ"
    if not all(_path_fits(index, len(path)) for index, path in zip(old_indices, paths)):
        return "a consistency path is longer than any MMR can have"
    roots = _mmr.consistent_roots(size1 - 1, list(old_peaks), paths)
    if len(right) != len(_mmr.peaks(size2 - 1)) - len(roots):
        return "right-peaks count does not complete the peaks of tree-size-2"
    if roots + right != list(new_peaks):
        return "roots and right-peaks are not the peak list of commitment"
    return None


# --- Encoding (the responder side) ---------------------------------------------------------------
#
# These encode proofs a log has already computed; computing them is the log's. Go's
# evidencerequest (EncodeCLLInclusionProof, EncodeCLLConsistencyProof) and Rust's
# evidence_request::cll_material (encode_inclusion_proof, encode_consistency_proof) write the same
# octets.


def _hash_list(nodes: Sequence[bytes], label: str) -> list[bytes]:
    # Checked before any conversion: bytes(32) would be a fabricated node, and a bare byte string
    # would read as a list of integers.
    if isinstance(nodes, (bytes, bytearray, str)) or len(nodes) > _MAX_PATH or \
            not all(isinstance(n, (bytes, bytearray)) and len(n) == 32 for n in nodes):
        raise ValueError(f"{label} is not a list of at most {_MAX_PATH} 32-octet nodes")
    return [bytes(n) for n in nodes]


def encode_inclusion(leaf: int, path: Sequence[bytes]) -> bytes:
    """``cll-inclusion-proof`` octets for zero-based leaf ``leaf`` and its inclusion path (the
    siblings from the leaf up to its peak): deterministic CBOR of ``[MMR node index, path]``.
    Raises ValueError when the leaf's node index is not a profile integer or the path is longer
    than any MMR can have."""
    if not is_uint(leaf):
        raise ValueError("leaf is not an unsigned integer")
    index = 2 * leaf - bin(leaf).count("1")
    nodes = _hash_list(path, "inclusion path")
    if index > _MAX_INTEGER:
        raise ValueError("the leaf's node index is not a profile integer")
    if not _path_fits(index, len(nodes)):
        raise ValueError("the inclusion path is longer than any MMR can have")
    return encode([index, nodes])


def encode_consistency(old_size: int, new_size: int, old_peaks: Sequence[bytes], paths: Sequence[Sequence[bytes]],
                       new_peaks: Sequence[bytes]) -> bytes:
    """MMR consistency proof octets (the ``consistency_proof`` claim) proving the MMR of ``old_size`` nodes, whose peaks are
    ``old_peaks``, extends to the MMR of ``new_size`` nodes, whose peaks are ``new_peaks``, given
    each old peak's path into the new MMR: deterministic CBOR of ``[tree-size-1, tree-size-2,
    consistency-paths, right-peaks]`` (MMR §8.1). Raises ValueError when the paths do not reach
    ``new_peaks``, so no such proof exists."""
    if not (is_uint(old_size) and is_uint(new_size) and 1 <= old_size <= new_size <= _MAX_INTEGER):
        raise ValueError("sizes are not 1 <= tree-size-1 <= tree-size-2 below 2^53")
    old = _hash_list(old_peaks, "old peaks")
    new = _hash_list(new_peaks, "new peaks")
    path_lists = [_hash_list(p, "consistency path") for p in paths]
    if len(path_lists) > _MAX_PATH or len(path_lists) != len(old) or len(old) != len(_mmr.peaks(old_size - 1)):
        raise ValueError("old peaks and consistency paths do not match tree-size-1")
    if not all(_path_fits(i, len(p)) for i, p in zip(_mmr.peaks(old_size - 1), path_lists)):
        raise ValueError("a consistency path is longer than any MMR can have")
    roots = _mmr.consistent_roots(old_size - 1, old, path_lists)
    if new[:len(roots)] != roots:
        raise ValueError("the consistency paths do not reach the new peaks")
    octets = encode([old_size, new_size, path_lists, new[len(roots):]])
    failure = consistency_failure(old, new, octets)
    if failure:
        raise ValueError(failure)
    return octets
